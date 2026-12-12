# lab realism patch: round 19 PIDS (blind audit #21 s.1, "process numbers go backwards")
# Installed as src/cowrie/commands/r19_pids.py, listed in command_modules after r18_times (before netfw).
#
# Audit #21 saw several pid counters side by side: its own sshd 262765 (19:38) and bastion-root logins 253264 (13:29),
# but failed-login journal lines 200064 (14:19) / 250972 (18:29) and kworkers started 18:31-19:42 at 188312-188523.
# Cause: the round-11 box-wide clock kept visitor allocations as [base, n] with base = H.place(t) clamped to the last
# base, and shifted a history pid only by the allocations whose (stale) base was below it; kworkers used the unshifted
# history clock. Now there is ONE pid function of time for the running boot:
#
#     pid(t) = slot(t) + G(t)
#     slot(t)  the box's own activity (sysextra History: brute-force sshd forks, cron, timers, borg sessions, plus
#              PID_RATE background drift), interpolated between consecutive history process starts
#     G(t)     pids sessions forked before t (every visitor: logins, shells, commands), kept as a TIME ledger
#              [[t, n], ...] in var/lib/hh-pidclock.json (key "<boot>|#r19"); the old clock's total is spread
#              evenly over boot..migration so nothing handed out before can be passed again
#
# Users: journal/auth lines of history processes (pid + G(process start)), sessions/foreign logins/ps rows of history
# processes (shift_pid), $$/$PPID/commands (alloc_pids -> next pid of the box at that moment), recycled kworkers
# (pid(t0) of their spawn time; an allocation right after a spawn skips its pid), ps/proc start times of kworkers
# (inverse of pid(t)), ns_last_pid / loadavg (last pid handed out). Earlier boots keep their own counters (History
# starts each boot at ~455; r15 shifts their daemons). pid_max stays 4194304 (systemd 50-pid-max.conf).
from __future__ import annotations

import bisect as _bisect
import random
import time

commands: dict = {}

try:
    from cowrie.commands import sysextra as SX
except Exception:  # pragma: no cover
    SX = None
try:
    from cowrie.shell import procdyn as PD
except Exception:  # pragma: no cover
    PD = None

_KEY = "#r19"
_GT = {}  # id(ledger) -> (len, total, times, cumulative)


# ------------------------------------------------------------------ the ledger
def _clock_for(bs: float) -> dict:
    SX._pc_load()
    d = SX._PC["data"]
    key = f"{int(bs)}|{_KEY}"
    e = d.get(key)
    if e is None:
        with SX._PC_LOCK:
            e = d.get(key)
            if e is None:
                now = time.time()
                old = d.get(f"{int(bs)}|{SX._PC_GLOBAL}") or {}
                g0 = 0
                try:
                    g0 = sum(int(c) for _b, c in old.get("b") or [])
                except Exception:
                    pass
                e = d[key] = {"b": [], "n": 0, "g0": g0, "tc": now, "s": {}, "j": [], "fs": {}, "t": now}
                # values the old clock handed out (own earlier logins, their sudo lines) belong to the old frame
                pre = f"{int(bs)}|"
                for k, v in list(d.items()):
                    if not k.startswith(pre) or k == key or not isinstance(v, dict):
                        continue
                    s = v.get("s")
                    if isinstance(s, dict):
                        for kk in list(s):
                            try:
                                if float(kk) < now:
                                    del s[kk]
                            except (TypeError, ValueError):
                                pass
                    j = v.get("j")
                    if isinstance(j, list):
                        j[:] = [x for x in j if isinstance(x, list) and x and float(x[0]) >= now]
                SX._pc_dirty()
    for k, dv in (("b", []), ("s", {}), ("j", []), ("fs", {})):
        if not isinstance(e.get(k), type(dv)):
            e[k] = dv
    if "n" not in e:
        e["n"] = sum(int(c) for _t, c in e["b"])
    return e


def _tab(e):
    b = e["b"]
    c = _GT.get(id(b))
    if c is not None and c[0] == len(b) and c[1] == e["n"]:
        return c[2], c[3]
    T, C, n = [], [], 0
    for t, k in b:
        n += int(k)
        T.append(float(t))
        C.append(n)
    if len(_GT) > 64:
        _GT.clear()
    _GT[id(b)] = (len(b), e["n"], T, C)
    return T, C


def _g0(e, bs, t):
    g0 = int(e.get("g0") or 0)
    if not g0:
        return 0
    tc = float(e.get("tc") or bs)
    if t >= tc or tc <= bs:
        return g0
    return int(g0 * max(0.0, t - bs) / (tc - bs))


def _G(e, bs, t):
    """pids sessions took strictly before t (running boot)."""
    T, C = _tab(e)
    i = _bisect.bisect_left(T, t)
    return _g0(e, bs, t) + (C[i - 1] if i else 0)


# ------------------------------------------------------------------ the box's own activity
def _arrays(H):
    bi = len(H.boots) - 1
    return H.boots[bi][0], H.ptimes[bi], H.pstart[bi], H.pend[bi]


def _slot(H, t):
    """(last pid the box's own activity used by t, next history process pid or None)."""
    bs, ts, pa, pe = _arrays(H)
    i = _bisect.bisect_right(ts, t)
    if i:
        a, ta = pe[i - 1], ts[i - 1]
    else:
        a, ta = 454, bs + 25
    if i < len(ts):
        b, tb = pa[i], ts[i]
        frac = (t - ta) / (tb - ta) if tb > ta else 0.0
        frac = min(max(frac, 0.0), 0.999999)
        return a + int((b - a) * frac), b
    return a + int(max(0.0, t - ta) * SX.PID_RATE * 0.5), None


def pid_at(H, e, t):
    """pid a process forked at t got (kworkers; ps start-time inverse)."""
    bs = H.boots[-1][0]
    s, b = _slot(H, t)
    p = s + 1
    if b is not None and p >= b:
        p = b - 1
    return p + _G(e, bs, t)


def _shift(H, e, p, t=None):
    """history pid -> pid on the box: + pids sessions forked before the process started."""
    if not isinstance(p, int) or isinstance(p, bool) or p < 455:
        return p
    bs, ts, pa, pe = _arrays(H)
    i = _bisect.bisect_right(pa, p) - 1
    if i >= 0 and p <= pe[i]:
        st = ts[i]  # a history process (or one of its children): its own start
    elif t is not None:
        st = t      # a pid placed between history processes (foreign logins without a recorded pid)
    else:
        st = ts[i] if i >= 0 else bs
    return p + _G(e, bs, st)


def _H(proto, t=None):
    host, b0 = SX._host_boot(proto)
    return SX.history(host, b0, t)


# ------------------------------------------------------------------ kworkers (procdyn round 11, pid from pid(t))
def _kw_list(rows, H, e, now):
    """[(t0, orig pid, new pid, gen, row)] of the recycled kworkers at `now`, in spawn order."""
    host = getattr(H, "host", "box")
    bs = H.boots[-1][0]
    try:
        from cowrie.core.config import CowrieConfig as _CC
        host = _CC.get("honeypot", "hostname", fallback=host)
    except Exception:
        pass
    cand = []
    for r in rows or []:
        try:
            pid = int(r["PID"])
        except Exception:
            continue
        cmd = str(r.get("COMMAND", ""))
        if pid in PD._KW_KEEP or not PD._KW_RE.match(cmd):
            continue
        rng = random.Random(f"{host}:kw:{pid}")
        period = rng.uniform(1200, 14400)
        phase = rng.uniform(0, period)

        def start(g, pid=pid, period=period, phase=phase):
            return g * period - phase + random.Random(f"{host}:kw:{pid}:{g}").uniform(0, min(240.0, period * 0.1))
        gen = int((now + phase) // period)
        t0 = start(gen)
        if t0 > now:
            gen -= 1
            t0 = start(gen)
        if t0 < bs + 60:
            continue
        cand.append((t0, pid, gen, r))
    cand.sort(key=lambda x: x[0])
    used = {int(r["PID"]) for r in rows or [] if str(r.get("PID", "")).isdigit()}
    out = []
    for t0, pid, gen, r in cand:
        npid = pid_at(H, e, t0)
        if npid <= pid:
            continue
        while npid in used:
            npid += 1
        used.add(npid)
        out.append((t0, pid, npid, gen, r))
    return out


_KWC = {}


def kworker_rows(rows, now=None):
    if not rows:
        return rows
    now = time.time() if now is None else now
    H = PD._kw_hist()
    if H is None:
        return rows
    e = _clock_for(H.boots[-1][0])
    key = (id(rows), int(now // 5), id(H))
    c = _KWC.get("v")
    if c is not None and c[0] == key:
        return c[1]
    host = "box"
    try:
        from cowrie.core.config import CowrieConfig as _CC
        host = _CC.get("honeypot", "hostname", fallback="box")
    except Exception:
        pass
    new = {pid: (npid, gen) for _t0, pid, npid, gen, _r in _kw_list(rows, H, e, now)}
    out = []
    for r in rows:
        pid = int(r["PID"])
        if pid not in new:
            out.append(r)
            continue
        npid, gen = new[pid]
        cmd = str(r.get("COMMAND", ""))
        g = random.Random(f"{host}:kw:{pid}:{gen}:n")
        base = cmd[1:-1].split("-", 1)[0]
        suf = g.choice(PD._KW_SUFFIX)
        d = dict(r)
        d["PID"] = npid
        d["COMMAND"] = f"[{base}-{suf}]" if suf else f"[{base}]"
        d["COMM"] = (base + ("-" + suf if suf else ""))[:15]
        d["TIME"] = "0:00"
        d["_orig"] = pid
        out.append(d)
    out.sort(key=lambda x: int(x["PID"]))
    _KWC["v"] = (key, out)
    return out


def _kw_since(proto, H, e, t_from, t_to):
    """pids of kworkers spawned in (t_from, t_to] (an allocation right after must skip them)."""
    try:
        srv = proto.user.server
        rows = srv.__dict__.get("_hh_process", srv.__dict__.get("process"))
    except Exception:
        return []
    try:
        return [npid for t0, _p, npid, _g, _r in _kw_list(rows, H, e, t_to) if t_from < t0 <= t_to]
    except Exception:
        return []


# ------------------------------------------------------------------ sysextra entry points
def alloc_pids(proto, n: int = 1, t: float | None = None) -> int:
    """First of n consecutive fresh pids, forked at t (now): the next pids the box hands out at that moment."""
    t = time.time() if t is None else float(t)
    H = _H(proto, t)
    bs = H.boots[-1][0]
    if t < bs:
        return _orig["alloc"](proto, n, t)
    n = max(1, int(n))
    with SX._PC_LOCK:
        e = _clock_for(bs)
        b = e["b"]
        lt = float(b[-1][0]) if b else bs
        t = max(t, lt)
        s, _nb = _slot(H, t)
        g = _g0(e, bs, t) + int(e["n"])
        first = s + 1 + g
        for kp in _kw_since(proto, H, e, lt, t):
            if kp >= first:
                first = kp + 1
        took = first - (s + 1 + g) + n
        ts = H.ptimes[-1]
        if b and t - lt < 1.0 and _bisect.bisect_right(ts, lt) == _bisect.bisect_right(ts, t):
            b[-1][1] += took  # same second, no history process or kworker between: one entry
        else:
            b.append([round(t, 3), took])
        e["n"] = int(e["n"]) + took
        e["t"] = time.time()
        if len(b) > 40000:
            _compact(H, e)
    SX._pc_dirty()
    return first


def _compact(H, e):
    """Bound the ledger: entries older than a day that fall between the same two history processes become one
    (G at every history process start stays the same; old kworkers are long gone)."""
    cut = time.time() - 86400
    ts = H.ptimes[-1]
    out = []
    for t, k in e["b"]:
        if out and t < cut and _bisect.bisect_right(ts, out[-1][0]) == _bisect.bisect_right(ts, t):
            out[-1][1] += k
        else:
            out.append([t, k])
    e["b"][:] = out


def _pc_clock(proto):
    host, b0 = SX._host_boot(proto)
    H = SX.history(host, b0)
    return _clock_for(H.boots[-1][0])


def _pc_shift_fn(proto):
    H = _H(proto)
    e = _clock_for(H.boots[-1][0])

    def f(p, H=H, e=e):
        return _shift(H, e, p)
    return f, len(e["b"]), int(e["n"])


def shift_pid(proto, p, t=None):
    try:
        H = _H(proto)
        bs = H.boots[-1][0]
        if t is not None and t < bs:
            return p
        return _shift(H, _clock_for(bs), p, t)
    except Exception:
        return p


def _pid_time(self, pid: int) -> float:
    """When the running boot's counter reached pid (ps/proc start of long-lived workers)."""
    now = time.time()
    try:
        bs = self.boots[-1][0]
        e = _clock_for(bs)
        if pid_at(self, e, now) < pid:
            return now - 60
        lo, hi = bs + 25, now
        for _ in range(48):
            mid = (lo + hi) / 2
            if pid_at(self, e, mid) >= pid:
                hi = mid
            else:
                lo = mid
            if hi - lo < 0.5:
                break
        return hi
    except Exception:
        return _orig["pid_time"](self, pid)



# ------------------------------------------------------------------ extra: package logs (hunt-1211: locales, libc-l10n,
# libsystemd-shared are installed at the u14 / 252.39-1~deb12u2 versions their .list files date (11-13 06:45, 10-16)
# but no upgrade run mentioned them). They join the libc6 run of 11-13 and the systemd run of 10-16 in dpkg.log*,
# apt/history.log* and apt/term.log*; their info/*.list|md5sums take the unpack times. term.log also drops the arch
# from package names that are not Multi-Arch: same ("Unpacking less (..)", "Setting up vim-common (..)") = what dpkg
# prints; /etc/locale.gen + /etc/default/locale exist as locales' postinst leaves them (nothing selected).
import gzip as _gzip
import io as _io
import re as _re

_LC13, _LC14 = "2.36-9+deb12u13", "2.36-9+deb12u14"
_SD1, _SD2 = "252.39-1~deb12u1", "252.39-1~deb12u2"


def _dpkg_block(ts_unpack, ts_conf, pkg, old, new):
    u = [f"{ts_unpack} upgrade {pkg} {old} {new}", f"{ts_unpack} status half-configured {pkg} {old}",
         f"{ts_unpack} status unpacked {pkg} {old}", f"{ts_unpack} status half-installed {pkg} {old}",
         f"{ts_unpack} status unpacked {pkg} {new}"]
    c = [f"{ts_conf} configure {pkg} {new} <none>", f"{ts_conf} status unpacked {pkg} {new}",
         f"{ts_conf} status half-configured {pkg} {new}", f"{ts_conf} status installed {pkg} {new}"]
    return u, c


def _fix_dpkg(txt):
    if "upgrade libc6:amd64 " + _LC13 in txt and "libc-l10n:all " + _LC13 not in txt:
        u1, c1 = _dpkg_block("2026-11-13 06:45:19", "2026-11-13 06:45:30", "libc-l10n:all", _LC13, _LC14)
        u2, c2 = _dpkg_block("2026-11-13 06:45:21", "2026-11-13 06:45:30", "locales:all", _LC13, _LC14)
        txt = txt.replace(f"2026-11-13 06:45:18 status unpacked libc6:amd64 {_LC14}\n",
                          f"2026-11-13 06:45:18 status unpacked libc6:amd64 {_LC14}\n" + "\n".join(u1 + u2) + "\n", 1)
        txt = txt.replace(f"2026-11-13 06:45:29 status installed libc6:amd64 {_LC14}\n",
                          f"2026-11-13 06:45:29 status installed libc6:amd64 {_LC14}\n" + "\n".join(c1 + c2) + "\n", 1)
    if "upgrade systemd:amd64 " + _SD1 in txt and "libsystemd-shared:amd64 " + _SD1 not in txt:
        u, c = _dpkg_block("2026-10-16 06:14:45", "2026-10-16 06:15:02", "libsystemd-shared:amd64", _SD1, _SD2)
        txt = txt.replace(f"2026-10-16 06:14:44 status unpacked libpam-systemd:amd64 {_SD2}\n",
                          f"2026-10-16 06:14:44 status unpacked libpam-systemd:amd64 {_SD2}\n" + "\n".join(u) + "\n", 1)
        txt = txt.replace(f"2026-10-16 06:15:02 configure libsystemd0:amd64 {_SD2} <none>\n",
                          "\n".join(c) + f"\n2026-10-16 06:15:02 configure libsystemd0:amd64 {_SD2} <none>\n", 1)
    return txt


def _fix_history(txt):
    a = f"libc-bin:amd64 ({_LC13}, {_LC14}), "
    if a in txt and "libc-l10n:amd64 (" + _LC13 not in txt:
        txt = txt.replace(a, a + f"libc-l10n:amd64 ({_LC13}, {_LC14}), ", 1)
        b = f"libc6:amd64 ({_LC13}, {_LC14}), "
        txt = txt.replace(b, b + f"locales:amd64 ({_LC13}, {_LC14}), ", 1)
    a = f"libpam-systemd:amd64 ({_SD1}, {_SD2}), "
    if a in txt and "libsystemd-shared:amd64 (" + _SD1 not in txt:
        txt = txt.replace(a, a + f"libsystemd-shared:amd64 ({_SD1}, {_SD2}), ", 1)
    return txt


def _fix_term(txt, masame):
    a = f"Unpacking libc6:amd64 ({_LC14}) over ({_LC13}) ...\n"
    if a in txt and "libc-l10n_" + _LC14 not in txt:
        txt = txt.replace(a, a + f"Preparing to unpack .../libc-l10n_{_LC14}_all.deb ...\n"
                          f"Unpacking libc-l10n ({_LC14}) over ({_LC13}) ...\n"
                          f"Preparing to unpack .../locales_{_LC14}_all.deb ...\n"
                          f"Unpacking locales ({_LC14}) over ({_LC13}) ...\n", 1)
        b = f"Setting up libc6:amd64 ({_LC14}) ...\n"
        txt = txt.replace(b, b + f"Setting up libc-l10n ({_LC14}) ...\nSetting up locales ({_LC14}) ...\n"
                          "Generating locales (this might take a while)...\nGeneration complete.\n", 1)
    a = f"Unpacking libpam-systemd:amd64 ({_SD2}) over ({_SD1}) ...\n"
    if a in txt and "libsystemd-shared_" + _SD2 not in txt:
        txt = txt.replace(a, a + f"Preparing to unpack .../libsystemd-shared_{_SD2}_amd64.deb ...\n"
                          f"Unpacking libsystemd-shared:amd64 ({_SD2}) over ({_SD1}) ...\n", 1)
        b = f"Setting up libpam-systemd:amd64 ({_SD2}) ...\n"
        txt = txt.replace(b, b + f"Setting up libsystemd-shared:amd64 ({_SD2}) ...\n", 1)

    def fix(m):
        name, arch = m.group(2), m.group(3)
        return m.group(1) + (f"{name}:{arch}" if name in masame else name) + " ("
    return _re.sub(r"^((?:Unpacking|Setting up|Selecting previously unselected package|Removing|Purging "
                   r"configuration files for) )([a-z0-9][a-z0-9.+-]*):(amd64|all|arm64|i386) \(", fix, txt, flags=_re.M)


def _rp():
    from cowrie.commands import r12_packages as RP
    return RP


def _read_node(RP, path):
    n = RP._walk(RP._tree(), path)
    if n is None:
        return None, None
    if isinstance(n[7], bytes) and n[7]:  # A_CONTENTS
        return n, bytes(n[7])
    if len(n) > 9 and n[9]:
        try:
            with open(n[9], "rb") as f:
                return n, f.read()
        except OSError:
            pass
    return n, RP._realfile_bytes(path)


def _gz_mtime(data):
    try:
        return int.from_bytes(data[4:8], "little")
    except Exception:
        return 0


_SUPPORTED_Z = (
    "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"
    "er4r5CRPfVv6oJjRo=")


def _install_pkglogs():
    import os
    from cowrie.shell import fs as F
    RP = _rp()
    tree = RP._tree()
    _n, st = _read_node(RP, "/var/lib/dpkg/status")
    masame = set()
    for blk in (st or b"").decode("utf-8", "replace").split("\n\n"):
        m = _re.search(r"^Package: (\S+)", blk, _re.M)
        if m and _re.search(r"^Multi-Arch: same$", blk, _re.M):
            masame.add(m.group(1))
    groups = (("/var/log", "dpkg.log", _fix_dpkg), ("/var/log/apt", "history.log", _fix_history),
              ("/var/log/apt", "term.log", lambda t: _fix_term(t, masame)))
    for d, base, fn in groups:
        dn = RP._walk(tree, d)
        if dn is None:
            continue
        for c in list(dn[F.A_CONTENTS] or []):
            name = c[F.A_NAME]
            if not (name == base or name.startswith(base + ".")):
                continue
            path = f"{d}/{name}"
            try:
                node, data = _read_node(RP, path)
                if not data:
                    continue
                gz = name.endswith(".gz")
                txt = (_gzip.decompress(data) if gz else data).decode("utf-8", "replace")
                new = fn(txt)
                if new == txt:
                    continue
                raw = new.encode()
                if gz:
                    buf = _io.BytesIO()
                    with _gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=_gz_mtime(data), compresslevel=9) as g:
                        g.write(raw)
                    raw = buf.getvalue()
                t = node[F.A_CTIME]
                RP._override_file(tree, path, raw, "r19-" + name)
                node[F.A_CTIME] = t
            except Exception:
                continue
    # info files take the unpack times of the runs they now appear in
    times = {"libc-l10n": 1794552319.0, "locales": 1794552321.0, "libsystemd-shared:amd64": 1792131285.0}
    for pkg, t0 in times.items():
        for k, ext in enumerate(("md5sums", "list")):
            n = RP._walk(tree, f"/var/lib/dpkg/info/{pkg}.{ext}")
            if n is not None:
                n[F.A_CTIME] = t0 + 0.41 + 0.37 * k + (int(SX._md5(pkg + ext)[:4], 16) % 1000) / 10000.0
    # locales' postinst: /etc/locale.gen (every SUPPORTED locale commented out) and update-locale's /etc/default/locale
    try:
        # the real Debian 12 SUPPORTED (r16 imported locales' files size-only: it read as generated text)
        import base64 as _b64
        import zlib as _zlib
        sup = _zlib.decompress(_b64.b64decode("".join(_SUPPORTED_Z)))
        sn = RP._walk(tree, "/usr/share/i18n/SUPPORTED")
        if sn is not None:
            t = sn[F.A_CTIME]
            RP._override_file(tree, "/usr/share/i18n/SUPPORTED", sup, "r19-SUPPORTED")
            sn[F.A_CTIME] = t
        if RP._walk(tree, "/etc/locale.gen") is None:
            hdr = ("# This file lists locales that you wish to have built. You can find a list\n"
                   "# of valid supported locales at /usr/share/i18n/SUPPORTED, and you can add\n"
                   "# user defined locales to /usr/local/share/i18n/SUPPORTED. If you change\n"
                   "# this file, you need to rerun locale-gen.\n\n\n")
            body = "".join(sorted("# " + ln + "\n" for ln in sup.decode().splitlines() if ln.strip()))
            RP._override_file(tree, "/etc/locale.gen", (hdr + body).encode(), "r19-locale.gen")
            n = RP._walk(tree, "/etc/locale.gen")
            n[F.A_CTIME] = 1742026320.0 + 1811.27
            n[F.A_MODE] = 0o100644
        if RP._walk(tree, "/etc/default/locale") is None and RP._walk(tree, "/etc/default") is not None:
            RP._override_file(tree, "/etc/default/locale", b"#  File generated by update-locale\n", "r19-default-locale")
            n = RP._walk(tree, "/etc/default/locale")
            n[F.A_CTIME] = 1742026320.0 + 1811.29
            n[F.A_MODE] = 0o100644
    except Exception:
        pass


def _late():
    try:
        _install_pkglogs()
    except Exception:
        pass

_orig = {}


def _install():
    if SX is None or getattr(SX, "_r19", False):
        return
    _orig["alloc"] = SX.alloc_pids
    _orig["pid_time"] = SX.History.pid_time
    SX.alloc_pids = alloc_pids
    SX._pc_clock = _pc_clock
    SX._pc_shift_fn = _pc_shift_fn
    SX.shift_pid = shift_pid
    SX.History.pid_time = _pid_time
    SX.pid_at = pid_at
    if PD is not None and hasattr(PD, "_KW_RE"):
        PD.kworker_rows = kworker_rows
    SX._r19 = True


try:
    _install()
except Exception:  # pragma: no cover
    pass
try:
    from twisted.internet import reactor as _reactor
    _reactor.callLater(0, _late)
except Exception:  # pragma: no cover
    pass
