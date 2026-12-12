"""r17 (blind audit #19 items 1, 5, 6, 8; 2026-12-11): one boot history, package dates that match the install
records, irregular borg clients.

1. Per-boot startup timing. Every journal boot used to say "Startup finished in 2.416s (kernel) + 10.512s
   (userspace) = 12.928s" with the same offsets for every boot line. Now each boot has its own deterministic kernel
   (incl. the initramfs-tools initrd, ends where systemd starts) and userspace time; the boot's kernel lines, unit
   starts, sshd/cron/logind lines, timesyncd's first sync and "Startup finished" move on that boot's own timeline,
   and so do cloud-init's "Up X seconds" and rsyncd's start line in rsyncd.log. The running boot keeps r15's
   timeline (3.071 s + 9.857 s = 12.928 s), which is what systemd-analyze, ps and systemctl already report.
6. One boot list everywhere: cloud-init.log / cloud-init-output.log get one block per boot that wtmp(.1) records
   (first boot 2025-03-17, 2025-03-18, 2025-08-12, 2026-01-20, 2026-05-19, 2026-10-26, 2026-10-21 x2), anchored on
   the wtmp boot time with that boot's timing. The journal only has 10-26 onward: /var/log/journal was created on
   2026-09-15 (r16), so journald was volatile (/run) until the next boot = 10-26 (Storage=auto). Kernel per boot:
   6.1.0-32 until the 11-04 `apt upgrade` (dpkg/history logs), 6.1.0-46 since.
5. Package files vs install records: every installed package's install time = its last logged dpkg install/upgrade
   of the installed version, else its .list time (image build 2025-03-15 or mark's install). Files under /usr newer
   than that install (impossible: dpkg keeps the .deb mtime) get the version's build date just before it; the
   package's info files and the directories its files were unpacked into carry the install time, and files of
   upgraded packages get that upgrade as change/birth time (dpkg renames the new file in).
8. Borg clients: a client misses a night now and then (patch reboot / its cron skipped / network), sometimes pushes
   late; offsite-sync's duration follows the bytes it uploads (S3 throughput varies). Journal sessions, repo segments
   and offsite all read sysextra.borg_night/offsite_run, so they stay consistent. The out-of-scope folder gets a
   realistic (old) time instead of 2026-10-21 00:00:00.
Installed as src/cowrie/commands/r17_history.py, in command_modules right after r16_times.
"""
from __future__ import annotations

import bisect
import calendar
import gzip
import hashlib
import posixpath
import random
import re
import time

from cowrie.shell import fs as F

commands: dict = {}
HOST = "bkp-node-04"
DAY = 86400
K0, T0 = 3.071, 12.928          # r15 timeline of the running boot: kernel(+initrd) / Startup finished
U0 = T0 - K0


def _ts(s: str) -> int:
    return calendar.timegm(time.strptime(s, "%Y-%m-%d %H:%M:%S"))


def _h(s: str) -> int:
    return int.from_bytes(hashlib.sha256(s.encode()).digest()[:8], "big")


def _log(msg: str) -> None:
    try:
        from twisted.python import log
        log.msg("r17_history: " + msg)
    except Exception:
        pass


def _sx():
    from cowrie.commands import sysextra
    return sysextra


def _r16():
    from cowrie.commands import r16_times
    return r16_times


def _b0() -> float:
    return float(_r16()._b0())


# =============================================================================== 1. per-boot timing
def bparams(bs: float):
    """(kernel incl. initrd, userspace) seconds of the boot that started at bs."""
    if abs(bs - _b0()) < 1.0:
        return K0, U0
    r = random.Random(f"{HOST}:boottime:{int(bs)}")
    k = round(r.uniform(2.93, 3.24), 3)
    u = r.uniform(9.45, 11.9)
    if abs(bs - _r16().EARLY_BOOTS[0][0]) < 5:
        u += r.uniform(2.1, 2.6)  # first boot: cloud-init generates host keys, adds the user, resizes
    elif r.random() < 0.2:
        u += r.uniform(0.6, 1.7)  # slow storage attach / fsck of /srv/backup
    return k, round(u, 3)


def bmap(bs: float, o: float) -> float:
    """Offset o (seconds after boot on the r15 reference timeline) -> offset in the boot that started at bs."""
    k, u = bparams(bs)
    if o <= K0:
        return o * k / K0
    if o <= T0:
        return k + (o - K0) * u / U0
    return k + u + (o - T0)


def startup_line(bs: float) -> str:
    k, u = bparams(bs)
    tot = round(k + u, 3)
    return f"Startup finished in {k:.3f}s (kernel) + {tot - k:.3f}s (userspace) = {tot:.3f}s."


_AUDIT = re.compile(r"audit\((\d+\.\d+):")


def _remap_raw(H):
    boots = list(H.boots)
    starts = [b for b, _e in boots]
    cur = len(boots) - 1
    new = []
    for e in H.raw:
        t = e[0]
        bi = max(0, bisect.bisect_right(starts, t) - 1)
        b = starts[bi]
        dt = t - b
        if 0 <= dt < 16.5 and isinstance(e[3], str):
            ident, msg = e[1], e[3]
            if ident == "systemd" and msg.startswith("Startup finished in") and "(kernel)" in msg:
                k, u = bparams(b)
                nt = b + k + u + 0.0004 if bi != cur else t
                new.append((nt, ident, e[2], startup_line(b)) + tuple(e[4:]))
                continue
            if bi != cur:
                nt = b + bmap(b, dt)
                if ident == "kernel" and "audit(" in msg:
                    msg = _AUDIT.sub(lambda m: f"audit({nt - 0.02:.3f}:", msg)
                elif ident == "systemd-timesyncd" and msg.startswith("Initial clock synchronization to "):
                    msg = "Initial clock synchronization to " + time.strftime("%a %Y-%m-%d %H:%M:%S", time.gmtime(nt)) + " UTC."
                new.append((nt, ident, e[2], msg) + tuple(e[4:]))
                continue
        new.append(e)
    H.raw[:] = new


def _install_journal():
    from cowrie.commands import r15_sysstate as R15
    o = R15._fix_raw
    if getattr(o, "_r17", False):
        return

    def _fix_raw(H):
        o(H)
        try:
            _remap_raw(H)
        except Exception as ex:
            _log(f"remap: {ex!r}")
    _fix_raw._r17 = True
    R15._fix_raw = _fix_raw


def all_boots():
    """Every boot of the box, oldest first: wtmp.1's five + the journal's three."""
    out = [bs for bs, _be in _r16().EARLY_BOOTS]
    try:
        out += [bs for bs, _be in _sx().boots(_b0())]
    except Exception:
        b0 = _b0()
        out += [b0 - 9 * DAY + 118, b0 - 492, b0]
    return sorted(set(out))


def _install_rsyncd():
    """rsyncd starts with each boot when rsync.service starts (r15 offset 9.268 + 0.021)."""
    sx = _sx()
    if getattr(sx.rsyncd_log, "_r17", False):
        return
    orig = sx.rsyncd_log
    fmt = lambda t: time.strftime("%Y/%m/%d %H:%M:%S", time.gmtime(t))  # noqa: E731

    def rsyncd_log(proto, now=None):
        data, mt = orig(proto, now)
        try:
            txt = data.decode("utf-8", "replace")
            for bs in all_boots()[1:]:
                old, new = fmt(bs + 9.289), fmt(bs + bmap(bs, 9.268) + 0.021)
                if old != new and old in txt:
                    txt = re.sub(re.escape(old) + r"( \[\d+\] rsyncd version)", new + r"\1", txt)
            data = txt.encode()
        except Exception as ex:
            _log(f"rsyncd: {ex!r}")
        return data, mt

    rsyncd_log.__dict__.update(getattr(orig, "__dict__", {}))  # keep r15/r16 guards: their re-install must not re-wrap
    rsyncd_log._r17 = True
    sx.rsyncd_log = rsyncd_log


# =============================================================================== 6. cloud-init: one block per boot
def _rp():
    from cowrie.commands import r12_packages as RP
    return RP


def _read(path: str) -> bytes:
    """What a session reads for path right now (embedded bytes, the realfile it points to, or honeyfs)."""
    RP = _rp()
    n = RP._walk(RP._tree(), path)
    if n is not None:
        if isinstance(n[F.A_CONTENTS], bytes) and n[F.A_CONTENTS]:
            return bytes(n[F.A_CONTENTS])
        if len(n) > F.A_REALFILE and n[F.A_REALFILE]:
            try:
                with open(n[F.A_REALFILE], "rb") as f:
                    return f.read()
            except OSError:
                pass
    return RP._realfile_bytes(path)


_CI_TS = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),(\d{3}) - ")
_CI_AT = re.compile(r"at (\w{3}, \d\d \w{3} \d{4} \d\d:\d\d:\d\d) \+0000\.( Datasource DataSourceOracle\. )? Up ([\d.]+) seconds")


def _ci_ts(t):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(t)) + ",%03d" % int((t % 1) * 1000)


def _ci_up(t):
    return time.strftime("%a, %d %b %Y %H:%M:%S +0000", time.gmtime(t))


def _blocks(lines, key="running 'init-local'"):
    out, cur = [], None
    for ln in lines:
        if key in ln:
            cur = []
            out.append(cur)
        if cur is not None:
            cur.append(ln)
    return out


def _retime_block(block, b_old, b_new, stamped: bool):
    jr = random.Random(f"{HOST}:ci:{int(b_new)}")
    jit: dict = {}

    def nt(o):
        o = round(o, 2)
        if o not in jit:
            jit[o] = jr.uniform(0.0004, 0.0093)
        return b_new + bmap(b_new, o) + jit[o]

    out = []
    for ln in block:
        o = None
        if stamped:
            m = _CI_TS.match(ln)
            if m:
                o = _ts(m.group(1)) + int(m.group(2)) / 1000.0 - b_old
                ln = _ci_ts(nt(o)) + ln[m.end() - 3:]
        m = _CI_AT.search(ln)
        if m:
            o2 = float(m.group(3))
            t2 = nt(o2)
            ln = ln[:m.start()] + f"at {_ci_up(t2)[:-6]} +0000.{m.group(2) or ''} Up {t2 - b_new:.2f} seconds" + ln[m.end():]
            if stamped and o is not None and abs(o - o2) < 0.002:
                ln = _ci_ts(t2) + ln[23:]
        out.append(ln)
    return out


def _ci_text(path: str, stamped: bool) -> bytes | None:
    RP = _rp()
    txt = RP._realfile_bytes(path).decode("utf-8", "replace")  # the build's original (honeyfs)
    lines = txt.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]
    bl = _blocks(lines)
    if len(bl) < 2:
        return None
    m = _CI_AT.search(bl[0][0])
    if not m:
        return None

    def b_of(block):
        mm = _CI_AT.search(block[0])
        return calendar.timegm(time.strptime(mm.group(1), "%a, %d %b %Y %H:%M:%S")) - float(mm.group(3))

    first, later = bl[0], bl[1]
    bf, bl1 = b_of(first), b_of(later)
    # the build wrote whole-second boots with an un-jittered 5.97 s: snap to the whole second it used
    if stamped:
        bf = round(_ts(_CI_TS.match(first[0]).group(1)) + int(_CI_TS.match(first[0]).group(2)) / 1000 - 5.97)
        bl1 = round(_ts(_CI_TS.match(later[0]).group(1)) + int(_CI_TS.match(later[0]).group(2)) / 1000 - 5.97)
    else:
        bf, bl1 = round(bf), round(bl1)
    out = []
    for k, bs in enumerate(all_boots()):
        out += _retime_block(first if k == 0 else later, bf if k == 0 else bl1, bs, stamped)
    return ("\n".join(out) + "\n").encode()


def _install_cloudinit():
    RP = _rp()
    tree = RP._tree()
    for path, stamped, tag in (("/var/log/cloud-init.log", True, "r17-cloud-init.log"),
                               ("/var/log/cloud-init-output.log", False, "r17-cloud-init-output.log")):
        try:
            data = _ci_text(path, stamped)
            if not data:
                continue
            n = RP._walk(tree, path)
            if n is None:
                continue
            t = n[F.A_CTIME]
            RP._override_file(tree, path, data, tag)
            n[F.A_CTIME] = t
        except Exception as ex:
            _log(f"cloud-init {path}: {ex!r}")


# =============================================================================== 8. borg clients / offsite / folder
def _install_borg():
    sx = _sx()
    if getattr(sx.borg_night, "_r17", False):
        return
    o_night, o_off = sx.borg_night, sx.offsite_run
    # per-client miss / late rates (all four are servers: no weekend pattern)
    PROF = {"sql01": (0.016, 0.022), "www01": (0.021, 0.018), "nas01": (0.034, 0.045), "smtp01": (0.024, 0.02)}

    def borg_night(host, day):
        out = []
        for row in o_night(host, day):
            name = row[0]
            miss, late = PROF.get(name, (0.02, 0.02))
            x = (_h(f"{host}:r17borg:{name}:{day}") % 100000) / 100000.0
            if x < miss:
                continue
            if x < miss + late:
                r = random.Random(f"{host}:r17late:{name}:{day}")
                row = (row[0], row[1], row[2] + r.uniform(2400, 9000)) + tuple(row[3:])
            out.append(row)
        return out

    def offsite_run(host, day, nightly=None):
        t, d, nb = o_off(host, day, nightly)
        try:
            if t < sx.OFFSITE_BROKEN and nb:
                r = random.Random(f"{host}:r17off:{day}")
                rate = r.uniform(1.4e6, 6.5e6) if r.random() < 0.85 else r.uniform(0.5e6, 1.3e6)
                d = min(3300.0, max(160.0, 45 + r.uniform(5, 40) + nb / rate))
        except Exception:
            pass
        return t, d, nb

    borg_night._r17 = True
    sx.borg_night = borg_night
    sx.offsite_run = offsite_run
    try:
        sx._H_CACHE.clear()
    except Exception:
        pass


LF_T = _ts("2025-04-09 15:12:38") + 0.418     # the old folder, from before the hand-off author's time


def _install_folder():
    RP = _rp()
    tree = RP._tree()
    d = RP._walk(tree, "/opt/.cache/.hi")
    if d is None or d[F.A_TYPE] != F.T_DIR:
        return
    if abs(float(d[F.A_CTIME] or 0) - 1793750400.0) > 2:  # only the visitorlog's placeholder date
        return
    for i, c in enumerate(d[F.A_CONTENTS] or []):
        c[F.A_CTIME] = LF_T - 0.371 - i * 0.002
    d[F.A_CTIME] = LF_T
    p = RP._walk(tree, "/usr/local/share")
    if p is not None and float(p[F.A_CTIME] or 0) < LF_T:
        p[F.A_CTIME] = LF_T - 0.0007


# =============================================================================== 5. package dates vs install records
_PKG: dict = {"own": {}, "t": {}, "dirs": {}}
_DPKG_RX = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (install|upgrade) (\S+?)(?::\w+)? (\S+) (\S+)$")
_CLAMP_ROOTS = ("/usr/", "/lib/", "/lib64/", "/bin/", "/sbin/")


def _parse_status(txt: str) -> dict:
    out = {}
    for blk in re.split(r"\n\n+", txt):
        m = re.search(r"^Package: (\S+)", blk, re.M)
        v = re.search(r"^Version: (\S+)", blk, re.M)
        s = re.search(r"^Status: (.+)$", blk, re.M)
        a = re.search(r"^Architecture: (\S+)", blk, re.M)
        if m and v and s and s.group(1).endswith(" installed"):
            out[m.group(1)] = (v.group(1), a.group(1) if a else "amd64")
    return out


def _dpkg_events() -> dict:
    RP = _rp()
    ev: dict = {}
    logd = RP._walk(RP._tree(), "/var/log")
    names = [c[F.A_NAME] for c in (logd[F.A_CONTENTS] if logd else []) if re.fullmatch(r"dpkg\.log(\.\d+(\.gz)?)?", c[F.A_NAME])]
    for nm in names:
        b = _read("/var/log/" + nm)
        if nm.endswith(".gz"):
            try:
                b = gzip.decompress(b)
            except Exception:
                continue
        for ln in b.decode("utf-8", "replace").splitlines():
            m = _DPKG_RX.match(ln)
            if m:
                ev.setdefault(m.group(3), []).append((_ts(m.group(1)), m.group(5), m.group(2)))
    return ev


def _canon(p: str) -> str:
    for pre in ("/bin/", "/sbin/", "/lib/", "/lib64/"):
        if p.startswith(pre):
            return "/usr" + p
    return p


def _pkg_fix():
    RP = _rp()
    tree = RP._tree()
    st = _parse_status(_read("/var/lib/dpkg/status").decode("utf-8", "replace"))
    ev = _dpkg_events()
    info = RP._walk(tree, "/var/lib/dpkg/info")
    if info is None or not st:
        return
    infos = {c[F.A_NAME]: c for c in info[F.A_CONTENTS]}
    IMAGE_T = 1742026320.0
    own, tinst = _PKG["own"], _PKG["t"]
    nclamp = nfiles = 0
    dir_t: dict = {}
    logstart = min([t for e in ev.values() for t, _v, _k in e] or [IMAGE_T])
    ldir: dict = {}   # directories a package lists -> newest install of a package listing it
    lfirst: dict = {}  # ... -> first install of a package listing it (= when dpkg created it)
    for pkg, (ver, arch) in st.items():
        base = pkg if pkg + ".list" in infos else f"{pkg}:{arch}" if f"{pkg}:{arch}.list" in infos else None
        if base is None:
            continue
        logged = [t for t, v, _k in ev.get(pkg, []) if v == ver]
        lt = float(infos[base + ".list"][F.A_CTIME] or IMAGE_T)
        T = max(logged) if logged else lt
        tinst[pkg] = T
        Tfirst = min([t for t, _v, k in ev.get(pkg, []) if k == "install"]
                     or [IMAGE_T if (ev.get(pkg) or lt >= logstart) else lt])
        r = random.Random(f"{HOST}:r17build:{pkg}:{ver}")
        build = int(T - r.uniform(1.6, 8.5) * DAY) // 60 * 60 + r.randint(0, 59)
        prev = max([t for t, _v, _k in ev.get(pkg, []) if t < T - 60] or [0])
        if prev and build <= prev:  # a new upstream build comes after the version it replaced was out
            build = int(prev + (T - prev) * r.uniform(0.25, 0.7))
        pnodes = []
        try:
            paths = _read(f"/var/lib/dpkg/info/{base}.list").decode("utf-8", "replace").splitlines()
        except Exception:
            paths = []
        for p in paths:
            if not p.startswith("/") or p == "/.":
                continue
            cp = _canon(p)
            n = RP._walk(tree, cp)
            if n is None:
                continue
            if n[F.A_TYPE] == F.T_DIR:
                if T > ldir.get(cp, 0):
                    ldir[cp] = T
                if Tfirst < lfirst.get(cp, 1e12):
                    lfirst[cp] = Tfirst
                continue
            own.setdefault(cp, pkg)
            nfiles += 1
            pnodes.append((cp, n))
            if cp.startswith(_CLAMP_ROOTS) and float(n[F.A_CTIME] or 0) > T - 1:
                n[F.A_CTIME] = float(build)
                nclamp += 1
            par = posixpath.dirname(cp)
            if T > dir_t.get(par, 0):
                dir_t[par] = T
        # logged upgrade whose build stamp predates the previous logged version: restamp the build-dated files
        if prev and logged:
            ms = [float(n[F.A_CTIME] or 0) for cp, n in pnodes if cp.startswith(_CLAMP_ROOTS)]
            stamp = max(ms) if ms else 0
            if IMAGE_T - 120 * DAY < stamp < prev:
                for cp, n in pnodes:
                    if cp.startswith(_CLAMP_ROOTS) and abs(float(n[F.A_CTIME] or 0) - stamp) < 2:
                        n[F.A_CTIME] = float(build)
                        nclamp += 1
        # dpkg writes the package's info files at its (last) install
        for suf in ("list", "md5sums", "conffiles", "triggers", "shlibs", "symbols", "postinst", "prerm", "postrm", "preinst", "templates", "config"):
            c = infos.get(f"{base}.{suf}")
            if c is not None and T > IMAGE_T + 3600:
                c[F.A_CTIME] = T + 0.5 + (_h(f"inf:{base}.{suf}") % 900) / 1000.0
    ndir = 0
    W0, W1 = IMAGE_T - 3600, IMAGE_T + 3 * DAY   # image build + first-boot window
    # /usr/share/doc/<pkg> missing from a (partial) .list still belongs to <pkg>
    for pkg in st:
        dp = "/usr/share/doc/" + pkg
        if pkg in tinst and dp not in dir_t and dp not in ldir:
            dn = RP._walk(tree, dp)
            if dn is not None and dn[F.A_TYPE] == F.T_DIR:
                dir_t[dp] = ldir[dp] = tinst[pkg]
                lfirst[dp] = min([t for t, _v, k in ev.get(pkg, []) if k == "install"]
                                 or [IMAGE_T if (ev.get(pkg) or tinst[pkg] >= logstart) else tinst[pkg]])
    for d in sorted(set(dir_t) | set(ldir), key=lambda x: -x.count("/")):  # children before parents
        if not d.startswith(_CLAMP_ROOTS):
            continue
        n = RP._walk(tree, d)
        if n is None or n[F.A_TYPE] != F.T_DIR:
            continue
        # a dir's mtime = the last time an entry was added/renamed into it: the newest install/upgrade of a package
        # with files in it, the creation (first install) of a package's subdir, or an entry no package owns
        L = dir_t.get(d, 0)
        for c in n[F.A_CONTENTS] or []:
            cp = d.rstrip("/") + "/" + c[F.A_NAME]
            if cp in own:
                continue
            if cp in ldir:
                L = max(L, lfirst.get(cp, 0))
                continue
            ct = float(c[F.A_CTIME] or 0)
            if c[F.A_TYPE] == F.T_DIR:  # a subdir changed the parent when it was created, not when it changed
                ct = min([ct] + [float(g[F.A_CTIME] or 0) for g in (c[F.A_CONTENTS] or [])])
            L = max(L, ct)
        L = max(L, lfirst.get(d, 0))  # never before dpkg created it
        if L < W0:
            L = max(L, IMAGE_T)
        cur = float(n[F.A_CTIME] or 0)
        if W0 <= L <= W1 and W0 <= cur <= L + 60:
            continue  # set while the image was built, not after its last entry: fine as is
        if abs(cur - L) > 60:
            n[F.A_CTIME] = L + 0.2 + (_h("dir:" + d) % 700) / 1000.0
            ndir += 1
    _log(f"pkg dates: {len(st)} pkgs, {nfiles} files, {nclamp} clamped to their build before install, {ndir} dirs")


def _install_pkg_times():
    from cowrie.commands import fsview as FV
    if getattr(FV._inst, "_r17", False):
        return
    o_inst = FV._inst

    def _T(path):
        T = _PKG["t"].get(_PKG["own"].get(path, ""), None)
        return T if T is not None and T > FV.IMAGE_T + 3600 else None

    def _inst(path):
        T = _T(path)
        if T is not None:
            return int(T) + _h("inst17:" + path) % 40
        return o_inst(path)
    _inst._r17 = True
    FV._inst = _inst

    o_times = FV.times
    if getattr(o_times, "_r17", False):
        return

    def times(fsobj, path, node, now=None):
        r = o_times(fsobj, path, node, now)
        try:
            if node[F.A_TYPE] != F.T_DIR and path in _PKG["own"]:
                T = _T(path)
                if T is not None:
                    v = (int(T) + _h("inst17:" + path) % 40, _h("ns17b:" + path) % 1_000_000_000)
                    if r["b"] < v or r["c"] < v:  # the upgrade renamed the new file in: birth = change = then
                        r = dict(r)
                        r["b"] = v
                        r["c"] = (v[0], min(999_999_999, v[1] + 1_000 + _h("ns17c:" + path) % 90_000))
                        if r["a"] < r["b"]:
                            r["a"] = r["b"]
        except Exception:
            pass
        return r
    times.__dict__.update(getattr(o_times, "__dict__", {}))
    times._r17 = True
    FV.times = times


def _late_pkg():
    try:
        _pkg_fix()
        _install_pkg_times()
    except Exception:
        import traceback
        _log("pkg: " + traceback.format_exc())


# =============================================================================== install
def _install():
    for f in (_install_journal, _install_rsyncd, _install_borg):
        try:
            f()
        except Exception as ex:
            _log(f"{f.__name__}: {ex!r} (retry when running)")


def _running():
    _install()
    for f in (_install_cloudinit, _install_folder):
        try:
            f()
        except Exception:
            import traceback
            _log(f"{f.__name__}: " + traceback.format_exc())
    try:
        _sx()._H_CACHE.clear()
    except Exception:
        pass
    from twisted.internet import reactor
    reactor.callLater(0, lambda: reactor.callLater(0, _late_pkg))


_install()
try:
    from twisted.internet import reactor

    reactor.callWhenRunning(_running)
except Exception:
    pass
