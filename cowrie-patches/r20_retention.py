"""lab r20 (blind audit #22): log retention = ordinary policy, not a cutoff at the story.

Checked against a stock Debian 12 box with this config:
* journald: journald.conf all defaults (Storage=auto, SystemMaxUse = 10% of / capped at 4G); 100M in use, so nothing
  was ever vacuumed. The journal begins at the 10-26 boot because that was the first boot after /var/log/journal was
  created (Storage=auto stays volatile until the next boot/flush; the box ran from 05-19 to 10-26). The mkdir now sits
  inside mark's 09-15 11:45-12:01 session (it was 14:23, after he logged out) and is in his ~/.bash_history.
* wtmp (monthly, minsize 1M, rotate 1): only the 10-01 rotation had >= 1M, so wtmp = since 10-01 and wtmp.1 = the
  months before is right. btmp (monthly, rotate 1): btmp.1 = November, btmp = December. Both unchanged.
* dpkg.log / apt history.log / term.log (monthly, rotate 12, notifempty): March and June 2026 had no package activity,
  so their files were missing and the 12 files reached back to Oct 2025. Bookworm point releases 12.14 (Sat 03-14) and
  12.15 (Sat 06-27) now show up in the next morning's unattended-upgrade run: base-files 12.4+deb12u13 -> u14 -> u15
  (= /etc/debian_version 12.15), tzdata 2025c -> 2026a -> 2026b, distro-info-data 0.58+deb12u4 -> u5 (all three
  were at their final versions with image-dated info files and no log line). The 12 files now cover Dec 2025 - Nov 2026.
* unattended-upgrades.log / -dpkg.log (monthly, rotate 6, notifempty): a daily run never leaves the log empty, so there
  are 6 rotated files (Jun - Nov), not 2.
r17_history (2 ticks after start) derives the info/*.list and file times from the dpkg logs, so this runs at reactor
start, before it."""
from __future__ import annotations

import calendar
import gzip
import random
import re
import time

commands: dict = {}

_FMT = "%Y-%m-%d %H:%M:%S"
JOURNAL_MKDIR = calendar.timegm((2026, 9, 15, 11, 53, 26)) + 0.418112
MKDIR_LINE = "sudo mkdir -p /var/log/journal"
_WG_LINE = "sudo chmod 600 /etc/wireguard/wg0.conf"

# (run day, [(pkg, old, new)])  -- point releases 12.14 / 12.15, picked up by the next morning's run
_POINT = [
    ((2026, 3, 15), [("base-files:amd64", "12.4+deb12u13", "12.4+deb12u14"),
                     ("distro-info-data:all", "0.58+deb12u4", "0.58+deb12u5"),
                     ("tzdata:all", "2025c-0+deb12u1", "2026a-0+deb12u1")]),
    ((2026, 6, 28), [("base-files:amd64", "12.4+deb12u14", "12.4+deb12u15"),
                     ("tzdata:all", "2026a-0+deb12u1", "2026b-0+deb12u1")]),
]
_ORIGINS = ("origin=Debian,codename=bookworm,label=Debian, origin=Debian,codename=bookworm,label=Debian-Security, "
            "origin=Debian,codename=bookworm-security,label=Debian-Security")


def _host():
    try:
        from cowrie.core.config import CowrieConfig
        return CowrieConfig.get("honeypot", "hostname", fallback="bkp-node-04")
    except Exception:
        return "bkp-node-04"


def _gm(t, f=_FMT):
    return time.strftime(f, time.gmtime(t))


def _ms(t):
    return _gm(t) + "," + str(int((t % 1) * 1000)).zfill(3)


def _day(y, m, d):
    return calendar.timegm((y, m, d, 0, 0, 0)) // 86400


def uu_run(day):
    """= persona.uu_run / sysextra's apt-daily-upgrade.timer + .service."""
    h = _host()
    t = day * 86400 + 6 * 3600
    f = t + random.Random(f"{h}:apt-daily-upgrade.timer:{t}").uniform(0, 3600)
    f += random.Random(f"{h}:apt-daily-upgrade.timer:ms:{t}").uniform(0.001, 0.09)
    run = 23 * random.Random(f"{h}:run:apt-daily-upgrade.service:{int(f)}").uniform(0.6, 1.5)
    return f, f + run


def _logrotate_t(day):
    t = day * 86400
    return t + random.Random(f"{_host()}:logrotate.timer:{t}").uniform(0, 3600) + 1.2


def _rot_after(t):
    """logrotate time of the monthly rotation that closes a file whose last entry is at t."""
    y, mo = time.gmtime(t)[:2]
    mo += 1
    if mo > 12:
        y, mo = y + 1, 1
    return _logrotate_t(_day(y, mo, 1))


# ------------------------------------------------------------------ text of a run in the persona formats
def _hist_entry(a, b, pk):
    up = ", ".join(f"{p} ({o}, {v})" for p, o, v in pk)
    return (f"\nStart-Date: {_gm(a, '%Y-%m-%d  %H:%M:%S')}\nCommandline: /usr/bin/unattended-upgrade\n"
            f"Upgrade: {up}\nEnd-Date: {_gm(b, '%Y-%m-%d  %H:%M:%S')}\n")


def _deb(p, v):
    name, arch = p.split(":")
    return f".../{name}_{v.replace(':', '%3a')}_{arch}.deb"


def _term_entry(a, b, pk, tz="Etc/UTC"):
    s = f"\nLog started: {_gm(a, '%Y-%m-%d  %H:%M:%S')}\n"
    for p, o, v in pk:
        s += f"Preparing to unpack {_deb(p, v)} ...\nUnpacking {p} ({v}) over ({o}) ...\n"
    n = len(pk)
    for i, (p, o, v) in enumerate(pk):
        s += f"Setting up {p} ({v}) ...\n"
        if p.startswith("base-files:"):
            s += "Installing new version of config file /etc/debian_version ...\n"
        if p.startswith("tzdata:"):
            t = a + 0.6 + max(2.0, b - a - 1) * (0.6 + 0.38 * (i + 1) / n)
            lt = _gm(t, "%a %b %e %H:%M:%S UTC %Y").replace("  ", " ")
            s += (f"\nCurrent default time zone: '{tz}'\nLocal time is now:      {lt}.\n"
                  f"Universal Time is now:  {lt}.\nRun 'dpkg-reconfigure tzdata' if you wish to change it.\n\n")
    return s + f"Log ended: {_gm(b, '%Y-%m-%d  %H:%M:%S')}\n"


def _dpkg_entry(a, b, pk):
    out = []
    n = len(pk)
    span = max(2.0, b - a - 1)
    out.append((a + 0.6, "startup archives unpack"))
    for i, (p, o, v) in enumerate(pk):
        t = a + 0.6 + span * 0.55 * (i + 1) / n
        out += [(t, f"upgrade {p} {o} {v}"), (t, f"status half-configured {p} {o}"), (t, f"status unpacked {p} {o}"),
                (t, f"status half-installed {p} {o}"), (t, f"status unpacked {p} {v}")]
    out.append((a + 0.6 + span * 0.6, "startup packages configure"))
    for i, (p, o, v) in enumerate(pk):
        t = a + 0.6 + span * (0.6 + 0.38 * (i + 1) / n)
        out += [(t, f"configure {p} {v} <none>"), (t, f"status unpacked {p} {v}")]
        if p.startswith("base-files:"):
            out.append((t, "conffile /etc/debian_version install"))
        out += [(t, f"status half-configured {p} {v}"), (t, f"status installed {p} {v}")]
    return "".join(f"{_gm(x)} {line}\n" for x, line in out)


# ------------------------------------------------------------------ fs helpers
def _rp():
    from cowrie.commands import r12_packages as RP
    return RP


def _read(RP, node, path):
    if isinstance(node[7], (bytes, bytearray)) and node[7]:
        return bytes(node[7])
    if len(node) > 9 and node[9]:
        try:
            with open(node[9], "rb") as f:
                return f.read()
        except OSError:
            pass
    try:
        return RP._realfile_bytes(path) or b""
    except Exception:
        return b""


def _text(RP, node, path):
    data = _read(RP, node, path)
    if path.endswith(".gz"):
        try:
            data = gzip.decompress(data)
        except Exception:
            return None
    return data.decode("utf-8", "replace")


def _gzip(body: bytes, mtime: int) -> bytes:
    return gzip.compress(body, compresslevel=9, mtime=int(mtime))


def _pin(node, data: bytes, tag: str):
    import os
    from cowrie.shell import fs as F
    d = os.path.abspath(os.path.join("var", "lib", "cowrie", "r12"))
    os.makedirs(d, exist_ok=True)
    real = os.path.join(d, tag)
    with open(real + ".tmp", "wb") as f:
        f.write(data)
    os.replace(real + ".tmp", real)
    while len(node) < 10:
        node.append(None)
    node[F.A_REALFILE] = real
    node[F.A_CONTENTS] = None
    node[F.A_SIZE] = len(data)


def _family(RP, tree, d, base):
    """[(n, node)] of base.N(.gz) rotated files, n ascending."""
    from cowrie.shell import fs as F
    dn = RP._walk(tree, d)
    out = []
    for c in (dn[F.A_CONTENTS] if dn else []):
        m = re.fullmatch(re.escape(base) + r"\.(\d+)(\.gz)?", c[F.A_NAME])
        if m:
            out.append((int(m.group(1)), c))
    return dn, sorted(out, key=lambda x: x[0])


def _add_chunks(RP, tree, d, base, new, keep, delay=False, mode=0o100644, gid=0):
    """Insert extra monthly chunks. new = [(last_entry_t, text)] for months with no rotated file yet; renumbers the
    rotated files like logrotate would have and drops what falls past `keep`."""
    from cowrie.shell import fs as F
    dn, fam = _family(RP, tree, d, base)
    if dn is None or not new:
        return
    chunks = []  # (rotation key t, kind, payload)
    raw_of = {}
    for n, node in fam:
        name = node[F.A_NAME]
        raw_of[id(node)] = _read(RP, node, f"{d}/{name}")
        # the month a file holds = its newest entry (node times are recomputed per name by r16_times)
        txt = _text(RP, node, f"{d}/{name}") or ""
        ds = re.findall(r"(\d{4}-\d\d-\d\d) {1,2}(\d\d:\d\d:\d\d)", txt)
        mt = max(calendar.timegm(time.strptime(a + " " + b, _FMT)) for a, b in ds) if ds else float(node[F.A_CTIME] or 0)
        chunks.append((_rot_after(mt), "old", node))
    have = {time.gmtime(k)[:2] for k, _x, _y in chunks}
    for last, txt in new:
        k = _rot_after(last)
        if time.gmtime(k)[:2] in have:
            continue  # month already has a file: leave it alone
        chunks.append((k, "new", (last, txt)))
    chunks.sort(key=lambda x: -x[0])
    keepn = chunks[:keep]
    drop = [c[2] for c in chunks[keep:] if c[1] == "old"]
    dn[F.A_CONTENTS][:] = [c for c in dn[F.A_CONTENTS] if not any(c is x for x in drop)]
    # rename old nodes to temp names first so new numbers never collide
    for i, (k, kind, obj) in enumerate(keepn, 1):
        if kind == "old":
            obj[F.A_NAME] = f".r20tmp{i}"
    for i, (k, kind, obj) in enumerate(keepn, 1):
        gz = not (delay and i == 1)
        name = f"{base}.{i}" + (".gz" if gz else "")
        if kind == "old":
            # a honeyfs file is read by its path: keep the bytes with the node when it moves to a new number
            _pin(obj, raw_of.get(id(obj), b""), f"r20-{base}.{i}")
            obj[F.A_NAME] = name
            continue
        last, txt = obj
        body = txt.encode()
        raw = _gzip(body, last) if gz else body
        path = f"{d}/{name}"
        RP._override_file(tree, path, raw, f"r20-{base}.{i}")
        node = RP._walk(tree, path)
        node[F.A_MODE] = mode
        node[F.A_UID] = 0
        node[F.A_GID] = gid
        node[F.A_CTIME] = float(int(last) if not gz else int(k) + 1)


# ------------------------------------------------------------------ the pieces
def _fix_journal_story(RP, tree):
    from cowrie.shell import fs as F
    try:
        from cowrie.commands import r16_times as T
        T.JOURNAL_MKDIR = JOURNAL_MKDIR
    except Exception:
        pass
    try:
        from cowrie.commands import r14_histgrow as HG
    except Exception:
        HG = None
    path = "/home/mark/.bash_history"
    n = RP._walk(tree, path)
    if n is None:
        return
    txt = _text(RP, n, path) or ""
    lines = txt.splitlines()
    if MKDIR_LINE in lines or _WG_LINE not in lines:
        return
    i = lines.index(_WG_LINE) + 1
    lines.insert(i, MKDIR_LINE)
    t, mode, uid, gid = n[F.A_CTIME], n[F.A_MODE], n[F.A_UID], n[F.A_GID]
    data = ("\n".join(lines) + "\n").encode()
    n[F.A_CONTENTS] = data
    n[F.A_SIZE] = len(data)
    if len(n) > 9:
        n[F.A_REALFILE] = None
    n[F.A_CTIME], n[F.A_MODE], n[F.A_UID], n[F.A_GID] = t, mode, uid, gid
    if HG is not None and getattr(HG, "_SETUP_END", None) == _WG_LINE:
        HG._SETUP_END = MKDIR_LINE


def _history_runs(RP, tree):
    """{floor(start): [pkg names]} of unattended-upgrade runs in apt/history.log*."""
    from cowrie.shell import fs as F
    runs = {}
    dn = RP._walk(tree, "/var/log/apt")
    for c in (dn[F.A_CONTENTS] if dn else []):
        if not re.fullmatch(r"history\.log(\.\d+(\.gz)?)?", c[F.A_NAME]):
            continue
        txt = _text(RP, c, "/var/log/apt/" + c[F.A_NAME]) or ""
        for blk in txt.split("\nStart-Date: ")[1:]:
            if "Commandline: /usr/bin/unattended-upgrade" not in blk:
                continue
            st = calendar.timegm(time.strptime(blk[:20], "%Y-%m-%d  %H:%M:%S"))
            m = re.search(r"^Upgrade: (.*)$", blk, re.M)
            names = re.findall(r"(?:^|, )([a-z0-9][a-z0-9.+-]*):[a-z0-9]+ \(", m.group(1)) if m else []
            runs[st] = names
    return runs


def _term_blocks(RP, tree):
    """{floor(start): text} of term.log* blocks."""
    from cowrie.shell import fs as F
    out = {}
    dn = RP._walk(tree, "/var/log/apt")
    for c in (dn[F.A_CONTENTS] if dn else []):
        if not re.fullmatch(r"term\.log(\.\d+(\.gz)?)?", c[F.A_NAME]):
            continue
        txt = _text(RP, c, "/var/log/apt/" + c[F.A_NAME]) or ""
        for blk in txt.split("\nLog started: ")[1:]:
            st = calendar.timegm(time.strptime(blk[:20], "%Y-%m-%d  %H:%M:%S"))
            out[st] = "\nLog started: " + blk
    return out


def _tz(RP, tree):
    n = RP._walk(tree, "/etc/timezone")
    try:
        z = (_text(RP, n, "/etc/timezone") or "").strip() if n is not None else ""
    except Exception:
        z = ""
    return z or "Etc/UTC"


def _install_pkglogs(RP, tree):
    tz = _tz(RP, tree)
    runs = []
    for (y, m, d), pk in _POINT:
        f, e = uu_run(_day(y, m, d))
        runs.append((f + 2.4, e - 1.1, sorted(pk)))
    hist = [(b, _hist_entry(a, b, pk)) for a, b, pk in runs]
    term = [(b, _term_entry(a, b, pk, tz)) for a, b, pk in runs]
    dpkg = [(a + 0.6 + max(2.0, b - a - 1) * 0.98 + 0.01, _dpkg_entry(a, b, pk)) for a, b, pk in runs]
    _add_chunks(RP, tree, "/var/log", "dpkg.log", dpkg, 12, delay=True)
    _add_chunks(RP, tree, "/var/log/apt", "history.log", hist, 12)
    _add_chunks(RP, tree, "/var/log/apt", "term.log", term, 12, mode=0o100640, gid=4)


def _fix_debian_version(RP, tree):
    from cowrie.shell import fs as F
    n = RP._walk(tree, "/etc/debian_version")
    if n is not None:
        n[F.A_CTIME] = float(calendar.timegm((2026, 6, 25, 19, 42, 11)))


def _install_uu(RP, tree):
    """unattended-upgrades.log / -dpkg.log keep 6 months like their logrotate config says."""
    from cowrie.shell import fs as F
    d = "/var/log/unattended-upgrades"
    hr = _history_runs(RP, tree)
    tb = _term_blocks(RP, tree)
    _dn, fam = _family(RP, tree, d, "unattended-upgrades.log")
    if not fam:
        return
    # oldest day the rotated files hold now
    oldest = None
    for _n, node in fam:
        txt = _text(RP, node, f"{d}/{node[F.A_NAME]}") or ""
        m = re.match(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)", txt)
        if m:
            t = calendar.timegm(time.strptime(m.group(1), _FMT))
            oldest = t if oldest is None else min(oldest, t)
    if oldest is None or len(fam) >= 6:
        return
    y, mo = time.gmtime(oldest)[:2]
    months = []
    for _i in range(6 - len(fam)):
        mo -= 1
        if mo < 1:
            y, mo = y - 1, 12
        months.append((y, mo))
    first = _day(*months[-1], 1)
    last = oldest // 86400
    by_month: dict = {}
    dpkg_month: dict = {}
    for day in range(first, last):
        a, b = uu_run(day)
        key = time.gmtime(day * 86400)[:2]
        lines = (f"{_ms(a + 1.9)} INFO Starting unattended upgrades script\n"
                 f"{_ms(a + 1.9)} INFO Allowed origins are: {_ORIGINS}\n"
                 f"{_ms(a + 1.9)} INFO Initial blacklist: linux-\n{_ms(a + 1.9)} INFO Initial whitelist (not strict): \n")
        st = int(a + 2.4)
        names = hr.get(st)
        if names:
            r0, r1 = a + 2.4, b - 1.1
            lines += (f"{_ms(r0 - 0.3)} INFO Packages that will be upgraded: {' '.join(names)}\n"
                      f"{_ms(r0 - 0.2)} INFO Writing dpkg log to /var/log/unattended-upgrades/unattended-upgrades-dpkg.log\n"
                      f"{_ms(r1 + 0.4)} INFO All upgrades installed\n")
            last_t = r1 + 0.4
            if st in tb:
                dpkg_month.setdefault(key, []).append((r1, tb[st]))
        else:
            lines += f"{_ms(a + 2.6)} INFO No packages found that can be upgraded unattended and no pending auto-removals\n"
            last_t = a + 2.6
        by_month.setdefault(key, []).append((last_t, lines))
    new = [(max(t for t, _x in v), "".join(x for _t, x in v)) for _k, v in sorted(by_month.items())]
    _add_chunks(RP, tree, d, "unattended-upgrades.log", new, 6)
    newd = [(max(t for t, _x in v), "".join(x for _t, x in v)) for _k, v in sorted(dpkg_month.items())]
    _add_chunks(RP, tree, d, "unattended-upgrades-dpkg.log", newd, 6)


def _fix_uu_dpkg(RP, tree):
    """the -dpkg.log is dpkg's own output = term.log's text: same package names (r19_pids fixed term.log)."""
    from cowrie.shell import fs as F
    try:
        from cowrie.commands import r19_pids as P
    except Exception:
        return
    st = RP._walk(tree, "/var/lib/dpkg/status")
    masame = set()
    for blk in ((_text(RP, st, "/var/lib/dpkg/status") or "") if st is not None else "").split("\n\n"):
        m = re.search(r"^Package: (\S+)", blk, re.M)
        if m and re.search(r"^Multi-Arch: same$", blk, re.M):
            masame.add(m.group(1))
    d = "/var/log/unattended-upgrades"
    dn = RP._walk(tree, d)
    for c in list(dn[F.A_CONTENTS] if dn else []):
        name = c[F.A_NAME]
        if not re.fullmatch(r"unattended-upgrades-dpkg\.log(\.\d+(\.gz)?)?", name):
            continue
        path = f"{d}/{name}"
        data = _read(RP, c, path)
        if not data:
            continue
        gz = name.endswith(".gz")
        try:
            txt = (gzip.decompress(data) if gz else data).decode("utf-8", "replace")
        except Exception:
            continue
        new = P._fix_term(txt, masame)
        if new == txt:
            continue
        raw = new.encode()
        if gz:
            raw = _gzip(raw, int.from_bytes(data[4:8], "little"))
        t, mode, gid = c[F.A_CTIME], c[F.A_MODE], c[F.A_GID]
        RP._override_file(tree, path, raw, "r20-" + name)
        c[F.A_CTIME], c[F.A_MODE], c[F.A_GID] = t, mode, gid


_done = []


def _running():
    if _done:
        return
    _done.append(1)
    try:
        RP = _rp()
        tree = RP._tree()
    except Exception:
        return
    for fn in (_fix_journal_story, _install_pkglogs, _fix_debian_version, _install_uu, _fix_uu_dpkg):
        try:
            fn(RP, tree)
        except Exception:
            try:
                from twisted.python import log
                import traceback
                log.msg(f"r20_retention {fn.__name__}: " + traceback.format_exc().replace("\n", " | "))
            except Exception:
                pass


try:
    from cowrie.commands import r16_times as _T
    _T.JOURNAL_MKDIR = JOURNAL_MKDIR
except Exception:  # pragma: no cover
    pass
try:
    from twisted.internet import reactor as _reactor
    _reactor.callWhenRunning(_running)
except Exception:  # pragma: no cover
    pass
