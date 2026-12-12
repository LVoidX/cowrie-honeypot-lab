"""r16 (blind audit #18, 2026-12-11): timestamps and logs that look written by a machine, not by a script.
1. Sub-second digits: every stat field gets its own, integer-derived nanoseconds (no float leftovers like .762000084,
   no ms-rounded values). The coarse clock that stamps runtime writes drifts (NTP-adjusted tick), so files written
   seconds apart no longer share the same last six digits.
2. Causal births: lastlog/wtmp/btmp are created by systemd-tmpfiles at the first boot and later by logrotate's
   `create` (wtmp: 2026-10-01 rotation, minsize 1M reached; btmp: monthly), lastlog is updated in place; btmp is split
   at logrotate's real run time (not 00:00); the borg logs are born when the job that first writes them ran;
   rsyncd.log when the daemon first started; /var/log/journal was created by mark in September (persistent journal
   from the next boot = 10-26, which is why the journal starts at seq 1) and its machine-id dir at that boot's flush.
3. rsyncd.log/offsite.log: deterministic irregularity before the journal begins (missed nights, resets, timeouts,
   manual retries, extra daytime pushes, S3 upload failures, slow nights, daemon restarts at the early reboots).
4. History before 10-26: the box's earlier boots (first boot 2025-03-17, a few maintenance reboots) and ~19 months
   of admin logins live in /var/log/wtmp.1 (rotated 2026-10-01); the current wtmp begins with the clean shutdown
   before the 10-26 maintenance reboot. `last` shows the kernel each boot really ran.
7. debugfs 1.47.0: stat / ls [-l] [-d] / stat <ino>-less paths on /dev/sda1 and /dev/sdb1, consistent with stat(1).
"""
from __future__ import annotations

import calendar
import hashlib
import math
import posixpath
import random
import re
import threading
import time

from cowrie.shell import fs as F
from cowrie.shell.command import HoneyPotCommand

commands: dict = {}
HOST = "bkp-node-04"
DAY = 86400
_START = time.time()
_TLS = threading.local()


def _h(s: str) -> int:
    return int.from_bytes(hashlib.sha256(s.encode()).digest()[:8], "big")


def _ts(s: str) -> int:
    return calendar.timegm(time.strptime(s, "%Y-%m-%d %H:%M:%S"))


def _tup(t: float):
    """float epoch -> (sec, ns) with integer ns (no float leftovers past the microsecond)."""
    s = int(math.floor(t))
    us = int(round((t - s) * 1e6))
    if us >= 1_000_000:
        s, us = s + 1, us - 1_000_000
    return (s, us * 1000)


def _plus(t, ns_extra: int):
    tot = t[0] * 1_000_000_000 + t[1] + ns_extra
    return (tot // 1_000_000_000, tot % 1_000_000_000)


def _jit(key: str, lo: int, hi: int) -> int:
    return lo + _h(key) % max(1, hi - lo)


def _at(t: float, key: str, lo: int = 1_000, hi: int = 900_000):
    """(sec, ns) at t plus a per-key sub-millisecond offset: integer ns, independent per file+field."""
    return _plus(_tup(t), _jit(key, lo, hi))


# =============================================================================== the box's timeline
IMAGE = _ts("2025-03-15 08:12:00")
FIRSTBOOT = _ts("2025-03-17 09:41:00")
ADMIN = _ts("2025-03-18 13:05:00")
T_BORG = ADMIN + 3 * 3600
KOLD = "6.1.0-32-amd64"
# boots before the journal (kernel 6.1.0-32 all along: linux- is blacklisted in unattended-upgrades)
EARLY_BOOTS = [
    (FIRSTBOOT - 2.171, _ts("2025-03-18 13:40:22") + 0.611),         # cloud-init first boot -> mark tests the new fstab
    (_ts("2025-03-18 13:40:58") + 0.304, _ts("2025-08-12 19:31:40") + 0.233),  # -> evening maintenance reboot
    (_ts("2025-08-12 19:32:15") + 0.871, _ts("2026-01-20 19:05:02") + 0.418),
    (_ts("2026-01-20 19:05:39") + 0.122, _ts("2026-05-19 18:47:51") + 0.705),
    (_ts("2026-05-19 18:48:27") + 0.562, _ts("2026-10-26 03:13:21") + 0.287),  # -> OCI maintenance (ACPI, clean)
]
JOURNAL_MKDIR = _ts("2026-09-15 14:23:07") + 0.418112   # mark: mkdir /var/log/journal (persistent from the next boot)
J_SESSION = (_ts("2026-09-15 14:02:11") + 0.52, _ts("2026-09-15 14:41:37") + 0.18)
RSYNCD_FIRST = _ts("2025-03-19 14:56:41") + 0.2913     # systemctl start rsync after /etc/rsyncd.conf (14:55)
VACATIONS = [(_ts("2025-07-21 00:00:00"), _ts("2025-08-09 00:00:00")),
             (_ts("2025-12-22 00:00:00"), _ts("2026-01-03 00:00:00")),
             (_ts("2026-07-27 00:00:00"), _ts("2026-08-15 00:00:00")),
             (_ts("2026-10-01 00:00:00"), _ts("2026-10-26 00:00:00"))]


def logrotate_t(day: int) -> float:
    """= persona._logrotate_t: logrotate.timer's run on that day (daily 00:00 + AccuracySec jitter)."""
    t = day * DAY
    return t + random.Random(f"{HOST}:logrotate.timer:{t}").uniform(0, 3600) + 1.2


def month_rot(t: float) -> float:
    """The monthly rotation in force at t (the 1st's logrotate run at or before t)."""
    g = time.gmtime(t)
    r = logrotate_t(calendar.timegm((g.tm_year, g.tm_mon, 1, 0, 0, 0)) // DAY)
    if r > t:
        y, m = (g.tm_year, g.tm_mon - 1) if g.tm_mon > 1 else (g.tm_year - 1, 12)
        r = logrotate_t(calendar.timegm((y, m, 1, 0, 0, 0)) // DAY)
    return r


WTMP_ROT = logrotate_t(_ts("2026-10-01 00:00:00") // DAY)  # 2026-10-01 00:29:17: wtmp passed minsize 1M
SHUTDOWN_1026 = EARLY_BOOTS[-1][1] - 1.1                     # last early boot's shutdown record (in the new wtmp)


def _sx():
    from cowrie.commands import sysextra
    return sysextra


def _fv():
    from cowrie.commands import fsview
    return fsview


def _b0() -> float:
    try:
        from cowrie.core.config import CowrieConfig
        return float(CowrieConfig.getint("honeypot", "boot_epoch", fallback=_ts("2026-10-21 03:12:00")))
    except Exception:
        return float(_ts("2026-10-21 03:12:00"))


def _hist(now=None):
    sx = _sx()
    return sx.history(HOST, _b0(), now)


def _jboot() -> float:
    """First boot the journal knows (2026-10-26 03:13:58)."""
    try:
        return float(_sx().boots(_b0())[0][0])
    except Exception:
        return _ts("2026-10-26 03:13:58")


# =============================================================================== 4. wtmp.1 (history since 2025-03-17)
def _ut(typ, pid, line, uid_, user, host, t, addr="0.0.0.0"):
    from cowrie.shell import procdyn
    return procdyn._ut(typ, pid, line, uid_, user, host, t, addr)


_W1: dict = {}


def early_sessions():
    """[(login, logout, tty, pid)] of mark's logins (via bastion-01) before the 2026-10-01 wtmp rotation."""
    if "s" in _W1:
        return _W1["s"]
    out = []
    reboots = [be for _bs, be in EARLY_BOOTS[:-1]]
    d0, d1 = int((FIRSTBOOT + 3 * 3600) // DAY) + 1, int(WTMP_ROT // DAY)

    def booted(t):
        return any(bs + 40 <= t and (be is None or t <= be - 60) for bs, be in EARLY_BOOTS)

    for d in range(d0, d1):
        if any(a <= d * DAY < b for a, b in VACATIONS):
            continue
        r = random.Random(f"{HOST}:wtmp1:{d}")
        wd = time.gmtime(d * DAY).tm_wday
        n = r.choice([1, 2, 3, 3, 4, 4, 4, 5, 5, 6]) if wd < 5 else (1 if r.random() < 0.13 else 0)
        if wd < 5 and r.random() < 0.05:
            n = 0  # sick day / no reason to look
        for _ in range(n):
            st = d * DAY + (r.uniform(6.4, 17.6) if wd < 5 else r.uniform(8.5, 20.5)) * 3600
            du = min(5 * 3600, max(18, math.exp(r.gauss(math.log(560), 1.05))))
            out.append([st, st + du])
    # the admin's own reboots: a session that ends with `sudo reboot` (logout record at the shutdown)
    for k, be in enumerate(reboots):
        st = be - random.Random(f"{HOST}:rbs:{k}").uniform(260, 1300)
        out.append([st, be - 0.31])
    out.append(list(J_SESSION))
    # wtmp reached minsize 1M before the October rotation: make sure of it
    out = [s for s in out if booted(s[0]) or s[1] in [be - 0.31 for be in reboots]]
    k = 0
    while 2 * len(out) + 3 * len(EARLY_BOOTS) < 2745:
        r = random.Random(f"{HOST}:wtmp1x:{k}")
        d = r.randint(d0, d1 - 1)
        k += 1
        if time.gmtime(d * DAY).tm_wday >= 5 or any(a <= d * DAY < b for a, b in VACATIONS):
            continue
        st = d * DAY + r.uniform(6.5, 17.5) * 3600
        if booted(st):
            out.append([st, st + min(4 * 3600, max(25, math.exp(r.gauss(math.log(420), 1.0))))])
    out = [s for s in out if s[1] < WTMP_ROT and s[0] >= ADMIN - 20]
    for s in out:  # nothing survives a shutdown
        for bs, be in EARLY_BOOTS:
            if bs < s[0] < be < s[1]:
                s[1] = be - 0.31
    out.sort()
    # ttys: lowest free pts at login; sshd pids grow with the uptime of that boot
    res, busy = [], []
    for st, en in out:
        busy = [(e, n) for e, n in busy if e > st]
        used = {n for _e, n in busy}
        n = 0
        while n in used:
            n += 1
        busy.append((en, n))
        bs = max([b for b, _e in EARLY_BOOTS if b <= st] or [EARLY_BOOTS[0][0]])
        pid = 612 + int((st - bs) * 0.0417) + _h(f"wpid:{st}") % 37
        res.append((st, en, f"pts/{n}", pid))
    _W1["s"] = res
    return res


def wtmp1_bytes():
    if "b" in _W1:
        return _W1["b"]
    recs = []
    for bs, be in EARLY_BOOTS:
        recs.append((bs, _ut(2, 0, "~", "~~", "reboot", KOLD, bs)))
        recs.append((bs + 11.2, _ut(1, 53, "~", "~~", "runlevel", KOLD, bs + 11.2)))
        recs.append((be - 1.1, _ut(1, 48, "~", "~~", "shutdown", KOLD, be - 1.1)))
    downs = {be - 0.31 for _bs, be in EARLY_BOOTS}
    for st, en, tty, pid in early_sessions():
        recs.append((st, _ut(7, pid, tty, tty[-4:], "mark", "10.0.3.14", st, "10.0.3.14")))
        if en not in downs:  # `sudo reboot`: sshd is killed, no DEAD_PROCESS -> last says "down"
            recs.append((en, _ut(8, pid, tty, tty[-4:], "", "", en)))
    recs = sorted((r for r in recs if r[0] < WTMP_ROT), key=lambda r: r[0])
    data = b"".join(r[1] for r in recs)
    _W1["b"] = data
    _W1["mt"] = recs[-1][0]
    return data


def wtmp1_mtime():
    wtmp1_bytes()
    return _W1["mt"]


# =============================================================================== /var/log/{wtmp,wtmp.1,btmp,btmp.1} bytes
def _btmp(p, a, b):
    """failed logins a <= t < b as btmp bytes + the last record's time."""
    sx = _sx()
    host, b0 = sx._host_boot(p)
    H = sx.history(host, b0, b)
    fails = sorted(f for f in H.fails if a <= f[0] < b)
    return b"".join(_ut(6, 0, "ssh:notty", "", u, ip, t, ip) for t, u, ip in fails), (fails[-1][0] if fails else None)


def _install_procdyn():
    from cowrie.shell import procdyn as PD
    if getattr(PD.var_log, "_r16", False):
        return
    if "wtmp.1" not in PD.VAR_LOG:
        PD.VAR_LOG = tuple(PD.VAR_LOG) + ("wtmp.1",)
    orig = PD.var_log
    cache: dict = {}

    def var_log(p, name, now):
        try:
            if name == "wtmp.1":
                d = wtmp1_bytes()
                return d, len(d), wtmp1_mtime()
            if name in ("btmp", "btmp.1"):
                key = (id(p), name)
                hit = cache.get(key)
                if hit is not None and 0 <= now - hit[0] < 2.0 and hit[1] is p:
                    return hit[2]
                rc = month_rot(now)
                if name == "btmp":
                    data, last = _btmp(p, rc, now + 0.001)
                    res = (data, len(data), last if last is not None else rc + 0.0042)
                else:
                    rp = month_rot(rc - 1)
                    data, last = _btmp(p, rp, rc)
                    res = (data, len(data), last if last is not None else rp + 0.0042)
                if len(cache) > 200:
                    cache.clear()
                cache[key] = (now, p, res)
                return res
            r = orig(p, name, now)
            if name == "wtmp" and r[0] is not None and now >= SHUTDOWN_1026:
                # the clean ACPI shutdown before the 10-26 maintenance reboot is the new wtmp's first record
                data = _ut(1, 48, "~", "~~", "shutdown", KOLD, SHUTDOWN_1026) + r[0]
                return data, len(data), r[2]
            return r
        except Exception:
            return orig(p, name, now)

    var_log._r16 = True
    PD.var_log = var_log

    o_var = PD.ProcDyn._var

    def _var(self, p, pieces):
        r = o_var(self, p, pieces)
        try:
            if pieces[1:2] == ["log"] and (len(pieces) == 2 or (len(pieces) == 3 and pieces[2] == "wtmp.1")):
                base = self._raw(["var", "log"])
                if base is not None and isinstance(base[F.A_CONTENTS], list):
                    n = next((x for x in base[F.A_CONTENTS] if x[F.A_NAME] == "wtmp.1"), None)
                    if n is None:
                        n = ["wtmp.1", F.T_FILE, 0, 43, 0, 0o100664, wtmp1_mtime(), None, None, None]
                        base[F.A_CONTENTS].append(n)
                    n[F.A_SIZE] = len(wtmp1_bytes())
                    n[F.A_CTIME] = wtmp1_mtime()
        except Exception:
            pass
        return r

    PD.ProcDyn._var = _var


def _install_btmp_records():
    sx = _sx()
    if getattr(sx.btmp_records, "_r16", False):
        return

    def btmp_records(proto, now=None):
        """failed logins since this month's logrotate run; 'begins' = the first record (= lastb's line)."""
        host, b0 = sx._host_boot(proto)
        now = time.time() if now is None else now
        rc = month_rot(now)
        H = sx.history(host, b0, now)
        fails = sorted(f for f in H.fails if rc <= f[0] <= now)
        return fails, (fails[0][0] if fails else rc + 0.0042)

    btmp_records._r16 = True
    sx.btmp_records = btmp_records


# =============================================================================== 3. rsyncd.log / offsite.log irregularity
def _rs_kind(day: int) -> str:
    x = _h(f"rsk:{day}") % 1000
    if x < 11:
        return "miss"      # www01 down / its cron skipped
    if x < 24:
        return "fail"      # connection reset, no retry
    if x < 36:
        return "retry"     # reset at night, admin re-ran it in the morning
    if x < 44:
        return "timeout"   # stalled transfer, rsyncd timeout = 600
    if x < 57:
        return "extra"     # an extra manual push during the day
    return "ok"


def _early_down(t: float) -> bool:
    return any(be <= t < nbs for (_bs, be), (nbs, _ne) in zip(EARLY_BOOTS, EARLY_BOOTS[1:]))


_RS_CACHE: dict = {}


def _fix_rsyncd(text: str, jb: float) -> str:
    key = (len(text), hash(text[-200:]), int(jb))
    hit = _RS_CACHE.get(key)
    if hit is not None:
        return hit
    rx = re.compile(r"^(\d{4})/(\d\d)/(\d\d) (\d\d):(\d\d):(\d\d) \[(\d+)\] (.*)$")
    lines = text.splitlines(True)
    nights: dict = {}
    keep = []
    for ln in lines:
        m = rx.match(ln.rstrip("\n"))
        if not m:
            keep.append((0.0, ln))
            continue
        t = calendar.timegm(tuple(int(x) for x in m.groups()[:6]) + (0, 0, 0))
        if t >= jb or "rsyncd version" in ln:
            keep.append((t, ln))
            continue
        nights.setdefault((int(t // DAY), m.group(7)), []).append((t, m.group(8)))
    fmt = lambda t: time.strftime("%Y/%m/%d %H:%M:%S", time.gmtime(t))
    out = list(keep)
    for (day, pid), ev in nights.items():
        st = ev[0][0]
        kind = _rs_kind(day)
        if _early_down(st):
            continue
        if kind == "miss":
            continue
        r = random.Random(f"{HOST}:rsfix:{day}")
        p = f"[{pid}]"
        head = [x for x in ev if not x[1].startswith("sent ")]
        tail = [x for x in ev if x[1].startswith("sent ")]
        if kind in ("fail", "retry", "timeout"):
            for t, msg in head:
                out.append((t, f"{fmt(t)} {p} {msg}\n"))
            if kind == "timeout":
                te = st + 600 + r.uniform(8, 95)
                out.append((te, f"{fmt(te)} {p} rsync error: timeout in data send/receive (code 30) at io.c(197) [receiver=3.2.7]\n"))
            else:
                te = st + r.uniform(4, 31)
                got = r.randint(1200, 880000)
                out.append((te, f"{fmt(te)} {p} rsync: connection unexpectedly closed ({got} bytes received so far) [receiver]\n"))
                out.append((te, f"{fmt(te)} {p} rsync error: error in rsync protocol data stream (code 12) at io.c(231) [receiver=3.2.7]\n"))
            if kind == "retry" and tail:
                t2 = day * DAY + r.uniform(7.6, 10.4) * 3600
                if not _early_down(t2):
                    p2 = f"[{(int(pid) + 3000 + r.randint(0, 40000)) % 61000 + 2000}]"
                    for msg in ("connect from www01 (10.40.7.12)",
                                "rsync allowed access on module www01-static from www01 (10.40.7.12)",
                                "rsync to www01-static/ from www01@www01 (10.40.7.12)", "receiving file list"):
                        out.append((t2, f"{fmt(t2)} {p2} {msg}\n"))
                    t3 = t2 + (tail[0][0] - st) * r.uniform(1.05, 1.6)
                    out.append((t3, f"{fmt(t3)} {p2} {tail[0][1]}\n"))
            continue
        for t, msg in ev:
            out.append((t, f"{fmt(t)} {p} {msg}\n"))
        if kind == "extra" and tail:
            t2 = day * DAY + r.uniform(10.5, 16.8) * 3600
            if not _early_down(t2):
                p2 = f"[{(int(pid) + 9000 + r.randint(0, 30000)) % 61000 + 2000}]"
                for msg in ("connect from www01 (10.40.7.12)",
                            "rsync allowed access on module www01-static from www01 (10.40.7.12)",
                            "rsync to www01-static/ from www01@www01 (10.40.7.12)", "receiving file list"):
                    out.append((t2, f"{fmt(t2)} {p2} {msg}\n"))
                m = re.match(r"sent (\d+) bytes  received (\d+) bytes  total size (\d+)", tail[0][1])
                if m:
                    tot = int(m.group(3)) + r.randint(200_000, 9_000_000)
                    t3 = t2 + r.uniform(2.5, 14)
                    out.append((t3, f"{fmt(t3)} {p2} sent {r.randint(180, 900)} bytes  received {r.randint(240_000, 9_400_000)} bytes  total size {tot}\n"))
    # daemon starts: first `systemctl start rsync`, then every early boot (pid ~ 400 in each boot)
    starts = [(RSYNCD_FIRST, 2817)] + [(bs + 9.268 + 0.021, 404 + _h(f"rsp:{k}") % 13) for k, (bs, _be) in enumerate(EARLY_BOOTS[2:], 2)]
    for t, pid in starts:
        if t < jb:
            out.append((t, f"{fmt(t)} [{pid}] rsyncd version 3.2.7 starting, listening on port 873\n"))
    head0 = [x for x in out if x[0] == 0.0]
    body = sorted((x for x in out if x[0] != 0.0), key=lambda x: x[0])
    res = "".join(x[1] for x in head0 + body)
    if len(_RS_CACHE) > 16:
        _RS_CACHE.clear()
    _RS_CACHE[key] = res
    return res


def _install_rsyncd():
    sx = _sx()
    if getattr(sx.rsyncd_log, "_r16", False):
        return
    orig = sx.rsyncd_log

    def rsyncd_log(proto, now=None):
        data, mt = orig(proto, now)
        try:
            txt = _fix_rsyncd(data.decode("utf-8", "replace"), _jboot())
            data = txt.encode()
        except Exception:
            pass
        return data, mt

    rsyncd_log._r16 = True
    sx.rsyncd_log = rsyncd_log

    # file births under the rsync tree: a file arrives with the first push that really happened
    fv = _fv()
    o_after = fv._sync_night_after

    def _sync_night_after(t):
        try:
            since = calendar.timegm((*sx.RSYNC_SINCE, 0, 0, 0)) // DAY
            day = max(int(t // DAY), since)
            jb = _jboot()
            for d in range(day, day + 6):
                st, du = sx._rsync_night(HOST, d)[:2]
                if st <= t:
                    continue
                if st < jb:
                    k = _rs_kind(d)
                    if k in ("miss", "fail", "timeout") or _early_down(st):
                        continue
                    if k == "retry":
                        r = random.Random(f"{HOST}:rsfix:{d}")
                        r.uniform(4, 31), r.randint(1200, 880000)
                        t2 = d * DAY + r.uniform(7.6, 10.4) * 3600
                        return t2, du * 1.2
                return st, du
        except Exception:
            pass
        return o_after(t)

    fv._sync_night_after = _sync_night_after


_OFF_ERR = [
    'Could not connect to the endpoint URL: "https://hbx-backup-offsite.s3.eu-west-1.amazonaws.com/{key}?uploads"',
    'Read timeout on endpoint URL: "https://hbx-backup-offsite.s3.eu-west-1.amazonaws.com/{key}?partNumber={part}&uploadId={uid}"',
    'Connection was closed before we received a valid response from endpoint URL: "https://hbx-backup-offsite.s3.eu-west-1.amazonaws.com/{key}?partNumber={part}&uploadId={uid}"',
    "An error occurred (RequestTimeout) when calling the UploadPart operation (reached max retries: 2): Your socket "
    "connection to the server was not read from or written to within the timeout period. Idle connections will be closed.",
]
_OFF_CACHE: dict = {}


def _off_kind(day: int) -> str:
    x = _h(f"offk:{day}") % 1000
    if x < 19:
        return "fail"
    if x < 61:
        return "slow"
    return "ok"


def _fix_offsite(text: str, jb: float, H) -> str:
    key = (len(text), hash(text[-160:]), int(jb))
    hit = _OFF_CACHE.get(key)
    if hit is not None:
        return hit
    rx = re.compile(r"^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)\+00:00 offsite-sync (start|done)$")
    lines = text.splitlines(True)
    out = []
    pending_fail = None
    cur_start = None
    for ln in lines:
        m = rx.match(ln.rstrip("\n"))
        if not m:
            out.append(ln)
            continue
        t = calendar.timegm(tuple(int(x) for x in m.groups()[:6]) + (0, 0, 0))
        if t >= jb:
            out.append(ln)
            continue
        day = int(t // DAY)
        if m.group(7) == "start":
            cur_start = t
            out.append(ln)
            continue
        st = cur_start if cur_start is not None else t - 600
        kind = _off_kind(day)
        r = random.Random(f"{HOST}:offfix:{day}")
        if kind == "fail":
            try:
                sx = _sx()
                rp = sx.repos(H)
                repo = r.choice(sx.REPOS)
                seg = rp.last_seg(repo, st) or r.randint(2000, 40000)
            except Exception:
                repo, seg = "sql01", r.randint(2000, 40000)
            k = f"bkp-node-04/{repo}/data/{seg // 1000}/{seg}"
            err = r.choice(_OFF_ERR).format(key=k, part=r.randint(2, 61),
                                            uid=hashlib.sha256(f"up:{day}".encode()).hexdigest()[:40])
            out.append(f"upload failed: ../srv/backup/borg/repos/{repo}/data/{seg // 1000}/{seg} to "
                       f"s3://hbx-backup-offsite/{k} {err}\n")
            pending_fail = day
            continue
        extra = 0
        if pending_fail is not None and day - pending_fail <= 2:
            extra = r.uniform(380, 1500)  # catches up what the failed night left
            pending_fail = None
        if kind == "slow":
            extra += r.uniform(600, 2900)
        if extra:
            t = t + int(extra)
        out.append(time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(t)) + " offsite-sync done\n")
    res = "".join(out)
    if len(_OFF_CACHE) > 16:
        _OFF_CACHE.clear()
    _OFF_CACHE[key] = res
    return res


def _install_offsite():
    sx = _sx()
    if getattr(sx.borg_log, "_r16", False):
        return
    orig = sx.borg_log

    def borg_log(proto, name, now=None):
        data, mt = orig(proto, name, now)
        if name == "offsite.log":
            try:
                host, b0 = sx._host_boot(proto)
                H = sx.history(host, b0, now)
                data = _fix_offsite(data.decode("utf-8", "replace"), _jboot(), H).encode()
            except Exception:
                pass
        return data, mt

    borg_log._r16 = True
    sx.borg_log = borg_log


# =============================================================================== 1. runtime coarse clock
_TICK = 3_999_791  # NTP-adjusted jiffy (HZ=250): the sub-tick digits drift instead of repeating
_P0 = _h(f"r16:tick:{int(_START)}") % _TICK


def _q(ts):
    n = int(round(ts * 1e9))
    n = (n - _P0) // _TICK * _TICK + _P0
    return (n // 1_000_000_000, n % 1_000_000_000)


def _install_clock():
    try:
        from cowrie.commands import r14_times as R
        R._q = _q
        R._TICK = _TICK
    except Exception:
        pass


# =============================================================================== 2. times(): causal births + ns
def _artefact(ns: int) -> bool:
    if ns <= 0:
        return False
    d = ns % 1_000_000
    return d <= 400 or d >= 999_600


def _first_offsite():
    sx = _sx()
    d = int(sx.OFFSITE_FROM // DAY)
    return sx.offsite_run(HOST, d)[0]


_FIRST: dict = {}


def _first(name):
    if name in _FIRST:
        return _FIRST[name]
    v = None
    try:
        sx = _sx()
        if name == "offsite.log":
            v = _first_offsite() + 0.0021
        elif name == "check.log":
            runs = sx.check_runs(HOST, sx.JOBS_FROM, _jboot())
            v = runs[0][0] + 0.0311 if runs else None
        elif name == "compact.log":
            for d in range(int(sx.JOBS_FROM // DAY) + 1, int(sx.JOBS_FROM // DAY) + 9):
                if (d + 3) % 7 == 6:
                    v = sx.compact_runs(HOST, d)[0][0] - 0.0007
                    break
    except Exception:
        v = None
    _FIRST[name] = v
    return v


def _jfile_head(name: str):
    m = re.search(r"-([0-9a-f]{16})\.journal$", name)
    if m:
        return int(m.group(1), 16) / 1e6
    return None


def _rot_birth(fsobj, path, node, d):
    """A log that logrotate rotated was re-created (`create`) at that rotation: birth >= the rotation."""
    if node[F.A_TYPE] != F.T_FILE or not _INNER:
        return d
    par, name = posixpath.split(path)
    if name.endswith(".1"):  # renamed by the rotation that re-created its empty successor: ctime = that rename
        try:
            base = fsobj.getfile(path[:-2])
        except Exception:
            base = None
        if base is not None and base[F.A_TYPE] == F.T_FILE and int(base[F.A_SIZE] or 0) == 0:
            bm = _INNER[0](fsobj, path[:-2], base)["m"]
            rn = _plus(bm, -(180_000 + _h("rn:" + path) % 1_900_000))
            if d["c"] < rn:
                d = dict(d)
                d["c"] = rn
        return d
    if re.search(r"\.(\d+|gz|journal|old|bak.*)$", path):
        return d
    try:
        pn = fsobj.getfile(par)
        sib = {x[F.A_NAME]: x for x in pn[F.A_CONTENTS]}
    except Exception:
        return d
    rot = None
    if name + ".1" in sib and int(node[F.A_SIZE] or 0) == 0:  # created empty by the rotation, nothing logged since
        rot = _plus(d["m"], -(3_000 + _h("rb:" + path) % 27_000))
    elif name + ".1" in sib:  # delaycompress: renamed (ctime) then the new file is created
        rot = _plus(_INNER[0](fsobj, f"{path}.1", sib[name + ".1"])["c"], 600_000 + _h("rb:" + path) % 1_400_000)
    elif name + ".1.gz" in sib:  # rename, create, then gzip writes .1.gz
        rot = _plus(_INNER[0](fsobj, f"{path}.1.gz", sib[name + ".1.gz"])["b"], -(900_000 + _h("rb:" + path) % 2_600_000))
    if rot is None or d["b"] >= rot:
        return d
    d = dict(d)
    d["b"] = rot
    for k in "amc":
        if d[k] < rot:
            d[k] = rot
    return d


_PKG_DIRS = {"/var/log/apt": 2.917, "/var/log/unattended-upgrades": 41.338, "/var/log/runit": 63.104,
             "/var/log/private": None}


def _fix_path(fsobj, path, node, r):
    """Path-specific causal times. r: dict a/m/c/b -> (s, ns). Returns a new dict or r."""
    if not path.startswith("/var/log"):
        return r
    if path.count("/") >= 3 and not path.startswith(("/var/log/journal", "/var/log/borg/")) and \
            posixpath.basename(path) not in ("wtmp", "btmp", "lastlog", "rsyncd.log"):
        r = _rot_birth(fsobj, path, node, r)
    if path in _PKG_DIRS and _PKG_DIRS[path] is not None:  # made by the package's postinst in the image build
        d = dict(r)
        d["b"] = _at(IMAGE + 720 + _PKG_DIRS[path] * 7, "b:" + path)
        return d
    jb = _jboot()
    name = posixpath.basename(path)
    par = posixpath.dirname(path)
    d = dict(r)
    if path == "/var/log/lastlog":
        d["b"] = _at(EARLY_BOOTS[0][0] + 3.62, "b:lastlog")
        # sshd's login_write(): utmp, wtmp, THEN lastlog -> a few dozen us after wtmp, never the same ns
        _off = 38_000 + _h("ll:%d:%d" % tuple(d["m"])) % 140_000
        d["m"] = _plus(d["m"], _off)
        d["c"] = _plus(d["c"], _off)
        d["a"] = d["m"]  # sshd reads it at every login ("Last login: ...")
    elif path == "/var/log/wtmp":
        d["b"] = _at(WTMP_ROT + 0.0161, "b:wtmp")
        d["a"] = d["b"]
    elif path == "/var/log/wtmp.1":
        d["b"] = _at(EARLY_BOOTS[0][0] + 3.61, "b:wtmp1")
        d["c"] = _at(WTMP_ROT + 0.0123, "c:wtmp1")
        d["a"] = d["b"]
    elif path in ("/var/log/btmp", "/var/log/btmp.1"):
        now = time.time()
        rc = month_rot(now)
        if name == "btmp":
            d["b"] = _at(rc + 0.0187, "b:btmp")
            if d["m"] < d["b"]:
                d["m"] = d["c"] = d["b"]
        else:
            rp = month_rot(rc - 1)
            d["b"] = _at(rp + 0.0187, "b:btmp1")
            d["c"] = _at(rc + 0.0143, "c:btmp1")
            if d["m"] < d["b"]:
                d["m"] = d["b"]
        d["a"] = d["b"]
    elif path == "/var/log/journal":
        d["b"] = _at(JOURNAL_MKDIR, "b:jdir")
        t = _at(jb + 3.41, "b:jid")
        d["m"] = d["c"] = _plus(t, 2_000 + _h("jdm") % 40_000)
        if d["a"] < d["m"]:
            d["a"] = d["m"]
    elif par == "/var/log/journal" and node[F.A_TYPE] == F.T_DIR:
        d["b"] = _at(jb + 3.41, "b:jid")
        if d["a"] < d["b"]:
            d["a"] = d["b"]
    elif par.startswith("/var/log/journal/") and name.endswith(".journal"):
        head = _jfile_head(name)
        if name.startswith("system@"):
            b = _at(jb + 3.4124, "b:" + path)
        elif head is not None:
            b = _at(head - 0.0031, "b:" + path)
        else:
            b = d["b"]
            try:
                pn = fsobj.getfile(par)
                pre = name.split(".")[0] + "@"
                am = [_INNER[0](fsobj, posixpath.join(par, x[F.A_NAME]), x)["m"]
                      for x in pn[F.A_CONTENTS] if x[F.A_NAME].startswith(pre)]
                if am and _INNER:
                    b = _plus(max(am), 2_400_000 + _h("b:" + path) % 900_000)  # rotate: archive renamed, new file
            except Exception:
                pass
        d["b"] = b
        if d["m"] < b:
            d["m"] = d["c"] = _plus(b, 9_000)
        if d["a"] < b:
            d["a"] = b
    elif par == "/var/log/borg" and name in ("offsite.log", "check.log", "compact.log"):
        f = _first(name)
        if f is not None:
            d["b"] = _at(f, "b:" + path, 100, 2_900)
            d["a"] = d["b"]
    elif path == "/var/log/borg":
        d["b"] = _at(T_BORG + 1580.37, "b:borgdir")
        last = max([x for x in (_first("offsite.log"), _first("check.log"), _first("compact.log")) if x] or [T_BORG + 1600])
        d["m"] = d["c"] = _at(last, "b:" + path + "/" + ("compact.log"), 100, 2_900)
        a = d["a"]
        if a[0] % DAY < 2:
            d["a"] = _at(logrotate_t(a[0] // DAY) + 0.0102, "a:borgdir")
        if d["a"] < d["m"]:
            d["a"] = d["m"]
    elif path == "/var/log/rsyncd.log":
        d["b"] = _at(RSYNCD_FIRST - 0.0011, "b:rsyncd", 100, 900)
        d["a"] = d["b"]
    return d


def _clean(path, node, r, orig_r):
    """Integer, per-field nanoseconds; same original instant -> same new instant; ext4 order kept."""
    d = dict(r)
    repl = {}
    for k in "bmca":  # birth first: the others are compared against it
        v = d[k]
        if _artefact(v[1]):
            if v not in repl:
                base = v[1] - (v[1] % 1_000_000 if v[1] % 1_000_000 <= 400 else v[1] % 1_000_000 - 1_000_000)
                ns = base + _jit(f"ns:{path}:{k}:{v[0]}", 1_000, 999_000)
                if ns >= 1_000_000_000:
                    ns = 999_999_000 + _jit(f"nsx:{path}:{k}", 1, 999)
                repl[v] = (v[0], ns)
            d[k] = repl[v]
    # invariants (ext4): birth <= modify <= change, birth <= access
    if d["m"] < d["b"]:
        if orig_r["m"] == orig_r["b"]:
            d["b"] = d["m"]
        else:
            d["b"] = _plus(d["m"], -(2_000 + _h(f"bm:{path}") % 150_000))
    if d["c"] < d["m"]:
        d["c"] = d["m"]
    if d["a"] < d["b"]:
        d["a"] = d["b"]
    return d


_DIR_RULE = ("/var/log", "/root", "/home", "/etc")
_INNER: list = []


def _install_times():
    fv = _fv()
    if getattr(fv.times, "_r16", False):
        return
    o = fv.times

    def inner(fsobj, path, node, now=None):
        r = o(fsobj, path, node, now)
        try:
            r2 = _fix_path(fsobj, path, node, r)
            return _clean(path, node, r2, r)
        except Exception:
            return r

    def times(fsobj, path, node, now=None):
        r = inner(fsobj, path, node, now)
        if getattr(_TLS, "busy", False):
            return r
        try:
            if node[F.A_TYPE] == F.T_DIR and isinstance(node[F.A_CONTENTS], list) and path.startswith(_DIR_RULE) \
                    and 0 < len(node[F.A_CONTENTS]) <= 300 and fsobj is not None:
                from cowrie.commands import r14_times as R
                if R._get(node) is None:  # not changed in this session
                    _TLS.busy = True
                    try:
                        kids = []
                        for c in node[F.A_CONTENTS]:
                            try:
                                kids.append(inner(fsobj, posixpath.join(path, c[F.A_NAME]), c, now))
                            except Exception:
                                pass
                    finally:
                        _TLS.busy = False
                    if kids:
                        r = dict(r)
                        mb = min(k["b"] for k in kids)
                        if mb < r["b"]:  # a directory is older than everything created in it
                            r["b"] = _plus(mb, -(310_000 + _h(f"db:{path}") % 39_000_000))
                        if path == "/var/log" or path.startswith("/var/log/journal/"):  # last create/rename in here
                            lb = max(k["b"] for k in kids if k["b"][0] < now_s(now))
                            if float(node[F.A_CTIME] or 0) < _START - 5 and lb > r["b"]:
                                r["m"] = r["c"] = _plus(lb, 1_800 + _h("vlm") % 90_000)
                        if r["a"] < r["b"]:
                            r["a"] = r["b"]
                        if r["m"] < r["b"]:
                            r["m"] = _plus(r["b"], 1_000)
                        if r["c"] < r["m"]:
                            r["c"] = r["m"]
        except Exception:
            pass
        return r

    times._r16 = True
    _INNER[:] = [inner]
    fv.times = times


def now_s(now):
    return int(now if now is not None else time.time()) + 1


# =============================================================================== `last`: kernel per boot, wtmp begins
def _ut_recs(ut: list, lastb: bool, extra: bool):
    """util-linux 2.38 last.c walk (newest first): shutdown/runlevel/boot pseudo users on line "~",
    reboot ends at the following shutdown, sessions alive at a shutdown end "down"."""
    sx = _sx()
    recs, dead = [], {}
    lastboot = lastdown = lastrch = None
    down = False
    for r in reversed(ut):
        t = r["sec"] + r["usec"] / 1e6
        typ, user, line = r["type"], r["user"], r["line"]
        if lastb:
            if typ in (6, 7):
                recs.append((t, t, user, line, r["host"], "fail"))
            continue
        if line.startswith("~"):
            typ = 0x7F if user == "shutdown" else 2 if user == "reboot" else 1 if user == "runlevel" else typ
        if typ == 0x7F:
            if extra:
                recs.append((t, lastboot, "shutdown", "system down", r["host"], "shutdown"))
            lastdown = lastrch = t
            down = True
        elif typ == 2:
            recs.append((t, lastdown, "reboot", "system boot", r["host"], "reboot"))
            lastboot = t
            down = True
        elif typ == 1:
            x = r.get("pid", 0) & 255
            if extra:
                recs.append((t, lastrch, "runlevel", f"(to lvl {chr(x) if 32 < x < 127 else x})", r["host"], "runlevel"))
            if x in (48, 54):
                lastdown = t
                down = True
            lastrch = t
        elif typ == 8:
            dead[line] = t
        elif typ == 7 and user:
            en = dead.pop(line, None)
            if en is None:
                en = sx._Down(lastdown) if (down and lastdown is not None) else ("gone" if lastboot is not None else None)
            recs.append((t, en, user, line, r["host"], "login"))
    begins = (ut[0]["sec"] + ut[0]["usec"] / 1e6) if ut else time.time()
    return recs, begins


def _install_last():
    from cowrie.commands import fmtcmds as FM
    if not getattr(FM._ut_recs, "_r16", False):
        _ut_recs._r16 = True
        FM._ut_recs = _ut_recs
    C = FM.Command_last
    if getattr(C.call, "_r16", False):
        return
    o_call = C.call

    def call(self):
        if getattr(self, "prog", "last") != "last" or any(a == "-f" or a.startswith("--file") or (a.startswith("-") and not a.startswith("--") and "f" in a[1:])
                                                          for a in self.args):
            return o_call(self)
        buf = []
        ow = self.write
        self.write = lambda s: buf.append(s)
        try:
            o_call(self)
        finally:
            try:
                del self.write
            except Exception:
                self.write = ow
        out = "".join(buf)
        try:
            out = _fix_last(self, out)
        except Exception:
            pass
        self.write(out)

    call._r16 = True
    C.call = call


def _fix_last(cmd, out: str) -> str:
    from cowrie.commands import fmtcmds as FM
    kern = FM._kernel()
    b0 = float(cmd.protocol.boot_time())
    if kern != KOLD:
        keep = {FM._last_date(b0), FM._last_date(b0, True), FM._last_date(b0 + 11.2), FM._last_date(b0 + 11.2, True)}
        lines = out.split("\n")
        for i, ln in enumerate(lines):
            if ln.startswith(("reboot ", "runlevel ", "shutdown ")) and kern in ln and not any(k in ln for k in keep):
                lines[i] = ln.replace(kern, KOLD, 1)
        out = "\n".join(lines)
    jb = _jboot()
    old = f"wtmp begins {FM._last_date(jb, True)}"
    if old in out:
        new = f"wtmp begins {FM._last_date(SHUTDOWN_1026, True)}"
        if any(a in ("-x", "--system") or (a.startswith("-") and not a.startswith("--") and "x" in a[1:]) for a in cmd.args):
            full = any(a in ("-F", "--fulltimes") or (a.startswith("-") and not a.startswith("--") and "F" in a[1:]) for a in cmd.args)
            tail = out.split("\n\nwtmp begins")[0].split("\n")
            if tail and tail[-1].startswith("reboot ") and FM._last_date(jb) in tail[-1]:
                when = FM._last_date(SHUTDOWN_1026, full)
                el = FM._last_date(jb, True) if full else FM._hm(jb)
                line = f"{'shutdown':<8} {'system down':<12} {KOLD:<16} {when} - {el}  {FM._dur_str(jb - SHUTDOWN_1026)}"
                out = out.replace("\n\nwtmp begins", "\n" + line + "\n\nwtmp begins", 1)
        out = out.replace(old, new)
    return out


# =============================================================================== 7. debugfs
_DEVS = {"/dev/sda1": "/", "/dev/sdb1": "/srv/backup", "/dev/disk/by-label/backup": "/srv/backup"}
_BANNER = "debugfs 1.47.0 (5-Feb-2023)\n"


def _tname(mode):
    import stat as S
    return ("regular" if S.S_ISREG(mode) else "directory" if S.S_ISDIR(mode) else "symlink" if S.S_ISLNK(mode)
            else "character special" if S.S_ISCHR(mode) else "block special" if S.S_ISBLK(mode)
            else "FIFO" if S.S_ISFIFO(mode) else "socket" if S.S_ISSOCK(mode) else "bad type")


class Command_debugfs(HoneyPotCommand):
    def _out(self, s):
        self.write(s)

    def _resolve(self, arg):
        """debugfs path (relative to the fs root) -> (full path, node) or (None, None)."""
        root = self._root
        p = arg if arg.startswith("/") else "/" + arg
        p = posixpath.normpath(p)
        full = posixpath.normpath(root.rstrip("/") + p) if root != "/" else p
        if root == "/" and (full == "/srv/backup/" or full.startswith("/srv/backup/")):
            return None, None  # another fs is mounted there: the root fs only has the empty mountpoint
        try:
            n = self.fs.getfile(full, follow_symlinks=False)
        except Exception:
            n = None
        if n is None:
            return None, None
        return full, n

    def _times(self, full, n):
        try:
            return _fv().times(self.fs, full, n)
        except Exception:
            t = float(n[F.A_CTIME] or 0)
            v = _tup(t)
            return {"a": v, "m": v, "c": v, "b": v}

    def _ino(self, full):
        if full in ("/", "/srv/backup"):
            return 2
        try:
            return int(_fv().ino(self.fs, full, False))
        except Exception:
            return 12 + _h(full) % 1900000

    def _stat(self, arg):
        full, n = self._resolve(arg)
        if n is None:
            self.errorWrite(f"{arg}: File not found by ext2_lookup \n")
            return
        fv = _fv()
        mode = int(n[F.A_MODE] or 0)
        ino = self._ino(full)
        try:
            size = int(fv.size(n))
        except Exception:
            size = int(n[F.A_SIZE] or 0)
        try:
            blocks = int(fv.blocks(n))
        except Exception:
            blocks = -(-size // 4096) * 8
        try:
            links = int(fv.nlink(n))
        except Exception:
            links = 1
        T = self._times(full, n)
        islnk = n[F.A_TYPE] == F.T_LINK
        tgt = str(n[F.A_TARGET] or "") if islnk else ""
        fast = islnk and len(tgt) < 60
        flags = 0 if fast else 0x80000
        gen = _h(f"gen:{full}") & 0xFFFFFFFF
        ver = 1 + _h(f"ver:{full}") % 3
        o = []
        o.append(f"Inode: {ino}   Type: {_tname(mode)}    Mode:  {mode & 0o7777:04o}   Flags: 0x{flags:x}\n")
        o.append(f"Generation: {gen}    Version: 0x00000000:{ver:08x}\n")
        o.append(f"User: {int(n[F.A_UID] or 0):5d}   Group: {int(n[F.A_GID] or 0):5d}   Project:     0   Size: {size}\n")
        o.append("File ACL: 0\n")
        o.append(f"Links: {links}   Blockcount: {0 if fast else blocks}\n")
        o.append("Fragment:  Address: 0    Number: 0    Size: 0\n")
        for lab, k in ((" ctime", "c"), (" atime", "a"), (" mtime", "m"), ("crtime", "b")):
            s, ns = T[k]
            o.append(f"{lab}: 0x{s & 0xFFFFFFFF:08x}:{(ns << 2) & 0xFFFFFFFF:08x} -- {time.asctime(time.gmtime(s))}\n")
        o.append("Size of extra inode fields: 32\n")
        o.append(f"Inode checksum: 0x{_h(f'csum:{full}:{size}') & 0xFFFFFFFF:08x}\n")
        if fast:
            o.append(f'Fast link dest: "{tgt}"\n')
        else:
            nb = blocks // 8
            if nb > 0:
                o.append("EXTENTS:\n" + self._extents(full, nb) + "\n")
        self._out("".join(o))

    def _extents(self, full, nb):
        total = 13_107_200 if self._root == "/" else 488_378_368
        r = random.Random(f"ext:{full}")
        parts = []
        if full.startswith("/var/log/") and nb > 2:
            k = min(nb, 1 + nb // 5, 7)
        else:
            k = 1 if nb <= 32768 else -(-nb // 32768)
        if k == 1:
            parts = [nb]
        else:
            cuts = sorted(r.sample(range(1, nb), k - 1)) if nb > k else list(range(1, k))
            prev = 0
            for c in cuts + [nb]:
                while c - prev > 32768:
                    parts.append(32768)
                    prev += 32768
                if c > prev:
                    parts.append(c - prev)
                    prev = c
        lb, out = 0, []
        for ln in parts:
            pb = r.randint(34_000, total - ln - 10)
            out.append(f"({lb}):{pb}" if ln == 1 else f"({lb}-{lb + ln - 1}):{pb}-{pb + ln - 1}")
            lb += ln
        if len(out) > 4:
            out.insert(0, f"(ETB0):{r.randint(34_000, total - 10)}")
        return ", ".join(out)

    def _ls(self, args):
        long_ = "-l" in args
        paths = [a for a in args if not a.startswith("-")]
        arg = paths[0] if paths else "/"
        full, n = self._resolve(arg)
        if n is None:
            self.errorWrite(f"{arg}: File not found by ext2_lookup \n")
            return
        if n[F.A_TYPE] != F.T_DIR:
            self.errorWrite(f"{arg}: Ext2 inode is not a directory \n")
            return
        ents = [(".", full, n)]
        pf = posixpath.dirname(full) if full not in ("/", self._root) else full
        try:
            pn = self.fs.getfile(pf)
        except Exception:
            pn = n
        ents.append(("..", pf, pn))
        for c in ([] if (self._root == "/" and full == "/srv/backup") else list(n[F.A_CONTENTS] or [])):
            ents.append((c[F.A_NAME], posixpath.join(full, c[F.A_NAME]), c))
        o = []
        if long_:
            for nm, fp, c in ents:
                ino = self._ino(fp)
                mode = int(c[F.A_MODE] or 0)
                try:
                    size = int(_fv().size(c))
                except Exception:
                    size = int(c[F.A_SIZE] or 0)
                mt = self._times(fp, c)["m"][0]
                g = time.gmtime(mt)
                links = 1
                try:
                    links = int(_fv().nlink(c))
                except Exception:
                    pass
                o.append(f" {ino:6d}  {mode:6o} ({2 if c[F.A_TYPE] == F.T_DIR else 1})  {int(c[F.A_UID] or 0):5d}  "
                         f"{int(c[F.A_GID] or 0):5d}   {size:5d} {g.tm_mday:2d}-{time.strftime('%b', g)}-{g.tm_year:4d} "
                         f"{g.tm_hour:02d}:{g.tm_min:02d} {nm}\n")
            o.append("\n")
        else:
            line = ""
            for nm, fp, c in ents:
                item = f" {self._ino(fp)}  ({12 if nm in ('.', '..') else 8 + (len(nm) + 3) // 4 * 4}) {nm}   "
                if len(line) + len(item) > 79:
                    o.append(line + "\n")
                    line = ""
                line += item
            o.append(line + "\n\n")
        self._out("".join(o))

    def _run(self, cmdline):
        import shlex
        try:
            parts = shlex.split(cmdline)
        except ValueError:
            parts = cmdline.split()
        if not parts:
            return
        c, args = parts[0], parts[1:]
        if c in ("q", "quit"):
            self._quit = True
            return
        if self._root is None:
            if c in ("stat", "show_inode_info", "ls", "list_directory", "cat", "dump", "ncheck", "icheck", "stats",
                     "show_super_stats", "testb", "ffb", "blocks", "filefrag", "lsdel"):
                self.errorWrite(f"{c}: Filesystem not open\n")
                return
        if c in ("stat", "show_inode_info"):
            if not args:
                self.errorWrite("stat: Usage: stat <file>\n")
                return
            self._stat(args[-1])
        elif c in ("ls", "list_directory"):
            self._ls(args)
        elif c in ("pwd", "print_working_directory"):
            self._out("[pwd]   INODE:      2  PATH: /\n[root]  INODE:      2  PATH: /\n")
        elif c in ("open", "open_filesys", "close", "close_filesys", "params", "show_debugfs_params", "help", "?", "lr"):
            if c in ("params", "show_debugfs_params"):
                self._out(f"Open mode: read-only\nFilesystem in use: {self._dev or '--none--'}\n")
        else:
            self.errorWrite(f"debugfs: Command not found {c}\n")
            self.exit_code = 1

    def call(self):
        import getopt
        self._quit = False
        self._root = None
        self._dev = None
        try:
            opts, args = getopt.getopt(self.args, "iwcR:f:b:s:d:VnDz:")
        except getopt.GetoptError as e:
            self.errorWrite(f"debugfs: invalid option -- '{e.opt}'\n"
                            "Usage: debugfs [-b blocksize] [-s superblock] [-f cmd_file] [-R request] [-d data_source_device] "
                            "[-i] [-n] [-D] [-V] [[-w] [-z undo_file] [-c] device]\n")
            self.exit_code = 1
            return
        req = cmdf = None
        for o, v in opts:
            if o == "-V":
                self.errorWrite(_BANNER + "\tUsing EXT2FS Library version 1.47.0\n")
                return
            if o == "-R":
                req = v
            elif o == "-f":
                cmdf = v
        self.errorWrite(_BANNER)
        if args:
            dev = args[0]
            uid = 0
            try:
                uid = int(self.user["uid"]) if isinstance(self.user, dict) else int(getattr(self.protocol.user, "uid", 0))
            except Exception:
                uid = 0
            real = dev
            if dev in ("/dev/disk/by-uuid/9c2e7b41-3f6a-4d8e-a1b5-60d4f2c8e7a3", "/dev/root"):
                real = "/dev/sda1"
            exists = False
            try:
                exists = self.fs.exists(dev)
            except Exception:
                exists = False
            if real in _DEVS and uid == 0:
                self._root, self._dev = _DEVS[real], dev
            elif uid != 0 and (exists or real in _DEVS):
                self.errorWrite(f"debugfs: Permission denied while trying to open {dev}\n")
            elif real in ("/dev/sda", "/dev/sdb", "/dev/sda14", "/dev/sda15"):
                self.errorWrite(f"debugfs: Bad magic number in super-block while trying to open {dev}\n")
            elif exists:
                self.errorWrite(f"debugfs: Attempt to read block from filesystem resulted in short read while trying to open {dev}\n")
            else:
                self.errorWrite(f"debugfs: No such file or directory while trying to open {dev}\n")
        if req is not None:
            self._run(req)
            return
        if cmdf is not None:
            try:
                data = self.fs.file_contents(self.fs.resolve_path(cmdf, self.protocol.cwd)).decode("utf-8", "replace")
            except Exception:
                self.errorWrite(f"debugfs: No such file or directory while opening {cmdf}\n")
                return
            for ln in data.splitlines():
                if ln.strip():
                    self._out(f"debugfs: {ln}\n")
                    self._run(ln)
            return
        if self.input_data is not None:
            for ln in self.input_data.decode("utf-8", "replace").splitlines():
                if ln.strip():
                    self._run(ln)
                    if self._quit:
                        break
            return
        self.write("debugfs:  ")
        self._interactive = True

    def lineReceived(self, line):
        self._run(line)
        if self._quit:
            self.exit()
            return
        self.write("debugfs:  ")

    def handle_CTRL_D(self):
        self.write("\n")
        self.exit()

    def handle_CTRL_C(self):
        self.write("\n")
        self.exit()

    def exit(self):
        return HoneyPotCommand.exit(self)


def _start(self):
    self._interactive = False
    self.call()
    if not getattr(self, "_interactive", False):
        self.exit()


Command_debugfs.start = _start

for _k in ("debugfs", "/sbin/debugfs", "/usr/sbin/debugfs"):
    commands[_k] = Command_debugfs


# =============================================================================== install
def _install():
    for f in (_install_clock, _install_times, _install_procdyn, _install_btmp_records, _install_rsyncd,
              _install_offsite, _install_last):
        try:
            f()
        except Exception:
            try:
                from twisted.python import log
                log.msg(f"r16_times: {f.__name__} failed (retry when running)")
            except Exception:
                pass


_install()
try:
    from twisted.internet import reactor

    reactor.callWhenRunning(_install)
except Exception:
    pass
