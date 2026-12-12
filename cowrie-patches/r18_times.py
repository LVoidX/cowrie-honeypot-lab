"""r18 (blind audit #20, 2026-12-11): one time model for ls, dpkg births, October in wtmp, sessions behind the
files, irregular application logs.

1. `ls -l` (and every format that does not ask for full-iso / atime / ctime / birth) printed the node's raw stored
   time, while --full-time, stat, find and python use fsview.times(): `ls -ld /var/log` said Dec 10 18:04 next to a
   2026-12-01 00:53:20 mtime. Every ls entry now takes its time (and -t sort key) from fsview.times(); so do find's
   -mtime/-atime/-ctime/-[amc]min, -newer/-anewer/-cnewer/-newerXY (birth included) and -ls.
2. Files dpkg unpacked keep the .deb's (build) mtime, but their birth is the unpack time: just before the install's
   ctime (dpkg writes <file>.dpkg-new, sets the mtime, renames it into place). Birth used to be forced <= mtime
   (r16 _clean), giving /usr/bin/ls a 2022 birth. Directories are never older than the box (debootstrap), and are born
   before what they hold. Upgraded files keep r17's birth = that upgrade's unpack.
3. wtmp was rotated 2026-10-01 00:29 (minsize 1M), so the current wtmp starts with mark's first login after that,
   holds his October logins (same habits as wtmp.1) and then the 10-26 shutdown; `last` says "wtmp begins" at it.
   r16's all-October vacation becomes 10-08..10-18 (pre-journal, so nothing else contradicts it).
4. The two files that appeared on their own get the admin session that made them: 10-29 mark copies the studentportal
   dump he pulled to /tmp into /root (sudo cp), 11-03 he files his readme note (sudo mkdir + sudo cp). /tmp is tmpfs,
   so the sources went with the 11-04 reboot. Journal (sshd, logind, sudo), wtmp/last and his .bash_history (r14)
   all come from the same History session. /var/tmp/.notes is born at the mkdir, before README.
5. offsite.log / compact.log before the journal: nights where a late borg push was still writing at 03:15 make the
   aws sync skip a vanished file (exit 2 under set -e: no "done"); the day after a failed night mark re-runs it by hand
   during one of his logins; a compact now and then times out on the lock a running check holds, and mark starts a
   manual compact in a login a few times. Journal-era lines are untouched (they match the journal).
Installed as src/cowrie/commands/r18_times.py, in command_modules right after r17_lowlevel.
"""
from __future__ import annotations

import calendar
import math
import random
import re
import time

from cowrie.shell import fs as F

commands: dict = {}
HOST = "bkp-node-04"
DAY = 86400


def _ts(s: str) -> float:
    return float(calendar.timegm(time.strptime(s, "%Y-%m-%d %H:%M:%S")))


def _h(s: str) -> int:
    import hashlib
    return int.from_bytes(hashlib.sha256(s.encode()).digest()[:8], "big")


def _log(msg: str) -> None:
    try:
        from twisted.python import log
        log.msg("r18_times: " + msg)
    except Exception:
        pass


def _sx():
    from cowrie.commands import sysextra
    return sysextra


def _r16():
    from cowrie.commands import r16_times
    return r16_times


def _fv():
    from cowrie.commands import fsview
    return fsview


def _plus(v, ns):
    tot = v[0] * 1_000_000_000 + v[1] + int(ns)
    return (tot // 1_000_000_000, tot % 1_000_000_000)


def _at(t: float, key: str):
    s = int(math.floor(t))
    f = t - s
    ns = int(round(f * 1e9)) if f > 1e-7 else _h(key) % 1_000_000_000
    return (s, min(ns, 999_999_999))


# =============================================================================== 4. sessions behind the bait files
T_DUMP = _ts("2026-10-29 14:06:33") + 0.266728390      # /root/backup-db.sql birth
T_HAND = _ts("2026-10-20 16:47:12") + 0.429847662      # /var/tmp/.notes/README birth
T_MKDIR = T_HAND - 21.3674                             # sudo mkdir /var/tmp/.notes
EXTRA = [
    dict(st=_ts("2026-10-29 13:57:41") + 0.218, en=_ts("2026-10-29 14:19:06") + 0.774,
         sudo=[(T_DUMP - 0.0213, "/usr/bin/cp /tmp/studentportal.sql /root/backup-db.sql"),
               (_ts("2026-10-29 14:07:02") + 0.611, "/usr/bin/ls -la /root")]),
    dict(st=_ts("2026-10-20 16:31:27") + 0.903, en=_ts("2026-10-20 16:52:44") + 0.135,
         sudo=[(T_MKDIR - 0.0019, "/usr/bin/mkdir /var/tmp/.notes"),
               (T_HAND - 0.0176, "/usr/bin/cp /tmp/README /var/tmp/.notes/README"),
               (_ts("2026-10-20 16:47:31") + 0.052, "/usr/bin/ls -la /var/tmp/.notes")]),
]


def _install_sessions():
    sx = _sx()
    H = sx.History
    if getattr(H._gen_admin, "_r18", False):
        return
    o = H._gen_admin

    def _gen_admin(self):
        o(self)
        try:
            for x in EXTRA:
                st, en = x["st"], x["en"]
                if st > self.upto or st < self.boots[0][0]:
                    continue
                if any(s.get("user") == "mark" and s["st"] < en and (s.get("en") or 1e12) > st
                       for s in self.sessions if s.get("kind") == "admin"):
                    continue
                bi = self.boot_index(st)
                r = random.Random(f"{self.host}:r18adm:{int(st)}")
                used = {int(str(s.get("tty", "pts/0"))[4:] or 0) for s in self.sessions
                        if s.get("kind") == "admin" and s["st"] < en and (s.get("en") or 1e12) > st}
                n = 0
                while n in used:
                    n += 1
                s = dict(st=st, en=en if en <= self.upto else None, user="mark", host="10.0.3.14", bi=bi, down=False)
                if s["en"] is None:
                    continue
                s.update(uid=1000, home="/home/mark", port=r.randint(40000, 60999), auth="publickey", fp=sx.PHIL_FP,
                         kind="admin", key=("a", int(st)), tty=f"pts/{n}", cpu=(en - st) * r.uniform(0.0004, 0.002))
                s["sudo"] = [(ts, c, self.proc(bi, ts, 3)) for ts, c in x["sudo"] if ts < en]
                self.sessions.append(s)
        except Exception as ex:
            _log(f"sessions: {ex!r}")

    _gen_admin._r18 = True
    H._gen_admin = _gen_admin


# =============================================================================== 3. October in the current wtmp
_OCT: dict = {}
# r16 had mark away for all of October (vacation 10-01..10-26), which left the current wtmp empty until the 10-26
# maintenance reboot. His time off is the middle of the month instead: Thu 10-08 .. Sun 10-18.
OCT_OFF = (_ts("2026-10-08 00:00:00"), _ts("2026-10-19 00:00:00"))


def october_sessions():
    """mark's logins between the 2026-10-01 wtmp rotation and the 10-26 shutdown (wtmp.1's habits)."""
    if "s" in _OCT:
        return _OCT["s"]
    R = _r16()
    a, b = R.WTMP_ROT + 60, R.SHUTDOWN_1026 - 120
    bs = R.EARLY_BOOTS[-1][0]
    out = []
    for d in range(int(a // DAY), int(b // DAY) + 1):
        if OCT_OFF[0] <= d * DAY < OCT_OFF[1]:
            continue
        r = random.Random(f"{HOST}:wtmp-oct:{d}")
        wd = time.gmtime(d * DAY).tm_wday
        n = r.choice([1, 2, 3, 3, 4, 4, 4, 5, 5, 6]) if wd < 5 else (1 if r.random() < 0.13 else 0)
        if wd < 5 and r.random() < 0.05:
            n = 0
        for _ in range(n):
            st = d * DAY + (r.uniform(6.4, 17.6) if wd < 5 else r.uniform(8.5, 20.5)) * 3600
            du = min(5 * 3600, max(18, math.exp(r.gauss(math.log(560), 1.05))))
            if a < st and st + du < b:
                out.append([st, st + du])
    out.sort()
    res, busy = [], []
    for st, en in out:
        busy = [(e, k) for e, k in busy if e > st]
        used = {k for _e, k in busy}
        k = 0
        while k in used:
            k += 1
        busy.append((en, k))
        pid = 612 + int((st - bs) * 0.0417) + _h(f"wpid:{st}") % 37
        res.append((st, en, f"pts/{k}", pid))
    _OCT["s"] = res
    return res


def _oct_bytes(now: float) -> bytes:
    R = _r16()
    recs = []
    for st, en, tty, pid in october_sessions():
        if st <= now:
            recs.append((st, R._ut(7, pid, tty, tty[-4:], "mark", "10.0.3.14", st, "10.0.3.14")))
        if en <= now:
            recs.append((en, R._ut(8, pid, tty, tty[-4:], "", "", en)))
    recs.sort(key=lambda x: x[0])
    return b"".join(x[1] for x in recs)


def _install_wtmp():
    from cowrie.shell import procdyn as PD
    if getattr(PD.var_log, "_r18", False):
        return
    orig = PD.var_log

    def var_log(p, name, now):
        r = orig(p, name, now)
        try:
            if name == "wtmp" and r[0] is not None and now >= _r16().WTMP_ROT:
                data = _oct_bytes(now) + r[0]
                return (data, len(data)) + tuple(r[2:])
        except Exception as ex:
            _log(f"wtmp: {ex!r}")
        return r

    var_log.__dict__.update(getattr(orig, "__dict__", {}))
    var_log._r18 = True
    PD.var_log = var_log


def _install_last():
    sx = _sx()
    V = sx.Visit
    if not getattr(V.wtmp, "_r18", False):
        o_w = V.wtmp

        def wtmp(self):
            out = o_w(self)
            try:
                now = time.time()
                for st, en, tty, pid in october_sessions():
                    if st <= now:
                        out.append((st, en if en <= now else None, "mark", tty, "10.0.3.14", pid))
                out.sort(key=lambda x: -x[0])
            except Exception:
                pass
            return out
        wtmp._r18 = True
        V.wtmp = wtmp
    R = _r16()
    if getattr(R._fix_last, "_r18", False):
        return
    o_fix = R._fix_last

    def _fix_last(cmd, out):
        out = o_fix(cmd, out)
        try:
            from cowrie.commands import fmtcmds as FM
            oct_ = [s for s in october_sessions() if s[0] <= time.time()]
            if not oct_:
                return out
            first = oct_[0][0]
            old = f"wtmp begins {FM._last_date(R.SHUTDOWN_1026, True)}"
            if old not in out:
                return out
            args = cmd.args
            full = any(a in ("-F", "--fulltimes") or (a.startswith("-") and not a.startswith("--") and "F" in a[1:]) for a in args)
            if any(a in ("-x", "--system") or (a.startswith("-") and not a.startswith("--") and "x" in a[1:]) for a in args) \
                    and f"system down  {R.KOLD:<16} {FM._last_date(R.SHUTDOWN_1026, full)}" not in out:
                jb = R._jboot()
                when = FM._last_date(R.SHUTDOWN_1026, full)
                el = FM._last_date(jb, True) if full else FM._hm(jb)
                line = f"{'shutdown':<8} {'system down':<12} {R.KOLD:<16} {when} - {el}  {FM._dur_str(jb - R.SHUTDOWN_1026)}"
                lines = out.split("\n")
                for i, ln in enumerate(lines):
                    if ln.startswith("reboot ") and FM._last_date(jb, full) in ln:
                        lines.insert(i + 1, line)
                        break
                out = "\n".join(lines)
            out = out.replace(old, f"wtmp begins {FM._last_date(first, True)}")
        except Exception as ex:
            _log(f"last: {ex!r}")
        return out

    _fix_last._r18 = True
    R._fix_last = _fix_last


# =============================================================================== 1. ls: one time model
def _install_ls():
    from cowrie.commands import fmtcmds as fm
    LS = fm.Command_ls
    if getattr(LS._mk, "_r18", False):
        return
    o_mk = LS._mk

    def _mk(self, name, path, follow):
        e = o_mk(self, name, path, follow)
        try:
            if e is not None and getattr(e, "mns", None) is None:
                sel = getattr(self, "timesel", "m")
                real = fm._real_path(path, self.fs, bool(follow))
                node = self.fs.getfile(real, follow_symlinks=False)
                if node is not None:
                    T = _fv().times(self.fs, real, node)
                    e.mtime = float(T[sel][0]) + T[sel][1] / 1e9
                    e.mns = T[sel][1]
        except Exception:
            pass
        return e

    _mk.__dict__.update(getattr(o_mk, "__dict__", {}))
    _mk._r18 = True
    LS._mk = _mk


def _install_find():
    """find -mtime/-atime/-ctime/-mmin.., -newer/-anewer/-cnewer/-newerXY and -ls compared/printed the raw node time
    (one value for all four); they now use the same a/m/c/b as stat and -printf."""
    from cowrie.commands import r8cmds as r8
    FD = getattr(r8, "Command_find", None)
    if FD is None or getattr(FD.p_prim, "_r18", False):
        return
    o_prim, o_ev, o_line = FD.p_prim, FD.ev, FD.ls_line
    TF = {"-atime": "a", "-amin": "a", "-ctime": "c", "-cmin": "c", "-mtime": "m", "-mmin": "m"}
    NF = {"-newer": ("m", "m"), "-anewer": ("a", "m"), "-cnewer": ("c", "m")}

    def _t(self, real, n, which):
        T = _fv().times(self.fs, real, n)[which]
        return float(T[0]) + T[1] / 1e9

    def p_prim(self):
        t = self.peek()
        v = self.toks[self.pos + 1] if self.pos + 1 < len(self.toks) else None
        e = o_prim(self)
        try:
            if isinstance(e, tuple) and e and e[0] == "time" and t in TF:
                return ("r18time", TF[t], e)
            if isinstance(e, tuple) and e and e[0] == "newer" and v is not None:
                m = re.fullmatch(r"-newer([aBcmt])([aBcmt])", t or "")
                x, y = NF.get(t) or ((m.group(1).lower().replace("t", "m"), m.group(2).lower()) if m else (None, None))
                if x is None:
                    return e
                if y == "t":
                    ref = e[1]
                else:
                    real = self.ap(v)
                    rn = self.node(real, follow=True)
                    try:
                        real = r8._FM._real_path(real, self.fs, True)
                    except Exception:
                        pass
                    ref = _t(self, real, rn, y)
                return ("r18newer", x, ref)
        except Exception:
            pass
        return e

    def ev(self, e, disp, real, n, depth, start):
        if isinstance(e, tuple) and e and e[0] in ("r18time", "r18newer"):
            try:
                ts = _t(self, real, n, e[1])
            except Exception:
                ts = float(n[F.A_CTIME] or 0)
            n2 = list(n)
            n2[F.A_CTIME] = ts
            if e[0] == "r18time":
                return o_ev(self, e[2], disp, real, n2, depth, start)
            return ts > e[2]
        return o_ev(self, e, disp, real, n, depth, start)

    def ls_line(self, disp, real, n):
        try:
            n2 = list(n)
            n2[F.A_CTIME] = _t(self, real, n, "m")
            if type(n) is not list:
                return o_line(self, disp, real, n)
            return o_line(self, disp, real, n2)
        except Exception:
            return o_line(self, disp, real, n)

    for f, o in ((p_prim, o_prim), (ev, o_ev), (ls_line, o_line)):
        f.__dict__.update(getattr(o, "__dict__", {}))
        f._r18 = True
    FD.p_prim, FD.ev, FD.ls_line = p_prim, ev, ls_line


# =============================================================================== 2. births: dpkg unpack, directories
_NOPKG = ("/srv/", "/tmp/", "/var/tmp/", "/home/", "/root/", "/proc/", "/sys/", "/dev/", "/run/", "/var/tmp/.notes")


def _install_times():
    fv = _fv()
    if getattr(fv.times, "_r18", False):
        return
    o = fv.times
    IMAGE_T = fv.IMAGE_T

    def times(fsobj, path, node, now=None):
        r = o(fsobj, path, node, now)
        try:
            if path == "/var/tmp/.notes":
                b = _at(T_MKDIR + 0.0021, "b:old")
                m = _plus(_at(T_HAND, "h"), 18_400)
                r = dict(r, b=b, m=max(m, r["m"]) if r["m"][0] > m[0] + 5 else m)
                if r["c"][0] < r["m"][0] + 5:  # cp made README: the entry is the last change to the directory
                    r["c"] = r["m"]
                if r["a"] < r["b"]:
                    r["a"] = r["b"]
                return r
            if path.startswith(_NOPKG) or path == "/":
                return r
            try:
                from cowrie.commands import r14_times as R14
                if R14._get(node) is not None:
                    return r  # changed in this session
            except Exception:
                pass
            typ = node[F.A_TYPE]
            if typ == F.T_DIR:
                if r["b"][0] < IMAGE_T - 3600:  # older than the box: debootstrap made it
                    r = dict(r)
                    r["b"] = (IMAGE_T - 1, 400_000_000 + _h("dirb:" + path) % 590_000_000)
                    if r["m"] < r["b"]:
                        r["m"] = _plus(r["b"], 20_000 + _h("dirm:" + path) % 9_000_000)
                    if r["c"] < r["m"]:
                        r["c"] = r["m"]
                    if r["a"] < r["b"]:
                        r["a"] = r["b"]
                return r
            mt = float(node[F.A_CTIME] or 0)
            if mt < IMAGE_T and r["c"][0] >= IMAGE_T - 3600 and r["b"] < _plus(r["c"], -2_000_000_000):
                # unpacked by dpkg: born as <file>.dpkg-new moments before it was renamed into place (= ctime)
                r = dict(r)
                r["b"] = _plus(r["c"], -(180_000 + _h("unpack:" + path) % 38_000_000))
                if r["a"] < r["b"]:
                    r["a"] = r["b"]
        except Exception:
            pass
        return r

    times.__dict__.update(getattr(o, "__dict__", {}))
    times._r18 = True
    fv.times = times


# =============================================================================== 5. application logs
_RX_OFF = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\+00:00 offsite-sync (start|done)$")
_RX_CMP = re.compile(r"^== (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\+00:00 compacting /srv/backup/borg/repos/(\w+)/$")


def _iso(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(t))


def _p(s: str) -> float:
    return float(calendar.timegm(time.strptime(s, "%Y-%m-%dT%H:%M:%S")))


def _sessions_on(day: int):
    """mark's wtmp logins (wtmp.1 + October) that day, long enough to run something."""
    R = _r16()
    out = [(st, en) for st, en, _t, _p in R.early_sessions() if int(st // DAY) == day and en - st > 420]
    out += [(st, en) for st, en, _t, _p in october_sessions() if int(st // DAY) == day and en - st > 420]
    return sorted(out)


def _late_nights(day: int):
    """clients still pushing at 03:15 that night."""
    try:
        rows = _sx().borg_night(HOST, day)
    except Exception:
        return []
    t0 = day * DAY + 3 * 3600 + 15 * 60
    return [row for row in rows if row[2] < t0 + 30 < row[2] + row[3]]


def _fix_offsite(text: str, jb: float) -> str:
    lines = text.splitlines(True)
    out: list = []
    manual = []  # (t, text)
    i = 0
    while i < len(lines):
        ln = lines[i]
        m = _RX_OFF.match(ln.rstrip("\n"))
        if not m or m.group(2) != "start":
            out.append(ln)
            i += 1
            continue
        t = _p(m.group(1))
        nxt = lines[i + 1] if i + 1 < len(lines) else ""
        if t >= jb:
            out.append(ln)
            i += 1
            continue
        day = int(t // DAY)
        failed = nxt.startswith("upload failed")
        late = _late_nights(day)
        if late and not failed and _RX_OFF.match(nxt.rstrip("\n")) and nxt.rstrip("\n").endswith("done"):
            row = late[0]
            r = random.Random(f"{HOST}:r18skip:{day}")
            seg = r.randint(400, 1400)
            out.append(ln)
            out.append(f"warning: Skipping file /srv/backup/borg/repos/{row[0]}/data/{seg // 1000}/{seg}. "
                       f"File does not exist.\n")
            failed = True
            i += 2
        else:
            out.append(ln)
            i += 1
        if failed:  # mark notices it in the morning and runs it again by hand
            ses = [s for s in _sessions_on(day) if s[0] > t + 3 * 3600]
            if not ses:
                ses = [s for s in _sessions_on(day + 1)]
            if ses and _h(f"rerun:{day}") % 100 < 75:
                st, en = ses[0]
                r = random.Random(f"{HOST}:r18rerun:{day}")
                a = st + r.uniform(90, min(400, (en - st) / 2))
                d = r.uniform(140, 900)
                if a + d < en and a + d < jb:
                    manual.append((a, f"{_iso(a)} offsite-sync start\n"))
                    manual.append((a + d, f"{_iso(a + d)} offsite-sync done\n"))
    if not manual:
        return "".join(out)
    # merge the manual runs in by time
    keyed = []
    last = 0.0
    for ln in out:
        m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\+00:00", ln)
        if m:
            last = _p(m.group(1))
        keyed.append((last, 0, ln))
    keyed += [(t, 1, s) for t, s in manual]
    keyed.sort(key=lambda x: (x[0], x[1]))
    return "".join(x[2] for x in keyed)


def _fix_compact(text: str, jb: float) -> str:
    lines = text.splitlines(True)
    out = []
    extra = []
    seen_days = set()
    for k, ln in enumerate(lines):
        m = _RX_CMP.match(ln.rstrip("\n"))
        if m:
            t = _p(m.group(1))
            if t < jb:
                day = int(t // DAY)
                repo = m.group(2)
                x = _h(f"cmplock:{day}:{repo}") % 1000
                nxt = lines[k + 1] if k + 1 < len(lines) else ""
                if x < 22 and nxt.startswith("compaction freed"):
                    out.append(ln)
                    lines[k + 1] = (f"Failed to create/acquire the lock /srv/backup/borg/repos/{repo}/lock.exclusive "
                                    f"(timeout).\n")
                    continue
                wk = day // 7
                if wk not in seen_days:
                    seen_days.add(wk)
                    if _h(f"cmpman:{wk}") % 100 < 4:  # a manual compact during one of mark's logins that week
                        for dd in range(day - 5, day - 1):
                            ses = _sessions_on(dd)
                            if ses:
                                st, en = ses[-1]
                                r = random.Random(f"{HOST}:r18cmp:{wk}")
                                a = st + r.uniform(60, min(300, (en - st) / 2))
                                rp = r.choice(["sql01", "nas01"])
                                if a + 120 < en:
                                    extra.append((a, f"== {_iso(a)} compacting /srv/backup/borg/repos/{rp}/\n"
                                                     f"compaction freed about {r.uniform(0.4, 3.9):.2f} GB repository space.\n"))
                                break
        out.append(ln)
    if not extra:
        return "".join(out)
    blocks, cur, ct = [], [], 0.0
    for ln in out:
        m = re.match(r"^== (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\+00:00", ln)
        if m:
            if cur:
                blocks.append((ct, "".join(cur)))
            cur, ct = [ln], _p(m.group(1))
        else:
            cur.append(ln)
    if cur:
        blocks.append((ct, "".join(cur)))
    blocks += extra
    blocks.sort(key=lambda x: x[0])
    return "".join(b for _t, b in blocks)


_LOGC: dict = {}


def _install_borglog():
    sx = _sx()
    if getattr(sx.borg_log, "_r18", False):
        return
    orig = sx.borg_log

    def borg_log(proto, name, now=None):
        data, mt = orig(proto, name, now)
        if name not in ("offsite.log", "compact.log"):
            return data, mt
        try:
            txt = data.decode("utf-8", "replace") if isinstance(data, bytes) else data
            key = (name, len(txt), hash(txt[-200:]))
            hit = _LOGC.get(key)
            if hit is None:
                jb = float(_r16()._jboot())
                hit = (_fix_offsite if name == "offsite.log" else _fix_compact)(txt, jb).encode()
                if len(_LOGC) > 16:
                    _LOGC.clear()
                _LOGC[key] = hit
            return hit, mt
        except Exception as ex:
            _log(f"{name}: {ex!r}")
            return data, mt

    borg_log.__dict__.update(getattr(orig, "__dict__", {}))
    borg_log._r18 = True
    sx.borg_log = borg_log


# =============================================================================== install
def _install():
    for f in (_install_sessions, _install_wtmp, _install_last, _install_ls, _install_find, _install_borglog):
        try:
            f()
        except Exception as ex:
            _log(f"{f.__name__}: {ex!r}")
    try:
        _sx()._H_CACHE.clear()
    except Exception:
        pass


def _late():
    try:
        _install_times()  # outermost: after r16 (import + running) and r17 (late package pass)
    except Exception as ex:
        _log(f"times: {ex!r}")


def _running():
    _install()
    from twisted.internet import reactor
    reactor.callLater(0, lambda: reactor.callLater(0, lambda: reactor.callLater(0, _late)))


_install()
try:
    from twisted.internet import reactor

    reactor.callWhenRunning(_running)
except Exception:
    pass
