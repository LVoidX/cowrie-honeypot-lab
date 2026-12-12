# lab realism patch: round 12 SESSIONS (sweep-10 section A, indicators 1-8)
# Installed as src/cowrie/commands/r12_sessions.py, listed in command_modules after the other realism modules
# (before netfw). It only overrides/wraps functions of modules loaded before it, so the shared files stay untouched:
#  #1 login banner: pam_motd's /run/motd.dynamic (10-uname = `uname -snrvm`) + /etc/motd, then sshd's
#     "Last login: <ctime> from <host>" (PrintLastLog yes; previous pty login of the user as this visitor sees it);
#     telnet = login(1) + pam_lastlog order/format. /run/motd.dynamic exists (root 0644, mtime = latest login).
#  #2 other visitors' logins in last/wtmp/journal no longer depend on overlapping one of the viewer's own sessions
#     (that made every foreign root login sit right before one of ours): every non-burst foreign pty login of the
#     window is shown. Foreign root logins use the bastion's key ("Accepted publickey", = PermitRootLogin
#     without-password).
#  #3 w IDLE/JCPU: procps-ng 4 print_time_ival7 = "H:MMm" over an hour, "M:SS " over a minute (was "M:SSm" / "H:MMh").
#  #4 loginctl list-sessions / list-users / session-status list every session this visitor can see (w / ps agree).
#  #5 pts: /dev/pts lists only the ptys of sessions the viewer can see (= w / ps); /dev/pts/ptmx is c---------
#     (ptmxmode=000). Allocation stays lowest-free over all ptys (no collisions); a hidden bot-burst follower can
#     still leave a short gap (~30 s).
#  #6 utmp = BOOT_TIME, agetty LOGIN_PROCESS (tty1, ttyS0), RUN_LVL, one slot per pts (USER_PROCESS or the DEAD_PROCESS
#     sshd left); `who` is coreutils 9.1 who reading that file (-a -b -d -H -l -m -p -q -r -s -t -T -u, FILE, am i).
#  #7 chage -l as the user himself reads the shadow row (chage is setgid shadow); it fell back to 19797 = Mar 15, 2024.
#  #8 `history -c; history | wc -l` = 0 is what bash 5.2.15 prints (checked on Debian 12 with a pty): no change.
from __future__ import annotations

import math
import struct as _struct
import time

from cowrie.core.config import CowrieConfig
from cowrie.shell.command import HoneyPotCommand

commands: dict = {}

try:
    from cowrie.shell import procdyn as _pd
except Exception:  # pragma: no cover
    _pd = None
try:
    from cowrie.commands import sysextra as _sx
except Exception:  # pragma: no cover
    _sx = None
try:
    from cowrie.commands import fmtcmds as _fm
except Exception:  # pragma: no cover
    _fm = None
try:
    from cowrie.commands import binstubs as _bs
except Exception:  # pragma: no cover
    _bs = None

_UT = "<hhi32s4s32s256shhiii16s20s"
_UTSZ = _struct.calcsize(_UT)  # 384


# ================================================================== #7 chage -l (own account, setgid shadow)
if _bs is not None and not getattr(_bs._shadow_row, "_r12", False):
    def _shadow_row(cmd, user):
        fs = getattr(cmd, "fs", None)
        raw = getattr(fs, "_fs", None) or fs  # perms.py wrapper -> the real tree (chage reads /etc/shadow as gid shadow)
        try:
            txt = raw.file_contents("/etc/shadow").decode("utf-8", "replace")
        except Exception:
            return None
        for ln in txt.splitlines():
            f = ln.split(":")
            if f and f[0] == user:
                return f + [""] * (9 - len(f))
        return None
    _shadow_row._r12 = True  # type: ignore[attr-defined]
    _bs._shadow_row = _shadow_row


# ================================================================== #3 w IDLE / JCPU / PCPU columns
def _ival7(t: float) -> str:
    """procps-ng 4.0.2 w.c print_time_ival7 (new style)."""
    if t < 0:
        return "   ?   "
    if t >= 48 * 3600:
        return f" {int(t // 86400):2d}days"
    if t >= 3600:
        return f" {int(t // 3600):2d}:{int(t // 60) % 60:02d}m"
    if t > 60:
        return f" {int(t // 60):2d}:{int(t) % 60:02d} "
    return f" {int(t):2d}.{int(t * 100) % 100:02d}s"


if _fm is not None:
    _fm._ival7 = _ival7


# ================================================================== #5 /dev/pts (visible ptys only, ptmx mode)
def _pts_owner(n: int, viewer):
    """The live session holding pts/n as `viewer` sees it (own sessions first), or None."""
    best = None
    for s in _pd.sessions():
        if s["pts"] != n:
            continue
        q = s["ref"]()
        if q is viewer:
            return s
        if _pd.visible(s, viewer) and best is None:
            best = s
    return best


if _pd is not None and not getattr(_pd.ProcDyn._dev, "_r12", False):
    _orig_dev = _pd.ProcDyn._dev

    def _dev(self, p, pieces, follow):
        r = _orig_dev(self, p, pieces, follow)
        try:
            if len(pieces) < 2 or pieces[1] != "pts":
                return r
            from cowrie.shell.fs import A_CONTENTS, A_MODE, A_NAME

            def _ptmx(n):
                n = list(n)
                n[A_MODE] = 0o20000  # devpts ptmxmode=000 (mount): c--------- 1 root root 5, 2
                return n
            if len(pieces) == 2 and isinstance(r, list):
                keep, seen = [], set()
                for x in r[A_CONTENTS]:
                    nm = x[A_NAME]
                    if nm == "ptmx":
                        keep.append(_ptmx(x))
                    elif nm.isdigit():
                        if nm in seen:
                            continue
                        s = _pts_owner(int(nm), p)
                        if s is None:
                            continue
                        seen.add(nm)
                        q = s["ref"]()
                        keep.append(x if q is not None and s["uid"] == int(x[2]) else
                                    [x[0], x[1], s["uid"], 5] + list(x[4:]))
                    else:
                        keep.append(x)
                r = list(r)
                r[A_CONTENTS] = keep
                return r
            if len(pieces) == 3:
                if pieces[2] == "ptmx":
                    raw = self._raw(["dev", "pts", "ptmx"])
                    return _ptmx(raw) if raw is not None else r
                if pieces[2].isdigit() and isinstance(r, list) and _pts_owner(int(pieces[2]), p) is None:
                    return None
        except Exception:
            return r
        return r
    _dev._r12 = True  # type: ignore[attr-defined]
    _pd.ProcDyn._dev = _dev


# ================================================================== #2 other visitors' logins: no overlap rule
_ROOT_FP = None
if _sx is not None:
    try:
        _ROOT_FP = _sx._ed_fp("root@bastion-01")
    except Exception:
        _ROOT_FP = None


if _sx is not None and not getattr(_sx.Visit._foreign, "_r12", False):
    def _foreign(self, now):
        """round 11 Visit._foreign, minus "must overlap one of the viewer's own sessions": with that rule a bot that
        logs in every few minutes only ever showed up right before / during one of the viewer's logins (sweep-10 #2).
        Now every other visitor's pty login (first of a burst) from 4 h before the viewer's first login of this boot
        until now is on the box for this viewer, whether it overlapped or not."""
        sx = _sx
        out = {}
        P = _pd
        if P is None:
            return []
        H, lt, proto = self.H, self.lt, self.proto
        mine = str(getattr(proto, "realClientIP", None) or getattr(proto, "clientIP", None) or "")
        try:
            me = str(proto.getProtoTransport().transportId)
        except Exception:
            me = ""
        fs = sx._pc_clock(proto).get("fs", {})
        own = [(v["st"], v["en"]) for v in self._vis]
        cut = min([a for a, _b in own] + [lt])
        bs = H.boots[-1][0]

        def add(sid, st, en, user, pid, tty):
            uid_, home_ = sx._UIDS.get(user, (0 if user == "root" else 1000, "/root" if user == "root" else "/home/" + user))
            port = 32768 + int(sx._md5("bastion-port:" + sid)[:8], 16) % 28200
            cpu = 0.0 if en in (None, "gone") else max(0.0, en - st) * 0.002
            root = user == "root" and _ROOT_FP
            out[sid] = dict(st=st, en=en, user=user, uid=uid_, home=home_, host=P.BASTION, port=port,
                            auth="publickey" if root else "password", fp=_ROOT_FP if root else "",
                            bi=self._cur_bi, kind="foreign", key=("f", sid), down=False, sudo=[], pty=True,
                            cpu=cpu, pid=pid, tty=tty)

        scan = sx.scan_logins()
        for ls in P.sessions():
            q = ls["ref"]()
            if q is None or q is proto or ls["pts"] is None or not ls.get("sid"):
                continue
            if ls["ip"] == mine or ls.get("follow"):
                continue
            lp = int(getattr(q, "login_pid", 0) or 0)
            st = float(ls["t"]) - 0.12
            add(ls["sid"], st, None, ls["user"], (lp - 6) if lp else sx.shift_pid(proto, H.place(st), st),
                f"pts/{ls['pts']}")
        lo = max(bs, cut - 12 * 3600)
        for sid, r in list(scan.items()):
            st = r["start"]
            if not st or st < lo or sid == me or sid in out or r["ip"] == mine or not r["pty"]:
                continue
            if st < cut:
                # r15 (audit #16: "root key logins start exactly at 23:20" = the old hard 4 h window): logins before the
                # viewer's first one thin out with age instead of stopping at an edge; during its visits all stay
                age = cut - st
                keep_p = 0.55 * math.exp(-age / 10800.0)
                if int(sx._md5("fade:" + sid)[:8], 16) / 0xFFFFFFFF >= keep_p:
                    continue
            if P.is_follower(sid):
                continue
            if P.login_t(sid) is None and sx._burst_follower(scan, sid, r, bs):
                continue
            en = r["end"]
            if en is None:
                if st >= sx._LG_START:
                    continue
                en = "gone"
            else:
                en = max(en, st + 0.5)
            lt0 = P.login_t(sid)
            if lt0:
                st = float(lt0) - 0.12
            add(sid, st, en, r["user"], fs.get(sid) or sx.shift_pid(proto, H.place(st), st), P.pts_log(sid))
        return sorted(out.values(), key=lambda x: x["st"])
    _foreign._r12 = True  # type: ignore[attr-defined]
    _sx.Visit._foreign = _foreign


# ================================================================== #6 /run/utmp
def _getty_rows(p):
    """[(pid, line, id)] of the agetty processes ps shows (realism/processes.json)."""
    out = []
    try:
        for row in list(getattr(p.user.server, "process", None) or []):
            cmd = str(row.get("COMMAND", ""))
            if "agetty" not in cmd:
                continue
            tty = str(row.get("TTY", "") or "")
            if tty in ("", "?"):
                continue
            out.append((int(row["PID"]), tty, tty[-4:]))
    except Exception:
        pass
    if not out:
        out = [(401, "tty1", "tty1"), (402, "ttyS0", "tyS0")]
    return sorted(out, key=lambda x: x[0])


def _ut(typ, pid, line, uid_, user, host, t, addr="0.0.0.0"):
    return _pd._ut(typ, pid, line, uid_, user, host, t, addr)


def utmp_records(p):
    """/run/utmp as `p` sees it: [(t_sort, bytes)] in file order, plus the newest change time."""
    krel = CowrieConfig.get("shell", "kernel_version", fallback=_pd.KERNEL_FALLBACK[0])
    b = float(p.boot_time())
    now = time.time()
    recs = [_ut(2, 0, "~", "~~", "reboot", krel, b)]
    for k, (pid, line, ident) in enumerate(_getty_rows(p)):
        recs.append(_ut(6, pid, line, ident, "LOGIN", "", b + 6.1 + 0.02 * k))
    recs.append(_ut(1, 53, "~", "~~", "runlevel", krel, b + 11.2))
    newest = b + 11.2
    live = {}
    for s in _pd.sessions():
        if s["pts"] is None:
            continue
        q = s["ref"]()
        if q is None or not (q is p or _pd.visible(s, p)):
            continue
        live.setdefault(s["pts"], (s, q))
    slots = {}  # pts n -> [first use, record]
    try:
        hist = _sx.visit(p).wtmp() if _sx is not None else []
    except Exception:
        hist = []
    for st, en, user, tty, host, pid in sorted(hist, key=lambda x: x[0]):
        if st < b or not str(tty).startswith("pts/") or st > now:
            continue
        try:
            n = int(tty[4:])
        except ValueError:
            continue
        sl = slots.setdefault(n, [st, None, None])
        if en is None:
            continue
        if en == "gone":
            en = getattr(_sx, "_LG_START", now)
        en = float(en)
        if en <= now and (sl[2] is None or en >= sl[2]):
            sl[1] = _ut(8, int(pid or 0), tty, tty[-4:], "", "", en)
            sl[2] = en
    for n, (s, q) in live.items():
        sl = slots.setdefault(n, [s["t"], None, None])
        sl[0] = min(sl[0], s["t"])
        ip = _pd.shown_ip(s, p)
        line = f"pts/{n}"
        sl[1] = _ut(7, int(getattr(q, "login_pid", 0) or 0), line, line[-4:], s["user"], ip, s["t"], ip)
        sl[2] = s["t"]
    for n, (first, rec, t) in sorted(slots.items(), key=lambda kv: (kv[1][0], kv[0])):
        if rec is None:
            continue
        recs.append(rec)
        newest = max(newest, t or 0)
    return recs, newest


def utmp_bytes(p) -> bytes:
    try:
        return b"".join(utmp_records(p)[0])
    except Exception:
        return _orig_utmp_bytes(p)


def utmp_mtime(p) -> float:
    try:
        return utmp_records(p)[1]
    except Exception:
        return _orig_utmp_mtime(p)


if _pd is not None and not getattr(_pd.utmp_bytes, "_r12", False):
    _orig_utmp_bytes, _orig_utmp_mtime = _pd.utmp_bytes, _pd.utmp_mtime
    utmp_bytes._r12 = True  # type: ignore[attr-defined]
    _pd.utmp_bytes = utmp_bytes
    _pd.utmp_mtime = utmp_mtime


def parse_utmp(data: bytes) -> list:
    out = []
    for i in range(0, len(data) - _UTSZ + 1, _UTSZ):
        f = _struct.unpack(_UT, data[i:i + _UTSZ])

        def s(x):
            return x.split(b"\0", 1)[0].decode("utf-8", "replace")
        out.append(dict(type=f[0], pid=f[2], line=s(f[3]), id=s(f[4]), user=s(f[5]), host=s(f[6]),
                        term=f[7], exit=f[8], t=f[10] + f[11] / 1e6))
    return out


# ================================================================== who (coreutils 9.1)
_WHO_HELP = """Usage: who [OPTION]... [ FILE | ARG1 ARG2 ]
Print information about users who are currently logged in.

  -a, --all         same as -b -d --login -p -r -t -T -u
  -b, --boot        time of last system boot
  -d, --dead        print dead processes
  -H, --heading     print line of column headings
  -l, --login       print system login processes
      --lookup      attempt to canonicalize hostnames via DNS
  -m                only hostname and user associated with stdin
  -p, --process     print active processes spawned by init
  -q, --count       all login names and number of users logged on
  -r, --runlevel    print current runlevel
  -s, --short       print only name, line, and time (default)
  -t, --time        print last system clock change
  -T, -w, --mesg    add user's message status as +, - or ?
  -u, --users       list users logged in
      --message     same as -T
      --writable    same as -T
      --help        display this help and exit
      --version     output version information and exit

If FILE is not specified, use /var/run/utmp.  /var/log/wtmp as FILE is common.
If ARG1 ARG2 given, -m presumed: 'am i' or 'mom likes' are usual.

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Full documentation <https://www.gnu.org/software/coreutils/who>
or available locally via: info '(coreutils) who invocation'
"""
_WHO_VER = """who (GNU coreutils) 9.1
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Joseph Arnold, David MacKenzie, and Michael Stone.
"""
_WHO_LONG = {"all": "a", "boot": "b", "dead": "d", "heading": "H", "login": "l", "process": "p", "count": "q",
             "runlevel": "r", "short": "s", "time": "t", "mesg": "T", "message": "T", "writable": "T", "users": "u",
             "lookup": "", "help": "help", "version": "version"}


class Command_who(HoneyPotCommand):
    def call(self) -> None:
        opts, ops = set(), []
        args = list(self.args)
        i = 0
        while i < len(args):
            a = args[i]
            i += 1
            if a == "--":
                ops += args[i:]
                break
            if a.startswith("--") and len(a) > 2:
                name = a[2:]
                hits = [k for k in _WHO_LONG if k.startswith(name)]
                if name in _WHO_LONG:
                    hits = [name]
                if len(hits) != 1 and len({_WHO_LONG[h] for h in hits}) != 1:
                    if hits:
                        self.errorWrite(f"who: option '{a}' is ambiguous; possibilities:"
                                        + "".join(f" '--{h}'" for h in hits) + "\n")
                    else:
                        self.errorWrite(f"who: unrecognized option '{a}'\n")
                    self.errorWrite("Try 'who --help' for more information.\n")
                    self.exit_code = 1
                    return
                v = _WHO_LONG[hits[0]]
                if v == "help":
                    self.write(_WHO_HELP)
                    return
                if v == "version":
                    self.write(_WHO_VER)
                    return
                if v:
                    opts.add(v)
            elif a.startswith("-") and len(a) > 1:
                for ch in a[1:]:
                    if ch == "w":
                        ch = "T"
                    if ch not in "abdHlmpqrstTu":
                        self.errorWrite(f"who: invalid option -- '{ch}'\n"
                                        "Try 'who --help' for more information.\n")
                        self.exit_code = 1
                        return
                    opts.add(ch)
            else:
                ops.append(a)
        if len(ops) > 2:
            self.errorWrite(f"who: extra operand {_q(ops[2])}\nTry 'who --help' for more information.\n")
            self.exit_code = 1
            return
        need = dict(boot=False, dead=False, login=False, init=False, run=False, clock=False, users=False)
        mesg = idle = exit_ = False
        short_out = False
        assume = True
        for o in opts:
            if o == "a":
                need = {k: True for k in need}
                mesg = idle = exit_ = True
                assume = False
            elif o == "b":
                need["boot"] = True
                assume = False
            elif o == "d":
                need["dead"] = idle = exit_ = True
                assume = False
            elif o == "l":
                need["login"] = idle = True
                assume = False
            elif o == "p":
                need["init"] = True
                assume = False
            elif o == "r":
                need["run"] = idle = True
                assume = False
            elif o == "t":
                need["clock"] = True
                assume = False
            elif o == "u":
                need["users"] = idle = True
                assume = False
            elif o == "s":
                short_out = True
            elif o == "T":
                mesg = True
        if assume:
            need["users"] = True
            short_out = True
        if exit_:
            short_out = False
        my_line = "m" in opts or len(ops) == 2
        path = ops[0] if len(ops) == 1 else "/var/run/utmp"
        data = b""
        try:
            rp = self.fs.resolve_path(path, self.cwd)
            rp = _fm._real_path(rp, self.fs, follow=True)  # /var/run -> /run
            node = self.fs.getfile(rp) if self.fs.exists(rp) else None
        except Exception:
            node, rp = None, path
        if node is None:
            if path != "/var/run/utmp":
                self.errorWrite(f"who: {path}: No such file or directory\n")  # read_utmp() failed -> die(errno)
                self.exit_code = 1
                return
        else:
            try:
                ok = _fm._ut_can_read(self, node)
            except Exception:
                ok = True
            if not ok:
                self.errorWrite(f"who: {path}: Permission denied\n")
                self.exit_code = 1
                return
            try:
                from cowrie.shell import fs as _F
                data = b"" if node[_F.A_TYPE] == _F.T_DIR else (self.fs.file_contents(rp) or b"")
            except Exception:
                data = b""
        recs = parse_utmp(bytes(data))
        my_tty = None
        if my_line:
            try:
                t = _pd.tty_of(self.protocol)
            except Exception:
                t = "notty"
            my_tty = t if t.startswith("pts/") else None
        now = time.time()
        live_idle = {}
        try:
            for r in _fm._live(self, "who"):
                live_idle[r["tty"]] = (r["idle"], r["mine"])
        except Exception:
            pass
        boot_t = None
        for r in recs:
            if r["type"] == 2:
                boot_t = r["t"]

        def tstr(t):
            return time.strftime("%Y-%m-%d %H:%M", time.localtime(t))

        def line_(user, state, line, ts, idl, pid, comment, exitstr):
            m = (" " + state) if mesg else ""
            xi = f" {idl:<6}" if (idle and not short_out) else ""
            xp = f" {pid:>10}" if not short_out else ""
            xe = f" {exitstr:<12}" if exit_ else ""
            return (f"{user:<8}{m} {line:<12} {ts:<16}{xi}{xp} {comment:<8}{xe}").rstrip(" ")

        out = []
        if "q" in opts:
            names = [r["user"] for r in recs if r["type"] == 7 and r["user"]]
            self.write(" ".join(names) + f"\n# users={len(names)}\n")
            return
        if "H" in opts:
            out.append(line_("NAME", " ", "LINE", "TIME", "IDLE", "PID", "COMMENT", "EXIT"))
        for r in recs:
            ty = r["type"]
            if my_tty is not None and r["line"] != my_tty:
                continue
            if my_line and my_tty is None:
                continue
            if ty == 7 and need["users"]:
                ln = r["line"]
                li = live_idle.get(ln)
                if li is not None:
                    st = "+"
                    sec = 0.0 if li[1] else li[0]
                    if boot_t is not None and sec < 24 * 3600:
                        idl = "  .  " if sec < 60 else f"{int(sec // 3600):02d}:{int(sec % 3600 // 60):02d}"
                    else:
                        idl = " old "
                else:
                    st, idl = "?", "  ?"
                cm = f"({r['host']})" if r["host"] else ""
                out.append(line_(r["user"], st, ln, tstr(r["t"]), idl, str(r["pid"]), cm, ""))
            elif ty == 2 and need["boot"]:
                out.append(line_("", " ", "system boot", tstr(r["t"]), "", "", "", ""))
            elif ty == 1 and need["run"]:
                cur, last = r["pid"] % 256, r["pid"] // 256
                cm = f"last={'S' if last == ord('N') else chr(last)}" if 32 <= last < 127 else ""
                out.append(line_("", " ", f"run-level {chr(cur)}", tstr(r["t"]), "", "", cm, ""))
            elif ty == 6 and need["login"]:
                out.append(line_("LOGIN", " ", r["line"], tstr(r["t"]), "", str(r["pid"]), f"id={r['id']}", ""))
            elif ty == 5 and need["init"]:
                out.append(line_("", " ", r["line"], tstr(r["t"]), "", str(r["pid"]), f"id={r['id']}", ""))
            elif ty == 8 and need["dead"]:
                out.append(line_("", " ", r["line"], tstr(r["t"]), "", str(r["pid"]), f"id={r['id']}",
                                 f"term={r['term']} exit={r['exit']}"))
            elif ty in (3, 4) and need["clock"]:
                out.append(line_("", " ", "new time" if ty == 3 else "old time", tstr(r["t"]), "", "", "", ""))
        self.write("".join(o + "\n" for o in out))


def _q(s):
    return "‘" + s + "’"


for _p in ("/usr/bin/", "/bin/", ""):
    commands[_p + "who"] = Command_who


# ================================================================== #4 loginctl: every session this visitor sees
def _seen_sessions(proto):
    """[(id, uid, user, tty, key, s)] of every logind session this visitor can see right now (= w / ps / journal)."""
    v = _sx.visit(proto)
    try:
        v._maybe_refresh()
    except Exception:
        pass
    out = []
    for s in v.sessions:
        k = s["kind"]
        if k == "cur":
            pass
        elif k in ("live", "foreign", "real"):
            if s["en"] is not None:
                continue
        else:
            continue
        n = v.num.get(s["key"])
        if n is None:
            continue
        tty = v.tty.get(s["key"], "") if s.get("pty", True) else ""
        if k == "cur" and not v.pty:
            tty = ""
        if tty == "notty":
            tty = ""
        out.append((int(n), int(s.get("uid", 0)), str(s["user"]), tty, s["key"], s))
    out.sort(key=lambda x: x[0])
    return out


if _bs is not None:
    _LC = _bs.Command_loginctl

    class Command_loginctl(_LC):
        def run(self):
            try:
                if any(x == "--version" for x in self.args):
                    return super().run()
                verb, rest = _bs._verb(self, "list-sessions")
                if verb in ("list-sessions", "sessions", "list-users", "users", "session-status", "show-session"):
                    rows = _seen_sessions(self.protocol)
                    if not rows:
                        return super().run()
                    if verb in ("session-status", "show-session"):
                        target = rest[0] if rest else None
                        mine = str(self.session_id())
                        if not target or target in (mine, "self", "auto"):
                            return super().run()
                        hit = next((r for r in rows if str(r[0]) == target), None)
                        if hit is None:
                            return super().run()
                        return self._other(verb, hit)
                    leg = "--no-legend" in self.args
                    if verb in ("list-sessions", "sessions"):
                        w_s = max([7] + [len(str(r[0])) for r in rows])
                        w_u = max([3] + [len(str(r[1])) for r in rows])
                        w_n = max([4] + [len(r[2]) for r in rows])
                        w_t = max([3] + [len(r[3]) for r in rows])
                        if not leg:
                            self.write(f"{'SESSION':>{w_s}} {'UID':>{w_u}} {'USER':<{w_n}} SEAT {'TTY':<{w_t}}\n")
                        for n, uid, user, tty, _k, _s in rows:
                            self.write(f"{n:>{w_s}} {uid:>{w_u}} {user:<{w_n}}      {tty:<{w_t}}\n")
                        if not leg:
                            self.write(f"\n{len(rows)} sessions listed.\n")
                        return
                    users = sorted({(r[1], r[2]) for r in rows})
                    w_u = max([4] + [len(str(u)) for u, _n in users])
                    if not leg:
                        self.write(f"{'UID':>{w_u}} USER\n")
                    for uid, user in users:
                        self.write(f"{uid:>{w_u}} {user}\n")
                    if not leg:
                        self.write(f"\n{len(users)} users listed.\n")
                    return
            except Exception:
                pass
            return super().run()

        def _other(self, verb, hit):
            n, uid, user, tty, _k, s = hit
            lt = time.strftime("%a %Y-%m-%d %H:%M:%S UTC", time.gmtime(float(s["st"])))
            leader = int(s.get("pid", 0) or 0)
            host = str(s.get("host", "") or "")
            if verb == "show-session":
                self.write(f"Id={n}\nUser={uid}\nName={user}\nTimestamp={lt}\nTimestampMonotonic=0\nVTNr=0\n"
                           f"TTY={tty}\nRemote=yes\nRemoteHost={host}\nService=sshd\nScope=session-{n}.scope\n"
                           f"Leader={leader}\nAudit={n}\nType={'tty' if tty else 'unspecified'}\nClass=user\n"
                           "Active=yes\nState=active\nIdleHint=no\nIdleSinceHint=0\nIdleSinceHintMonotonic=0\n"
                           "LockedHint=no\n")
            else:
                self.write(f"{n} - {user} ({uid})\n           Since: {lt}\n          Leader: {leader} (sshd)\n"
                           + (f"             TTY: {tty}\n" if tty else "")
                           + f"          Remote: {host}\n         Service: sshd; type {'tty' if tty else 'unspecified'}; "
                           f"class user\n           State: active\n            Unit: session-{n}.scope\n")

    for _p in ("/usr/bin/", "/bin/", ""):
        commands[_p + "loginctl"] = Command_loginctl


# ================================================================== #1 login banner + /run/motd.dynamic
def _uname_line(proto) -> str:
    rel = CowrieConfig.get("shell", "kernel_version", fallback="6.1.0-46-amd64")
    ver = CowrieConfig.get("shell", "kernel_build_string",
                           fallback="#1 SMP PREEMPT_DYNAMIC Debian 6.1.172-1 (2026-10-08)")
    arch = CowrieConfig.get("shell", "hardware_platform", fallback="x86_64")
    host = str(getattr(proto, "hostname", "") or "bkp-node-04")
    return f"Linux {host} {rel} {ver} {arch}\n"


def _prev_login(proto):
    """(time, host, tty) of this user's previous pty login (lastlog) as this visitor sees the box, or None."""
    v = _sx.visit(proto)
    user = str(proto.user.username)
    lt = float(getattr(proto, "logintime", 0) or time.time())
    for st, en, u, tty, host, pid in v.wtmp():  # newest first
        if u != user or st >= lt - 0.5 or not str(tty).startswith("pts/"):
            continue
        return st, host, tty
    return None


def _motd_dynamic_t(p) -> float:
    try:
        v = _sx.visit(p)
        now = time.time()
        ts = [float(s["st"]) for s in v.sessions if isinstance(s.get("st"), (int, float)) and s["st"] <= now]
        ts.append(float(getattr(p, "logintime", 0) or 0))
        return max(ts)
    except Exception:
        return float(getattr(p, "logintime", 0) or time.time())


def _banner(proto, telnet: bool) -> bytes:
    try:
        motd = bytes(proto.fs.file_contents("/etc/motd") or b"")
    except Exception:
        motd = b""
    dyn = _uname_line(proto).encode()
    last = b""
    try:
        pl = _prev_login(proto)
    except Exception:
        pl = None
    if pl is not None:
        st, host, tty = pl
        tm = time.localtime(st)
        if telnet:  # pam_lastlog in /etc/pam.d/login, before pam_motd
            last = ("Last login: " + time.strftime("%a %b ", tm) + f"{tm.tm_mday:2d}"
                    + time.strftime(" %H:%M:%S %Z %Y", tm) + (f" from {host}" if host else "") + f" on {tty}\n").encode()
        else:  # sshd PrintLastLog (ctime), after the PAM session's motd
            last = ("Last login: " + time.strftime("%a %b ", tm) + f"{tm.tm_mday:2d}"
                    + time.strftime(" %H:%M:%S %Y", tm) + (f" from {host}" if host else "") + "\n").encode()
    return (last + dyn + motd) if telnet else (dyn + motd + last)


def _install_banner():
    # deferred: this module is imported while cowrie.shell.protocol is still being imported (its command table)
    from cowrie.shell import protocol as _proto
    from cowrie.shell import hh_shell as _hh

    _IP = _proto.HoneyPotInteractiveProtocol
    if not getattr(_IP.displayMOTD, "_r12", False):
        def displayMOTD(self) -> None:
            # connectionMade calls this before the session is set up (no login time / client address yet):
            # the banner is written from hist_load, which runs right before the first prompt.
            self.__dict__["hh_r12_motd"] = True
        displayMOTD._r12 = True  # type: ignore[attr-defined]
        _IP.displayMOTD = displayMOTD

    if not getattr(_hh.hist_load, "_r12", False):
        _orig_hist_load = _hh.hist_load

        def hist_load(proto, *a, **kw):
            r = _orig_hist_load(proto, *a, **kw)
            if proto.__dict__.pop("hh_r12_motd", False):
                telnet = type(proto).__name__ == "HoneyPotInteractiveTelnetProtocol"
                try:
                    data = _banner(proto, telnet)
                except Exception:
                    try:
                        data = bytes(proto.fs.file_contents("/etc/motd") or b"")
                    except Exception:
                        data = b""
                try:
                    proto.terminal.write(data)
                except Exception:
                    pass
            return r
        hist_load._r12 = True  # type: ignore[attr-defined]
        _hh.hist_load = hist_load


def _install_banner_safe():
    try:
        _install_banner()
    except Exception:  # pragma: no cover
        pass


try:
    from twisted.internet import reactor as _reactor
    _reactor.callLater(0, _install_banner_safe)
except Exception:  # pragma: no cover
    pass


if _pd is not None and not getattr(_pd._run_entries, "_r12", False):
    _orig_run_entries = _pd._run_entries
    _orig_run_contents = _pd._x_run_contents

    def _run_entries(self, p):
        ents = _orig_run_entries(self, p)
        try:
            if not any(e[0] == "motd.dynamic" for e in ents):
                ents.append(_pd._node("motd.dynamic", _pd.T_FILE, 0, 0, 0o100644, _motd_dynamic_t(p), None, None,
                                      len(_uname_line(p))))
                ents.sort(key=lambda e: e[0])
        except Exception:
            pass
        return ents

    def _x_run_contents(self, p, pieces):
        if pieces == ["run", "motd.dynamic"]:
            return _uname_line(p).encode()
        return _orig_run_contents(self, p, pieces)
    _run_entries._r12 = True  # type: ignore[attr-defined]
    _pd._run_entries = _run_entries
    _pd._x_run_contents = _x_run_contents


# ================================================================== own parallel logins: tty by session id
# Visit._setup pairs a live registry session with an own "real" login by start time (< 3 s); two logins of one
# visitor within 3 s both got the first one's pts (last / loginctl: pts/1 twice, ps: pts/1 + pts/2).
if _sx is not None and _pd is not None and not getattr(_sx.Visit._setup, "_r12", False):
    _orig_setup = _sx.Visit._setup

    def _setup(self, foreign):
        _orig_setup(self, foreign)
        try:
            by_sid = {ls.get("sid"): ls for ls in _pd.sessions() if ls.get("sid") and ls["pts"] is not None}
            for s in self.sessions:
                if s.get("kind") == "real" and s.get("en") is None and s.get("pty", True):
                    ls = by_sid.get(s.get("sid"))
                    if ls is not None:
                        self.tty[s["key"]] = f"pts/{ls['pts']}"
        except Exception:
            pass
    _setup._r12 = True  # type: ignore[attr-defined]
    _sx.Visit._setup = _setup
