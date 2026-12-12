"""r19 (design change, the owner 12-11): other visitors' successful logins are failed brute-force attempts.
Until r18 a login of ANOTHER visitor (another source IP) was shown inside the box as an admin session through the
bastion: "Accepted publickey/password for root from 10.0.3.14", pam_unix/logind session lines, wtmp/last, utmp/w/who,
loginctl, /dev/pts, ps, ss, /run/user, "Last login". Auditors read that as a staging box. Now, as any viewer sees it:
  - journal: what a failed password attempt on Debian 12 logs (sshd[priv pid]: pam_unix auth failure, "Failed password
    for root|<user>|invalid user X from <src> port N ssh2", then "Received disconnect ... [preauth]" + "Disconnected
    from ..." or "Connection closed by authenticating user ... [preauth]"), timed like sysextra.History._attempt;
  - btmp/lastb (and utmpdump/last -f btmp): one record per attempt;
  - nothing else: no wtmp/utmp/lastlog/"Last login", no w/who/loginctl/pts/ps/ss/top, no /run/user/<uid>, no
    systemd --user, /proc/loadavg thread totals without them.
<src> = r18_hw's brute-force source model (hosting/cloud/ISP prefixes), seeded by the visitor's real address, so the
same bot keeps one public address and the real one never leaks (never the bastion either). The sshd pid is the one the
login took from the box-wide pid clock (pids stay a function of time). The viewer's own sessions, and earlier ones from
the same source IP, stay as they were. pts numbers are allocated per source address (lowest free among that client's
own live ptys), so a lone visitor is on pts/0 like on a real box. Persona activity (mark/borg/cron/timers via the
bastion) is untouched.
Installed as src/cowrie/commands/r19_foreign.py (command_modules after r18_times). Monkeypatches only."""
from __future__ import annotations

import calendar
import hashlib
import random
import time
import weakref

commands: dict = {}

try:
    from cowrie.shell import procdyn as _pd
except Exception:  # pragma: no cover
    _pd = None
try:
    from cowrie.commands import sysextra as _sx
except Exception:  # pragma: no cover
    _sx = None


def _log(msg):
    try:
        from twisted.python import log
        log.msg(f"r19_foreign: {msg}")
    except Exception:
        pass


def _safe(fn):
    try:
        fn()
    except Exception as e:  # pragma: no cover
        _log(f"{fn.__name__} not installed: {e!r}")


def _md5(s: str) -> str:
    return hashlib.md5(s.encode()).hexdigest()


def _foreign(s, viewer) -> bool:
    return _pd._foreign(s, viewer)


# ============================================================================== viewer context for procdyn.sessions()
# Some helpers have no viewer argument (procdyn.sessions() is box-wide). While one of them runs for a viewer, sessions()
# only returns that viewer's own logins (same source address).
_CTX: list = []
_VIEW: list = [None]  # weakref to the protocol of the command built last (df/mount: dfmount._live_uids has no proto)


def _in_ctx(viewer, fn, *a, **kw):
    if viewer is None:
        return fn(*a, **kw)
    _CTX.append(viewer)
    try:
        return fn(*a, **kw)
    finally:
        _CTX.pop()


def _install_sessions():
    if getattr(_pd.sessions, "_r19", False):
        return
    orig = _pd.sessions

    def sessions():
        out = orig()
        if not _CTX:
            return out
        v = _CTX[-1]
        return [s for s in out if not _foreign(s, v)]
    sessions._r19 = True  # type: ignore[attr-defined]
    _pd.sessions = sessions


def _install_visible():
    if getattr(_pd.visible, "_r19", False):
        return

    def visible(s, viewer) -> bool:
        """Is that login on this box as `viewer` sees it? Only its own client's (another visitor's = failed attempt)."""
        return not _foreign(s, viewer)
    visible._r19 = True  # type: ignore[attr-defined]
    _pd.visible = visible


def _install_register():
    """pts/N: lowest free among the live ptys of the same client (others never see each other's ptys)."""
    if getattr(_pd.register, "_r19", False):
        return
    orig = _pd.register

    def register(p):
        s = orig(p)
        try:
            if s is not None and not s.get("_r19"):
                s["_r19"] = True
                if s.get("pts") is not None:
                    with _pd._SLOCK:
                        used = {x["pts"] for x in _pd._SESS.values()
                                if x is not s and x.get("pts") is not None and x.get("ip") == s["ip"] and _alive_s(x)}
                        n = 0
                        while n in used:
                            n += 1
                        s["pts"] = n
                        sid = s.get("sid")
                        if sid:
                            _pd._PTS_LOG[sid] = f"pts/{n}"
        except Exception as e:
            _log(f"register: {e!r}")
        return s
    register._r19 = True  # type: ignore[attr-defined]
    _pd.register = register


def _alive_s(x) -> bool:
    try:
        return _pd._alive(x["ref"]())
    except Exception:
        return False


def _install_procdyn_ctx():
    """user_manager_pid / nr_threads / /run/user: only the viewer's own logins count."""
    if getattr(_pd.user_manager_pid, "_r19", False):
        return
    o_um, o_nt, o_ru = _pd.user_manager_pid, _pd.nr_threads, _pd.ProcDyn._run_users

    def user_manager_pid(p, uid, lp):
        return _in_ctx(p, o_um, p, uid, lp)

    def nr_threads(p, now=None):
        return _in_ctx(p, o_nt, p, now)

    def _run_users(self, p):
        return _in_ctx(p, o_ru, self, p)
    user_manager_pid._r19 = True  # type: ignore[attr-defined]
    _pd.user_manager_pid, _pd.nr_threads, _pd.ProcDyn._run_users = user_manager_pid, nr_threads, _run_users


def _install_fmt_ctx():
    from cowrie.commands import fmtcmds as fm
    if getattr(fm._build_procs, "_r19", False):
        return
    orig = fm._build_procs

    def _build_procs(cmd, *a, **kw):
        return _in_ctx(getattr(cmd, "protocol", None), orig, cmd, *a, **kw)
    _build_procs._r19 = True  # type: ignore[attr-defined]
    fm._build_procs = _build_procs


def _install_view():
    from cowrie.shell.command import HoneyPotCommand as HC
    if getattr(HC.__init__, "_r19", False):
        return
    orig = HC.__init__

    def __init__(self, protocol, *args):
        try:
            _VIEW[0] = weakref.ref(protocol)
        except Exception:
            pass
        return orig(self, protocol, *args)
    __init__._r19 = True  # type: ignore[attr-defined]
    HC.__init__ = __init__


def _install_dfmount():
    from cowrie.commands import dfmount as dm
    if getattr(dm._live_uids, "_r19", False):
        return
    orig = dm._live_uids

    def _live_uids(user):
        v = _VIEW[0]() if _VIEW[0] is not None else None
        return _in_ctx(v, orig, user)
    _live_uids._r19 = True  # type: ignore[attr-defined]
    dm._live_uids = _live_uids


# ============================================================================== the failed attempts
_PW_USERS: dict = {}


def _passwd_users(proto) -> set:
    k = id(getattr(proto, "fs", None))
    u = _PW_USERS.get(k)
    if u is None:
        u = set()
        try:
            raw = getattr(proto.fs, "_fs", None) or proto.fs
            for ln in raw.file_contents("/etc/passwd").decode("utf-8", "replace").splitlines():
                if ln and not ln.startswith("#"):
                    u.add(ln.split(":", 1)[0])
        except Exception:
            u = {"root", "mark", "borg", "daemon", "bin", "sys", "nobody", "sshd", "_apt", "systemd-network"}
        if len(_PW_USERS) > 200:
            _PW_USERS.clear()
        _PW_USERS[k] = u
    return u


_SRC: dict = {}


def src_ip(real: str) -> str:
    """The public brute-force source another visitor's address shows up as (r18_hw model, fixed per address)."""
    v = _SRC.get(real)
    if v is None:
        r = random.Random("r19src:" + real)
        for _ in range(8):
            v = _sx._pub_ip(r)
            if not v.startswith("10.") and v != getattr(_pd, "BASTION", "10.0.3.14"):
                break
        if len(_SRC) > 20000:
            _SRC.clear()
        _SRC[real] = v
    return v


def _mine(proto) -> str:
    return str(getattr(proto, "realClientIP", None) or getattr(proto, "clientIP", None) or "")


def shown_user(sid: str, user: str, pw) -> str:
    """r19b (audit #22: "someone guesses mark the day before we got the account" = targeted): a login as a real
    non-root account of this box is shown as an untargeted attempt from the same source: root (like the root-heavy
    bots) or a common bot username that is not an account here (sysextra.NOISE_USERS, the r18 brute-force mix)."""
    if user == "root" or user not in pw:
        return user
    r = random.Random("r19user:" + sid)
    if r.random() < 0.6:
        return "root"
    names = [u for u in _sx.NOISE_USERS if u not in pw] or ["admin"]
    return r.choice(names)


# Debian's own system accounts in the noise mix (www-data, backup, sshd exist in /etc/passwd) were logged as
# "Invalid user backup" - sshd says "Failed password for backup" for an existing account. Same-length swap for common
# bot names that are no account here, so every other draw of the seeded noise stays where it was.
_NOISE_SWAP = {"www-data": "wwwrun", "backup": "backupuser", "sshd": "ftpadmin"}


def _install_noise_users():
    if getattr(_sx, "_r19_noise", False):
        return
    _sx.NOISE_USERS = [_NOISE_SWAP.get(u, u) for u in _sx.NOISE_USERS]
    _sx._r19_noise = True
    try:
        _sx._H_CACHE.clear()
    except Exception:
        pass


def attempts(visit) -> list:
    """Other visitors' logins as failed attempts, as this visit's viewer sees them (cached ~2 s):
    [dict(sid, t2 (= 'Failed password'), user, ip (shown), port, pid, invalid)] oldest first."""
    now = time.time()
    c = visit.__dict__.get("_r19")
    if c is not None and now - c[0] < 2.0:
        return c[1]
    proto, H = visit.proto, visit.H
    mine = _mine(proto)
    try:
        me = str(proto.getProtoTransport().transportId)
    except Exception:
        me = ""
    lo = H.boots[0][0]
    fs = _sx._pc_clock(proto).get("fs", {})
    found = {}
    for ls in _pd.sessions():  # live registry first (scan_logins lags by up to a second)
        q = ls["ref"]()
        sid = ls.get("sid")
        if q is None or q is proto or not sid or ls["ip"] == mine:
            continue
        found[sid] = (float(ls["t"]), ls["user"], ls["ip"])
    try:
        scan = _sx.scan_logins()
    except Exception:
        scan = {}
    for sid, r in list(scan.items()):
        if sid in found or sid == me or not r.get("start") or r.get("ip") == mine:
            continue
        lt0 = _pd.login_t(sid)
        found[sid] = (float(lt0) if lt0 else float(r["start"]), str(r.get("user") or ""), str(r.get("ip") or ""))
    pw = _passwd_users(proto)
    out = []
    for sid, (st, user, ip) in found.items():
        if not user or not ip or st < lo or st > now + 5:
            continue
        user = shown_user(sid, user, pw)
        pid = fs.get(sid) or _sx.shift_pid(proto, H.place(st), st)
        port = 32768 + int(_md5("r19port:" + sid)[:8], 16) % 28200
        out.append(dict(sid=sid, t2=st - 0.06, user=user, ip=src_ip(ip), port=port, pid=int(pid),
                        invalid=user not in pw))
    out.sort(key=lambda a: a["t2"])
    visit.__dict__["_r19"] = (now, out, (len(out), out[-1]["sid"] if out else ""))
    return out


def _sig(visit):
    attempts(visit)
    return visit.__dict__["_r19"][2]


def attempt_lines(a) -> list:
    """sshd's journal lines of one failed attempt (= sysextra.History._attempt): (t, ident, pid, msg, unit, prio)."""
    S, ip, port, user, pid, t2 = "ssh.service", a["ip"], a["port"], a["user"], a["pid"], a["t2"]
    j = random.Random("r19att:" + a["sid"])
    t1 = t2 - j.uniform(1.62, 2.45)
    t3 = t2 + j.choice((j.uniform(0.04, 0.35), j.uniform(0.3, 1.6)))
    e1, e2 = j.uniform(0.00003, 0.00041), j.uniform(0.00002, 0.00019)
    bye = j.random() < 0.78
    out = []
    if not a["invalid"]:
        who = f"authenticating user {user}"
        out.append((t1, "sshd", pid, f"pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= "
                                     f"rhost={ip}  user={user}", S, 5))
        out.append((t2, "sshd", pid, f"Failed password for {user} from {ip} port {port} ssh2", S, 6))
    else:
        who = f"invalid user {user}"
        out.append((t1 - j.uniform(0.35, 2.9), "sshd", pid, f"Invalid user {user} from {ip} port {port}", S, 6))
        out.append((t1, "sshd", pid, "pam_unix(sshd:auth): check pass; user unknown", S, 5))
        out.append((t1 + e1, "sshd", pid, f"pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh "
                                          f"ruser= rhost={ip}", S, 5))
        out.append((t2, "sshd", pid, f"Failed password for invalid user {user} from {ip} port {port} ssh2", S, 6))
    if bye:
        out.append((t3, "sshd", pid, f"Received disconnect from {ip} port {port}:11: Bye Bye [preauth]", S, 6))
        out.append((t3 + e2, "sshd", pid, f"Disconnected from {who} {ip} port {port} [preauth]", S, 6))
    else:
        out.append((t3 + j.uniform(0.1, 0.5), "sshd", pid, f"Connection closed by {who} {ip} port {port} [preauth]", S, 6))
    return out


def _install_visit():
    V = _sx.Visit
    if getattr(V._foreign, "_r19", False):
        return

    def _foreign_none(self, now):
        return []  # no other visitor's login is a session on this box any more (see attempts())
    _foreign_none._r19 = True  # type: ignore[attr-defined]
    V._foreign = _foreign_none

    o_lv, o_build = V._ledger_ver, V._build

    def _ledger_ver(self):
        try:
            return tuple(o_lv(self)) + (_sig(self),)
        except Exception:
            return o_lv(self)

    def _build(self):
        o_build(self)
        try:
            add = []
            for a in attempts(self):
                for t, ident, pid, msg, unit, prio in attempt_lines(a):
                    add.append((t, ident, pid, msg, unit, False, prio, None))
            if add:
                lines = sorted(list(self._lines) + add, key=lambda x: x[0])
                self._lines = lines
                self._times = [x[0] for x in lines]
                self.__dict__.pop("_short", None)
            self._lv = self._ledger_ver()
        except Exception as e:
            _log(f"_build: {e!r}")
    V._ledger_ver, V._build = _ledger_ver, _build


def _install_btmp():
    if getattr(_sx.btmp_records, "_r19", False):
        return
    orig = _sx.btmp_records
    r16 = bool(getattr(orig, "_r16", False))
    try:
        from cowrie.commands import r16_times as _r16
        month_rot = _r16.month_rot
    except Exception:
        _r16 = None

        def month_rot(now):
            g = time.gmtime(now)
            return calendar.timegm((g.tm_year, g.tm_mon, 1, 0, 0, 0))

    def btmp_records(proto, now=None):
        fails, begins = orig(proto, now)
        try:
            now = time.time() if now is None else now
            lo = month_rot(now)
            add = [(a["t2"], a["user"], a["ip"]) for a in attempts(_sx.visit(proto)) if lo <= a["t2"] <= now]
            if add:
                fails = sorted(list(fails) + add)
                if r16:
                    begins = fails[0][0]
        except Exception as e:
            _log(f"btmp: {e!r}")
        return fails, begins
    btmp_records._r19 = True  # type: ignore[attr-defined]
    btmp_records._r16 = r16  # type: ignore[attr-defined]
    _sx.btmp_records = btmp_records


if _pd is not None and _sx is not None:
    for _f in (_install_sessions, _install_visible, _install_register, _install_procdyn_ctx, _install_fmt_ctx,
               _install_view, _install_dfmount, _install_visit, _install_btmp, _install_noise_users):
        _safe(_f)
