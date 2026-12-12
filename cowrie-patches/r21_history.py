"""lab r21 (blind audit #23): mark's history reads like a person, and the bait files have an arrival.

(a) r20_trail filled mark's ~/.bash_history with every finished admin session since 2026-10-01 as "journal sudo runs +
    1-4 picks from r14's _POOL" -> "~200 lines of df -h / w / uptime / htop / exit, replayed filler". Now every session
    has a task (deterministic per session start): a borg-check night (journalctl -u 'borg-*', check.log), the offsite
    log, disk/compact, packages, timers/cron, the rsync module, or just a glance; cd/ls navigation (cd back before a
    sudo: the journal logs PWD=/home/mark), typos on plain commands with the fix after them, ignoredups collapses the
    arrow-up repeats, the number of commands follows the session length, and most sessions end by closing the
    terminal (no `exit`). Until mark's last day (Fri 2026-11-06) the session's sudo runs are generated with its task
    (journal = history). Sessions with sudo runs the story fixes (10-29 dump, 11-03 hand-off, the 11-04 reboot, the
    first session after the 10-26 boot) and everything after his last day (the key is still used: the journal's sudo
    runs stay what they were) get their history built around those runs. r20_trail's visitorlog hide still applies:
    a session whose sudo touches /var/tmp/.notes drops out once the visitorlog is found.
(b) The kernel: root's own history (bait) has `apt update / apt list --upgradable / apt upgrade -y`, and apt's history
    has that run with no Requested-By (direct root login), so the install itself stays root's. mark prepared it: his
    last generic session before the hand-off runs `sudo apt update`, `apt list --upgradable` and looks at the
    unattended-upgrades blacklist (linux- is excluded there, so the kernel is the pending upgrade).
(c) /tmp/studentportal.sql and /tmp/README arrive over sftp a minute before mark's `sudo cp`: an extra non-pty mark
    login from the bastion with sshd's `subsystem request for sftp by user mark` (OpenSSH 9.2 session.c wording;
    sftp-server logs nothing at the default level, no utmp/wtmp record without a pty). /tmp is emptied at boot
    (Debian tmpfiles `D /tmp`), so neither file is still there after the 11-04 reboots."""
from __future__ import annotations

import calendar
import random

commands: dict = {}

DEPART = calendar.timegm((2026, 11, 7, 0, 0, 0))  # README "written 2026-10-20, my last week" -> last day Fri 11-06
HOME = "/home/mark"
_CACHE: dict = {}


def _ts(s):
    import time as _t
    return calendar.timegm(_t.strptime(s, "%Y-%m-%d %H:%M:%S"))


# sftp uploads right before the copies (r18_times EXTRA: cp at 10-29 14:06:33.24 and 11-03 16:47:12.41)
SFTP = [(_ts("2026-10-29 14:05:52") + 0.613, 6.274), (_ts("2026-10-20 16:46:21") + 0.384, 1.917)]


def _sx():
    from cowrie.commands import sysextra as SX
    return SX


def _full(typed: str) -> str:
    """sudo's COMMAND= for a typed `sudo ...` line (secure_path, merged /usr)."""
    words = typed.split()[1:]
    w0 = words[0]
    path = "/usr/sbin/" + w0 if w0 in ("reboot", "shutdown", "visudo") else "/usr/bin/" + w0
    return " ".join([path] + [w.strip("'\"") for w in words[1:]])


# ------------------------------------------------------------------ tasks: [(typed, needs_sudo)]
def _t_glance(r):
    pool = ["uptime", "w", "df -h /srv/backup", "df -h", "free -m", "htop", "last -n 10", "who", "uptime"]
    return [(c, False) for c in r.sample(pool, r.choice([1, 1, 2, 2, 3]))]


def _t_borgcheck(r):
    out = []
    if r.random() < 0.5:
        out.append(("systemctl status borg-check.service", False))
    out.append(r.choice([("sudo journalctl -u borg-check.service -n 50", True),
                         ("sudo journalctl -u 'borg-*' --since yesterday", True),
                         ("sudo journalctl -u borg-check.service --since -3d", True)]))
    if r.random() < 0.6:
        out += r.choice([[("cd /var/log/borg", False), ("ls -lt", False), ("tail -n 40 check.log", False), ("cd", False)],
                         [("tail /var/log/borg/check.log", False)],
                         [("less /var/log/borg/check.log", False)]])
    if r.random() < 0.3:
        out.append(("systemctl list-timers borg-check.timer", False))
    return out


def _t_offsite(r):
    out = []
    if r.random() < 0.45:
        out += [("cd /var/log/borg", False), ("ls -lh", False), ("tail -n 30 offsite.log", False)]
        if r.random() < 0.4:
            out.append(("grep -i -c error offsite.log", False))
        out.append(("cd", False))
    out.append(r.choice([("sudo tail -n 50 /var/log/borg/offsite.log", True), ("sudo tail -n 20 /var/log/borg/offsite.log", True)]))
    if r.random() < 0.25:
        out.append(("cat /etc/cron.d/offsite-sync", False))
    return out


def _t_disk(r):
    out = [("df -h /srv/backup", False)]
    if r.random() < 0.7:
        out.append(("sudo du -sh /srv/backup/borg/repos", True))
    if r.random() < 0.5:
        out.append(r.choice([("tail -n 30 /var/log/borg/compact.log", False), ("sudo less /var/log/borg/compact.log", True),
                             ("sudo tail -n 30 /var/log/borg/compact.log", True)]))
    if r.random() < 0.2:
        out.append(("lsblk", False))
    return out


def _t_pkgs(r):
    out = [("sudo apt update", True), ("apt list --upgradable", False)]
    if r.random() < 0.5:
        out.append(r.choice([("tail /var/log/unattended-upgrades/unattended-upgrades.log", False),
                             ("less /var/log/apt/history.log", False),
                             ("zgrep -h Upgrade /var/log/apt/history.log.1.gz", False)]))
    return out


def _t_timers(r):
    out = [r.choice([("systemctl list-timers", False), ("systemctl --failed", False)])]
    if r.random() < 0.5:
        out.append(("sudo crontab -l", True))
    if r.random() < 0.4:
        out.append(r.choice([("cat /etc/cron.d/borg-compact", False), ("ls /etc/cron.d", False),
                             ("systemctl status borg-check.timer", False)]))
    return out


def _t_rsync(r):
    out = [("tail -n 20 /var/log/rsyncd.log", False)]
    if r.random() < 0.5:
        out.append(("grep -c 'rsync to www01-static' /var/log/rsyncd.log", False))
    if r.random() < 0.4:
        out.append(("ls -la /srv/backup", False))
    return out


TASKS = [(_t_glance, 6), (_t_borgcheck, 3), (_t_offsite, 4), (_t_disk, 3), (_t_pkgs, 2), (_t_timers, 2), (_t_rsync, 1)]


def _pick(r, weekday):
    tasks = list(TASKS)
    if weekday in (0, 1):  # borg-check runs sunday 05:00, compact sunday 06:30
        tasks = [(f, w * 2 if f in (_t_borgcheck, _t_disk) else w) for f, w in tasks]
    tot = sum(w for _f, w in tasks)
    x = r.uniform(0, tot)
    for f, w in tasks:
        x -= w
        if x <= 0:
            return f
    return tasks[0][0]


_TYPO = {"systemctl": ["sytemctl", "systemclt", "systmectl"], "tail": ["tial", "tali"], "less": ["lses"],
         "journalctl": ["jouranlctl", "journaclt"], "grep": ["gerp", "grpe"], "df": ["fd"], "cat": ["cta"],
         "ls": ["sl"], "uptime": ["uptiem"], "htop": ["hotp"], "apt": ["atp"], "sudo": ["sduo", "suod"],
         "lsblk": ["lsbkl"], "free": ["fre"], "last": ["lsat"], "cd": ["dc"]}


def _typo(r, cmd):
    w = cmd.split(" ", 1)
    alts = _TYPO.get(w[0])
    if not alts:
        return None
    return " ".join([r.choice(alts)] + w[1:])


def _context(full):
    """the task a journal sudo run belongs to (for sessions whose sudo runs are fixed)."""
    if "offsite" in full:
        return _t_offsite
    if "check.log" in full or "borg-check" in full or "--failed" in full:
        return _t_borgcheck
    if "compact" in full or "du -sh" in full or " df " in full + " ":
        return _t_disk
    if "/apt " in full or full.endswith("/apt update") or "upgradable" in full:
        return _t_pkgs
    if "crontab" in full or "list-timers" in full:
        return _t_timers
    if "/var/log/borg" in full:
        return _t_offsite
    return None


def _typed(full):
    for p in ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"):
        if full.startswith(p):
            full = full[len(p):]
            break
    if full.startswith("journalctl -u borg-* "):
        full = full.replace("borg-*", "'borg-*'", 1)
    return "sudo " + full


def _cut(steps, n):
    """the first n steps, never ending right after a `cd <dir>` (the command it was for comes with it)."""
    n = max(0, min(n, len(steps)))
    while 0 < n < len(steps) and steps[n - 1][0].startswith("cd ") and steps[n - 1][0] != "cd ~":
        n += 1
    out = steps[:n]
    if out and out[-1][0].startswith("cd /"):
        out = out[:-1]
    return out


def _plain(steps):
    return [(c, s) for c, s in steps if not s]


def _finish(r, s, steps):
    """steps [(typed, is_sudo)] -> typed lines: cd back before sudo, typos, exit or not."""
    out = []
    cwd = HOME
    for c, su in steps:
        if su and cwd != HOME:
            out.append(r.choice(["cd", "cd", "cd ~"]))
            cwd = HOME
        if c.startswith("cd"):
            parts = c.split(None, 1)
            cwd = HOME if len(parts) == 1 or parts[1] in ("~", "-") else parts[1]
        if r.random() < 0.06:
            t = _typo(r, c)
            if t:
                out.append(t)
        out.append(c)
        if not su and r.random() < 0.05 and not c.startswith("cd"):
            out.append(c)  # arrow-up + enter (ignoredups drops it)
    if s.get("down"):
        return out
    if cwd != HOME and r.random() < 0.3:
        out.append("cd")
    if r.random() < 0.28:
        out.append("exit")
    return out


def _n_tasks(r, dur):
    if dur < 600:
        return 1
    if dur < 2400:
        return r.choice([1, 1, 2])
    return r.choice([1, 2, 2, 3])


def plan(host, s):
    """typed lines of one finished mark session (deterministic per session start)."""
    import time as _t
    r = random.Random(f"{host}:r21:{int(s['st'])}")
    dur = float(s["en"] - s["st"])
    wd = _t.gmtime(s["st"]).tm_wday
    if s.get("_r21_steps") is not None:
        steps = list(s["_r21_steps"])
    else:
        steps = []
        fixed = [c for _t0, c, *_x in s.get("sudo") or []]
        # sessions whose sudo runs the journal fixes: each run with some of its task's plain context before it
        for full in fixed:
            if " /tmp/" in full and not any(c == "ls -lh /tmp" for c, _s in steps):
                steps.append(("ls -lh /tmp", False))  # the upload from a minute ago
            ctx = _context(full)
            if ctx is not None and r.random() < 0.6:
                pre = _plain(ctx(r))
                steps += _cut(pre, r.randint(0, min(2, len(pre))))
            steps.append((_typed(full), True))
        if not fixed or r.random() < 0.35:
            g = _plain(_pick(r, wd)(r)) or _t_glance(r)
            g = _cut(g, r.randint(1, 3)) or g[-1:]
            steps = (g + steps) if r.random() < 0.5 else (steps + g)
    lines = _finish(r, s, steps)
    if s.get("down"):
        lines = [c for c in lines if c != "sudo reboot"] + (["sudo reboot"] if any("reboot" in c for _t0, c, *_x in s.get("sudo") or []) else [])
    return lines


# ------------------------------------------------------------------ the model: sudo runs follow the task
def _is_fixed(self, s, extra_st):
    if s.get("down") or s.get("user") != "mark" or s.get("kind") != "admin" or not s.get("pty", True):
        return True
    if any(abs(s["st"] - x) < 1 for x in extra_st):
        return True
    b2s = self.boots[0][0]
    if abs(s["st"] - (b2s + 402.6)) < 1:
        return True
    return s["st"] >= DEPART


def _gen_steps(host, s, kernel_prep=False):
    import time as _t
    r = random.Random(f"{host}:r21task:{int(s['st'])}")
    dur = float(s["en"] - s["st"])
    wd = _t.gmtime(s["st"]).tm_wday
    if kernel_prep:
        steps = [("sudo apt update", True), ("apt list --upgradable", False),
                 ("grep -A3 Package-Blacklist /etc/apt/apt.conf.d/50unattended-upgrades", False),
                 ("apt policy linux-image-amd64", False)]
    else:
        steps = []
        for _i in range(_n_tasks(r, dur)):
            f = _pick(r, wd)
            if steps and f is _t_glance:
                continue
            steps += f(r)
        if r.random() < 0.3 and steps and steps[0][0] not in ("w", "uptime"):
            steps.insert(0, (r.choice(["w", "uptime", "df -h /srv/backup"]), False))
    return steps


def _install_model():
    SX = _sx()
    H = SX.History
    if getattr(H._gen_admin, "_r21", False):
        return
    o = H._gen_admin
    try:
        from cowrie.commands import r18_times as R18
        extra_st = [x["st"] for x in R18.EXTRA]
    except Exception:
        extra_st = []

    def _gen_admin(self):
        o(self)
        try:
            mark = sorted([s for s in self.sessions if s.get("kind") == "admin" and s.get("user") == "mark"],
                          key=lambda x: x["st"])
            hand = min(extra_st[1:] or [DEPART])
            prep = [s for s in mark if not _is_fixed(self, s, extra_st) and s["st"] < hand and s.get("en")
                    and s["en"] - s["st"] > 300]
            prep_st = prep[-1]["st"] if prep else None
            for s in mark:
                if _is_fixed(self, s, extra_st) or s.get("en") is None:
                    continue
                steps = _gen_steps(self.host, s, kernel_prep=(s["st"] == prep_st))
                s["_r21_steps"] = steps
                old = {id(x[2]) for x in s.get("sudo") or [] if len(x) > 2}
                bi = s["bi"]
                if old:
                    self.procs[bi] = [p for p in self.procs[bi] if id(p[3]) not in old]
                rr = random.Random(f"{self.host}:r21sudo:{int(s['st'])}")
                k = len(steps)
                lo, hi = s["st"] + 25, s["en"] - 15
                sudo = []
                for i, (c, su) in enumerate(steps):
                    if not su:
                        continue
                    t = lo + (hi - lo) * (i + rr.uniform(0.25, 0.75)) / max(k, 1)
                    sudo.append((t, _full(c), self.proc(bi, t, 3)))
                sudo.sort(key=lambda x: x[0])
                s["sudo"] = sudo
            # (c) the sftp uploads before the copies: non-pty logins (journal + loginctl, no utmp/wtmp)
            for st, d in SFTP:
                if st > self.upto or st < self.boots[0][0]:
                    continue
                bi = self.boot_index(st)
                r = random.Random(f"{self.host}:r21sftp:{int(st)}")
                self.sessions.append(dict(st=st, en=st + d, user="mark", host="10.0.3.14", bi=bi, down=False, uid=1000,
                                          home=HOME, port=r.randint(40000, 60999), auth="publickey", fp=SX.PHIL_FP,
                                          kind="admin", key=("a", int(st * 10)), tty=None, cpu=0.0, pty=False,
                                          sftp=True, sudo=[]))
        except Exception as ex:
            try:
                from twisted.python import log
                log.msg(f"r21_history model: {ex!r}")
            except Exception:
                pass

    _gen_admin._r21 = True
    H._gen_admin = _gen_admin

    if not getattr(SX.session_lines, "_r21", False):
        sl = SX.session_lines

        def session_lines(s, P, emit, start_mgr, stop_mgr, r):
            sl(s, P, emit, start_mgr, stop_mgr, r)
            if s.get("sftp"):
                j = random.Random(f"r21-sftp:{s['st']:.4f}")
                # session.c session_subsystem_req(): logit("subsystem request for %.100s by user %s", ...)
                emit(s["st"] + j.uniform(0.061, 0.118), "sshd", P(6), f"subsystem request for sftp by user {s['user']}",
                     "session-{S}.scope", 6, s["key"])

        session_lines._r21 = True
        SX.session_lines = session_lines


# ------------------------------------------------------------------ mark's ~/.bash_history
def _install_history():
    try:
        from cowrie.commands import r14_histgrow as HG
    except Exception:
        return
    if getattr(HG._admin_lines, "_r21", False):
        return
    try:
        from cowrie.commands import r20_trail as TR
        low, found = TR.LOW, TR.found
    except Exception:
        low, found = 1790812800.0, (lambda: False)

    def _admin_lines(proto, now: float):
        SX = _sx()
        host, b0 = SX._host_boot(proto)
        hide = found()
        key = (host, int(b0), int(now // 600), hide)
        hit = _CACHE.get(key)
        if hit is not None:
            return hit
        h = SX.history(host, b0, now)
        lines: list = []
        last = 0.0
        for s in sorted(h.sessions, key=lambda x: x["st"]):
            if s.get("kind") != "admin" or s.get("user") != "mark" or s["st"] < low or not s.get("pty", True):
                continue
            en = s.get("en")
            if en is None or en == "gone" or en > now:
                continue
            raw = [c for _t, c, *_x in s.get("sudo") or []]
            if hide and any("/var/tmp/.notes" in c for c in raw):
                continue
            for c in plan(host, s):
                if not lines or lines[-1] != c:  # HISTCONTROL=ignoreboth
                    lines.append(c)
            last = max(last, float(en))
        if len(_CACHE) > 8:
            _CACHE.clear()
        _CACHE[key] = (lines, last)
        return lines, last

    _admin_lines._r21 = True
    HG._admin_lines = _admin_lines


try:
    _install_model()
except Exception:  # pragma: no cover
    pass
try:
    _install_history()
except Exception:  # pragma: no cover
    pass
