"""lab r14 (blind audit #16): mark's ~/.bash_history did not grow.
`last` and the journal show ~40 interactive admin sessions of mark since the reboot (sysextra.History, kind "admin"),
some with sudo runs in the journal, but his history held only the image's 30 setup lines plus the visitor's own
commands. bash writes the history at logout, so every finished admin session now leaves its lines: the session's
sudo commands from the journal model (same order) and a few ordinary checks around them, deterministic per session.
Only sessions since the running boot's wtmp start (what `last` can show) are added; the image's setup lines stay first,
the visitor's own saved lines last. File mtime = the last admin logout (or the visitor's own last save if later)."""
import json
import os
import random
import time

from cowrie.shell import hh_shell as _hh

commands: dict = {}

_PHIL_HOME = "/home/mark"
_SETUP_END = "sudo chmod 600 /etc/wireguard/wg0.conf"  # the image's setup block ends here; its last check block is replaced

_CHECKS = [
    ("df -h", 9), ("df -h /srv/backup", 6), ("uptime", 5), ("w", 3), ("free -m", 3), ("htop", 4), ("last -n 10", 2),
    ("systemctl list-timers", 3), ("ls -la /srv/backup/borg/repos", 2), ("ls", 2), ("cd /srv/backup", 1),
    ("systemctl status borg-check.timer", 2), ("ip -br a", 1), ("tmux ls", 1), ("cat /etc/cron.d/offsite-sync", 1),
    ("ls -lt /var/log/borg", 1), ("who", 1), ("history | tail", 1), ("clear", 2),
]
_POOL = [c for c, w in _CHECKS for _ in range(w)]
_CACHE: dict = {}


def _sudo_typed(cmd: str) -> str:
    for p in ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"):
        if cmd.startswith(p):
            cmd = cmd[len(p):]
            break
    return "sudo " + cmd


def _admin_lines(proto, now: float):
    """(lines, last_logout) for mark's finished admin sessions of the running boot."""
    from cowrie.commands import sysextra as SX
    host, b0 = SX._host_boot(proto)
    key = (host, int(b0), int(now // 600))
    hit = _CACHE.get(key)
    if hit is not None:
        return hit
    h = SX.history(host, b0, now)
    lines: list = []
    last = 0.0
    for s in sorted(h.sessions, key=lambda x: x["st"]):
        if s.get("kind") != "admin" or s.get("user") != "mark" or s["st"] < b0 - 600:
            continue
        en = s.get("en")
        if en is None or en > now:
            continue
        r = random.Random(f"{host}:hist:{int(s['st'])}")
        sudo = [_sudo_typed(c) for _t, c, *_x in s.get("sudo") or []]
        n = r.choice([1, 1, 2, 2, 2, 3, 3, 4])
        cmds = [r.choice(_POOL) for _ in range(n)]
        for c in sudo:  # the journal's sudo runs, in order, somewhere in the middle of the session
            cmds.insert(r.randint(min(1, len(cmds)), len(cmds)), c)
        if s.get("down"):
            cmds = [c for c in cmds if c != "sudo reboot"] + (["sudo reboot"] if any("reboot" in x for x in sudo) else [])
        elif r.random() < 0.7:
            cmds.append("exit")
        for c in cmds:  # HISTCONTROL=ignoreboth: no consecutive duplicates
            if not lines or lines[-1] != c:
                lines.append(c)
        last = max(last, float(en))
    if len(_CACHE) > 8:
        _CACHE.clear()
    _CACHE[key] = (lines, last)
    return lines, last


def _install():
    if getattr(_hh.hist_load, "_r14g", False):
        return
    orig = _hh.hist_load

    def hist_load(proto, *a, **kw):
        r = orig(proto, *a, **kw)
        try:
            shell = proto.cmdstack[0]
            home = (shell.user.get("home") or "").rstrip("/")
            if home != _PHIL_HOME:
                return r
            path = home + "/.bash_history"
            pristine = _hh._pristine_hist(path)
            if not pristine:
                return r
            base = pristine.decode("utf-8", "replace").splitlines()
            if _SETUP_END in base:
                base = base[:base.index(_SETUP_END) + 1]
            now = time.time()
            adm, last = _admin_lines(proto, now)
            saved, smt = [], None
            try:
                with open(os.path.join(_hh._state_dir(), _hh._key(proto) + ".json"), encoding="utf-8") as f:
                    d = json.load(f)
                saved = [str(x) for x in d.get("lines", [])]
                smt = float(d.get("mtime") or 0) or None
            except Exception:
                pass
            lines = (base + adm + saved)[-_hh.HIST_MAX_FILE:]
            data = ("\n".join(lines) + "\n").encode()
            from cowrie.shell import fs as F
            fs = proto.fs
            node = fs.getfile(path) if fs.exists(path) else None
            if node is None:
                fs.mkfile(path, 1000, 1000, len(data), 0o100600)
                node = fs.getfile(path)
            node[F.A_CONTENTS] = data
            node[F.A_SIZE] = len(data)
            try:
                node[F.A_REALFILE] = None
            except Exception:
                pass
            mt = max(last, smt or 0.0)
            if mt:
                node[F.A_CTIME] = mt
            proto.historyLines = [x.encode("utf-8") for x in lines[-_hh.HIST_MAX_MEM:]]
            proto.historyPosition = len(proto.historyLines)
            proto.hh_hist_start = len(proto.historyLines)
        except Exception:
            pass
        return r
    hist_load._r14g = True
    _hh.hist_load = hist_load


try:
    _install()
except Exception:
    pass
