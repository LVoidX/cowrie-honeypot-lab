"""lab round 14: sbin commands only through PATH, plus the systemd-sysv symlinks.

1. Cowrie's getCommand returns self.commands[name] for a bare name before it looks at PATH, so `reboot` as mark
   "rebooted" although `type reboot` said not found (mark's Debian PATH has no sbin). Now a bare name whose program
   lives in /sbin or /usr/sbin and is not reachable through $PATH gives "-bash: X: command not found" like bash.
2. /usr/sbin/{init,halt,poweroff,reboot,runlevel,shutdown,telinit} were missing although `ps` shows /sbin/init and
   dpkg -L systemd-sysv lists them (audit #15: `file /sbin/init` -> No such file).
"""
from __future__ import annotations

import posixpath

from cowrie.shell import fs as F

commands: dict = {}

SYSV = {"init": "/lib/systemd/systemd", "halt": "/bin/systemctl", "poweroff": "/bin/systemctl",
        "reboot": "/bin/systemctl", "runlevel": "/bin/systemctl", "shutdown": "/bin/systemctl",
        "telinit": "/bin/systemctl"}
SYSV_MTIME = 1777248000.0  # 2026-04-27, same day as the systemd 252.39 package files


def _add_links():
    from cowrie.core import honeyfs

    tree = honeyfs.get_tree()

    def child(d, name):
        for c in d[F.A_CONTENTS] or []:
            if c[F.A_NAME] == name:
                return c
        return None

    d = tree
    for part in ("usr", "sbin"):
        d = child(d, part)
        if d is None or d[F.A_TYPE] != F.T_DIR:
            return
    for name, tgt in SYSV.items():
        if child(d, name) is None:
            d[F.A_CONTENTS].append([name, F.T_LINK, 0, 0, len(tgt), 0o120777, SYSV_MTIME, [], tgt, None])
    m = tree
    for part in ("usr", "share", "man", "man8"):
        m = child(m, part)
        if m is None or m[F.A_TYPE] != F.T_DIR:
            return
    for name in ("poweroff.8.gz", "reboot.8.gz"):   # systemd-sysv ships these as links to halt.8.gz
        c = child(m, name)
        if c is not None and c[F.A_TYPE] != F.T_LINK and child(m, "halt.8.gz") is not None:
            c[F.A_TYPE], c[F.A_SIZE], c[F.A_MODE], c[F.A_TARGET] = F.T_LINK, 9, 0o120777, "halt.8.gz"
            c[F.A_REALFILE] = None
            c[F.A_CONTENTS] = []


try:
    _add_links()
except Exception:
    pass


SBIN = ("/usr/sbin", "/sbin", "/usr/local/sbin")
BIN = ("/usr/bin", "/bin", "/usr/local/bin", "/usr/games", "/usr/local/games")


def _install_getcommand():
    from cowrie.shell import protocol as P

    cls = getattr(P, "HoneyPotBaseProtocol", None)
    if cls is None or getattr(cls.getCommand, "_hh_r14path", False):
        return
    orig = cls.getCommand

    def _reachable(self, cmd, paths, cwd):
        for x in paths or []:
            if not x:
                continue
            try:
                d = self.fs.resolve_path(x, cwd)
            except Exception:
                d = x
            if self.fs.exists(f"{d.rstrip('/')}/{cmd}") or f"{d.rstrip('/')}/{cmd}" in self.commands:
                return True
            # /bin and /usr/bin are one directory (merged /usr): a command registered under either counts
            if d in BIN and any(f"{b}/{cmd}" in self.commands for b in ("/bin", "/usr/bin")):
                return True
        return False

    def getCommand(self, cmd, paths, cwd):
        try:
            if cmd and "/" not in cmd and cmd in self.commands:
                in_sbin = any(f"{s}/{cmd}" in self.commands or self.fs.exists(f"{s}/{cmd}") for s in SBIN)
                in_bin = any(f"{b}/{cmd}" in self.commands or self.fs.exists(f"{b}/{cmd}") for b in BIN)
                if in_sbin and not in_bin and not _reachable(self, cmd, paths, cwd):
                    return None
        except Exception:
            pass
        return orig(self, cmd, paths, cwd)

    getCommand._hh_r14path = True
    cls.getCommand = getCommand


try:
    from cowrie.shell import protocol as _P

    if getattr(_P, "HoneyPotBaseProtocol", None) is None:
        raise ImportError
    _install_getcommand()
except Exception:
    try:
        from twisted.internet import reactor

        reactor.callWhenRunning(_install_getcommand)
    except Exception:
        pass


# ============================================================ systemd 252 halt/poweroff/reboot/shutdown/runlevel/telinit/init
# (stock Cowrie printed the SysVinit "Usage: shutdown [-akrhHPfnc]" text and a "going down NOW!" banner: a known tell)
import time as _time

from cowrie.shell.command import HoneyPotCommand as _HPC

_HALT_HELP = """{n} [OPTIONS...]{arg}

{what} the system.

Options:
     --help      Show this help
     --halt      Halt the machine
  -p --poweroff  Switch off the machine
     --reboot    Reboot the machine
  -f --force     Force immediate halt/power-off/reboot
  -w --wtmp-only Don't halt/power-off/reboot, just write wtmp record
  -d --no-wtmp   Don't write wtmp record
     --no-wall   Don't send wall message before halt/power-off/reboot

See the halt(8) man page for details.
"""
_SHUTDOWN_HELP = """shutdown [OPTIONS...] [TIME] [WALL...]

Shut down the system.

Options:
     --help      Show this help
  -H --halt      Halt the machine
  -P --poweroff  Power-off the machine
  -r --reboot    Reboot the machine
  -h             Equivalent to --poweroff, overridden by --halt
  -k             Don't halt/power-off/reboot, just send warnings
     --no-wall   Don't send wall message before halt/power-off/reboot
  -c             Cancel a pending shutdown
     --show      Show pending shutdown

See the shutdown(8) man page for details.
"""
_RUNLEVEL_HELP = """runlevel [OPTIONS...]

Prints the previous and current runlevel of the init system.

Options:
     --help      Show this help

See the runlevel(8) man page for details.
"""
_TELINIT_HELP = """telinit [OPTIONS...] COMMAND

Send control commands to the init daemon.

Options:
     --help      Show this help
     --no-wall   Don't send wall message before halt/power-off/reboot

Commands:
  0              Power-off the machine
  6              Reboot the machine
  2, 3, 4, 5     Start runlevelX.target unit
  1, s, S        Enter rescue mode
  q, Q           Reload init daemon configuration
  u, U           Reexecute init daemon

See the telinit(8) man page for details.
"""
_SCHED: dict = {}   # pending `shutdown` (process-wide like logind): t, verb, call


def _fmt(t):
    return _time.strftime("%a %Y-%m-%d %H:%M:%S UTC", _time.gmtime(t))


class _SysdCompat(_HPC):
    name = "halt"

    @property
    def is_root(self):
        try:
            u = getattr(self, "user", None)
            if isinstance(u, dict) and "uid" in u:
                return int(u.get("uid") or 0) == 0
            return int(self.protocol.user.uid) == 0
        except Exception:
            return False

    @property
    def argv0(self):
        return getattr(getattr(self, "pp", None), "argv0", None) or ""

    def _go_down(self):
        """The machine goes away: the connection drops without an exit status, as sshd is killed."""
        self.write("")

        def drop():
            try:
                self.protocol.terminal.transport.session.conn.transport.transport.loseConnection()
                return
            except Exception:
                pass
            try:
                self.protocol.terminal.loseConnection()
                return
            except Exception:
                pass
            self.protocol.end_process(0)

        self.callLater(1.2, drop)

    def handle_CTRL_C(self):
        pass

    def _bad_opt(self, a):
        if a.startswith("--"):
            self.errorWrite(f"{self.name}: unrecognized option '{a}'\n")
        else:
            self.errorWrite(f"{self.name}: invalid option -- '{a[1:2]}'\n")
        self.exit_code = 1


class Command_sd_halt(_SysdCompat):
    """halt / poweroff / reboot (argv0 decides, like systemctl)."""
    OPTS = {"--help", "--halt", "-p", "--poweroff", "--reboot", "-f", "--force", "-w", "--wtmp-only", "-d",
            "--no-wtmp", "--no-wall", "-n"}

    def start(self):
        self.name = posixpath.basename(getattr(self, "argv0", "") or self.name) or self.name
        action = {"poweroff": "poweroff", "reboot": "reboot"}.get(self.name, "halt")
        wtmp_only = False
        for a in self.args:
            if a == "--help":
                what = {"reboot": "Reboot", "poweroff": "Power off"}.get(action, "Halt")
                self.write(_HALT_HELP.format(n=self.name, arg=" [ARG]" if action == "reboot" else "", what=what))
                self.exit()
                return
            if a in ("--halt",):
                action = "halt"
            elif a in ("-p", "--poweroff"):
                action = "poweroff" if action != "reboot" else action
            elif a == "--reboot":
                action = "reboot"
            elif a in ("-w", "--wtmp-only"):
                wtmp_only = True
            elif a.startswith("-") and a not in self.OPTS and not (a.startswith("-") and len(a) > 2 and not a.startswith("--")
                                                                    and all(("-" + c) in self.OPTS for c in a[1:])):
                self._bad_opt(a)
                self.exit()
                return
        if wtmp_only:
            self.exit()
            return
        if not self.is_root:
            verb = {"reboot": "Reboot", "poweroff": "PowerOff", "halt": "Halt"}[action]
            self.errorWrite(f"Call to {verb} failed: Interactive authentication required.\n")
            self.exit_code = 1
            self.exit()
            return
        self._go_down()


class Command_sd_shutdown(_SysdCompat):
    name = "shutdown"

    def start(self):
        action, cancel, show, warn_only, rest = "poweroff", False, False, False, []
        for a in self.args:
            if a == "--help":
                self.write(_SHUTDOWN_HELP)
                self.exit()
                return
            if a in ("-H", "--halt"):
                action = "halt"
            elif a in ("-P", "--poweroff"):
                action = "poweroff" if action != "halt" else action
            elif a in ("-r", "--reboot"):
                action = "reboot"
            elif a == "-h":
                action = "poweroff" if action != "halt" else action
            elif a == "-k":
                warn_only = True
            elif a == "-c":
                cancel = True
            elif a == "--show":
                show = True
            elif a in ("--no-wall", "-f", "-F", "-n", "-a", "-t"):
                pass
            elif a.startswith("-") and a != "-":
                if len(a) > 2 and not a.startswith("--") and all(c in "HPrhkcfFna" for c in a[1:]):
                    for c in a[1:]:
                        action = {"H": "halt", "r": "reboot"}.get(c, action)
                        cancel = cancel or c == "c"
                        warn_only = warn_only or c == "k"
                    continue
                self._bad_opt(a)
                self.exit()
                return
            else:
                rest.append(a)
        now = _time.time()
        if show:
            p = _SCHED.get("t")
            if p:
                self.write(f"Shutdown scheduled for {_fmt(p)}, use 'shutdown -c' to cancel.\n")
            else:
                self.errorWrite("No scheduled shutdown.\n")
                self.exit_code = 1
            self.exit()
            return
        if not self.is_root:
            self.errorWrite("Failed to set wall message, ignoring: Interactive authentication required.\n")
            self.errorWrite(("Failed to talk to shutdownd, shutdown cancelled: Interactive authentication required.\n"
                             if cancel else
                             "Call to ScheduleShutdown failed: Interactive authentication required.\n"))
            self.exit_code = 1
            self.exit()
            return
        if cancel:
            c = _SCHED.pop("call", None)
            _SCHED.clear()
            try:
                if c is not None and c.active():
                    c.cancel()
            except Exception:
                pass
            self.exit()
            return
        when = rest[0] if rest else "+1"
        if when == "now":
            t = now
        elif when.startswith("+") and when[1:].isdigit():
            t = now + 60 * int(when[1:])
        elif len(when) in (4, 5) and when.replace(":", "").isdigit() and ":" in when:
            hh, mm = when.split(":")
            if int(hh) > 23 or int(mm) > 59:
                self.errorWrite(f"Failed to parse time specification: {when}\n")
                self.exit_code = 1
                self.exit()
                return
            day = now - now % 86400
            t = day + int(hh) * 3600 + int(mm) * 60
            if t <= now:
                t += 86400
        else:
            self.errorWrite(f"Failed to parse time specification: {when}\n")
            self.exit_code = 1
            self.exit()
            return
        if t <= now + 0.5 and not warn_only:
            self._go_down()
            return
        if warn_only:
            self.exit()
            return
        if t - now < 300:
            pass  # logind: no further logins (nologin) from here on; nothing to show
        verb = {"reboot": "reboot", "halt": "halt", "poweroff": "power off"}[action]
        try:
            from cowrie.shell import procdyn as _pd
            tty = _pd.tty_of(self.protocol)
        except Exception:
            tty = "pts/0"
        host = getattr(self.protocol, "hostname", "bkp-node-04")
        self.write(f"\nBroadcast message from root@{host} on {tty} ({_fmt(now)}):\n\n"
                   f"The system will {verb} at {_fmt(t)}!\n\n")
        self.write(f"{'Reboot' if action == 'reboot' else 'Shutdown'} scheduled for {_fmt(t)}, use 'shutdown -c' to cancel.\n")
        old = _SCHED.get("call")
        try:
            if old is not None and old.active():
                old.cancel()
        except Exception:
            pass
        _SCHED.clear()
        _SCHED["t"] = t
        _SCHED["verb"] = verb
        proto = self.protocol

        def fire():
            _SCHED.clear()
            try:
                proto.terminal.transport.session.conn.transport.transport.loseConnection()
            except Exception:
                try:
                    proto.end_process(0)
                except Exception:
                    pass

        try:
            from twisted.internet import reactor

            _SCHED["call"] = reactor.callLater(max(1.0, t - now), fire)
        except Exception:
            pass
        self.exit()


class Command_sd_runlevel(_SysdCompat):
    name = "runlevel"

    def start(self):
        for a in self.args:
            if a == "--help":
                self.write(_RUNLEVEL_HELP)
                self.exit()
                return
            if a.startswith("-"):
                self._bad_opt(a)
                self.exit()
                return
        if self.args:
            self.errorWrite("Too many arguments.\n")
            self.exit_code = 1
            self.exit()
            return
        self.write("N 5\n")
        self.exit()


class Command_sd_telinit(_SysdCompat):
    name = "telinit"

    def start(self):
        self.name = posixpath.basename(getattr(self, "argv0", "") or self.name) or self.name
        ops = []
        for a in self.args:
            if a == "--help":
                self.write(_TELINIT_HELP.replace("telinit [OPTIONS", self.name + " [OPTIONS", 1)
                           .replace("See the telinit(8)", f"See the {self.name}(8)" if self.name == "telinit" else "See the telinit(8)"))
                self.exit()
                return
            if a == "--no-wall":
                continue
            if a.startswith("-") and a != "-":
                self._bad_opt(a)
                self.exit()
                return
            ops.append(a)
        if not ops:  # (init that is not PID 1 execs systemctl, which parses it like telinit)
            self.errorWrite(f"{self.name}: required argument missing.\n")
            self.exit_code = 1
            self.exit()
            return
        if len(ops) > 1:
            self.errorWrite("Too many arguments.\n")
            self.exit_code = 1
            self.exit()
            return
        op = ops[0]
        if len(op) != 1 or op not in "0123456sSqQuU":
            self.errorWrite("Unknown command '%s'.\n" % op)
            self.exit_code = 1
            self.exit()
            return
        if not self.is_root:
            what = {"0": "PowerOff", "6": "Reboot"}.get(op)
            if what:
                self.errorWrite(f"Call to {what} failed: Interactive authentication required.\n")
            elif op in "qQ":
                self.errorWrite("Failed to reload daemon: Interactive authentication required.\n")
            elif op in "uU":
                self.errorWrite("Failed to reexecute daemon: Interactive authentication required.\n")
            else:
                tgt = {"1": "rescue", "s": "rescue", "S": "rescue", "2": "multi-user", "3": "multi-user",
                       "4": "multi-user", "5": "graphical"}[op]
                self.errorWrite(f"Failed to start {tgt}.target: Interactive authentication required.\n"
                                f"See system logs and 'systemctl status {tgt}.target' for details.\n")
            self.exit_code = 1
            self.exit()
            return
        if op in "06":
            self._go_down()
            return
        self.exit()


class Command_sd_init(Command_sd_telinit):
    """/sbin/init = systemd: --version/--help like systemd, runlevel arguments like telinit."""
    name = "init"

    def start(self):
        self.name = "init"
        if self.args and self.args[0] == "--version":
            cls = self.protocol.getCommand("/lib/systemd/systemd", ["/lib/systemd"], "/")
            if cls is not None and cls is not Command_sd_init:
                try:
                    from cowrie.shell import command as _cmd  # noqa: F401
                    c = cls(self.protocol, *self.args)
                    c.environ = getattr(self, "environ", {})
                    try:
                        c.argv0 = "/lib/systemd/systemd"
                    except Exception:
                        pass
                    c.write, c.errorWrite = self.write, self.errorWrite
                    c.exit = lambda *a, **k: None
                    c.start()
                    self.exit_code = getattr(c, "exit_code", 0) or 0
                except Exception:
                    if self.args[0] == "--version":
                        self.write("systemd 252 (252.39-1~deb12u2)\n")
                self.exit()
                return
        super().start()


for _p in ("halt", "poweroff", "reboot"):
    for _d in ("", "/sbin/", "/usr/sbin/"):
        commands[_d + _p] = Command_sd_halt
for _d in ("", "/sbin/", "/usr/sbin/"):
    commands[_d + "shutdown"] = Command_sd_shutdown
    commands[_d + "runlevel"] = Command_sd_runlevel
    commands[_d + "telinit"] = Command_sd_telinit
    commands[_d + "init"] = Command_sd_init


# ============================================================ /sys/class/net/eth0/* were empty
# persona.py writes them to honeyfs under .../0000:00:03.0/virtio1/net/eth0, r12_proc then moves the node to
# .../0000:00:01.0/virtio0/net/eth0 (MSI-X layout) and cowrie no longer finds the honeyfs file -> every attribute
# read as "" (only statistics/* worked, they are dynamic). Serve them from the old honeyfs path.
_NIC_NEW = ["sys", "devices", "pci0000:00", "0000:00:01.0", "virtio0", "net", "eth0"]
_NIC_OLD = "/sys/devices/pci0000:00/0000:00:03.0/virtio1/net/eth0/"


def _honeyfs():
    try:
        from cowrie.core.config import CowrieConfig
        return CowrieConfig.get("honeypot", "contents_path", fallback="honeyfs").rstrip("/")
    except Exception:
        return "honeyfs"
_NOTSUP = {"phys_port_id", "phys_port_name", "phys_switch_id"}


# dpkg .list order: dpkg-deb writes data.tar in tree order with every symlink moved to the end, and dpkg keeps that
# order in info/<pkg>.list (checked on all 213 packages of a real Debian 12: 212 match). Ours were plain sorted.
_LOCAL_CACHE = {}
_USRMERGE = {"/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32"}


def _dpkg_list_order(fs, path):
    from cowrie.shell import fs as F
    node = fs.getfile(path, follow_symlinks=False)
    if node is None or node[F.A_TYPE] != F.T_FILE:
        return None
    raw = None
    if node[F.A_REALFILE]:
        with open(node[F.A_REALFILE], "rb") as f:
            raw = f.read()
    elif isinstance(node[F.A_CONTENTS], (bytes, bytearray)):
        raw = bytes(node[F.A_CONTENTS])
    if not raw:
        return None
    key = (path, hash(raw))
    hit = _LOCAL_CACHE.get(key)
    if hit is not None:
        return hit
    lines = raw.decode("utf-8", "replace").split("\n")
    tail = lines[-1] == ""
    if tail:
        lines = lines[:-1]
    head = [x for x in lines if x == "/."]
    rest = [x for x in lines if x != "/."]
    parents = {posixpath.dirname(x) for x in rest}
    links = []
    for x in rest:
        if x in parents or x in _USRMERGE:
            continue
        try:
            n = fs.getfile(x, follow_symlinks=False)
        except Exception:
            n = None
        if n is not None and n[F.A_TYPE] == F.T_LINK:
            links.append(x)
    ls = set(links)
    k = lambda x: [c.encode() for c in x.split("/")]
    out = head + sorted([x for x in rest if x not in ls], key=k) + sorted(links, key=k)
    r = ("\n".join(out) + ("\n" if tail else "")).encode()
    if len(_LOCAL_CACHE) > 400:
        _LOCAL_CACHE.clear()
    _LOCAL_CACHE[key] = r
    return r


def _install_sysnet():
    from cowrie.shell import procdyn as _pdm

    o = _pdm._x_contents
    if getattr(o, "_hh_r14", False):
        return

    def _x_contents(self, p, pieces):
        if (len(pieces) >= 3 and pieces[0] == "sys" and pieces[-2] == "eth0" and pieces[-1] not in _NOTSUP
                and (pieces[:-1] == _NIC_NEW or pieces[:-1] == ["sys", "class", "net", "eth0"])):
            try:
                with open(_honeyfs() + _NIC_OLD + pieces[-1], "rb") as f:
                    return f.read()
            except OSError:
                pass
        if (len(pieces) == 5 and pieces[:4] == ["var", "lib", "dpkg", "info"] and pieces[4].endswith(".list")):
            try:
                r = _dpkg_list_order(self.fs, "/" + "/".join(pieces))
                if r is not None:
                    return r
            except Exception:
                pass
        return o(self, p, pieces)

    _x_contents._hh_r14 = True
    _pdm._x_contents = _x_contents


try:
    _install_sysnet()
except Exception:
    try:
        from twisted.internet import reactor

        reactor.callWhenRunning(_install_sysnet)
    except Exception:
        pass


# ============================================================ interactive bash names itself by basename in errors
# `sudo -s` runs the shell as /bin/bash ($0 = /bin/bash), but an interactive bash reports "bash: foox: command not
# found"; only a non-interactive one keeps the path ("/bin/bash: line 1: ...").
def _install_errprefix():
    from cowrie.shell.honeypot import HoneyPotShell as _HS

    o = _HS.error_prefix
    if getattr(o, "_hh_r14", False):
        return

    def error_prefix(self):
        r = o(self)
        n = getattr(self, "name", "") or ""
        if n.startswith("/") and getattr(self, "interactive", False) and r.startswith(n + ": ") \
                and not getattr(self, "line_numbers", False):
            r = posixpath.basename(n) + r[len(n):]
        return r

    error_prefix._hh_r14 = True
    _HS.error_prefix = error_prefix


try:
    _install_errprefix()
except Exception:
    try:
        from twisted.internet import reactor

        reactor.callWhenRunning(_install_errprefix)
    except Exception:
        pass


# ============================================================ `su` without "-" starts a non-login bash
# Stock su built its shell like the SSH login shell ($0 "-bash", "logout" on exit, login_shell on). Real `su` /
# `sudo su`: $0 "bash", "exit"; `su -` / `su -l`: "-bash", "logout".
def _install_su():
    from cowrie.commands import su as _su

    C = _su.Command_su
    o = C.interactive_shell_as_user
    if getattr(o, "_hh_r14", False):
        return

    def interactive_shell_as_user(self, effective_user, login_shell, preserve_env):
        r = o(self, effective_user, login_shell, preserve_env)
        if not login_shell:
            try:
                sh = self.protocol.cmdstack[-1]
                if getattr(sh, "name", None) == "-bash":
                    sh.name = "bash"
            except Exception:
                pass
        return r

    interactive_shell_as_user._hh_r14 = True
    C.interactive_shell_as_user = interactive_shell_as_user


try:
    _install_su()
except Exception:
    try:
        from twisted.internet import reactor

        reactor.callWhenRunning(_install_su)
    except Exception:
        pass


# ============================================================ xargs' commands write where xargs' stdout/stderr go
# xargs queues its commands as shell statements; they ran with the SHELL's fds, so `... | xargs ls > /dev/null` or
# `xargs cmd 2>/dev/null > out.txt` still printed to the terminal. Their stdout/stderr now follow xargs' own
# redirections (file / /dev/null / closed) while they run; pipes into a next stage already worked and are left alone.
def _install_xargs():
    from cowrie.commands import r12_coreutils_shell as _r12
    from cowrie.shell import honeypot as _hp
    from cowrie.shell import pipe as _pipe

    C = _r12.Command_xargs
    o = C._go
    if getattr(o, "_hh_r14", False):
        return

    def _go(self, data):
        sh = self.shell
        n0 = len(sh.cmdpending)
        o(self, data)
        added = len(sh.cmdpending) - n0
        tg = getattr(self.pp, "targets", None)
        if added <= 0 or not isinstance(tg, dict):
            return
        saved = sh.fds
        new = dict(saved)
        hit = False
        for fd in (1, 2):
            t = tg.get(fd)
            if t == saved.get(fd):
                continue
            if t is None:
                new.pop(fd, None)
                hit = True
            elif t[0] in (_pipe.FD_FILE, _pipe.FD_DEVNULL):
                new[fd] = t
                hit = True
        if not hit:
            return

        def restore():
            fds = dict(sh.fds)
            for fd in (1, 2):
                if saved.get(fd) is None:
                    fds.pop(fd, None)
                else:
                    fds[fd] = saved[fd]
            sh.fds = fds

        def restore_and_continue():
            restore()
            sh._advance()

        sh.fds = new
        sh.cmdpending.insert(added, _hp._Continuation(restore_and_continue, on_discard=restore))

    _go._hh_r14 = True
    C._go = _go


try:
    _install_xargs()
except Exception:
    try:
        from twisted.internet import reactor

        reactor.callWhenRunning(_install_xargs)
    except Exception:
        pass
