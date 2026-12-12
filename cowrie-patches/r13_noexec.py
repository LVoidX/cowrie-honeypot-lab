"""lab realism patch r13: noexec on the dirs a user can write (/home, /tmp, /var/tmp, /dev/shm).

The fake host's fstab self-bind-mounts /home, /tmp and /var/tmp with nosuid,nodev,noexec and remounts /dev/shm
noexec (dfmount / proc_dynamic / sysextra / build_fs show it everywhere: mount, findmnt, /proc/mounts, mountinfo,
lsblk MOUNTPOINTS, systemd *.mount units, the boot journal). This module makes exec agree with that table:

  ./x, /tmp/x, ~/x, a PATH hit in ~/bin   -bash: ./x: Permission denied          (rc 126, scripts too: the kernel
                                                                                   refuses execve before #! matters)
  sudo /tmp/x                             sudo: unable to execute /tmp/x: Permission denied   (rc 1)
  test -x / [ -x ] / which / type          false / not found (access(X_OK) is EACCES on a noexec mount, even for root)
  bash x.sh, sh x.sh, python3 x.py        still work (that is reading, not exec)
  a symlink in /tmp to /usr/bin/ls        runs (the target's mount decides)

Installed after r12_elf: an x86 ELF somewhere executable (/root, /usr/local/bin via sudo, /opt ...) keeps the
r12b static reading (constant-print programs print, the rest exit 0 silently)."""
from __future__ import annotations

from cowrie.shell.command import HoneyPotCommand

commands: dict = {}

NOEXEC = ("/home", "/tmp", "/var/tmp", "/dev/shm")
try:
    from cowrie.commands import dfmount as _dm
    NOEXEC = tuple(getattr(_dm, "NOEXEC", NOEXEC))
except Exception:  # pragma: no cover
    pass


def _under(path: str) -> bool:
    return any(path == m or path.startswith(m + "/") for m in NOEXEC)


def realpath(fs, path: str, depth: int = 0) -> str:
    """Follow symlinks in every component (the kernel resolves the whole path before it checks the mount)."""
    from cowrie.shell import fs as F
    if depth > 40:
        return path
    parts = [p for p in path.split("/") if p]
    cur = ""
    for i, p in enumerate(parts):
        nxt = f"{cur}/{p}"
        try:
            node = fs.getfile(nxt, follow_symlinks=False)
        except Exception:
            node = None
        if node is not None and node[F.A_TYPE] == F.T_LINK and node[F.A_TARGET]:
            tgt = node[F.A_TARGET]
            base = tgt if tgt.startswith("/") else f"{cur}/{tgt}"
            rest = "/".join(parts[i + 1:])
            return realpath(fs, fs.resolve_path(base + ("/" + rest if rest else ""), "/"), depth + 1)
        cur = nxt
    return cur or "/"


def noexec_file(fs, path: str) -> bool:
    """True when execve(path) fails with EACCES because the file lives on a noexec mount."""
    try:
        if not fs.isfile(path):
            return False
        return _under(realpath(fs, path))
    except Exception:
        return False


def _denied(name: str, path: str):
    class Command_noexec(HoneyPotCommand):
        hh_noexec_path = path

        def call(self):
            self.errorWrite(f"{self.shell.error_prefix()}{name}: Permission denied\n")
            self.exit_code = 126
    return Command_noexec


# ------------------------------------------------------------------------------------------- install
def _install_fs():
    from cowrie.shell.fs import HoneyPotFilesystem as FS
    if getattr(FS.is_executable, "_r13", False):
        return
    orig = FS.is_executable

    def is_executable(self, path, uid, gid):
        if noexec_file(self, path):
            return False
        return orig(self, path, uid, gid)
    is_executable._r13 = True
    FS.is_executable = is_executable


def _install_getcommand():
    """cowrie.shell.protocol imports the command modules half-way through loading itself, so the protocol class
    may not exist yet: retry once the reactor runs."""
    import sys
    P = sys.modules.get("cowrie.shell.protocol")
    base = getattr(P, "HoneyPotBaseProtocol", None) if P else None
    if base is None:
        from twisted.internet import reactor
        if not getattr(_install_getcommand, "_queued", False):
            _install_getcommand._queued = True
            reactor.callWhenRunning(_install_getcommand)
        return
    cls = next((c for c in base.__mro__ if "getCommand" in vars(c)), None)
    if cls is None or getattr(cls.getCommand, "_r13", False):
        return
    orig = cls.getCommand

    def getCommand(self, cmd, paths, cwd):
        try:
            if cmd and cmd.strip() and cmd not in self.commands:
                fs = self.fs
                if "/" in cmd:
                    p = fs.resolve_path(cmd, cwd)
                    if noexec_file(fs, p):
                        return _denied(cmd, p)
                    rp = realpath(fs, p) if fs.islink(p) else p
                    if rp != p and fs.isfile(rp):  # a symlink (any name) to a real command runs that command
                        hit = self._emulation(rp) if hasattr(self, "_emulation") else self.commands.get(rp)
                        if hit is not None:
                            return hit
                else:
                    first = None
                    for d in paths:
                        if not d:
                            continue
                        p = f"{fs.resolve_path(d, cwd)}/{cmd}"
                        if fs.exists(p) and not fs.isdir(p):
                            if noexec_file(fs, p):
                                first = first or p  # bash keeps looking for an executable one further down PATH
                                continue
                            if first:
                                return orig(self, p, paths, cwd)
                            break
                    else:
                        if first:
                            return _denied(first, first)
        except Exception:
            pass
        return orig(self, cmd, paths, cwd)
    getCommand._r13 = True
    cls.getCommand = getCommand


def _install_test():
    try:
        from cowrie.commands import test as TM
    except Exception:
        return
    if getattr(TM.Command_test._file_test, "_r13", False):
        return
    orig = TM.Command_test._file_test

    def _file_test(self, op, operand):
        if op == "-x" and operand:
            try:
                if noexec_file(self.protocol.fs, self.fs.resolve_path(operand, self.cwd)):
                    return False
            except Exception:
                pass
        return orig(self, op, operand)
    _file_test._r13 = True
    TM.Command_test._file_test = _file_test


def _install_sudo():
    try:
        from cowrie.commands import sudofix as SF
    except Exception:
        return
    klass = getattr(SF, "Command_sudo", None)
    if klass is None:
        return
    if getattr(klass, "_r13_noexec", False):
        return
    klass._r13_noexec = True
    orig_exec = klass.exec_command

    def exec_command(self, pp, cmdclass, *args):
        p = getattr(cmdclass, "hh_noexec_path", None)
        if p is None:
            inner = getattr(cmdclass, "hh_inner", None) or getattr(cmdclass, "__wrapped_cls__", None)
            p = getattr(inner, "hh_noexec_path", None)
        if p:
            self._fail(f"unable to execute {p}: Permission denied")
            return None
        return orig_exec(self, pp, cmdclass, *args)
    klass.exec_command = exec_command


for _f in (_install_fs, _install_getcommand, _install_test, _install_sudo):
    try:
        _f()
    except Exception:  # pragma: no cover
        pass
