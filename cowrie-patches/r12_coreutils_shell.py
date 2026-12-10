# lab realism patch, round 12 (2026-12-10): COREUTILS + SHELL indicators of audits/sweep-10.md.
# Installed as src/cowrie/commands/r12_coreutils_shell.py, listed in command_modules just before "netfw"
# (after every older module, so its commands override theirs). Everything here is new code or a subclass /
# wrapper of an older module; the shared patch files are not edited.
#   #28 tar: create/list/extract/append real archives in the fake fs (gzip/bzip2/xz), GNU tar 1.34 messages
#   #29 xargs: -n/-L/-I/-0/-d/-r/-t/-E/-a, GNU input quoting, one command per batch
#   #30 shuf -i LO-HI (-i took no argument)
#   #31 rm -v prints the operand as given ('/tmp/zz1'), -r -v lists the files inside too
#   #32 test/[ -r -w -x follow the Unix permissions for non-root users
#   #33 ln: fs.protected_hardlinks=1 (EPERM for a hard link to a file you neither own nor may read+write)
#   #37 date honours TZ (zoneinfo names, POSIX "ABC[+-]h[:mm]" strings, TZ=XYZ -> XYZ at UTC), -u
#   #38 date -d '[next|last|this] monday' (+ abbreviations, optional time after it)
#   #39 echo: bash's echo builtin escapes (\0nnn octal, \xHH, \uHHHH, \c, \e), /usr/bin/echo = coreutils echo
#   #41 stty size / -a use the session's real window size (= $COLUMNS $LINES, tput)
#   #42 perl POSIX::uname() in list context (print), last field in scalar context
#   #43 readonly enforced for NAME=value (alone or before a command) and export NAME=value
#   #44 coproc [NAME] command: runs it, "[1] PID", NAME=(63 60), NAME_PID, read -u ${NAME[0]} gets its output
#   #45 select NAME [in WORDS]; do ...; done: menu + PS3 on stderr, REPLY, break, EOF ends with a newline
#   #46 enable -n NAME disables a builtin (lookup goes to PATH, type/enable see it), enable NAME restores it
#   #47 a disowned background job stays in ps (child of the shell) until it ends
from __future__ import annotations

import bz2
import datetime as _dt
import fnmatch
import gzip
import io
import lzma
import posixpath
import re
import shlex
import stat as _stat
import tarfile
import time
import traceback

from twisted.logger import Logger

from cowrie.shell import fs as F
from cowrie.shell.command import HoneyPotCommand
from cowrie.commands.sysextra import Base
from cowrie.commands.binstubs import B as _BinB

commands: dict = {}
_log = Logger()


def _safe(fn):
    """Run a module-level patch step; never let it break the import of this module."""
    try:
        fn()
    except Exception:
        _log.error("r12_coreutils_shell: patch step {n} failed: {e}", n=getattr(fn, "__name__", "?"),
                   e=traceback.format_exc())


def quoteaf(s: str) -> str:
    """coreutils quoteaf() (shell-escape-always style): '...' with embedded ' as '\\''."""
    if "'" not in s:
        return f"'{s}'"
    return "'" + s.replace("'", "'\\''") + "'"


def _owner(shell):
    try:
        from cowrie.shell import hh_shell as HH
        return HH.owner(shell)
    except Exception:
        return shell


def _umask(cmd) -> int:
    try:
        from cowrie.commands import shellbits as SB
        return int(SB._state(_owner(cmd.shell))["umask"])
    except Exception:
        return 0o022


def _term_size(cmd):
    try:
        ws = cmd.protocol.user.windowSize
        return max(int(ws[0]), 1), max(int(ws[1]), 1)
    except Exception:
        return 24, 80


# ===================================================================================================== time zones
def tz_for(value):
    """(tzinfo) for a TZ environment value the way glibc reads it; None = UTC."""
    if value is None:
        return None
    v = str(value)
    if v == "":
        return None
    if v.startswith(":"):
        v = v[1:]
    if v and ".." not in v and not v.startswith("/") and re.fullmatch(r"[A-Za-z0-9_+\-/]+", v):
        try:
            import zoneinfo
            return zoneinfo.ZoneInfo(v)
        except Exception:
            pass
    if v.startswith("/usr/share/zoneinfo/"):
        try:
            import zoneinfo
            return zoneinfo.ZoneInfo(v[len("/usr/share/zoneinfo/"):])
        except Exception:
            pass
    m = re.match(r"^(<([^>]*)>|([A-Za-z]+))([+-]?)(\d{1,2})(?::(\d{1,2})(?::(\d{1,2}))?)?", v)
    if m and (m.group(2) is not None or len(m.group(3) or "") >= 3):
        name = m.group(2) if m.group(2) is not None else m.group(3)
        secs = int(m.group(5)) * 3600 + int(m.group(6) or 0) * 60 + int(m.group(7) or 0)
        if m.group(4) != "-":
            secs = -secs  # POSIX: "EST5" = five hours WEST of UTC
        try:
            return _dt.timezone(_dt.timedelta(seconds=secs), name)
        except Exception:
            return _dt.timezone.utc
    m = re.match(r"^(<([^>]*)>|([A-Za-z]{3,}))", v)
    if m:
        return _dt.timezone(_dt.timedelta(0), m.group(2) if m.group(2) is not None else m.group(3))
    return _dt.timezone(_dt.timedelta(0), "UTC")


def cmd_tz(cmd):
    try:
        return tz_for(cmd.environ.get("TZ"))
    except Exception:
        return None


def local_dt(cmd, epoch: float) -> _dt.datetime:
    tz = cmd_tz(cmd) or _dt.timezone.utc
    return _dt.datetime.fromtimestamp(float(epoch), _dt.timezone.utc).astimezone(tz)


# ===================================================================================================== #37 #38 date
_DATE_TZ = [None]  # the TZ of the date command running right now (the reactor is single-threaded)
_WEEKDAYS = {"sunday": 6, "sun": 6, "monday": 0, "mon": 0, "tuesday": 1, "tue": 1, "tues": 1, "wednesday": 2,
             "wed": 2, "wednes": 2, "thursday": 3, "thu": 3, "thur": 3, "thurs": 3, "friday": 4, "fri": 4,
             "saturday": 5, "sat": 5}
_ORD = {"next": 1, "last": -1, "this": 0, "first": 1}
_EXPLICIT_ZONE = re.compile(r"(?i)(^|\s)(utc|gmt|z|ut)(\s|$)|\d(z|[+-]\d{2}:?\d{2})(\s|$)|(^|\s)[+-]\d{4}(\s|$)")


def _date_patch():
    from cowrie.commands import textfix as TF
    if getattr(TF.parse_date, "_hh_r12", False):
        return
    orig = TF.parse_date

    def parse_date(s, now):
        tz = _DATE_TZ[0]
        text = " ".join(str(s).strip().lower().replace(",", " ").split())
        if text.startswith("@"):
            return orig(s, now)
        utc = _dt.timezone.utc
        local = tz is not None and not _EXPLICIT_ZONE.search(text)
        work = now.astimezone(tz).replace(tzinfo=utc) if local else now
        toks = text.split()
        wd = None
        rest = []
        i = 0
        while i < len(toks):
            w = toks[i]
            nxt = toks[i + 1].rstrip(".") if i + 1 < len(toks) else ""
            if wd is None and w in _ORD and nxt in _WEEKDAYS:
                wd = (_ORD[w], _WEEKDAYS[nxt])
                i += 2
                continue
            if wd is None and w.rstrip(".") in _WEEKDAYS:
                wd = (0, _WEEKDAYS[w.rstrip(".")])
                i += 1
                continue
            rest.append(w)
            i += 1
        if wd is not None:
            ordn, day = wd
            cur = work.weekday()
            delta = (day - cur + 7) % 7 + 7 * (ordn - (1 if (0 < ordn and cur != day) else 0))
            base = (work + _dt.timedelta(days=delta)).replace(hour=0, minute=0, second=0, microsecond=0)
            r = orig(" ".join(rest), base) if rest else base
        else:
            r = orig(s, work)
        if r is None:
            return None
        if local:
            try:
                return r.replace(tzinfo=None).replace(tzinfo=tz).astimezone(utc)
            except Exception:
                return r
        return r

    parse_date._hh_r12 = True
    TF.parse_date = parse_date

    class Command_date(TF.Command_date):
        def _utc_flag(self) -> bool:
            for a in self.args:
                if a in ("--utc", "--universal"):
                    return True
                if a.startswith("-") and not a.startswith("--"):
                    for ch in a[1:]:
                        if ch == "u":
                            return True
                        if ch in "dfrsI":
                            break
            return False

        def _call(self) -> None:
            tz = None if self._utc_flag() else cmd_tz(self)
            self._r12_tz = tz
            _DATE_TZ[0] = tz
            try:
                return super()._call()
            finally:
                _DATE_TZ[0] = None

        def fmt(self, t, f):
            tz = getattr(self, "_r12_tz", None)
            if tz is None:
                return super().fmt(t, f)
            lt = t.astimezone(tz)
            off = lt.utcoffset() or _dt.timedelta(0)
            secs = int(off.total_seconds())
            sign = "-" if secs < 0 else "+"
            secs = abs(secs)
            hh, mm, ss = secs // 3600, (secs % 3600) // 60, secs % 60
            name = lt.tzname() or "UTC"
            f = f.replace("+0000", "%z").replace("+00:00", "%:z")

            def conv(m):
                c = m.group(1)
                if c is None:
                    return m.group(0)
                if c == "Z":
                    return name.replace("%", "%%")
                if c == "z":
                    return f"{sign}{hh:02d}{mm:02d}"
                if c == ":z":
                    return f"{sign}{hh:02d}:{mm:02d}"
                if c == "::z":
                    return f"{sign}{hh:02d}:{mm:02d}:{ss:02d}"
                if c == ":::z":
                    return f"{sign}{hh:02d}" + (f":{mm:02d}" if mm or ss else "")
                return m.group(0)

            f2 = re.sub(r"%%|%(:::z|::z|:z|z|Z)", conv, f)
            return super().fmt(lt, f2)

    for n in ("date", "/usr/bin/date", "/bin/date"):
        commands[n] = Command_date


_safe(_date_patch)


# ===================================================================================================== #39 echo
def _echo_escapes(data: bytes, coreutils: bool):
    """Process echo -e escapes. Returns (bytes, stopped_by_backslash_c)."""
    out = bytearray()
    i, n = 0, len(data)
    while i < n:
        c = data[i]
        if c != 0x5C or i + 1 >= n:
            out.append(c)
            i += 1
            continue
        e = chr(data[i + 1])
        i += 2
        simple = {"a": 7, "b": 8, "e": 27, "E": 27, "f": 12, "n": 10, "r": 13, "t": 9, "v": 11, "\\": 92}
        if e in simple and not (coreutils and e == "E"):
            out.append(simple[e])
        elif e == "c":
            return bytes(out), True
        elif e == "0" or (coreutils and e in "1234567"):
            v = 0 if e == "0" else ord(e) - 48
            k = 0
            while i < n and k < (3 if e == "0" else 2) and 48 <= data[i] <= 55:
                v = v * 8 + data[i] - 48
                i += 1
                k += 1
            out.append(v & 0xFF)
        elif e == "x":
            v, k = 0, 0
            while i < n and k < 2 and chr(data[i]) in "0123456789abcdefABCDEF":
                v = v * 16 + int(chr(data[i]), 16)
                i += 1
                k += 1
            if k == 0:
                out += b"\\x"
            else:
                out.append(v)
        elif e in "uU" and not coreutils:
            v, k, lim = 0, 0, 4 if e == "u" else 8
            while i < n and k < lim and chr(data[i]) in "0123456789abcdefABCDEF":
                v = v * 16 + int(chr(data[i]), 16)
                i += 1
                k += 1
            if k == 0:
                out += b"\\" + e.encode()
            else:
                try:
                    out += chr(v).encode("utf-8")
                except (ValueError, OverflowError):
                    out += b"?"
        else:
            out.append(0x5C)
            out += e.encode("latin-1", "replace")
    return bytes(out), False


class Command_echo(HoneyPotCommand):
    """bash 5.2 echo builtin (xpg_echo off)."""

    coreutils = False

    def call(self) -> None:
        args = list(self.args)
        if self.coreutils and len(args) == 1 and args[0] in ("--help", "--version"):
            if args[0] == "--version":
                self.write("echo (GNU coreutils) 9.1\nCopyright (C) 2022 Free Software Foundation, Inc.\n"
                           "License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n"
                           "This is free software: you are free to change and redistribute it.\n"
                           "There is NO WARRANTY, to the extent permitted by law.\n\n"
                           "Written by Brian Fox and Chet Ramey.\n")
            else:
                self.write("Usage: /usr/bin/echo [SHORT-OPTION]... [STRING]...\n  or:  /usr/bin/echo LONG-OPTION\n"
                           "Echo the STRING(s) to standard output.\n\n"
                           "  -n             do not output the trailing newline\n"
                           "  -e             enable interpretation of backslash escapes\n"
                           "  -E             disable interpretation of backslash escapes (default)\n"
                           "      --help        display this help and exit\n"
                           "      --version     output version information and exit\n")
            return
        newline, esc = True, False
        while args and re.fullmatch(r"-[neE]+", args[0]):
            for ch in args.pop(0)[1:]:
                if ch == "n":
                    newline = False
                elif ch == "e":
                    esc = True
                else:
                    esc = False
        data = " ".join(args).encode("utf-8", "surrogateescape")
        if esc:
            data, stop = _echo_escapes(data, self.coreutils)
            if stop:
                self.writeBytes(data)
                return
        self.writeBytes(data + (b"\n" if newline else b""))


class Command_echo_bin(Command_echo):
    coreutils = True


commands["echo"] = Command_echo
commands["/bin/echo"] = Command_echo_bin
commands["/usr/bin/echo"] = Command_echo_bin


# ===================================================================================================== #41 stty
def _stty_patch():
    from cowrie.commands import shellbits as SB

    class Command_stty(SB.Command_stty):
        def call(self) -> None:
            rows, cols = _term_size(self)
            saved = self.environ
            env = dict(saved)
            env["LINES"], env["COLUMNS"] = str(rows), str(cols)
            self.environ = env
            try:
                super().call()
            finally:
                self.environ = saved
            nr, nc = env.get("LINES"), env.get("COLUMNS")
            if (nr, nc) != (str(rows), str(cols)) and str(nr).isdigit() and str(nc).isdigit():
                try:  # `stty rows N cols M` resizes the pty: $LINES/$COLUMNS/tput follow, like checkwinsize
                    ws = list(self.protocol.user.windowSize)
                    ws[0], ws[1] = int(nr), int(nc)
                    self.protocol.user.windowSize = type(self.protocol.user.windowSize)(ws) \
                        if isinstance(self.protocol.user.windowSize, tuple) else ws
                    for sh in getattr(self.protocol, "cmdstack", []):
                        if hasattr(sh, "environ") and "COLUMNS" in sh.environ:
                            sh.environ["COLUMNS"], sh.environ["LINES"] = str(nc), str(nr)
                except Exception:
                    pass

    commands["stty"] = Command_stty
    commands["/usr/bin/stty"] = Command_stty
    commands["/bin/stty"] = Command_stty


_safe(_stty_patch)


# ===================================================================================================== #42 perl
def _perl_patch():
    from cowrie.commands import perleval as PE
    PE.LIST_RETURNING.add("POSIX::uname")
    PE.LIST_RETURNING.add("POSIX__uname")
    for cls in vars(PE).values():
        if isinstance(cls, type) and "f_uname" in vars(cls) and not getattr(cls.f_uname, "_hh_r12", False):
            orig = cls.f_uname

            def f_uname(self, a, w, _o=orig):
                r = _o(self, a, w)
                if not w and isinstance(r, list):
                    return r[-1] if r else None
                return r

            f_uname._hh_r12 = True
            cls.f_uname = f_uname


_safe(_perl_patch)


# ===================================================================================================== #30 shuf
def _shuf_patch():
    from cowrie.commands import binstubs as BS

    class Command_shuf(BS.Command_shuf):
        def parse(self, shorts, longs=(), status=1, args=None):
            if shorts == "ein:o:rz":
                shorts = "ei:n:o:rz"
            return super().parse(shorts, longs, status, args)

    BS.reg(Command_shuf, "shuf")
    commands["shuf"] = commands["/usr/bin/shuf"] = Command_shuf


_safe(_shuf_patch)


# ===================================================================================================== #31 rm -v
def _rm_patch():
    import getopt
    from cowrie.commands import rm as RM

    class Command_rm(RM.Command_rm):
        def call(self) -> None:
            if not self.args:
                return super().call()
            try:
                optlist, args = getopt.gnu_getopt(self.args, "rRTfvdhiI", ["help", "recursive", "force", "verbose",
                                                                          "dir", "interactive=", "one-file-system",
                                                                          "no-preserve-root", "preserve-root",
                                                                          "version"])
            except getopt.GetoptError:
                return super().call()
            o = {k for k, _ in optlist}
            if not (o & {"-v", "--verbose"}) or o & {"--help", "-h", "--version"}:
                return super().call()
            recursive = bool(o & {"-r", "-R", "--recursive"})
            force = bool(o & {"-f", "--force"})
            rmdir_ok = bool(o & {"-d", "--dir"})
            for f in args:
                pname = self.fs.resolve_path(f, self.cwd)
                if pname == "/" and recursive:
                    self.errorWrite("rm: it is dangerous to operate recursively on '/'\n"
                                    "rm: use --no-preserve-root to override this failsafe\n")
                    self.exit_code = 1
                    continue
                if not self.fs.perm(pname, ""):
                    self.errorWrite(f"rm: cannot remove {quoteaf(f)}: Permission denied\n")
                    self.exit_code = 1
                    continue
                node = self.fs.getfile(pname, follow_symlinks=False)
                if node is None:
                    if not force:
                        self.errorWrite(f"rm: cannot remove {quoteaf(f)}: No such file or directory\n")
                        self.exit_code = 1
                    continue
                if node[F.A_TYPE] == F.T_DIR and not recursive:
                    if rmdir_ok and not node[F.A_CONTENTS]:
                        pass
                    else:
                        self.errorWrite(f"rm: cannot remove {quoteaf(f)}: Is a directory\n")
                        self.exit_code = 1
                        continue
                self._rm(pname, f, node)

        def _rm(self, pname, shown, node) -> bool:
            if node[F.A_TYPE] == F.T_DIR:
                ok = True
                try:
                    kids = list(self.fs.listdir(pname))
                except Exception:
                    kids = None
                if kids is None:
                    self.errorWrite(f"rm: cannot remove {quoteaf(shown)}: Permission denied\n")
                    self.exit_code = 1
                    return False
                for k in kids:
                    kp = posixpath.join(pname, k)
                    ks = shown.rstrip("/") + "/" + k if shown != "/" else "/" + k
                    kn = self.fs.getfile(kp, follow_symlinks=False)
                    if kn is None:
                        continue
                    ok = self._rm(kp, ks, kn) and ok
                if not ok:
                    return False
            if not self.fs.perm(pname, "d"):
                self.errorWrite(f"rm: cannot remove {quoteaf(shown)}: Permission denied\n")
                self.exit_code = 1
                return False
            try:
                self.fs.remove(pname)
            except Exception:
                self.errorWrite(f"rm: cannot remove {quoteaf(shown)}: Operation not permitted\n")
                self.exit_code = 1
                return False
            if node[F.A_TYPE] == F.T_DIR:
                self.write(f"removed directory {quoteaf(shown)}\n")
            else:
                self.write(f"removed {quoteaf(shown)}\n")
            return True

    commands["rm"] = Command_rm
    commands["/bin/rm"] = Command_rm
    commands["/usr/bin/rm"] = Command_rm


_safe(_rm_patch)


# ===================================================================================================== #32 test -r/-w/-x
def _test_patch():
    from cowrie.commands import test as TM
    if getattr(TM.Command_test._file_test, "_hh_r12", False):
        return
    orig = TM.Command_test._file_test

    def _file_test(self, op, operand):
        if op not in ("-r", "-w", "-x") or not operand or self.user.get("uid", 0) == 0:
            if op == "-x" and operand and self.user.get("uid", 0) == 0:
                try:  # root: -x is true for directories and for files with any x bit
                    path = self.fs.resolve_path(operand, self.cwd)
                    n = self.protocol.fs.getfile(path)
                    if n is not None and n[F.A_TYPE] == F.T_DIR:
                        return True
                except Exception:
                    pass
            return orig(self, op, operand)
        path = self.fs.resolve_path(operand, self.cwd)
        try:
            real = self.protocol.fs
            if not real.exists(path) or not real.perm_check(path, self.user, ""):
                return False
            return bool(real.perm_check(path, self.user, op[1]))
        except Exception:
            return orig(self, op, operand)

    _file_test._hh_r12 = True
    TM.Command_test._file_test = _file_test


_safe(_test_patch)


# ===================================================================================================== #33 ln
def _ln_patch():
    from cowrie.commands import binstubs as BS

    class Command_ln(BS.Command_ln):
        def _protected(self, tp: str) -> bool:
            """fs.protected_hardlinks=1 (may_linkat): EPERM unless the caller owns the file, or it is a regular
            non-setuid file the caller may read AND write."""
            if self.is_root:
                return False
            n = self.node(tp, follow=False)
            if n is None or n[F.A_UID] == self.uid:
                return False
            mode = n[F.A_MODE] or 0
            if n[F.A_TYPE] != F.T_FILE or mode & 0o4000 or (mode & 0o2010) == 0o2010:
                return True
            real = self.protocol.fs
            return not (real.perm_check(tp, self.user, "r") and real.perm_check(tp, self.user, "w"))

        def run(self):
            p = self.parse("sfnvTriLPbS:t:", ["symbolic", "force", "no-dereference", "verbose",
                                               "no-target-directory", "relative", "interactive", "logical",
                                               "physical", "backup", "suffix=", "target-directory=", "help",
                                               "version"])
            if p is None:
                return
            opts, ops = p
            o = {k for k, _ in opts}
            if "--version" in o or "--help" in o:
                return super().run()
            sym = bool(o & {"-s", "--symbolic"})
            force = bool(o & {"-f", "--force"})
            verbose = bool(o & {"-v", "--verbose"})
            tdir = next((v for k, v in opts if k in ("-t", "--target-directory")), None)
            if not ops:
                self.errorWrite("ln: missing file operand\nTry 'ln --help' for more information.\n")
                self.exit_code = 1
                return
            if tdir is not None:
                pairs = [(t, posixpath.join(tdir, posixpath.basename(t.rstrip("/")))) for t in ops]
            elif len(ops) == 1:
                pairs = [(ops[0], posixpath.basename(ops[0].rstrip("/")) or ops[0])]
            elif len(ops) == 2 and not (self.fs.isdir(self.ap(ops[1])) and not (o & {"-T", "--no-target-directory"})
                                        and not (o & {"-n", "--no-dereference"} and self.fs.islink(self.ap(ops[1])))):
                pairs = [(ops[0], ops[1])]
            else:
                d = ops[-1]
                if not self.fs.isdir(self.ap(d)):
                    self.errorWrite(f"ln: target {quoteaf(d)} is not a directory\n")
                    self.exit_code = 1
                    return
                pairs = [(t, posixpath.join(d, posixpath.basename(t.rstrip("/")))) for t in ops[:-1]]
            kind = "symbolic link" if sym else "hard link"
            for tgt, ln in pairs:
                lp = self.ap(ln)
                if not sym:
                    tp = self.ap(tgt)
                    if not self.fs.exists(tp):
                        self.errorWrite(f"ln: failed to access {quoteaf(tgt)}: No such file or directory\n")
                        self.exit_code = 1
                        continue
                    if self.fs.isdir(tp):
                        self.errorWrite(f"ln: {tgt}: hard link not allowed for directory\n")
                        self.exit_code = 1
                        continue
                if self.fs.lexists(lp):
                    if not force:
                        self.errorWrite(f"ln: failed to create {kind} {quoteaf(ln)}: File exists\n")
                        self.exit_code = 1
                        continue
                    if self.fs.isdir(lp) and not self.fs.islink(lp):
                        self.errorWrite(f"ln: {quoteaf(ln)}: cannot overwrite directory\n")
                        self.exit_code = 1
                        continue
                    if not (self.is_root or self.fs.perm(lp, "d")):
                        self.errorWrite(f"ln: cannot remove {quoteaf(ln)}: Permission denied\n")
                        self.exit_code = 1
                        continue
                if not sym and self._protected(self.ap(tgt)):
                    d = posixpath.dirname(lp) or "/"
                    err = None
                    if not self.fs.exists(d) or not self.fs.isdir(d):
                        err = "No such file or directory"
                    elif not self.can_create(lp):
                        err = "Permission denied"
                    self.errorWrite(f"ln: failed to create hard link {quoteaf(ln)} => {quoteaf(tgt)}: "
                                    f"{err or 'Operation not permitted'}\n")
                    self.exit_code = 1
                    continue
                if self.fs.lexists(lp):
                    self.fs.remove(lp)
                err = BS._mklink(self, tgt if sym else self.ap(tgt), lp, sym)
                if err:
                    if sym or err in ("File exists",):
                        self.errorWrite(f"ln: failed to create {kind} {quoteaf(ln)}: {err}\n")
                    else:
                        self.errorWrite(f"ln: failed to create hard link {quoteaf(ln)} => {quoteaf(tgt)}: {err}\n")
                    self.exit_code = 1
                    continue
                if verbose:
                    self.write(f"{quoteaf(ln)} -> {quoteaf(tgt)}\n" if sym else f"{quoteaf(ln)} => {quoteaf(tgt)}\n")

    BS.reg(Command_ln, "ln")
    commands["ln"] = commands["/usr/bin/ln"] = Command_ln
    commands["/bin/ln"] = Command_ln


_safe(_ln_patch)


# ===================================================================================================== #29 xargs
XARGS_USAGE = ("Usage: xargs [OPTION]... COMMAND [INITIAL-ARGS]...\n"
               "Try 'xargs --help' for more information.\n")
XARGS_HELP = """Usage: xargs [OPTION]... COMMAND [INITIAL-ARGS]...
Run COMMAND with arguments INITIAL-ARGS and more arguments read from input.

Mandatory and optional arguments to long options are also
mandatory or optional for the corresponding short option.
  -0, --null                   items are separated by a null, not whitespace;
                                 disables quote and backslash processing and
                                 logical EOF processing
  -a, --arg-file=FILE          read arguments from FILE, not standard input
  -d, --delimiter=CHARACTER    items in input stream are separated by CHARACTER,
                                 not by whitespace; disables quote and backslash
                                 processing and logical EOF processing
  -E END                       set logical EOF string; if END occurs as a line
                                 of input, the rest of the input is ignored
                                 (ignored if -0 or -d was specified)
  -e, --eof[=END]              equivalent to -E END if END is specified;
                                 otherwise, there is no end-of-file string
  -I R                         same as --replace=R
  -i, --replace[=R]            replace R in INITIAL-ARGS with names read
                                 from standard input, split at newlines;
                                 if R is unspecified, assume {}
  -L, --max-lines=MAX-LINES    use at most MAX-LINES non-blank input lines per
                                 command line
  -l[MAX-LINES]                similar to -L but defaults to at most one non-
                                 blank input line if MAX-LINES is not specified
  -n, --max-args=MAX-ARGS      use at most MAX-ARGS arguments per command line
  -o, --open-tty               Reopen stdin as /dev/tty in the child process
                                 before executing the command; useful to run an
                                 interactive application.
  -P, --max-procs=MAX-PROCS    run at most MAX-PROCS processes at a time
  -p, --interactive            prompt before running commands
      --process-slot-var=VAR   set environment variable VAR in child processes
  -r, --no-run-if-empty        if there are no arguments, then do not run COMMAND;
                                 if this option is not given, COMMAND will be
                                 run at least once
  -s, --max-chars=MAX-CHARS    limit length of command line to MAX-CHARS
      --show-limits            show limits on command-line length
  -t, --verbose                print commands before executing them
  -x, --exit                   exit if the size (see -s) is exceeded
      --help                   display this help and exit
      --version                output version information and exit

Please see also the documentation at https://www.gnu.org/software/findutils/.
You can report (and track progress on fixing) bugs in the "xargs"
bug-reporting page at https://savannah.gnu.org/ or, if you have no web
access, by sending email to <bug-findutils@gnu.org>.
"""
XARGS_VERSION = """xargs (GNU findutils) 4.9.0
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Eric B. Decker, James Youngman, and Kevin Dalley.
"""


def _xargs_delim(v: str):
    esc = {"n": "\n", "t": "\t", "0": "\0", "\\": "\\", "a": "\a", "b": "\b", "f": "\f", "r": "\r", "v": "\v"}
    if len(v) == 1:
        return v
    if v.startswith("\\") and len(v) == 2 and v[1] in esc:
        return esc[v[1]]
    m = re.fullmatch(r"\\x([0-9a-fA-F]{1,2})", v)
    if m:
        return chr(int(m.group(1), 16))
    m = re.fullmatch(r"\\([0-7]{1,3})", v)
    if m:
        return chr(int(m.group(1), 8))
    return None


class Command_xargs(Base):
    cmd_name = "xargs"
    consumes_stdin = True
    keep_open = True
    MAX_RUNS = 2000

    def run(self):
        self._buf = bytearray()
        self._done = False
        args = list(self.args)
        o = {"null": False, "delim": None, "eof": None, "repl": None, "L": None, "n": None, "r": False,
             "t": False, "file": None}
        while args:
            a = args[0]
            if a == "--":
                args.pop(0)
                break
            if not a.startswith("-") or a == "-":
                break
            args.pop(0)
            if a.startswith("--"):
                name, eq, val = a[2:].partition("=")
                longs = {"null": "0", "arg-file": "a", "delimiter": "d", "eof": "e", "replace": "i",
                         "max-lines": "L", "max-args": "n", "open-tty": "o", "max-procs": "P", "interactive": "p",
                         "no-run-if-empty": "r", "max-chars": "s", "verbose": "t", "exit": "x", "help": "help",
                         "version": "version", "show-limits": "show", "process-slot-var": "slot"}
                hits = [k for k in longs if k.startswith(name)]
                if name in longs:
                    hits = [name]
                if len(hits) != 1:
                    self.errorWrite(f"xargs: unrecognized option '{a}'\n" if not hits else
                                    f"xargs: option '{a}' is ambiguous\n")
                    self.errorWrite(XARGS_USAGE)
                    self.exit_code = 1
                    return False
                key = longs[hits[0]]
                if key == "help":
                    self.write(XARGS_HELP)
                    return False
                if key == "version":
                    self.write(XARGS_VERSION)
                    return False
                if key in ("a", "d", "L", "n", "P", "s", "slot") and not eq:
                    if not args:
                        self.errorWrite(f"xargs: option '--{hits[0]}' requires an argument\n{XARGS_USAGE}")
                        self.exit_code = 1
                        return False
                    val = args.pop(0)
                if not self._opt(o, key, val if (eq or key in ("a", "d", "L", "n", "P", "s", "slot")) else None):
                    return False
                continue
            j = 1
            while j < len(a):
                ch = a[j]
                j += 1
                if ch in "0oprtx":
                    if not self._opt(o, ch, None):
                        return False
                    continue
                if ch in "adEILnPs":
                    val = a[j:]
                    j = len(a)
                    if not val:
                        if not args:
                            self.errorWrite(f"xargs: option requires an argument -- '{ch}'\n{XARGS_USAGE}")
                            self.exit_code = 1
                            return False
                        val = args.pop(0)
                    if not self._opt(o, ch, val):
                        return False
                    continue
                if ch in "eil":
                    val = a[j:] or None
                    j = len(a)
                    if not self._opt(o, ch, val):
                        return False
                    continue
                self.errorWrite(f"xargs: invalid option -- '{ch}'\n{XARGS_USAGE}")
                self.exit_code = 1
                return False
        self.o = o
        self.argv = args or ["echo"]
        if o["file"] is not None:
            p = self.ap(o["file"])
            data = self.read(p) if self.fs.exists(p) and not self.fs.isdir(p) else None
            if data is None:
                self.errorWrite(f"xargs: Cannot open input file {quoteaf(o['file'])}: "
                                f"{'Is a directory' if self.fs.isdir(p) else 'No such file or directory'}\n")
                self.exit_code = 1
                return False
            self._go(data)
            return False
        if self.input_data is not None:
            self._go(bytes(self.input_data))
            return False
        return True  # live terminal input: wait for lines / EOF

    def _opt(self, o, k, v) -> bool:
        def num(val, name, lo=1):
            if not re.fullmatch(r"\d+", val or ""):
                self.errorWrite(f"xargs: invalid number \"{val}\" for -{name} option\n{XARGS_USAGE}")
                self.exit_code = 1
                return None
            n = int(val)
            if n < lo:
                self.errorWrite(f"xargs: value {n} for -{name} option should be >= {lo}\n{XARGS_USAGE}")
                self.exit_code = 1
                return None
            return n
        if k == "0":
            o["null"] = True
        elif k == "a":
            o["file"] = v
        elif k == "d":
            d = _xargs_delim(v)
            if d is None:
                self.errorWrite(f"xargs: invalid input delimiter specification {v}: the delimiter must be either "
                                "a single character or an escape sequence starting with \\.\n")
                self.exit_code = 1
                return False
            o["delim"] = d
        elif k in ("E", "e"):
            o["eof"] = v or None
        elif k in ("I", "i"):
            o["repl"] = v if k == "I" else (v or "{}")
            o["L"], o["n"] = 1, None
        elif k in ("L", "l"):
            if k == "l" and v is None:
                n = 1
            else:
                n = num(v, k)
                if n is None:
                    return False
            o["L"], o["n"], o["repl"] = n, None, None
        elif k == "n":
            n = num(v, "n")
            if n is None:
                return False
            o["n"] = n
            if o["L"] is not None and o["repl"] is None:
                o["L"] = None
        elif k in ("P", "s"):
            n = num(v, k, 0 if k == "P" else 1)
            if n is None:
                return False
        elif k == "r":
            o["r"] = True
        elif k in ("t", "p"):
            o["t"] = True
        return True

    def lineReceived(self, line: str) -> None:
        self._buf += line.encode("utf-8", "surrogateescape") + b"\n"

    def eofReceived(self) -> None:
        if not self._done:
            self._go(bytes(self._buf))
            self.exit()

    def _items(self, text: str):
        """Input items as a list of lines (each a list of items) for -L, or a flat list."""
        o = self.o
        if o["null"] or o["delim"] is not None:
            d = "\0" if o["null"] else o["delim"]
            parts = text.split(d)
            if parts and parts[-1] == "":
                parts.pop()
            return [[p] for p in parts]
        if o["repl"] is not None:
            out = []
            for ln in text.split("\n"):
                s = ln.lstrip(" \t")
                if o["eof"] is not None and s == o["eof"]:
                    break
                if s:
                    out.append([self._unquote_line(s, whole=True)])
            return out
        lines = []
        cur, word, inword, q = [], [], False, None
        i = 0
        while i < len(text):
            c = text[i]
            if q:
                if c == q:
                    q = None
                elif c == "\n":
                    kind = "single" if q == "'" else "double"
                    raise ValueError(f"xargs: unmatched {kind} quote; by default quotes are special to xargs "
                                     "unless you use the -0 option\n")
                else:
                    word.append(c)
                i += 1
                continue
            if c in "'\"":
                q = c
                inword = True
            elif c == "\\" and i + 1 < len(text):
                word.append(text[i + 1])
                inword = True
                i += 1
            elif c in " \t\n":
                if inword:
                    w = "".join(word)
                    if o["eof"] is not None and w == o["eof"]:
                        if cur:
                            lines.append(cur)
                        return lines
                    cur.append(w)
                word, inword = [], False
                if c == "\n" and cur and not (i > 0 and text[i - 1] in " \t"):
                    lines.append(cur)
                    cur = []
            else:
                word.append(c)
                inword = True
            i += 1
        if q:
            kind = "single" if q == "'" else "double"
            raise ValueError(f"xargs: unmatched {kind} quote; by default quotes are special to xargs "
                             "unless you use the -0 option\n")
        if inword:
            w = "".join(word)
            if not (o["eof"] is not None and w == o["eof"]):
                cur.append(w)
        if cur:
            lines.append(cur)
        return lines

    @staticmethod
    def _unquote_line(s: str, whole: bool) -> str:
        out, q, i = [], None, 0
        while i < len(s):
            c = s[i]
            if q:
                if c == q:
                    q = None
                else:
                    out.append(c)
            elif c in "'\"":
                q = c
            elif c == "\\" and i + 1 < len(s):
                out.append(s[i + 1])
                i += 1
            else:
                out.append(c)
            i += 1
        return "".join(out).rstrip(" \t") if whole else "".join(out)

    def _resolve(self, name: str):
        if "/" in name:
            p = self.ap(name)
            return name if self.fs.exists(p) and not self.fs.isdir(p) else None
        for d in (self.environ.get("PATH") or "/usr/local/bin:/usr/bin:/bin").split(":"):
            if not d:
                continue
            p = posixpath.join(self.ap(d), name)
            if self.fs.exists(p) and not self.fs.isdir(p):
                return p
        return None

    def _go(self, data: bytes) -> None:
        self._done = True
        o = self.o
        text = data.decode("utf-8", "surrogateescape")
        try:
            lines = self._items(text)
        except ValueError as e:
            self.errorWrite(str(e))
            self.exit_code = 1
            return
        batches = []
        if o["repl"] is not None:
            for ln in lines:
                batches.append([a.replace(o["repl"], ln[0]) for a in self.argv[1:]])
        elif o["L"] is not None:
            for k in range(0, len(lines), o["L"]):
                batches.append([w for ln in lines[k:k + o["L"]] for w in ln])
        else:
            flat = [w for ln in lines for w in ln]
            if o["n"]:
                batches = [flat[k:k + o["n"]] for k in range(0, len(flat), o["n"])]
            elif flat:
                batches = [flat]
        if not batches:
            if o["r"] or o["repl"] is not None:
                return
            batches = [[]]
        name = self.argv[0]
        exe = self._resolve(name)
        if exe is None:
            self.errorWrite(f"xargs: {name}: No such file or directory\n")
            self.exit_code = 127
            return
        init = [] if o["repl"] is not None else self.argv[1:]
        parts = []
        for b in batches[:self.MAX_RUNS]:
            words = [exe if "/" not in name else name] + init + b
            line = " ".join(shlex.quote(w) for w in words)
            if o["t"]:
                shown = " ".join([name] + init + b)
                parts.append(f"printf '%s\\n' {shlex.quote(shown)} >&2")
            parts.append(line)
        try:
            stmts = []
            for p in parts:
                stmts.extend(self.shell.bashparser.parse(p))
        except Exception:
            return
        self.shell.cmdpending[0:0] = list(stmts)


for _n in ("xargs", "/usr/bin/xargs", "/bin/xargs"):
    commands[_n] = Command_xargs


# ===================================================================================================== #28 tar
TAR_TRY = "Try 'tar --help' or 'tar --usage' for more information.\n"
TAR_VERSION = """tar (GNU tar) 1.34
Copyright (C) 2021 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by John Gilmore and Jay Fenlason.
"""
TAR_HELP = """Usage: tar [OPTION...] [FILE]...
GNU 'tar' saves many files together into a single tape or disk archive, and can
restore individual files from the archive.

Examples:
  tar -cf archive.tar foo bar  # Create archive.tar from files foo and bar.
  tar -tvf archive.tar         # List all files in archive.tar verbosely.
  tar -xf archive.tar          # Extract all files from archive.tar.

 Main operation mode:

  -A, --catenate, --concatenate   append tar files to an archive
  -c, --create               create a new archive
      --delete               delete from the archive (not on mag tapes!)
  -d, --diff, --compare      find differences between archive and file system
  -r, --append               append files to the end of an archive
      --test-label           test the archive volume label and exit
  -t, --list                 list the contents of an archive
  -u, --update               only append files newer than copy in archive
  -x, --extract, --get       extract files from an archive

 Compression options:

  -a, --auto-compress        use archive suffix to determine the compression
                             program
  -j, --bzip2                filter the archive through bzip2
  -J, --xz                   filter the archive through xz
  -z, --gzip, --gunzip, --ungzip   filter the archive through gzip
  -Z, --compress, --uncompress   filter the archive through compress
      --zstd                 filter the archive through zstd

 Local file selection:

  -C, --directory=DIR        change to directory DIR
      --exclude=PATTERN      exclude files, given as a PATTERN
  -T, --files-from=FILE      get names to extract or create from FILE

 Device selection and switching:

  -f, --file=ARCHIVE         use archive file or device ARCHIVE

 Informative output:

  -v, --verbose              verbosely list files processed
      --totals[=SIGNAL]      print total bytes after processing the archive

  -?, --help                 give this help list
      --usage                give a short usage message
      --version              print program version

Mandatory or optional arguments to long options are also mandatory or optional
for any corresponding short options.

The backup suffix is '~', unless set with --suffix or SIMPLE_BACKUP_SUFFIX.
The version control may be set with --backup or VERSION_CONTROL, values are:

  none, off       never make backups
  t, numbered     make numbered backups
  nil, existing   numbered if numbered backups exist, simple otherwise
  never, simple   always make simple backups

Valid arguments for --quoting-style options are:

  literal
  shell
  shell-always
  c
  c-maybe
  escape
  locale
  clocale

*This* tar defaults to:
--format=gnu -f- -b20 --quoting-style=escape --rmt-command=/usr/sbin/rmt
--rsh-command=/usr/bin/rsh
"""
_TAR_ARG = set("fCTXbHKNgVIL")
_TAR_LONG = {
    "create": "c", "extract": "x", "get": "x", "list": "t", "append": "r", "update": "u", "catenate": "A",
    "concatenate": "A", "diff": "d", "compare": "d", "delete": "delete", "file=": "f", "directory=": "C",
    "gzip": "z", "gunzip": "z", "ungzip": "z", "bzip2": "j", "xz": "J", "lzma": "lzma", "zstd": "zstd",
    "compress": "Z", "uncompress": "Z", "auto-compress": "a", "verbose": "v", "to-stdout": "O",
    "exclude=": "exclude", "strip-components=": "strip", "files-from=": "T", "exclude-from=": "X",
    "help": "help", "usage": "usage", "version": "version", "preserve-permissions": "p", "same-permissions": "p",
    "no-same-owner": "nso", "same-owner": "so", "overwrite": "ow", "keep-old-files": "k", "skip-old-files": "sk",
    "wildcards": "wild", "no-wildcards": "nowild", "anchored": "anch", "totals": "totals",
    "absolute-names": "P", "dereference": "h", "numeric-owner": "num", "one-file-system": "ofs",
    "ignore-failed-read": "ifr", "warning=": "warn", "format=": "H", "owner=": "owner", "group=": "group",
    "mode=": "mode", "mtime=": "mtime", "sort=": "sort", "no-recursion": "norec", "recursion": "rec",
    "checkpoint": "cp", "checkpoint-action=": "cpa", "use-compress-program=": "I", "remove-files": "rmf",
    "touch": "m", "verify": "W", "ignore-zeros": "i", "show-transformed-names": "stn", "transform=": "xform",
    "xattrs": "xattrs", "no-xattrs": "noxattrs", "acls": "acls", "selinux": "selinux", "sparse": "S",
    "blocking-factor=": "b", "record-size=": "rs", "label=": "V", "quoting-style=": "qs", "full-time": "ft",
    "utc": "utc", "unlink-first": "U", "recursive-unlink": "ru", "keep-newer-files": "kn", "null": "null",
    "verbatim-files-from": "vff", "exclude-vcs": "xvcs", "exclude-backups": "xbk", "exclude-caches": "xc",
}
_TAR_CAP = 48 * 1024 * 1024  # bytes of member data per run (cowrie runs under MemoryMax=350M)


class _TarErr(Exception):
    def __init__(self, msg: str, code: int = 2):
        super().__init__(msg)
        self.msg, self.code = msg, code


class Command_tar(_BinB):
    cmd_name = "tar"
    consumes_stdin = True

    # ---------------------------------------------------------------- options
    def _parse(self):
        args = list(self.args)
        o = {"mode": None, "f": None, "C": [], "z": None, "v": 0, "O": False, "exclude": [], "strip": 0,
             "T": [], "wild": False, "P": False, "h": False, "k": False, "sk": False, "a": False, "p": False,
             "num": False, "utc": False, "files": [], "help": None}
        ops = []  # operands in order, interleaved with ("C", dir)

        def setmode(m):
            if o["mode"] is not None and o["mode"] != m:
                raise _TarErr("tar: You may not specify more than one '-Acdtrux', '--delete' or  '--test-label' "
                              "option\n" + TAR_TRY)
            o["mode"] = m

        def apply(k, v):
            if k in ("c", "x", "t", "r", "u", "A", "d", "delete"):
                setmode(k)
            elif k == "f":
                o["f"] = v
            elif k == "C":
                ops.append(("C", v))
            elif k in ("z", "j", "J", "Z", "zstd", "lzma"):
                o["z"] = k
            elif k == "v":
                o["v"] += 1
            elif k == "O":
                o["O"] = True
            elif k == "exclude":
                o["exclude"].append(v)
            elif k == "strip":
                if not re.fullmatch(r"\d+", v or ""):
                    raise _TarErr(f"tar: Invalid number of elements: {quoteaf(v or '')}\n" + TAR_TRY)
                o["strip"] = int(v)
            elif k == "T":
                o["T"].append(v)
            elif k in ("wild", "nowild"):
                o["wild"] = k == "wild"
            elif k in ("P", "h", "k", "sk", "a", "p", "num", "utc"):
                o[k] = True
            elif k in ("help", "usage", "version"):
                o["help"] = k

        if args and not args[0].startswith("-") and args[0]:
            first = args.pop(0)
            need = []
            for ch in first:
                if ch in _TAR_ARG:
                    need.append(ch)
                elif ch in "cxtruAdzjJZvOkpPhamSUWBGlMioRsw":
                    apply({"m": "touch"}.get(ch, ch), None)
                else:
                    raise _TarErr(f"tar: invalid option -- '{ch}'\n" + TAR_TRY, 64)
            for ch in need:
                if not args:
                    raise _TarErr(f"tar: option requires an argument -- '{ch}'\n" + TAR_TRY, 64)
                apply(ch, args.pop(0))
        only_ops = False
        while args:
            a = args.pop(0)
            if only_ops or a == "-" or not a.startswith("-"):
                ops.append(("F", a))
                continue
            if a == "--":
                only_ops = True
                continue
            if a.startswith("--"):
                name, eq, val = a[2:].partition("=")
                cands = [k for k in _TAR_LONG if k.rstrip("=") == name] or \
                        [k for k in _TAR_LONG if k.rstrip("=").startswith(name)]
                if len(cands) > 1:
                    exact = [k for k in cands if k.rstrip("=") == name]
                    cands = exact or cands
                if len(cands) != 1:
                    if not cands:
                        raise _TarErr(f"tar: unrecognized option '{a}'\n" + TAR_TRY, 64)
                    raise _TarErr(f"tar: option '{a}' is ambiguous\n" + TAR_TRY, 64)
                key = cands[0]
                if key.endswith("="):
                    if not eq:
                        if not args:
                            raise _TarErr(f"tar: option '--{key[:-1]}' requires an argument\n" + TAR_TRY, 64)
                        val = args.pop(0)
                elif eq:
                    raise _TarErr(f"tar: option '--{key}' doesn't allow an argument\n" + TAR_TRY, 64)
                apply(_TAR_LONG[key], val)
                continue
            j = 1
            while j < len(a):
                ch = a[j]
                j += 1
                if ch in _TAR_ARG:
                    v = a[j:]
                    j = len(a)
                    if not v:
                        if not args:
                            raise _TarErr(f"tar: option requires an argument -- '{ch}'\n" + TAR_TRY, 64)
                        v = args.pop(0)
                    apply(ch, v)
                elif ch == "?":
                    apply("help", None)
                elif ch in "cxtruAdzjJZvOkpPhamSUWBGlMioRsw":
                    apply(ch, None)
                else:
                    raise _TarErr(f"tar: invalid option -- '{ch}'\n" + TAR_TRY, 64)
        return o, ops

    # ---------------------------------------------------------------- helpers
    def _user_names(self):
        if not hasattr(self, "_un"):
            self._un = {int(r[2]): r[0] for r in self.passwd_rows() if r[2].isdigit()}
            self._gn = {int(r[2]): r[0] for r in self.group_rows() if r[2].isdigit()}
        return self._un, self._gn

    def _mtime(self, path, node) -> float:
        try:
            from cowrie.commands import fsview as FV
            m = FV.times(self.protocol.fs, path, node)["m"]
            return float(m[0])
        except Exception:
            return float(node[F.A_CTIME] or time.time())

    def _stdout_tty(self) -> bool:
        try:
            from cowrie.commands import binstubs as BS
            return BS.stdout_tty(self)
        except Exception:
            return True

    def _excluded(self, name: str) -> bool:
        base = posixpath.basename(name.rstrip("/"))
        for pat in self.o["exclude"]:
            p = pat.rstrip("/")
            if fnmatch.fnmatchcase(name.rstrip("/"), p) or fnmatch.fnmatchcase(base, p) or \
                    fnmatch.fnmatchcase(name.rstrip("/"), p + "/*") or ("/" + p + "/") in ("/" + name.rstrip("/") + "/"):
                return True
        return False

    def _warn(self, msg: str) -> None:
        self.errorWrite(f"tar: {msg}\n")

    def _fail(self, msg: str) -> None:
        self.errorWrite(f"tar: {msg}\n")
        self.failed = True

    def _strip_name(self, name: str) -> str:
        if self.o["P"]:
            return name
        n = name
        lead = ""
        while n.startswith("/"):
            lead = "/"
            n = n[1:]
        m = re.match(r"^((?:\.\./)+|\.\.$)", n)
        if m and not self.o["P"]:
            pre = m.group(1)
            n = n[len(pre):]
            lead = (lead + pre) if lead else pre
        if lead and lead not in self._stripped:
            self._stripped.add(lead)
            self._warn(f"Removing leading {quoteaf(lead)[0]}{lead}{quoteaf(lead)[-1]} from member names"
                       if "'" not in lead else f"Removing leading {quoteaf(lead)} from member names")
        return n or "."

    # ---------------------------------------------------------------- listing
    def _long_line(self, ti: tarfile.TarInfo) -> str:
        un, gn = self._user_names()
        user = ti.uname or str(ti.uid)
        group = ti.gname or str(ti.gid)
        if self.o["num"]:
            user, group = str(ti.uid), str(ti.gid)
        tchar = {tarfile.DIRTYPE: "d", tarfile.SYMTYPE: "l", tarfile.LNKTYPE: "h", tarfile.CHRTYPE: "c",
                 tarfile.BLKTYPE: "b", tarfile.FIFOTYPE: "p"}.get(ti.type, "-")
        mode = _stat.filemode(ti.mode & 0o7777)[1:]
        if ti.type in (tarfile.CHRTYPE, tarfile.BLKTYPE):
            size = f"{ti.devmajor},{ti.devminor}"
        else:
            size = str(ti.size if ti.type in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.CONTTYPE) else 0)
        pad = len(user) + 1 + len(group) + 1 + len(size)
        if pad > self._ugswidth:
            self._ugswidth = pad
        width = self._ugswidth - pad + len(size)
        if self.o["utc"]:
            d = _dt.datetime.fromtimestamp(ti.mtime, _dt.timezone.utc)
        else:
            d = local_dt(self, ti.mtime)
        name = ti.name + ("/" if ti.isdir() and not ti.name.endswith("/") else "")
        line = f"{tchar}{mode} {user}/{group} {size:>{width}} {d.strftime('%Y-%m-%d %H:%M')} {name}"
        if ti.issym():
            line += f" -> {ti.linkname}"
        elif ti.islnk():
            line += f" link to {ti.linkname}"
        return line + "\n"

    def _verbose_out(self, text: str, to_err: bool = False) -> None:
        if to_err:
            self.errorWrite(text)
        else:
            self.write(text)

    # ---------------------------------------------------------------- main
    def run(self):
        self.failed = False
        self._stripped = set()
        self._ugswidth = 19
        try:
            self.o, ops = self._parse()
        except _TarErr as e:
            self.errorWrite(e.msg)
            self.exit_code = e.code
            return
        o = self.o
        if o["help"] == "version":
            self.write(TAR_VERSION)
            return
        if o["help"] == "help":
            self.write(TAR_HELP)
            return
        if o["help"] == "usage":
            self.write("Usage: tar [-AcdrtuxGnSkUWOmpsMBiajJzZhPlRvwo?] [-g FILE] [-C DIR] [-T FILE] [-X FILE]\n"
                       "            [-f ARCHIVE] [FILE...]\n")
            return
        if o["mode"] is None:
            self.errorWrite("tar: You must specify one of the '-Acdtrux', '--delete' or '--test-label' options\n"
                            + TAR_TRY)
            self.exit_code = 2
            return
        for tf in o["T"]:
            p = self.ap(tf)
            data = self.read(p) if tf != "-" else bytes(self.input_data or b"")
            if data is None:
                self.errorWrite(f"tar: {tf}: Cannot open: No such file or directory\n"
                                "tar: Error is not recoverable: exiting now\n")
                self.exit_code = 2
                return
            for ln in data.decode("utf-8", "replace").splitlines():
                if ln.strip():
                    ops.append(("F", ln))
        self.archive = o["f"] if o["f"] is not None else "-"
        try:
            if o["mode"] == "c":
                self._create(ops)
            elif o["mode"] in ("r", "u"):
                self._append(ops)
            elif o["mode"] in ("t", "x", "d"):
                self._read_mode(ops)
            elif o["mode"] == "delete":
                self._delete(ops)
            else:
                self.errorWrite("tar: Cannot concatenate compressed archives\n" if o["z"] else "")
        except _TarErr as e:
            self.errorWrite(e.msg)
            self.exit_code = e.code
            return
        except Exception:
            self._log.error("r12 tar crashed: {e}", e=traceback.format_exc())
            self.errorWrite("tar: Error is not recoverable: exiting now\n")
            self.exit_code = 2
            return
        if self.failed:
            self.errorWrite("tar: Exiting with failure status due to previous errors\n")
            self.exit_code = 2

    # ---------------------------------------------------------------- compression
    def _compress_kind(self, for_write: bool, name: str):
        z = self.o["z"]
        if z is None and self.o["a"] and for_write:
            n = name.lower()
            for suf, k in ((".tgz", "z"), (".tar.gz", "z"), (".taz", "z"), (".gz", "z"), (".tbz2", "j"),
                           (".tbz", "j"), (".tar.bz2", "j"), (".bz2", "j"), (".txz", "J"), (".xz", "J"),
                           (".lzma", "lzma"), (".zst", "zstd"), (".tzst", "zstd")):
                if n.endswith(suf):
                    return k
        return z

    def _compress(self, raw: bytes, kind):
        if kind is None:
            return raw
        if kind == "z":
            return gzip.compress(raw, mtime=0)
        if kind == "j":
            return bz2.compress(raw)
        if kind == "J":
            return lzma.compress(raw, format=lzma.FORMAT_XZ)
        if kind == "lzma":
            return lzma.compress(raw, format=lzma.FORMAT_ALONE)
        prog = {"Z": "compress", "zstd": "zstd"}.get(kind, kind)
        raise _TarErr(f"tar: {prog}: Cannot exec: No such file or directory\n"
                      "tar: Error is not recoverable: exiting now\n")

    def _decompress(self, data: bytes):
        z = self.o["z"]
        if not data:
            return data
        magic = data[:6]
        if z is None:
            if magic[:2] == b"\x1f\x8b":
                z = "z"
            elif magic[:3] == b"BZh":
                z = "j"
            elif magic[:6] == b"\xfd7zXZ\x00":
                z = "J"
            elif magic[:4] == b"\x28\xb5\x2f\xfd":
                raise _TarErr("tar: zstd: Cannot exec: No such file or directory\n"
                              "tar: Error is not recoverable: exiting now\n")
        try:
            if z == "z":
                return gzip.decompress(data)
            if z == "j":
                return bz2.decompress(data)
            if z in ("J", "lzma"):
                return lzma.decompress(data)
        except Exception:
            msg = {"z": "gzip: stdin: not in gzip format\n", "j": "bzip2: (stdin) is not a bzip2 file.\n",
                   "J": "xz: (stdin): File format not recognized\n",
                   "lzma": "lzma: (stdin): File format not recognized\n"}[z]
            if z == "z" and data[:2] == b"\x1f\x8b":
                msg = "gzip: stdin: unexpected end of file\n"
            raise _TarErr(msg + "tar: Child returned status 1\ntar: Error is not recoverable: exiting now\n")
        if z in ("Z", "zstd"):
            prog = {"Z": "compress", "zstd": "zstd"}[z]
            raise _TarErr(f"tar: {prog}: Cannot exec: No such file or directory\n"
                          "tar: Error is not recoverable: exiting now\n")
        return data

    # ---------------------------------------------------------------- reading the archive
    def _archive_bytes(self) -> bytes:
        if self.archive == "-":
            if self.input_data is None:
                raise _TarErr("tar: Refusing to read archive contents from terminal (missing -f option?)\n"
                              "tar: Error is not recoverable: exiting now\n")
            return bytes(self.input_data)
        p = self.ap(self.archive)
        if not self.fs.exists(p):
            raise _TarErr(f"tar: {self.archive}: Cannot open: No such file or directory\n"
                          "tar: Error is not recoverable: exiting now\n")
        if self.fs.isdir(p):
            raise _TarErr(f"tar: {self.archive}: Cannot read: Is a directory\n"
                          "tar: At beginning of tape, quitting now\ntar: Error is not recoverable: exiting now\n")
        data = self.read(p)
        if data is None:
            raise _TarErr(f"tar: {self.archive}: Cannot open: Permission denied\n"
                          "tar: Error is not recoverable: exiting now\n")
        return data

    def _members(self, raw: bytes):
        if not raw:
            return []
        if len(raw) < 512 and raw.strip(b"\0"):
            raise _TarErr("tar: This does not look like a tar archive\n"
                          "tar: Exiting with failure status due to previous errors\n")
        try:
            tf = tarfile.open(fileobj=io.BytesIO(raw), mode="r:")
            members = tf.getmembers()
        except tarfile.ReadError:
            raise _TarErr("tar: This does not look like a tar archive\n"
                          "tar: Skipping to next header\n"
                          "tar: Exiting with failure status due to previous errors\n") from None
        return tf, members

    def _match(self, name: str, pats):
        n = name.rstrip("/")
        for i, p in enumerate(pats):
            pp = p.rstrip("/")
            if pp.startswith("./") and not n.startswith("./"):
                pp = pp[2:]
            if self.o["wild"] and any(c in pp for c in "*?["):
                if fnmatch.fnmatchcase(n, pp) or fnmatch.fnmatchcase(n, pp + "/*"):
                    return i
            elif n == pp or n.startswith(pp + "/"):
                return i
        return None

    def _read_mode(self, ops):
        o = self.o
        pats = [v for k, v in ops if k == "F"]
        cdir = next((v for k, v in reversed(ops) if k == "C"), None)
        raw = self._decompress(self._archive_bytes())
        got = self._members(raw)
        if not got:
            if pats:
                for p in pats:
                    self._fail(f"{p}: Not found in archive")
            return
        tf, members = got
        seen = set()
        base = self.cwd
        if cdir is not None:
            base = self.ap(cdir)
            if not self.fs.isdir(base):
                raise _TarErr(f"tar: {cdir}: Cannot open: No such file or directory\n"
                              "tar: Error is not recoverable: exiting now\n")
        total = 0
        extracted = {}
        for ti in members:
            name = ti.name
            if pats:
                k = self._match(name, pats)
                if k is None:
                    continue
                seen.add(k)
            if self._excluded(name):
                continue
            if o["mode"] == "t":
                if o["v"]:
                    self.write(self._long_line(ti))
                else:
                    self.write(name + ("/" if ti.isdir() and not name.endswith("/") else "") + "\n")
                continue
            if o["mode"] == "d":
                continue
            # ---- extract
            sname = self._strip_name(name)
            if not o["P"] and ".." in sname.split("/"):
                self._fail(f"{name}: Member name contains '..'")
                continue
            if o["strip"]:
                parts = [x for x in sname.split("/") if x]
                if len(parts) <= o["strip"]:
                    continue
                sname = "/".join(parts[o["strip"]:])
            if o["v"]:
                line = self._long_line(ti) if o["v"] > 1 else sname + ("/" if ti.isdir() and
                                                                     not sname.endswith("/") else "") + "\n"
                self._verbose_out(line, to_err=o["O"])
            if o["O"]:
                if ti.isfile():
                    f = tf.extractfile(ti)
                    self.writeBytes(f.read() if f else b"")
                continue
            data = b""
            if ti.isfile():
                total += ti.size
                if total > _TAR_CAP:
                    self._fail(f"{sname}: Cannot write: No space left on device")
                    break
                f = tf.extractfile(ti)
                data = f.read() if f else b""
            elif ti.islnk():
                data = extracted.get(ti.linkname)
                if data is None:
                    self._fail(f"{sname}: Cannot hard link to {quoteaf(ti.linkname)}: No such file or directory")
                    continue
            self._extract_one(ti, sname, base, data)
            if ti.isfile():
                extracted[ti.name] = data
        for i, p in enumerate(pats):
            if i not in seen:
                self._fail(f"{p}: Not found in archive")

    def _mkparents(self, path: str, mtime: float) -> bool:
        parts = [x for x in path.split("/") if x][:-1]
        cur = ""
        for comp in parts:
            cur += "/" + comp
            if self.fs.exists(cur):
                if not self.fs.isdir(cur):
                    return False
                continue
            if not self.can_create(cur):
                return False
            try:
                self.fs.mkdir(cur, self.uid, self.user.get("gid", 0), 4096,
                              _stat.S_IFDIR | (0o777 & ~_umask(self)), time.time())
            except Exception:
                return False
        return True

    def _extract_one(self, ti, sname, base, data) -> None:
        dest = self.fs.resolve_path(sname, base)
        if dest == "/" or sname in (".", "./"):
            return
        root = self.is_root
        un, gn = self._user_names()
        if root and not self.o["num"]:
            uid = next((k for k, v in un.items() if v == ti.uname), ti.uid)
            gid = next((k for k, v in gn.items() if v == ti.gname), ti.gid)
        elif root:
            uid, gid = ti.uid, ti.gid
        else:
            uid, gid = self.uid, self.user.get("gid", 0)
        perm = ti.mode & 0o7777
        if not root and not self.o["p"]:
            perm &= ~_umask(self)
            perm &= ~0o6000 if not root else 0o7777
        if not self._mkparents(dest, ti.mtime):
            self._fail(f"{sname}: Cannot open: Permission denied" if self.fs.exists(posixpath.dirname(dest))
                       else f"{sname}: Cannot mkdir: Permission denied")
            return
        existing = self.node(dest, follow=False)
        if ti.isdir():
            if existing is not None:
                if existing[F.A_TYPE] != F.T_DIR:
                    self._fail(f"{sname}: Cannot mkdir: File exists")
                    return
                if root or existing[F.A_UID] == self.uid:
                    existing[F.A_MODE] = _stat.S_IFDIR | perm
                return
            if not self.can_create(dest):
                self._fail(f"{sname}: Cannot mkdir: Permission denied")
                return
            try:
                self.fs.mkdir(dest, uid, gid, 4096, _stat.S_IFDIR | perm, float(ti.mtime))
            except Exception:
                self._fail(f"{sname}: Cannot mkdir: No such file or directory")
            return
        if ti.ischr() or ti.isblk() or ti.isfifo():
            if not root and not ti.isfifo():
                self._fail(f"{sname}: Cannot mknod: Operation not permitted")
                return
            return
        if existing is not None:
            if self.o["k"]:
                self._fail(f"{sname}: Cannot open: File exists")
                return
            if self.o["sk"]:
                return
            if existing[F.A_TYPE] == F.T_DIR:
                self._fail(f"{sname}: Cannot open: Is a directory")
                return
            if not (root or self.fs.perm(dest, "d")):
                self._fail(f"{sname}: Cannot open: Permission denied")
                return
        elif not self.can_create(dest):
            self._fail(f"{sname}: Cannot open: Permission denied")
            return
        if ti.issym():
            if existing is not None:
                self.fs.remove(dest)
            node = [posixpath.basename(dest), F.T_LINK, uid, gid, len(ti.linkname), _stat.S_IFLNK | 0o777,
                    float(ti.mtime), [], ti.linkname, None]
            try:
                self.fs.link_entry(node, posixpath.dirname(dest) or "/")
            except Exception:
                self._fail(f"{sname}: Cannot create symlink to {quoteaf(ti.linkname)}: Permission denied")
            return
        try:
            if not self.fs.mkfile(dest, uid, gid, len(data), _stat.S_IFREG | perm, float(ti.mtime)):
                self._fail(f"{sname}: Cannot open: Disk quota exceeded")
                return
            nd = self.node(dest)
            nd[F.A_CONTENTS] = bytes(data)
            nd[F.A_SIZE] = len(data)
            nd[F.A_CTIME] = float(ti.mtime)
        except Exception:
            self._fail(f"{sname}: Cannot open: Permission denied")

    # ---------------------------------------------------------------- writing
    def _collect(self, ops, tf: tarfile.TarFile, skip_path=None) -> None:
        cur = self.cwd
        budget = [0]
        to_err = self.archive == "-"
        for kind, v in ops:
            if kind == "C":
                d = self.fs.resolve_path(v, cur)
                if not self.fs.isdir(d):
                    raise _TarErr(f"tar: {v}: Cannot open: No such file or directory\n"
                                  "tar: Error is not recoverable: exiting now\n")
                cur = d
                continue
            path = self.fs.resolve_path(v, cur)
            if not self.fs.lexists(path):
                if self.fs.exists(posixpath.dirname(path) or "/") or self.is_root:
                    self._fail(f"{v}: Cannot stat: No such file or directory")
                else:
                    self._fail(f"{v}: Cannot stat: Permission denied")
                continue
            name = v.rstrip("/") or v
            if name.startswith("./") and len(name) > 2:
                pass
            self._add(tf, path, self._strip_name(name), budget, to_err, skip_path, top=True)

    def _add(self, tf, path, name, budget, to_err, skip_path, top=False) -> None:
        if self._excluded(name):
            return
        if skip_path is not None and path == skip_path:
            self._warn(f"{name}: file is the archive; not dumped")
            return
        node = self.node(path, follow=self.o["h"] or False)
        if node is None:
            self._fail(f"{name}: Cannot stat: No such file or directory")
            return
        un, gn = self._user_names()
        ti = tarfile.TarInfo(name)
        ti.uid, ti.gid = int(node[F.A_UID] or 0), int(node[F.A_GID] or 0)
        ti.uname, ti.gname = un.get(ti.uid, ""), gn.get(ti.gid, "")
        ti.mode = int(node[F.A_MODE] or 0) & 0o7777
        ti.mtime = int(self._mtime(path, node))
        typ = node[F.A_TYPE]
        data = None
        if typ == F.T_DIR:
            ti.type = tarfile.DIRTYPE
            if not self.is_root and not self.protocol.fs.perm_check(path, self.user, "r"):
                self._fail(f"{name}: Cannot open: Permission denied")
                return
        elif typ == F.T_LINK:
            ti.type = tarfile.SYMTYPE
            ti.linkname = str(node[F.A_TARGET] or "")
        elif typ in (F.T_CHR, F.T_BLK):
            ti.type = tarfile.CHRTYPE if typ == F.T_CHR else tarfile.BLKTYPE
        elif typ == F.T_FIFO:
            ti.type = tarfile.FIFOTYPE
        elif typ == F.T_SOCK:
            self._warn(f"{name}: socket ignored")
            return
        else:
            ti.type = tarfile.REGTYPE
            if not self.is_root and not self.protocol.fs.perm_check(path, self.user, "r"):
                self._fail(f"{name}: Cannot open: Permission denied")
                return
            try:
                data = bytes(self.fs.file_contents(path) or b"")
            except Exception:
                data = b""
            size = int(node[F.A_SIZE] or 0)
            if len(data) < size and budget[0] + size <= _TAR_CAP // 2:
                data = data + b"\0" * (size - len(data))  # sized but contentless fake files (binaries)
            budget[0] += len(data)
            if budget[0] > _TAR_CAP:
                raise _TarErr(f"tar: {name}: Cannot write: No space left on device\n"
                              "tar: Error is not recoverable: exiting now\n")
            ti.size = len(data)
        dname = name + "/" if ti.type == tarfile.DIRTYPE and not name.endswith("/") else name
        if self.o["v"]:
            self._verbose_out(self._long_line(ti) if self.o["v"] > 1 else dname + "\n", to_err)
        tf.addfile(ti, io.BytesIO(data) if data is not None else None)
        if ti.type == tarfile.DIRTYPE:
            try:
                kids = list(self.fs.listdir(path))
            except Exception:
                self._fail(f"{name}: Cannot open: Permission denied")
                return
            for k in kids:
                kp = posixpath.join(path, k)
                kn = name.rstrip("/") + "/" + k if name not in ("", ".") else k
                if name == ".":
                    kn = "./" + k
                self._add(tf, kp, kn, budget, to_err, skip_path)

    def _open_out(self):
        """(path) of the archive to write, after the checks tar does when it opens it; None = stdout."""
        if self.archive == "-":
            if self._stdout_tty():
                raise _TarErr("tar: Refusing to write archive contents to terminal (missing -f option?)\n"
                              "tar: Error is not recoverable: exiting now\n")
            return None
        p = self.ap(self.archive)
        d = posixpath.dirname(p) or "/"
        if not self.fs.exists(d) or not self.fs.isdir(d):
            raise _TarErr(f"tar: {self.archive}: Cannot open: No such file or directory\n"
                          "tar: Error is not recoverable: exiting now\n")
        if self.fs.isdir(p):
            raise _TarErr(f"tar: {self.archive}: Cannot open: Is a directory\n"
                          "tar: Error is not recoverable: exiting now\n")
        ok = self.can_write(p) if self.fs.exists(p) else self.can_create(p)
        if not ok:
            raise _TarErr(f"tar: {self.archive}: Cannot open: Permission denied\n"
                          "tar: Error is not recoverable: exiting now\n")
        return p

    def _write_out(self, path, raw: bytes) -> None:
        kind = self._compress_kind(True, self.archive)
        blob = self._compress(raw, kind)
        if path is None:
            self.writeBytes(blob)
            return
        ex = self.node(path)
        if ex is not None and ex[F.A_TYPE] == F.T_FILE:
            ex[F.A_CONTENTS] = blob
            ex[F.A_SIZE] = len(blob)
            ex[F.A_CTIME] = time.time()
            ex[F.A_REALFILE] = None
            return
        mode = _stat.S_IFREG | (0o666 & ~_umask(self))
        if not self.put_file(path, blob, mode):
            raise _TarErr(f"tar: {self.archive}: Cannot open: Disk quota exceeded\n"
                          "tar: Error is not recoverable: exiting now\n")

    def _create(self, ops) -> None:
        if not any(k == "F" for k, _ in ops):
            raise _TarErr("tar: Cowardly refusing to create an empty archive\n" + TAR_TRY)
        path = self._open_out()
        if path is not None and not self.fs.exists(path):
            self.put_file(path, b"", _stat.S_IFREG | (0o666 & ~_umask(self)))  # tar opens (creates) it first
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
            self._collect(ops, tf, skip_path=path)
        self._write_out(path, buf.getvalue())

    def _append(self, ops) -> None:
        if self.archive == "-":
            raise _TarErr("tar: Options '-Aru' are incompatible with '-f -'\n" + TAR_TRY)
        if self.o["z"]:
            raise _TarErr("tar: Cannot update compressed archives\n" + TAR_TRY)
        path = self._open_out()
        old = self.read(path) if self.fs.exists(path) else b""
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
            if old:
                got = self._members(old)
                if got:
                    src, members = got
                    for ti in members:
                        f = src.extractfile(ti) if ti.isfile() else None
                        tf.addfile(ti, io.BytesIO(f.read()) if f else None)
            self._collect(ops, tf, skip_path=path)
        self._write_out(path, buf.getvalue())

    def _delete(self, ops) -> None:
        if self.archive == "-" or self.o["z"]:
            raise _TarErr("tar: Cannot update compressed archives\n" + TAR_TRY if self.o["z"] else
                          "tar: Options '--delete' and '-f -' are incompatible\n" + TAR_TRY)
        pats = [v for k, v in ops if k == "F"]
        path = self._open_out()
        got = self._members(self._archive_bytes())
        if not got:
            return
        src, members = got
        seen = set()
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
            for ti in members:
                k = self._match(ti.name, pats)
                if k is not None:
                    seen.add(k)
                    continue
                f = src.extractfile(ti) if ti.isfile() else None
                tf.addfile(ti, io.BytesIO(f.read()) if f else None)
        for i, p in enumerate(pats):
            if i not in seen:
                self._fail(f"{p}: Not found in archive")
        self._write_out(path, buf.getvalue())


for _n in ("tar", "/bin/tar", "/usr/bin/tar"):
    commands[_n] = Command_tar


# ===================================================================================================== #43 readonly
def _readonly_names(sh) -> set:
    out = set()
    for s in (sh, _owner(sh)):
        attrs = ((getattr(s, "__dict__", {}).get("hh_bits") or {}).get("attrs") or {})
        out |= {k for k, v in attrs.items() if "r" in (v or ())}
    try:
        from cowrie.commands import r8cmds as R8
        out |= set(getattr(R8, "RO_BUILTIN", ()) or ())
    except Exception:
        pass
    return out


_ASSIGN_NAME = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)(\[[^\]]*\])?\+?=")


def _readonly_patch():
    from cowrie.shell import honeypot as HP
    if getattr(HP.HoneyPotShell._run_expanded, "_hh_r12", False):
        return
    orig = HP.HoneyPotShell._run_expanded

    def _run_expanded(self, cmdAndArgs):
        try:
            ro = None
            for piece in cmdAndArgs:
                if not isinstance(piece, str):
                    break
                m = _ASSIGN_NAME.match(piece)
                if not m:
                    break
                if ro is None:
                    ro = _readonly_names(self)
                if m.group(1) in ro:
                    self._write_shell_error(f"{self.error_prefix()}{m.group(1)}: readonly variable\n".encode())
                    self.last_exit_code = 1
                    self._advance()
                    return None
        except Exception:
            pass
        return orig(self, cmdAndArgs)

    _run_expanded._hh_r12 = True
    HP.HoneyPotShell._run_expanded = _run_expanded

    from cowrie.commands import base as BA

    class Command_export(BA.Command_export):
        def call(self) -> None:
            ro = None
            for arg in self.args:
                m = _ASSIGN_NAME.match(arg)
                if m:
                    if ro is None:
                        ro = _readonly_names(self.shell)
                    if m.group(1) in ro:
                        self.errorWrite(f"{self.shell.error_prefix()}{m.group(1)}: readonly variable\n")
                        self.exit_code = 1
                        self.args = [a for a in self.args if a is not arg]
            if self.args or self.exit_code == 0:
                super().call()

    commands["export"] = Command_export


_safe(_readonly_patch)


# ===================================================================================================== #46 enable -n
def _disabled(proto) -> set:
    return proto.__dict__.setdefault("hh_disabled_builtins", set())


def _patch_getcommand(proto) -> None:
    cls = next((c for c in type(proto).__mro__ if "getCommand" in vars(c)), None)
    if cls is None or getattr(cls.getCommand, "_hh_r12", False):
        return
    orig = cls.getCommand

    def getCommand(self, cmd, paths, cwd):
        dis = self.__dict__.get("hh_disabled_builtins")
        if dis and cmd in dis and "/" not in cmd:
            for d in paths:
                if not d:
                    continue
                p = f"{self.fs.resolve_path(d, cwd)}/{cmd}"
                if self.fs.exists(p) and not self.fs.isdir(p):
                    return orig(self, p, paths, cwd)
            return None
        return orig(self, cmd, paths, cwd)

    getCommand._hh_r12 = True
    cls.getCommand = getCommand


def _enable_patch():
    from cowrie.commands import shellbits as SB

    class Command_enable(SB.Command_enable):
        def call(self) -> None:
            args = list(self.args)
            o = set()
            while args and args[0].startswith("-") and len(args[0]) > 1:
                a = args.pop(0)
                if a == "--":
                    break
                for ch in a[1:]:
                    if ch not in "adnpsf":
                        self.bad_option("enable", f"-{ch}", self.USAGE)
                        return
                    o.add(ch)
            dis = _disabled(self.protocol)
            if "f" in o or "d" in o:
                return super().call()
            if not args:
                names = sorted(SB.SPECIAL_BUILTINS if "s" in o else SB.BUILTINS)
                for n in names:
                    off = n in dis
                    if "a" in o:
                        self.write(f"enable {'-n ' if off else ''}{n}\n")
                    elif "n" in o:
                        if off:
                            self.write(f"enable -n {n}\n")
                    elif not off:
                        self.write(f"enable {n}\n")
                return
            for n in args:
                if n not in SB.BUILTINS:
                    self.err(f"enable: {n}: not a shell builtin", 1)
                    continue
                if "n" in o:
                    dis.add(n)
                    _patch_getcommand(self.protocol)
                else:
                    dis.discard(n)

    class Command_type(SB.Command_type):
        def describe(self, name, flags):
            dis = self.protocol.__dict__.get("hh_disabled_builtins")
            if not dis or name not in dis:
                return super().describe(name, flags)
            saved = SB.BUILTINS
            SB.BUILTINS = [b for b in saved if b not in dis]
            try:
                return super().describe(name, flags)
            finally:
                SB.BUILTINS = saved

    commands["enable"] = Command_enable
    commands["type"] = Command_type


_safe(_enable_patch)


# ===================================================================================================== #47 disown
def _disown_patch():
    from cowrie.commands import r8cmds as R8
    from cowrie.shell import hh_shell as HH
    from cowrie.shell import procdyn as PD

    class Command_disown(R8.Command_disown):
        def start(self) -> None:
            try:
                jobs = HH.jobs_of(self.shell)
                o = HH.owner(self.shell)
                keep = o.__dict__.setdefault("hh_disowned", [])
                now = time.time()
                keep[:] = [j for j in keep if j.get("end") is None or j["end"] > now][-32:]
                for j in jobs:
                    if not any(j is k for k in keep):
                        keep.append(j)
            except Exception:
                pass
            return super().start()

    commands["disown"] = Command_disown

    if not getattr(PD.running_bg_jobs, "_hh_r12", False):
        orig = PD.running_bg_jobs

        def running_bg_jobs(p, now=None):
            out = orig(p, now)
            now = time.time() if now is None else now
            try:
                for sh in PD._owner_shells(p):
                    for j in list(sh.__dict__.get("hh_disowned") or []):
                        if (j.get("end") is None or j["end"] > now) and not any(j is x for _s, x in out):
                            out.append((sh, j))
            except Exception:
                pass
            return out

        running_bg_jobs._hh_r12 = True
        PD.running_bg_jobs = running_bg_jobs


_safe(_disown_patch)


# ===================================================================================================== #44 coproc  #45 select
_KW_COMPOUND = ("{", "if", "for", "while", "until", "case", "select")


def _src_slice(line: str, nodes) -> str:
    """Source text covered by the parser tokens/trees in nodes."""
    lo, hi = None, None
    for n in nodes:
        if hasattr(n, "meta"):
            if getattr(n.meta, "empty", True):
                continue
            a, b = n.meta.start_pos, n.meta.end_pos
        else:
            a, b = getattr(n, "start_pos", None), getattr(n, "end_pos", None)
        if a is None or b is None:
            continue
        lo = a if lo is None else min(lo, a)
        hi = b if hi is None else max(hi, b)
    if lo is None or not line:
        return ""
    return " ".join(line[lo:hi].split())


def _snippet_cmd(parser, text: str):
    tree = parser._lark_parse(text, "start")
    st = parser._split_statements(text, tree)
    return st[0] if st else None


def _parser_patch():
    from cowrie.shell import bashparse as BP
    if getattr(BP.BashParser._parse_command_head, "_hh_r12", False):
        return
    orig = BP.BashParser._parse_command_head

    def parse_select(self, line, cursor, op):
        cursor.next()  # "select"
        name = self._word_literal(cursor.peek())
        if name is None or not BP._NAME_RE.match(name):
            if cursor.peek() is None:
                return BP.SyntaxError_(token="", incomplete=True)
            return BP.SyntaxError_(token=self._unexpected(line, cursor))
        cursor.next()
        words = []
        has_in = False
        self._skip_separators(cursor) if self._token_type(cursor.peek()) == "NEWLINE" else None
        if self._keyword(cursor.peek()) == "in":
            has_in = True
            cursor.next()
            while True:
                node = cursor.peek()
                if node is None or self._is_separator(node) or self._keyword(node) == "do":
                    break
                if isinstance(node, BP.Tree) and node.data == "word":
                    words.append(self._word_source(line, cursor.next()))
                    continue
                break
        self._skip_separators(cursor)
        if self._keyword(cursor.peek()) != "do":
            return self._unexpected_error(line, cursor)
        cursor.next()
        body = self._parse_list(line, cursor, stop=frozenset({"done"}))
        err = self._expect(cursor, "done")
        if err is not None:
            return err
        wl = " ".join(words) if has_in else '"$@"'
        menu = _snippet_cmd(self, f"__hh_selmenu {wl}")
        cond = _snippet_cmd(self, f"__hh_select {name} {wl}")
        if menu is None or cond is None:
            return BP.SyntaxError_(token="do")
        loop = BP.WhileClause(condition=[cond], body=body, op=None)
        end = _snippet_cmd(self, "__hh_selrc")
        if end is None:
            return BP.BraceGroup(statements=[menu, loop], op=op)
        end.op = ";"
        return BP.BraceGroup(statements=[menu, loop, end], op=op)

    def parse_coproc(self, line, cursor, op):
        cursor.next()  # "coproc"
        if cursor.peek() is None or self._is_separator(cursor.peek()):
            if cursor.peek() is None:
                return BP.SyntaxError_(token="", incomplete=True)
            return BP.SyntaxError_(token=self._unexpected(line, cursor))
        name = "COPROC"
        nm = self._word_literal(cursor.peek())
        nxt = cursor.peek(1)
        if nm is not None and BP._NAME_RE.match(nm) and nm not in _KW_COMPOUND and (
                self._word_literal(nxt) in _KW_COMPOUND or (isinstance(nxt, BP.Tree) and nxt.data in
                                                            ("subshell", "arith_cmd", "case_clause"))):
            name = nm
            cursor.next()
        start = cursor.peek()
        pos0 = cursor.pos
        body = self._parse_command(line, cursor, None)
        if isinstance(body, BP.SyntaxError_):
            return body
        src = _src_slice(line, cursor.tokens[pos0:cursor.pos])
        if not src:
            try:
                from cowrie.shell import hh_shell as HH
                src = HH._stmt_text(body)
            except Exception:
                src = ""
        if not src:
            try:
                src = self._word_source(line, start)
            except Exception:
                src = "..."
        try:
            from cowrie.shell import hh_shell as HH
            m = HH._SLEEP.match(src) or HH._SLEEP_INF.match(src)
        except Exception:
            m = None
        tag = shlex.quote(src)
        if m:
            secs = 10 ** 9
            if m.re.groups:
                mult = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
                secs = float(m.group(1)) * mult
            only = _snippet_cmd(self, f"__hh_coproc --sleep {secs} {name} {tag}")
            if only is None:
                return BP.SyntaxError_(token="coproc")
            only.op = op
            return only
        first = _snippet_cmd(self, ":")
        store = _snippet_cmd(self, f"__hh_coproc --store 0 {name} {tag}")
        if first is None or store is None:
            return BP.SyntaxError_(token="coproc")
        return BP.Pipeline(stages=[first, body, store], op=op)

    def _parse_command_head(self, line, cursor, op):
        w = self._word_literal(cursor.peek())
        if w == "select" and not getattr(self.context, "hh_dash", False):
            return parse_select(self, line, cursor, op)
        if w == "coproc" and not getattr(self.context, "hh_dash", False):
            return parse_coproc(self, line, cursor, op)
        return orig(self, line, cursor, op)

    _parse_command_head._hh_r12 = True
    BP.BashParser._parse_command_head = _parse_command_head


_safe(_parser_patch)


def _builtins_patch():
    from cowrie.shell import hh_r10 as R10
    R10.EXTRA_BUILTINS = frozenset(R10.EXTRA_BUILTINS | {"__hh_select", "__hh_selmenu", "__hh_selrc", "__hh_coproc"})


_safe(_builtins_patch)


def _select_menu(cmd, items) -> str:
    try:
        cols = int(cmd.environ.get("COLUMNS") or 0) or _term_size(cmd)[1]
    except Exception:
        cols = 80
    n = len(items)
    if not n:
        return ""
    ilen = len(str(n))
    maxl = max(len(x) for x in items) + ilen + 2 + 2
    c = cols // maxl if maxl else 1
    c = max(c, 1)
    rows = n // c + (1 if n % c else 0)
    c = n // rows + (1 if n % rows else 0)
    if rows == 1:
        rows, c = c, 1
    first = len(str(rows))
    out = []
    for r in range(rows):
        ind, pos = r, 0
        line = ""
        while True:
            w = first if pos == 0 else ilen
            s = f"{ind + 1:>{w}}) {items[ind]}"
            line += s
            elen = len(items[ind]) + w + 2
            ind += rows
            if ind >= n:
                break
            frm, to = pos + elen, pos + maxl
            while frm < to:
                if to // 8 > frm // 8:
                    line += "\t"
                    frm += 8 - frm % 8
                else:
                    line += " "
                    frm += 1
            pos += maxl
        out.append(line + "\n")
    return "".join(out)


def _sel_eof(cmd) -> None:
    try:
        _owner(cmd.shell).__dict__["hh_sel_eof"] = True
    except Exception:
        pass


class Command_hh_selrc(HoneyPotCommand):
    """Status of a finished select: 1 when it ended at EOF, else that of the last command it ran."""

    def call(self) -> None:
        o = _owner(self.shell)
        eof = o.__dict__.pop("hh_sel_eof", False)
        if eof:
            self.exit_code = 1
            return
        try:
            self.exit_code = int(self.shell.last_exit_code or 0)
        except Exception:
            self.exit_code = 0


class Command_hh_selmenu(HoneyPotCommand):
    def call(self) -> None:
        self.errorWrite(_select_menu(self, list(self.args)))


def _select_cls():
    from cowrie.commands import read as RD

    class Command_hh_select(RD.Command_read):
        """One `select` round: PS3 on stderr, read a line into REPLY, set NAME (or "" for a bad answer).
        Status 1 at end of input (after a newline on stdout), which ends the generated while loop."""

        def start(self) -> None:
            a = list(self.args)
            self._sel_name = a[0] if a else "REPLY"
            self._sel_items = a[1:]
            self.args = []
            self.errorWrite(self.environ.get("PS3", "#? "))
            super().start()

        def finish(self, status: int) -> None:
            if getattr(self, "_hh9_done", False):
                return
            reply = "".join(c for c, _ in (self.chars or []))
            if status != 0:
                self.write("\n")
                if not reply:
                    self.environ["REPLY"] = ""
                _sel_eof(self)
                self.exit(1)
                return
            if reply.strip() == "":
                self.environ["REPLY"] = reply
                self.errorWrite(_select_menu(self, self._sel_items))
                self.errorWrite(self.environ.get("PS3", "#? "))
                self.chars = []
                if self.shared_input:
                    self.input_data = self.shell.stdin
                    if not self.input_data:
                        self.write("\n")
                        self.exit(1)
                        return
                    from cowrie.shell import hh_r9 as _hh9
                    line, complete, rest = _hh9.read_take(self, self.input_data)
                    self.shell.stdin = rest
                    self.chars = line
                    self.finish(0 if complete else 1)
                    return
                if self.input_data is not None:
                    self.write("\n")
                    self.exit(1)
                    return
                return  # live input: keep reading
            self.environ["REPLY"] = reply
            v = ""
            t = reply.strip()
            if re.fullmatch(r"[+-]?\d+", t) and 1 <= int(t) <= len(self._sel_items):
                v = self._sel_items[int(t) - 1]
            self.environ[self._sel_name] = v
            self.exit(0)

    commands["__hh_select"] = Command_hh_select


_safe(_select_cls)
commands["__hh_selmenu"] = Command_hh_selmenu
commands["__hh_selrc"] = Command_hh_selrc


class Command_hh_coproc(HoneyPotCommand):
    """End of a `coproc` pipeline (--store: its stdin is the coprocess output) or an emulated sleeping coproc."""

    consumes_stdin = True

    def start(self) -> None:
        try:
            self._go()
        except Exception:
            _log.error("r12 coproc: {e}", e=traceback.format_exc())
        self.exit()

    def _go(self) -> None:
        from cowrie.shell import hh_shell as HH
        a = list(self.args)
        mode, secs, name, src = a[0], float(a[1]), a[2], (a[3] if len(a) > 3 else "")
        sh = HH.owner(self.shell)
        try:
            pid = self.protocol.next_pid()
        except Exception:
            import random
            pid = random.randint(2000, 30000)
        jobs = HH.jobs_of(sh)
        n = (max(j["n"] for j in jobs) + 1) if jobs else 1
        now = time.time()
        label = f"coproc {name} {src}"
        job = {"n": n, "pid": pid, "cmd": label, "status": 0, "start": now,
               "end": (now + secs) if mode == "--sleep" else now}
        jobs.append(job)
        st = sh.__dict__.setdefault("hh_coproc", {})
        data = bytes(self.input_data or b"") if mode == "--store" else b""
        st.clear()
        st[63] = {"data": data[:1 << 20], "pos": 0, "name": name}
        for env in {id(sh.environ): sh.environ, id(self.environ): self.environ}.values():
            env[name] = HH.arr_encode(["63", "60"])
            env[f"{name}_PID"] = str(pid)
            env["!"] = str(pid)
        if getattr(sh, "interactive", False):
            self.errorWrite(f"[{n}] {pid}\n")


commands["__hh_coproc"] = Command_hh_coproc


def _readu_patch():
    from cowrie.shell import hh_r11 as R11
    if getattr(R11.read_u, "_hh_r12", False):
        return
    orig = R11.read_u

    def read_u(cmd, optlist):
        try:
            fdarg = next((a for o, a in optlist if o == "-u"), None)
            if fdarg is not None and re.fullmatch(r"\d+", fdarg):
                fd = int(fdarg)
                targets = getattr(cmd.pp, "targets", None) or {}
                from cowrie.shell import hh_shell as HH
                st = HH.owner(cmd.shell).__dict__.get("hh_coproc") or {}
                ent = st.get(fd)
                if fd not in targets and ent is not None:
                    from cowrie.shell import hh_r9 as _hh9
                    cmd.shared_input = False
                    cmd.chars = []
                    data = ent["data"][ent["pos"]:]
                    if not data:
                        cmd.finish(1)
                        return True
                    line, complete, rest = _hh9.read_take(cmd, data)
                    ent["pos"] += len(data) - len(rest)
                    cmd.chars = line
                    cmd.finish(0 if complete else 1)
                    return True
        except Exception:
            _log.error("r12 read -u: {e}", e=traceback.format_exc())
        return orig(cmd, optlist)

    read_u._hh_r12 = True
    R11.read_u = read_u


_safe(_readu_patch)
