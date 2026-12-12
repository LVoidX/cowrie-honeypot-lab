# lab realism patch 2026-12-10: output formats of ls, ps, last, lastb, w, who, users, uptime (GNU coreutils 9.1,
# procps-ng 4.0.2, util-linux 2.38 on Debian 12).  A blind audit spotted the stock Cowrie versions by their formats:
#   ls   : "2026-06-23 14:02" dates, link count always 1, no "total N", columns when piped, no -F/-i/-S/-t/-R/--color ...
#   ps   : misaligned columns ("systemd-network341"), --sort and `f` ignored, no row for the login session itself
#   last : only the current session; w/who/uptime disagreed in layout details
# What this module does:
#   ls/dir/vdir  GNU layout: "Mon DD HH:MM" or "Mon DD  YYYY" (>6 months old or in the future), link counts (dirs 2+subdirs),
#                "total N", column order top-to-bottom for the terminal width, one-per-line when stdout is not a terminal,
#                -a -A -b -B -C -d -f -F -g -G -h -H -i -I -k -l -L -m -n -N -o -p -q -Q -r -R -s -S -t -T -u -U -v -w -x -X -1,
#                --color=auto|always|never (Debian dircolors), --full-time, --time-style, --sort, --group-directories-first,
#                multiple operands (files first, "dir:" headers), shell-escape quoting on a terminal, "Permission denied"
#                for directories the login user cannot read (ENFORCE_PERMS below).
#   ps           procps column widths (USER 8 with "+", PID 7, ...), plain ps / aux / -ef / -e / f / -ejH / -o / -p / -u / -C /
#                --sort / --forest / -l / -j / --no-headers, long lines cut to the terminal width only on a terminal.
#                The process table = processes.json (same data as top) + this session's real chain:
#                sshd: USER [priv] -> sshd: USER@pts/0 (= protocol.login_pid) -> -bash ($$) -> ps, plus `systemd --user`.
#   last/lastb   deterministic wtmp: reboot line at boot_epoch with [shell] kernel_version, current session "still logged in",
#                earlier admin sessions of mark (private IPs, weekdays), "wtmp begins" at boot. -n N, -N, user/tty/reboot
#                filters, -F -R -a -i -w -x -s -t. lastb as non-root: "cannot open /var/log/btmp: Permission denied".
#   w/who/users/uptime  procps/coreutils layout, same login time / tty (pts/0) / client IP as `last`.
# Install on the honeypot as src/cowrie/commands/fmtcmds.py and list "fmtcmds" in command_modules of
# src/cowrie/commands/__init__.py just BEFORE "netfw" (later entries override earlier ones, so this overrides
# ls.py, ps.py, last.py, uptime.py and the w/who of base.py without editing them). Restart cowrie afterwards.
from __future__ import annotations

import calendar
import fnmatch
import json
import math
import os
import posixpath
import random
import re
import stat
import threading
import time
import zlib
from typing import Any

from cowrie.core.config import CowrieConfig
from cowrie.shell import fs
from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.pwd import Group, Passwd

commands: dict = {}

# A non-root login user gets "Permission denied" for directories it cannot read (e.g. /root), like on a real box.
# The baited files under /root are then only reachable for root logins / after sudo. Set False to list everything.
ENFORCE_PERMS = True

MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
WDAY = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]  # tm_wday: Monday = 0
SIX_MONTHS = 15778476  # coreutils: 31556952 / 2
MEM_TOTAL_KB = 4054744  # same as the fake /proc/meminfo and top.py


# --------------------------------------------------------------------------------------------------- shared helpers
def _stdout_is_tty(cmd: HoneyPotCommand) -> bool:
    """isatty(1): the client asked for a pty AND this command's stdout is the terminal (not a pipe/file/$())."""
    term = getattr(cmd.protocol, "terminal", None)
    if not getattr(term, "has_pty", True):
        return False
    targets = getattr(cmd.pp, "targets", None)
    if isinstance(targets, dict):
        t = targets.get(1)
        return bool(t) and t[0] == "terminal"
    return True


def _term_width(cmd: HoneyPotCommand) -> int:
    c = str(cmd.environ.get("COLUMNS", ""))
    if c.isdigit() and int(c) > 0:
        return int(c)
    try:
        w = int(cmd.protocol.user.windowSize[1])
        if w > 0:
            return w
    except Exception:
        pass
    return 80


_name_cache: dict = {"u": {}, "g": {}, "n": {}}


def _uid_name(uid: int) -> str:
    c = _name_cache["u"]
    if uid not in c:
        try:
            c[uid] = Passwd().getpwuid(uid)["pw_name"]
        except Exception:
            c[uid] = str(uid)
    return c[uid]


def _gid_name(gid: int) -> str:
    c = _name_cache["g"]
    if gid not in c:
        try:
            c[gid] = Group().getgrgid(gid)["gr_name"]
        except Exception:
            c[gid] = str(gid)
    return c[gid]


def _name_uid(name: str) -> int | None:
    try:
        return int(Passwd().getpwnam(name)["pw_uid"])
    except Exception:
        return None


def _hm(ts: float) -> str:
    t = time.localtime(ts)
    return f"{t.tm_hour:02d}:{t.tm_min:02d}"


def _ymd_hm(ts: float) -> str:
    t = time.localtime(ts)
    return f"{t.tm_year:04d}-{t.tm_mon:02d}-{t.tm_mday:02d} {t.tm_hour:02d}:{t.tm_min:02d}"


def _last_date(ts: float, seconds: bool = False) -> str:
    """util-linux style: 'Wed Dec  9 23:29' (+ ':SS YYYY' for the wtmp begins line / -F)."""
    t = time.localtime(ts)
    s = f"{WDAY[t.tm_wday]} {MON[t.tm_mon - 1]} {t.tm_mday:2d} {t.tm_hour:02d}:{t.tm_min:02d}"
    if seconds:
        s += f":{t.tm_sec:02d} {t.tm_year}"
    return s


def _boot(cmd: HoneyPotCommand) -> float:
    return float(cmd.protocol.boot_time())


def _pd():
    """cowrie.shell.procdyn (round 10: shared live-session registry), or None."""
    try:
        from cowrie.shell import procdyn
        return procdyn
    except Exception:
        return None


def _session_tty(cmd: HoneyPotCommand) -> str:
    pd = _pd()
    if pd is not None:
        try:
            return pd.tty_of(cmd.protocol)  # round 10: lowest free pts/N at login, shared by every session
        except Exception:
            pass
    term = getattr(cmd.protocol, "terminal", None)
    return "pts/0" if getattr(term, "has_pty", True) else "notty"


def _kernel() -> str:
    return CowrieConfig.get("shell", "kernel_version", fallback="6.1.0-21-amd64")


def _client_ip(cmd: HoneyPotCommand) -> str:
    return str(getattr(cmd.protocol, "clientIP", "") or "127.0.0.1")


def _login_time(cmd: HoneyPotCommand) -> float:
    return float(getattr(cmd.protocol, "logintime", time.time()))


def _login_user(cmd: HoneyPotCommand) -> str:
    """The user who logged in (not who `su` switched to): what utmp records."""
    try:
        return str(cmd.protocol.user.username)
    except Exception:
        return str(cmd.user["username"])


def _human(n: int, base: int = 1024) -> str:
    """gnulib human_readable with ceiling rounding: 4096 -> 4.0K, 10240 -> 10K, 1100000 -> 1.1M."""
    if n < base:
        return str(n)
    sfx = ["K", "M", "G", "T", "P", "E"] if base == 1024 else ["k", "M", "G", "T", "P", "E"]
    v = float(n)
    i = -1
    while v >= base and i < len(sfx) - 1:
        v /= base
        i += 1
    if v < 10:
        t = math.ceil(v * 10 - 1e-9) / 10
        if t >= 10:
            return f"{int(t)}{sfx[i]}"
        return f"{t:.1f}{sfx[i]}"
    r = math.ceil(v - 1e-9)
    if r >= base and i < len(sfx) - 1:
        return f"1.0{sfx[i + 1]}"
    return f"{r}{sfx[i]}"


# ------------------------------------------------------------------------------------------------------------- ls
LS_COLORS = {
    "di": "01;34", "ln": "01;36", "pi": "40;33", "so": "01;35", "do": "01;35", "bd": "40;33;01", "cd": "40;33;01",
    "or": "40;31;01", "su": "37;41", "sg": "30;43", "tw": "30;42", "ow": "34;42", "st": "37;44", "ex": "01;32",
}
_EXT_RED = ("tar tgz arc arj taz lha lz4 lzh lzma tlz txz tzo t7z zip z dz gz lrz lz lzo xz zst tzst bz2 bz tbz tbz2 tz deb "
            "rpm jar war ear sar rar alz ace zoo cpio 7z rz cab wim swm dwm esd").split()
_EXT_MAGENTA = ("jpg jpeg mjpg mjpeg gif bmp pbm pgm ppm tga xbm xpm tif tiff png svg svgz mng pcx mov mpg mpeg m2v mkv webm "
                "webp ogm mp4 m4v mp4v vob qt nuv wmv asf rm rmvb flc avi fli flv gl dl xcf xwd yuv cgm emf ogv ogx").split()
_EXT_CYAN = "aac au flac m4a mid midi mka mp3 mpc ogg ra wav oga opus spx xspf".split()
EXT_COLORS = {**{e: "01;31" for e in _EXT_RED}, **{e: "01;35" for e in _EXT_MAGENTA}, **{e: "00;36" for e in _EXT_CYAN}}

DEV_NUMBERS = {
    "null": (1, 3), "zero": (1, 5), "full": (1, 7), "random": (1, 8), "urandom": (1, 9), "kmsg": (1, 11), "mem": (1, 1),
    "tty": (5, 0), "console": (5, 1), "ptmx": (5, 2), "tty0": (4, 0), "tty1": (4, 1), "ttyS0": (4, 64), "sda": (8, 0),
    "sda1": (8, 1), "sda15": (8, 15), "fuse": (10, 229), "loop-control": (10, 237), "rtc0": (252, 0),
    "sda14": (8, 14), "sdb": (8, 16), "sdb1": (8, 17), "autofs": (10, 235), "btrfs-control": (10, 234),
    "cpu_dma_latency": (10, 124), "cuse": (10, 203), "hpet": (10, 228), "hwrng": (10, 183), "control": (10, 236),
    "tun": (10, 200), "port": (1, 4), "ppp": (108, 0), "psaux": (10, 1), "snapshot": (10, 231), "uhid": (10, 239),
    "uinput": (10, 223), "userfaultfd": (10, 126), "vga_arbiter": (10, 127), "sg0": (21, 0), "sg1": (21, 1),
    "event0": (13, 64), "event1": (13, 65), "mice": (13, 63), "vcs": (7, 0), "vcsa": (7, 128), "vcsu": (7, 64),
    **{f"tty{i}": (4, i) for i in range(64)}, **{f"ttyS{i}": (4, 64 + i) for i in range(4)},
    **{f"vcs{i}": (7, i) for i in range(1, 7)}, **{f"vcsa{i}": (7, 128 + i) for i in range(1, 7)},
    **{f"vcsu{i}": (7, 64 + i) for i in range(1, 7)}, **{f"loop{i}": (7, i) for i in range(8)},
}
SHELL_SPECIAL = set(" !\"$&()*;<>[\\^`|?{}")


class _Usage(Exception):
    pass


class _E:
    """One listed file: a snapshot of what lstat/stat would say about it."""
    __slots__ = ("name", "path", "typ", "mode", "uid", "gid", "size", "mtime", "nlink", "ino", "blocks", "target",
                 "tmode", "ttyp", "broken", "dev", "mns")


def _real_path(path: str, fsobj: Any, follow: bool = False) -> str:
    """Canonical path: symlinked directories on the way are resolved (/bin/x -> /usr/bin/x); the last component
    is only resolved when follow is set (a symlink keeps its own inode, like lstat)."""
    parts = [x for x in path.split("/") if x not in ("", ".")]
    cur: list = []
    hops = 0
    i = 0
    while i < len(parts):
        comp = parts[i]
        if comp == "..":
            if cur:
                cur.pop()
            i += 1
            continue
        cand = "/" + "/".join(cur + [comp])
        last = i == len(parts) - 1
        node = None
        if not last or follow:
            try:
                node = fsobj.getfile(cand, follow_symlinks=False)
            except Exception:
                node = None
        if node is not None and node[fs.A_TYPE] == fs.T_LINK and hops < 40:
            hops += 1
            tgt = str(node[fs.A_TARGET] or "")
            base = [] if tgt.startswith("/") else list(cur)
            parts = base + [x for x in tgt.split("/") if x not in ("", ".")] + parts[i + 1:]
            cur = []
            i = 0
            continue
        cur.append(comp)
        i += 1
    return "/" + "/".join(cur)


def _ino(path: str, fs=None, follow: bool = False) -> int:
    """Inode number of path. With the session filesystem given, symlinked directories on the way are resolved
    first, so /bin/hostname and /usr/bin/hostname share one inode; follow=True also resolves a final symlink
    (stat -L / ls -L), otherwise a symlink keeps its own inode."""
    if fs is not None:
        try:
            path = _real_path(path, fs, follow)
        except Exception:
            pass
    if path in ("/", "/srv/backup", "/boot/efi"):  # mount roots: ext4/vfat root inode
        return 2 if path != "/boot/efi" else 1
    if path in ("/lost+found", "/srv/backup/lost+found"):
        return 11
    return 12 + zlib.crc32(path.encode("utf-8", "replace")) % 1900000


_TYPCHAR = {fs.T_DIR: "d", fs.T_LINK: "l", fs.T_BLK: "b", fs.T_CHR: "c", fs.T_SOCK: "s", fs.T_FIFO: "p", fs.T_FILE: "-"}

_LONG = {  # long option -> (token, argument kind: 0 none, 1 required, 2 optional)
    "all": ("all", 0), "almost-all": ("almost", 0), "author": ("author", 0), "escape": ("escape", 0),
    "block-size": ("blocksize", 1), "ignore-backups": ("ignorebk", 0), "color": ("color", 2), "directory": ("dir", 0),
    "dired": ("dired", 0), "classify": ("classify", 2), "file-type": ("filetype", 0), "format": ("format", 1),
    "full-time": ("fulltime", 0), "group-directories-first": ("gdf", 0), "no-group": ("nogroup", 0),
    "human-readable": ("human", 0), "si": ("si", 0), "dereference-command-line": ("derefcmd", 0),
    "dereference": ("deref", 0), "hide": ("hide", 1), "hyperlink": ("hyperlink", 2), "inode": ("inode", 0),
    "ignore": ("ignore", 1), "kibibytes": ("kib", 0), "numeric-uid-gid": ("numeric", 0), "literal": ("literal", 0),
    "indicator-style": ("indstyle", 1), "hide-control-chars": ("hidectl", 0), "show-control-chars": ("showctl", 0),
    "quote-name": ("quote", 0), "quoting-style": ("quotestyle", 1), "reverse": ("reverse", 0),
    "recursive": ("recursive", 0), "size": ("size", 0), "sort": ("sort", 1), "time": ("time", 1),
    "time-style": ("timestyle", 1), "tabsize": ("tabsize", 1), "width": ("width", 1), "context": ("context", 0),
    "zero": ("zero", 0), "help": ("help", 0), "version": ("version", 0),
}
_SHORT = {
    "a": "all", "A": "almost", "b": "escape", "B": "ignorebk", "c": "timec", "C": "cols", "d": "dir", "D": "dired",
    "f": "f", "F": "classify", "g": "g", "G": "nogroup", "h": "human", "H": "derefcmd", "i": "inode", "I": "ignore",
    "k": "kib", "l": "long", "L": "deref", "m": "commas", "n": "numeric", "N": "literal", "o": "o", "p": "slash",
    "q": "hidectl", "Q": "quote", "r": "reverse", "R": "recursive", "s": "size", "S": "sortsize", "t": "sorttime",
    "T": "tabsize", "u": "timeu", "U": "sortnone", "v": "sortver", "w": "width", "x": "across", "X": "sortext",
    "Z": "context", "1": "one",
}
_SHORT_ARG = set("wTI")


def _natural_key(s: str) -> list:
    return [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in re.split(r"(\d+)", s) if p != ""]


class Command_ls(HoneyPotCommand):
    """GNU ls 9.1 (also dir and vdir)."""

    closed_stdout_status = 2
    prog = "ls"
    pre: list = []

    # ---------------------------------------------------------------- option parsing
    def _err(self, msg: str, usage: bool = True) -> _Usage:
        t = f"{self.prog}: {msg}\n"
        if usage:
            t += f"Try '{self.prog} --help' for more information.\n"
        return _Usage(t)

    def _apply(self, tok: str, val: str | None) -> None:
        if tok == "all":
            self.all = 2
        elif tok == "almost":
            self.all = max(self.all, 1) if self.all != 2 else 2
            if self.all == 0:
                self.all = 1
        elif tok == "f":
            self.all = 2
            self.sort = "none"
            self.color = "never"
        elif tok in ("long", "one", "cols", "across", "commas"):
            self.fmt = tok
        elif tok == "g":
            self.fmt = "long"
            self.noowner = True
        elif tok == "o":
            self.fmt = "long"
            self.nogroup = True
        elif tok == "numeric":
            self.fmt = "long"
            self.numeric = True
        elif tok == "nogroup":
            self.nogroup = True
        elif tok == "dir":
            self.dironly = True
        elif tok == "human":
            self.human = 1024
        elif tok == "si":
            self.human = 1000
        elif tok == "kib":
            self.human = None
        elif tok == "inode":
            self.inode = True
        elif tok == "size":
            self.size = True
        elif tok == "classify":
            if val in (None, "always", "yes", "force", "auto", "tty", "if-tty"):
                if val in ("auto", "tty", "if-tty") and not self.tty:
                    return
                self.classify = "F"
        elif tok == "filetype":
            self.classify = "filetype"
        elif tok == "slash":
            self.classify = "slash"
        elif tok == "indstyle":
            m = {"none": None, "slash": "slash", "file-type": "filetype", "classify": "F"}
            if val not in m:
                raise self._err(f"invalid argument '{val}' for '--indicator-style'", True)
            self.classify = m[val]
        elif tok == "color":
            v = "always" if val is None else val
            if v in ("always", "yes", "force"):
                self.color = "always"
            elif v in ("never", "no", "none"):
                self.color = "never"
            elif v in ("auto", "tty", "if-tty"):
                self.color = "auto"
            else:
                raise self._err(f"invalid argument '{v}' for '--color'\nValid arguments are:\n  - 'always', 'yes', 'force'\n"
                                f"  - 'never', 'no', 'none'\n  - 'auto', 'tty', 'if-tty'", True)
        elif tok == "fulltime":
            self.fmt = "long"
            self.timestyle = "full-iso"
        elif tok == "timestyle":
            v = str(val)
            if v.startswith("posix-"):
                v = v[6:]
            if v not in ("full-iso", "long-iso", "iso", "locale") and not v.startswith("+"):
                raise self._err(f"invalid argument '{val}' for 'time style'\nValid arguments are:\n  - [posix-]full-iso\n"
                                "  - [posix-]long-iso\n  - [posix-]iso\n  - [posix-]locale\n  - +FORMAT (e.g., +%H:%M) for a 'date'-style format", True)
            self.timestyle = v
        elif tok == "sort":
            m = {"none": "none", "size": "size", "time": "time", "version": "version", "extension": "ext", "width": "width", "name": "name"}
            if val not in m:
                raise self._err(f"invalid argument '{val}' for '--sort'\nValid arguments are:\n  - 'none'\n  - 'size'\n  - 'time'\n"
                                "  - 'version'\n  - 'extension'\n  - 'width'", True)
            self.sort = m[str(val)]
        elif tok == "sortsize":
            self.sort = "size"
        elif tok == "sorttime":
            self.sort = "time"
        elif tok == "sortnone":
            self.sort = "none"
        elif tok == "sortver":
            self.sort = "version"
        elif tok == "sortext":
            self.sort = "ext"
        elif tok in ("timec", "timeu"):
            self.timesel = "c" if tok == "timec" else "a"
        elif tok == "time":
            if val not in ("atime", "access", "use", "ctime", "status", "birth", "creation", "mtime", "modification"):
                raise self._err(f"invalid argument '{val}' for '--time'", True)
            self.timesel = {"atime": "a", "access": "a", "use": "a", "ctime": "c", "status": "c", "birth": "b",
                            "creation": "b"}.get(val, "m")
        elif tok == "reverse":
            self.reverse = True
        elif tok == "recursive":
            self.recursive = True
        elif tok == "ignorebk":
            self.ignorebk = True
        elif tok == "gdf":
            self.gdf = True
        elif tok == "deref":
            self.deref = "L"
        elif tok == "derefcmd":
            if self.deref != "L":
                self.deref = "H"
        elif tok == "literal":
            self.quotemode = "literal"
        elif tok == "quote":
            self.quotemode = "c"
        elif tok == "escape":
            self.quotemode = "escape"
        elif tok == "quotestyle":
            m = {"literal": "literal", "shell": "shell", "shell-always": "shell-always", "shell-escape": "shell-escape",
                 "shell-escape-always": "shell-escape", "c": "c", "escape": "escape", "locale": "c", "clocale": "c"}
            if val not in m:
                raise self._err(f"invalid argument '{val}' for '--quoting-style'", True)
            self.quotemode = m[str(val)]
        elif tok == "hidectl":
            self.hidectl = True
        elif tok == "showctl":
            self.hidectl = False
        elif tok == "width":
            if not str(val).isdigit():
                raise self._err(f"invalid line width: '{val}'", False)
            self.width_opt = int(str(val))
        elif tok == "tabsize":
            if not str(val).isdigit():
                raise self._err(f"invalid tab size: '{val}'", False)
        elif tok == "hide":
            self.hides.append(str(val))
        elif tok == "ignore":
            self.ignores.append(str(val))
        elif tok == "format":
            m = {"verbose": "long", "long": "long", "commas": "commas", "horizontal": "across", "across": "across",
                 "vertical": "cols", "single-column": "one"}
            if val not in m:
                raise self._err(f"invalid argument '{val}' for '--format'", True)
            self.fmt = m[str(val)]
        elif tok == "help":
            self.want_help = True
        elif tok == "version":
            self.want_version = True
        # author, context, zero, dired, hyperlink, blocksize: accepted, no visible effect here

    def _longkey(self, name: str) -> str:
        if name in _LONG:
            return name
        cands = [k for k in _LONG if k.startswith(name)]
        if len(cands) == 1:
            return cands[0]
        if len(cands) > 1:
            lst = "\n".join(f"  '--{c}'" for c in cands)
            raise self._err(f"option '--{name}' is ambiguous; possibilities:{lst.replace(chr(10), '')}", True)
        raise self._err(f"unrecognized option '--{name}'", True)

    def _parse(self, args: list) -> list:
        ops: list = []
        i = 0
        while i < len(args):
            a = args[i]
            i += 1
            if a == "--":
                ops.extend(args[i:])
                break
            if a.startswith("--"):
                name, eq, val = a[2:].partition("=")
                key = self._longkey(name)
                tok, kind = _LONG[key]
                if kind == 1 and not eq:
                    if i >= len(args):
                        raise self._err(f"option '--{key}' requires an argument", True)
                    val = args[i]
                    i += 1
                elif kind == 0 and eq:
                    raise self._err(f"option '--{key}' doesn't allow an argument", True)
                self._apply(tok, val if (eq or kind == 1) else None)
            elif a.startswith("-") and len(a) > 1:
                j = 1
                while j < len(a):
                    c = a[j]
                    j += 1
                    if c in _SHORT_ARG:
                        if j < len(a):
                            val = a[j:]
                            j = len(a)
                        elif i < len(args):
                            val = args[i]
                            i += 1
                        else:
                            raise self._err(f"option requires an argument -- '{c}'", True)
                        self._apply(_SHORT[c], val)
                    elif c in _SHORT:
                        self._apply(_SHORT[c], None)
                    else:
                        raise self._err(f"invalid option -- '{c}'", True)
            else:
                ops.append(a)
        return ops

    # ---------------------------------------------------------------- file info
    def _gids(self) -> set:
        """Primary + supplementary groups of the login user (= id), cached per command."""
        g = getattr(self, "_gid_cache", None)
        if g is None:
            try:
                g = set(self.fs._user_gids(self.user))
            except Exception:
                g = {int(self.user.get("gid", -1))}
            g = {int(x) for x in g if x is not None}
            self._gid_cache = g
        return g

    def _can(self, node: list, bit: int) -> bool:
        uid = int(self.user.get("uid", 0))
        if uid == 0:
            return True
        m = node[fs.A_MODE]
        if node[fs.A_UID] == uid:
            sh = 6
        elif node[fs.A_GID] in self._gids():
            sh = 3
        else:
            sh = 0
        return bool((m >> sh) & bit)

    def _traverse_denied(self, path: str) -> bool:
        """True when a directory on the way to path lacks search (x) permission for the login user."""
        if not ENFORCE_PERMS or int(self.user.get("uid", 0)) == 0:
            return False
        parts = [p for p in path.split("/") if p]
        cur = ""
        for p in parts[:-1]:
            cur += "/" + p
            n = self.fs.getfile(cur)
            if n is not None and n[fs.A_TYPE] == fs.T_DIR and not self._can(n, 1):
                return True
        return False

    def _mk(self, name: str, path: str, follow: bool) -> _E | None:
        node = self.fs.getfile(path, follow_symlinks=False)
        if node is None:
            return None
        e = _E()
        e.name = name
        e.path = path
        e.target = None
        e.tmode = None
        e.ttyp = None
        e.broken = False
        src = node
        typ = _TYPCHAR.get(node[fs.A_TYPE], "-")
        if node[fs.A_TYPE] == fs.T_LINK:
            tnode = self.fs.getfile(path)
            if tnode is None:
                e.broken = True
            if follow and tnode is not None:
                src = tnode
                typ = _TYPCHAR.get(tnode[fs.A_TYPE], "-")
            else:
                e.target = str(node[fs.A_TARGET] or "")
                if tnode is not None:
                    e.tmode = tnode[fs.A_MODE]
                    e.ttyp = _TYPCHAR.get(tnode[fs.A_TYPE], "-")
        e.typ = typ
        e.mode = src[fs.A_MODE]
        e.uid = src[fs.A_UID]
        e.gid = src[fs.A_GID]
        e.size = int(src[fs.A_SIZE] or 0)
        e.mtime = float(src[fs.A_CTIME] or 0)
        e.mns = None
        sel = getattr(self, "timesel", "m")
        if sel != "m" or self.timestyle == "full-iso":
            try:  # round 9: the same atime/mtime/ctime/birth (+ns) as stat, find -printf and python
                from cowrie.commands import fsview
                T = fsview.times(self.fs, _real_path(path, self.fs, bool(follow)), src)
                e.mtime = float(T[sel][0]) + T[sel][1] / 1e9
                e.mns = T[sel][1]
            except Exception:
                pass
        if typ == "d" and isinstance(src[fs.A_CONTENTS], list):
            e.nlink = 2 + sum(1 for c in src[fs.A_CONTENTS] if c[fs.A_TYPE] == fs.T_DIR)
        else:
            e.nlink = 1
        e.ino = _ino(path, self.fs, follow=bool(follow and node[fs.A_TYPE] == fs.T_LINK))
        if typ == "l":
            e.blocks = 0 if len(e.target or "") < 60 else 4
        else:
            e.blocks = math.ceil(e.size / 4096) * 4
        e.dev = DEV_NUMBERS.get(posixpath.basename(path), (0, 0)) if typ in "bc" else None
        if typ == "c" and posixpath.dirname(path) == "/dev/pts" and posixpath.basename(path).isdigit():
            e.dev = (136, int(posixpath.basename(path)))  # UNIX98 pty slaves (round 10)
        return e

    # ---------------------------------------------------------------- formatting pieces
    def _perms(self, e: _E) -> str:
        m = e.mode
        p = [e.typ]
        p.append("r" if m & stat.S_IRUSR else "-")
        p.append("w" if m & stat.S_IWUSR else "-")
        p.append(("s" if m & stat.S_IXUSR else "S") if m & stat.S_ISUID else ("x" if m & stat.S_IXUSR else "-"))
        p.append("r" if m & stat.S_IRGRP else "-")
        p.append("w" if m & stat.S_IWGRP else "-")
        p.append(("s" if m & stat.S_IXGRP else "S") if m & stat.S_ISGID else ("x" if m & stat.S_IXGRP else "-"))
        p.append("r" if m & stat.S_IROTH else "-")
        p.append("w" if m & stat.S_IWOTH else "-")
        p.append(("t" if m & stat.S_IXOTH else "T") if m & stat.S_ISVTX else ("x" if m & stat.S_IXOTH else "-"))
        return "".join(p)

    def _size_str(self, e: _E) -> str:
        if e.dev is not None:
            return f"{e.dev[0]}, {e.dev[1]}"
        return _human(e.size, self.human) if self.human else str(e.size)

    def _blocks_str(self, e: _E) -> str:
        return _human(e.blocks * 1024, self.human) if self.human else str(e.blocks)

    def _time_str(self, e: _E) -> str:
        ts = e.mtime
        t = time.localtime(ts)
        now = time.time()
        recent = (now - SIX_MONTHS) < ts <= now
        st = self.timestyle or "locale"
        if st == "full-iso":
            ns = e.mns if e.mns is not None else (zlib.crc32(e.path.encode()) * 2654435761) % 1000000000
            off = t.tm_gmtoff or 0
            sign = "+" if off >= 0 else "-"
            off = abs(off)
            return (f"{t.tm_year:04d}-{t.tm_mon:02d}-{t.tm_mday:02d} {t.tm_hour:02d}:{t.tm_min:02d}:{t.tm_sec:02d}."
                    f"{ns:09d} {sign}{off // 3600:02d}{(off % 3600) // 60:02d}")
        if st == "long-iso":
            return f"{t.tm_year:04d}-{t.tm_mon:02d}-{t.tm_mday:02d} {t.tm_hour:02d}:{t.tm_min:02d}"
        if st == "iso":
            if recent:
                return f"{t.tm_mon:02d}-{t.tm_mday:02d} {t.tm_hour:02d}:{t.tm_min:02d}"
            return f"{t.tm_year:04d}-{t.tm_mon:02d}-{t.tm_mday:02d} "
        if st.startswith("+"):
            fmt = st[1:]
            if "\n" in fmt:
                a, b = fmt.split("\n", 1)
                fmt = a if not recent else b
            try:
                return time.strftime(fmt, t)
            except Exception:
                return ""
        if recent:
            return f"{MON[t.tm_mon - 1]} {t.tm_mday:2d} {t.tm_hour:02d}:{t.tm_min:02d}"
        return f"{MON[t.tm_mon - 1]} {t.tm_mday:2d}  {t.tm_year}"

    def _color_code(self, typ: str, mode: int, name: str, broken: bool = False) -> str:
        if typ == "l":
            return LS_COLORS["or"] if broken else LS_COLORS["ln"]
        if typ == "d":
            ow = bool(mode & stat.S_IWOTH)
            st = bool(mode & stat.S_ISVTX)
            if st and ow:
                return LS_COLORS["tw"]
            if ow:
                return LS_COLORS["ow"]
            if st:
                return LS_COLORS["st"]
            return LS_COLORS["di"]
        if typ == "p":
            return LS_COLORS["pi"]
        if typ == "s":
            return LS_COLORS["so"]
        if typ in "bc":
            return LS_COLORS["bd"]
        if mode & stat.S_ISUID:
            return LS_COLORS["su"]
        if mode & stat.S_ISGID:
            return LS_COLORS["sg"]
        if mode & 0o111:
            return LS_COLORS["ex"]
        if "." in name[1:]:
            return EXT_COLORS.get(name.rsplit(".", 1)[1], "")
        return ""

    def _indicator(self, typ: str, mode: int) -> str:
        c = self.classify
        if not c:
            return ""
        if typ == "d":
            return "/"
        if c == "slash":
            return ""
        if typ == "l":
            return "@"
        if typ == "s":
            return "="
        if typ == "p":
            return "|"
        if c == "F" and typ == "-" and mode & 0o111:
            return "*"
        return ""

    def _quote(self, name: str) -> tuple[str, bool]:
        """(text, was_quoted) for the name under the current quoting style."""
        qm = self.qmode
        if qm == "literal":
            if self.hidectl:
                name = "".join("?" if ord(c) < 32 or ord(c) == 127 else c for c in name)
            return name, False
        if qm == "escape":
            out = []
            for c in name:
                if c == " ":
                    out.append("\\ ")
                elif c == "\\":
                    out.append("\\\\")
                elif c == "\t":
                    out.append("\\t")
                elif c == "\n":
                    out.append("\\n")
                elif ord(c) < 32 or ord(c) == 127:
                    out.append("\\%03o" % ord(c))
                else:
                    out.append(c)
            return "".join(out), False
        if qm == "c":
            return '"' + name.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\t", "\\t") + '"', True
        # shell-escape / shell / shell-always
        if any(ord(c) < 32 or ord(c) == 127 for c in name) and qm == "shell-escape":
            out = []
            for c in name:
                if c == "\t":
                    out.append("\\t")
                elif c == "\n":
                    out.append("\\n")
                elif c == "'":
                    out.append("\\'")
                elif c == "\\":
                    out.append("\\\\")
                elif ord(c) < 32 or ord(c) == 127:
                    out.append("\\%03o" % ord(c))
                else:
                    out.append(c)
            return "$'" + "".join(out) + "'", True
        need = qm == "shell-always" or any(c in SHELL_SPECIAL for c in name) or name[:1] in ("#", "~") or name == ""
        if "'" in name:
            need = True
        if not need:
            return name, False
        if "'" in name:
            if not any(c in name for c in '"$\\`'):
                return f'"{name}"', True
            return "'" + name.replace("'", "'\\''") + "'", True
        return f"'{name}'", True

    def _name_cell(self, text: str, typ: str, mode: int, broken: bool, pad: bool, ind: bool = True) -> tuple[str, int]:
        """(output text with colour/escapes, visible width) for an already quoted name."""
        vis = len(text)
        out = text
        if self.use_color:
            code = self._color_code(typ, mode, text, broken)
            if code:
                out = f"\x1b[0m\x1b[{code}m{text}\x1b[0m"
        if ind:
            i = self._indicator(typ, mode)
            out += i
            vis += len(i)
        if pad:
            out = " " + out
            vis += 1
        return out, vis

    def _name_of(self, e: _E, pad: bool) -> tuple[str, int]:
        txt, _q = self._quote(e.name)
        cell, vis = self._name_cell(txt, e.typ, e.mode, e.broken, pad)
        if self.fmt == "long" and e.typ == "l" and e.target is not None:
            ttxt, _q2 = self._quote(e.target)
            if e.tmode is not None and self.use_color:
                tcell, tvis = self._name_cell(ttxt, e.ttyp or "-", e.tmode, False, False)
            elif e.tmode is not None:
                tcell, tvis = self._name_cell(ttxt, e.ttyp or "-", e.tmode, False, False)
            else:
                tcell, tvis = ttxt, len(ttxt)
            cell += " -> " + tcell
            vis += 4 + tvis
        return cell, vis

    # ---------------------------------------------------------------- sorting / filtering
    def _visible(self, name: str) -> bool:
        if name in (".", ".."):
            return self.all == 2
        if name.startswith(".") and self.all == 0:
            return False
        if self.ignorebk and name.endswith("~"):
            return False
        for pat in self.ignores:
            if fnmatch.fnmatchcase(name, pat):
                return False
        if self.all != 2:
            for pat in self.hides:
                if fnmatch.fnmatchcase(name, pat):
                    return False
        return True

    def _sort(self, ents: list) -> list:
        s = self.sort
        if s == "none":
            res = list(ents)
        else:
            res = sorted(ents, key=lambda e: e.name.encode("utf-8", "replace"))
            if s == "size":
                res.sort(key=lambda e: -e.size)
            elif s == "time":
                res.sort(key=lambda e: -e.mtime)
            elif s == "version":
                res = sorted(ents, key=lambda e: _natural_key(e.name))
            elif s == "ext":
                res.sort(key=lambda e: e.name.rsplit(".", 1)[1] if "." in e.name else "")
            elif s == "width":
                res.sort(key=lambda e: len(e.name))
        if self.reverse:
            res.reverse()
        if self.gdf:
            res = [e for e in res if e.typ == "d"] + [e for e in res if e.typ != "d"]
        return res

    # ---------------------------------------------------------------- layout
    def _emit(self, ents: list, is_dir: bool) -> None:
        if not ents and not (is_dir and (self.fmt == "long" or self.size)):
            return
        quoted_any = False
        if self.qmode in ("shell-escape", "shell"):
            quoted_any = any(self._quote(e.name)[1] or (e.typ == "l" and self.fmt == "long" and e.target is not None
                                                        and self._quote(e.target)[1]) for e in ents)
        if is_dir and (self.fmt == "long" or self.size):
            tot = sum(e.blocks for e in ents)
            self.write("total " + (_human(tot * 1024, self.human) if self.human else str(tot)) + "\n")
        if not ents:
            return
        cells = [self._name_of(e, quoted_any and not self._quote(e.name)[1]) for e in ents]
        fmt = self.fmt
        if fmt == "long":
            self._emit_long(ents, cells)
            return
        frills: list = []
        if self.inode or self.size:
            wi = max(len(str(e.ino)) for e in ents) if self.inode else 0
            wb = max(len(self._blocks_str(e)) for e in ents) if self.size else 0
            for e in ents:
                f = ""
                if self.inode:
                    f += str(e.ino).rjust(wi) + " "
                if self.size:
                    f += self._blocks_str(e).rjust(wb) + " "
                frills.append(f)
        else:
            frills = [""] * len(ents)
        items = [(f + c[0], len(f) + c[1]) for f, c in zip(frills, cells)]
        if fmt == "one":
            for t, _v in items:
                self.write(t + "\n")
        elif fmt == "commas":
            pos = 0
            out = []
            for i, (t, v) in enumerate(items):
                if i:
                    if pos + v + 2 > self.line_len:
                        out.append(",\n")
                        pos = 0
                    else:
                        out.append(", ")
                        pos += 2
                out.append(t)
                pos += v
            self.write("".join(out) + "\n")
        elif fmt == "across":
            self._columns(items, across=True)
        else:
            self._columns(items, across=False)

    def _columns(self, items: list, across: bool) -> None:
        n = len(items)
        W = self.line_len
        max_cols = max(1, min(n, W // 3))
        best = None
        for cols in range(max_cols, 0, -1):
            if across:
                rows = math.ceil(n / cols)
                colof = lambda i, cols=cols: i % cols
                ncols = min(cols, n)
            else:
                rows = math.ceil(n / cols)
                ncols = math.ceil(n / rows)
                colof = lambda i, rows=rows: i // rows
            widths = [0] * ncols
            for i, (_t, v) in enumerate(items):
                c = colof(i)
                if v > widths[c]:
                    widths[c] = v
            total = sum(widths) + 2 * (ncols - 1)
            if total <= W or cols == 1:
                best = (cols, rows, ncols, widths)
                break
        cols, rows, ncols, widths = best  # type: ignore[misc]
        lines = []
        if across:
            for start in range(0, n, ncols):
                row = items[start:start + ncols]
                lines.append(self._join_row(row, widths))
        else:
            for r in range(rows):
                row = [items[c * rows + r] for c in range(ncols) if c * rows + r < n]
                lines.append(self._join_row(row, widths))
        self.write("\n".join(lines) + "\n")

    @staticmethod
    def _join_row(row: list, widths: list) -> str:
        out = []
        for k, (t, v) in enumerate(row):
            out.append(t)
            if k < len(row) - 1:
                out.append(" " * (widths[k] - v + 2))
        return "".join(out)

    def _emit_long(self, ents: list, cells: list) -> None:
        rows = []
        for e, c in zip(ents, cells):
            r = []
            if self.inode:
                r.append((str(e.ino), "R"))
            if self.size:
                r.append((self._blocks_str(e), "R"))
            r.append((self._perms(e), "L"))
            r.append((str(e.nlink), "R"))
            if not self.noowner:
                r.append((str(e.uid) if self.numeric else _uid_name(e.uid), "L"))
            if not self.nogroup:
                r.append((str(e.gid) if self.numeric else _gid_name(e.gid), "L"))
            r.append((self._size_str(e), "R"))
            r.append((self._time_str(e), "L"))
            rows.append(r)
        ncol = len(rows[0])
        widths = [max(len(r[k][0]) for r in rows) for k in range(ncol)]
        for r, c in zip(rows, cells):
            parts = []
            for k, (t, a) in enumerate(r):
                parts.append(t.rjust(widths[k]) if a == "R" else t.ljust(widths[k]))
            self.write(" ".join(parts) + " " + c[0] + "\n")

    # ---------------------------------------------------------------- main
    def _read_dir(self, path: str) -> list:
        node = self.fs.getfile(path)
        kids = node[fs.A_CONTENTS] if node is not None and isinstance(node[fs.A_CONTENTS], list) else []
        ents = []
        if self.all == 2:
            d = self._mk(".", path, True)  # . and .. are directories, never the symlink on the way (/proc/self/fd/..)
            parent = posixpath.dirname(path.rstrip("/")) or "/"
            dd = self._mk("..", parent, True)
            if d is not None:
                d.ino = _ino(path, self.fs, follow=True)
                ents.append(d)
            if dd is not None:
                dd.ino = _ino(parent, self.fs, follow=True)
                ents.append(dd)
        for k in kids:
            nm = k[fs.A_NAME]
            if not self._visible(nm):
                continue
            e = self._mk(nm, posixpath.join(path, nm), self.deref == "L")
            if e is not None:
                ents.append(e)
        return [e for e in ents if e.name in (".", "..") or self._visible(e.name)]

    def _list_dir(self, path: str, shown: str, header: bool, first: list, top: bool) -> None:
        node = self.fs.getfile(path)
        if node is None:
            return
        if ENFORCE_PERMS and not self._can(node, 4):
            self.errorWrite(f"{self.prog}: cannot open directory '{shown}': Permission denied\n")
            self.rc = max(self.rc, 2 if top else 1)
            return
        if not first[0]:
            self.write("\n")
        first[0] = False
        if header:
            hq = self._quote(shown)[0] if self.qmode in ("shell-escape", "shell") else shown
            self.write(hq + ":\n")
        ents = self._sort(self._read_dir(path))
        self._emit(ents, True)
        if self.recursive:
            for e in ents:
                if e.typ == "d" and e.name not in (".", ".."):
                    sub = shown + e.name if shown.endswith("/") else shown + "/" + e.name
                    self._list_dir(e.path, sub, True, first, False)

    def _help(self) -> None:
        self.write(f"Usage: {self.prog} [OPTION]... [FILE]...\n"
                   "List information about the FILEs (the current directory by default).\n"
                   "Sort entries alphabetically if none of -cftuvSUX nor --sort is specified.\n\n"
                   "Mandatory arguments to long options are mandatory for short options too.\n"
                   "  -a, --all                  do not ignore entries starting with .\n"
                   "  -A, --almost-all           do not list implied . and ..\n"
                   "  -d, --directory            list directories themselves, not their contents\n"
                   "  -h, --human-readable       with -l and -s, print sizes like 1K 234M 2G etc.\n"
                   "  -l                         use a long listing format\n"
                   "  -r, --reverse              reverse order while sorting\n"
                   "  -R, --recursive            list subdirectories recursively\n"
                   "  -S                         sort by file size, largest first\n"
                   "  -t                         sort by time, newest first; see --time\n"
                   "      --help     display this help and exit\n"
                   "      --version  output version information and exit\n\n"
                   "GNU coreutils online help: <https://www.gnu.org/software/coreutils/>\n"
                   "Full documentation <https://www.gnu.org/software/coreutils/ls>\n"
                   "or available locally via: info '(coreutils) ls invocation'\n")

    def call(self) -> None:
        self.rc = 0
        self.tty = _stdout_is_tty(self)
        self.fmt = None
        self.all = 0
        self.dironly = False
        self.human = None
        self.inode = False
        self.size = False
        self.classify = None
        self.color = None
        self.timestyle = None
        self.timesel = "m"
        self.sort = "name"
        self.reverse = False
        self.recursive = False
        self.nogroup = False
        self.noowner = False
        self.numeric = False
        self.ignorebk = False
        self.gdf = False
        self.deref = None
        self.quotemode = None
        self.hidectl = None
        self.width_opt = None
        self.hides: list = []
        self.ignores: list = []
        self.want_help = False
        self.want_version = False
        try:
            ops = self._parse(list(self.pre) + list(self.args))
        except _Usage as e:
            self.errorWrite(str(e))
            self.exit_code = 2
            return
        if self.want_help:
            self._help()
            return
        if self.want_version:
            self.write("ls (GNU coreutils) 9.1\nCopyright (C) 2022 Free Software Foundation, Inc.\n"
                       "License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n"
                       "This is free software: you are free to change and redistribute it.\n"
                       "There is NO WARRANTY, to the extent permitted by law.\n\n"
                       "Written by Richard M. Stallman and David MacKenzie.\n")
            return
        self.use_color = self.color == "always" or (self.color == "auto" and self.tty)
        if self.fmt is None:
            self.fmt = "cols" if self.tty else "one"
        if self.timesel != "m" and self.fmt != "long" and self.sort == "name":
            self.sort = "time"  # -c / -u without -l: sort by that time (GNU)
        self.line_len = self.width_opt if self.width_opt else _term_width(self)
        if self.quotemode:
            self.qmode = self.quotemode
        else:
            self.qmode = "shell-escape" if self.tty else "literal"
        if self.hidectl is None:
            self.hidectl = self.tty
        implicit = not ops
        if implicit:
            ops = ["."]
        files: list = []
        dirs: list = []
        for arg in ops:
            path = self.fs.resolve_path(arg, self.cwd)
            if self._traverse_denied(path):
                self.errorWrite(f"{self.prog}: cannot access '{arg}': Permission denied\n")
                self.rc = 2
                continue
            node = self.fs.getfile(path, follow_symlinks=False)
            if node is None:
                self.errorWrite(f"{self.prog}: cannot access '{arg}': No such file or directory\n")
                self.rc = 2
                continue
            follow_cmd = self.deref in ("L", "H") or (self.fmt != "long" and not self.classify and not self.dironly)
            follow_cmd = follow_cmd and not self.dironly if self.deref != "L" else True
            if arg.endswith("/") or arg.endswith("/."):
                follow_cmd = True  # "link/" names the directory the link points to
            if node[fs.A_TYPE] == fs.T_LINK and follow_cmd:
                if self.fs.getfile(path) is None:
                    self.errorWrite(f"{self.prog}: cannot access '{arg}': No such file or directory\n")
                    self.rc = 2
                    continue
                e = self._mk(arg, path, True)
            else:
                e = self._mk(arg, path, self.deref == "L")
            if e is None:
                continue
            if e.typ == "d" and not self.dironly:
                dirs.append(e)
            else:
                files.append(e)
        files = self._sort(files)
        dirs = self._sort(dirs)
        first = [True]
        if files:
            self._emit(files, False)
            first[0] = False
        header = (len(ops) > 1) or self.recursive
        for d in dirs:
            self._list_dir(d.path, d.name, header, first, True)
        self.exit_code = self.rc


class Command_dir(Command_ls):
    prog = "dir"
    pre = ["-C", "-b"]


class Command_vdir(Command_ls):
    prog = "vdir"
    pre = ["-l", "-b"]


for _p in ("/usr/bin/", "/bin/", ""):
    commands[_p + "ls"] = Command_ls
    commands[_p + "dir"] = Command_dir
    commands[_p + "vdir"] = Command_vdir


# ------------------------------------------------------------------------------------------------------------- ps
def _parse_cpu_time(s: Any) -> int:
    try:
        parts = [int(x) for x in str(s).split(":")]
    except Exception:
        return 0
    if len(parts) == 2:
        return parts[0] * 60 + parts[1]
    if len(parts) == 3:
        return parts[0] * 3600 + parts[1] * 60 + parts[2]
    return 0


def _hms(s: float) -> str:
    s = int(s)
    return f"{s // 3600:02d}:{(s % 3600) // 60:02d}:{s % 60:02d}"


def _bsdtime(s: float) -> str:
    s = int(s)
    return f"{s // 60}:{s % 60:02d}"


def _start_str(ts: float, now: float) -> str:
    d = now - ts
    t = time.localtime(ts)
    if d < 86400:
        return f"{t.tm_hour:02d}:{t.tm_min:02d}"
    if d < 6 * 86400:
        return f"{WDAY[t.tm_wday]}{t.tm_mday:02d}"
    if d < 365 * 86400:
        return f"{MON[t.tm_mon - 1]}{t.tm_mday:02d}"
    return f"{t.tm_year}"


def _etime(s: float) -> str:
    s = max(0, int(s))
    d, r = divmod(s, 86400)
    h, r = divmod(r, 3600)
    m, sec = divmod(r, 60)
    if d:
        return f"{d}-{h:02d}:{m:02d}:{sec:02d}"
    if h:
        return f"{h:02d}:{m:02d}:{sec:02d}"
    return f"{m:02d}:{sec:02d}"


_FALLBACK_PROCS = [
    {"USER": "root", "PID": 1, "STAT": "Ss", "VSZ": 167716, "RSS": 12948, "TTY": "?", "TIME": "0:41", "COMMAND": "/sbin/init",
     "COMM": "systemd", "CPU": 0.0, "MEM": 0.3},
    {"USER": "root", "PID": 397, "STAT": "Ss", "VSZ": 15428, "RSS": 9472, "TTY": "?", "TIME": "0:01",
     "COMMAND": "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", "COMM": "sshd", "CPU": 0.0, "MEM": 0.2},
]


def _proc(**kw: Any) -> dict:
    d = dict(pid=0, ppid=0, user="root", uid=0, stat="S", vsz=0, rss=0, tty="?", time=0, start=0.0, args="", comm="",
             cpu=0.0, mem=0.0, pgid=0, sid=0, ni=0, tpgid=-1, nlwp=1)
    d.update(kw)
    if not d["comm"]:
        d["comm"] = posixpath.basename(str(d["args"]).split(" ")[0])[:15]
    return d


def _build_procs(cmd: HoneyPotCommand, self_args: str) -> tuple[list, dict]:
    """Process table = processes.json (same source as top) + this session's real chain."""
    boot = _boot(cmd)
    now = time.time()
    raw = list(getattr(cmd.protocol.user.server, "process", None) or []) or list(_FALLBACK_PROCS)
    procs: list = []
    listener = None
    for p in raw:
        pid = int(p["PID"])
        args = str(p.get("COMMAND", ""))
        user = str(p.get("USER", "root"))
        uid = _name_uid(user)
        if uid is None:
            uid = {"root": 0, "messagebus": 100, "systemd-network": 998, "systemd-timesync": 997}.get(user, 0)
        stat_s = str(p.get("STAT", "S"))
        kthread = args.startswith("[")
        if pid in (1, 2):
            ppid = 0
        elif kthread:
            ppid = 2
        else:
            ppid = 1
        ni = -20 if "<" in stat_s else (19 if "N" in stat_s else 0)
        tty = str(p.get("TTY", "?"))
        d = _proc(pid=pid, ppid=ppid, user=user, uid=uid, stat=stat_s, vsz=int(p.get("VSZ") or 0), rss=int(p.get("RSS") or 0),
                  tty=tty, time=_parse_cpu_time(p.get("TIME")), start=_pid_start(cmd, boot, pid, now), args=args,
                  comm=str(p.get("COMM") or ""), cpu=float(p.get("CPU") or 0), mem=float(p.get("MEM") or 0),
                  pgid=0 if kthread else pid, sid=0 if kthread else pid, ni=ni, tpgid=(pid if tty != "?" else -1),
                  nlwp=2 if "l" in stat_s else 1)  # round 11: = /proc/<pid>/status Threads and /proc/loadavg
        if kthread and not d["comm"]:
            d["comm"] = args.strip("[]")[:15]
        elif kthread:
            d["comm"] = d["comm"][:15]
        if args.startswith("sshd: /usr/sbin/sshd"):
            listener = pid
        procs.append(d)
    try:  # backup jobs running right now (offsite-sync, borg compact/check, borg serve sessions) = ss/journal (round 8)
        from cowrie.commands import sysextra as _sx
        for j in _sx.running_jobs(cmd.protocol, now):
            rss = int(j["rss"])
            el = max(0.0, now - j["start"])
            busy = 0.35 if ("aws" in j["args"] or "python3" in j["args"]) else 0.002
            procs.append(_proc(pid=j["pid"], ppid=j["ppid"], user=j["user"], uid=j["uid"], stat=j["stat"], vsz=int(j["vsz"]),
                               rss=rss, time=int(el * busy), start=j["start"], args=j["args"],
                               cpu=round(min(99.0, busy * 100), 1), mem=rss / MEM_TOTAL_KB * 100,
                               pgid=j["ppid"] if j["ppid"] > 454 else j["pid"], sid=j["ppid"] if j["ppid"] > 454 else j["pid"],
                               ni=19 if "N" in j["stat"] else 0, nlwp=7 if j["stat"].endswith("l") else 1))
    except Exception:
        pass
    lp = int(getattr(cmd.protocol, "login_pid", 20000))
    login_user = _login_user(cmd)
    luid = int(getattr(cmd.protocol.user, "uid", cmd.user.get("uid", 0)))
    lt = _login_time(cmd)
    pty = getattr(getattr(cmd.protocol, "terminal", None), "has_pty", True)
    tty = _session_tty(cmd) if pty else "?"
    if tty == "notty":
        tty, pty = "?", False
    base = dict(start=lt)
    priv = lp - 6
    pd = _pd()
    um = lp - 4
    try:
        um = pd.user_manager_pid(cmd.protocol, luid, lp) if pd else lp - 4
    except Exception:
        pass
    procs.append(_proc(pid=priv, ppid=listener or 1, user="root", uid=0, stat="Ss", vsz=16644, rss=10688, args=f"sshd: {login_user} [priv]",
                       comm="sshd", mem=10688 / MEM_TOTAL_KB * 100, pgid=listener or 1, sid=listener or 1, **base))
    umt = lt
    if um != lp - 4 and pd is not None:
        umt = min([x["t"] for x in pd.sessions() if x["uid"] == luid] + [lt])
    procs.append(_proc(pid=um, ppid=1, user=login_user, uid=luid, stat="Ss", vsz=20188, rss=9884, args="/lib/systemd/systemd --user",
                       comm="systemd", mem=9884 / MEM_TOTAL_KB * 100, pgid=um, sid=um, start=umt))
    procs.append(_proc(pid=um + 1, ppid=um, user=login_user, uid=luid, stat="S", vsz=21128, rss=1964, args="(sd-pam)",
                       comm="(sd-pam)", mem=1964 / MEM_TOTAL_KB * 100, pgid=um, sid=um, start=umt))
    procs.append(_proc(pid=lp, ppid=priv, user=login_user, uid=luid, stat="S", vsz=16984, rss=6812, args=f"sshd: {login_user}@{tty if pty else 'notty'}",
                       comm="sshd", mem=6812 / MEM_TOTAL_KB * 100, pgid=listener or 1, sid=listener or 1, **base))
    shells = [s for s in getattr(cmd.protocol, "cmdstack", []) if hasattr(s, "queue_line")]
    seen: set = set()
    prev = lp
    first_shell = None
    for idx, s in enumerate(shells):
        if s.pid in seen:
            continue
        # sub-shells that only run one stage of a pipeline / $(...) are not processes of their own here
        if idx > 0 and not getattr(s, "interactive", False):
            continue
        seen.add(s.pid)
        bp = _proc(pid=s.pid, ppid=prev, user=s.user.get("username", login_user), uid=int(s.user.get("uid", luid)), stat="Ss",
                   vsz=8064 if idx == 0 else 7916, rss=5120, tty=tty, args="-bash" if idx == 0 else "bash", comm="bash",
                   mem=5120 / MEM_TOTAL_KB * 100, pgid=s.pid, sid=first_shell or s.pid, tpgid=cmd.pid if pty else -1,
                   start=min(max(getattr(s, "start_time", lt), lt), now))
        if first_shell is None:
            first_shell = s.pid
        procs.append(bp)
        prev = s.pid
    me = _proc(pid=cmd.pid, ppid=prev if prev != lp else (shells[0].pid if shells else cmd.ppid), user=cmd.user["username"], uid=int(cmd.user["uid"]), stat="R+" if pty else "R",
               vsz=11088, rss=4352, tty=tty, args=self_args, comm="ps", mem=4352 / MEM_TOTAL_KB * 100, pgid=cmd.pid,
               sid=first_shell or cmd.pid, tpgid=cmd.pid if pty else -1, start=now)
    procs.append(me)
    if pd is not None:  # round 10: this session's background jobs + every other live login (sshd, -bash, its command)
        have = {x["pid"] for x in procs}
        try:
            extra = pd.bg_procs(cmd.protocol, now) + pd.other_procs(cmd.protocol, now)
        except Exception:
            extra = []
        keys = ("pid", "ppid", "user", "uid", "stat", "vsz", "rss", "tty", "start", "args", "comm", "pgid", "sid", "tpgid", "nlwp")
        for r in extra:
            if r["pid"] in have:
                continue
            have.add(r["pid"])
            el = max(0.0, now - float(r["start"]))
            busy = 0.0004 if r["comm"] in ("sleep", "sshd", "bash", "systemd", "(sd-pam)") else 0.003
            procs.append(_proc(**{k: r[k] for k in keys}, time=int(el * busy), mem=r["rss"] / MEM_TOTAL_KB * 100))
    procs.sort(key=lambda p: p["pid"])
    return procs, me


# column table: key -> (header, width, alignment, getter(p, ctx))
def _uname(p: dict, ctx: dict) -> str:
    u = str(p["user"])
    return u if len(u) <= 8 else u[:7] + "+"


_PS_COLS: dict = {
    "pid": ("PID", 7, "R", lambda p, c: str(p["pid"])),
    "ppid": ("PPID", 7, "R", lambda p, c: str(p["ppid"])),
    "pgid": ("PGID", 7, "R", lambda p, c: str(p["pgid"])),
    "sid": ("SID", 7, "R", lambda p, c: str(p["sid"])),
    "tpgid": ("TPGID", 6, "R", lambda p, c: str(p["tpgid"])),
    "user": ("USER", 8, "L", _uname),
    "uidname": ("UID", 8, "L", _uname),
    "uid": ("UID", 5, "R", lambda p, c: str(p["uid"])),
    "gid": ("GID", 5, "R", lambda p, c: str(p["uid"])),
    "%cpu": ("%CPU", 4, "R", lambda p, c: f"{p['cpu']:.1f}"),
    "%mem": ("%MEM", 4, "R", lambda p, c: f"{p['mem']:.1f}"),
    "vsz": ("VSZ", 6, "R", lambda p, c: str(p["vsz"])),
    "rss": ("RSS", 5, "R", lambda p, c: str(p["rss"])),
    "sz": ("SZ", 6, "R", lambda p, c: str(p["vsz"] // 4)),
    "tty": ("TTY", 8, "L", lambda p, c: p["tty"]),
    "stat": ("STAT", 4, "L", lambda p, c: p["stat"]),
    "s": ("S", 1, "L", lambda p, c: p["stat"][0]),
    "start": ("START", 5, "L", lambda p, c: _start_str(p["start"], c["now"])),
    "stime": ("STIME", 5, "L", lambda p, c: _start_str(p["start"], c["now"])),
    "lstart": ("STARTED", 24, "R", lambda p, c: _last_date(p["start"], True)),
    "time": ("TIME", 8, "R", lambda p, c: _hms(p["time"])),
    "bsdtime": ("TIME", 6, "R", lambda p, c: _bsdtime(p["time"])),
    "etime": ("ELAPSED", 11, "R", lambda p, c: _etime(c["now"] - p["start"])),
    "etimes": ("ELAPSED", 7, "R", lambda p, c: str(int(c["now"] - p["start"]))),
    "comm": ("COMMAND", 15, "L", lambda p, c: c["tree"].get(p["pid"], "") + p["comm"]),
    "ucmd": ("CMD", 15, "L", lambda p, c: c["tree"].get(p["pid"], "") + p["comm"]),
    "cmd": ("CMD", 7, "L", lambda p, c: c["tree"].get(p["pid"], "") + p["args"]),
    "args": ("COMMAND", 7, "L", lambda p, c: c["tree"].get(p["pid"], "") + p["args"]),
    "ni": ("NI", 3, "R", lambda p, c: str(p["ni"])),
    "pri": ("PRI", 3, "R", lambda p, c: str(60 if p["ni"] == -20 else 80 - p["ni"])),
    "c": ("C", 2, "R", lambda p, c: "0"),
    "f": ("F", 1, "R", lambda p, c: "4" if p["uid"] == 0 else "0"),
    "psr": ("PSR", 3, "R", lambda p, c: str(p["pid"] % 2)),
    "wchan": ("WCHAN", 6, "L", lambda p, c: "-" if p["stat"].startswith("R") else "do_wai" if p["stat"][0] == "S" else "-"),
    "addr": ("ADDR", 4, "R", lambda p, c: "-"),
    "nlwp": ("NLWP", 4, "R", lambda p, c: str(p.get("nlwp", 1) or 1)),
}
_PS_ALIAS = {
    "pcpu": "%cpu", "cp": "%cpu", "cpu": "%cpu", "pmem": "%mem", "mem": "%mem", "vsize": "vsz", "rsz": "rss", "tt": "tty",
    "state": "s", "start_time": "start", "cputime": "time", "euser": "user", "ruser": "user", "uname": "user", "euid": "uid",
    "ruid": "uid", "command": "args", "nice": "ni", "priority": "pri", "pgrp": "pgid", "ppid": "ppid", "thcount": "nlwp",
    "session": "sid", "tname": "tty", "flags": "f", "flag": "f", "lwp": "pid", "tid": "pid", "fname": "ucmd", "egid": "gid",
    "rgid": "gid", "group": "gid", "pending": "ni",
}
_PS_USAGE = ("Usage:\n ps [options]\n\n Try 'ps --help <simple|list|output|threads|misc|all>'\n"
             "  or 'ps --help <s|l|o|t|m|a>'\n for additional help text.\n\nFor more details see ps(1).\n")
_SORT_KEYS = {
    "pid": "pid", "ppid": "ppid", "pgid": "pgid", "sid": "sid", "%cpu": "cpu", "pcpu": "cpu", "cp": "cpu", "cpu": "cpu",
    "%mem": "mem", "pmem": "mem", "mem": "mem", "vsz": "vsz", "vsize": "vsz", "rss": "rss", "rsz": "rss", "sz": "vsz",
    "start": "start", "start_time": "start", "stime": "start", "lstart": "start", "bsdstart": "start", "time": "time", "cputime": "time", "user": "user",
    "euser": "user", "uid": "uid", "euid": "uid", "comm": "comm", "ucmd": "comm", "cmd": "args", "args": "args",
    "command": "args", "tty": "tty", "tt": "tty", "stat": "stat", "state": "stat", "s": "stat", "ni": "ni", "nice": "ni",
    "pri": "ni", "priority": "ni",
}


def _split_list(s: str) -> list:
    return [x for x in re.split(r"[,\s]+", s.strip()) if x]


class Command_ps(HoneyPotCommand):
    """procps-ng 4.0.2 ps."""

    def _bad(self, msg: str) -> None:
        self.errorWrite(msg)
        self.exit_code = 1

    def call(self) -> None:
        a = list(self.args)
        sel_all = False
        bsd_a = bsd_x = False
        bsd_fmt = None
        unix_fmt = None
        forest = False
        hier = False
        sel_pids: list = []
        sel_users: list = []
        sel_cmds: list = []
        sel_ttys: list = []
        sel_ppids: list = []
        sel_dash_a = False
        o_cols: list | None = None
        o_extra: list = []
        sort_keys: list = []
        headers = True
        wide = 0
        running = False
        i = 0
        bsd_tokens = True

        def take(j: int, glued: str) -> tuple[str, int]:
            if glued:
                return glued, j
            if j < len(a):
                return a[j], j + 1
            raise ValueError("arg")

        try:
            while i < len(a):
                t = a[i]
                i += 1
                if t == "--help" or t == "-h" and False:
                    self.write(_PS_USAGE)
                    return
                if t in ("-V", "--version", "V"):
                    self.write("ps from procps-ng 4.0.2\n")
                    return
                if t.startswith("--"):
                    k, eq, v = t[2:].partition("=")
                    if k == "forest":
                        forest = True
                    elif k in ("no-headers", "no-heading"):
                        headers = False
                    elif k == "headers":
                        headers = True
                    elif k in ("sort", "pid", "ppid", "user", "format", "cols", "columns", "width", "tty", "group", "Group", "sid", "deselect"):
                        if k == "deselect":
                            continue
                        if not eq:
                            if i >= len(a):
                                self._bad("error: argument is missing\n" + _PS_USAGE)
                                return
                            v = a[i]
                            i += 1
                        if k == "sort":
                            sort_keys += _split_list(v)
                        elif k == "pid":
                            sel_pids += _split_list(v)
                        elif k == "ppid":
                            sel_ppids += _split_list(v)
                        elif k == "user":
                            sel_users += _split_list(v)
                        elif k == "format":
                            o_cols = (o_cols or []) + _split_list(v)
                        elif k in ("cols", "columns", "width"):
                            if v.isdigit():
                                wide = int(v)
                        elif k == "tty":
                            sel_ttys += _split_list(v)
                    elif k in ("info", "lines", "rows"):
                        pass
                    else:
                        self._bad(f"error: unknown gnu long option\n{_PS_USAGE}")
                        return
                    continue
                dash = t.startswith("-") and len(t) > 1
                body = t[1:] if dash else t
                if dash:
                    m = re.match(r"^([a-zA-Z]*?)u([a-zA-Z]+)$", body)
                    if m and set(m.group(1)) <= set("aexfjlwNZHF") and _name_uid(m.group(2)) is None and not body.startswith("u"):
                        dash = False  # "-aux" and friends: BSD syntax with a stray dash
                if not dash:
                    if body.isdigit() and not t.startswith("-"):
                        sel_pids.append(body)
                        continue
                    j = 0
                    while j < len(body):
                        c = body[j]
                        j += 1
                        if c == "a":
                            bsd_a = True
                        elif c == "x":
                            bsd_x = True
                        elif c == "u":
                            bsd_fmt = "u"
                        elif c == "l":
                            bsd_fmt = bsd_fmt or "l"
                        elif c == "j":
                            bsd_fmt = bsd_fmt or "j"
                        elif c in "vs":
                            bsd_fmt = bsd_fmt or "v"
                        elif c == "f":
                            forest = True
                        elif c == "w":
                            wide += 1
                        elif c == "h":
                            headers = False
                        elif c == "r":
                            running = True
                        elif c == "e" or c in "mnSTcCgLkX":
                            pass
                        elif c == "t":
                            v, i = take(i, body[j:])
                            sel_ttys += _split_list(v)
                            j = len(body)
                        elif c == "p":
                            v, i = take(i, body[j:])
                            sel_pids += _split_list(v)
                            j = len(body)
                        elif c == "o":
                            v, i = take(i, body[j:])
                            o_cols = (o_cols or []) + _split_list(v)
                            j = len(body)
                        elif c == "O":
                            v, i = take(i, body[j:])
                            o_extra += _split_list(v)
                            j = len(body)
                        else:
                            self._bad(f"error: unsupported SysV option\n\n{_PS_USAGE}")
                            return
                    continue
                j = 0
                while j < len(body):
                    c = body[j]
                    j += 1
                    if c in "eA":
                        sel_all = True
                    elif c == "a":
                        sel_dash_a = True
                    elif c == "x":
                        bsd_x = True
                    elif c == "f":
                        unix_fmt = unix_fmt if unix_fmt in ("F",) else "f"
                    elif c == "F":
                        unix_fmt = "F"
                    elif c == "l":
                        unix_fmt = "l"
                    elif c == "j":
                        unix_fmt = "j"
                    elif c == "y" or c in "mLTcMZ":
                        pass
                    elif c == "H":
                        hier = True
                    elif c == "w":
                        wide += 1
                    elif c == "h":
                        headers = False
                    elif c == "N":
                        pass
                    elif c in "uUpoOCtgGsqr":
                        v, i = take(i, body[j:])
                        j = len(body)
                        if c in "uU":
                            sel_users += _split_list(v)
                        elif c == "p" or c == "q":
                            sel_pids += _split_list(v)
                        elif c == "o":
                            o_cols = (o_cols or []) + _split_list(v)
                        elif c == "O":
                            o_extra += _split_list(v)
                        elif c == "C":
                            sel_cmds += _split_list(v)
                        elif c == "t":
                            sel_ttys += _split_list(v)
                    else:
                        self._bad(f"error: unsupported SysV option\n\n{_PS_USAGE}")
                        return
        except ValueError:
            self._bad("error: improper list\n\n" + _PS_USAGE)
            return

        # ------- user / pid list validation
        pids: set = set()
        for x in sel_pids:
            if not x.isdigit():
                self._bad("error: process ID list syntax error\n\n" + _PS_USAGE)
                return
            pids.add(int(x))
        ppids = {int(x) for x in sel_ppids if x.isdigit()}
        uids: set = set()
        for x in sel_users:
            if x.isdigit():
                uids.add(int(x))
                continue
            u = _name_uid(x)
            if u is None:
                self._bad(f"error: user name does not exist\n\n{_PS_USAGE}")
                return
            uids.add(u)

        # ------- columns
        unix_style = unix_fmt is not None or sel_all or sel_dash_a or o_cols is not None or bool(
            pids or uids or sel_cmds) and not (bsd_a or bsd_fmt)
        if o_cols is not None or o_extra:
            keys = []
            heads: dict = {}
            if o_cols is None:
                base = (["pid", "tty", "stat", "bsdtime", "args"] if (bsd_a or bsd_x or forest) and not unix_fmt else ["pid", "tty", "time", "cmd"])
                o_cols = base
                o_cols = o_cols[:1] + o_extra + o_cols[1:]
            cwid: dict = {}
            for spec in o_cols:
                k, eq, h = spec.partition("=")
                k = k.lower()
                _km = re.fullmatch(r"(.+):(\d+)", k)  # r14: procps "user:12" = column width
                if _km:
                    k = _km.group(1)
                    cwid[len(keys)] = int(_km.group(2))
                k = _PS_ALIAS.get(k, k)
                if k == "user" and False:
                    pass
                if k not in _PS_COLS:
                    self._bad(f'error: unknown user-defined format specifier "{spec.partition("=")[0]}"\n{_PS_USAGE}')
                    return
                keys.append(k)
                if eq:
                    heads[len(keys) - 1] = h
            cols = [(k, heads.get(n)) for n, k in enumerate(keys)]
            self._cwid = cwid
        else:
            if bsd_fmt == "u":
                ks = ["user", "pid", "%cpu", "%mem", "vsz", "rss", "tty", "stat", "start", "bsdtime", "args"]
            elif bsd_fmt == "l":
                ks = ["f", "uid", "pid", "ppid", "pri", "ni", "vsz", "rss", "wchan", "stat", "tty", "bsdtime", "args"]
            elif bsd_fmt == "j":
                ks = ["ppid", "pid", "pgid", "sid", "tty", "tpgid", "stat", "uid", "bsdtime", "args"]
            elif bsd_fmt == "v":
                ks = ["pid", "tty", "stat", "bsdtime", "args"]
            elif unix_fmt == "f":
                ks = ["uidname", "pid", "ppid", "c", "stime", "tty", "time", "cmd"]
            elif unix_fmt == "F":
                ks = ["uidname", "pid", "ppid", "c", "sz", "rss", "psr", "stime", "tty", "time", "cmd"]
            elif unix_fmt == "l":
                ks = ["f", "s", "uid", "pid", "ppid", "c", "pri", "ni", "addr", "sz", "wchan", "tty", "time", "ucmd"]
            elif unix_fmt == "j":
                ks = ["pid", "pgid", "sid", "tty", "time", "ucmd"]
            elif (bsd_a or bsd_x or forest) and not unix_style:
                ks = ["pid", "tty", "stat", "bsdtime", "args"]
            else:  # procps default "pid,tname,time,ucmd": `bash`, not `-bash` (that is -f / args)
                ks = ["pid", "tty", "time", "ucmd"]
            if bsd_fmt:
                pass
            cols = [(k, None) for k in ks]
            if unix_fmt == "j" and hier:
                pass

        procs, me = _build_procs(self, "ps " + " ".join(self.args) if self.args else "ps")
        now = time.time()
        pty = me["tty"] != "?"

        # ------- selection
        def default_sel(p: dict) -> bool:
            return p["tty"] == me["tty"] and p["uid"] == me["uid"] and (me["tty"] != "?" or p["pid"] == me["pid"])

        preds: list = []
        if sel_all or (bsd_a and bsd_x):
            chosen = procs
        else:
            if bsd_a and not bsd_x:
                preds.append(lambda p: p["tty"] != "?")
            if bsd_x and not bsd_a:
                preds.append(lambda p: p["uid"] == me["uid"])
            if sel_dash_a:
                preds.append(lambda p: p["tty"] != "?" and "s" not in p["stat"])
            if pids:
                preds.append(lambda p: p["pid"] in pids)
            if ppids:
                preds.append(lambda p: p["ppid"] in ppids)
            if uids:
                preds.append(lambda p: p["uid"] in uids)
            if sel_cmds:
                preds.append(lambda p: p["comm"] in sel_cmds)
            if sel_ttys:
                names = set()
                for tn in sel_ttys:
                    names.add(tn if "/" in tn or tn.startswith("tty") or tn == "?" else ("pts/" + tn if tn.isdigit() else tn))
                preds.append(lambda p: p["tty"] in names)
            if not preds:
                preds.append(default_sel)
            chosen = [p for p in procs if any(f(p) for f in preds)]
        if running:
            chosen = [p for p in chosen if p["stat"].startswith("R")]

        # ------- sorting
        for spec in reversed(sort_keys):
            neg = spec.startswith("-")
            kname = spec.lstrip("+-")
            kk = _SORT_KEYS.get(kname)
            if kk is None:
                self._bad("error: unknown sort specifier\n\n" + _PS_USAGE)
                return
            chosen.sort(key=lambda p, kk=kk: p[kk] if not isinstance(p[kk], str) else p[kk].lower(), reverse=neg)

        # ------- forest
        tree: dict = {}
        if forest or hier:
            byp = {p["pid"]: p for p in chosen}
            kids: dict = {}
            roots = []
            for p in chosen:
                if p["ppid"] in byp and p["pid"] != p["ppid"]:
                    kids.setdefault(p["ppid"], []).append(p)
                else:
                    roots.append(p)
            order: list = []

            def walk(p: dict, anc: list, depth: int, is_top_child: bool) -> None:
                if depth == 0:
                    tree[p["pid"]] = ""
                elif hier and not forest:
                    tree[p["pid"]] = "  " * depth
                else:
                    tree[p["pid"]] = "".join(" |  " if m else "    " for m in anc[1:]) + " \\_ "
                order.append(p)
                ch = kids.get(p["pid"], [])
                for n, c in enumerate(ch):
                    walk(c, anc + [n < len(ch) - 1], depth + 1, False)

            top = [p for p in roots]
            init = [p for p in top if p["pid"] == 1]
            # procps prints kthreadd's tree first; the children of pid 1 are then roots of their own, left aligned
            seq: list = [p for p in top if p["pid"] == 2]
            for p in init:
                seq.append(p)
                for c in kids.pop(p["pid"], []):
                    seq.append(c)
            seq += [p for p in top if p["pid"] not in (1, 2)]
            for p in seq:
                walk(p, [], 0, True)
            chosen = order
        ctx = {"now": now, "tree": tree}

        # ------- render
        specs = []
        cwid = getattr(self, "_cwid", {}) or {}
        for ci, (k, h) in enumerate(cols):
            hd, w, al, fn = _PS_COLS[k]
            if h is not None:
                hd = h
            if ci in cwid:
                w = cwid[ci]
                if k in ("user", "euser", "ruser", "uidname", "group", "egroup", "rgroup") and ci != len(cols) - 1:
                    fn = (lambda f, W: (lambda p, c: (lambda v: v if len(v) <= W else v[:W - 1] + "+")(f(p, c))))(fn, w)
                specs.append((hd, w, al, fn))
                continue
            specs.append((hd, max(w, len(h)) if h else w, al, fn))
        lines = []
        if headers and not (o_cols is not None and all(h == "" for _k, h in cols if h is not None) and all(h is not None for _k, h in cols)):
            lines.append(self._row([s[0] for s in specs], specs))
        for p in chosen:
            lines.append(self._row([s[3](p, ctx) for s in specs], specs))
        tty = _stdout_is_tty(self)
        if tty:
            width = 0 if wide >= 2 else (132 if wide == 1 else _term_width(self))
            if width:
                lines = [ln[:width] for ln in lines]
        self.write("".join(ln + "\n" for ln in lines))
        if not chosen:
            self.exit_code = 1

    @staticmethod
    def _row(vals: list, specs: list) -> str:
        out = []
        last = len(specs) - 1
        for n, (v, s) in enumerate(zip(vals, specs)):
            w, al = s[1], s[2]
            if al == "R":
                out.append(v.rjust(w))
            elif n == last:
                out.append(v)
            else:
                out.append(v.ljust(w))
        return " ".join(out)


for _p in ("/usr/bin/", "/bin/", ""):
    commands[_p + "ps"] = Command_ps


# ------------------------------------------------------------------------------------------- wtmp / last / lastb
def _day_start(y: int, m: int, d: int, hh: int, mm: int, ss: int = 0) -> float:
    return time.mktime((y, m, d, hh, mm, ss, 0, 0, -1))


ADMIN_HOSTS = ["10.0.3.14"] * 6  # r15 (audit #16): admins come in through bastion-01 only (/etc/hosts); 10.0.3.22 / 10.9.0.6 were unexplained


def _history(boot: float, cutoff: float) -> list:
    """Deterministic wtmp: earlier sessions of the admin since the boot (login, logout, user, tty, host)."""
    out: list = []
    bt = time.localtime(boot)
    # the first thing after a boot: someone sets the box up from the office network
    r0 = random.Random("fmt-root-" + str(int(boot)))
    s0 = boot + 540 + r0.randint(0, 120)
    e0 = s0 + 1800 + r0.randint(0, 1700)
    out.append((s0, e0, "root", "pts/0", "10.0.3.14"))
    day0 = _day_start(bt.tm_year, bt.tm_mon, bt.tm_mday, 0, 0)
    n_days = int((cutoff - day0) // 86400) + 2
    for n in range(n_days):
        base = day0 + n * 86400
        t = time.localtime(base + 7200)
        rng = random.Random(f"fmt-last-{t.tm_year}-{t.tm_mon}-{t.tm_mday}")
        weekday = t.tm_wday < 5
        cnt = rng.choice([0, 1, 1, 1, 2, 2, 3]) if weekday else rng.choice([0, 0, 0, 0, 1])
        lo, hi = (8 * 60 + 5, 18 * 60 + 30) if weekday else (10 * 60, 22 * 60)
        starts = sorted(rng.randint(lo, hi) for _ in range(cnt))
        prev_end = 0.0
        for sm in starts:
            st = _day_start(t.tm_year, t.tm_mon, t.tm_mday, sm // 60, sm % 60, rng.randint(0, 59))
            u = rng.random()
            dur = rng.randint(190, 1500) if u < 0.55 else (rng.randint(1500, 5400) if u < 0.85 else rng.randint(5400, 14400))
            host = rng.choice(ADMIN_HOSTS)
            tty = "pts/1" if rng.random() < 0.12 else "pts/0"
            if st < prev_end + 120:
                continue
            en = st + dur
            prev_end = en
            if st <= boot + 1800 + 1800 or en > cutoff - 120:
                continue
            out.append((st, en, "mark", tty, host))
    out.sort(key=lambda x: -x[0])
    return out


# Real interactive logins from Cowrie's own JSON logs, so a returning visitor finds their earlier sessions in `last`.
# Only sessions that got a pty (sshd writes wtmp only for those) or telnet. Parsed incrementally, at most every 60 s;
# the first scan runs in a background thread at import (the rotated logs can be tens of MB).
_PROC_START = time.time()
_RL: dict = {"files": {}, "sessions": {}, "scanned": 0.0}
_RL_LOCK = threading.Lock()


def _iso_ts(s: str) -> float:
    try:
        return float(calendar.timegm(time.strptime(s[:19], "%Y-%m-%dT%H:%M:%S")))
    except Exception:
        return 0.0


def _scan_logs() -> dict:
    with _RL_LOCK:
        now = time.time()
        if now - _RL["scanned"] < 60:
            return _RL["sessions"]
        _RL["scanned"] = now
        d = CowrieConfig.get("honeypot", "log_path", fallback="var/log/cowrie")
        try:
            names = [n for n in os.listdir(d) if n.startswith("cowrie.json")]
        except OSError:
            return _RL["sessions"]
        names.sort(key=lambda n: (n == "cowrie.json", n))  # dated (rotated) files first, the live one last
        sess = _RL["sessions"]
        for n in names:
            path = os.path.join(d, n)
            try:
                st = os.stat(path)
            except OSError:
                continue
            prev = _RL["files"].get(n)
            off = prev[1] if (prev and prev[0] == st.st_ino and prev[1] <= st.st_size) else 0
            if off == st.st_size:
                continue
            try:
                with open(path, "rb") as f:
                    f.seek(off)
                    data = f.read()
            except OSError:
                continue
            end = data.rfind(b"\n") + 1
            _RL["files"][n] = (st.st_ino, off + end)
            for line in data[:end].split(b"\n"):
                if b'"cowrie.login.success"' in line:
                    kind = 1
                elif b'"cowrie.session.closed"' in line:
                    kind = 2
                elif b'"cowrie.client.size"' in line:
                    kind = 3
                else:
                    continue
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                sid = e.get("session")
                if not sid:
                    continue
                rec = sess.get(sid)
                if kind == 1:
                    if rec is None:
                        sess[sid] = {"start": _iso_ts(e.get("timestamp", "")), "user": str(e.get("username", "")),
                                     "ip": str(e.get("src_ip", "")), "end": None,
                                     "pty": e.get("protocol") == "telnet"}
                elif rec is None:
                    continue
                elif kind == 2:
                    rec["end"] = _iso_ts(e.get("timestamp", ""))
                else:
                    rec["pty"] = True
        return sess


threading.Thread(target=_scan_logs, name="fmtcmds-wtmp", daemon=True).start()


def _session_id(cmd: HoneyPotCommand) -> str:
    try:
        return str(cmd.protocol.getProtoTransport().transportId)
    except Exception:
        return ""


def _real_logins(cmd: HoneyPotCommand, user: str, before: float) -> list:
    """Past pty logins of `user` (not this session): (login, logout | 'gone', user, '', host)."""
    out = []
    me = _session_id(cmd)
    my_ip = _client_ip(cmd)
    for sid, r in list(_scan_logs().items()):
        if sid == me or r["user"] != user or not r["pty"] or not r["start"] or r["start"] >= before:
            continue
        if r["ip"] != my_ip:
            continue  # privacy (2026-12-10): a visitor only sees its OWN earlier logins, never other people's IPs
        if r["end"] is None:
            if r["start"] >= _PROC_START:
                continue  # still connected in parallel: who/w don't show it either
            en = "gone"
        else:
            en = max(r["end"], r["start"])
        out.append((r["start"], en, user, "", r["ip"]))
    out.sort(key=lambda x: -x[0])
    return out[:500]


def _pid_start(cmd: HoneyPotCommand, boot: float, pid: int, now: float) -> float:
    """Start time of a long-lived process from processes.json: boot services by pid, later ones (kworkers) when the
    box's pid counter (sysextra event history) passed their pid."""
    if pid < 460:
        return min(boot + pid * 0.05, now)
    try:
        from cowrie.commands import sysextra as _sx
        return min(max(boot + 30, _sx.visit(cmd.protocol).H.pid_time(pid)), now)
    except Exception:
        return min(boot + pid * 0.05, now)


def _visit(cmd: HoneyPotCommand):
    try:
        from cowrie.commands import sysextra as _sx
        return _sx.visit(cmd.protocol)
    except Exception:
        return None


def _wtmp(cmd: HoneyPotCommand) -> list:
    """wtmp logins newest first: (login, logout|None|'gone'|down, user, tty, host). From sysextra's event history
    (all boots, = journal / loginctl); a logout that is a sysextra._Down instance was ended by a reboot."""
    v = _visit(cmd)
    if v is not None:
        try:
            return [r[:5] for r in v.wtmp()]
        except Exception:
            pass
    return _wtmp_old(cmd)


def _wtmp_old(cmd: HoneyPotCommand) -> list:
    """Synthetic admin history + real logins + this session, newest first: (login, logout|None|'gone', user, tty, host).
    ttys are handed out like the kernel does (lowest free pts/N); this session keeps pts/0."""
    boot = _boot(cmd)
    lt = _login_time(cmd)
    user = _login_user(cmd)
    recs = [r for r in _history(boot, lt)] + _real_logins(cmd, user, lt)
    recs.sort(key=lambda x: x[0])
    placed: list = []  # (start, end, n)
    out = []
    for st, en, u, tt, h in recs:
        e = _PROC_START if en == "gone" else en
        used = {n for s2, e2, n in placed if s2 < e and e2 > st}
        if e > lt:
            used.add(0)
        n = 0
        while n in used:
            n += 1
        placed.append((st, e, n))
        out.append((st, en, u, f"pts/{n}", h))
    out.append((lt, None, user, _session_tty(cmd), _client_ip(cmd)))
    out.sort(key=lambda x: -x[0])
    return out


def _dur_str(sec: float) -> str:
    sec = int(sec)
    d, r = divmod(sec, 86400)
    h, r = divmod(r, 3600)
    m = r // 60
    if d:
        return f"({d}+{h:02d}:{m:02d})"
    return f"({h:02d}:{m:02d})"


# ------------------------------------------------------------------- round 11 (audit-8 s.8): utmp files (last -f, utmpdump)
_UT_FMT = "<hhi32s4s32s256shhiii16s20s"  # glibc struct utmp, x86_64: 384 bytes


def _ut_can_read(cmd, node) -> bool:
    uid = int(cmd.user.get("uid", 0))
    if uid == 0:
        return True
    m = node[fs.A_MODE]
    if node[fs.A_UID] == uid:
        sh = 6
    else:
        try:
            gids = {int(g) for g in cmd.fs._user_gids(cmd.user)}
        except Exception:
            gids = {int(cmd.user.get("gid", -1))}
        sh = 3 if node[fs.A_GID] in gids else 0
    return bool((m >> sh) & 4)


def _ut_parse(data: bytes) -> list:
    import struct as _st
    out = []
    n = len(data) // 384
    for k in range(min(n, 20000)):
        f = _st.unpack_from(_UT_FMT, data, k * 384)
        z = lambda b: b.split(b"\0", 1)[0].decode("utf-8", "replace")
        # f: type, (pad), pid, line, id, user, host, e_termination, e_exit, session, tv_sec, tv_usec, addr_v6, unused
        out.append(dict(type=f[0], pid=f[2], line=z(f[3]), id=f[4].rstrip(b"\0").decode("latin-1"), user=z(f[5]),
                        host=z(f[6]), term=f[7], exit=f[8], session=f[9], sec=f[10], usec=f[11], addr=f[12]))
    return out


def _ut_recs(ut: list, lastb: bool, extra: bool):
    """last.c's walk (newest first) over decoded records -> (recs, begins)."""
    recs, dead, boot_after = [], {}, None
    for r in reversed(ut):
        t = r["sec"] + r["usec"] / 1e6
        if lastb:
            if r["type"] in (6, 7):
                recs.append((t, t, r["user"], r["line"], r["host"], "fail"))
            continue
        if r["type"] == 2:
            recs.append((t, boot_after, "reboot", "system boot", r["host"], "reboot"))
            boot_after, dead = t, {}
        elif r["type"] == 1 and extra:
            recs.append((t, boot_after, "runlevel", "(to lvl 5)", r["host"], "runlevel"))
        elif r["type"] == 8:
            dead[r["line"]] = t
        elif r["type"] == 7:
            en = dead.pop(r["line"], None)
            if en is None and boot_after is not None:
                en = "gone"
            recs.append((t, en, r["user"], r["line"], r["host"], "login"))
    begins = (ut[0]["sec"] + ut[0]["usec"] / 1e6) if ut else time.time()
    return recs, begins


class Command_last(HoneyPotCommand):
    """util-linux 2.38 last (lastb for the btmp variant)."""

    prog = "last"
    logfile = "wtmp"

    def call(self) -> None:
        fpath = None
        limit = None
        full = False
        nohost = False
        hostlast = False
        wide = False
        extra = False
        since = until = None
        users: list = []
        args = list(self.args)
        i = 0
        try:
            while i < len(args):
                t = args[i]
                i += 1
                if t in ("-h", "--help"):
                    self.write(f"\nUsage:\n {self.prog} [options] [<username>...] [<tty>...]\n\nShow a listing of last logged in users.\n")
                    return
                if t in ("-V", "--version"):
                    self.write("last from util-linux 2.38.1\n")
                    return
                if t.startswith("--"):
                    k, eq, v = t[2:].partition("=")
                    if k == "limit":
                        v = v if eq else args[i]
                        i += 0 if eq else 1
                        limit = int(v)
                    elif k in ("fulltimes",):
                        full = True
                    elif k == "hostlast":
                        hostlast = True
                    elif k == "nohostname":
                        nohost = True
                    elif k == "fullnames":
                        wide = True
                    elif k == "system":
                        extra = True
                    elif k in ("since", "until"):
                        v = v if eq else args[i]
                        i += 0 if eq else 1
                        ts = self._parse_time(v)
                        if k == "since":
                            since = ts
                        else:
                            until = ts
                    elif k == "file":
                        fpath = v if eq else args[i]
                        i += 0 if eq else 1
                    elif k in ("ip", "dns", "present", "time-format"):
                        if k == "time-format" and not eq:
                            i += 1
                    else:
                        self.errorWrite(f"{self.prog}: unrecognized option '{t}'\nTry '{self.prog} --help' for more information.\n")
                        self.exit_code = 1
                        return
                elif t.startswith("-") and len(t) > 1:
                    if t[1:].isdigit():
                        limit = int(t[1:])
                        continue
                    j = 1
                    while j < len(t):
                        c = t[j]
                        j += 1
                        if c in "nfspt":
                            rest = t[j:]
                            j = len(t)
                            v = rest if rest else (args[i] if i < len(args) else "")
                            if not rest:
                                i += 1
                            if c == "n":
                                limit = int(v)
                            elif c == "f":
                                fpath = v
                            elif c == "s":
                                since = self._parse_time(v)
                            elif c == "t":
                                until = self._parse_time(v)
                        elif c == "F":
                            full = True
                        elif c == "R":
                            nohost = True
                        elif c == "a":
                            hostlast = True
                        elif c == "w":
                            wide = True
                        elif c == "x":
                            extra = True
                        elif c in "dim":
                            pass
                        else:
                            self.errorWrite(f"{self.prog}: invalid option -- '{c}'\nTry '{self.prog} --help' for more information.\n")
                            self.exit_code = 1
                            return
                else:
                    users.append(t)
        except (ValueError, IndexError):
            self.errorWrite(f"{self.prog}: invalid number of records specified\n")
            self.exit_code = 1
            return
        except _Usage as e:
            self.errorWrite(str(e))
            self.exit_code = 1
            return

        # round 11 (audit-8 s.8): -f FILE reads that file (it used to fail with ENOENT for every name, even
        # /var/log/wtmp). The system files give the same listing as the default; any other utmp-format file is decoded.
        src, label, generic = self.logfile, self.logfile, None
        shown = fpath if fpath is not None else f"/var/log/{self.logfile}"
        if fpath is not None:
            rp = self.fs.resolve_path(fpath, self.cwd)
            rp = _real_path(rp, self.fs, follow=True)  # /var/run -> /run
            node = self.fs.getfile(rp) if self.fs.exists(rp) else None
            if node is None:
                self.errorWrite(f"{self.prog}: cannot open {fpath}: No such file or directory\n")
                self.exit_code = 1
                return
            label = posixpath.basename(rp.rstrip("/")) or rp
            if rp == "/var/log/wtmp":
                src = "wtmp"
            elif rp == "/var/log/btmp":
                src = "btmp"
            else:
                src = "file"
                if not _ut_can_read(self, node):
                    self.errorWrite(f"{self.prog}: cannot open {fpath}: Permission denied\n")
                    self.exit_code = 1
                    return
                try:
                    data = b"" if node[fs.A_TYPE] == fs.T_DIR else (self.fs.file_contents(rp) or b"")
                except Exception:
                    data = b""
                generic = (_ut_parse(data), float(node[fs.A_CTIME] or time.time()))
        if src == "btmp" and int(self.user.get("uid", 0)) != 0:
            node = self.fs.getfile("/var/log/btmp")
            if node is None or not _ut_can_read(self, node):
                self.errorWrite(f"{self.prog}: cannot open {shown}: Permission denied\n")
                self.exit_code = 1
                return
        boot = _boot(self)
        lt = _login_time(self)
        user = _login_user(self)
        tty = _session_tty(self)
        kernel = _kernel()
        recs: list = []  # (login, logout|None, user, tty, host, kind)
        v = _visit(self)
        blist = v.H.boots if v is not None else [(boot, None)]
        begins = blist[0][0]
        if generic is not None:
            recs, begins = _ut_recs(generic[0], self.prog == "lastb", extra)
            if not generic[0]:
                begins = generic[1]
            blist = []
        elif src == "btmp":
            try:
                from cowrie.commands import sysextra as _sx
                fails, begins = _sx.btmp_records(self.protocol)
            except Exception:
                fails, begins = [], boot
            for t, u, h in reversed(fails):
                recs.append((t, t, u, "ssh:notty", h, "fail"))
        else:
            for st, en, u, tt, h in _wtmp(self):
                recs.append((st, en, u, tt, h, "login"))
            for k, (bs, be) in enumerate(blist):
                nxt = blist[k + 1][0] if k + 1 < len(blist) else None
                if extra:
                    recs.append((bs + 11.2, be, "runlevel", "(to lvl 5)", kernel, "runlevel"))
                    if be is not None:
                        recs.append((be - 1.1, nxt, "shutdown", "system down", kernel, "shutdown"))
                recs.append((bs, be, "reboot", "system boot", kernel, "reboot"))
            recs.sort(key=lambda r: -r[0])
        ttys = {u for u in users if re.match(r"^(pts/\d+|tty\S*|\d+)$", u) and u not in ("reboot",)}
        names = [u for u in users if u not in ttys]
        out = []
        for st, en, u, tt, h, kind in recs:
            if names and u not in names and not (kind == "reboot" and ("reboot" in names or "system" in names)):
                continue
            if ttys and tt not in ttys and ("pts/" + tt) not in ttys:
                continue
            if since is not None and st < since:
                continue
            if until is not None and st > until:
                continue
            out.append((st, en, u, tt, h, kind))
        if limit is not None:
            out = out[:limit]
        uw = 8 if not wide else max([8] + [len(r[2]) for r in out])
        lines = []
        for st, en, u, tt, h, kind in out:
            if full:
                when = _last_date(st, True)
            else:
                when = _last_date(st)
            if kind in ("reboot", "runlevel") and en is None:
                tail = "   still running"
                if full:
                    tail = "   still running"
            elif en is None:
                tail = "   still logged in"
            elif en == "gone":
                tail = "   gone - no logout"
            elif type(en).__name__ == "_Down":
                tail = (" - down                     " if full else " - down   ") + _dur_str(en - st)
            else:
                el = _last_date(en, True) if full else _hm(en)
                tail = f" - {el}" + ("  " if (not full and time.localtime(en).tm_yday == time.localtime(st).tm_yday) else " ") + _dur_str(en - st)
                if full:
                    tail = f" - {el}" + ("  " if time.localtime(en).tm_yday == time.localtime(st).tm_yday else " ") + _dur_str(en - st)
            ut = u if wide else u[:8]
            tt2 = tt if wide else tt[:12]
            if nohost:
                line = f"{ut:<{uw}} {tt2:<12} {when}{tail}"
            elif hostlast:
                line = f"{ut:<{uw}} {tt2:<12} {when}{tail} {h}"
            else:
                hh = h if wide else h[:16]
                line = f"{ut:<{uw}} {tt2:<12} {hh:<16} {when}{tail}"
            lines.append(line)
        self.write("".join(ln + "\n" for ln in lines))
        self.write(f"\n{label} begins {_last_date(begins, True)}\n")

    def _parse_time(self, v: str) -> float:
        v = v.strip()
        now = time.time()
        if v == "now":
            return now
        if v == "today":
            t = time.localtime(now)
            return _day_start(t.tm_year, t.tm_mon, t.tm_mday, 0, 0)
        if v == "yesterday":
            t = time.localtime(now - 86400)
            return _day_start(t.tm_year, t.tm_mon, t.tm_mday, 0, 0)
        m = re.match(r"^(\d{4})-?(\d\d)-?(\d\d)(?:[ T]?(\d\d):?(\d\d)(?::?(\d\d))?)?$", v)
        if not m:
            raise _Usage(f'{self.prog}: invalid time value "{v}"\n')
        y, mo, d, hh, mi, ss = (int(x) if x else 0 for x in m.groups())
        return _day_start(y, mo, d, hh, mi, ss)


class Command_lastb(Command_last):
    prog = "lastb"
    logfile = "btmp"


for _p in ("/usr/bin/", "/bin/", ""):
    commands[_p + "last"] = Command_last
    commands[_p + "lastb"] = Command_lastb


class Command_utmpdump(HoneyPotCommand):
    """util-linux 2.38 utmpdump: the records of a utmp/wtmp/btmp file as text (default /var/run/utmp)."""

    def call(self) -> None:
        path = None
        args = list(self.args)
        i = 0
        while i < len(args):
            t = args[i]
            i += 1
            if t in ("-h", "--help"):
                self.write("\nUsage:\n utmpdump [options] [filename]\n\nDump UTMP and WTMP files in raw format.\n\nOptions:\n"
                           " -f, --follow         output appended data as the file grows\n"
                           " -r, --reverse        write back dumped data into utmp file\n"
                           " -o, --output <file>  write to file instead of standard output\n"
                           " -h, --help           display this help\n -V, --version        display version\n\n"
                           "For more details see utmpdump(1).\n")
                return
            if t in ("-V", "--version"):
                self.write("utmpdump from util-linux 2.38.1\n")
                return
            if t in ("-f", "--follow", "-r", "--reverse"):
                continue
            if t in ("-o", "--output"):
                i += 1
                continue
            if t.startswith("-") and len(t) > 1:
                self.errorWrite(f"utmpdump: invalid option -- '{t.lstrip('-')[:1]}'\nTry 'utmpdump --help' for more information.\n")
                self.exit_code = 1
                return
            path = t
        name = path or "/var/run/utmp"
        rp = self.fs.resolve_path(name, self.cwd)
        rp = _real_path(rp, self.fs, follow=True)  # /var/run -> /run
        node = self.fs.getfile(rp) if self.fs.exists(rp) else None
        if node is None:
            self.errorWrite(f"utmpdump: cannot open {name}: No such file or directory\n")
            self.exit_code = 1
            return
        if not _ut_can_read(self, node):
            self.errorWrite(f"utmpdump: cannot open {name}: Permission denied\n")
            self.exit_code = 1
            return
        self.errorWrite(f"Utmp dump of {name}\n")
        try:
            data = b"" if node[fs.A_TYPE] == fs.T_DIR else (self.fs.file_contents(rp) or b"")
        except Exception:
            data = b""
        out = []
        for r in _ut_parse(data):
            a = r["addr"]
            if a[4:] == bytes(12):
                addr = ".".join(str(b) for b in a[:4])
            else:
                import ipaddress as _ip
                addr = str(_ip.IPv6Address(a))
            ts = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(r["sec"])) + f",{r['usec']:06d}+00:00"
            out.append(f"[{r['type']}] [{r['pid']:05d}] [{r['id'][:4]:<4}] [{r['user']:<8}] [{r['line']:<12}] "
                       f"[{r['host']:<20}] [{addr:<15}] [{ts}]\n")
        self.write("".join(out))


for _p in ("/usr/bin/", "/bin/", ""):
    commands[_p + "utmpdump"] = Command_utmpdump


# ------------------------------------------------------------------------------------------ uptime / w / who / users
def _ival7(t: float) -> str:
    """procps 4 w.c print_time_ival7."""
    if t < 0:
        return "   ?   "
    if t >= 48 * 3600:
        return f" {int(t // 86400):2d}days"
    if t >= 3600:
        return f" {int(t // 3600):2d}:{int(t // 60) % 60:02d}h"
    if t > 60:
        return f" {int(t // 60):2d}:{int(t) % 60:02d}m"
    return f" {int(t):2d}.{int(t * 100) % 100:02d}s"


def _live(cmd: HoneyPotCommand, prog: str = "w") -> list:
    """utmp USER_PROCESS entries = every live login with a pty (round 10: shared registry), pts order."""
    me = cmd.protocol
    now = time.time()
    pd = _pd()
    rows = []
    # WHAT = this process's command line as typed (`/usr/bin/w -h`). HoneyPotCommand has no `.name`: an interim
    # build (deployed 2026-12-10 17:46-17:47 UTC) read cmd.name here and crashed `who` with an AttributeError.
    prog = str(getattr(getattr(cmd, "pp", None), "argv0", None) or prog)
    for s in (pd.sessions() if pd is not None else []):
        q = s["ref"]()
        if q is None or s["pts"] is None or (q is not me and not pd.visible(s, me)):
            continue
        mine = q is me
        stack = list(getattr(q, "cmdstack", None) or [])
        top = stack[-1] if stack else None
        if mine:
            what = " ".join([prog] + list(cmd.args))
        elif top is not None and not hasattr(top, "queue_line"):
            try:
                from cowrie.shell import procfs
                what = " ".join(procfs.process_argv(top))
            except Exception:
                what = str(getattr(top, "comm", "") or "-bash")
        else:
            what = "-bash"
        age = max(0.0, now - s["t"])
        rows.append(dict(user=s["user"], tty=f"pts/{s['pts']}", ip=pd.shown_ip(s, me), t=s["t"],
                         pid=int(getattr(q, "login_pid", 0) or 0),
                         idle=0.0 if mine else max(0.0, now - pd.last_input(q)), what=what, mine=mine,
                         jcpu=0.01 + min(age / 900.0, 4.0) * 0.01, n=s["pts"]))
    if not any(r["mine"] for r in rows):
        tty = _session_tty(cmd)
        if tty != "notty":
            lt = _login_time(cmd)
            rows.append(dict(user=_login_user(cmd), tty=tty, ip=_client_ip(cmd), t=lt,
                             pid=int(getattr(me, "login_pid", 0) or 0), idle=0.0,
                             what=" ".join([prog] + list(cmd.args)), mine=True,
                             jcpu=0.01 + min(max(0.0, now - lt) / 900.0, 4.0) * 0.01,
                             n=int(tty.split("/")[1]) if "/" in tty else 0))
    rows.sort(key=lambda r: r["n"])
    return rows


def _loadavg(now: float) -> tuple:
    r = random.Random(int(now // 60))
    a = round(r.uniform(0.0, 0.07), 2)
    b = round(max(0.0, a * 0.6 + r.uniform(0.0, 0.03)), 2)
    c = round(max(0.0, b * 0.7 + r.uniform(0.0, 0.01)), 2)
    return a, b, c


def _uptime_line(cmd: HoneyPotCommand) -> str:
    now = time.time()
    up = int(now - _boot(cmd))
    d, r = divmod(up, 86400)
    h, r = divmod(r, 3600)
    m = r // 60
    t = time.localtime(now)
    if d:
        upstr = f"{d} day{'s' if d != 1 else ''}, {h:2d}:{m:02d}"
    elif h:
        upstr = f"{h:2d}:{m:02d}"
    else:
        upstr = f"{m} min"
    la = _loadavg(now)
    nu = len(_live(cmd))
    return (f" {t.tm_hour:02d}:{t.tm_min:02d}:{t.tm_sec:02d} up {upstr},  {nu} user{'' if nu == 1 else 's'},  "
            f"load average: {la[0]:.2f}, {la[1]:.2f}, {la[2]:.2f}\n")


class Command_uptime(HoneyPotCommand):
    def call(self) -> None:
        for a in self.args:
            if a in ("-p", "--pretty"):
                up = int(time.time() - _boot(self))
                wk, r = divmod(up, 7 * 86400)
                d, r = divmod(r, 86400)
                h, r = divmod(r, 3600)
                m = r // 60
                parts = []
                for n, w in ((wk, "week"), (d, "day"), (h, "hour")):
                    if n:
                        parts.append(f"{n} {w}{'s' if n != 1 else ''}")
                parts.append(f"{m} minute{'s' if m != 1 else ''}")
                self.write("up " + ", ".join(parts) + "\n")
                return
            if a in ("-s", "--since"):
                t = time.localtime(_boot(self))
                self.write(f"{t.tm_year:04d}-{t.tm_mon:02d}-{t.tm_mday:02d} {t.tm_hour:02d}:{t.tm_min:02d}:{t.tm_sec:02d}\n")
                return
            if a in ("-V", "--version"):
                self.write("uptime from procps-ng 4.0.2\n")
                return
            if a in ("-h", "--help"):
                self.write("\nUsage:\n uptime [options]\n\nOptions:\n  -p, --pretty   show uptime in pretty format\n"
                           "  -h, --help     display this help and exit\n  -s, --since    system up since\n"
                           "  -V, --version  output version information and exit\n\nFor more details see uptime(1).\n")
                return
        self.write(_uptime_line(self))


class Command_w(HoneyPotCommand):
    def call(self) -> None:
        header = True
        short = False
        names: list = []
        for a in self.args:
            if a.startswith("-") and len(a) > 1:
                if "h" in a[1:]:
                    header = False
                if "s" in a[1:]:
                    short = True
            else:
                names.append(a)
        user = _login_user(self)
        if header:
            self.write(_uptime_line(self))
            if short:
                self.write("USER     TTY      FROM              IDLE WHAT\n")
            else:
                self.write("USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n")
        for r in _live(self):
            if names and r["user"] not in names:
                continue
            frm = r["ip"][:16]
            if short:
                self.write(f"{r['user']:<8.8} {r['tty']:<8} {frm:<16}{_ival7(r['idle'])} {r['what']}\n")
            else:
                self.write(f"{r['user']:<8.8} {r['tty']:<8} {frm:<16} {_hm(r['t']):<7}{_ival7(r['idle'])}"
                           f"{_ival7(r['jcpu'])}{_ival7(0.0)} {r['what']}\n")


class Command_who(HoneyPotCommand):
    def call(self) -> None:
        heading = quick = boot = mine = idle = runlvl = False
        for a in self.args:
            if a in ("am", "i") or a == "likeme":
                mine = True
                continue
            if a.startswith("--"):
                heading |= a == "--heading"
                quick |= a == "--count"
                boot |= a == "--boot"
                mine |= a == "--mesg" and False
                idle |= a == "--users"
                runlvl |= a == "--runlevel"
            elif a.startswith("-"):
                heading |= "H" in a
                quick |= "q" in a
                boot |= "b" in a
                mine |= "m" in a
                idle |= "u" in a
                runlvl |= "r" in a
                if "a" in a:
                    boot = idle = runlvl = True
        live = _live(self)
        if mine:
            live = [r for r in live if r["mine"]]
        bt = time.localtime(_boot(self))
        bs = f"{bt.tm_year:04d}-{bt.tm_mon:02d}-{bt.tm_mday:02d} {bt.tm_hour:02d}:{bt.tm_min:02d}"
        if quick:
            self.write(" ".join(r["user"] for r in live) + f"\n# users={len(live)}\n")
            return
        out = []
        if heading:
            out.append("NAME     LINE         TIME             IDLE          PID COMMENT" if idle else
                       "NAME     LINE         TIME             COMMENT")
        if boot or runlvl:
            if boot:
                out.append(f"{'':<8} {'system boot':<12} {bs}")
            if runlvl:
                out.append(f"{'':<8} {'run-level 5':<12} {bs}")
        if boot and not (idle or mine) and not runlvl:
            self.write("".join(o + "\n" for o in out))
            return
        for r in live:
            t = time.localtime(r["t"])
            ts = f"{t.tm_year:04d}-{t.tm_mon:02d}-{t.tm_mday:02d} {t.tm_hour:02d}:{t.tm_min:02d}"
            frm = f" ({r['ip']})"
            if idle:
                if r["idle"] < 60:
                    it = "."
                elif r["idle"] < 86400:
                    it = f"{int(r['idle'] // 3600):02d}:{int(r['idle'] // 60) % 60:02d}"
                else:
                    it = "old"
                out.append(f"{r['user']:<8.8} {r['tty']:<12} {ts} {it:>5} {r['pid']:>10}{frm}")
            else:
                out.append(f"{r['user']:<8.8} {r['tty']:<12} {ts}{frm}")
        self.write("".join(o + "\n" for o in out))


class Command_users(HoneyPotCommand):
    def call(self) -> None:
        names = sorted(r["user"] for r in _live(self))
        if names:
            self.write(" ".join(names) + "\n")


for _p in ("/usr/bin/", "/bin/", ""):
    commands[_p + "uptime"] = Command_uptime
    commands[_p + "w"] = Command_w
    commands[_p + "who"] = Command_who
    commands[_p + "users"] = Command_users


class Command_lastlog(HoneyPotCommand):
    """shadow 4.13 lastlog: latest login per /etc/passwd user, from the same records as `last`."""

    def call(self) -> None:
        only = None
        days_before = days_since = None
        args = list(self.args)
        i = 0
        while i < len(args):
            a = args[i]
            i += 1
            if a in ("-h", "--help"):
                self.write("Usage: lastlog [options]\n\nOptions:\n"
                           "  -b, --before DAYS             print only lastlog records older than DAYS\n"
                           "  -C, --clear                   clear lastlog record of an user (usable only with -u)\n"
                           "  -h, --help                    display this help message and exit\n"
                           "  -R, --root CHROOT_DIR         directory to chroot into\n"
                           "  -S, --set                     set lastlog record to current time (usable only with -u)\n"
                           "  -t, --time DAYS               print only lastlog records more recent than DAYS\n"
                           "  -u, --user LOGIN              print lastlog record of the specified LOGIN\n\n")
                return
            if a in ("-u", "--user", "-b", "--before", "-t", "--time") or a[:2] in ("-u", "-b", "-t") and len(a) > 2:
                if len(a) > 2 and not a.startswith("--"):
                    v, opt = a[2:], a[:2]
                else:
                    if i >= len(args):
                        self.errorWrite(f"lastlog: option requires an argument -- '{a.lstrip('-')[0]}'\n")
                        self.exit_code = 2
                        return
                    v, opt = args[i], a
                    i += 1
                if opt in ("-u", "--user"):
                    only = v
                else:
                    try:
                        n = int(v)
                    except ValueError:
                        self.errorWrite(f"lastlog: invalid numeric argument '{v}'\n")
                        self.exit_code = 1
                        return
                    if opt in ("-b", "--before"):
                        days_before = n
                    else:
                        days_since = n
                continue
            if a in ("-C", "--clear", "-S", "--set"):
                self.errorWrite("lastlog: Failed to update the entry for UID " + str(self.user.get("uid", 1000)) + "\n")
                self.exit_code = 1
                return
            self.errorWrite(f"lastlog: invalid option -- '{a.lstrip('-')[:1]}'\n")
            self.exit_code = 2
            return
        try:
            pw = self.protocol.fs.file_contents("/etc/passwd").decode("utf-8", "replace")
        except Exception:
            pw = ""
        users = [ln.split(":")[0] for ln in pw.split("\n") if ln.count(":") >= 6]
        if only is not None:
            if only not in users and not (only.isdigit() and any(
                    ln.split(":")[2] == only for ln in pw.split("\n") if ln.count(":") >= 6)):
                self.errorWrite(f"lastlog: Unknown user or range: {only}\n")
                self.exit_code = 1
                return
            if only.isdigit() and only not in users:
                only = next(ln.split(":")[0] for ln in pw.split("\n") if ln.count(":") >= 6 and ln.split(":")[2] == only)
            users = [only]
        latest: dict = {}
        for st, en, u, tt, h in _wtmp(self):
            if u not in latest or st > latest[u][0]:
                latest[u] = (st, tt, h)
        now = time.time()
        rows = []
        for u in users:
            rec = latest.get(u)
            if days_since is not None and (rec is None or rec[0] < now - days_since * 86400):
                continue
            if days_before is not None and rec is not None and rec[0] > now - days_before * 86400:
                continue
            if rec is None:
                rows.append(f"{u:<16} {'':<8} {'':<42} **Never logged in**")
            else:
                when = time.strftime("%a %b %e %H:%M:%S %z %Y", time.localtime(rec[0]))
                rows.append(f"{u:<16} {rec[1]:<8.8} {rec[2]:<42} {when}")
        if rows:
            self.write("Username         Port     From" + " " * 39 + "Latest\n" + "".join(r + "\n" for r in rows))


for _p in ("/usr/bin/", "/bin/", ""):
    commands[_p + "lastlog"] = Command_lastlog
