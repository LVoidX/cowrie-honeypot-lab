# lab realism patch 2026-12-10: sudo, id, groups and du the way Debian 12 really behaves.
# Stock Cowrie: sudo never asks for a password and runs the command as the SAME user (so `sudo cat /etc/shadow` as mark
# fails), prints "1.8.5p2" and fails on `sudo -l`; id prints "groups=<gid>(<name>)" only; groups greps the group file for
# substrings; du is a canned stub.  This module emulates (sudo 1.9.13p3-1+deb12u1, coreutils 9.1):
#   sudo   "[sudo] password for mark: " (no echo) unless root / valid 15 min timestamp (per session) / running as yourself;
#          wrong password -> (about 2 s delay) "Sorry, try again.", after 3 tries "sudo: 3 incorrect password attempts" rc 1;
#          Ctrl-C at the prompt -> "sudo: a password is required" rc 1; users outside group sudo (borg) -> after the
#          password "borg is not in the sudoers file." rc 1.  Passwords are checked against etc/userdb.txt (a user without
#          any userdb rule accepts any password).  Every attempt is logged as event "cowrie.sudo.password"
#          (username, password, success).  Then the command really runs AS ROOT (or -u user / -g group): its user is
#          uid 0/gid 0/root/home /root so permission checks pass, cwd stays, env_reset + secure_path applied,
#          SUDO_USER/SUDO_UID/SUDO_GID/SUDO_COMMAND set.  Options: -l -ll -v -k -K -n -S -i -s -u -g -E -H -p -V -h -e
#          -b -B -P -C -T (accepted), -D/-R/-r/-t (not permitted), VAR=value and -E ("sorry, you are not allowed to ...",
#          as with a plain "ALL" rule), `sudo su` / `sudo bash` / `sudo -i` / `sudo -s` give an interactive root shell with
#          prompt root@bkp-node-04:~# ; unknown command -> "sudo: foo: command not found" rc 1.
#          Without a terminal (ssh host sudo id) and no -S: "a terminal is required to read the password".
#   id     full GNU id (-u -g -G -n -r -z -Z, several users, numeric uids, groups from /etc/group in file order).
#   groups consistent with id (`groups`, `groups user ...`).
#   du     real recursive sums over the fake fs (4 KiB blocks, dirs 4 KiB, symlinks not followed, tmpfs dirs 0),
#          -a -b -B -c -d/--max-depth -D -h -k -L -l -m -P -S -s -t -x -0 --si --time --exclude --apparent-size ...,
#          non-root users get "du: cannot read directory 'X': Permission denied" (and "cannot access") with rc 1
#          while the readable totals are still printed.
# Installed as src/cowrie/commands/sudofix.py. Add "sudofix" to command_modules in src/cowrie/commands/__init__.py
# just BEFORE "netfw" (later entries override earlier ones, so this replaces sudo.py, base.py's id, groups.py, du.py).
# Restart cowrie afterwards.
from __future__ import annotations

import fnmatch
import posixpath
import random
import shlex
import time
from typing import Any

from cowrie.core.honeyfs import read_honeyfs_bytes
from cowrie.shell import fs as _fsmod
from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.pwd import Passwd

commands: dict[str, Any] = {}

A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET = range(9)
T_LINK, T_DIR, T_FILE = 0, 1, 2

SECURE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
USER_PATH = "/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games"
SUDO_VERSION = "1.9.13p3"
TIMESTAMP_TIMEOUT = 15 * 60
SUDO_GROUP = "sudo"


# --------------------------------------------------------------------------- shared helpers
class _OptError(Exception):
    def __init__(self, msg: str):
        super().__init__(msg)
        self.msg = msg


def _getopt(
    prog: str,
    args: list[str],
    shorts: dict[str, bool],
    longs: dict[str, tuple[str, int]],
    permute: bool = True,
) -> tuple[list[tuple[str, str | None]], list[str]]:
    """GNU getopt_long.  shorts: char -> takes_arg.  longs: name -> (key, 0 none | 1 required | 2 optional).
    Returns ([(key, value)], operands); key is the short char or the long name.  Unique prefixes of long names work."""
    opts: list[tuple[str, str | None]] = []
    operands: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        if a == "--":
            operands.extend(args[i:])
            break
        if a.startswith("--"):
            name, eq, val = a[2:].partition("=")
            matches = [n for n in longs if n == name]
            if not matches:
                matches = [n for n in longs if n.startswith(name)]
            keys = {longs[n][0] for n in matches}
            if not matches:
                raise _OptError(f"{prog}: unrecognized option '--{name}'")
            if len(keys) > 1:
                poss = " ".join(f"'--{n}'" for n in matches)
                raise _OptError(f"{prog}: option '--{name}' is ambiguous; possibilities: {poss}")
            full = matches[0]
            key, mode = longs[full]
            if mode == 0 and eq:
                raise _OptError(f"{prog}: option '--{full}' doesn't allow an argument")
            if mode == 1 and not eq:
                if i >= len(args):
                    raise _OptError(f"{prog}: option '--{full}' requires an argument")
                val = args[i]
                i += 1
                eq = "="
            opts.append((key, val if eq else None))
        elif a.startswith("-") and a != "-":
            j = 1
            while j < len(a):
                c = a[j]
                j += 1
                if c not in shorts:
                    raise _OptError(f"{prog}: invalid option -- '{c}'")
                if shorts[c]:
                    if j < len(a):
                        opts.append((c, a[j:]))
                    elif i < len(args):
                        opts.append((c, args[i]))
                        i += 1
                    else:
                        raise _OptError(f"{prog}: option requires an argument -- '{c}'")
                    break
                opts.append((c, None))
        else:
            operands.append(a)
            if not permute:
                operands.extend(args[i:])
                break
    return opts, operands


def _passwd_entries() -> list[dict[str, Any]]:
    try:
        return Passwd().passwd
    except SystemExit:
        return []


def _group_entries() -> list[tuple[str, int, list[str]]]:
    out: list[tuple[str, int, list[str]]] = []
    try:
        raw = read_honeyfs_bytes("etc/group").decode("utf8", "replace")
    except Exception:
        return out
    for line in raw.splitlines():
        p = line.strip().split(":")
        if len(p) < 4 or line.startswith("#"):
            continue
        try:
            gid = int(p[2])
        except ValueError:
            continue
        out.append((p[0], gid, [m for m in p[3].split(",") if m]))
    return out


def _pw_by_name(name: str) -> dict[str, Any] | None:
    for e in _passwd_entries():
        if e["pw_name"] == name:
            return e
    return None


def _pw_by_uid(uid: int) -> dict[str, Any] | None:
    for e in _passwd_entries():
        if e["pw_uid"] == uid:
            return e
    return None


def _gname(gid: int, groups: list[tuple[str, int, list[str]]] | None = None) -> str | None:
    for n, g, _m in groups if groups is not None else _group_entries():
        if g == gid:
            return n
    return None


def _group_ids(username: str, gid: int) -> list[int]:
    """getgrouplist(): the primary gid first, then every group listing the user, in /etc/group order."""
    ids = [gid]
    for _n, g, members in _group_entries():
        if username in members and g not in ids:
            ids.append(g)
    return ids


def _quote(env: dict[str, str], text: str) -> str:
    """coreutils quote(): curly quotes in a UTF-8 locale, straight quotes otherwise."""
    loc = env.get("LC_ALL") or env.get("LC_CTYPE") or env.get("LANG") or ""
    if "UTF-8" in loc.upper() or "UTF8" in loc.upper():
        return f"‘{text}’"
    return f"'{text}'"


def _shquote(text: str) -> str:
    """quotef() (shell-escape quoting, used in du's file name diagnostics)."""
    return "'" + text.replace("'", "'\\''") + "'"


# --------------------------------------------------------------------------- id / groups
ID_HELP = """Usage: id [OPTION]... [USER]...
Print user and group information for each specified USER,
or (when USER omitted) for the current user.

  -a             ignore, for compatibility with other versions
  -Z, --context  print only the security context of the process
  -g, --group    print only the effective group ID
  -G, --groups   print all group IDs
  -n, --name     print a name instead of a number, for -ugG
  -r, --real     print the real ID instead of the effective ID, with -ugG
  -u, --user     print only the effective user ID
  -z, --zero     delimit entries with NUL characters, not whitespace;
                   not permitted in default format
      --help     display this help and exit
      --version  output version information and exit

Without any OPTION, print some useful set of identified information.

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Full documentation <https://www.gnu.org/software/coreutils/id>
or available locally via: info '(coreutils) id invocation'
"""

GROUPS_HELP = """Usage: groups [OPTION]... [USERNAME]...
Print group memberships for each USERNAME or, if no USERNAME is specified, for
the current process (which may differ if the groups database has changed).
      --help        display this help and exit
      --version     output version information and exit

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Full documentation <https://www.gnu.org/software/coreutils/groups>
or available locally via: info '(coreutils) groups invocation'
"""


def _version(name: str, authors: str) -> str:
    return (
        f"{name} (GNU coreutils) 9.1\n"
        "Copyright (C) 2022 Free Software Foundation, Inc.\n"
        "License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n"
        "This is free software: you are free to change and redistribute it.\n"
        "There is NO WARRANTY, to the extent permitted by law.\n\n"
        f"Written by {authors}.\n"
    )


class Command_id(HoneyPotCommand):
    def _ident(self, operand: str | None) -> dict[str, Any] | None:
        """uid, gid, user name (or None) and group id list for the current process or a user operand."""
        if operand is None:
            uid, gid = int(self.user["uid"]), int(self.user.get("gid", self.user["uid"]))
            name = self.user.get("username")
            pw = _pw_by_uid(uid)
            if pw is not None and name is None:
                name = pw["pw_name"]
            if pw is not None and pw["pw_name"] == name:
                gids = _group_ids(name, gid)
            else:
                gids = [gid]
            return {"uid": uid, "gid": gid, "name": name, "gids": gids}
        pw = _pw_by_name(operand)
        if pw is None and operand.isdigit():
            pw = _pw_by_uid(int(operand))
        if pw is None:
            return None
        return {"uid": pw["pw_uid"], "gid": pw["pw_gid"], "name": pw["pw_name"], "gids": _group_ids(pw["pw_name"], pw["pw_gid"])}

    def call(self) -> None:
        env = self.environ
        try:
            opts, operands = _getopt(
                "id", self.args, {c: False for c in "aGgnruzZ"},
                {"context": ("Z", 0), "group": ("g", 0), "groups": ("G", 0), "help": ("help", 0), "name": ("n", 0),
                 "real": ("r", 0), "user": ("u", 0), "version": ("version", 0), "zero": ("z", 0)},
            )
        except _OptError as e:
            self.errorWrite(e.msg + "\nTry 'id --help' for more information.\n")
            self.exit_code = 1
            return
        flags = {k for k, _v in opts}
        if "help" in flags:
            self.write(ID_HELP)
            return
        if "version" in flags:
            self.write(_version("id", "Arnold Robbins and David MacKenzie"))
            return
        only = [c for c in "ugG" if c in flags]
        names, real, zero, ctx = "n" in flags, "r" in flags, "z" in flags, "Z" in flags
        if ctx and (only or names or real):
            self.errorWrite("id: cannot print \"only\" of more than one choice\n")
            self.exit_code = 1
            return
        if len(only) > 1:
            self.errorWrite("id: cannot print \"only\" of more than one choice\n")
            self.exit_code = 1
            return
        if not only and not ctx and (names or real):
            self.errorWrite("id: cannot print only names or real IDs in default format\n")
            self.exit_code = 1
            return
        if not only and not ctx and zero:
            self.errorWrite("id: option --zero not permitted in default format\n")
            self.exit_code = 1
            return
        if ctx:
            if operands:
                self.errorWrite("id: cannot print security context when user specified\n")
            else:
                self.errorWrite("id: --context (-Z) works only on an SELinux-enabled kernel\n")
            self.exit_code = 1
            return
        sep = "\0" if zero else " "
        end = "\0" if zero else "\n"
        for op in operands or [None]:
            ident = self._ident(op)
            if ident is None:
                self.errorWrite(f"id: {_quote(env, op or '')}: no such user\n")
                self.exit_code = 1
                continue
            uid, gid, name, gids = ident["uid"], ident["gid"], ident["name"], ident["gids"]
            groups = _group_entries()
            if only:
                if only[0] == "u":
                    out = (name or str(uid)) if names else str(uid)
                elif only[0] == "g":
                    out = (_gname(gid, groups) or str(gid)) if names else str(gid)
                else:
                    out = sep.join((_gname(g, groups) or str(g)) if names else str(g) for g in gids)
                self.write(out + end)
                continue
            u = f"{uid}({name})" if name else str(uid)
            gn = _gname(gid, groups)
            g = f"{gid}({gn})" if gn else str(gid)
            gl = ",".join(f"{x}({_gname(x, groups)})" if _gname(x, groups) else str(x) for x in gids)
            self.write(f"uid={u} gid={g} groups={gl}\n")


class Command_groups(HoneyPotCommand):
    def call(self) -> None:
        env = self.environ
        try:
            opts, operands = _getopt("groups", self.args, {}, {"help": ("help", 0), "version": ("version", 0)})
        except _OptError as e:
            self.errorWrite(e.msg + "\nTry 'groups --help' for more information.\n")
            self.exit_code = 1
            return
        flags = {k for k, _v in opts}
        if "help" in flags:
            self.write(GROUPS_HELP)
            return
        if "version" in flags:
            self.write(_version("groups", "David MacKenzie and James Youngman"))
            return
        groups = _group_entries()
        for op in operands or [None]:
            ident = None
            if op is None or _pw_by_name(op) is not None:
                ident = Command_id._ident(self, op)  # type: ignore[arg-type]
            if ident is None:
                self.errorWrite(f"groups: {_quote(env, op or '')}: no such user\n")
                self.exit_code = 1
                continue
            line = " ".join(_gname(g, groups) or str(g) for g in ident["gids"])
            self.write((f"{ident['name']} : {line}" if op is not None else line) + "\n")


commands["id"] = Command_id
commands["/usr/bin/id"] = Command_id
commands["/bin/id"] = Command_id
commands["groups"] = Command_groups
commands["/usr/bin/groups"] = Command_groups
commands["/bin/groups"] = Command_groups


# --------------------------------------------------------------------------- du
VIRTUAL_FS = ("/proc", "/sys", "/dev", "/run")
MOUNTS = {"/proc", "/sys", "/dev", "/run", "/dev/shm", "/run/lock", "/run/user/0", "/boot/efi", "/srv/backup"}
DU_SHORT = {**{c: False for c in "0abcDHhkLlmPSsx"}, "B": True, "d": True, "t": True, "X": True}
DU_LONG = {
    "all": ("a", 0), "apparent-size": ("apparent", 0), "block-size": ("B", 1), "bytes": ("b", 0), "total": ("c", 0),
    "dereference-args": ("D", 0), "max-depth": ("d", 1), "human-readable": ("h", 0), "inodes": ("inodes", 0),
    "dereference": ("L", 0), "count-links": ("l", 0), "no-dereference": ("P", 0), "separate-dirs": ("S", 0),
    "summarize": ("s", 0), "si": ("si", 0), "one-file-system": ("x", 0), "null": ("0", 0), "threshold": ("t", 1),
    "time": ("time", 2), "exclude": ("exclude", 1), "exclude-from": ("exclude-from", 1), "files0-from": ("files0", 1),
    "help": ("help", 0), "version": ("version", 0), "time-style": ("time-style", 1),
}
_SUFFIX = {"K": 1, "M": 2, "G": 3, "T": 4, "P": 5, "E": 6, "Z": 7, "Y": 8}


def _parse_size(text: str) -> tuple[int, str] | None:
    """'1M' -> (1048576, 'M'); '1MB' -> (1000000, 'MB'); '4096' -> (4096, '')."""
    t = text.strip()
    i = 0
    while i < len(t) and t[i].isdigit():
        i += 1
    num = int(t[:i]) if i else 1
    suf = t[i:]
    if num <= 0:
        return None
    if not suf:
        return (num, "") if i else None
    if suf[0] not in _SUFFIX:
        return None
    p = _SUFFIX[suf[0]]
    if suf in ("KB", "MB", "GB", "TB", "PB", "EB", "ZB", "YB"):
        return num * 1000 ** p, suf
    if suf[0] + "iB" == suf:
        return num * 1024 ** p, suf
    if len(suf) == 1:
        return num * 1024 ** p, suf
    return None


def human(n: int, base: int = 1024) -> str:
    """gnulib human_readable with ceiling rounding (du -h / --si)."""
    if n < base:
        return str(n)
    units = "KMGTPEZY" if base == 1024 else "kMGTPEZY"
    p = 0
    while p < len(units) and n >= base ** (p + 1):
        p += 1
    for _ in range(2):
        unit = base ** p
        tenths = -(-n * 10 // unit)
        if tenths < 100:
            out = f"{tenths // 10}.{tenths % 10}"
            break
        whole = -(-n // unit)
        if whole >= base and p < len(units):
            p += 1
            continue
        out = str(whole)
        break
    return out + units[p - 1]


class Command_du(HoneyPotCommand):
    def call(self) -> None:
        env = self.environ
        try:
            opts, operands = _getopt("du", self.args, DU_SHORT, DU_LONG)
        except _OptError as e:
            self.errorWrite(e.msg + "\nTry 'du --help' for more information.\n")
            self.exit_code = 1
            return
        self.all = self.total_line = self.deref_args = self.deref_all = self.sep = self.xdev = False
        self.apparent = self.null = self.count_links = False
        self.max_depth: int | None = None
        self.summarize = False
        self.mode = "k"  # k = 1024 blocks, h = human, si = human 1000, b = explicit block size
        self.bs = 1024
        self.suffix = ""
        self.threshold = 0
        self.show_time = False
        self.excludes: list[str] = []
        self.rc = 0
        for key, val in opts:
            if key == "help":
                try:
                    from cowrie.commands.du import Command_du as _Stock
                    self.write(_Stock.message_help(self))  # type: ignore[arg-type]
                except Exception:
                    self.write("Usage: du [OPTION]... [FILE]...\nTry 'du --help' for more information.\n")
                return
            if key == "version":
                self.write(_version("du", "Torbjorn Granlund, David MacKenzie, Paul Eggert,\nand Jim Meyering"))
                return
            if key == "0":
                self.null = True
            elif key == "a":
                self.all = True
            elif key == "apparent":
                self.apparent = True
            elif key == "b":
                self.apparent, self.mode, self.bs, self.suffix = True, "b", 1, ""
            elif key == "B":
                ps = _parse_size(val or "")
                if ps is None:
                    self.errorWrite(f"du: invalid --block-size argument {_quote(env, val or '')}\n")
                    self.exit_code = 1
                    return
                self.mode, self.bs, self.suffix = "b", ps[0], ps[1]
            elif key == "c":
                self.total_line = True
            elif key in ("D", "H"):
                self.deref_args = True
            elif key == "d":
                try:
                    self.max_depth = int(val or "")
                    if self.max_depth < 0:
                        raise ValueError
                except ValueError:
                    self.errorWrite(f"du: invalid maximum depth {_quote(env, val or '')}\n")
                    self.exit_code = 1
                    return
            elif key == "h":
                self.mode, self.suffix = "h", ""
            elif key == "si":
                self.mode, self.suffix = "si", ""
            elif key == "k":
                self.mode, self.bs, self.suffix = "k", 1024, ""
            elif key == "m":
                self.mode, self.bs, self.suffix = "b", 1048576, ""
            elif key == "L":
                self.deref_all = True
            elif key == "l":
                self.count_links = True
            elif key == "P":
                self.deref_all = self.deref_args = False
            elif key == "S":
                self.sep = True
            elif key == "s":
                self.summarize = True
            elif key == "x":
                self.xdev = True
            elif key == "t":
                neg = (val or "").startswith("-")
                ps = _parse_size((val or "").lstrip("+-"))
                if ps is None:
                    self.errorWrite(f"du: invalid --threshold argument {_quote(env, val or '')}\n")
                    self.exit_code = 1
                    return
                self.threshold = -ps[0] if neg else ps[0]
            elif key == "time":
                self.show_time = True
            elif key == "exclude":
                self.excludes.append(val or "")
            elif key == "inodes":
                pass
        if self.summarize and self.all:
            self.errorWrite("du: cannot both summarize and show all entries\n")
            self.exit_code = 1
            return
        if self.summarize and self.max_depth not in (None, 0):
            self.errorWrite(f"du: summarizing conflicts with --max-depth={self.max_depth}\n")
            self.exit_code = 1
            return
        if self.summarize:
            self.max_depth = 0
        self.uid = int(self.user["uid"])
        self.gids = set(_group_ids(self.user.get("username", ""), int(self.user.get("gid", self.uid))))
        self.gids.add(int(self.user.get("gid", self.uid)))
        grand = 0
        for arg in operands or ["."]:
            grand += self._arg(arg)
        if self.total_line:
            self._emit(grand, "total", None)
        self.exit_code = self.rc

    # permissions ---------------------------------------------------------
    def _can(self, node: list, bit: int) -> bool:
        if self.uid == 0:
            return True
        m = node[A_MODE]
        if node[A_UID] == self.uid:
            sh = 6
        elif node[A_GID] in self.gids:
            sh = 3
        else:
            sh = 0
        return bool((m >> sh) & bit)

    def _excluded(self, name: str, disp: str) -> bool:
        return any(fnmatch.fnmatch(name, p) or fnmatch.fnmatch(disp, p) for p in self.excludes)

    # sizes ---------------------------------------------------------------
    def _own(self, node: list, absp: str) -> int:
        t, size = node[A_TYPE], int(node[A_SIZE] or 0)
        if self.apparent:
            return size
        virt = any(absp == p or absp.startswith(p + "/") for p in VIRTUAL_FS)
        if t == T_DIR:
            return 0 if virt else 4096
        if t == T_LINK:
            return 0 if size < 60 else 4096
        if t != T_FILE:
            return 0
        return -(-size // 4096) * 4096

    def _fmt(self, n: int) -> str:
        if self.mode == "h":
            return human(n)
        if self.mode == "si":
            return human(n, 1000)
        return str(-(-n // self.bs)) + self.suffix

    def _emit(self, size: int, disp: str, node: list | None) -> None:
        if self.threshold > 0 and size < self.threshold:
            return
        if self.threshold < 0 and size > -self.threshold:
            return
        line = self._fmt(size) + "\t"
        if self.show_time and node is not None:
            line += time.strftime("%Y-%m-%d %H:%M", time.gmtime(node[A_CTIME] or 0)) + "\t"
        line += disp + ("\0" if self.null else "\n")
        self.write(line)

    # traversal -----------------------------------------------------------
    def _arg(self, arg: str) -> int:
        fs = self.fs
        absp = fs.resolve_path(arg, self.cwd)
        # search permission on every parent directory
        cur = ""
        for part in [p for p in absp.split("/") if p][:-1]:
            cur += "/" + part
            n = fs.getfile(cur)
            if n is not None and n[A_TYPE] == T_DIR and not self._can(n, 1):
                self.errorWrite(f"du: cannot access {_shquote(arg)}: Permission denied\n")
                self.rc = 1
                return 0
        follow = self.deref_args or self.deref_all or (arg.endswith("/") and len(arg) > 1)
        node = fs.getfile(absp, follow_symlinks=follow)
        if node is None:
            self.errorWrite(f"du: cannot access {_shquote(arg)}: No such file or directory\n")
            self.rc = 1
            return 0
        if self._excluded(posixpath.basename(absp), arg):
            return 0
        return self._walk(node, arg, absp, 0, set())

    def _walk(self, node: list, disp: str, absp: str, depth: int, seen: set[int]) -> int:
        total = self._own(node, absp)
        if node[A_TYPE] != T_DIR:
            if self.max_depth is None or depth <= self.max_depth:
                if self.all or depth == 0:
                    self._emit(total, disp, node)
            return total
        kids = node[A_CONTENTS] if isinstance(node[A_CONTENTS], list) else []
        if id(node) in seen:
            kids = []
        seen = seen | {id(node)}
        if not self._can(node, 4):
            self.errorWrite(f"du: cannot read directory {_shquote(disp)}: Permission denied\n")
            self.rc = 1
            kids = []
        elif not self._can(node, 1) and kids:
            for k in kids:
                self.errorWrite(f"du: cannot access {_shquote(self._join(disp, k[A_NAME]))}: Permission denied\n")
            self.rc = 1
            kids = []
        base = absp.rstrip("/")
        for k in kids:
            name = k[A_NAME]
            cdisp = self._join(disp, name)
            cabs = f"{base}/{name}"
            if self._excluded(name, cdisp):
                continue
            if self.xdev and k[A_TYPE] == T_DIR and cabs in MOUNTS:
                continue
            kn = k
            if k[A_TYPE] == T_LINK and self.deref_all:
                target = k[A_TARGET] or ""
                tabs = self.fs.resolve_path(target, base) if target else ""
                kn = self.fs.getfile(tabs) if tabs else None
                if kn is None:
                    kn = k
            sub = self._walk(kn, cdisp, cabs, depth + 1, seen)
            if not (self.sep and kn[A_TYPE] == T_DIR):
                total += sub
        if self.max_depth is None or depth <= self.max_depth:
            self._emit(total, disp, node)
        return total

    @staticmethod
    def _join(disp: str, name: str) -> str:
        return disp + name if disp.endswith("/") else f"{disp}/{name}"


commands["du"] = Command_du
commands["/usr/bin/du"] = Command_du
commands["/bin/du"] = Command_du


# --------------------------------------------------------------------------- sudo
SUDO_USAGE = (
    "usage: sudo -h | -K | -k | -V\n"
    "usage: sudo -v [-ABkNnS] [-g group] [-h host] [-p prompt] [-u user]\n"
    "usage: sudo -l [-ABkNnS] [-g group] [-h host] [-p prompt] [-U user] [-u user] [command [arg ...]]\n"
    "usage: sudo [-ABbEHkNnPS] [-C num] [-D directory] [-g group] [-h host] [-p prompt] [-R directory] [-r role]\n"
    "            [-t type] [-T timeout] [-u user] [VAR=value] [-i | -s] [command [arg ...]]\n"
    "usage: sudo -e [-ABkNnS] [-C num] [-D directory] [-g group] [-h host] [-p prompt] [-R directory] [-r role]\n"
    "            [-t type] [-T timeout] [-u user] file ...\n"
)

SUDO_HELP = (
    "sudo - execute a command as another user\n\n"
    + SUDO_USAGE
    + """
Options:
  -A, --askpass                 use a helper program for password prompting
  -b, --background              run command in the background
  -B, --bell                    ring bell when prompting
  -C, --close-from=num          close all file descriptors >= num
  -D, --chdir=directory         change the working directory before running
                                command
  -E, --preserve-env            preserve user environment when running command
      --preserve-env=list       preserve specific environment variables
  -e, --edit                    edit files instead of running a command
  -g, --group=group             run command as the specified group name or ID
  -H, --set-home                set HOME variable to target user's home dir
  -h, --help                    display help message and exit
  -h, --host=host               run command on host (if supported by plugin)
  -i, --login                   run login shell as the target user; a command
                                may also be specified
  -K, --remove-timestamp        remove timestamp file completely
  -k, --reset-timestamp         invalidate timestamp file
  -l, --list                    list user's privileges or check a specific
                                command; use twice for longer format
  -n, --non-interactive         non-interactive mode, no prompts are used
  -P, --preserve-groups         preserve group vector instead of setting to
                                target's
  -p, --prompt=prompt           use the specified password prompt
  -R, --chroot=directory        change the root directory before running command
  -r, --role=role               create SELinux security context with specified
                                role
  -S, --stdin                   read password from standard input
  -s, --shell                   run shell as the target user; a command may also
                                be specified
  -T, --command-timeout=timeout terminate command after the specified time limit
  -t, --type=type               create SELinux security context with specified
                                type
  -U, --other-user=user         in list mode, display privileges for user
  -u, --user=user               run command (or edit file) as specified user
                                name or ID
  -V, --version                 display version information and exit
  -v, --validate                update user's timestamp without running a
                                command
  --                            stop processing command line arguments
"""
)

SUDO_SHORT = {**{c: False for c in "AbBEeHhiKklnPSsVv"}, **{c: True for c in "aCcDgpRrTtUu"}}
SUDO_LONG = {
    "askpass": ("A", 0), "background": ("b", 0), "bell": ("B", 0), "close-from": ("C", 1), "chdir": ("D", 1),
    "preserve-env": ("E", 2), "edit": ("e", 0), "group": ("g", 1), "set-home": ("H", 0), "help": ("h", 0),
    "host": ("host", 1), "login": ("i", 0), "remove-timestamp": ("K", 0), "reset-timestamp": ("k", 0),
    "list": ("l", 0), "non-interactive": ("n", 0), "preserve-groups": ("P", 0), "prompt": ("p", 1),
    "chroot": ("R", 1), "role": ("r", 1), "stdin": ("S", 0), "shell": ("s", 0), "command-timeout": ("T", 1),
    "type": ("t", 1), "other-user": ("U", 1), "user": ("u", 1), "version": ("V", 0), "validate": ("v", 0),
}
NOT_ALLOWED_OPT = {"D": "-D", "R": "-R", "r": "-r", "t": "-t", "C": None}


def _sudo_wrap(cmdclass: Any, user: dict[str, Any], env: dict[str, str], cwd: str) -> Any:
    """The command class, started with the target identity, environment and working directory."""

    class _AsTarget(cmdclass):  # type: ignore[misc, valid-type]
        def __init__(self, protocol: Any, *a: Any) -> None:
            super().__init__(protocol, *a)
            self.user = dict(user)
            self.environ = dict(env)
            self.exported = set(env)
            self.cwd = cwd
            # perms.py gave the command a permission-checking fs for the CALLER in __init__; redo it for the target
            if int(self.user.get("uid", 0)) == 0:
                self.fs = protocol.fs
            else:
                try:
                    from cowrie.shell.fs import ActorFS

                    self.fs = ActorFS(protocol.fs, self.user)
                except ImportError:
                    pass

        def exit(self, *a: Any, **k: Any) -> Any:
            cb = type(self).__dict__.get("_hh_close")
            if cb is not None:
                type(self)._hh_close = None
                try:
                    cb()
                except Exception:
                    pass
            return super().exit(*a, **k)

    _AsTarget.__name__ = getattr(cmdclass, "__name__", "Command")
    return _AsTarget


class Command_sudo(HoneyPotCommand):
    consumes_stdin = True
    WRONG_PASSWORD_DELAY = (1.8, 2.4)  # pam_unix fail delay; set to (0, 0) in tests
    MAX_TRIES = 3

    # ------------------------------------------------------------ output helpers
    def _tty(self, text: str) -> None:
        """Write to the terminal itself (prompts and 'Sorry, try again.' go to /dev/tty, not through redirections)."""
        term = self.protocol.terminal
        if term is not None:
            term.write(text.encode("utf8"))

    def _has_tty(self) -> bool:
        from cowrie.shell.protocol import HoneyPotInteractiveProtocol

        return isinstance(self.protocol, HoneyPotInteractiveProtocol) or bool(
            getattr(self.protocol.terminal, "has_pty", False)
        )

    def _err(self, text: str) -> None:
        self.errorWrite("sudo: " + text + "\n")

    def _fail(self, text: str | None = None, code: int = 1) -> None:
        if text:
            self._err(text)
        self.exit(code)

    def exit(self, code: int | None = None) -> None:
        try:
            self.protocol.password_input = False
        except Exception:
            pass
        if getattr(self, "_hh_open", None):
            ruser = self._hh_open
            self._hh_open = None
            self._journal([(time.time(), f"pam_unix(sudo:session): session closed for user {ruser}", 6)])
        super().exit(code)

    # ------------------------------------------------------------ journal (round 8): what Debian's sudo logs
    def _journal(self, rows) -> None:
        """rows = [(t, msg, prio)] -> the visitor's journal (sysextra ledger, survives reconnects)."""
        try:
            from cowrie.commands import sysextra as _sx
            unit = f"session-{_sx.session_number(self.protocol)}.scope"
            _sx.journal_add(self.protocol, [(t, "sudo", int(self.pid), m, unit, p) for t, m, p in rows])
        except Exception:
            pass

    def _jtty(self) -> str:
        if not self._has_tty():
            return "unknown"
        try:
            from cowrie.shell import procdyn as _pd
            return _pd.tty_of(self.protocol)
        except Exception:
            return "pts/0"

    def _jcmd(self) -> str:
        if self.login or self.shell:
            sh = self.target.get("shell") or "/bin/bash"
            return sh + (" -c " + " ".join(self.cmd) if self.cmd else "")
        if self.validate:
            return "validate"
        if self.listing:
            return "list"
        return " ".join([self.resolved or (self.cmd[0] if self.cmd else "")] + list(self.cmd[1:]))

    def _jhead(self) -> str:
        me = self.user["username"]
        return f"{me:>8} : "

    def _jtail(self) -> str:
        return f"TTY={self._jtty()} ; PWD={self.cwd} ; USER={self.target['username']} ; COMMAND={self._jcmd()}"

    # ------------------------------------------------------------ state shared per session
    def _stamps(self) -> dict[str, float]:
        d = self.protocol.__dict__.setdefault("hh_sudo_ts", {})
        return d  # type: ignore[no-any-return]

    def _stamp_valid(self) -> bool:
        ts = self._stamps().get(self.user["username"])
        return ts is not None and time.time() - ts < TIMESTAMP_TIMEOUT

    # ------------------------------------------------------------ start
    def start(self) -> None:
        self.awaiting = False
        self.tries = 0
        self.eof = False
        self.pw_lines: list[str] = []
        try:
            opts, rest = _getopt("sudo", self.args, SUDO_SHORT, SUDO_LONG, permute=False)
        except _OptError as e:
            # getopt names invalid options "sudo: invalid option -- 'x'"
            self.errorWrite(e.msg + "\n" + SUDO_USAGE)
            self.exit(1)
            return
        o: dict[str, str | None] = {}
        self.list_level = 0
        self.preserve_env = False
        for k, v in opts:
            if k == "l":
                self.list_level += 1
            if k == "E":
                self.preserve_env = True
            o[k] = v
        self.o = o
        modes = [m for m in ("e", "h", "i", "K", "l", "s", "v", "V") if m in o]
        if len(modes) > 1:
            self.errorWrite("sudo: Only one of the -e, -h, -i, -K, -l, -s, -v or -V options may be specified\n" + SUDO_USAGE)
            self.exit(1)
            return
        if "h" in o:
            self.write(SUDO_HELP)
            self.exit(0)
            return
        if "V" in o:
            self.write(f"Sudo version {SUDO_VERSION}\n")
            if int(self.user["uid"]) == 0:
                self.write(
                    f"Sudoers policy plugin version {SUDO_VERSION}\nSudoers file grammar version 50\n"
                    f"Sudoers I/O plugin version {SUDO_VERSION}\nSudoers audit plugin version {SUDO_VERSION}\n"
                )
            self.exit(0)
            return
        # leading VAR=value words
        self.env_assign: dict[str, str] = {}
        while rest and "=" in rest[0] and not rest[0].startswith("=") and rest[0].split("=", 1)[0].replace("_", "a").isalnum() and "/" not in rest[0].split("=", 1)[0]:
            k2, v2 = rest[0].split("=", 1)
            self.env_assign[k2] = v2
            rest = rest[1:]
        self.cmd = rest
        self.login = "i" in o
        self.shell = "s" in o
        self.edit = "e" in o
        self.validate = "v" in o
        self.listing = "l" in o
        self.non_interactive = "n" in o
        self.stdin_pw = "S" in o
        me = self.user["username"]
        if "K" in o:
            self._stamps().clear()
            self.exit(0)
            return
        if "k" in o:
            self._stamps().pop(me, None)
            if not (self.cmd or self.login or self.shell or self.listing or self.validate or self.edit):
                self.exit(0)
                return
        if not (self.cmd or self.login or self.shell or self.listing or self.validate):
            self.errorWrite(SUDO_USAGE)
            self.exit(1)
            return
        if self.edit and not self.cmd:
            self.errorWrite(SUDO_USAGE)
            self.exit(1)
            return
        # target user / group
        self.target = {"uid": 0, "gid": 0, "username": "root", "home": "/root", "shell": "/bin/bash"}
        if "u" in o:
            tu = self._lookup_user(o["u"] or "")
            if tu is None:
                self._fail(f"unknown user {o['u']}")
                return
            self.target = tu
        self.run_gid: int | None = None
        if "g" in o:
            gv = o["g"] or ""
            gid = None
            for n, g, _m in _group_entries():
                if n == gv or (gv.startswith("#") and gv[1:] == str(g)):
                    gid = g
            if gid is None:
                self._fail(f"unknown group {gv}")
                return
            self.run_gid = gid
        if "A" in o:
            self._fail("no askpass program specified, try setting SUDO_ASKPASS")
            return
        # command resolution happens before authentication
        self.resolved: str | None = None
        if self.cmd and not (self.login or self.shell) or (self.listing and self.cmd):
            exe = self.cmd[0]
            if exe in ("cd", "export", "alias", "unalias", "source", "ulimit", "umask", "exit", "logout", "history"):
                self._fail(f"{exe}: command not found")
                return
            self.resolved = self._find(exe)
            if self.resolved is None:
                self._fail(f"{exe}: command not found")
                return
        # authentication
        if self._needs_password():
            if self.non_interactive:
                self._fail("a password is required")
                return
            if not self.stdin_pw and not self._has_tty():
                self._err("a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper")
                self._fail("a password is required")
                return
            if self.stdin_pw and self.input_data is not None:
                self.pw_lines = bytes(self.input_data).decode("utf8", "replace").split("\n")
                if self.pw_lines and self.pw_lines[-1] == "":
                    self.pw_lines.pop()
                self.eof = True
            self._prompt()
            return
        self._authorized_action()

    # ------------------------------------------------------------ lookups
    def _lookup_user(self, spec: str) -> dict[str, Any] | None:
        pw = _pw_by_uid(int(spec[1:])) if spec.startswith("#") and spec[1:].isdigit() else _pw_by_name(spec)
        if pw is None:
            return None
        return {"uid": pw["pw_uid"], "gid": pw["pw_gid"], "username": pw["pw_name"], "home": pw["pw_dir"],
                "shell": pw.get("pw_shell") or "/bin/bash"}

    def _find(self, exe: str) -> str | None:
        fs = self.fs
        if "/" in exe:
            p = fs.resolve_path(exe, self.cwd)
            return p if fs.exists(p) and not fs.isdir(p) else None
        for d in SECURE_PATH.split(":"):
            p = f"{d}/{exe}"
            if fs.exists(p) and not fs.isdir(p):
                return p
        return exe if exe in self.protocol.commands else None

    def _in_sudoers(self) -> bool:
        if int(self.user["uid"]) == 0 or self.user["username"] == "root":
            return True
        for n, _g, members in _group_entries():
            if n == SUDO_GROUP and self.user["username"] in members:
                return True
            if n == SUDO_GROUP and _g == int(self.user.get("gid", -1)):
                return True
        return False

    def _needs_password(self) -> bool:
        if int(self.user["uid"]) == 0:
            return False
        if self.validate or self.listing or self.cmd or self.login or self.shell or self.edit:
            if (
                not (self.validate or self.listing)
                and self.target["uid"] == int(self.user["uid"])
                and self.run_gid is None
            ):
                return False  # running as yourself needs no authentication
            return not self._stamp_valid()
        return False

    # ------------------------------------------------------------ password handling
    def _prompt_text(self) -> str:
        t = str(self.o.get("p") or "[sudo] password for %p: ")
        subst = {"%p": self.user["username"], "%u": self.user["username"], "%U": self.target["username"],
                 "%h": self.protocol.hostname, "%H": self.protocol.hostname, "%%": "%"}
        for k, v in subst.items():
            t = t.replace(k, v)
        return t

    def _prompt(self) -> None:
        if self.stdin_pw and self.pw_lines:
            self.errorWrite(self._prompt_text())
            self._check(self.pw_lines.pop(0))
            return
        if self.stdin_pw and self.eof:
            self.errorWrite(self._prompt_text() + "\n")
            self._no_password()
            return
        if self.stdin_pw and not self._has_tty():
            self.errorWrite(self._prompt_text())
        else:
            self._tty(self._prompt_text())
        self.protocol.password_input = True
        self.awaiting = True
        # sudoers passwd_timeout (default 5 min): tgetpass gives up, sudo reports it and stops asking
        try:
            self._hh_pwt = self.callLater(self.PASSWD_TIMEOUT, self._pw_timeout)
        except Exception:
            pass

    PASSWD_TIMEOUT = 300

    def _pw_timeout(self) -> None:
        if not self.awaiting or self.exited:
            return
        self.awaiting = False
        self.protocol.password_input = False
        self._tty("\n")
        self._err("timed out reading password")
        if self.tries:
            self._journal([(time.time(), self._jhead() + f"{self.tries} incorrect password attempt"
                            f"{'s' if self.tries != 1 else ''} ; " + self._jtail(), 1)])
            self._fail(f"{self.tries} incorrect password attempt{'s' if self.tries != 1 else ''}")
        else:
            self._fail("a password is required")

    def lineReceived(self, line: str) -> None:
        if not self.awaiting:
            return
        self.awaiting = False
        t_ = getattr(self, "_hh_pwt", None)
        if t_ is not None and t_.active():
            t_.cancel()
        self.protocol.password_input = False
        self._tty("\n")
        self._check(line.rstrip("\r\n"))

    def eofReceived(self) -> None:
        if self.awaiting:
            self.awaiting = False
            if self.stdin_pw and not self._has_tty():
                # exec channel (`ssh host sudo -S id <<< pw`): the live stdin is read at EOF
                data = self.stdin_log_contents() or b""
                lines = data.decode("utf8", "replace").split("\n")
                if lines and lines[-1] == "":
                    lines.pop()
                self.eof = True
                if lines:
                    self.pw_lines = lines[1:]
                    self._check(lines[0].rstrip("\r"))
                    return
            else:
                self._tty("\n")
            self._no_password()
        else:
            self.eof = True

    def handle_CTRL_C(self) -> None:
        if self.awaiting:
            self.awaiting = False
            self.protocol.password_input = False
            self._tty("\n")
            self._fail("a password is required")
            return
        super().handle_CTRL_C()

    def _no_password(self) -> None:
        self._err("no password was provided")
        if self.tries:
            self._journal([(time.time(), self._jhead() + f"{self.tries} incorrect password attempt"
                            f"{'s' if self.tries != 1 else ''} ; " + self._jtail(), 1)])
            self._fail(f"{self.tries} incorrect password attempt{'s' if self.tries != 1 else ''}")
        else:
            self._fail("a password is required")

    def _password_ok(self, pw: str) -> bool:
        if not pw:
            return False
        try:
            from cowrie.core.auth import UserDB

            db = UserDB()
            name = self.user["username"].encode("utf8")
            has_rule = any(db.match_rule(login, name) for (login, _pw) in db.userdb)
            if not has_rule:
                return True
            return bool(db.checklogin(name, pw.encode("utf8")))
        except Exception:
            return pw in ("Zomer2024",)

    def _check(self, pw: str) -> None:
        ok = self._password_ok(pw)
        try:
            self.protocol.events.dispatch(
                "cowrie.sudo.password",
                "sudo password attempt for %(username)s: %(password)s (%(success)s)",
                username=self.user["username"], password=pw, success=ok,
            )
        except Exception:
            pass
        if ok:
            if self._in_sudoers():
                self._stamps()[self.user["username"]] = time.time()
            self._authorized_action()
            return
        self.tries += 1
        me = self.user["username"]
        self._journal([(time.time(), f"pam_unix(sudo:auth): authentication failure; logname={me} uid={self.user['uid']} "
                                     f"euid=0 tty=/dev/{self._jtty()} ruser={me} rhost=  user={me}", 5)])
        lo, hi = self.WRONG_PASSWORD_DELAY
        delay = random.uniform(lo, hi) if hi > 0 else 0
        self.protocol.password_input = True  # keep echo off while we "wait"

        def after() -> None:
            if self.exited:
                return
            if self.tries >= self.MAX_TRIES:
                self._journal([(time.time(), self._jhead() + f"{self.tries} incorrect password attempts ; " + self._jtail(), 1)])
                self._fail(f"{self.tries} incorrect password attempts")
                return
            if self.stdin_pw and not self._has_tty():
                self.errorWrite("Sorry, try again.\n")
            else:
                self._tty("Sorry, try again.\n")
            self._prompt()

        if delay > 0:
            self.callLater(delay, after)
        else:
            after()

    # ------------------------------------------------------------ after authentication
    def _authorized_action(self) -> None:
        host = self.protocol.hostname
        me = self.user["username"]
        if not self._in_sudoers():
            if self.listing or self.validate:
                self.errorWrite(f"Sorry, user {me} may not run sudo on {host}.\n")
            else:
                self.errorWrite(f"{me} is not in the sudoers file.\n")
            self.exit(1)
            return
        if self.validate:
            self._stamps()[me] = time.time()
            self.exit(0)
            return
        if self.listing:
            self._list(host, me)
            return
        # refresh the timestamp on use
        if int(self.user["uid"]) != 0:
            self._stamps()[me] = time.time()
        if self.preserve_env:
            self._fail("sorry, you are not allowed to preserve the environment")
            return
        if self.env_assign:
            self._fail("sorry, you are not allowed to set the following environment variables: " + ", ".join(self.env_assign))
            return
        for opt in ("D", "R", "r", "t"):
            if opt in self.o:
                what = self.resolved or ("a shell" if (self.login or self.shell) else "this command")
                self._fail(f"you are not permitted to use the -{opt} option with {what}")
                return
        self._run()

    def _list(self, host: str, me: str) -> None:
        if self.cmd:
            args = " ".join(self.cmd[1:])
            self.write(f"{self.resolved}{' ' + args if args else ''}\n")
            self.exit(0)
            return
        width = 80
        try:
            width = int(self.environ.get("COLUMNS", "80"))
        except ValueError:
            pass
        defaults = ["env_reset,", "mail_badpass,", "secure_path=" + SECURE_PATH.replace(":", "\\:") + ",", "use_pty"]
        lines: list[str] = []
        cur = "   "
        for tok in defaults:
            if len(cur) > 4 and len(cur) + 1 + len(tok) > width:
                lines.append(cur)
                cur = "   "
            cur += " " + tok
        lines.append(cur)
        out = f"Matching Defaults entries for {me} on {host}:\n" + "\n".join(lines) + "\n\n"
        out += f"User {me} may run the following commands on {host}:\n"
        if self.list_level > 1:
            out += "\nSudoers entry:\n    RunAsUsers: ALL\n    RunAsGroups: ALL\n    Commands:\n\tALL\n"
        else:
            out += "    (ALL : ALL) ALL\n"
        self.write(out)
        self.exit(0)

    # ------------------------------------------------------------ run the command
    def _target_env(self, shell_path: str, login: bool, cmdtext: str) -> dict[str, str]:
        t = self.target
        me = self.user
        if login:
            env = {k: v for k, v in self.environ.items() if k in self.exported and (k in ("TERM", "LANG", "LANGUAGE", "COLUMNS", "LINES", "DISPLAY", "COLORS") or k.startswith("LC_"))}
            path = SECURE_PATH if t["uid"] == 0 else USER_PATH
        else:
            keep = ("TERM", "COLUMNS", "LINES", "LANG", "LANGUAGE", "COLORS", "DISPLAY", "HOSTNAME", "LS_COLORS",
                    "PS1", "PS2", "XAUTHORITY", "XAUTHORIZATION", "KRB5CCNAME")
            env = {k: v for k, v in self.environ.items() if k in self.exported and (k in keep or k.startswith("LC_"))}
            path = SECURE_PATH
        env.update({
            "HOME": t["home"], "LOGNAME": t["username"], "USER": t["username"], "SHELL": shell_path,
            "MAIL": f"/var/mail/{t['username']}", "PATH": path,
            "SUDO_COMMAND": cmdtext, "SUDO_USER": me["username"], "SUDO_UID": str(me["uid"]),
            "SUDO_GID": str(me.get("gid", me["uid"])),
        })
        return env

    def _run(self) -> None:
        now = time.time()
        rows = []
        if self.tries:
            rows.append((now, self._jhead() + f"{self.tries} incorrect password attempt{'s' if self.tries != 1 else ''} ; "
                         + self._jtail(), 1))
        rows.append((now + 0.001, self._jhead() + self._jtail(), 5))
        rows.append((now + 0.003, f"pam_unix(sudo:session): session opened for user {self.target['username']}"
                                  f"(uid={self.target['uid']}) by {self.user['username']}(uid={self.user['uid']})", 6))
        self._journal(rows)
        self._hh_open = self.target["username"]
        t = dict(self.target)
        if self.run_gid is not None:
            t["gid"] = self.run_gid
        shell_path = t.get("shell") or "/bin/bash"
        cwd = self.cwd
        if self.edit:
            ed = "nano" if self.protocol.getCommand("nano", SECURE_PATH.split(":"), cwd) else "vi"
            argv = [ed] + self.cmd
            cmdtext = "sudoedit " + " ".join(self.cmd)
            login = False
        elif self.login or self.shell:
            if self.cmd:
                argv = [posixpath.basename(shell_path), "-c", " ".join(shlex.quote(a) for a in self.cmd)]
            else:
                argv = [posixpath.basename(shell_path)]
            cmdtext = shell_path
            login = self.login
            if login:
                cwd = t["home"] if self.fs.exists(t["home"]) else "/"
        else:
            argv = list(self.cmd)
            cmdtext = " ".join([self.resolved or argv[0]] + argv[1:])
            login = False
        env = self._target_env(shell_path, login, cmdtext)
        if login:
            env["SHLVL"] = "1"
        cmdclass = self.protocol.getCommand(argv[0], SECURE_PATH.split(":"), cwd)
        if cmdclass is None:
            self._fail(f"{argv[0]}: command not found")
            return
        # run_gid only: sudo -g keeps the user's identity
        if "u" not in self.o and self.run_gid is not None:
            t["uid"], t["username"], t["home"] = self.user["uid"], self.user["username"], self.user.get("home", "/")
        user = {"uid": t["uid"], "gid": t["gid"], "username": t["username"], "home": t["home"], "shell": shell_path}
        wrapped = _sudo_wrap(cmdclass, user, env, cwd)
        self.protocol.password_input = False
        if self.pp is not None:
            self.pp.argv0 = argv[0]
            if (self.login or self.shell) and not self.cmd and not self.edit:  # r14: $0 like sudo: -i "-bash", -s "/bin/bash"
                self.pp.argv0 = ("-" + argv[0]) if login else shell_path
            if self.stdin_pw and self.pw_lines:
                self.pp.input_data = "\n".join(self.pw_lines).encode() + b"\n"
        ruser, self._hh_open = self._hh_open, None
        if ruser:  # "session closed" when the command itself ends (sudo exec()s it)
            t_open = time.time()
            wrapped._hh_close = lambda: self._journal([(max(time.time(), t_open + 0.006),
                                                        f"pam_unix(sudo:session): session closed for user {ruser}", 6)])
        self.exec_command(self.pp, wrapped, *argv[1:])


commands["sudo"] = Command_sudo
commands["/usr/bin/sudo"] = Command_sudo
commands["/bin/sudo"] = Command_sudo
