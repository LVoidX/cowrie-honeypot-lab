# lab realism patch 2026-12-11 (round 15, tell hunt 1211-a items 4/13/14/22/23/25): coreutils details.
# Installed as src/cowrie/commands/r15_coreutils.py (apply.sh, before "netfw", after r14_exec).
#  * sort: a real GNU sort 9.1 (C locale = byte order): -k POS1[,POS2] with per-key flags, -t, -b -d -f -g -h -i -M
#    -n -R -r -V, -s/-u + the whole-line last-resort compare, -c/-C, -o, -m, -z, GNU error texts and exit codes
#    (`du -sh * | sort -h`, `sort -V`, `sort -t: -k3,3n /etc/passwd` were wrong).
#  * md5sum/sha*sum: -c/--check (OK/FAILED, warnings, --quiet/--status/--strict/--warn/--ignore-missing),
#    --tag, -b, -z, escaped names (`sha256sum -c file` printed the hash of the checksum file).
#  * sed: -i on a file in an unwritable directory = "couldn't open temporary file DIR/sedXXXXXX" (it dumped the
#    edited file to the terminal), -i on a read-only file in a writable dir works like the rename it is,
#    first~step, addr,+N, addr,~N, 0,/re/, "invalid usage of line address 0", -s, -z, -l, --posix/--debug/...,
#    "unrecognized option '--x'" + the full usage.
#  * gzip: FNAME + mtime in the header, level 6 (XFL) like gzip 1.12, -v/-k/-n/-N/-1..-9 messages,
#    "already exists; not overwritten", `gzip -d x` finding x.gz; `file` shows 'was "x", last modified: ...'.
#  * file: "sticky, directory"; dd: rates below 1 MB/s print as kB/s ("0.0 kB/s").
#  * awk (mawk 1.3.4 20200120): program name in messages = argv[0] (awk: ...), undefined functions found at
#    parse time ("line N: function f never defined"), integers above 2^31-1 print with %.6g, mawk's substr()
#    rounding, systime()/strftime()/mktime(), hex strings convert ("0x11"+0 = 17), --version is not an option.
#  * small ones: cut -n, cp --preserve=..., pathchk -p/-P, help -d/-s, compgen -k order, nice/renice niceness,
#    running libc.so.6, python os.link.
from __future__ import annotations

import functools
import hashlib
import math
import posixpath
import random
import re
import string
import struct
import time
import zlib
from decimal import Decimal, InvalidOperation

from cowrie.shell import fs as F
from cowrie.shell.command import HoneyPotCommand

commands: dict = {}


def _reg(cls, name, dirs=("/usr/bin", "/bin")):
    commands[name] = cls
    for d in dirs:
        commands[f"{d}/{name}"] = cls


def _getopt(args, short, longs, prog, permute=True):
    from cowrie.commands import r12_usertools as _U
    return _U.gnu_getopt(args, short, longs, prog, permute)


def _usage(name):
    try:
        from cowrie.commands import r12_usertools as _U
        return _U.usage_text(name)
    except Exception:
        return ""


def _perm(cmd, path, want):
    try:
        return cmd.fs.perm(path, want)
    except Exception:
        return True


def _redirect_write(cmd, name, data: bytes, as_root=False):
    """Write a file the way an output redirection does (persisted, sizes, times), optionally ignoring the
    file's own write bit (rename-over semantics: the directory was already checked)."""
    from cowrie.shell.pipe import PipeProtocol
    user = cmd.user
    if as_root:
        user = dict(cmd.user)
        user.update({"uid": 0, "gid": 0})
    pp = PipeProtocol(cmd.protocol, None, [], None, None,
                      [{"type": "file", "fd": 1, "target": name, "append": False}], cwd=cmd.cwd, user=user)
    pp.outReceived(data)


def _real_fs(cmd):
    f = cmd.fs
    return getattr(f, "_fs", f)


def _mtime(cmd, path, node):
    try:
        from cowrie.commands import fsview as _fv
        return int(_fv.times(_real_fs(cmd), path, node)["m"][0])
    except Exception:
        return int(float(node[F.A_CTIME] or 0))


# ============================================================================================== sort
_SORT_SHORT = "bcCdfghik:mMno:rRsS:t:T:uVz"
_SORT_LONG = ["ignore-leading-blanks", "check", "dictionary-order", "ignore-case", "general-numeric-sort",
              "human-numeric-sort", "ignore-nonprinting", "key=", "merge", "month-sort", "numeric-sort", "output=",
              "random-sort", "random-source=", "reverse", "sort=", "stable", "buffer-size=", "field-separator=",
              "temporary-directory=", "unique", "version-sort", "zero-terminated", "parallel=", "batch-size=",
              "compress-program=", "debug", "files0-from="]
_BLANK = b" \t\n"
_MONTHS = {m: i for i, m in enumerate((b"JAN", b"FEB", b"MAR", b"APR", b"MAY", b"JUN", b"JUL", b"AUG", b"SEP",
                                       b"OCT", b"NOV", b"DEC"), 1)}
_UNITS = {ord(c): i for i, c in enumerate("KMGTPEZYRQ", 1)}
_UNITS[ord("k")] = 1
_NUM_RE = re.compile(rb"[ \t\n]*(-?)(\d*)(?:\.(\d*))?")
_GNUM_RE = re.compile(rb"[ \t\n\r\f\v]*([-+]?(?:0[xX](?:[0-9a-fA-F]+\.?[0-9a-fA-F]*|\.[0-9a-fA-F]+)(?:[pP][-+]?\d+)?"
                      rb"|(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?|inf(?:inity)?|nan))", re.I)
_DICT_OK = frozenset(b" \t\n" + string.ascii_letters.encode() + string.digits.encode())
_PRINT_OK = frozenset(range(0x20, 0x7F))


class _Key:
    __slots__ = ("sword", "schar", "eword", "echar", "skipsb", "skipeb", "fold", "ignore", "mode", "reverse")

    def __init__(self):
        self.sword, self.schar, self.eword, self.echar = 0, 0, None, 0
        self.skipsb = self.skipeb = self.fold = self.reverse = False
        self.ignore = None
        self.mode = None

    def has_opts(self):
        return bool(self.skipsb or self.skipeb or self.fold or self.ignore or self.mode or self.reverse)

    def opts_string(self):
        s = ""
        if self.skipsb or self.skipeb:
            s += "b"
        if self.ignore == "d":
            s += "d"
        if self.fold:
            s += "f"
        for m in "ghiMnRV":
            if m == "i":
                if self.ignore == "i":
                    s += "i"
            elif self.mode == m:
                s += m
        return s


def _setflag(k: _Key, ch: str, end=False):
    if ch == "b":
        if end:
            k.skipeb = True
        else:
            k.skipsb = True
    elif ch == "d":
        k.ignore = "d"
    elif ch == "i":
        k.ignore = "i" if k.ignore != "d" else "d"
    elif ch == "f":
        k.fold = True
    elif ch == "r":
        k.reverse = True
    elif ch in "ghMnRV":
        k.mode = (k.mode or "") + ch if k.mode and k.mode != ch else ch
    else:
        return False
    return True


class _SortErr(Exception):
    pass


def _parse_keyspec(spec: str) -> _Key:
    k = _Key()
    m = re.match(r"(\d+)", spec)
    if not m:
        raise _SortErr(f"sort: invalid number at field start: invalid count at start of '{spec}'")
    pos = m.end()
    sw = int(m.group(1))
    if sw == 0:
        raise _SortErr(f"sort: field number is zero: invalid field specification '{spec}'")
    k.sword = sw - 1
    if spec[pos:pos + 1] == ".":
        m = re.match(r"(\d+)", spec[pos + 1:])
        if not m:
            raise _SortErr(f"sort: invalid number after '.': invalid count at start of '{spec[pos + 1:]}'")
        sc = int(m.group(1))
        if sc == 0:
            raise _SortErr(f"sort: character offset is zero: invalid field specification '{spec}'")
        k.schar = sc - 1
        pos += 1 + m.end()
    while pos < len(spec) and spec[pos] != ",":
        if not _setflag(k, spec[pos]):
            raise _SortErr(f"sort: stray character in field spec: invalid field specification '{spec}'")
        pos += 1
    if pos < len(spec) and spec[pos] == ",":
        rest = spec[pos + 1:]
        m = re.match(r"(\d+)", rest)
        if not m:
            raise _SortErr(f"sort: invalid number after ',': invalid count at start of '{rest}'")
        ew = int(m.group(1))
        if ew == 0:
            raise _SortErr(f"sort: field number is zero: invalid field specification '{spec}'")
        k.eword = ew - 1
        p2 = m.end()
        if rest[p2:p2 + 1] == ".":
            m2 = re.match(r"(\d+)", rest[p2 + 1:])
            if not m2:
                raise _SortErr(f"sort: invalid number after '.': invalid count at start of '{rest[p2 + 1:]}'")
            k.echar = int(m2.group(1))
            p2 += 1 + m2.end()
        while p2 < len(rest):
            if not _setflag(k, rest[p2], end=True):
                raise _SortErr(f"sort: stray character in field spec: invalid field specification '{spec}'")
            p2 += 1
    return k


def _begfield(line: bytes, k: _Key, tab):
    ptr, lim = 0, len(line)
    sword = k.sword
    if tab is not None:
        while ptr < lim and sword:
            sword -= 1
            while ptr < lim and line[ptr] != tab:
                ptr += 1
            if ptr < lim:
                ptr += 1
    else:
        while ptr < lim and sword:
            sword -= 1
            while ptr < lim and line[ptr] in _BLANK:
                ptr += 1
            while ptr < lim and line[ptr] not in _BLANK:
                ptr += 1
    if k.skipsb:
        while ptr < lim and line[ptr] in _BLANK:
            ptr += 1
    return min(lim, ptr + k.schar)


def _limfield(line: bytes, k: _Key, tab):
    lim = len(line)
    if k.eword is None:
        return lim
    eword, echar = k.eword, k.echar
    if echar == 0:
        eword += 1
    ptr = 0
    if tab is not None:
        while ptr < lim and eword:
            eword -= 1
            while ptr < lim and line[ptr] != tab:
                ptr += 1
            if ptr < lim and (eword or echar):
                ptr += 1
    else:
        while ptr < lim and eword:
            eword -= 1
            while ptr < lim and line[ptr] in _BLANK:
                ptr += 1
            while ptr < lim and line[ptr] not in _BLANK:
                ptr += 1
    if echar:
        if k.skipeb:
            while ptr < lim and line[ptr] in _BLANK:
                ptr += 1
        ptr = min(lim, ptr + echar)
    return ptr


def _num(b: bytes):
    m = _NUM_RE.match(b)
    neg, ip, fp = m.group(1), m.group(2), m.group(3) or b""
    if not ip and not fp:
        return Decimal(0), m.end()
    try:
        v = Decimal((ip or b"0").decode() + "." + (fp or b"0").decode())
    except InvalidOperation:
        v = Decimal(0)
    return (-v if neg else v), m.end()


def _gnum(b: bytes):
    m = _GNUM_RE.match(b)
    if not m:
        return (0,)
    s = m.group(1).decode().lower()
    try:
        if "0x" in s:
            v = float.fromhex(s if "p" in s or "." in s else s)
        else:
            v = float(s)
    except ValueError:
        try:
            v = float(int(s, 16))
        except ValueError:
            return (0,)
    if v != v:
        return (1,)
    return (2, v)


def _verrev(s1: str, s2: str) -> int:
    def order(s, p):
        if p >= len(s):
            return -1
        c = s[p]
        if c.isdigit() and c.isascii():
            return 0
        if c.isalpha() and c.isascii():
            return ord(c)
        if c == "~":
            return -2
        return ord(c) + 256

    p1 = p2 = 0
    n1, n2 = len(s1), len(s2)
    isd = lambda s, p: p < len(s) and "0" <= s[p] <= "9"  # noqa: E731
    while p1 < n1 or p2 < n2:
        first_diff = 0
        while (p1 < n1 and not isd(s1, p1)) or (p2 < n2 and not isd(s2, p2)):
            c1, c2 = order(s1, p1), order(s2, p2)
            if c1 != c2:
                return c1 - c2
            p1 += 1
            p2 += 1
        while p1 < n1 and s1[p1] == "0":
            p1 += 1
        while p2 < n2 and s2[p2] == "0":
            p2 += 1
        while isd(s1, p1) and isd(s2, p2):
            if not first_diff:
                first_diff = ord(s1[p1]) - ord(s2[p2])
            p1 += 1
            p2 += 1
        if isd(s1, p1):
            return 1
        if isd(s2, p2):
            return -1
        if first_diff:
            return first_diff
    return 0


def _prefixlen(s: str) -> int:
    n = len(s)
    i = 0
    prefixlen = 0
    while i < n:
        i += 1
        prefixlen = i
        while i + 1 < n and s[i] == "." and (s[i + 1].isalpha() and s[i + 1].isascii() or s[i + 1] == "~"):
            i += 2
            while i < n and ((s[i].isalnum() and s[i].isascii()) or s[i] == "~"):
                i += 1
    return prefixlen


def filevercmp(a: str, b: str) -> int:
    if not a:
        return -1 if b else 0
    if not b:
        return 1
    if a[0] == ".":
        if b[0] != ".":
            return -1
        if a == ".":
            return 0 if b == "." else -1
        if b == ".":
            return 1
        if a == "..":
            return 0 if b == ".." else -1
        if b == "..":
            return 1
    elif b[0] == ".":
        return 1
    pa, pb = _prefixlen(a), _prefixlen(b)
    r = _verrev(a[:pa], b[:pb])
    if r or (pa == len(a) and pb == len(b)):
        return r
    return _verrev(a, b)


def _cmp(x, y):
    return (x > y) - (x < y)


class Command_sort(HoneyPotCommand):
    consumes_stdin = True

    def start(self):
        self._typed = bytearray()
        self._waiting = False
        try:
            self._start()
        except _SortErr as e:
            self.errorWrite(f"{e}\n")
            self.exit_code = 2
        if not self._waiting:
            self.exit()

    def fail(self, msg, rc=2):
        raise _SortErr(msg)

    def _start(self):
        args = []
        for a in self.args:
            if a.startswith("--check="):
                v = a.split("=", 1)[1]
                if v in ("quiet", "silent"):
                    args.append("-C")
                    continue
                if v == "diagnose-first":
                    args.append("-c")
                    continue
                raise _SortErr(f"sort: invalid argument '{v}' for '--check'\nValid arguments are:\n"
                               "  - 'diagnose-first'\n  - 'quiet'\n  - 'silent'\nUsage: sort [OPTION]... [FILE]...\n"
                               "  or:  sort [OPTION]... --files0-from=F\nTry 'sort --help' for more information.")
            args.append(a)
        opts, files, err = _getopt(args, _SORT_SHORT, _SORT_LONG, "sort")
        if err:
            raise _SortErr(err + "\nTry 'sort --help' for more information.")
        g = _Key()
        keys = []
        tab = None
        self.unique = self.stable = False
        check = None
        outfile = None
        self.zero = False
        longmap = {"--ignore-leading-blanks": "b", "--dictionary-order": "d", "--ignore-case": "f",
                   "--general-numeric-sort": "g", "--human-numeric-sort": "h", "--ignore-nonprinting": "i",
                   "--month-sort": "M", "--numeric-sort": "n", "--random-sort": "R", "--reverse": "r",
                   "--version-sort": "V"}
        sortwords = {"general-numeric": "g", "human-numeric": "h", "month": "M", "numeric": "n", "random": "R",
                     "version": "V"}
        for o, v in opts:
            if o in longmap:
                o = "-" + longmap[o]
            if o == "--sort":
                if v not in sortwords:
                    raise _SortErr(f"sort: invalid argument '{v}' for '--sort'\nValid arguments are:\n"
                                   "  - 'general-numeric'\n  - 'human-numeric'\n  - 'month'\n  - 'numeric'\n"
                                   "  - 'random'\n  - 'version'\nUsage: sort [OPTION]... [FILE]...\n"
                                   "  or:  sort [OPTION]... --files0-from=F\nTry 'sort --help' for more information.")
                o = "-" + sortwords[v]
            if len(o) == 2 and o[1] in "bdfghiMnRrV":
                _setflag(g, o[1])
                if o[1] == "b":
                    g.skipeb = True
            elif o in ("-k", "--key"):
                keys.append(_parse_keyspec(v))
            elif o in ("-t", "--field-separator"):
                if v == "":
                    raise _SortErr("sort: empty tab")
                if v == "\\0":
                    t = 0
                elif len(v.encode("utf-8", "surrogateescape")) > 1:
                    raise _SortErr(f"sort: multi-character tab '{v}'")
                else:
                    t = v.encode("utf-8", "surrogateescape")[0]
                if tab is not None and tab != t:
                    raise _SortErr("sort: incompatible tabs")
                tab = t
            elif o in ("-u", "--unique"):
                self.unique = True
            elif o in ("-s", "--stable"):
                self.stable = True
            elif o in ("-c", "-C", "--check"):
                c = "C" if o == "-C" else "c"
                if check and check != c:
                    raise _SortErr("sort: options '-cC' are incompatible")
                check = c
            elif o in ("-o", "--output"):
                if outfile is not None and outfile != v:
                    raise _SortErr("sort: multiple output files specified")
                outfile = v
            elif o in ("-z", "--zero-terminated"):
                self.zero = True
            elif o in ("-S", "--buffer-size"):
                if not re.fullmatch(r"\d+[%bKMGTPEZYkmgtpezy]?", v or ""):
                    raise _SortErr(f"sort: invalid -S argument '{v}'\nTry 'sort --help' for more information.")
            elif o in ("--parallel",):
                if not (v or "").isdigit() or int(v) == 0:
                    raise _SortErr(f"sort: invalid number after '--parallel': '{v}'" if not (v or "").isdigit()
                                   else "sort: number of processes must be greater than zero")
        # keys without options inherit the global ones
        for k in keys:
            if not k.has_opts():
                k.skipsb, k.skipeb, k.fold, k.ignore, k.mode, k.reverse = (g.skipsb, g.skipeb, g.fold, g.ignore,
                                                                         g.mode, g.reverse)
        if not keys and g.has_opts():
            gk = _Key()
            gk.skipsb, gk.skipeb, gk.fold, gk.ignore, gk.mode, gk.reverse = (g.skipsb, g.skipeb, g.fold, g.ignore,
                                                                            g.mode, g.reverse)
            keys = [gk]
        for k in keys + [g]:
            n = len(k.mode or "") + (1 if k.ignore else 0)
            if k.mode and ("R" in k.mode or "V" in k.mode) and k.ignore:
                n = len(k.mode)
            if n > 1 or (k.mode and len(k.mode) > 1):
                kk = _Key()
                kk.ignore, kk.fold, kk.mode = k.ignore, k.fold, k.mode
                s = ""
                if kk.ignore == "d":
                    s += "d"
                if kk.fold:
                    s += "f"
                for m in "ghiMnRV":
                    if m == "i":
                        if kk.ignore == "i":
                            s += "i"
                    elif m in (kk.mode or ""):
                        s += m
                raise _SortErr(f"sort: options '-{s}' are incompatible")
        self.keys, self.tab, self.greverse = keys, tab, g.reverse
        self.salt = random.getrandbits(64).to_bytes(8, "little")
        if check and len(files) > 1:
            raise _SortErr(f"sort: extra operand '{files[1]}' not allowed with -{check}")
        if check and outfile is not None:
            raise _SortErr(f"sort: options '-{check}o' are incompatible")
        self.check, self.outfile = check, outfile
        if not files:
            files = ["-"]
        chunks = []
        for f in files:
            if f == "-":
                if self.input_data is None:
                    if len(files) == 1:
                        self._waiting = True
                        return
                    chunks.append(b"")
                else:
                    chunks.append(bytes(self.input_data))
                continue
            p = self.fs.resolve_path(f, self.cwd)
            what = "open failed" if check else "cannot read"
            if not self.fs.exists(p):
                raise _SortErr(f"sort: {what}: {f}: No such file or directory")
            if self.fs.isdir(p):
                raise _SortErr(f"sort: read failed: {f}: Is a directory")
            try:
                chunks.append(bytes(self.fs.file_contents(p) or b""))
            except Exception:
                raise _SortErr(f"sort: {what}: {f}: No such file or directory")
        self.process(chunks, files[0])

    def lineReceived(self, line):
        self._typed += line.encode("utf-8", "surrogateescape") + b"\n"

    def eofReceived(self):
        if self._waiting:
            self._waiting = False
            try:
                self.process([bytes(self._typed)], "-")
            except _SortErr as e:
                self.errorWrite(f"{e}\n")
                self.exit_code = 2
            self.exit()

    # ---- comparison
    def keyval(self, k: _Key, line: bytes):
        a = _begfield(line, k, self.tab)
        b = _limfield(line, k, self.tab)
        s = line[a:b] if b > a else b""
        mode = k.mode
        if mode == "n":
            return _num(s)[0]
        if mode == "h":
            v, end = _num(s)
            unit = _UNITS.get(s[end], 0) if end < len(s) else 0
            sign = (v > 0) - (v < 0)
            return (sign * (unit + 1) if sign else 0, v)
        if mode == "g":
            return _gnum(s)
        if mode == "M":
            i = 0
            while i < len(s) and s[i] in _BLANK:
                i += 1
            return _MONTHS.get(s[i:i + 3].upper(), 0)
        if k.ignore == "d":
            s = bytes(c for c in s if c in _DICT_OK)
        elif k.ignore == "i":
            s = bytes(c for c in s if c in _PRINT_OK)
        if k.fold:
            s = s.upper()
        if mode == "V":
            return s.decode("latin-1")
        if mode == "R":
            return hashlib.md5(self.salt + s).digest()
        return s

    def compare(self, x, y):
        for i, k in enumerate(self.keys):
            a, b = x[1][i], y[1][i]
            if k.mode == "V":
                d = filevercmp(a, b)
                d = (d > 0) - (d < 0)
            else:
                d = _cmp(a, b)
            if d:
                return -d if k.reverse else d
        if self.stable or self.unique:
            return 0
        d = _cmp(x[0], y[0])
        return -d if self.greverse else d

    def keycmp(self, x, y):
        for i, k in enumerate(self.keys):
            a, b = x[1][i], y[1][i]
            d = filevercmp(a, b) if k.mode == "V" else _cmp(a, b)
            if d:
                return 1
        if not self.keys:
            return 0 if x[0] == y[0] else 1
        return 0

    def process(self, chunks, firstname):
        sep = b"\0" if self.zero else b"\n"
        lines = []
        for c in chunks:
            if not c:
                continue
            parts = c.split(sep)
            if parts and parts[-1] == b"":
                parts.pop()
            lines.extend(parts)
        recs = [(ln, [self.keyval(k, ln) for k in self.keys]) for ln in lines]
        if self.check:
            for i in range(1, len(recs)):
                d = self.compare(recs[i - 1], recs[i])
                if d > 0 or (self.unique and d == 0):
                    if self.check == "c":
                        shown = recs[i][0].decode("utf-8", "surrogateescape")
                        self.errorWrite(f"sort: {firstname}:{i + 1}: disorder: {shown}\n")
                    self.exit_code = 1
                    return
            return
        recs.sort(key=functools.cmp_to_key(self.compare))
        if self.unique:
            out = []
            for r in recs:
                if out and self.keycmp(out[-1], r) == 0 and (self.keys or True):
                    if not self.keys and out[-1][0] != r[0]:
                        out.append(r)
                    continue
                out.append(r)
            recs = out
        data = b"".join(r[0] + sep for r in recs)
        if self.outfile is not None:
            p = self.fs.resolve_path(self.outfile, self.cwd)
            exists = self.fs.exists(p)
            if exists and self.fs.isdir(p):
                raise _SortErr(f"sort: open failed: {self.outfile}: Is a directory")
            if not (_perm(self, p, "w") if exists else _perm(self, p, "c")):
                raise _SortErr(f"sort: open failed: {self.outfile}: Permission denied")
            pdir = posixpath.dirname(p)
            if not exists and not self.fs.exists(pdir):
                raise _SortErr(f"sort: open failed: {self.outfile}: No such file or directory")
            _redirect_write(self, self.outfile, data)
            return
        self.writeBytes(data)


_reg(Command_sort, "sort")


# ============================================================================================ md5sum / sha*sum
_ALGOS = {"md5sum": ("md5", "MD5", 32), "sha1sum": ("sha1", "SHA1", 40), "sha224sum": ("sha224", "SHA224", 56),
          "sha256sum": ("sha256", "SHA256", 64), "sha384sum": ("sha384", "SHA384", 96),
          "sha512sum": ("sha512", "SHA512", 128)}


def _esc_name(name: str):
    if "\\" in name or "\n" in name or "\r" in name:
        return True, name.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r")
    return False, name


def _unesc_name(s: str):
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            n = s[i + 1]
            if n == "\\":
                out.append("\\")
            elif n == "n":
                out.append("\n")
            elif n == "r":
                out.append("\r")
            else:
                return None
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _hash_start(self):
    prog = self.cmd_name
    try:
        p0 = posixpath.basename(getattr(self.pp, "argv0", "") or "")
        if p0 in _ALGOS:
            prog = p0
    except Exception:
        pass
    algo, tagname, hexlen = _ALGOS.get(prog, ("sha256", "SHA256", 64))
    opts, files, err = _getopt(self.args, "bctwz", ["binary", "check", "tag", "text", "zero", "ignore-missing",
                                                   "quiet", "status", "strict", "warn", "untagged"], prog)
    if err:
        self.errorWrite(f"{err}\nTry '{prog} --help' for more information.\n")
        self.exit_code = 1
        self.exit()
        return
    o = {k for k, _ in opts}
    check = bool(o & {"-c", "--check"})
    binary = "-b" in o or "--binary" in o
    text = "-t" in o or "--text" in o
    tag = "--tag" in o
    zero = bool(o & {"-z", "--zero"})
    quiet, status, strict, warn = "--quiet" in o, "--status" in o, "--strict" in o, bool(o & {"-w", "--warn"})
    ign = "--ignore-missing" in o

    def bad(msg):
        self.errorWrite(f"{prog}: {msg}\nTry '{prog} --help' for more information.\n")
        self.exit_code = 1
        self.exit()

    if tag and check:
        return bad("the --tag option is meaningless when verifying checksums")
    if tag and text:
        return bad("--tag does not support --text mode")
    if (binary or text) and check:
        return bad("the --binary and --text options are meaningless when verifying checksums")
    if not check:
        for flag, nm in ((ign, "--ignore-missing"), (status, "--status"), (warn, "--warn"), (quiet, "--quiet"),
                         (strict, "--strict")):
            if flag:
                return bad(f"the {nm} option is meaningful only when verifying checksums")
    if not files:
        files = ["-"]

    def read(name):
        """-> bytes, or None after printing the error"""
        if name == "-":
            return bytes(self.input_data or b"")
        p = self.fs.resolve_path(name, self.cwd)
        if not self.fs.exists(p):
            self.errorWrite(f"{prog}: {name}: No such file or directory\n")
            return None
        if self.fs.isdir(p):
            self.errorWrite(f"{prog}: {name}: Is a directory\n")
            return None
        try:
            return bytes(self.fs.file_contents(p) or b"")
        except Exception:
            self.errorWrite(f"{prog}: {name}: No such file or directory\n")
            return None

    rc = 0
    if not check:
        out = []
        for f in files:
            d = read(f)
            if d is None:
                rc = 1
                continue
            h = hashlib.new(algo, d).hexdigest()
            esc, shown = (False, f) if zero else _esc_name(f)
            pre = "\\" if esc else ""
            if tag:
                line = f"{pre}{tagname} ({shown}) = {h}"
            else:
                line = f"{pre}{h} {'*' if binary else ' '}{shown}"
            self.write(line + ("\0" if zero else "\n"))
        self.exit_code = rc
        self.exit()
        return

    tag_re = re.compile(r"^\s*(\\?)" + re.escape(tagname) + r" ?\((.*)\) = ([0-9a-fA-F]+)$")
    for f in files:
        data = read(f)
        shownf = "standard input" if f == "-" else f
        if data is None:
            rc = 1
            continue
        if f != "-" and False:
            pass
        n_bad_fmt = n_fail_read = n_mismatch = n_ok = 0
        any_good = False
        lines = data.split(b"\n")
        if lines and lines[-1] == b"":
            lines.pop()
        for lineno, raw in enumerate(lines, 1):
            line = raw.decode("utf-8", "surrogateescape").rstrip("\r")
            if line.lstrip().startswith("#"):
                continue
            name = h = None
            m = tag_re.match(line)
            if m and len(m.group(3)) == hexlen:
                esc, name, h = m.group(1), m.group(2), m.group(3)
                if esc:
                    name = _unesc_name(name)
            else:
                s = line.lstrip()
                esc = s.startswith("\\")
                if esc:
                    s = s[1:]
                if len(s) > hexlen + 1 and re.fullmatch(r"[0-9a-fA-F]+", s[:hexlen]) and s[hexlen] in " \t":
                    h = s[:hexlen]
                    rest = s[hexlen + 1:]
                    if rest[:1] in (" ", "*"):
                        rest = rest[1:]
                    name = _unesc_name(rest) if esc else rest
            if not name or h is None:
                n_bad_fmt += 1
                if warn:
                    self.errorWrite(f"{prog}: {shownf}: {lineno}: improperly formatted {tagname} checksum line\n")
                continue
            any_good = True
            p = self.fs.resolve_path(name, self.cwd)
            if ign and not self.fs.exists(p) and name != "-":
                continue
            d = read(name)
            esc_out, shown = _esc_name(name)
            pre = "\\" if esc_out else ""
            if d is None:
                n_fail_read += 1
                if not status:
                    self.write(f"{pre}{shown}: FAILED open or read\n")
                continue
            if hashlib.new(algo, d).hexdigest() == h.lower():
                n_ok += 1
                if not quiet and not status:
                    self.write(f"{pre}{shown}: OK\n")
            else:
                n_mismatch += 1
                if not status:
                    self.write(f"{pre}{shown}: FAILED\n")
        if not any_good:
            self.errorWrite(f"{prog}: {shownf!r}: no properly formatted checksum lines found\n"
                            if f == "-" else f"{prog}: {shownf}: no properly formatted checksum lines found\n")
            rc = 1
            continue
        if not status:
            if n_bad_fmt:
                self.errorWrite(f"{prog}: WARNING: {n_bad_fmt} line{' is' if n_bad_fmt == 1 else 's are'} "
                                "improperly formatted\n")
            if n_fail_read:
                self.errorWrite(f"{prog}: WARNING: {n_fail_read} listed file{'' if n_fail_read == 1 else 's'} "
                                "could not be read\n")
            if n_mismatch:
                self.errorWrite(f"{prog}: WARNING: {n_mismatch} computed checksum{'' if n_mismatch == 1 else 's'}"
                                " did NOT match\n")
            if ign and not n_ok and not n_mismatch and not n_fail_read:
                self.errorWrite(f"{prog}: {shownf}: no file was verified\n")
        if n_fail_read or n_mismatch or (strict and n_bad_fmt) or (ign and not (n_ok or n_mismatch or n_fail_read)):
            rc = 1
    self.exit_code = rc
    self.exit()


def _install_hash():
    from cowrie.commands import coreutils_extra as _ce
    _ce._HashSum._start = _hash_start
    for nm in ("sha224sum", "sha384sum", "sha512sum"):
        if nm not in _ce.commands:  # sysextra's ShaSum had a partial -c: same implementation for all six
            cls = type(f"Command_{nm}", (_ce._HashSum,), {"cmd_name": nm, "algo": _ALGOS[nm][0]})
            try:
                from cowrie.commands import vstream as _VS
                _VS._wrap_hash(cls)  # big streams (head -c 5G /dev/zero | sha512sum) stay incremental
            except Exception:
                pass
            _reg(cls, nm)


try:
    _install_hash()
except Exception:
    pass


# ============================================================================================== sed
from cowrie.commands import sed as _sedm  # noqa: E402

_o_parse_address = _sedm.ScriptParser.parse_address
_o_parse_command = _sedm.ScriptParser.parse_command


def _parse_address(self):
    ch = self.peek()
    if ch.isdigit():
        start = self.pos
        while self.peek().isdigit():
            self.pos += 1
        first = int(self.text[start:self.pos])
        if self.peek() == "~":
            self.pos += 1
            s2 = self.pos
            while self.peek().isdigit():
                self.pos += 1
            a = _sedm.Address("step", line=first)
            a.step = int(self.text[s2:self.pos] or 0)
            return a
        return _sedm.Address("line", line=first)
    if ch in ("+", "~"):
        self.pos += 1
        s2 = self.pos
        while self.peek().isdigit():
            self.pos += 1
        if s2 == self.pos:
            self.pos -= 1
            return None
        return _sedm.Address("plus" if ch == "+" else "mult", line=int(self.text[s2:self.pos]))
    return _o_parse_address(self)


def _parse_command(self):
    start = self.pos
    a1 = self.parse_address()
    if a1 is not None and a1.kind in ("plus", "mult"):
        self.fail("invalid usage of +N or ~N as first address", self.pos)
    self.pos = start
    cmd = _o_parse_command(self)
    a1, a2 = cmd.addr1, cmd.addr2
    if a1 is not None and a1.kind == "line" and a1.line == 0 and (a2 is None or a2.kind != "regex"):
        self.fail("invalid usage of line address 0", self.pos)
    return cmd


_sedm.ScriptParser.parse_address = _parse_address
_sedm.ScriptParser.parse_command = _parse_command

_SED_LONG = ["quiet", "silent", "expression=", "file=", "line-length=", "null-data", "zero-terminated",
             "regexp-extended", "separate", "sandbox", "unbuffered", "posix", "debug", "follow-symlinks", "help",
             "version"]


class Command_sed(_sedm.Command_sed):
    def start(self) -> None:
        arguments, self.backup_suffix = _sedm.split_in_place(self.args)
        opts, args, err = _getopt(arguments, "nrsuEzl:e:f:", _SED_LONG, "sed")
        if err:
            usage = _usage("sed") or _sedm.USAGE
            usage = re.sub(r"E-mail bug reports to: <bug-sed@gnu.org>\.\n", "", usage)
            self.errorWrite(f"{err}\n{usage}")
            self.exit_code = 1
            self.exit()
            return
        self.quiet = self.extended = self.separate = self.zero = False
        self.in_place = self.backup_suffix is not None
        expressions = []
        for opt, value in opts:
            if opt in ("-n", "--quiet", "--silent"):
                self.quiet = True
            elif opt in ("-e", "--expression"):
                expressions.append(value)
            elif opt in ("-f", "--file"):
                try:
                    if value == "-":
                        src = bytes(self.input_data or b"")
                    else:
                        src = self.fs.file_contents(self.fs.resolve_path(value, self.cwd))
                    src = src.decode("utf-8", errors="replace")
                    expressions.append(src[:-1] if src.endswith("\n") else src)
                except Exception:
                    self.errorWrite(f"sed: couldn't open file {value}: No such file or directory\n")
                    self.exit_code = 1
                    self.exit()
                    return
            elif opt in ("-E", "-r", "--regexp-extended"):
                self.extended = True
            elif opt in ("-s", "--separate"):
                self.separate = True
            elif opt in ("-z", "--null-data", "--zero-terminated"):
                self.zero = True
            elif opt in ("-l", "--line-length"):
                if not value.isdigit():
                    self.errorWrite(f"sed: invalid line length: {value}\n" if False else
                                    f"sed: -l: invalid number: '{value}'\n" if False else
                                    f"sed: invalid line length\n")
                    self.exit_code = 1
                    self.exit()
                    return
        if not expressions:
            if not args:
                self.errorWrite(_sedm.USAGE)
                self.exit_code = 1
                self.exit()
                return
            expressions.append(args.pop(0))
        try:
            self.script = []
            budget = _sedm.matching.MatchBudget()
            for number, text in enumerate(expressions, 1):
                self.script += _sedm.ScriptParser(text, number, self.extended, budget).parse()
            _sedm.link_blocks(self.script)
        except _sedm.SedError as e:
            self.errorWrite(f"{e}\n")
            self.exit_code = 1
            self.exit()
            return
        self.hold = ""
        self.last_regex = None
        if args:
            self.run_files(args)
        elif self.input_data is not None:
            self.writeBytes(self.run_script(bytes(self.input_data)))
        else:
            self.typed = b""
            return
        self.exit()

    def run_script(self, data: bytes) -> bytes:
        if not getattr(self, "zero", False):
            return super().run_script(data)
        tr = bytes.maketrans(b"\n\0", b"\0\n")
        return super().run_script(data.translate(tr)).translate(tr)

    def run_files(self, names):
        streams = []
        for name in names:
            if name == "-" and not self.in_place:
                streams.append((name, bytes(self.input_data or b"")))
                continue
            path = self.fs.resolve_path(name, self.cwd)
            if not self.fs.exists(path):
                self.errorWrite(f"sed: can't read {name}: No such file or directory\n")
                self.exit_code = 2
                continue
            if self.fs.isdir(path):
                if self.in_place:
                    self.errorWrite(f"sed: couldn't edit {name}: not a regular file\n")
                    self.exit_code = 4
                else:
                    self.errorWrite(f"sed: read error on {name}: Is a directory\n")
                    self.exit_code = 2
                continue
            try:
                data = self.fs.file_contents(path)
            except Exception:
                self.errorWrite(f"sed: can't read {name}: No such file or directory\n")
                self.exit_code = 2
                continue
            if not self.in_place:
                streams.append((name, data))
                continue
            # -i: sed writes DIR/sedXXXXXX, then renames it over the file
            if not _perm(self, path, "c"):
                d = posixpath.dirname(name) or "."
                rnd = "".join(random.choice(string.ascii_letters + string.digits) for _ in range(6))
                self.errorWrite(f"sed: couldn't open temporary file {d}/sed{rnd}: Permission denied\n")
                self.exit_code = 4
                return
            out = self.run_script(data)
            if self.backup_suffix:
                bname = (self.backup_suffix.replace("*", posixpath.basename(name)) if "*" in self.backup_suffix
                         else name + self.backup_suffix)
                if "/" in bname and "*" in self.backup_suffix:
                    bname = posixpath.join(posixpath.dirname(name), bname) if not bname.startswith("/") else bname
                _redirect_write(self, bname, data, as_root=not _perm(self, path, "w"))
            _redirect_write(self, name, out, as_root=not _perm(self, path, "w"))
        if self.in_place:
            return
        if self.separate:
            for _, data in streams:
                self.writeBytes(self.run_script(data))
        elif streams:
            self.writeBytes(self.run_script(b"".join(streams_data for _, streams_data in streams)))

    def matches(self, address, pattern, number, last):
        if address.kind == "step":
            step = getattr(address, "step", 0)
            if step <= 0:
                return number == address.line
            return number >= address.line and (number - address.line) % step == 0
        if address.kind in ("plus", "mult"):
            return False
        return super().matches(address, pattern, number, last)

    def selected(self, command, pattern, number, last):
        a1, a2 = command.addr1, command.addr2
        if a1 is None:
            result = True
        elif a2 is None:
            result = self.matches(a1, pattern, number, last)
        elif command.in_range:
            if a2.kind in ("plus", "mult"):
                done = number >= getattr(command, "_end", 0)
            elif a2.kind == "line":
                done = number >= a2.line
            else:
                done = self.matches(a2, pattern, number, last)
            command.in_range = not done
            result = True
        elif a1.kind == "line" and a1.line == 0 and number == 1:
            command.in_range = not self.matches(a2, pattern, number, last)
            result = True
        elif self.matches(a1, pattern, number, last):
            if a2.kind == "plus":
                command._end = number + a2.line
                command.in_range = a2.line > 0
            elif a2.kind == "mult":
                n = a2.line
                end = number if n <= 0 or number % n == 0 else (number // n + 1) * n
                command._end = end
                command.in_range = end > number
            elif a2.kind == "line":
                command.in_range = a2.line > number
            else:
                command.in_range = True
            result = True
        else:
            result = False
        return result != command.negate


_reg(Command_sed, "sed")


# ============================================================================================== gzip
from cowrie.commands import r8cmds as _R8  # noqa: E402
from cowrie.commands import sysextra as _SX  # noqa: E402

_GZ_SUFFIXES = (".gz", "-gz", ".z", "-z", "_z", ".Z", ".tgz", ".taz")


def gz_make(data: bytes, level=6, mtime=0, name=None) -> bytes:
    flg = 0x08 if name else 0
    xfl = 2 if level == 9 else 4 if level == 1 else 0
    hdr = b"\x1f\x8b\x08" + bytes([flg]) + struct.pack("<I", int(mtime) & 0xFFFFFFFF) + bytes([xfl, 3])
    if name:
        hdr += name.encode("utf-8", "surrogateescape").replace(b"\0", b"") + b"\0"
    co = zlib.compressobj(level, zlib.DEFLATED, -15, 8)
    body = co.compress(data) + co.flush()
    return hdr + body + struct.pack("<II", zlib.crc32(data) & 0xFFFFFFFF, len(data) & 0xFFFFFFFF)


class _GzShim:
    """sysextra's `_gz` (stdin path): level 6 + XFL 0 like gzip 1.12 instead of Python's level 9."""

    def __getattr__(self, n):
        import gzip
        return getattr(gzip, n)

    @staticmethod
    def compress(data, compresslevel=6, *, mtime=None):
        return gz_make(bytes(data), level=6 if compresslevel == 9 else compresslevel, mtime=mtime or 0)


_SX._gz = _GzShim()


def _gz_hdr_name(d: bytes):
    """-> (name or None, mtime, xfl, os, header length)"""
    if len(d) < 10 or d[:2] != b"\x1f\x8b":
        return None, 0, 0, 0, 0
    flg = d[3]
    mt = struct.unpack("<I", d[4:8])[0]
    i = 10
    if flg & 4 and len(d) >= i + 2:
        i += 2 + int.from_bytes(d[i:i + 2], "little")
    name = None
    if flg & 8:
        j = d.find(b"\0", i)
        if j >= 0:
            name = d[i:j].decode("latin-1")
            i = j + 1
    if flg & 16:
        j = d.find(b"\0", i)
        i = (j + 1) if j >= 0 else len(d)
    if flg & 2:
        i += 2
    return name, mt, d[8], d[9], i


def _ratio(num, den):
    return f"{(100.0 * num / den) if den else 0.0:5.1f}%"


class Command_gzip(_R8.Command_gzip):
    def run(self):
        self._delegate = False
        self._asking = False
        self._gen = self._work()
        stay = self._step()
        if self._delegate:
            return super().run()
        return stay

    def _step(self):
        try:
            next(self._gen)
            self._asking = True
            return True
        except StopIteration:
            self._asking = False
            return False

    def _answered(self, line):
        if not getattr(self, "_asking", False):
            return False
        self._answer = line
        self._asking = False
        if not self._step():
            self.exit()
        return True

    def lineReceived(self, line):
        if not self._answered(line):
            return super().lineReceived(line) if hasattr(super(), "lineReceived") else None

    def eofReceived(self):
        if not self._answered(""):
            return super().eofReceived() if hasattr(super(), "eofReceived") else None

    def _work(self):
        sh, lg, names = self._flags()
        known_long = {"stdout", "to-stdout", "decompress", "uncompress", "force", "keep", "quiet", "verbose", "fast",
                      "best", "no-name", "name"}
        if ("V" in sh or "h" in sh or "L" in sh or "l" in sh or "r" in sh or "S" in sh
                or sh - set("cdfhklLnNqrStvV123456789") or lg - known_long):
            self._delegate = True
            return
        dec = self.mode in ("d", "zc") or "d" in sh or bool(lg & {"decompress", "uncompress"})
        toout = self.mode == "zc" or "c" in sh or bool(lg & {"stdout", "to-stdout"})
        force = "f" in sh or "force" in lg
        keep = "k" in sh or "keep" in lg
        quiet = "q" in sh or "quiet" in lg
        verbose = ("v" in sh or "verbose" in lg) and not quiet
        if "t" in sh or "test" in lg:
            for nm, d in self._inputs(names):
                out, err = _R8._gz_decode(d)
                if err:
                    self._err(nm, err, quiet)
                elif verbose:
                    self.errorWrite(f"{nm}:\t OK\n")
            return
        if dec and toout and force:
            self._delegate = True
            return
        if (not names or names == ["-"]) and not dec and verbose and self.input_data is not None:
            data = bytes(self.input_data)
            out = gz_make(data, 6)
            self.writeBytes(out)
            self.errorWrite(_ratio(len(data) - (len(out) - 18), len(data)) + "\n")
            return
        if not names or names == ["-"]:
            self._delegate = True
            return
        level, noname = 6, False
        for a in self.args:
            if a == "--":
                break
            if a == "--fast":
                level = 1
            elif a == "--best":
                level = 9
            elif a == "--no-name":
                noname = True
            elif a == "--name":
                noname = False
            elif a.startswith("-") and not a.startswith("--"):
                for ch in a[1:]:
                    if ch.isdigit():
                        level = int(ch)
                    elif ch == "n":
                        noname = True
                    elif ch == "N":
                        noname = False
        prog = self.cmd_name if self.cmd_name in ("gzip", "gunzip", "zcat") else "gzip"
        prog = "gzip"
        for nm in names:
            if nm == "-":
                data = bytes(self.input_data or b"")
                if dec:
                    out, e = _R8._gz_decode(data)
                    if e:
                        self.errorWrite(f"{prog}: stdin: not in gzip format\n")
                        self.exit_code = 1
                        continue
                    self.writeBytes(out)
                else:
                    self.writeBytes(gz_make(data, level))
                continue
            p = self.ap(nm)
            src = nm
            if dec and not self.fs.exists(p) and not nm.endswith(_GZ_SUFFIXES):
                for suf in (".gz", "-gz", ".z", "-z", "_z", ".Z"):
                    if self.fs.exists(p + suf):
                        src, p = nm + suf, p + suf
                        break
                else:
                    self.errorWrite(f"{prog}: {nm}.gz: No such file or directory\n")
                    self.exit_code = 1
                    continue
            if not self.fs.exists(p):
                self.errorWrite(f"{prog}: {nm}: No such file or directory\n")
                self.exit_code = 1
                continue
            if self.fs.isdir(p):
                if not quiet:
                    self.errorWrite(f"{prog}: {src} is a directory -- ignored\n")
                self.exit_code = self.exit_code or 2
                continue
            if not _perm(self, p, "r"):
                self.errorWrite(f"{prog}: {src}: Permission denied\n")
                self.exit_code = 1
                continue
            data = self.read(p) or b""
            node = self.node(p)
            mode = node[F.A_MODE] if node else 0o100644
            if dec:
                if not src.endswith(_GZ_SUFFIXES) and not toout:
                    if not quiet:
                        self.errorWrite(f"{prog}: {src}: unknown suffix -- ignored\n")
                    self.exit_code = self.exit_code or 2
                    continue
                out, e = _R8._gz_decode(data)
                if e:
                    self._err(src, e, quiet)
                    continue
                hname, hmt, _x, _o, hl = _gz_hdr_name(data)
                ratio = _ratio(len(out) - (len(data) - (hl + 8)), len(out))
                if toout:
                    self.writeBytes(out)
                    if verbose:
                        self.errorWrite(f"{src}:\t{ratio} -- replaced with stdout\n")
                    continue
                if src.endswith((".tgz", ".taz")):
                    dst = src[:-4] + ".tar"
                else:
                    dst = next(src[: -len(s)] for s in _GZ_SUFFIXES if src.endswith(s))
                mt = hmt
            else:
                if src.endswith(_GZ_SUFFIXES) and not force:
                    if verbose or not quiet:
                        suf = next(s for s in _GZ_SUFFIXES if src.endswith(s))
                        self.errorWrite(f"{prog}: {src} already has {suf} suffix -- unchanged\n")
                    continue
                mt = _mtime(self, p, node) if node else int(time.time())
                out = gz_make(data, level, 0 if noname else mt, None if noname else posixpath.basename(src))
                hl = 10 + (0 if noname else len(posixpath.basename(src).encode("utf-8", "surrogateescape")) + 1)
                ratio = _ratio(len(data) - (len(out) - (hl + 8)), len(data))
                if toout:
                    self.writeBytes(out)
                    if verbose:
                        self.errorWrite(f"{src}:\t{ratio} -- replaced with stdout\n")
                    continue
                dst = src + ".gz"
            dp = self.ap(dst)
            if self.fs.exists(dp) and not force:
                if self.input_data is None and self.has_pty:
                    # gzip asks when stdin is a terminal
                    self.errorWrite(f"{prog}: {dst} already exists; do you wish to overwrite (y or n)? ")
                    self._answer = ""
                    yield "ask"
                    if self._answer.strip()[:1] not in ("y", "Y"):
                        self.errorWrite("\tnot overwritten\n")
                        self.exit_code = 2
                        continue
                else:
                    self.errorWrite(f"{prog}: {dst} already exists;\tnot overwritten\n")
                    self.exit_code = 2
                    continue
            if not _perm(self, dp, "c"):
                self.errorWrite(f"{prog}: {dst}: Permission denied\n")
                self.exit_code = 1
                continue
            if self.fs.exists(dp):
                try:
                    self.fs.remove(dp)
                except Exception:
                    pass
            self.put_file(dp, out, mode)
            try:
                from cowrie.commands import r14_times as _T
                nd = self.node(dp)
                if nd is not None and (mt or not dec):
                    _T.set_times(_real_fs(self), dp, nd, m=(int(mt), 0), a=(int(mt), 0))
            except Exception:
                pass
            if not keep:
                try:
                    self.fs.remove(p)
                except Exception:
                    pass
            if verbose:
                self.errorWrite(f"{src}:\t{ratio} -- {'created' if keep else 'replaced with'} {dst}\n")


class Command_gunzip(Command_gzip):
    cmd_name = "gunzip"
    mode = "d"


class Command_zcat(Command_gzip):
    cmd_name = "zcat"
    mode = "zc"


_reg(Command_gzip, "gzip")
_reg(Command_gunzip, "gunzip")
_reg(Command_zcat, "zcat")


# ============================================================================================== file + dd
_o_kind = _SX.Command_file.kind
_o_content = _SX.Command_file.content


def _kind(self, path, follow):
    r = _o_kind(self, path, follow)
    if r and r[0] == "sticky directory":
        return "sticky, directory", r[1]
    return r


def _content(self, path, data, mode):
    if data[:3] == b"\x1f\x8b\x08" and len(data) >= 18:
        name, mt, xfl, osb, _hl = _gz_hdr_name(data)
        if osb == 3:
            d = "gzip compressed data"
            if name is not None:
                d += f', was "{name}"'
            if mt:
                d += ", last modified: " + time.strftime("%a %b %e %H:%M:%S %Y", time.gmtime(mt))
            if xfl == 2:
                d += ", max compression"
            elif xfl == 4:
                d += ", max speed"
            d += f", from Unix, original size modulo 2^32 {struct.unpack('<I', data[-4:])[0]}"
            return d, "application/gzip; charset=binary"
    return _o_content(self, path, data, mode)


_SX.Command_file.kind = _kind
_SX.Command_file.content = _content

try:
    from cowrie.commands import devices as _DV

    _o_dd_stats = _DV.dd_stats

    def dd_stats(nin_full, nin_part, nout_full, nout_part, nbytes, secs, status=""):
        s = _o_dd_stats(nin_full, nin_part, nout_full, nout_part, nbytes, secs, status)
        m = re.search(r", ([\d.]+) B/s\n$", s)
        if m:
            rate = float(m.group(1))
            s = s[: m.start()] + f", {rate / 1000:.1f} kB/s\n"
        return s

    _DV.dd_stats = dd_stats
except Exception:
    pass


# ============================================================================================== awk (mawk)
try:
    from cowrie.commands import mawk as _MK

    _MAX_INT = 2147483647.0

    def fmt_num(d, fmt):
        if d != d:
            return "-nan" if math.copysign(1.0, d) < 0 else "nan"
        if d in (math.inf, -math.inf):
            return "inf" if d > 0 else "-inf"
        if d == int(d) and -_MAX_INT <= d <= _MAX_INT:
            return "%d" % int(d)
        try:
            return _MK.c_format(fmt, [d])
        except Exception:
            return "%.6g" % d

    _MK.fmt_num = fmt_num

    _HEXSTR = re.compile(r"^[ \t\n\r\f\v]*([-+]?)0[xX]([0-9a-fA-F]*\.?[0-9a-fA-F]*(?:[pP][-+]?\d+)?)")
    _SPECIAL = re.compile(r"^[ \t\n\r\f\v]*([-+]?)(inf(?:inity)?|nan)", re.I)
    _o_to_num = _MK.to_num

    def to_num(v):
        if isinstance(v, str) and not isinstance(v, _MK.StrNum):
            m = _HEXSTR.match(v)
            if m and m.group(2) and m.group(2) not in (".",):
                try:
                    x = float.fromhex(m.group(2)) if ("p" in m.group(2).lower() or "." in m.group(2)) \
                        else float(int(m.group(2), 16))
                    return -x if m.group(1) == "-" else x
                except (ValueError, OverflowError):
                    pass
            m = _SPECIAL.match(v)
            if m:
                x = math.inf if m.group(2).lower().startswith("inf") else math.nan
                return -x if m.group(1) == "-" else x
        return _o_to_num(v)

    _MK.to_num = to_num

    _o_mk_strnum = _MK.mk_strnum
    _HEXFULL = re.compile(r"^[ \t\n]*[-+]?0[xX][0-9a-fA-F]+[ \t\n]*$")

    def mk_strnum(s):
        if isinstance(s, str) and _HEXFULL.match(s):
            v = _MK.StrNum(s)
            t = s.strip()
            neg = t.startswith("-")
            v.num = float(int(t.lstrip("+-")[2:], 16)) * (-1 if neg else 1)
            return v
        return _o_mk_strnum(s)

    _MK.mk_strnum = mk_strnum

    _MK.BUILTINS.update({"systime", "strftime", "mktime"})
    _o_builtin = _MK.Interp.builtin

    def builtin(self, name, args):
        n = len(args)
        if name == "substr":
            if n not in (2, 3):
                raise _MK.AwkFatal("mawk: wrong number of arguments in call to substr")
            s = self.to_str(self.eval(args[0]))
            b = _MK.to_num(self.eval(args[1]))
            ln = len(s)
            if b != b:
                return ""
            if n == 3:
                c = _MK.to_num(self.eval(args[2]))
                if c != c:
                    return ""
            else:
                c = math.inf
            bi = math.trunc(b) if abs(b) < 1e15 else (int(math.copysign(1e15, b)))
            if c == math.inf:
                ci = ln + 1 + abs(bi)
            elif c == -math.inf:
                return ""
            else:
                ci = math.trunc(c) if abs(c) < 1e15 else int(math.copysign(1e15, c))
            if bi < 1:
                ci -= bi
                bi = 1
            if ci <= 0 or bi > ln:
                return ""
            return s[bi - 1: bi - 1 + ci]
        if name == "systime":
            if n:
                raise _MK.AwkFatal("mawk: wrong number of arguments in call to systime")
            return float(int(time.time()))
        if name == "strftime":
            ev_ = self.eval
            fmt = self.to_str(ev_(args[0])) if n >= 1 else "%c"
            t = _MK.to_num(ev_(args[1])) if n >= 2 else time.time()
            utc = n >= 3 and self.to_bool(ev_(args[2]))
            try:
                tt = time.gmtime(t) if utc else time.localtime(t)
                if fmt == "%c":
                    return time.strftime("%a %b %e %H:%M:%S %Y", tt)
                return time.strftime(fmt, tt)
            except Exception:
                return ""
        if name == "mktime":
            spec = self.to_str(self.eval(args[0])) if n else ""
            parts = spec.split()
            try:
                y, mo, d, h, mi, se = (int(x) for x in parts[:6])
                import calendar
                return float(calendar.timegm((y, mo, d, h, mi, se, 0, 0, 0)))
            except Exception:
                return -1.0
        return _o_builtin(self, name, args)

    _MK.Interp.builtin = builtin

    _o_interp_init = _MK.Interp.__init__

    def _interp_init(self, *a, **kw):
        _o_interp_init(self, *a, **kw)
        # mawk seeds itself from the clock at startup: the first srand() returns that seed
        self.seed = float(int(time.time()))
        self.rng.seed(self.seed)

    _MK.Interp.__init__ = _interp_init

    # undefined user functions: a parse-time error, like mawk ("line N" = the line after the end)
    _o_program = _MK.Parser.program

    def _walk_calls(node, out):
        if isinstance(node, tuple):
            if len(node) >= 2 and node[0] == "call" and isinstance(node[1], str):
                out.append(node[1])
            for x in node:
                _walk_calls(x, out)
        elif isinstance(node, list):
            for x in node:
                _walk_calls(x, out)

    def program(self):
        try:
            r = _o_program(self)
        except _MK.AwkSyntax as e:
            msg = str(e)
            m = re.match(r"line (\d+): missing \} near end of file", msg)
            if m:
                raise _MK.AwkSyntax(f"line {int(m.group(1)) + 1}: missing }} near end of file")
            raise
        calls = []
        for attr in ("begin", "end", "rules", "items", "main"):
            _walk_calls(getattr(self, attr, None), calls)
        for fn in self.funcs.values():
            _walk_calls(fn, calls)
        for c in calls:
            if c not in self.funcs:
                last = 1
                try:
                    last = max(getattr(t, "line", 1) for t in self.toks)
                except Exception:
                    pass
                raise _MK.AwkSyntax(f"line {last + 1}: function {c} never defined")
        return r

    _MK.Parser.program = program

    _o_awk_start = _MK.Command_awk._start
    _o_awk_errorWrite = _MK.Command_awk.errorWrite

    def _awk_prog(self):
        try:
            p = posixpath.basename(getattr(self.pp, "argv0", "") or "")
        except Exception:
            p = ""
        return p if p in ("awk", "mawk", "nawk") else "awk"

    def _awk_errorWrite(self, data):
        prog = _awk_prog(self)
        if prog != "mawk" and isinstance(data, str):
            data = re.sub(r"(?m)^mawk: ", prog + ": ", data)
        return _o_awk_errorWrite(self, data)

    def _awk_start(self):
        for a in self.args:
            if a == "--" or not a.startswith("-") or a == "-":
                break
            if a in ("--version", "--help", "--usage"):
                return self.fail(f"mawk: not an option: {a}")
            if a in ("-f", "-v", "-F", "-W"):
                break
        return _o_awk_start(self)

    _MK.Command_awk.errorWrite = _awk_errorWrite
    _MK.Command_awk._start = _awk_start
except Exception:
    pass


# ============================================================================================== small coreutils / bash
# bash `help` with topics: texts of bash 5.2.15's builtin table (help -s/-d/-m, exact-then-prefix/glob matching)
_HELP_BLOB = (
    "c-qx{3tJ<{mFQn7vl9zq2@m7Ve*1~oHy9WX8wLn4wsR3{8mT2ZNZp$577WQGzx|$P)u~ns7-zEg-bsvF>Z()kQ|EpDwpNs*v|Q`Ei?!dZb=}(f"
    "y4&2`bQ>G^WfTAO@y`YQxuAEKm-r=_W=Vw)*Ax1i<s<qm)8v*O7TL7Ua(o;n(<!t;PgP2vRCZX*W=XD(^GTZP<20>PeJ<uTKjr{#AwSQ{Vu(+p"
    "bT~~)`f-$%6@OO6JwZx`HwAs>$@P@Vq<6`bK0l;G{>*CroEIfMjgu*NaZClqG`Mk5%7<HDr>8|eth0hznWQyzk($0qsvG)Dr*rzus=6p2@G%?X"
    "-@g>sRPZ*NQa@mv^id4CU(;ezEa<0MG9PE$X_x_;qj{O-HG!EgsvG|4o<3mC{by2^$%B3=@~J%6i;{X<rPFj+^AmsEWMg@dnXZaOIi!}WMKw=("
    "f$FrPmvuHv^^=BDm&u$zd2Q;4x&M?V7Sn9T^SqcP7442i?)T3k*J7~1Gz)i0nc<4j>-&VO-rvY{{Ear@-`6g=&#-KL_cz$QeVX21pvOaZ@#ST_"
    "nfvqwmbpx;3Kq_9aCoulaHjKQmb#0ioGfN(URRgA_4|JR!_$R>*K`8n)6l0c2Dm*TeR*&fz4@iPz-BJKg>AS<FP(=4XQ+>V-Gv_lyu0)VtIwYR"
    "V>++yPR@S(89?=B?lygZje^f(KM4Hx-s#iAKb2UzO5fx22YK#SuvMo$If(E^e#X5s&GNLT8{NUy_dja!aNhg!0OPx~hrjP1-32%0zrs|~7%vTm"
    "=<Acaz}dX?D5KAx?x*9^J%_bVcFxcDPmkQiM<<V$0BpnU9>0CNbF_Enwzu&ImsZJ85Dvn?89e-W(K~_9^b%*{5BL{Q$E8I`egBB7_T$~9^Ix^w"
    "7HReUBNR`rhof{n`O9s!xWfht2geF#5TAEkGSufE++<o@&yyOz{N(Nd4^IJI;J4RKryalTy0ARGpK+P%w3K=$4))wQ`+(19u3C)w8G&6!xU?Uh"
    "Tlxr74S)Cc5B_g;m=2$vRzyX8|A@W%_?7J#_q9<?E{J}3*8M0KMqi)Y#nH~&eY31(3VR@>A@I@Hi>2=$ao%>uuP52TG%xGLhnB;9iN{2X_vTU~"
    "i^}`{(tXwEPbfK@&T%ciI>O-{U7DM$uTSve2Hz&QTzHiTo^T)CJR5nybnW%|6H4bP3^dxeav%2f2|*&<Q9iGha7ol>x<C8;*?@^RYM(!8G}KW="
    "KKA$!e&wSd&AS1W)eI`Dbphpq?&}lwGGDa<QlvKz7kWRw+3_oOGj$$i!Xm-P7#0IJ>NLR*fCa^RuspDRzb(^w7|Nwk2MEca?Mo#W`b;k1Hggw%"
    "u@G~eF~WD-Zd7<og<ta2kQaS@!f|YE<KI{G_ZzshR#jDcq#vGX?%m%EN_2n65z)`<8;v)XlIi<LJaJVGbjQT``_ZoxQ9FJ9#0exMGIualH#(`K"
    "y19dhH0tvw7MS6VgDQX`!VXZnsqY_gOA$a<jK@GPAXr)-ecwy+@*dYuH?Dm*ukhxk-fI&;kM;4dnauhI5P0|sH~RFk_jJEtA-I>!uW)uerN<;m"
    "MZ0TWR`IE&F4Akbj_m<q1VkiapFaUW<*IB#RX@63j$iV{44>uaOF{u3oka@(pKA92fEH7#vriv>TKv>ADcY9@ccCb^dC&~C+SeyNtV+A~{Ufd1"
    "2<CH!i<rZ3f!M>xW9Vcy$q1)c;pdu3m+?sM6Cet%li@9X8@l(4B(E1ULTW(kUV0k2&!5-=VN#qP#-u_z_w@;i+_^i%qj1z_N!=v;n85DKLktl9"
    "D7}E>cb`6xt~j~$w0NIC5yQ~31199Y#uJgbI{i@dl;p#kgv%b8XE;tJ+<`nP4vB7<XEQm`*$U);-+cL(&%I|f`r(<czEud?mtqtx+(}=bbRP+?"
    "($}XpY`T5fjuER=D%M2rq~n|0Sw629cOSmr-G6g(ZYiCfqN^VMX<U}fANA$IckM<f6nemgdS5LF<|Un(XkCP%>g&@=ena`KzJJ7f?$YyLef~7m"
    "F|lKP{$vhgp3PIF(gTy$Z*psW{v>V!x{IB-B#e?wW8Q;!x_*PV>+>g0>v&$DT*}Q5jaZq#zJFY%o|ZTv*ce*)DcVUm%Dz4!HTj0A+U#};3;iCh"
    "aaik<Q(R~&avAu~zB~v^);ohgvtpE9TF$iZADKLA86|VBeR-gzLd0?@_@Yr3ncKcRL>tzB>Aed3H}JrH^TqYt5kQ6O47SEBO>(%I;gTM^s(`kL"
    "!*a{qbDuwzW`fBj)OTTMM&_>j^6+%`lnL+SV?;;%oi2ua;<@sRwbQhMO^#O+@@{}}(@6=~W<-|={<r^rk-<hly09+ro^}6q{QWOyC;Pk36O8iW"
    "YCP%aZMo^3fKKT20Ld~>N4Sp=VR0MSDwOl^h6!Aru*b9UgG)1jSh|FIhO3283jf1mcAb_`_jNIy7WYU4c_{Z#6N+7Z*>Uq}GK2-ezVQHQ|HHS?"
    "hpvN71f+zP;r6p(LS)(v+!NO+kQUWqKA&bVfCSf<BnW2kSJ#tHm@p)b&+4RJR3x4_CA`VKsOV?h6!@*A3F2uWk%^UwT&(Tm`AdK)giTZ5%+fj="
    "8bO9{?;IfQ|9o<~e|C0oeB`pqrBV@kI~)Qlh|?oWR4#C*A`KgWD)X?QF~g+BOMZp4$Y3orF<5(guv<8%rdQgf3L(DScBPbi=?Yxu`>aZN3O0G@"
    "z^N=?<g%Hd$8giaq7uCV`xJ*VT$CktkxrKH&?#Q+cmmT_5U&po_vxl;1>zh`CUapxSVL!_)Qgjy^EVEe#zh4)3f&*0v<E9QdxTUh^0Y~YC*HR}"
    "JvtaeUmo1f=@0MT?jN0>5ggr1T?Fy~`)h~@0s+p8D#JAZ;%=Ulu<3#FW>kUXZRmTYqZ|E-U5D(Gr)d=qj#S}qyK$0D@l+rn-zuEWyr`kOL?ZBN"
    "^=Y+^7J%CH+-rx93YU(@FhAQo(bC|kfN2FdH!xQ#JHIo%Pac4(UJQq6I;yy>i}+B$l#g_>T2BSc68t}L)k9w74>Q{I*pmU>(}Oi9;;t?{)L~})"
    "xt=XpstN;6+%$uwfR?T<J6+rZK$i}0s8Ru>0IvJhMMwH+WRG?yhwe6~O4lkeEA<jl<rdI}NNFJaf;Vh9sJfm8vT)-n>I~-(54HcjqFqSh8{E+X"
    "rotN$DDYWAJ0CYYjsAgAJI+}rOc~vA32t5lbPY7k2&xdGfzo4-m0@<u1da%=EB@!)x<w2dgW7IYA~~>2p$J#{!u&F*2lY9SJq;WKt4(r*ZRY#D"
    "Ou<p1E%)V@^zbTFzJ`4$FL6NhmL>;@s#Rb<er$q~yNX{IrNDviw1L6@e!}BS)B5eV9cudO3wZF8<<U)7&TnZ^cs9AIVT$xF(^}Xdp(wnfoU-i*"
    "T%T#vA|xmYm5{v>3}QO;kIoXr$9myx7l?VUxE<{X5EP4PQm(qWU{SD(FsWhmK-VCq(K|!ub1XBQRV<twW_&}jNDxLigKfx%#JAO{cuTEBHErjt"
    "WfStzR_gO&Z4Zc9XbeS)Sp{UqgQIt8<s145HU;wCo{Q+ZD=O1*#OLyUM=33~B(?QgD$_-!dNEuksY*=Nw?FP2zT59$M*&^rz(~RwUexnN?b|-q"
    "I~5Nq!^T+~QKv_Q3DX4d7vc5$8$bh&fMTIZc9-%J?ZEzpivTC3ngbz)o#SG|WKjuSl>?JZ@@Cu^hz)Mi;Vrk}^(?Sl*HxX>3qo7>y4QTaV7Xu%"
    "<}y1b){hs+0mCt<Y099+)DObUSmNhPL<XxCn_E=c15c-0<UkPNKGmDmQ+hZ{Kykw~<%RV12L3~GkaryQgEt20h%VON7I!I&jpURBI@6Es1Zh$w"
    "H=+9@*c(7_LW6*6X;nNWE1RK}SbbnApOU9_QsOO6v@cM;fbW6y2!QCyMe%+Gt;umlil;*_L|Ll$iI7A@F*5>qlFFc)8m3WZ6RRRgR2EZho2A*r"
    "0Kk?^%Mu=nA+#m8yQtDG*3N+1JQZygYQh}8Ayx|UglC|9m%c}8ETNKB`hJn-IJ>Z50f^O;C4iiUWzofF<O>s}8L6Z~XF?GAo%dJ@5vT&7ChFt^"
    "?OIDEGcrzU*fq%5z{>sO>&+~OLs<@)z(8^W56C>JJd(x>bDDbKG^Oe0WV1_ycAdf6V6fZ!fPcyX%ubp1koM{UrCIlo7VfM%GBYRoN2mYZ!6E<S"
    "{-59OoM79y&{9C@qS2x>bVXJ%q?Uhy!`p#XpVxHo1X#`-FkD|LOmx*<34~tv6oGZ+J5aodJ`d~ZhpxNJ@W0*+PS$E*P(V7xlnH##fbB0CBRUka"
    "Hvb(W;^p4Lcy)_ZTH&O<LL|TE9jV(>YtA398CPQLMHrrT4|2fQ>B?~;n&Z7gTT7cfYj4sXiHhN8`CW0F@)_Wsz{+PO-*~d(z3Q`qYx&nY=v9OJ"
    "vAs8XRLx36gSh*|YAu~w+5gp@eee82li<?1KP^(=50h&o1^6~WHNMUq-Jl7|0JNGyS}Z|&mlIOJJCHyyG(2k8gmdJ|X$Mz2u`2L`I8E_P@dd-X"
    "kuU+Eh_n4aX|=Hn@=&b?cTR+sBfeTIesHZ;41;<XNe6fKX8-W8C$cG_96T$E1OkFVG9UlPT_Tj51C=M&5j67ib2chZ4qc4UD_n3uz{M~l`G^V!"
    "KEqaRyB=x5f~Z4jjU1jz;QA+d_E)?T`HE56YxNZ=<{TH?4)m()NF+$N8OtuGMKQ19{v_`8@oCrn^ahp)3%)x#KRBd<OeGNGBw{b5_1ReD2qt?t"
    "E%1h7b<z@CGtP6Ox#2hAUo$h>Bc%W)02h`ICz8epD+IhSto@b@&)cO0u9>B#^2WB$uX!7N|L)-M{NP9ge@bqn(50f^@aPG<gS*^Vw!x@w7jwGp"
    "Sy}+gI$lhfM13e0P`$drE|zJA1{y>GByq2ZuB`m8dhqzt&r=o|sW6I8n^@Uk*M!20PU}<B96Ql)bwzVPJAqhDBopK5;Ts)SqA>!VesAV;A+4!!"
    "0o7oxK^p==4+LqAG!xcaVtSBq>iV5OSbIU_)eFTXgEg3QEE^Z3L$75`6Q<raktQ$)z?#6}V{#u)kDN@A(Xn2!xC82%r7FW)WM+nG#Ct}3o<n>#"
    "BoXCJaSwM|{y<{`{6<#=tm32~S{&LzIXO-U*{{f)6nV;`uDY0WC6Y+c!^<aE)}I$on|sQc_73jc<{nd7gRtFjrvRHW(&Z$}iWX7obwW~~d`T?e"
    "`*=ngJ-|iN2fuT@9)YVb<^^l|f>1$hy@C++>SM>tBw+Tc6lIzKYPNt~2d7CpP<<{Tri`5Vh+RN4lhjNnFsZlLPcOCg&6=XRm_f7)J>NSx6^;Oy"
    "z65%YzmR;#ZX($ZZ;pYFjI}+Rh-RhAV68WRVld7O^}6|8N{kz{^5Xb#@8qYw#ts#7Wp|In(9CqogrrFc1OS?J1RB0YB8{+k1UqQ#l_$8erX*8B"
    "fQh6H5>d-q5mTA~uqiC}dVfRY0yzqNV+cAOBt{elV`(z^!oiuiPA3^3cv06>Q?yiB|9Yb<wjA6UIRg<BdN6K`RSJ!TMHcBiuYp{ySHls`<1a9w"
    "741r3{<<nbBk={wiYwN~Fg*gDil{~IJdpwZ_Z!0ev;_!SR*SsJZ+u)Coc$Gi+Toyv62P)n53}oHnhhObzuQW>z;e`dgq&YhOz%Q5rH{BYEFMm3"
    "GRFHAZRk+=g>t?e8LT1mI9HpS9p!EYHBw=ua=3Y@GPEWM(^=K!Vh9H>^|z;&=W4TYZ<o90qJA;H)Vj~;UplBoB?pXHAdiCLMAuk%n4E2G!W;vy"
    "wD1zbkxDDzrk_4^`98&wYVCv=|G%bXAxKAh^@l-?GPj4SPG`aZVUN(9EvvgKT~RF+?Q6KFQj~0Y&~;sAKo}tFfjg&FgG3Yof(WH8PEZ__(JtYo"
    "X-vGziLQEw9e1DNfmZsCHX=?n34wVj_?VZ-5NP|^3=RU)$Z!R~!0xgFaIadAvF;#;!4i>6muunAu%IG3;WVCN9G!sGH(=Isu!n@3Wyzty3qX-_"
    "exr5tTm$SFIeXh-9UDr<U`rhCN0i1OjpuI_Biprv2D5T{n+6@u0*0Ur4Xr)UpJ%i|O4;qr+ncG+u4#x+$WmK`%yj*<jSA4wZbb7aPic7?fB~Ry"
    "nV?NV)6_wau4zr-7*ut&QUr_45aNu)??1+Kh~EfPvp@iNm<8M%Kr|X%DN<3auTZv1E_4=N193CW>MUm6Mc@mqRl_oyt6)lJ7}hF7t%6z}pm9pa"
    "lH@8mP&hNB*x<6gMqzgYC`nxf@>9FCL48Xtp}VswV$EQf7~M>M>xo_Z#oC^1uXzC*<eIl0nt_v;Xi4+OcrdKcLC&~E?h3wbkQW!mVu@OWW>Ld}"
    "Ahktfhfc8Niqpp6S|A$FOFttd%xWG$W0M3CInn=II@Pv5U33gvTIkpo#J`d?Hn#K^YiD9Yf@FMP2T840h{BQz6V_ANukYt;s~qWidz2@E@!aKV"
    "w^p%@h}HJf2@?)fW;`}GVYswoStFmg`{aR67Hcm6(-UPilg3xcAy(;6p3#F<>J*eA4eFAGM#)M5v2F>EMHkOQUg!;oKUWPih=k1t+Iu98@4@8>"
    "<sa0Tz@HP6=%{Fw=}yH^*cXcpv3(_JkiFA}Y~!NVkyiJg(<-dRU@e`^>xaQwV6%EXZPGwTh6f5V|CPAwX_DVMwFrdv4xZT_UC}upO*o<Ji)xWf"
    "xsGWPd$B>JZKQQJok5CM`@=dRKaa3Hi5xi*QIIR5HUTS_mdIiD02I=kvgfHHsx)y^Uc*iy&d2k6wv=CeCBl1qdf@BiHbvSb9i}5v=K!D*)`DpO"
    "(%EB?<q`+~bI67*Oi|-ELhN8@1v9}-j4g%Zwe_>I>g2eVBcqdMzz8WkMVkyf;+`p1ymWkWesFxmfJo5TWmMAwtF=o?*eT7u>cqBUp+W5}dIvSC"
    "_?B9e{>5!d)jizP!lm23u{n<%_i*?OZ~?IYD1gS<U9NtxqPiVK9vw=1?%omgclA}#A%+J9=*aH$;5+ZiVmxjTdEAJf$sN6TycNy9UzIW)r)9+i"
    "xDFtwt{=hFYTtB|+@+qzr|pw^G-zykuJoq!WR~Aqv_Y5eJ9Q9K%_m71MWWz|lCW(9dD5Ut0=pM49m?aib}vZD;?)zVWbl{*6*vl9(C0)Hv=nOF"
    "=4bVh*^kTzjC-87$bE)*pGz7$3^G!)wqag|zgh<%5|ySFpfs?LkdyV0e64?(Cct|HUaaj>QJP3$Rz<<(l}%P3pk#MaJ><iivdC#icMZD}8_dwg"
    "(%+c*!e6~%ouY$02Zl67y>f!4RoOgc-ewwD39{O%&`_U=2ja&@8Ok<ZQZrj*=99CpNsu5}W7M#RgH5aD_|-&Zu(o@Aa(cWwSbKCG#GO)yq0)G~"
    "(_$v(B~N>Bt7Iz--$&7q5)I--629p@@u>`k@K_LU7$#Lsl?Y*&i%1+Q>HZ`-#E40PhL+5vrY$BQ4RUvkbShe_4Qruj?EQ=jx2(md<Cs~3^R<Dp"
    "x-NOjtk0(~k)*a@!*nP5B@&edw-RQ<N9pxqGJ#dzkd`JuukkiVC*H)2kSh?4-@?#s2eF1W2HOw#+)<z=fr22|tUh4BF$E9wMGp0|dgYueSe*H="
    "9a@A339{H;PE^6pO9Sum)XI7mTyK1{rgDvusgAFz3!MyVGR3`3Wk<n@gEKVZGgi5E7`;g7(vi;gPP3A#gK@(?RxxW<Bot3qBQk80wCsdFs@)0I"
    "5ix(PE(mlLlt3vjkQ3-ekBkA~k(tQX01VJfzFlI^;L2A+r`oCs7&pQV>jlw)cZ)l3BT&HmdiCH)Z?-(N#WROSyu#|CeP}iu!hKlUsX;n5DJNE("
    "`!0IS@MAbhx@l#tLSY`N^|1&h*6UT8Dt(N85Z=9IBN)&IgGRp$S-1;SJ+K*ZVc|#zeespx-ww@2CDTDimgKp91XuK1#{@+X?bKCo(oy<E1&?%v"
    "XK1zv!_12E^Rq~P*sKZH^=)CC#H&6CzO2q68Qz8~#b6AzkPU=lna)zgve3Q)$mnv}3*X3aHuDBaC`JJqs|XOoY?2$PU)XKZ`=d5_k_PeiVh&}?"
    "VllaCg;2}`fK|8B5U~6-O`3W-)=k5S9i>PoBAO;?DH8;2a!>_qBBs$S&H;*Wl=e7i15ziz2N2GL+Gb*4zNUoT6q~~|z!*z+gKj6jCrw#VTQ_OQ"
    "MUHf34L{<+Ho}X$Us2U*@2z}>u$TJ6C~-t!+8H9}zB(GzvS}>IT9aZ0NoTZfLfI&-UOM(P9<HRnsc$fj!!>P7xq4ZoKJtn%VL-ZUaEnl_;s{j@"
    "o59ba_bHu<?CJk?z5165Mtn>RWMXFC7MjMm%3BMIRo?D7b}RIg!zQLkg^*bSffWl93CV=wJgHw9`({UW>bRZQ%-Jp5IIlXdNsx8|9JbXS`#uUM"
    "qf;VvZt$KiZ{y)q1@o$B2S2=dcj9Xrze%#R9$WbxcOK<i8BR|km6rsuM1GbF*0X5<tAA>pVM)yx#Tno-L@v2l`w4E!)X2hR5UYF<EG|crtZvh|"
    "K#ZW-#Q>e_VUd}H_WExsNY+c~Jz|Znid$AXK*VdAd&HT{$#Xk#0x2k*CEN;<2PGh-I^v^)Lla&Htmg#AFPVF#)jmM@0DEDW;T5H~Zwt6q0Hl<~"
    "8SaD{)vA_zTyYd8O9wg_z^+ZENRX{x!w%ZepRWfsRmVBj-{3;>-5f7Ua$(|W)Dk!=)Kq9mU+u4cH71jWnH#5iE(QZw0GM!dSquiSiHAULXUQaW"
    "Ap{z}f&G62H`iZLBR<8muP@+&L1L5470l1@ulAFpKfcU!Xq3*n-%{-9vU9e3Z~z#1M0DEG(UDs(hS1UmU=;ioY_PE>FL8f=<ER9n;7O*p@nG=b"
    "%^PkZMcm!Hh7;Fp%iDsydE?e^(hmvHc-f5Gdh^Ch>sgOmutQOOUpOe*Xl(K3jW+i#&#3n+8^c1TF?oRiHnmCo;!L|_Nq{tgZ+KH%e)mTHxnJM7"
    "ZI=4sJkYokG?mR>d<sHy_k^C7FDD;Z>0)i4k2>-F87sP08Jgxnq9H{qZ@|fQyd?nApIAa@I8@akDapo&skbs9eZ0zKn7h46swO{OwV9dfea}K!"
    "<Q=9{Z<O)KJ*GNvC8c$k4rvP_7j9BM{v}%+;`K%5*5tEekf_X7q!aKCa2~!C8~KLXXv?L}JfeB5v?ASiYUNIZ?g@~IAKVp5E`ceEnzV8RaYv%n"
    "89hLCw3R6mRInSl(P5GJUh@En2B~1PBi(cT7mReGw(e4GgdVJ-7S*Z<S>3UE<EC}2r`N(fhS?7Ge}z*cE%CnfzD4YlZaCsV@R;o){6Lo?cepFL"
    ";CgU#BD7CES=!AO1LBngp@bweMm9l%9(H(>aoS~vVm9E;ayBgzB7uBRyMAI&N<FQ;0^HLg2)E00;V3e`<_g9P{Amo+5SAMAAf2Hs{E8E_KmzwN"
    "#9c#bc<#Oa#28hXN0wYPr=TIwMsYksU|kH7;xUk*IGUHmq)cXPr|F{(m=FUI-6r5!F59qK3AzBKuWcMY*1)oZ|KkA}n&^m*E}Z8?_mm(%WK)d&"
    "zUf|Ipc}@>V(||<4;6TDfbO!gu)-x^n0ev>?IOh`9eunhV`Azx0N#pFwW?jmR)R#W30K04g4+d-HlG@m9mTe&2n3CV)DZPkk7Ap35sPAM$i9~2"
    "$ie%>f5i7IYQAc2QX7=u$asttv#j=p1Lll~F*>n4PaA9d*nzBakm!IxHiw$NM(CWNP6t-2GB}i?nk?!9jpv36N-%=i8x)dfam^k=HA_If?~%F9"
    "VW8eA+Ssa)fJ@$pBLFvLE$G`c662K2)nXZb6)x8@IAlrR;V{pE-hJRpC=!v!lJ&&+kx!*|I%;TSq9zGH7`IlEs`fg8$nhKj@7Z9q`&mQ@-qA^K"
    "mB@EN!$Nvb6!Mq~)}DgJp9&vBQA`BlFp@h`9Ll!vFhsmcWI~)$-^6%mT^V?`0mvw09b%dGJ^|qCgVVEfs&}{p4?+R6>PVHa52|-B(dvLyz+6pA"
    "OH?Jk4w;O^m{WXwX9e^Rr3ZO9cflT4t_`NH7{scLn>wO&fK%ikZ`=?LyP(Ys6M}Saut<KryT5mEE;ju5czoLRa!35_F7qzAXuS^ooRUX_A!ZP~"
    "SOM_KKvZMZYa#}lvN4+#iXh388ha%#Ps1kGfdx&eK{8OHaH1QQHj^M$QB+Zmi{~SYc7!nP8YIkN@_HVJuo*s~Q5*N*_;Byrqy3+jgKw};g}9z^"
    "paGs*T`BfWE5Gef*E(G<QUbz`)FY)E4oM$SE@THpD7UfnS5TNuDztjXY+!$9SrE@Y^oXwgb<xDC#vnTzw^NMcIFN#(@0Pe^Q5=Ov7=>m8g-{)>"
    "R>=#9FF@<R#lgrvEo_4E`}vfx31>^xB#|kjI0ReMsJMN?igHE7EVZLzWeKxa5l$nO5ftl?Nr$c$(d8OQA@r~vAURRW)svxH1kd1=4FkE|X`9HL"
    "3Jum?{9&-xkwYZ@Hx$-Q+7b<jQ-IwNrz4fi9nOK2>Z;xy7s@-VQ80qf94^bxJqHE8SlbEeL;N+ik!c2s7}V<&18GYl-4AMx?8m>pl2F2mHgzES"
    "olAY=>uT6P1lT12U5#e+4O?=yg^!b!Lb~2WjN*0hq+M3C-jLl@GF;<0lH1m2p3o2~*@xJP>7~FVs$o#W$lX{6Iro#*mPo`6>*GOJ6I;<4_YEI~"
    "2MyM|HBP5eXIKSnXcuh28)e33;u7ye5t;TAdh=onPRENpn78T64twf~R~_>EuiqW*HY}b#iD_4DKTmUrC4I4WlHiTmh;kBW>>ni7v=TpnTzSHY"
    "ARGZ^qJ1zYC@aI)CDoEG?D5I@+4<?g(GTkRR2d6D$7aQqH*;5C`EA03@>)2JNJ+r1id_qf0}QbN7r<j}e;8|5LTsXy$xX4C;&o|M6hy`0IY191"
    "lq`}AeKWGdqyVq%(W!gEX^`%F4DuYfe=^h4j^%oH#2k)$flJ?2Thi>WKEyYlKs7UDbN&eFkpYYzG-}H-xfp%MdwgZN6_(hrreujrQUQM8aY<iz"
    "61NyT)4&aX%ORiS8{5U1NzrqYc$41}W9XE`pTz5-v*!bNCT1jY&z<e|&gl<+X%q$!alj5$e0S1uB0>9@1ntNu1g{q&31f{0lnYyx;t9$QQ}Co="
    "tg>k^dEf?-ss_LkaulPY6(d;GypU2eScYVhMm`^klb1Or4x5~sc1>(kDHTNWDk!WAofHPllq${nD01pC?z0W}iR<(`42q>SyxA($PcdvoZSB3_"
    "mL~y?U{frglu6@xA>+bUt#jL`JO7LO<ncFFr%1n5JYx6Ma1(?jm?RKkY=ST2L)?d;rIWxTCzBjFEVxf)5oLjN6&q5d<!!oudg_J#tT=fYhUi&v"
    "K@J2}{3zqC(}l|zFSyptD;{^z=4II}ZD2m#%N^NbTNGmGmTrL@c^`B&A$(u0j#<jlFA!JjjnXs^#|scAmu)*G6e{1BC8H<e2cLc6F?}4i4J~ho"
    "WGX@+;xE;ToEHt~Tr|cYbD~vpY{{lTW(`dI8oh^zT**=^zT@_MP(qdwNL{|_jq1kR%qdkQ<jcXBBX%?>3US_8b`&*+QJ!kgD(&d%_<AGK*iO<~"
    "MC2Zd4r$3kQ;d<kd#nV>L6#IzwL}JOxTkqnQXMyYp`$Lt3WArW#xz>`o+e};vDDKl*fR!I(^DhriYt-vAg6b}uotus3t;l9dBKjEOkD*Br)3{E"
    "TB<gKC6=n}Tm28mbC8e$A@DGwoY5#ykk&Q`2GO$S|BPlQ$dXrz?c_*su8<&8Ti%YU9a`#_H;TG0vlNA~GYL8y)PW5_tfrKbi!it;OvpZFlmZ2b"
    "3P;LZf*ml5*`)|2L}7T-=|~w#^#Rvq!;1amV}!nZZp4p(a-BtP#hzOxXd0C-oS6mR8@ZcT>0(s$psREIrK$In21xOlNIP5?;~LMatZFpnhpU@J"
    "M!m{(PF_Pf2?t~3kBOO(Pux^t#XfOg`Sdc8xE7`-n=ht`sPS55wARwd7U1J+<%eA{J0w3j5^0EEkjDOg@KNM{i?K8tlJX-0TLo=2v9w1{qJ}@q"
    "0yOI2D)Uc<r@Kwk>%bmLDOZ>U!<`1y>&+&QU%x)vKi_mm=_IoLWFV4LgyR``Nwr*%&Hfpa#)KSHv0NyCvQ+^=XpBV(g08ffCQMXaN5WwNVkktP"
    "O!4Idv8>B7bOl4fG!Qj%XVfRUt>-EmPDV?RTnvI4d}GsQazt{l6%X-#P_v<lReUPw6+<^x5G?-<tA_z_D{&*F4T+?Y7@hb%&03G9BQrt}fu@Kp"
    "S|*_K%cf>{ZL<{xC8Zr@C|MhQUMY~;#++^r87WL3hnUkkxi<%A=LjeYoZ~}BaI9$xm;H~gH?M){`b7XXNos_1e(-kx_3`Q3o%6`>o?Jy>ptzS%"
    "72kDBL3w=0HlbN0vNh=%>vD`-?fN$xB-ijX1hKkRoy_JYexQ$EL~G{htoT%-Sy^G~$6o#>GRf!EtF@A`lvnGqh+rm^d@Ln4xwbmIRcsCdx}tHG"
    "8=ikC=@((I@G@6Xo~~9<CU!N=>Q$8K%U6lCwz%<Oj(m`q$NCb}aL?(Km(LkH4|RsEmUcPmkfOw6%Mi)4TcqLQyV0;RseK-bjAHfY9F$27?3PQn"
    "i&aU5fJ2w_mlt7;$qWeT%5sr@UNNrZR|^+-s7aRF+Sno8q8fN0*mbJ`vijdu>aMBsel^=(GN_8Xi5HB4{48E*%4pulMsf!%4+a`sW=+DZ5-V(}"
    "-f+7a>OkdfBEur#ql7fljsm_F;UG?_qIc9Usk3mnIF`F+e7H*Eu^1+-X&uhDK}$hR(PPcX;avAV#0C(?_yj<UvQtdto54hU<Prd!5K}`zk!Tjk"
    "&794e)KZSb34Uz6(Rj5xB46Qms2-a;Af-lW`7cJBb`JP@Dp!Z%RC6ji1d<~V?OI4`#5ug!Pv5#7oawC`wo0tbJi)05R{6BW8J2qc5txG?=rxpt"
    "$D?;|#o1PJQ|Rm5zi0l&DC7hRQ0;F`FuYaggmNAZYN#MtRzjEbAgm}sBzSz<nuDsgBiWG#IlJmjJ6=%aslX^`U(`rtWB8N7Xpr!;5kQE-XS2lg"
    "raI_9W*mpJY4A7}J8hsUE1VQ0g~a9;j{zRc5S57?%e{GnIlUrL<cbDWP*vPO=}2W)K23Kp#!;lA4r}5>%<3MLB>WGM6r8T|sa#b?B%$R3l`GQ!"
    "wiH*+?FU~>#NH^mXW=n9jrH!c5xR@9OQ*O<;vI)cC}@!|Fw7XH7q>XM?~Ss%j3{k5SufRAtxO2>k(JamnM^d#7Y|r&=-`Q=(t?n&gy|8&OR8F#"
    "rguOEkems_8}w|n8m%XgrDzDA!#gI}u#8e%TeA8NVEmj8>TLAYS3pyYdc8sIX<^_5>mJ-KrRc`#J3&$l$wB?qR~ewRUN0Njie(zrgRhNhy{`KT"
    "&)y<WfXba^`2tz$=|Z9`ebIIQAbzQskgo<uyst^xk`p_skyU>CTN1W?;An!GebaSccinIBwTRc`R_XdBL|i;eP~}z1XkaLW66CJ#q5)1_atr`2"
    "^84R+-FM$n=g<p~<g(;)p#7svk}{6pe+z}-Kdi%HoM4J71@$ew`QlsZKQ3@qKcGxjpSjGJ_*y}Wed(b7Z~N=d$EW=3NBgV(_~n;&B0YqUAMMXt"
    "7*CG-Uvz+6pFTnub(??6rt5)mblq>^zpvrH-+U{^T3^AJ9*&%*;5+^KOZfKR@ZZO83GW(DZn`{TJ59Dd5Zx?kfT2~E=$(rNztWP{gP72lPzBbJ"
    "-K`Icv>Y;~#~7PS=YK;Y-?6=Nj7Oqix)hZg`9mT^u!SY3aH8Y^M>1bzBJ5?ki(!ZR(I#&SDfsL;Hiy@_v&D7Kph&@Mu*G0XZ_+Al0%HA+Cf-8C"
    "R$_Q-CLI(m8-da6Q~a$}H^6}*;t>nS`T4r2VfU2I)^_xDDP^CgCH5v8ahQo}*=8dypn-u{6z_wFK!?f7R`k%vN1BrXtsnCTZ?ix-NO-e&7y7_r"
    "#9g6#k_dBMPaiBXMAh)BC`2=|D_PXnu;IABNjVHS7x$TokO@Tz+f6ndm1+K2oo~C(bGYwnw62w*#Dhi6rA-%op-BS}x#X<|;?X;ea~lZZBTD@l"
    "V$D#mi1(~LpC}hxqm|1jKlKIYa*X7Q#^aM6KG;1Zk0XDCz}rz)$Y((EHWW*s;FO&1{JASO4g{nT|Hr-FQ(~>RXj!=?7J9pLf}${QFCXIkP*W?F"
    "4xBG~P-8-$z5T<3x3n)w(TJyuM%lIYw6UwJB$*!6yTzO&#$+tKd;IR`oa?GL2>yWKn>aorPaY=@oCl9*%~L(7zegieF^`u#aWoD`d1BBk<@ogA"
    "hl8U=Bz1m;?RdsQ`nQ)=LtLJq+cupf@o>=fc?T??v5aRX7|xUUpM=2c+O*8ehR?V%CReU_r?f3{!|y8EM*=M5<{s3Z=H1;nJp6uV_m9SS=1=c-"
    "j?RG@3)5=`=2LnD7bRgxN%X)mhM@T{6@bs`d*rBDkBlo;7vc8TmRBi(Xr%`APQ2ymiWXC3B&K;Tk~*>Cf!!!HfJ&u%!)~;tWguAgcQ0SQ6jLC&"
    "6m(K-;#!q0d$_BNn@SFvtY)HoQHR(o!dlbfH{LaDM^z>~@>J5YG2Fp8a{3SMN8<P`X8~=D=Mn=P^^m0V;j<7Tp+^TLt3NNR#*G=fKS5ihUuhsq"
    "M!Oio#0GA#@k7`JG78Y*<2Fd1T#r<n5nUwBhqYnoa-{KKXpZ?ZLOqM0hqp`*u*A&kEYOuas`QB8|Cx=0<HdGEiRCyp4U<oS20?E|lFu492llKg"
    "f(DR-oKWsdRaA~PAB$F^Gx$#jE4jkBAe~0+50d$+9rcF<Wz~I-Q{%pR*-;p!=>ua}KO0>wz15Lq6Uaa`f}1>d3{S^4`P4!5+6O`8?9v!|G6q5!"
    "$eAZiBY0}v3wK5~X3MG&MW237+k$AjX5J3+B;d_y+?PmM#LAo3ByMJpF3BSr{5%)P3;WEAGU2QvTXjV45Zx;`$98-{A{-m8{kU`LfW^6y$c^EM"
    "hyh5wA}WWEtj)?gHlp-qYNC8&DV?zeF4L48mq~=ep4U|$P4t*g3b8M`CKDQ&cRvV;!b0t+E8C`Fj$gsXjFK$Of(p4=Sl^=%TL!qTR*|YtjHKYA"
    "$AVGF7&&>WHS6=cQ+AK2>vhMNknc-+2;Y^~wuN%JW<Hd+(fZa#*V`42O}r74qWL%1BuyZ}O(R~3Nv)=4@{v)Lc3J?vAJp#`MIAdI$Fa?qv#JTx"
    "66mSl{0Rlcw<*A5(?X7tjcg$DzL~W+Sme~8IdF0Q5q#_2#(uLtp4A)Y-p+;&BOvdd=xb?j2B&dCX&ipx_1kl2l*kNS^Bc5llr7GY<)S;fr{m63"
    "T>XSi2vF&Vfnbe6NFYhnIIt!b6!+^m#SntVy&Hq8)}bY}weC8}o)!At*fZ?%As!zIVPTE!S90nf^*hAz&(TY@M0I#KPD!h5&*v3FOMDM}j08~2"
    "qG^ij#?CpTC{mo@1%u3?K%9+5wh|H<#klPrApW{6>clwA$qR8XvxG|E6fjjvd)^wGB&mgFN<VlaNIHi42OIzHv(Z3^V%jO7fOGzN`iJMvRQ67d"
    "LQRBTtt&~PeOgH!xyLCA8xn1U<KOFaHc6Y$(!C|Z=d<(=Y67c<TNaZm$(l6d?S+~xE{~*OhP~O?hAjm3{~zShJ)iRvZ>?j6%TEt-IVV@J`|&|d"
    "Iq?uV;IJ<7Ir*nTzO4XpIpbE>MOi7LR8Bt4wYSPgvi5$|X?W(XO7--toP&?!+}2cXv=TlnMoFgnm*ifOjDqkkVb*(<%#Fft!%Ej|y+$#$)2Yp>"
    "1VD^U+GD`jTee+fBi1iZiRK7Ag+ZUj{qf;fHLO3CsQC`et%%B`k~3lkeajN=z)z9=7}ik4O1~OGIHB0C3K|{=-%+j$tQEBqd2NgTz_DWIKrEXW"
    "LI<zUMBwBz(c&;=gd}9dc=AAN*uAF->6s*KQqz_5^-QB0h(`o&u{@<My+sh(kZcQ=q{g_`N^zd<pB(;qS<1T<YK8<H5p%=y#>Sw9kg}ApL4&n>"
    "N=qb5c$}LuV2`r_$*OUcmCR~5e+k;(?wlhMN)gg@g|iB=65vcO#VABUoKIE{{V%SOTk^A|fvO#PsdDM_{h!a(I8$>|P(oKEO%;@v4CmNEvJT>~"
    "8)Vyq-6L;@-8Va@XLc_cW)O(^EV=@TR`cN+kz~Iqa{4js5IB-dwOV#^xfzv;n!Kw4h+f&vzO%u6G=TI20EAzcTCmZ2unYUguQ?!B<Qc@9CZo7x"
    "h;As>I_-ko@04b@=4h)io7WM4A<V(a>G9i>^MLw;>{_O+!M8}R9uXNDF>x89TauZKKb}mn3EM{bY@;K|mS9p9gHH-p9u_mt>m;gKn5wXyrT{t&"
    "dlXruVxbXGXxeSK0&gVAN16T6C`vsmTv#VX(<)jxH0eElcP@Ca@*0yk!zzL}e~aa;-LI84OBb=eKopOpB#>xq72s`!SnHw1S?@tzv$=_}?;$Z_"
    "xVG!^!7K|+HHyjASj;BQ)HoTqJ&~HwsYvc%<~Yo49>?_ZU5>A{7Q0crv~6mQtyll)yFK<+%*8@%QHN<d@`@bRegvcYU!(U}m54(2hKAf^Q(PfE"
    "(tOk_#yx5-K6Bm1i9=}Xm^WLbD465A?ko>^!>UN#D*Y%abt89_=7=pFDj3u{Q}-5u;Njb%O=T&`Kvhk-LOr?TtohlMs1G`!0kZO>z$h4AxM~_&"
    "AU(}waRm0Qk43EhbqK46z_tT%t9M?d5%}?}FkKhOZT9^4QM1gnJ}XidtL+JUV}NABnx;38#$cAXS?y}sDr9x=C6^L9ER}vb9@om?T3(|PrXT4}"
    "t=<hcfl1%kh_6X>=(tI0|34p=OQQ6exLmTuSB2<cL1z->E9Z15BaIG#_mk$|6(<*h?4!np(1x%9SH_={S^*E5@N*QSrp;JgZ=J}d1G`9FdvZdL"
    "n(=v_Wo}^`xFp##2G$ZoVUDpyB&tj;yXBZ5mP^i*h+sL^4hOnHp)CiX@Yz1Y4kp+kLp%D)P@E>NBuxj$$0dP2p->iRvj~~&jwJMky-0lopyl8{"
    "Chm{eK7_bGIGB^OZ-i=+YdtrfHSB@!Sp#p2v3wzgs18&brKxO|KQ>Bq&Y@w&*GN_8X^{G9!!$MG%wj?iNvbE>ZdjzzD&A-qo3g7*6l}e5d}79o"
    "Q5)4Qf$9qZ%8WsriYmCB?4S*l@(fHP(S<4c1<k)g(M;%|QD9QT>3ZHOx$_n|Q5q9svoOzaTPP(VuIYN=O)N&1%=9Gg8sOjBz^MP4AWT&n!beh`"
    "v?{I5#bzUKiq@<xU_n4yEM1C3KMbRhx@bk*16H(Kx4n>Ls@bb2Gg&3h(H(9RLaBaAT~=|>Z28Te;~f1_qIdVM(fO>V6qRERs3wL&gz*C{yXgb|"
    "Ia(E)|66H!nf$D-)H}A3CtZPzH59g_y&`Fx;v>wegL$s5F$0#?xIvRK6CT03>3cUdCc@a(4s&N?dcwIvxP=3OixkMcMi?d^+oKr{lvve}oLWOe"
    "5z_k0f}9fyauZK#HMES*qz}H04&KiF7fiBhU>i}LiN_|c+xXrsFrbe$jw5GQEw4#4d%>{+|DC0Ed{mc_Sg6*wnYSHMF%n-C6;%>#yqCm<t}*G8"
    "XaGZ@@8d%0EE!h%g_48k{9CW8A5>f?(HvRNIQIDmJPhbJZa5e9X1Ne$p^6Lb$A##I)l$CDd0Yr1c_0}VL%L}cLL+<`dnoi~xe&^|xr4c^0&fZ9"
    "HykQ(ZnhM5v?f3o`$_mC(VS}7&=eMl1r~4(G(d!C!#!*(<OXW}$Kn7jNTjiM#Ik{lZI0wn`!;<b*<?Ibw{f9aky9+txX>&vlovxh@M#$p+HDrX"
    "{qGu(@@64K9nC`HW}#^@(JvuwR4^1q2G}Ob3l#}dHlSZO3-J{b7h1%HfP@&%Moma{T*xZ|qCzK)LfJe;8q?{nu>>+PB~(PIjp*upWNR#4su3Z+"
    "gxR}~fD#W=r|zZUp717eO>m7NQV4%tuW<ir$}-NHQr!f5YZdf7)~mVRHgHW+hFni4a>@WtE!M>&U?`YIL|r!eUS@Z2#UX=i)^Hvdx=YJzyh7rI"
    "zH1c9OtXYc;ipePq#pu?G>v@lf=GAn-5F5Ji=lF5KZ%D92XjY!0IdU#7*%>P(Ijk!=Ju2u4eX~9YA^PWehi@%vYA9e^E6KY;#uZR?wXHnuZf7p"
    "V<lzj#tyy9Mrv=vkS5tECUpI<q$rly^zut4aAMJLAS;<;Pou!MBp!3;NMw2X(#T%CkvnP6L(E@c%E`#ev2M~Bwy4RkA!<quc!hZpwMrm=d^Wo%"
    "i-NBmk=Fp>`=wh(!%ooU9)eDIlVxN*D9#y*8|dz!2!m__Gg(X%HUU-#MN~wgHAbBpEPWm22_W08keUheB!yP6cNl;S-S1e~K-oxbl*zD3r1~3J"
    "KE7+eaC|oO9=5TTiOa#rIMZZ8vVypSDkk=c8$H)<ZbfbJ#7s*e66>m%V!Z!IQOnSxG}MhtwOSzQUb&&>eKELhNx!PipU3mHxBvY+jtp|TfBx?D"
    "h$fFI+~-VR52$1o%W*;nbf2?ETi(QDHIu|+VJ25hkMg1oRChI?00*nnk<uQz&(%X@bKw->RKfZ43?N=0f(Xas%{a~ISCK}mXV4ECz{6hBoo^s`"
    "Sqi^LQ?_JU1%ELj=r920FiI%K9xvQWS$iXpVOXNG2pZd-R0y+@b1WBPaQu9T8<|WAi%iO3`QG&|X<Z!7i><DE@v7@KH{A=L(p}PrMDga3Y_3{d"
    "{F*_s{%HZE@b&13$(%htJ;Ao0rtGY+YGb$;M_+Aq;m<1!NiE}k!CzFQs21{3beq_{eCv~AtC9FiLNFnz6lp77{F{yyroc-vd@RdYc+n=JfI>br"
    "Bne_{o{{5|bB%*+%uD#CH7|veO7cO5pehfkO+wDF^gec??h+{$?G*KkAf3A3_A8Q1+59IB@ke3eRQPu2_#-u??smw(`(XK3IBmV6)66)vJUi{3"
    "MB#>|QG4%AmOPss4^^ka^{qpj8{C5QGNee>j9Kfnpv$G68QM~67=eNbZMiC5te57S+M1e6_8kf1SHzEx)K`xr_+dkz77;ar2yvs@fOzz&o+Kgg"
    "VVU}T8=A@2n45{EI9cLK3mUBhcX_ahUotFtu<4LiUQcwJ+n86MTY8BjRrp~sIX#H9+Gbx>Eh<zjF|y!ipLmE!52Jw5_Z+H3-g2jW4k?z_W_2Uk"
    "=<e~+xdhW7aPJtM!C4#PG#a-}zF_2072<y}LNGsywb1?5aYZ<Lq~^-v(s7(yPprj$sIbqWRi9EZNZ<(BG;*sw6MO$9mgN~pD+6L+P^CB`hV{H}"
    "@f+W_0@bi@Ub=M*%(Q_GZMk(yiL>FXR#7d!OuBNYxBv6WDaOq(j^#o}aIgjdcb(xA6nclB97rpa#`97DbCmnjhrTyta1;ku(jaf=NC*1xzHHkP"
    "B4dz*6s{RS;x0r`umxc77M+|oIDec_8F!`nsNex<E#gll#2;tvu5Qp4c|ix8<7%qZmTgiZqj%r>YeaXxbA226kWQ;|+vnwibbf>$iA$=2$bDr&"
    "%)>q{(3qIh6>fS*&&R45Uzxbt=+SD)GBc4rcMRjF3Odp0BoSw*)hCa33@*YRg-YoKw*2Oap+vlvRyzDOm2Ov8!k~nB7_Tt4_w7RmgMv82o6MhR"
    "kK-|+I8JMnkJcd55u^@)VS6YRo8ANZnUhcW2-S;P^X#b!fxQ=oQ=?IjYnFaZp}pV;h_EPFfCX7dTPtkk7*-gCNM?cWpR9zUgqGR(@MJ~4+FGg}"
    "KV4O&O6VecpEK`lApG#FA(R}YY}4B(J_-nT9(m1ptsX~(LxC*3A_Ahc;m{qy+j6~}^O3%amwSuZ4z;bM-(I=(WH<!Ik2ORqgr3|1A&AivYGb+0"
    "Vs)FvbQHC@Tsa-Dten6+lw>}2%T%8QfZDxrgq_KRZC)etATIxq+1#PX@Fa6QMGL3<O3?u)Ey{0M#iu3?4>M{v!&GNu3eZR^wgQoG7N_{Gv$w@x"
    "okZP_)?02zwF<C4C%IJc%kp^r_~>&buCe95m8Vy&OKkTZ!;?TW7`SLNhV;d+14W%{0r&f7LDSL|W$h5FF{$XLfB}aXZ-0J+suQoc)=J;~iY8bT"
    "{CEpQsfy)Q%W@YQqGows8XP$mT2>3+k#lY9ye|9T8m1Ylo_>1OaCygCW%G~B<9w7c=e{7qa;X^#HHCs!Bu}L%7TiL52_IhhqSpn*iJ6yM7{-d8"
    "Ua>e%<B$5PMWd?3FyzX|r&5;!x0%qTC`_Ed`xE?pg>u9YQx1tp3e|eT;$YI8_0soUICyEha;t~l4!vm#e<ti)(wi8I%>bLpX@izTLsv`hffXg}"
    "Mkj)BPLCf64*}WTLv)EDm*lZmlu|;aMN%S&kK%I72_z&8d}RVliW;p+3gZv!TN|DvhMJ?PNRf=hY(3lL@y;?<@q~99pOTh?Hck{@3TMX1FO~|d"
    "X%5gvz<BE-W+a7ZA*^YZDdj8LrHl70UB{{*?NlvHvI;&<4o>zD503VOXFVc*N=@*fj65lo5PX+)WV<Kt_^W!jR1a01&iwC4u;<ne&^JQj1$4;M"
    "xIHUvfTE=70F)AvNw-9#f}^G*&YI2O*sJ`MwV-z^;%3`0-r}slfHt3D+HDOln?GWbb{Te9uQ)!ihQy>dA;TkwH{kfd!^MofN_pnZWV3<zIEr^A"
    "VKqgf$7amgbQB_IK9xI`_HQ~;rXFqs>hL+Ls#q+-RCvLd=`M;B!(q@w@{YtI?Q1$_CaKvXZz`a?2u4~E8+C5OixEOQlAI{9N_-I(x!BNkMLU{)"
    "jG9}oHYhag&LL&LWVyIDagDZ{KtM_;Tk^&;g~gCl<!mIixaxHz^g*!UmGG>@`-rj@87_{SlT5uOW7Ifv{NC-HVVcHCamV%?c-o_!Y81iX!P;w8"
    ">}!Y_$)d<UNfYG$&j;sj{pE&s!_Owh=*L|X3{ORr$u9XzfJkT8T>_)YqwiAGUPgHdSHohh-!iZeQEDk8qMEmf#Wn6bnUT$4kgeXm70OyOavkzm"
    "3vErCi;a?|(^E}3TzJ_p#S%1qkpXooZzz3F5qL?p7B7{zK+(<Gi&FSCBzWvQ7~A+6F)yCedB7iP|7>gt+hh0}k!O2waJ?B6qK#T?RP?buo`fS_"
    "_AMZsj(u(Em<zpXOukP%*w`FGCq==S@s9YtjOyk)4xtbQNv5%$MWevzC*)p}!>LF4_+9EPmoc0(Cr@$SRwKd9zY{QtN*pV3m1$&@A5d&;*OS68"
    "UJTYgS$XIKS_dbE=VX^b$|FiF?mjuIc;jYxn5R#qLGsA?VIJs5pWv2tY@&n$TCBJyreDKU`{*nj30g1dgbmjl2B_^GG~SN|qxfl>EUQ0Baw|d!"
    "2~@X(zus`V7~#&q<kTr;cVlePjWf%4SsgV}_coLH8?J+S$1DoFD^`V%kj=7xuWM@{F|_wx%!4~U>j)A`9wwQyLLMZZQ`H%W9yjOSdj}mELf5+Q"
    "bd4)xwG>DICh|5)KqFTFvQ##<C7*HyB<FG^Jl77$ca=4!l)?%<{c$6q^bUvFk!oz0LVNm(e8)m;L?Pz<wM|ByY=9DYp(~mkxUjFp?6c!rzw&8m"
    ";jPRXK2kGu(RXOwRZ+Gy(@Jyz-F7FQ6y3)9cH{W!-7q(eNzk;7h+I|fwkpgB=UCe{r$h)ObErNkzhDT&6I9;KJcFowR2c{-!1Q>+dMbFzTYLhD"
    "u<{NDs~iJ;cw4jpha*MVxkAiaY-quO;yH=>2+djj^z%he?=6vC++}#SeblgE7|1oOZ)$|hnNbpgnkc|pJQ2_jA{Y8xv$v8x8JR#yORG@U8GEi1"
    "&ZvrU-D&h)Ex}AN6dSH6h6$@M2%~77dGum!hkTPiuh)#GSVRsR5sgOS$ow@8*}L%lEcuYl7BhOo6h)beRh)QXgye8-<rAGUAc@dN7?9T_gv&xF"
    "|ELy*@n1|i@OuVia{b`eukvh|b~XaiY-@+RB<6Wa@P&1=@rgBTKny78*i_|cxDwQ(tSWx{ev#6ap3-e278;~-mZ1k~YN_XbdWeP~T^ae#&eB;3"
    "r!tEx!n#w&3=(ab70Xxk5S1HEcV9!C5lfxT)0R!}eig{;hnkHSPL9tGe)f4`c`AaRe%$S3Dq+T!S2-A&L{r3(h(dqr_<b^?q;9w^=L<<oovSx}"
    "FiL430`b++c}BscoC?`hcUf7Z94T6k533;36yq9J;o@Gg#V84)Dw?$TX<S@biZE}wRnX{;*c#@jNX6<Sy!FmkHHt9?laY_GbHo7@B2&T0D?i~("
    "-bj1QBG&Qn;O)WrQeHF-02T>f0xPW8YTI)`tlSl7axX9j><Wrw`s50TV2UyUIFGE-Rro<fp_<n~J;rw3I7c08Sm<|7lcwM7mAdKW-JFTbLU>|4"
    "HgBd$VcQ_b#gno(Zc8=uquhyP)atfgzWVnbo-gN<QgA#p)csJpmbx40nXuo9a_G(DcL4;B;CEZE_~i0j^cJQt?5Raw4U;KjbhB5Vlp+0^xb7<r"
    "N*1%Ex^1SzL`+Ag3zKI%EMdgH!t>I3#zH;1n6N!8h<Etg<2}wVOiz(FH8ag>ThhAbQF9988pD5kJC;#4!7Y{5-l$r57&ezLhPCHEx8rQALahgt"
    "8;wvTKNJFz$q5tne|Q6B*0(kuk)UQRBNe*XCog_R>S7>GX31?D2}!l1+aWDNbBNSz6bkj3J4XBb2^{VsC*s@2at;w7Lfkx&Uig#+%-B5|hk+xk"
    "BmIDdxoYNPCWKKe^XfLiFfp6rR6u~V+e#h3vkts5S={0|8}py5*lX$ha<EcQh8rgE5zDliTtK3T8clJVxi?oAwh0`BP-!bnEQ{B~8N1-f^^-N$"
    "J{+>KU~d!)p!|w0CD3E|9IdL>n2-Ep2&&@qEYgV~)`wFcHY+Sm=^5HxM%g&Tz>#WfvqYdm)<)xObUt_dP~D6s_{gPtt+!jkq5($15la#=M=K;*"
    "tq6lmAIWRfTEnXIeD9S7#Fif@{_+m;Aq6FxgZLyiA-s>jny_Vxjs002=|hkdoCRc?i@d2r4q{HqLG3&6{m$8&Uw+&_Jv%r)8q`0gB?aWQvM|pB"
    "e4kY8OSZd*!ka<81O0(%=~XEz7!jv??9_<aN@5-xVayibCB`+fo+4Mn5$~WM4v)V-_~GdIbpNpy=bQuE$4#a<Sa5|(#7Cb|0fh)b<KUCkdzUI|"
    "Qj^^d>Sn$pP7Xl+Gh`~%@EZ;R?;<#72mf1OEz`2>Ohyw-z$qUbi}*Z@$Lhy<nE8s;)RD0qhdf;9#4+IGw*u5#R{H6H`KRHrnQm;2_~!WRoCP%J"
    "E8=zD6cVN#i=O}aM2eF13zIFPjuppyC%X-P!@VVmDM_+P@zB{UoR)t7_%#ZINc<2Ik2bt=9C=_5Q&g4|WL+<Q*ko7iZ87B#R|VO}`+y_rsg;Ki"
    "5+U=p<qZ7PW3Ues?aoHT227X-AuO&)aZj8`&c;8^go$f9`yuAgx<2K}*2@h^y}=l_ORZBTigBi%mYf8f$3$VIc6Q(J{O>3sW{yW>)6W{&<}%26"
    "c)N3Oxcg>*_m6}64UPkijJuX#=ZciPj}^MeKF#2I@ztNg7~!lkvNQlK-iYAB?(&<<?4@^k_TkA5CL{Y*h>R3nKDBsJ+-k(|D8vs(3H(K_25!VE"
    "dz<P+jxG~I%WJ3}Yy^HMvjL7i!{E=hD4ZVGGH+$2rO+!a#7niJ*iU;}Y>et!j|UnDJ4OU&Z}txlk5A6e9-Bb5x?gsP!gQspafnJ3g7PI;KX9$c"
    ")PZj)v9W-A6Y12UNg8a_%On{`DMTlhY*Qo2qAq?xb<!*y)JGVG1LuR4r9oRyf_RR|AQp=f+34EGlVsYCEUbtmldvb)O&|ADG@Badz+-EZ&X-XW"
    "I}(!HX4hxdCD^cW&|1~|WnlfC!1P^F<jjt0do>DnG>+LKr1j81o9sNFSQ5u}xzWR&5N=i5C7)iLoaeW#ZThOZB{1i%37RCM3t+9TN}(fQ3LB{^"
    "Pqrfs{ifN%yHkRX?gl(AQf`v!`F!w79}o%kevu7tLtw~;`|@(kSh+b&aFJ%kP#6uA7HGZbuD<99Jc%xxRgqebdJ%a~cUr;xcPBV&apjCd9kT>p"
    "Mkv8X+CltV$I~L8K#Hjw$|xOTzC%Ln!Ocf#^pMz>qFJd`Zy;+biMNJvYKg%8DarV}vy%_eF1j+JNi)Q^r*yGe6;zEXf{ar(!~J})r?MmsJsPF9"
    "7MqNvoY|^@oReiLHe~}gNnhwRAM6P$;9dQ?6oi*MXLKGE`h?@W#5PbNcC|$ILm{L$<dWn&zNN&qbT)1<RtDuJd$%{ivvMP{@yJ_q92&T)w#3$#"
    "<QJGjnXRO{5`P3!FUPhZY8gfeRwx8k5olGb?-fh2wpG{O&RctH^Onno^82AQ_(xL2$iAqTqqlNT($)y#){d71l9K$JWl@p~QxnF-nFfg-R3=-)"
    "Kx6z`la374mL{erg->9sKs1dYeSR>^X<M|Vxf-`;ugphHw>r7p?W$XmI2|h3gEq@yl;2Q7PxGxv1}73&p|Oac$R!`_8MQ8-fmS&j?Z2jUn^Ru)"
    "ViB(%H>P6H=Oag13HCo7^~M}JE@TZQbakW2FrOio2&O6j6XFP%tIscl_#1iT|D8ts13J(|<4s_;Os>4s1zGT<v1u1EO6+{&{60oA2g)~8`0yl-"
    "V~*oFEz>5H&p4{TqY3pdLv-0)BaSzxI7cJbbJmleIk%-86@z?`pZ)ph_~h*1%-6i=9e%v%oxo>$c?p02fPbORC6?aXKifS$AWs9X@T^v_;8O7="
    "iXG=~@8GnN!xPhx2q9n<1q==a1Pw9LCf+JiX|UECtf{6T<lMpl4abLjz*0ngi_jVikVJ+pE5e)=avmP<xA}}SG#<&$6zL2O&=ATp7m24}&%2`s"
    "B8B3e66NC7`y0~59kx=9Vfdh25|OE$5pp^stVUsY>Jv<v7S_Ms5V?YMNaTP>9Ys@g(9BmP1;ubC#zBI&u7>1?_zO&J)e$F=E`!sg3CpoCY?N&>"
    "L6f!<W8HE?hn6;lzzg}j)#e=630J}nLPhWVjdQZF$yX!j4tHf-aGLS{QfwXpiX1kThXuuHW|tomz6!6CB$osbSDTw1-||VYGg;2ug6!{NSd(3="
    "h|;+)evc7}9`(7uDu9smjW6X;`&qqAeTa8J3#;zkmW(x_8FNg$RDP85jf<SOx06J|!H0?q^_POY`M&*OP&ciCuwUq^fl5LN46LyxB%gFmQ34Ej"
    "6MZ$#)nzOhy=*m<ZekCgcbN7LFIHnAx{svPVL&+bF4(g$LeSKqoNL3xPlW;AWd&RmULb<xC)`MR&ET#nEm+~tx*#sX1-Y=W%@bnpCH^I3^~qXL"
    "fP``PsvAyc#O`2rZHdZbfV~qvquXI^L+*FFnfCYH&f(dyj)NSF@WsK~lf!)sz_AnVp&yRkQIW2fsQqs9)#ldkph~Yyrzx5ouYdT@|M=xU{=GLJ"
    "_Fyd*A9|B~u_5<TF@NBMTI;(T?$ygzuiR@)5_wjP>w84cuMxuuV{(uWWx5WtVG4Aw`{Cs9?whar)C+j_efS2adrC2Ret%Qf^ZwUgLz|mLIr)0Z"
    "RjaQj^XcYIJ)3@qLu2<*it@1bPYmgtqDqNO-P1TGjXbH%bMioht&37`viIw-1TkgVBr&!C%)cg7-0?wE5F^b{F37gXQK<7PDhjnRllT=XYiKNw"
    "R@MM^63%z3wPzSG>z2(y5z<N^eyE6Ih(`>g800&YTgR>ccEe|D6*cGz`Hu~0g8-1X_yv!vyZG|bJ@QW_0~fs^Qcx7k3(f*O=a)DNd=Ja**4ItY"
    "4!5zf3SKt$^zydc)Bfv)1Kt<jBfL#7qjncwQ`OQ_6pBH=run>t*BAH|M+MaJrSO=QLwJ4nynkeJf6*h~B7*c0xf5jg7BhUtpAp^#GLcAwUp@|R"
    "no@*i8U*zU>t5Kox?BkX?E;}Qd`(@_`d)lXM8PG38i)Zgba#&H(RgipHZ3N&sbI~Z()EPq>6b83t73X`cJ2$!*n}G(=e))Eh&k<XDz0(+!V=7@"
    "yOXmYf5ulcjEW2O@tL&^-(mdHIhKQwTzqweb9qF)q44Lpn;!osX;?2f6Yr%;qRr+&V3K?9g3e#hf7Qv?MkwcH+!y%6oB?Hp2P}7iYxG#J=J&*5"
    "oN%3r(+l8Py#T`VeE;;wU3_%%cnPg<eCOEb4A>FcteSc2GM-|b)5n;X*#B6vsywnv1W)h)Y?UAHF2h%y7z>Yt7|^+$am%iPQzh``fZDLw^$;-e"
    "<S)0?;ttzW6E=9J@sfm)H=dU!E!V=CzUb}kA6!Bu4wKIo2p5_lfwuJaB?gy7jG>)?#<0<kUzv6Z4tL#c61<w4Ovg93vwU7J?mm3KyZ`3o-1L{>"
    "Nj|bCb|Zz{^J7Bd#$8}%&Agh}o{Y69bR7=#eYK!wFX>=&9~mu(fjUq9>q&Mn&C7c6AzlO=4%-j5;l}}~j}apbr}I17+}PMr%Wx!S6dq8nR$<1?"
    "i{1@w%reHMa5(1K$U);IK;feSwI~}FY_}A~zO<KY7-cj=B{Zc1POQvf;h;4-0QtNM=mG~u1OJXIBYldl&yTjEjiI9$;v)cn#V^GoJ0QFPd-BjU"
    "@i~<C?74s`#m378^%cp;r;!wE-2vcuUY{_=)_thW5<L&Y%-atay6=C-aAe!Yd%<pnLCygMo^h?Qy90nbd&5UByPd*Ocwbg{8ct5}C=fiH6x40="
    "e89bmJApJT@QI=uL;wJfOeFc@>7BtJG(W@vj?Lxr*ldaY9k2fKJdHKEPJI3^-L@hCAQ`Y9InNTJsvcpI{Bju*6DM2S`1ck4{RT)B1BxJFfVV)5"
    "gl5iqukb7FSx*#F6MqY`zisz-ir9!h1GHef)pJMQ7zl|oivEFGJwiE?v<56d4uYbF^G7<`<tY2qUDKQM4R`@3QU;0P`f;^Neyt1?ovT_W1iD3H"
    "(kBN=^fA<&;eizWQrnq}hYuA0-~SKJkX$?"
)

_HELP = None


def _help_data():
    global _HELP
    if _HELP is None:
        import base64
        import json
        _HELP = json.loads(zlib.decompress(base64.b85decode(_HELP_BLOB)).decode())
    return _HELP


try:
    from cowrie.commands import base as _BASE

    class Command_help(_BASE.Command_help):
        def _pfx(self):
            try:
                return self.protocol.cmdstack[0].error_prefix()
            except Exception:
                return "-bash: "

        def call(self):
            import fnmatch
            flags, pats, i = set(), [], 0
            args = list(self.args)
            while i < len(args):
                a = args[i]
                if a == "--":
                    pats += args[i + 1:]
                    break
                if a.startswith("-") and len(a) > 1 and not pats:
                    for c in a[1:]:
                        if c not in "dms":
                            self.errorWrite(f"{self._pfx()}help: -{c}: invalid option\n"
                                            "help: usage: help [-dms] [pattern ...]\n")
                            self.exit_code = 2
                            return
                        flags.add(c)
                else:
                    pats.append(a)
                i += 1
            if not pats:
                return super().call()
            H = _help_data()
            order, short, long_ = H["order"], H["short"], H["long"]
            out = []
            p0 = pats[0]
            if "*" in p0 or "?" in p0 or ("[" in p0 and "]" in p0[p0.index("[") + 1:]):
                out.append(("Shell commands matching keywords `" if len(pats) > 1 else "Shell commands matching keyword `")
                           + ", ".join(pats) + "'\n\n")
            found = 0
            for p in pats:
                this = False
                for pss in (1, 2):
                    for nm in order:
                        if pss == 1:
                            m = p == nm or fnmatch.fnmatchcase(nm, p)
                        else:
                            m = nm.startswith(p)
                        if not m:
                            continue
                        this = True
                        found += 1
                        ld = long_.get(nm) or [""]
                        if "d" in flags:
                            out.append(f"{nm} - {ld[0]}\n")
                        elif "m" in flags:
                            out.append(f"NAME\n    {nm} - {ld[0]}\n\nSYNOPSIS\n    {short[nm]}\n\nDESCRIPTION\n")
                            out.append("".join(f"    {x}\n" for x in ld))
                            out.append("\nSEE ALSO\n    bash(1)\n\nIMPLEMENTATION\n"
                                       "    GNU bash, version 5.2.15(1)-release (x86_64-pc-linux-gnu)\n"
                                       "    Copyright (C) 2022 Free Software Foundation, Inc.\n"
                                       "    License GPLv3+: GNU GPL version 3 or later <http://gnu.org/licenses/gpl.html>\n\n")
                        else:
                            out.append(f"{nm}: {short[nm]}\n")
                            if "s" not in flags:
                                out.append("".join(f"    {x}\n" for x in ld))
                    if pss == 1 and this:
                        break
            if not found:
                p = pats[-1]
                self.errorWrite(f"{self._pfx()}help: no help topics match `{p}'.  Try `help help' or `man -k {p}' "
                                f"or `info {p}'.\n")
                self.exit_code = 1
                return
            self.write("".join(out))

    commands["help"] = Command_help
except Exception:
    pass

# compgen -k / compgen -c list keywords in bash's own table order
try:
    from cowrie.commands import shellbits as _SB
    _SB.KEYWORDS = ("if", "then", "else", "elif", "fi", "case", "esac", "for", "select", "while", "until", "do", "done",
                    "in", "function", "time", "{", "}", "!", "[[", "]]", "coproc")
except Exception:
    pass

# cut: -n is accepted and ignored by GNU cut
try:
    from cowrie.commands import cut as _CUT

    class Command_cut(_CUT.Command_cut):
        def start(self):
            new, val_next = [], False
            for i, a in enumerate(self.args):
                if a == "--":
                    new += self.args[i:]
                    break
                if not val_next and a == "-n":
                    continue
                new.append(a)
                val_next = a in ("-d", "-f", "-b", "-c")
            self.args = new
            return super().start()

    _reg(Command_cut, "cut")
except Exception:
    pass

# cp: GNU long options and option errors (the stock parser said "Unrecognized option" to --preserve=all etc.)
_CP_PRESERVE = ("mode", "timestamps", "ownership", "links", "context", "xattr", "all")
try:
    from cowrie.commands import fs as _FS

    class Command_cp(_FS.Command_cp):
        _LONG = {"archive": "a", "attributes-only": "", "backup": "b", "copy-contents": "", "dereference": "L",
                 "force": "f", "interactive": "i", "link": "l", "no-dereference": "P", "no-clobber": "",
                 "parents": "", "recursive": "R", "remove-destination": "f", "sparse=": "", "strip-trailing-slashes": "",
                 "symbolic-link": "s", "suffix=": "", "target-directory=": "t", "no-target-directory": "T",
                 "update": "u", "verbose": "v", "one-file-system": "x", "reflink": "", "debug": "",
                 "no-preserve=": "", "preserve": "", "keep-directory-symlink": ""}

        def call(self):
            args, pre = [], list(self.args)
            # --preserve has an optional argument: validate it here, then drop it
            for a in pre:
                if a.startswith("--") and len(a) > 3 and "--preserve".startswith(a.split("=")[0]) \
                        and len(a.split("=")[0]) >= len("--pres"):
                    if "=" in a:
                        for v in a.split("=", 1)[1].split(","):
                            if v not in _CP_PRESERVE:
                                self.errorWrite(f"cp: invalid argument '{v}' for '--preserve'\nValid arguments are:\n"
                                                + "".join(f"  - '{x}'\n" for x in _CP_PRESERVE)
                                                + "Try 'cp --help' for more information.\n")
                                self.exit_code = 1
                                return
                    continue
                args.append(a)
            longs = [k for k in self._LONG if k != "preserve"]
            opts, ops, err = _getopt(args, "abdfiHlLnPpRrsSt:TuvxZ", longs, "cp")
            if err:
                self.errorWrite(err + "\nTry 'cp --help' for more information.\n")
                self.exit_code = 1
                return
            short, target = [], None
            for o, v in opts:
                if o in ("-t", "--target-directory"):
                    target = v
                    continue
                if o.startswith("--"):
                    nm = o[2:]
                    s = self._LONG.get(nm, self._LONG.get(nm + "=", ""))
                    if s and s != "t":
                        short.append("-" + s)
                    continue
                if o in ("-n", "-Z", "-S"):
                    continue
                short.append(o)
            if target is not None:
                ops = ops + [target]
            self.args = short + (["--"] if any(x.startswith("-") for x in ops) else []) + ops
            if not ops:
                self.errorWrite("cp: missing file operand\nTry 'cp --help' for more information.\n")
                self.exit_code = 1
                return
            verbose = "-v" in short
            self.args = [a for a in self.args if a != "-v"]
            r = super().call()
            if verbose and not self.exit_code and len(ops) >= 2:
                dest = ops[-1]
                try:
                    isdir = self.fs.isdir(self.fs.resolve_path(dest, self.cwd))
                except Exception:
                    isdir = False
                for src in ops[:-1]:
                    dst = posixpath.join(dest, posixpath.basename(src.rstrip("/"))) if isdir else dest
                    self.write(f"'{src}' -> '{dst}'\n")
            return r

    _reg(Command_cp, "cp")
except Exception:
    pass


# pathchk (was a silent stub)
class Command_pathchk(HoneyPotCommand):
    _OK = frozenset(string.ascii_letters + string.digits + "/._-")

    @staticmethod
    def _q(s):
        if "'" in s:
            return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'
        return f"'{s}'"

    def call(self):
        opts, ops, err = _getopt(self.args, "pP", ["portability"], "pathchk")
        if err:
            self.errorWrite(err + "\nTry 'pathchk --help' for more information.\n")
            self.exit_code = 1
            return
        basic = any(o in ("-p", "--portability") for o, _ in opts)
        extra = any(o in ("-P", "--portability") for o, _ in opts)
        if not ops:
            self.errorWrite("pathchk: missing operand\nTry 'pathchk --help' for more information.\n")
            self.exit_code = 1
            return
        rc = 0
        for f in ops:
            if not self._one(f, basic, extra):
                rc = 1
        self.exit_code = rc

    def _one(self, f, basic, extra):
        if extra and any(c.startswith("-") for c in f.split("/")):
            self.errorWrite(f"pathchk: leading '-' in a component of file name {self._q(f)}\n")
            return False
        if (basic or extra) and not f:
            self.errorWrite("pathchk: empty file name\n")
            return False
        if basic:
            for ch in f:
                if ch not in self._OK:
                    qc = "'\\''" if ch == "'" else f"'{ch}'"
                    self.errorWrite(f"pathchk: nonportable character {qc} in file name {self._q(f)}\n")
                    return False
        elif not f:
            self.errorWrite("pathchk: '': No such file or directory\n")
            return False
        fl = len(f.encode())
        maxsize = 256 if basic else 4096
        if fl >= maxsize:
            self.errorWrite(f"pathchk: limit {maxsize - 1} exceeded by length {fl} of file name {self._q(f)}\n")
            return False
        name_max = 14 if basic else 255
        for c in f.split("/"):
            if len(c.encode()) > name_max:
                self.errorWrite(f"pathchk: limit {name_max} exceeded by length {len(c.encode())} of file name "
                                f"component {self._q(c)}\n")
                return False
        return True


_reg(Command_pathchk, "pathchk")


# python3 emulator: os.link / os.symlink / os.path.samefile (hard links made by ln already share an inode)
try:
    from cowrie.commands import pyeval as _PE

    _o_make_module = _PE.make_module

    def _make_module(it, name):
        M = _o_make_module(it, name)
        if M is None:
            return M
        try:
            A, h, B = M.attrs, it.host, _PE.Builtin
            import shlex

            def _exists(p):
                try:
                    h.stat(p, follow=False)
                    return True
                except Exception:
                    return False

            def _err2(n, a, b):
                e = _PE.oserr(n, a)
                e.inst.attrs["filename2"] = b
                return e

            def _mklink(src, dst, sym):
                src, dst = _PE.pstr(src), _PE.pstr(dst)
                if not sym and not _exists(src):
                    raise _err2(2, src, dst)
                if _exists(dst):
                    raise _err2(17, src, dst)
                r = it.host.run_shell(f"ln {'-s ' if sym else ''}-- {shlex.quote(src)} {shlex.quote(dst)} 2>/dev/null",
                                      True)
                return r.addCallback(lambda res: None if res[0] == 0 else (_ for _ in ()).throw(_err2(13, src, dst))) \
                    if hasattr(r, "addCallback") else (None if r[0] == 0 else (_ for _ in ()).throw(_err2(13, src, dst)))

            if name in ("os", "posix") and "link" not in A:
                A["link"] = B("link", lambda a, b, **k: _mklink(a, b, False))
            if name in ("os", "posix") and "symlink" not in A:
                A["symlink"] = B("symlink", lambda a, b, target_is_directory=False, **k: _mklink(a, b, True))
            if name in ("os.path", "posixpath") and "samefile" not in A:
                def _same(a, b):
                    x, y = h.stat(_PE.pstr(a)), h.stat(_PE.pstr(b))
                    return (x.st_ino, x.st_dev) == (y.st_ino, y.st_dev)
                A["samefile"] = B("samefile", _same)
        except Exception:
            pass
        return M

    _PE.make_module = _make_module
except Exception:
    pass


# running libc.so.6 directly prints glibc's version banner
class Command_libc(HoneyPotCommand):
    def call(self):
        self.write("GNU C Library (Debian GLIBC 2.36-9+deb12u14) stable release version 2.36.\n"
                   "Copyright (C) 2022 Free Software Foundation, Inc.\n"
                   "This is free software; see the source for copying conditions.\n"
                   "There is NO warranty; not even for MERCHANTABILITY or FITNESS FOR A\n"
                   "PARTICULAR PURPOSE.\n"
                   "Compiled by GNU CC version 12.2.0.\n"
                   "libc ABIs: UNIQUE IFUNC ABSOLUTE\n"
                   "Minimum supported kernel: 3.2.0\n"
                   "For bug reporting instructions, please see:\n"
                   "<http://www.debian.org/Bugs/>.\n")


for _p in ("/lib/x86_64-linux-gnu/libc.so.6", "/usr/lib/x86_64-linux-gnu/libc.so.6"):
    commands[_p] = Command_libc
