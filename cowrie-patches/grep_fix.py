"""Cowrie realism patch (2026-12-10): GNU grep 3.8 (Debian 12) instead of the stock Cowrie grep, which ignored -v -n -o
-l -w -x -E -F -r -A/-B/-C ... (a blind audit caught `cat /etc/cron.d/* | grep -v '^#'` printing only the comments) and
read BRE `\\|` as a literal bar.  The new grep: BRE/ERE translated to Python regex (\\( \\) \\| \\{ \\} \\+ \\?, literal
( ) | + ? { } in BRE, POSIX classes, \\< \\>, "stray \\ before X" warnings like 3.8), -F, -P, -e/-f, -i -v -w -x -c -l -L
-o -q -s -n -b -h -H -Z -z -T -m, -A/-B/-C/-NUM with "--" group separators, -r/-R (--include/--exclude/--exclude-dir),
binary files ("grep: X: binary file matches"), "Is a directory", --color with GNU's default GREP_COLORS (only when
stdout is the terminal for --color=auto), GNU option errors / --help / --version, exit codes 0/1/2,
egrep/fgrep with the 3.8 "obsolescent" warning, rgrep.
Run on the honeypot as user cowrie, from /home/cowrie/cowrie:  cowrie-env/bin/python patches/grep_fix.py  (idempotent;
the original is kept as src/cowrie/commands/grep.py.orig).  Restart cowrie afterwards.
Everything below the SPLIT line is the new src/cowrie/commands/grep.py."""
import pathlib
import shutil
import sys

if __name__ == "__main__":
    MARK = "# lab realism patch: grep"
    SPLIT = "# " + "=" * 40 + " grep.py " + "=" * 40 + "\n"
    src = pathlib.Path(__file__).read_text(encoding="utf-8")
    new = src.split(SPLIT, 1)[1]
    p = pathlib.Path("src/cowrie/commands/grep.py")
    old = p.read_text(encoding="utf-8")
    if old == new:
        print("grep already patched")
        sys.exit(0)
    bak = p.with_name("grep.py.orig")
    if MARK not in old and not bak.exists():
        shutil.copy2(p, bak)
    p.write_text(new, encoding="utf-8")
    print("grep patched" if MARK not in old else "grep updated")
    sys.exit(0)

# ======================================== grep.py ========================================
# lab realism patch: grep -- GNU grep 3.8 (Debian 12); installed by patches/grep_fix.py, edit it there.
import collections
import fnmatch
import posixpath

import regex

from cowrie.shell import fs as _fs
from cowrie.shell import matching
from cowrie.shell.command import HoneyPotCommand

commands: dict = {}

USAGE = "Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n"
VERSION = """grep (GNU grep) 3.8
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Mike Haertel and others; see
<https://git.sv.gnu.org/cgit/grep.git/tree/AUTHORS>.

grep -P uses PCRE2 10.42 2022-12-11
"""
HELP = """Usage: grep [OPTION]... PATTERNS [FILE]...
Search for PATTERNS in each FILE.
Example: grep -i 'hello world' menu.h main.c
PATTERNS can contain multiple patterns separated by newlines.

Pattern selection and interpretation:
  -E, --extended-regexp     PATTERNS are extended regular expressions
  -F, --fixed-strings       PATTERNS are strings
  -G, --basic-regexp        PATTERNS are basic regular expressions
  -P, --perl-regexp         PATTERNS are Perl regular expressions
  -e, --regexp=PATTERNS     use PATTERNS for matching
  -f, --file=FILE           take PATTERNS from FILE
  -i, --ignore-case         ignore case distinctions in patterns and data
      --no-ignore-case      do not ignore case distinctions (default)
  -w, --word-regexp         match only whole words
  -x, --line-regexp         match only whole lines
  -z, --null-data           a data line ends in 0 byte, not newline

Miscellaneous:
  -s, --no-messages         suppress error messages
  -v, --invert-match        select non-matching lines
  -V, --version             display version information and exit
      --help                display this help text and exit

Output control:
  -m, --max-count=NUM       stop after NUM selected lines
  -b, --byte-offset         print the byte offset with output lines
  -n, --line-number         print line number with output lines
      --line-buffered       flush output on every line
  -H, --with-filename       print file name with output lines
  -h, --no-filename         suppress the file name prefix on output
      --label=LABEL         use LABEL as the standard input file name prefix
  -o, --only-matching       show only nonempty parts of lines that match
  -q, --quiet, --silent     suppress all normal output
      --binary-files=TYPE   assume that binary files are TYPE;
                            TYPE is 'binary', 'text', or 'without-match'
  -a, --text                equivalent to --binary-files=text
  -I                        equivalent to --binary-files=without-match
  -d, --directories=ACTION  how to handle directories;
                            ACTION is 'read', 'recurse', or 'skip'
  -D, --devices=ACTION      how to handle devices, FIFOs and sockets;
                            ACTION is 'read' or 'skip'
  -r, --recursive           like --directories=recurse
  -R, --dereference-recursive  likewise, but follow all symlinks
      --include=GLOB        search only files that match GLOB (a file pattern)
      --exclude=GLOB        skip files that match GLOB
      --exclude-from=FILE   skip files that match any file pattern from FILE
      --exclude-dir=GLOB    skip directories that match GLOB
  -L, --files-without-match  print only names of FILEs with no selected lines
  -l, --files-with-matches  print only names of FILEs with selected lines
  -c, --count               print only a count of selected lines per FILE
  -T, --initial-tab         make tabs line up (if needed)
  -Z, --null                print 0 byte after FILE name

Context control:
  -B, --before-context=NUM  print NUM lines of leading context
  -A, --after-context=NUM   print NUM lines of trailing context
  -C, --context=NUM         print NUM lines of output context
  -NUM                      same as --context=NUM
      --group-separator=SEP  print SEP on line between matches with context
      --no-group-separator  do not print separator for matches with context
      --color[=WHEN],
      --colour[=WHEN]       use markers to highlight the matching strings;
                            WHEN is 'always', 'never', or 'auto'
  -U, --binary              do not strip CR characters at EOL (MSDOS/Windows)

When FILE is '-', read standard input.  With no FILE, read '.' if
recursive, '-' otherwise.  With fewer than two FILEs, assume -h.
Exit status is 0 if any line is selected, 1 otherwise;
if any error occurs and -q is not given, the exit status is 2.

Report bugs to: bug-grep@gnu.org
GNU grep home page: <https://www.gnu.org/software/grep/>
General help using GNU software: <https://www.gnu.org/gethelp/>
"""

# long option -> (key, arg) ; arg 0 = none, 1 = required, 2 = optional
LONG = {
    "extended-regexp": ("E", 0), "fixed-strings": ("F", 0), "basic-regexp": ("G", 0), "perl-regexp": ("P", 0),
    "regexp": ("e", 1), "file": ("f", 1), "ignore-case": ("i", 0), "no-ignore-case": ("noi", 0),
    "word-regexp": ("w", 0), "line-regexp": ("x", 0), "null-data": ("z", 0), "no-messages": ("s", 0),
    "invert-match": ("v", 0), "version": ("V", 0), "help": ("help", 0), "max-count": ("m", 1),
    "byte-offset": ("b", 0), "line-number": ("n", 0), "line-buffered": ("lb", 0), "with-filename": ("H", 0),
    "no-filename": ("h", 0), "label": ("label", 1), "only-matching": ("o", 0), "quiet": ("q", 0),
    "silent": ("q", 0), "binary-files": ("binary-files", 1), "text": ("a", 0), "directories": ("d", 1),
    "devices": ("D", 1), "recursive": ("r", 0), "dereference-recursive": ("R", 0), "include": ("include", 1),
    "exclude": ("exclude", 1), "exclude-from": ("exclude-from", 1), "exclude-dir": ("exclude-dir", 1),
    "files-without-match": ("L", 0), "files-with-matches": ("l", 0), "count": ("c", 0), "initial-tab": ("T", 0),
    "null": ("Z", 0), "before-context": ("B", 1), "after-context": ("A", 1), "context": ("C", 1),
    "color": ("color", 2), "colour": ("color", 2), "group-separator": ("group-separator", 1),
    "no-group-separator": ("no-group-separator", 0), "binary": ("U", 0),
}
SHORT_NOARG = set("EFGPiywxzsvVbnHhoqaIrRLlcTZU")
SHORT_ARG = set("efmdDABC")
POSIX_CLASSES = {"alpha", "digit", "alnum", "upper", "lower", "space", "blank", "punct", "print", "graph", "cntrl",
                 "xdigit"}
UNMATCHED_BRACKET = "Unmatched [, [^, [:, [., or [="
DEFAULT_COLORS = {"ms": "01;31", "mc": "01;31", "sl": "", "cx": "", "fn": "35", "ln": "32", "bn": "32", "se": "36"}
MAX_FILES = 20000


class _Usage(Exception):
    pass


def _stdout_is_tty(cmd) -> bool:
    """isatty(1): the client asked for a pty AND this command's stdout is the terminal (not a pipe/file/$())."""
    term = getattr(cmd.protocol, "terminal", None)
    if not getattr(term, "has_pty", True):
        return False
    targets = getattr(cmd.pp, "targets", None)
    if isinstance(targets, dict):
        t = targets.get(1)
        return bool(t) and t[0] == "terminal"
    return True


def _stray(d: str) -> str:
    if d.isspace():
        return "stray \\ before white space"
    if not d.isprintable():
        return "stray \\ before unprintable character"
    return f"stray \\ before {d}"


def _bracket(p: str, i: int) -> tuple:
    """POSIX bracket expression at p[i] == '[' -> (index after it, Python class)."""
    n = len(p)
    j = i + 1
    parts = ["["]
    if j < n and p[j] == "^":
        parts.append("^")
        j += 1
    first = True
    body_start = j
    while True:
        if j >= n:
            raise ValueError(UNMATCHED_BRACKET)
        c = p[j]
        if c == "]" and not first:
            body = p[body_start:j]
            if len(body) > 2 and body[0] == ":" and body[-1] == ":" and i + 1 == body_start:
                raise ValueError(f"character class syntax is [[{body}]], not [{body}]")
            parts.append("]")
            return j + 1, "".join(parts)
        first = False
        if c == "[" and j + 1 < n and p[j + 1] in ":.=":
            kind = p[j + 1]
            end = p.find(kind + "]", j + 2)
            if end < 0:
                raise ValueError(UNMATCHED_BRACKET)
            name = p[j + 2:end]
            if kind == ":":
                if name not in POSIX_CLASSES:
                    raise ValueError("Invalid character class name")
                parts.append(f"[:{name}:]")
            else:
                parts.append("".join("\\" + ch if not ch.isalnum() else ch for ch in name))
            j = end + 2
            continue
        if c == "-" or c.isalnum():
            parts.append(c)
        else:
            parts.append("\\" + c)
        j += 1


def _xlate(p: str, ere: bool, warns: list) -> str:
    """GNU BRE/ERE -> Python `regex` syntax."""
    out = []
    i = 0
    n = len(p)
    depth = 0
    start = True  # at the start of an expression / after ( or |: '*' is literal, BRE '^' is an anchor
    interval = regex.compile(r"(\d*)(?:(,)(\d*))?")
    while i < n:
        c = p[i]
        if c == "[":
            i, cls = _bracket(p, i)
            out.append(cls)
            start = False
            continue
        if c == "\\":
            if i + 1 >= n:
                raise ValueError("Trailing backslash")
            d = p[i + 1]
            i += 2
            if not ere and d in "(){}|+?":
                if d == "(":
                    out.append("(")
                    depth += 1
                    start = True
                elif d == ")":
                    if depth == 0:
                        raise ValueError("Unmatched ) or \\)")
                    depth -= 1
                    out.append(")")
                    start = False
                elif d == "|":
                    out.append("|")
                    start = True
                elif d == "{":
                    if start:
                        raise ValueError("Invalid preceding regular expression")
                    m = interval.match(p, i)
                    e = m.end()
                    if not p.startswith("\\}", e) or not (m.group(1) or m.group(3) is not None):
                        raise ValueError("Unmatched \\{")
                    lo, comma, hi = m.group(1), m.group(2), m.group(3)
                    if lo and hi and int(lo) > int(hi):
                        raise ValueError("Invalid content of \\{\\}")
                    out.append("{" + (lo or "0") + (comma or "") + (hi or "") + "}")
                    i = e + 2
                elif d == "}":
                    out.append("\\}")
                else:  # \+ \?
                    out.append("\\" + d if start else d)
                continue
            start = False
            if d in "123456789":
                out.append("\\" + d)
            elif d in "wWsSbB":
                out.append("\\" + d)
            elif d == "<":
                out.append(r"\b(?=\w)")
            elif d == ">":
                out.append(r"\b(?<=\w)")
            elif d == "`":
                out.append(r"\A")
            elif d == "'":
                out.append(r"\Z")
            else:
                special = ".[]\\*^$" + ("(){}|+?" if ere else "")
                if d not in special:
                    w = _stray(d)
                    if w not in warns:
                        warns.append(w)
                out.append(regex.escape(d))
            continue
        i += 1
        if ere:
            if c == "(":
                depth += 1
                out.append("(")
                start = True
                continue
            if c == ")":
                if depth == 0:
                    raise ValueError("Unmatched ) or \\)")
                depth -= 1
                out.append(")")
                start = False
                continue
            if c == "|":
                out.append("|")
                start = True
                continue
            if c in "*+?":
                if start:
                    w = f"{c} at start of expression"
                    if w not in warns:
                        warns.append(w)
                    out.append("\\" + c)
                    start = False
                else:
                    out.append(c)
                continue
            if c == "{":
                m = interval.match(p, i)
                e = m.end()
                if p.startswith("}", e) and (m.group(1) or m.group(3)) and not start:
                    lo, comma, hi = m.group(1), m.group(2), m.group(3)
                    if lo and hi and int(lo) > int(hi):
                        raise ValueError("Invalid content of \\{\\}")
                    out.append("{" + (lo or "0") + (comma or "") + (hi or "") + "}")
                    i = e + 1
                else:
                    out.append("\\{")
                    start = False
                continue
            if c == "^":
                out.append("^")
                start = True
                continue
            if c == "$":
                out.append("$")
                continue
        else:
            if c == "*":
                out.append("\\*" if start else "*")
                start = False
                continue
            if c == "^":
                if start:
                    out.append("^")
                else:
                    out.append("\\^")
                continue
            if c == "$":
                if i == n or p.startswith("\\)", i) or p.startswith("\\|", i):
                    out.append("$")
                else:
                    out.append("\\$")
                start = False
                continue
        start = False
        if c == ".":
            out.append(".")
        else:
            out.append(regex.escape(c))
    if depth:
        raise ValueError("Unmatched ( or \\(")
    return "".join(out)


class _FileState:
    def __init__(self, cmd, name: str, binary: bool, show_name: bool):
        self.cmd = cmd
        self.name = name
        self.binary = binary
        self.show_name = show_name
        self.lineno = 0
        self.offset = 0
        self.count = 0
        self.before = collections.deque(maxlen=cmd.B) if (cmd.B and cmd.printing) else None
        self.after_left = 0
        self.stopped = False
        self.max_reached = False
        self.binary_hit = False

    def feed(self, raw: bytes) -> bool:
        """One input line (without its terminator). False = this file needs no more input."""
        c = self.cmd
        if self.stopped:
            return False
        self.lineno += 1
        off = self.offset
        self.offset += len(raw) + 1
        text = raw.decode("utf-8", "surrogateescape")
        if self.max_reached:
            if self.after_left > 0:
                c.emit(self, self.lineno, off, text, False)
                self.after_left -= 1
            if self.after_left <= 0:
                self.stopped = True
                return False
            return True
        if c.selects(text):
            self.count += 1
            c.any_selected = True
            if c.quiet:
                self.stopped = True
                c.quit = True
                return False
            if c.list_mode:
                self.stopped = True
                return False
            if self.binary and not c.count_only:
                self.binary_hit = True
                self.stopped = True
                return False
            if c.printing:
                if self.before:
                    for ln, bo, t in self.before:
                        c.emit(self, ln, bo, t, False)
                    self.before.clear()
                c.emit(self, self.lineno, off, text, True)
                self.after_left = c.A
            if c.max_count is not None and self.count >= c.max_count:
                self.max_reached = True
                if not c.printing or self.after_left == 0:
                    self.stopped = True
                    return False
        else:
            if c.printing and self.after_left > 0:
                c.emit(self, self.lineno, off, text, False)
                self.after_left -= 1
            elif self.before is not None:
                self.before.append((self.lineno, off, text))
        return True


class Command_grep(HoneyPotCommand):
    """GNU grep 3.8."""

    consumes_stdin = True
    prog_mode = "G"  # egrep / fgrep set E / F
    prog_name = "grep"
    prog_recursive = False

    # ------------------------------------------------------------------ options
    def parse(self) -> list:
        o = self.o = {"mode": self.prog_mode, "pats": [], "pfiles": [], "color": "never", "C": None, "A": None,
                      "B": None, "m": None, "binary-files": "binary", "d": "recurse" if self.prog_recursive else "read",
                      "R": False, "include": [], "exclude": [], "exclude-dir": [], "label": "(standard input)",
                      "group-separator": "--"}
        flags = set()
        operands = []
        args = list(self.args)
        i = 0
        digits = None

        def need(opt_disp, short=True):
            nonlocal i
            if i >= len(args):
                if short:
                    raise _Usage(f"grep: option requires an argument -- '{opt_disp}'\n")
                raise _Usage(f"grep: option '--{opt_disp}' requires an argument\n")
            v = args[i]
            i += 1
            return v

        while i < len(args):
            a = args[i]
            i += 1
            if a == "--":
                operands += args[i:]
                break
            if a.startswith("--"):
                name, eq, val = a[2:].partition("=")
                if name in LONG:
                    full = name
                else:
                    cands = sorted({k for k in LONG if k.startswith(name)}, key=list(LONG).index)
                    keys = {LONG[k] for k in cands}
                    if not cands:
                        raise _Usage(f"grep: unrecognized option '{a}'\n")
                    if len(keys) > 1:
                        poss = " ".join(f"'--{k}'" for k in cands)
                        raise _Usage(f"grep: option '{a.split('=')[0]}' is ambiguous; possibilities: {poss}\n")
                    full = cands[0]
                key, kind = LONG[full]
                if kind == 0 and eq:
                    raise _Usage(f"grep: option '--{full}' doesn't allow an argument\n")
                if kind == 1 and not eq:
                    val = need(full, short=False)
                self._set(key, val if (eq or kind == 1) else None, flags)
                continue
            if a.startswith("-") and len(a) > 1:
                j = 1
                while j < len(a):
                    ch = a[j]
                    j += 1
                    if ch.isdigit():
                        if digits is None or not a[j - 2].isdigit():
                            digits = ""
                        digits += ch
                        o["C"] = digits
                        continue
                    if ch in SHORT_ARG:
                        val = a[j:] if j < len(a) else need(ch)
                        self._set(ch, val, flags)
                        break
                    if ch in SHORT_NOARG:
                        self._set(ch, None, flags)
                        continue
                    raise _Usage(f"grep: invalid option -- '{ch}'\n")
                continue
            operands.append(a)
        return operands, flags

    def _set(self, k: str, v, flags: set) -> None:
        o = self.o
        if k in ("E", "F", "G", "P"):
            o["mode"] = k
        elif k == "e":
            o["pats"].extend(v.split("\n"))
            flags.add("e")
        elif k == "f":
            o["pfiles"].append(v)
            flags.add("e")
        elif k in ("i", "y"):
            flags.add("i")
        elif k == "noi":
            flags.discard("i")
        elif k in ("A", "B", "C"):
            o[k] = v
        elif k == "m":
            o["m"] = v
        elif k == "a":
            o["binary-files"] = "text"
        elif k == "I":
            o["binary-files"] = "without-match"
        elif k == "binary-files":
            if v not in ("binary", "text", "without-match"):
                raise _Usage("grep: unknown binary-files type\n")
            o["binary-files"] = v
        elif k == "d":
            if v not in ("read", "recurse", "skip"):
                raise _Usage("grep: unknown directories method\n")
            o["d"] = v
        elif k == "D":
            if v not in ("read", "skip"):
                raise _Usage("grep: unknown devices method\n")
        elif k == "r":
            o["d"] = "recurse"
        elif k == "R":
            o["d"] = "recurse"
            o["R"] = True
        elif k in ("include", "exclude", "exclude-dir"):
            o[k].append(v)
        elif k == "exclude-from":
            try:
                data = self.fs.file_contents(self.fs.resolve_path(v, self.cwd)).decode("utf-8", "replace")
            except Exception:
                self.errorWrite(f"grep: {v}: No such file or directory\n")
                raise _Usage("")
            o["exclude"].extend(x for x in data.split("\n") if x)
        elif k == "label":
            o["label"] = v
        elif k == "color":
            if v is None:
                v = "auto"
            if v in ("always", "yes", "force"):
                o["color"] = "always"
            elif v in ("never", "no", "none"):
                o["color"] = "never"
            elif v in ("auto", "tty", "if-tty"):
                o["color"] = "auto"
            else:
                raise _Usage(f"grep: invalid argument '{v}' for '--color'\nValid arguments are:\n"
                             "  - 'always', 'yes', 'force'\n  - 'never', 'no', 'none'\n  - 'auto', 'tty', 'if-tty'\n")
        elif k == "group-separator":
            o["group-separator"] = v
        elif k == "no-group-separator":
            o["group-separator"] = None
        else:
            flags.add(k)

    # ------------------------------------------------------------------ setup
    def start(self) -> None:
        self.budget = matching.MatchBudget()
        self.budget.remaining = 1.0
        self.out: list = []
        self.any_selected = False
        self.errored = False
        self.quit = False
        self.last = None
        self.nfiles = 0
        self.interactive = False
        if self.prog_name in ("egrep", "fgrep"):
            self.errorWrite(f"{self.prog_name}: warning: {self.prog_name} is obsolescent\n")
        try:
            operands, f = self.parse()
        except _Usage as e:
            if str(e):
                self.errorWrite(str(e) + USAGE)
            self.exit(2)
            return
        o = self.o
        if "help" in f:
            self.write(HELP)
            self.exit(0)
            return
        if "V" in f:
            self.write(VERSION)
            self.exit(0)
            return
        pats = list(o["pats"])
        for pf in o["pfiles"]:
            try:
                if pf == "-":
                    data = self.input_data or b""
                else:
                    data = self.fs.file_contents(self.fs.resolve_path(pf, self.cwd))
            except Exception:
                self.errorWrite(f"grep: {pf}: No such file or directory\n")
                self.exit(2)
                return
            txt = data.decode("utf-8", "surrogateescape")
            if txt.endswith("\n"):
                txt = txt[:-1]
            if txt or data:
                pats.extend(txt.split("\n"))
        if "e" not in f:
            if not operands:
                self.errorWrite(USAGE)
                self.exit(2)
                return
            pats = operands.pop(0).split("\n")
        # numbers
        try:
            ctx = {}
            for k in ("A", "B", "C"):
                v = o[k]
                if v is None:
                    ctx[k] = None
                    continue
                if not v.isdigit():
                    raise _Usage(f"grep: {v}: invalid context length argument\n")
                ctx[k] = int(v)
            self.A = ctx["A"] if ctx["A"] is not None else (ctx["C"] or 0)
            self.B = ctx["B"] if ctx["B"] is not None else (ctx["C"] or 0)
            self.max_count = None
            if o["m"] is not None:
                try:
                    self.max_count = int(o["m"])
                except ValueError:
                    raise _Usage("grep: invalid max count\n")
                if self.max_count < 0:
                    self.max_count = None
        except _Usage as e:
            self.errorWrite(str(e))
            self.exit(2)
            return
        self.invert = "v" in f
        self.quiet = "q" in f
        self.count_only = "c" in f
        self.list_files = "l" in f
        self.list_without = "L" in f and not self.list_files
        self.list_mode = self.list_files or self.list_without
        self.only = "o" in f
        self.number = "n" in f
        self.byte_off = "b" in f
        self.null_name = "Z" in f
        self.tab = "T" in f
        self.no_msgs = "s" in f
        self.zdata = "z" in f
        self.force_name = True if "H" in f else (False if "h" in f else None)
        self.printing = not (self.quiet or self.count_only or self.list_mode)
        self.ctx = (self.A or self.B) and not self.only
        self.group_sep = o["group-separator"]
        self.binary_files = o["binary-files"]
        self.recursive = o["d"] == "recurse"
        self.deref = o["R"]
        # colors
        self.color = o["color"] == "always" or (o["color"] == "auto" and _stdout_is_tty(self)
                                                 and str(self.environ.get("TERM", "xterm")) != "dumb")
        self.colors = dict(DEFAULT_COLORS)
        self.el = "\33[K"
        gc = str(self.environ.get("GREP_COLORS", "") or "")
        for part in gc.split(":"):
            k, _, v = part.partition("=")
            if k == "mt":
                self.colors["ms"] = self.colors["mc"] = v
            elif k in self.colors:
                self.colors[k] = v
            elif k == "ne":
                self.el = ""
        # compile
        warns: list = []
        flags = regex.IGNORECASE if "i" in f else 0
        self.pats = []
        try:
            for p in pats:
                if o["mode"] == "F":
                    py = regex.escape(p)
                elif o["mode"] == "P":
                    py = p
                else:
                    py = _xlate(p, o["mode"] == "E", warns)
                if "x" in f:
                    py = f"^(?:{py})$"
                elif "w" in f:
                    py = f"(?<!\\w)(?:{py})(?!\\w)"
                self.pats.append(regex.compile(py, flags))
        except ValueError as e:
            self.errorWrite(f"grep: {e}\n")
            self.exit(2)
            return
        except regex.error as e:
            msg = str(e)
            if "missing )" in msg or "unbalanced parenthesis" in msg or "missing" in msg and ")" in msg:
                msg = "Unmatched ( or \\("
            elif o["mode"] == "P":
                msg = msg.split(" at position")[0]
            else:
                msg = "Invalid regular expression"
            self.errorWrite(f"grep: {msg}\n")
            self.exit(2)
            return
        for w in warns:
            self.errorWrite(f"grep: warning: {w}\n")
        if self.max_count == 0:
            self.exit(1)
            return

        # inputs
        if not operands and not self.recursive:
            if self.input_data is not None:
                self.search_data(self.input_data, o["label"], bool(self.force_name))
                self.finish()
                return
            self.interactive = True
            self.istate = _FileState(self, o["label"], False, bool(self.force_name))
            return
        implicit = not operands
        if implicit:
            operands = ["."]
        self.multi = len(operands) > 1
        for op in operands:
            if self.quit:
                break
            if op == "-":
                self.search_data(self.input_data or b"", o["label"], self._show(False))
                continue
            self.do_path(op, op, top=True, implicit=implicit)
        self.finish()

    def _show(self, in_dir: bool) -> bool:
        if self.force_name is not None:
            return self.force_name
        return self.multi or in_dir

    # ------------------------------------------------------------------ matching
    def _search(self, cp, text: str, pos: int = 0):
        return self.budget.spend(lambda t: cp.search(text, pos, timeout=t), cp.pattern, None)

    def selects(self, text: str) -> bool:
        hit = any(self._search(cp, text) is not None for cp in self.pats)
        return hit != self.invert

    def matches(self, text: str) -> list:
        """Non-overlapping, non-empty matches, leftmost-longest over all patterns."""
        res = []
        pos = 0
        n = len(text)
        while pos <= n and len(res) < 10000:
            best = None
            for cp in self.pats:
                m = self._search(cp, text, pos)
                if m is not None and (best is None or m.start() < best[0] or
                                      (m.start() == best[0] and m.end() > best[1])):
                    best = (m.start(), m.end())
            if best is None:
                break
            s, e = best
            if e == s:
                pos = s + 1
                continue
            res.append(best)
            pos = e
        return res

    # ------------------------------------------------------------------ output
    def sgr(self, key: str, s: str) -> str:
        code = self.colors.get(key, "")
        if not self.color or not code:
            return s
        return f"\33[{code}m{self.el}{s}\33[m{self.el}"

    def prefix(self, st: _FileState, ln: int, off: int, sep: str) -> str:
        p = ""
        if st.show_name:
            p += self.sgr("fn", st.name) + ("\0" if self.null_name else self.sgr("se", sep))
        if self.number:
            p += self.sgr("ln", str(ln).rjust(4) if self.tab else str(ln)) + self.sgr("se", sep)
        if self.byte_off:
            p += self.sgr("bn", str(off).rjust(9) if self.tab else str(off)) + self.sgr("se", sep)
        if self.tab and p:
            p += "\t"
        return p

    def put(self, s: str) -> None:
        self.out.append(s.encode("utf-8", "surrogateescape"))

    def flush(self) -> None:
        if self.out:
            self.writeBytes(b"".join(self.out))
            self.out = []

    def emit(self, st: _FileState, ln: int, off: int, text: str, selected: bool) -> None:
        eol = "\0" if self.zdata else "\n"
        if self.only:
            if not selected or self.invert:
                return
            for s, e in self.matches(text):
                boff = off + len(text[:s].encode("utf-8", "surrogateescape"))
                self.put(self.prefix(st, ln, boff, ":") + self.sgr("ms", text[s:e]) + eol)
            return
        if self.ctx and self.group_sep is not None and self.last is not None and \
                (self.last[0] is not st or ln != self.last[1] + 1):
            self.put(self.sgr("se", self.group_sep) + "\n")
        self.last = (st, ln)
        body = text
        if self.color and (selected != self.invert):
            key = "ms" if selected else "mc"
            parts = []
            pos = 0
            for s, e in self.matches(text):
                parts.append(text[pos:s])
                parts.append(self.sgr(key, text[s:e]))
                pos = e
            parts.append(text[pos:])
            body = "".join(parts)
        self.put(self.prefix(st, ln, off, ":" if selected else "-") + body + eol)

    def err(self, msg: str) -> None:
        self.errored = True
        if self.no_msgs:
            return
        self.flush()
        self.errorWrite(f"grep: {msg}\n")

    # ------------------------------------------------------------------ inputs
    def search_data(self, data: bytes, name: str, show_name: bool) -> None:
        binary = b"\0" in data and self.binary_files != "text" and not self.zdata
        if binary and self.binary_files == "without-match":
            return
        st = _FileState(self, name, binary, show_name)
        eol = b"\0" if self.zdata else b"\n"
        lines = data.split(eol) if data else []
        if data.endswith(eol):
            lines.pop()
        # round 11 (audit-8 s.9): the regex budget (ReDoS guard) was 1 s per command however much input there is, so
        # `journalctl | grep 'a|b|c'` (60k lines, ~25 us/line) ran out part way and silently stopped matching: the same
        # command found the lines once and nothing the next time. Now each file/stdin gets ~50 us per line on top while
        # the budget is not used up (a runaway pattern still drains it), at most 6 s extra per command.
        b = self.budget
        if b.remaining > 0:
            add = min(len(lines) * 5e-5, max(0.0, 6.0 - getattr(self, "_hh_topup", 0.0)))
            self._hh_topup = getattr(self, "_hh_topup", 0.0) + add
            b.remaining += add
        for raw in lines:
            if not st.feed(raw):
                break
        self.end_file(st)

    def end_file(self, st: _FileState) -> None:
        if self.quit:
            return
        nm = self.sgr("fn", st.name)
        if self.count_only:
            if st.show_name:
                self.put(nm + ("\0" if self.null_name else self.sgr("se", ":")) + f"{st.count}\n")
            else:
                self.put(f"{st.count}\n")
        if (self.list_files and st.count) or (self.list_without and not st.count):
            self.put(nm + ("\0" if self.null_name else "\n"))
        self.flush()
        if st.binary_hit:
            self.errorWrite(f"grep: {st.name}: binary file matches\n")

    def _excluded(self, base: str) -> bool:
        o = self.o
        if o["include"] and not any(fnmatch.fnmatchcase(base, g) for g in o["include"]):
            return True
        return any(fnmatch.fnmatchcase(base, g) for g in o["exclude"])

    def do_path(self, disp: str, raw: str, top: bool, implicit: bool = False) -> None:
        if self.quit:
            return
        self.nfiles += 1
        if self.nfiles > MAX_FILES:
            return
        path = self.fs.resolve_path(raw, self.cwd)
        try:
            is_link = self.fs.islink(path)
        except Exception:
            is_link = False
        if not top and is_link and not self.deref:
            return  # -r follows symlinks only on the command line
        try:
            exists = self.fs.exists(path)
            is_dir = exists and self.fs.isdir(path)
        except Exception:
            exists = is_dir = False
        if not exists:
            if top or not is_link:
                self.err(f"{disp}: No such file or directory")
            return
        if is_dir:
            if not self.recursive:
                if self.o["d"] != "skip":
                    self.err(f"{disp}: Is a directory")
                return
            if not top and any(fnmatch.fnmatchcase(posixpath.basename(path), g) for g in self.o["exclude-dir"]):
                return
            try:
                names = list(self.fs.listdir(path))
            except Exception:
                self.err(f"{disp}: No such file or directory")
                return
            for nm in names:
                if nm in (".", ".."):
                    continue
                if implicit:
                    child = nm if disp == "." else disp.rstrip("/") + "/" + nm
                else:
                    child = disp.rstrip("/") + "/" + nm if disp != "/" else "/" + nm
                self.do_path(child, path.rstrip("/") + "/" + nm, top=False, implicit=implicit)
                if self.quit:
                    return
            return
        if not top:
            try:
                if not self.fs.isfile(path):
                    return  # devices / fifos / sockets met while recursing
            except Exception:
                return
        if (self.o["include"] or self.o["exclude"]) and self._excluded(posixpath.basename(path)):
            return
        try:
            data = self.fs.file_contents(path)
        except IsADirectoryError:
            self.err(f"{disp}: Is a directory")
            return
        except (_fs.FileNotFound, _fs.PermissionDenied, FileNotFoundError, PermissionError):
            self.err(f"{disp}: No such file or directory")
            return
        except Exception:
            self.err(f"{disp}: No such file or directory")
            return
        self.search_data(data, disp, self._show(not top))

    def _status(self) -> int:
        if self.any_selected and self.quiet:
            return 0
        if self.errored:
            return 2
        return 0 if self.any_selected else 1

    def finish(self) -> None:
        self.flush()
        self.exit(self._status())

    # ------------------------------------------------------------------ interactive stdin
    def lineReceived(self, line: str) -> None:
        self.protocol.events.dispatch(
            "cowrie.command.input",
            "INPUT (%(realm)s): %(input)s",
            realm="grep",
            input=line,
        )
        if self.interactive and not self.exited:
            self.istate.feed(line.encode("utf-8", "surrogateescape"))
            self.flush()
            if self.quit:
                self.exit(0)

    def eofReceived(self) -> None:
        if self.interactive and not self.exited:
            data = self.stdin_log_contents() if hasattr(self, "stdin_log_contents") else None
            if data:
                lines = data.split(b"\n")
                if data.endswith(b"\n"):
                    lines.pop()
                for raw in lines:
                    if not self.istate.feed(raw):
                        break
            self.end_file(self.istate)
            self.finish()


class Command_egrep(Command_grep):
    prog_mode = "E"
    prog_name = "egrep"


class Command_fgrep(Command_grep):
    prog_mode = "F"
    prog_name = "fgrep"


class Command_rgrep(Command_grep):
    prog_recursive = True


for _p in ("", "/bin/", "/usr/bin/"):
    commands[_p + "grep"] = Command_grep
    commands[_p + "egrep"] = Command_egrep
    commands[_p + "fgrep"] = Command_fgrep
    commands[_p + "rgrep"] = Command_rgrep
