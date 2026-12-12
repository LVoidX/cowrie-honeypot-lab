# lab realism patch 2026-12-10: the bash builtins stock Cowrie lacks (a blind audit saw "command not found" for them).
# Adds, matching Debian 12 / bash 5.2.15 (interactive login shell):
#   type hash alias unalias umask declare typeset local readonly let shopt source . getopts wait fg bg disown
#   times pushd popd dirs mapfile readarray fc builtin enable compgen complete compopt caller bind
#   plus the external tty and stty (coreutils 9.1).
# State lives on the owning shell object (shell.hh_bits: aliases, dirstack, umask, shopt, attributes, ...).
# The hash table is the existing shell.hh_hash (name -> hits) filled by shell_basics.py.
# Known gaps: aliases are stored/listed but not expanded when typed; readonly/-i/-l/-u attributes are recorded and
# printed but not enforced on later plain assignments; arrays are not modelled; `source` runs the file in a child
# shell (variables it sets do not persist); function bodies print as ":" (the shell keeps no source text).
# Installed as src/cowrie/commands/shellbits.py. Add "shellbits" to command_modules in src/cowrie/commands/__init__.py
# just BEFORE "netfw" (later entries override earlier ones, so it replaces the stub no-op alias/umask in base.py).
from __future__ import annotations

import re
import time

from cowrie.shell import arithmetic as _arith_mod
from cowrie.shell.arithmetic import ArithmeticExpansionError
from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.pipe import BASH_BUILTINS

commands = {}

KEYWORDS = ("!", "[[", "]]", "{", "}", "case", "coproc", "do", "done", "elif", "else", "esac", "fi", "for",
            "function", "if", "in", "select", "then", "time", "until", "while")
BUILTINS = sorted(set(BASH_BUILTINS) | {"compopt"})
SPECIAL_BUILTINS = (".", ":", "break", "continue", "eval", "exec", "exit", "export", "readonly", "return", "set",
                    "shift", "source", "times", "trap", "unset")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_ASSIGN = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(\+?)=(.*)\Z", re.S)


def evaluate(expr, lookup):
    """round 9: always the current cowrie.shell.arithmetic.evaluate (hh_r9's bash 5.2 evaluator)."""
    return _arith_mod.evaluate(expr, lookup)

SHOPT_OPTS = (
    "autocd assoc_expand_once cdable_vars cdspell checkhash checkjobs checkwinsize cmdhist compat31 compat32 "
    "compat40 compat41 compat42 compat43 compat44 complete_fullquote direxpand dirspell dotglob execfail "
    "expand_aliases extdebug extglob extquote failglob force_fignore globasciiranges globskipdots globstar "
    "gnu_errfmt histappend histreedit histverify hostcomplete huponexit inherit_errexit interactive_comments "
    "lastpipe lithist localvar_inherit localvar_unset login_shell mailwarn no_empty_cmd_completion nocaseglob "
    "nocasematch noexpand_translation nullglob patsub_replacement progcomp progcomp_alias promptvars "
    "restricted_shell shift_verbose sourcepath varredir_close xpg_echo"
).split()
SHOPT_ON = set(
    "checkwinsize cmdhist complete_fullquote expand_aliases extglob extquote force_fignore globasciiranges "
    "globskipdots hostcomplete interactive_comments login_shell patsub_replacement progcomp promptvars "
    "sourcepath".split()
)
SET_O_OPTS = (
    "allexport braceexpand emacs errexit errtrace functrace hashall histexpand history ignoreeof "
    "interactive-comments keyword monitor noclobber noexec noglob nolog notify nounset onecmd physical "
    "pipefail posix privileged verbose vi xtrace"
).split()
SET_O_ON = {"braceexpand", "emacs", "hashall", "histexpand", "history", "interactive-comments", "monitor"}

# Debian 12 skel .bashrc (non-root); root's .bashrc defines none
DEFAULT_ALIASES = {
    "egrep": "egrep --color=auto",
    "fgrep": "fgrep --color=auto",
    "grep": "grep --color=auto",
    "ls": "ls --color=auto",
}

READLINE_FUNCS = (
    "abort accept-line alias-expand-line arrow-key-prefix backward-byte backward-char backward-delete-char "
    "backward-kill-line backward-kill-word backward-word beginning-of-history beginning-of-line "
    "bracketed-paste-begin call-last-kbd-macro capitalize-word character-search character-search-backward "
    "clear-display clear-screen complete complete-command complete-filename complete-hostname "
    "complete-into-braces complete-username complete-variable copy-backward-word copy-forward-word "
    "copy-region-as-kill dabbrev-expand delete-char delete-char-or-list delete-horizontal-space "
    "digit-argument display-shell-version do-lowercase-version downcase-word dump-functions dump-macros "
    "dump-variables dynamic-complete-history edit-and-execute-command emacs-editing-mode end-kbd-macro "
    "end-of-history end-of-line exchange-point-and-mark forward-backward-delete-char forward-byte "
    "forward-char forward-search-history forward-word glob-complete-word glob-expand-word glob-list-expansions "
    "history-and-alias-expand-line history-expand-line history-search-backward history-search-forward "
    "history-substring-search-backward history-substring-search-forward insert-comment insert-completions "
    "insert-last-argument kill-line kill-region kill-whole-line kill-word magic-space menu-complete "
    "menu-complete-backward next-history next-screen-line non-incremental-forward-search-history "
    "non-incremental-forward-search-history-again non-incremental-reverse-search-history "
    "non-incremental-reverse-search-history-again old-menu-complete operate-and-get-next overwrite-mode "
    "possible-command-completions possible-completions possible-filename-completions "
    "possible-hostname-completions possible-username-completions possible-variable-completions "
    "previous-history previous-screen-line print-last-kbd-macro quoted-insert re-read-init-file "
    "redraw-current-line reverse-search-history revert-line self-insert set-mark shell-backward-kill-word "
    "shell-backward-word shell-expand-line shell-forward-word shell-kill-word shell-transpose-words "
    "skip-csi-sequence start-kbd-macro tab-insert tilde-expand transpose-chars transpose-words undo "
    "universal-argument unix-filename-rubout unix-line-discard unix-word-rubout upcase-word yank "
    "yank-last-arg yank-nth-arg yank-pop"
).split()


# ---------------------------------------------------------------- helpers

def _state(shell):
    st = shell.__dict__.get("hh_bits")
    if st is None:
        st = shell.__dict__["hh_bits"] = {
            "aliases": None, "dirstack": [], "umask": 0o022, "shopt": None, "setopts": None,
            "attrs": {}, "sp": 0, "getopts_last": None, "complete": {},
        }
    return st


def _fnv(name: str) -> int:
    """bash's hash_string (FNV-1, 32 bit); used to order the command hash table like bash does."""
    h = 2166136261
    for ch in name.encode():
        h = (h * 16777619) & 0xFFFFFFFF
        h ^= ch
    return h


def _dq(value: str) -> str:
    """Value as `declare -p` prints it."""
    if any((ord(c) < 32 and c != "\n") or ord(c) == 127 for c in value):
        out = []
        for c in value:
            if c == "\x1b":
                out.append("\\E")
            elif c == "\t":
                out.append("\\t")
            elif c == "'":
                out.append("\\'")
            elif c == "\\":
                out.append("\\\\")
            elif ord(c) < 32 or ord(c) == 127:
                out.append("\\%03o" % ord(c))
            else:
                out.append(c)
        return "$'" + "".join(out) + "'"
    return '"' + re.sub(r'(["\\$`])', r"\\\1", value) + '"'


def _sq(value: str) -> str:
    """Single-quote quoting as `alias` prints it."""
    return "'" + value.replace("'", "'\\''") + "'"


def _akey(key: str) -> str:
    """An associative array key as declare -p prints it."""
    if re.fullmatch(r"[A-Za-z0-9_@%+=:,./~^-]+", key):
        return key
    return _dq(key)


def _setq(value: str) -> str:
    """Quoting used by plain `declare` / `set` listings."""
    if value == "":
        return ""
    if re.fullmatch(r"[A-Za-z0-9_@%+=:,./~^-]+", value):
        return value
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        return _dq(value)
    return _sq(value)


class Base(HoneyPotCommand):
    """Shared helpers for the builtins in this module."""

    def pre(self) -> str:
        return self.shell.error_prefix()

    def err(self, msg: str, code: int | None = None) -> None:
        self.errorWrite(f"{self.pre()}{msg}\n")
        if code is not None:
            self.exit_code = code

    def usage(self, name: str, text: str) -> None:
        self.errorWrite(f"{name}: usage: {text}\n")

    def bad_option(self, name: str, opt: str, usage: str) -> None:
        self.err(f"{name}: {opt}: invalid option")
        self.usage(name, usage)
        self.exit_code = 2

    @property
    def owner(self):
        """The shell that owns the state: self.shell, or the shell around it when that one is a transient
        child (pipeline stage, $(...) or (...) group, which carry a `done` Deferred)."""
        sh = self.shell
        stack = [x for x in self.protocol.cmdstack if hasattr(x, "queue_line")]
        try:
            i = stack.index(sh)
        except ValueError:
            return sh
        while i > 0 and getattr(stack[i], "done", None) is not None:
            i -= 1
        return stack[i]

    @property
    def interactive(self) -> bool:
        return bool(self.owner.interactive)

    @property
    def st(self):
        return _state(self.owner)

    @property
    def is_root(self) -> bool:
        return self.user.get("uid", 0) == 0

    def home(self) -> str:
        return self.environ.get("HOME") or self.user.get("home") or "/"

    def get_var(self, name: str):
        try:
            return self.shell.get_variable(name)
        except Exception:
            return self.environ.get(name)

    def aliases(self) -> dict:
        st = self.st
        if st["aliases"] is None:
            al = {}
            if self.interactive and not self.is_root:
                al = dict(DEFAULT_ALIASES)
                try:
                    rc = self.fs.file_contents(f"{self.home()}/.bashrc").decode(errors="replace")
                    found = {}
                    for m in re.finditer(r"^[ \t]*alias[ \t]+([^=\s]+)='([^']*)'", rc, re.M):
                        found[m.group(1)] = m.group(2)
                    if found:
                        al = found
                except Exception:
                    pass
            st["aliases"] = al
        return st["aliases"]

    def path_dirs(self) -> list[str]:
        p = self.environ.get("PATH")
        if p is None:
            p = self.get_var("PATH") or ""
        return p.split(":")

    def find_files(self, name: str, first: bool = False) -> list[str]:
        out = []
        for d in self.path_dirs():
            if d == "":
                d = "."
            cand = (d.rstrip("/") or "") + "/" + name
            try:
                full = self.fs.resolve_path(cand, self.cwd)
                if self.fs.isfile(full) and self.fs.is_executable(full, self.user["uid"], self.user["gid"]):
                    if cand not in out:
                        out.append(cand)
                        if first:
                            break
            except Exception:
                continue
        return out

    def is_function(self, name: str) -> bool:
        return name in getattr(self.shell, "functions", {})

    def in_function(self) -> bool:
        pend = getattr(self.shell, "cmdpending", None) or []
        return any(type(x).__name__ == "_Continuation" for x in pend)

    def func_text(self, name: str) -> str:
        return f"{name} () \n{{ \n    :\n}}"

    def valid_name(self, name: str) -> bool:
        return bool(_NAME.fullmatch(name))


# ---------------------------------------------------------------- type / hash / alias

class Command_type(Base):
    def call(self) -> None:
        args = list(self.args)
        flags = set()
        while args and args[0].startswith("-") and args[0] != "-":
            a = args.pop(0)
            if a == "--":
                break
            for ch in a[1:]:
                if ch not in "tpPaf":
                    self.bad_option("type", f"-{ch}", "type [-afptP] name [name ...]")
                    return
                flags.add(ch)
        for name in args:
            if not self.describe(name, flags):
                self.exit_code = 1

    def describe(self, name: str, flags: set) -> bool:
        short = "t" in flags
        path_only = "p" in flags or "P" in flags
        allm = "a" in flags
        found = False
        out = self.write
        if "/" in name:
            full = self.fs.resolve_path(name, self.cwd)
            if self.fs.isfile(full) and self.fs.is_executable(full, self.user["uid"], self.user["gid"]):
                if short:
                    out("file\n")
                elif path_only:
                    out(f"{name}\n")
                else:
                    out(f"{name} is {name}\n")
                return True
            if not short and not path_only:
                self.err(f"type: {name}: not found")
            return False
        if "P" not in flags:
            al = self.aliases()
            shadowed = False
            if self.interactive and name in al and "p" not in flags:
                found = True
                out("alias\n" if short else f"{name} is aliased to `{al[name]}'\n")
                if not allm:
                    return True
            if name in KEYWORDS and "p" not in flags:
                found = True
                out("keyword\n" if short else f"{name} is a shell keyword\n")
                if not allm:
                    return True
            if "f" not in flags and "p" not in flags and self.is_function(name):
                found = True
                out("function\n" if short else f"{name} is a function\n{self.func_text(name)}\n")
                if not allm:
                    return True
            if name in BUILTINS and "p" not in flags:
                found = True
                out("builtin\n" if short else f"{name} is a shell builtin\n")
                if not allm:
                    return True
            if "p" in flags and (name in KEYWORDS or name in BUILTINS or self.is_function(name)
                                 or (self.interactive and name in al)):
                shadowed = True
            if shadowed and not allm:
                return True
        hashed = self.shell.__dict__.get("hh_hash", {})
        paths = self.find_files(name, first=not allm)
        if paths:
            if short:
                out("file\n")
            elif path_only:
                for p in paths:
                    out(p + "\n")
            elif name in hashed and not allm:
                out(f"{name} is hashed ({paths[0]})\n")
            else:
                for p in paths:
                    out(f"{name} is {p}\n")
            return True
        if found:
            return True
        if not short and not path_only:
            self.err(f"type: {name}: not found")
        return False


class Command_hash(Base):
    USAGE = "hash [-lr] [-p pathname] [-dt] [name ...]"

    def table(self) -> list[tuple[str, int, str]]:
        h = self.shell.__dict__.setdefault("hh_hash", {})
        rows = []
        for i, (name, hits) in enumerate(h.items()):
            paths = self.find_files(name, first=True)
            if not paths:
                continue
            rows.append((name, hits, paths[0], i))
        # bash walks 256 buckets in order, newest entry first inside one bucket
        rows.sort(key=lambda r: (_fnv(r[0]) & 255, -r[3]))
        return [(n, hts, p) for n, hts, p, _ in rows]

    def call(self) -> None:
        args = list(self.args)
        o = {"l": False, "r": False, "d": False, "t": False, "p": None}
        while args and args[0].startswith("-") and args[0] != "-":
            a = args.pop(0)
            if a == "--":
                break
            i = 1
            while i < len(a):
                ch = a[i]
                if ch == "p":
                    rest = a[i + 1:]
                    if rest:
                        o["p"] = rest
                    elif args:
                        o["p"] = args.pop(0)
                    else:
                        self.err("hash: -p: option requires an argument")
                        self.usage("hash", self.USAGE)
                        self.exit_code = 2
                        return
                    break
                if ch in "lrdt":
                    o[ch] = True
                else:
                    self.bad_option("hash", f"-{ch}", self.USAGE)
                    return
                i += 1
        h = self.shell.__dict__.setdefault("hh_hash", {})
        if o["r"]:
            h.clear()
            if not args:
                return
        if o["p"] is not None:
            if not args:
                self.err("hash: usage: hash [-lr] [-p pathname] [-dt] [name ...]", 2)
                return
            h[args[0]] = 0
            return
        if o["d"]:
            for n in args:
                if n in h:
                    del h[n]
                else:
                    self.err(f"hash: {n}: not found", 1)
            return
        if o["t"]:
            if not args:
                self.err("hash: -t: option requires a name argument", 1)
                return
            for n in args:
                p = self.find_files(n, first=True) if n in h else []
                if p:
                    self.write(f"{n}\t{p[0]}\n" if len(args) > 1 else f"{p[0]}\n")
                else:
                    self.err(f"hash: {n}: not found", 1)
            return
        if not args:
            rows = self.table()
            if o["l"]:
                for n, _, p in rows:
                    self.write(f"builtin hash -p {p} {n}\n")
                return
            if not rows:
                self.write("hash: hash table empty\n")
                return
            self.write("hits\tcommand\n")
            for n, hits, p in rows:
                self.write(f"{hits:4d}\t{p}\n")
            return
        for n in args:
            if "/" in n:
                continue
            if self.find_files(n, first=True):
                h.setdefault(n, 0)
            else:
                self.err(f"hash: {n}: not found", 1)


class Command_alias(Base):
    USAGE = "alias [-p] [name[=value] ... ]"

    def call(self) -> None:
        args = list(self.args)
        al = self.aliases()
        while args and args[0].startswith("-") and args[0] != "-":
            a = args.pop(0)
            if a == "--":
                break
            if a != "-p":
                self.bad_option("alias", a[:2], self.USAGE)
                return
        if not args:
            for k in sorted(al):
                self.write(f"alias {k}={_sq(al[k])}\n")
            return
        for a in args:
            if "=" in a:
                k, v = a.split("=", 1)
                if not k or any(c in k for c in " \t\n/$`\"'\\|&;()<>*?[]!#="):
                    self.err(f"alias: `{k}': invalid alias name", 1)
                    continue
                al[k] = v
            elif a in al:
                self.write(f"alias {a}={_sq(al[a])}\n")
            else:
                self.err(f"alias: {a}: not found", 1)


class Command_unalias(Base):
    USAGE = "unalias [-a] name [name ...]"

    def call(self) -> None:
        args = list(self.args)
        al = self.aliases()
        while args and args[0].startswith("-") and args[0] != "-":
            a = args.pop(0)
            if a == "--":
                break
            if a == "-a":
                al.clear()
                return
            self.bad_option("unalias", a[:2], self.USAGE)
            return
        if not args:
            self.usage("unalias", self.USAGE)
            self.exit_code = 2
            return
        for a in args:
            if a in al:
                del al[a]
            else:
                self.err(f"unalias: {a}: not found", 1)


# ---------------------------------------------------------------- umask

class Command_umask(Base):
    USAGE = "umask [-p] [-S] [mode]"

    def call(self) -> None:
        st = self.st
        args = list(self.args)
        sym = pr = False
        while args and args[0].startswith("-") and len(args[0]) > 1 and not args[0][1].isdigit():
            a = args.pop(0)
            if a == "--":
                break
            for ch in a[1:]:
                if ch == "S":
                    sym = True
                elif ch == "p":
                    pr = True
                else:
                    self.bad_option("umask", f"-{ch}", self.USAGE)
                    return
        cur = st["umask"]
        if not args:
            if sym:
                self.write(self.symbolic(cur) + "\n")
            elif pr:
                self.write(f"umask {cur:04o}\n")
            else:
                self.write(f"{cur:04o}\n")
            return
        v = args[0]
        if v.isdigit():
            if any(c in "89" for c in v) or int(v, 8) > 0o777:
                self.err(f"umask: {v}: octal number out of range", 1)
                return
            st["umask"] = int(v, 8)
            return
        perm = 0o777 & ~cur
        try:
            for clause in v.split(","):
                m = re.fullmatch(r"([ugoa]*)([-+=])([rwxXst]*|[ugo])", clause)
                if not m:
                    raise ValueError
                who, op, what = m.groups()
                who = who or "a"
                bits = 0
                if what in ("u", "g", "o"):
                    bits = (perm >> {"u": 6, "g": 3, "o": 0}[what]) & 7
                else:
                    for c in what:
                        bits |= {"r": 4, "w": 2, "x": 1, "X": 1}.get(c, 0)
                for w in ("ugo" if "a" in who else who):
                    sh = {"u": 6, "g": 3, "o": 0}[w]
                    mask = 7 << sh
                    if op == "=":
                        perm = (perm & ~mask) | (bits << sh)
                    elif op == "+":
                        perm |= bits << sh
                    else:
                        perm &= ~(bits << sh)
        except ValueError:
            self.err(f"umask: `{v[:1]}': invalid symbolic mode character", 1)
            return
        st["umask"] = 0o777 & ~perm

    @staticmethod
    def symbolic(m: int) -> str:
        p = 0o777 & ~m
        parts = []
        for w, sh in (("u", 6), ("g", 3), ("o", 0)):
            b = (p >> sh) & 7
            parts.append(f"{w}=" + ("r" if b & 4 else "") + ("w" if b & 2 else "") + ("x" if b & 1 else ""))
        return ",".join(parts)


# ---------------------------------------------------------------- declare family

ATTR_ORDER = "aAilnrtux"


class Command_declare(Base):
    cmdname = "declare"
    usage_text = "declare [-aAfFgiIlnrtux] [name[=value] ...] or declare -p [-aAfFilnrtux] [name ...]"
    force_local = False

    def stack_dirs(self) -> list[str]:
        return [self.shell.cwd, *self.st["dirstack"]]

    def bashopts(self) -> str:
        sh = Command_shopt.table(self)
        return ":".join(n for n in SHOPT_OPTS if sh.get(n))

    def special_vars(self) -> dict:
        """bash's own variables as name -> (flags, value, is_array)."""
        uid = str(self.user.get("uid", 0))
        gid = str(self.user.get("gid", 0))
        gv = self.get_var
        sp = {
            "BASH": ("", gv("BASH") or "/bin/bash", False),
            "BASHOPTS": ("r", self.bashopts(), False),
            "BASH_ALIASES": ("A", "(" + " ".join(f"[{k}]={_dq(v)}" for k, v in self.aliases().items()) + ")", True),
            "BASH_ARGC": ("a", "()", True),
            "BASH_ARGV": ("a", "()", True),
            "BASH_CMDS": ("A", "(" + " ".join(f"[{n}]={_dq(p)}" for n, _, p in Command_hash.table(self)) + ")", True),
            "BASH_LINENO": ("a", '([0]="0")', True),
            "BASH_SOURCE": ("a", "()", True),
            "BASH_VERSINFO": ("ar", '([0]="5" [1]="2" [2]="15" [3]="1" [4]="release" [5]="x86_64-pc-linux-gnu")', True),
            "BASH_VERSION": ("", "5.2.15(1)-release", False),
            "DIRSTACK": ("a", "(" + " ".join(f"[{i}]={_dq(d)}" for i, d in enumerate(self.stack_dirs()[1:])) + ")", True),
            "EUID": ("ir", uid, False),
            "GROUPS": ("a", f'([0]="{gid}")', True),
            "HISTFILE": ("", gv("HISTFILE") or f"{self.home()}/.bash_history", False),
            "HISTFILESIZE": ("", "2000", False),
            "HISTSIZE": ("", "1000", False),
            "HOSTNAME": ("", gv("HOSTNAME") or "", False),
            "HOSTTYPE": ("", "x86_64", False),
            "IFS": ("", " \t\n", False),
            "MACHTYPE": ("", "x86_64-pc-linux-gnu", False),
            "MAILCHECK": ("", "60", False),
            "OPTERR": ("", "1", False),
            "OPTIND": ("", gv("OPTIND") or "1", False),
            "OSTYPE": ("", "linux-gnu", False),
            "PIPESTATUS": ("a", '([0]="0")', True),
            "PPID": ("ir", gv("PPID") or "1", False),
            "PS2": ("", "> ", False),
            "PS4": ("", "+ ", False),
            "SHELLOPTS": ("r", gv("SHELLOPTS") or "", False),
            "UID": ("ir", uid, False),
        }
        if self.interactive:
            if self.is_root:
                ps1 = r"${debian_chroot:+($debian_chroot)}\u@\h:\w\$ "
            else:
                ps1 = (r"${debian_chroot:+($debian_chroot)}\[\033[01;32m\]\u@\h\[\033[00m\]:"
                       r"\[\033[01;34m\]\w\[\033[00m\]\$ ")
            sp["PS1"] = ("", ps1, False)
        gone = getattr(self.shell, "hh_unset", ())  # round 8: `unset X` hides computed variables
        return {k: v for k, v in sp.items() if k not in gone}

    def all_vars(self) -> dict:
        """name -> (flags, value or None, is_array) for every shell variable."""
        attrs = self.st["attrs"]
        res = dict(self.special_vars())
        for k, v in self.environ.items():
            if not self.valid_name(k):
                continue
            if k in res and res[k][2]:
                continue
            fl = set(attrs.get(k, ())) | set(res.get(k, ("",))[0])
            if k in self.exported:
                fl.add("x")
            if v.startswith("H"):  # round 9: associative array
                from cowrie.shell import hh_shell as _HH
                d = _HH.h_decode(v)
                fl.add("A")
                fl.discard("a")
                res[k] = ("".join(c for c in ATTR_ORDER if c in fl),
                          "(" + "".join(f"[{_akey(x)}]={_dq(d[x])} " for x in _HH.h_order(d)) + ")", True)
                continue
            if v.startswith("A"):  # round 8: indexed array (hh_shell encoding)
                items = v[3:].split("") if len(v) > 3 else []
                fl.add("a")
                res[k] = ("".join(c for c in ATTR_ORDER if c in fl),
                          "(" + " ".join(f"[{i}]={_dq(x)}" for i, x in enumerate(items) if x != "\x1e\x1dU") + ")", True)
                continue
            res[k] = ("".join(c for c in ATTR_ORDER if c in fl), v, False)
        for k, fl in attrs.items():
            if k not in self.environ and k not in res and self.valid_name(k):
                f2 = set(fl) | ({"x"} if k in self.exported else set())
                res[k] = ("".join(c for c in ATTR_ORDER if c in f2), None, False)
        return res

    @staticmethod
    def fmt_p(name: str, flags: str, value, is_array: bool) -> str:
        f = flags or "-"
        if value is None:
            return f"declare -{f} {name}"
        if is_array:
            return f"declare -{f} {name}={value}"
        return f"declare -{f} {name}={_dq(value)}"

    def call(self) -> None:
        name = self.cmdname
        args = list(self.args)
        on, off = set(), set()
        opt_p = opt_f = opt_F = False
        while args and args[0][:1] in ("-", "+") and len(args[0]) > 1:
            a = args.pop(0)
            if a == "--":
                break
            s = a[0]
            for ch in a[1:]:
                if ch == "p" and s == "-":
                    opt_p = True
                elif ch == "f":
                    opt_f = True
                elif ch == "F":
                    opt_F = True
                elif ch in "gI":
                    pass
                elif ch in "aAilnrtux":
                    (on if s == "-" else off).add(ch)
                else:
                    self.err(f"{name}: {s}{ch}: invalid option")
                    self.usage(name, self.usage_text)
                    self.exit_code = 2
                    return
        if opt_f or opt_F:
            self.functions(args, opt_F)
            return
        if self.force_local and not self.in_function():
            self.err("local: can only be used in a function", 1)
            return
        if not args:
            self.listing(on, opt_p)
            return
        attrs = self.st["attrs"]
        for a in args:
            m = _ASSIGN.fullmatch(a)
            nm = m.group(1) if m else a
            if not self.valid_name(nm):
                self.err(f"{name}: `{a}': not a valid identifier", 1)
                continue
            if opt_p:
                self.print_one(nm)
                continue
            if self.force_local:  # 12-10: remember the caller's value; _call_function's restore puts it back
                frames = getattr(self.shell, "_local_frames", None)
                if frames and nm not in frames[-1]:
                    frames[-1][nm] = self.environ.get(nm)
                    if not m:
                        self.environ.pop(nm, None)
            fl = attrs.setdefault(nm, set())
            if "r" in fl and (m or on or off):
                self.err(f"{name}: {nm}: readonly variable", 1)
                continue
            fl |= on
            fl -= off
            if "x" in on:
                self.exported.add(nm)
            if "x" in off:
                self.exported.discard(nm)
            from cowrie.shell import hh_shell as _HH
            if "A" in fl and not m:  # round 9: declare -A m -> an empty associative array
                cur = self.environ.get(nm)
                if cur is None or _HH.h_decode(cur) is None:
                    self.environ[nm] = _HH.h_encode({})
            if m and (("A" in fl) or ("a" in fl)) and (m.group(3).startswith((_HH.KMARK, _HH.AMARK))):
                k2, v2 = _HH.split_assign(f"{nm}{'+' if m.group(2) else ''}={m.group(3)}", self.environ, self.shell)
                if "A" in fl and _HH.arr_decode(v2) is not None:
                    v2 = _HH.h_encode({str(i): x for i, x in enumerate(_HH.arr_decode(v2))})
                self.environ[k2] = v2
                m = None
            if m and m.group(3).startswith(_HH.KMARK):
                k2, v2 = _HH.split_assign(f"{nm}{'+' if m.group(2) else ''}={m.group(3)}", self.environ, self.shell)
                self.environ[k2] = v2
                m = None
            if m:
                val = m.group(3)
                if "i" in fl:
                    val = self.arith(val)
                    if val is None:
                        continue
                    val = str(val)
                if m.group(2):
                    val = (self.environ.get(nm) or "") + val
                if "l" in fl:
                    val = val.lower()
                if "u" in fl:
                    val = val.upper()
                self.environ[nm] = val
            elif "i" in on and nm in self.environ:
                v = self.arith(self.environ[nm])
                if v is not None:
                    self.environ[nm] = str(v)
            if not fl:
                attrs.pop(nm, None)

    def arith(self, expr: str):
        try:
            return evaluate(expr or "0", self.get_var)
        except ArithmeticExpansionError as e:
            self.err(str(e), 1)
            return None

    def listing(self, on: set, opt_p: bool) -> None:
        allv = self.all_vars()
        for k in sorted(allv):
            fl, val, arr = allv[k]
            if on and not on <= set(fl):
                continue
            if opt_p or on:
                self.write(self.fmt_p(k, fl, val, arr) + "\n")
            elif val is not None:
                self.write(f"{k}={val if arr else _setq(val)}\n")

    def print_one(self, nm: str) -> None:
        allv = self.all_vars()
        if nm in allv:
            fl, val, arr = allv[nm]
            self.write(self.fmt_p(nm, fl, val, arr) + "\n")
            return
        self.err(f"{self.cmdname}: {nm}: not found", 1)

    def functions(self, args: list, names_only: bool) -> None:
        funcs = getattr(self.shell, "functions", {})
        if not args:
            for n in sorted(funcs):
                self.write(f"declare -f {n}\n" if names_only else self.func_text(n) + "\n")
            return
        for n in args:
            if n in funcs:
                self.write(f"{n}\n" if names_only else self.func_text(n) + "\n")
            else:
                self.exit_code = 1


class Command_typeset(Command_declare):
    cmdname = "typeset"
    usage_text = "typeset [-aAfFgiIlnrtux] name[=value] ... or typeset -p [-aAfFilnrtux] [name ...]"


class Command_local(Command_declare):
    cmdname = "local"
    usage_text = "local [option] name[=value] ..."
    force_local = True

    def call(self) -> None:
        if not self.args:
            if not self.in_function():
                self.err("local: can only be used in a function", 1)
            else:
                self.listing(set(), False)
            return
        super().call()


class Command_readonly(Command_declare):
    cmdname = "readonly"
    usage_text = "readonly [-aAf] [name[=value] ...] or readonly -p"

    def call(self) -> None:
        raw = list(self.args)
        args = [a for a in raw if a != "--"]
        for a in args:
            if a.startswith("-") and a not in ("-a", "-A", "-f", "-p"):
                self.bad_option("readonly", a[:2], self.usage_text)
                return
        if "-f" in args:
            return
        names = [a for a in args if not a.startswith("-")]
        if not names:
            allv = self.all_vars()
            for k in sorted(allv):
                fl, val, arr = allv[k]
                if "r" in fl:
                    self.write(self.fmt_p(k, fl, val, arr) + "\n")
            return
        attrs = self.st["attrs"]
        for a in names:
            m = _ASSIGN.fullmatch(a)
            nm = m.group(1) if m else a
            if not self.valid_name(nm):
                self.err(f"readonly: `{a}': not a valid identifier", 1)
                continue
            fl = attrs.setdefault(nm, set())
            if "r" in fl and m:
                self.err(f"readonly: {nm}: readonly variable", 1)
                continue
            if m:
                self.environ[nm] = m.group(3)
            fl.add("r")


# ---------------------------------------------------------------- let

class Command_let(Base):
    _ASG = re.compile(r"\s*([A-Za-z_][A-Za-z0-9_]*)\s*(<<=|>>=|[-+*/%&|^]?=)(?!=)(.*)\Z", re.S)
    _INC = re.compile(r"\s*(?:(\+\+|--)\s*([A-Za-z_][A-Za-z0-9_]*)|([A-Za-z_][A-Za-z0-9_]*)\s*(\+\+|--))\s*\Z")

    def call(self) -> None:
        if not self.args:
            self.err("let: expression expected", 1)
            return
        last = 0
        for expr in self.args:
            try:
                last = evaluate(expr, self.shell.get_variable)  # round 9
            except ArithmeticExpansionError as e:
                self.err(f"let: {e}", 1)
                return
        self.exit_code = 0 if last != 0 else 1

    @staticmethod
    def split_commas(expr: str) -> list[str]:
        out, depth, cur = [], 0, ""
        for c in expr:
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
            if c == "," and depth == 0:
                out.append(cur)
                cur = ""
            else:
                cur += c
        out.append(cur)
        return out

    def num(self, name: str) -> int:
        v = self.get_var(name)
        if v in (None, ""):
            return 0
        return evaluate(v, self.get_var)

    def one(self, e: str) -> int:
        m = self._INC.fullmatch(e)
        if m:
            pre = m.group(1) is not None
            name = m.group(2) or m.group(3)
            op = m.group(1) or m.group(4)
            old = self.num(name)
            new = old + 1 if op == "++" else old - 1
            self.environ[name] = str(new)
            return new if pre else old
        m = self._ASG.match(e)
        if m:
            name, op, rhs = m.groups()
            val = evaluate(rhs, self.get_var)
            if op != "=":
                val = evaluate(f"({self.num(name)}){op[:-1]}({val})", self.get_var)
            self.environ[name] = str(val)
            return val
        return evaluate(e, self.get_var)


# ---------------------------------------------------------------- shopt

class Command_shopt(Base):
    USAGE = "shopt [-pqsu] [-o] [optname ...]"

    def table(self) -> dict:
        st = self.st
        if st["shopt"] is None:
            on = set(SHOPT_ON)
            if not self.interactive:
                on -= {"checkwinsize", "cmdhist", "expand_aliases", "extglob"}
            if not getattr(self.shell, "is_login_shell", False):
                on.discard("login_shell")
            if self.interactive and not self.is_root:
                on.add("histappend")  # Debian skel .bashrc; root's has no shopt line
            st["shopt"] = {n: n in on for n in SHOPT_OPTS}
        return st["shopt"]

    def setopts(self) -> dict:
        st = self.st
        if st["setopts"] is None:
            st["setopts"] = {n: n in SET_O_ON for n in SET_O_OPTS}
            if not self.interactive:
                for n in ("history", "histexpand", "monitor", "emacs"):
                    st["setopts"][n] = False
        return st["setopts"]

    def call(self) -> None:
        args = list(self.args)
        s = u = q = p = o = False
        while args and args[0].startswith("-") and len(args[0]) > 1:
            a = args.pop(0)
            if a == "--":
                break
            for ch in a[1:]:
                if ch == "s":
                    s = True
                elif ch == "u":
                    u = True
                elif ch == "q":
                    q = True
                elif ch == "p":
                    p = True
                elif ch == "o":
                    o = True
                else:
                    self.bad_option("shopt", f"-{ch}", self.USAGE)
                    return
        if s and u:
            self.err("shopt: cannot set and unset shell options simultaneously", 1)
            return
        tab = self.setopts() if o else self.table()
        order = SET_O_OPTS if o else SHOPT_OPTS
        if not args:
            names = [n for n in order if tab[n] == s] if (s or u) else list(order)
            if q:
                return
            for n in names:
                self.line(n, tab[n], p, o)
            return
        for n in args:
            if n not in tab:
                self.err(f"shopt: {n}: invalid {'option name' if o else 'shell option name'}", 1)
                continue
            if s or u:
                tab[n] = s
                continue
            if not tab[n]:
                self.exit_code = 1
            if not q:
                self.line(n, tab[n], p, o)

    def line(self, n: str, on: bool, p: bool, o: bool) -> None:
        if p:
            if o:
                self.write(f"set {'-' if on else '+'}o {n}\n")
            else:
                self.write(f"shopt -{'s' if on else 'u'} {n}\n")
        else:
            self.write(f"{n:<15}\t{'on' if on else 'off'}\n")


# ---------------------------------------------------------------- source / .

class Command_source(Base):
    cmdname = "source"

    def call(self) -> None:
        name = self.cmdname
        args = list(self.args)
        if args and args[0] == "--":
            args.pop(0)
        if not args:
            self.err(f"{name}: filename argument required")
            self.usage(name, f"{name} filename [arguments]")
            self.exit_code = 2
            return
        fname, rest = args[0], args[1:]
        path = None
        if "/" not in fname and Command_shopt.table(self).get("sourcepath", True):
            for d in self.path_dirs():
                cand = self.fs.resolve_path(f"{d or '.'}/{fname}", self.cwd)
                if self.fs.isfile(cand):
                    path = cand
                    break
        if path is None:
            path = self.fs.resolve_path(fname, self.cwd)
        if not self.fs.exists(path):
            self.err(f"{fname}: No such file or directory", 1)
            return
        if self.fs.isdir(path):
            self.err(f"{fname}: is a directory", 1)
            return
        try:
            data = bytes(self.fs.file_contents(path) or b"")
        except Exception:
            self.err(f"{fname}: No such file or directory", 1)
            return
        if b"\x00" in data[:4096]:
            self.err(f"{fname}: cannot execute binary file", 126)
            return
        splice_source(self.shell, data.decode("utf-8", "surrogateescape"), rest)


class Command_dot(Command_source):
    cmdname = "."


def splice_source(shell, text: str, args=None) -> None:
    """round 9: queue `text` at the front of `shell`'s queue, as source/eval run code in the current shell."""
    from cowrie.shell.honeypot import _Continuation
    stmts = shell.bashparser.parse(text)
    saved_q = shell.cmdpending
    shell.cmdpending = []
    try:
        shell._queue_statements(stmts, text, 1)
        new = shell.cmdpending
    finally:
        shell.cmdpending = saved_q
    if new and getattr(new[0], "op", None) is not None:
        try:
            new[0].op = None
        except Exception:
            pass
    if args:
        saved = shell._positional_params()
        shell.replace_positional_params(list(args))

        def restore_args() -> None:
            for key in shell._positional_params():
                shell.environ.pop(key, None)
            shell.environ.update(saved)
            shell._advance()

        new = [*new, _Continuation(restore_args, on_discard=lambda: None)]
    shell.cmdpending[0:0] = new


class Command_eval(Base):
    """round 9: eval ARGS -> parsed and run in the current shell."""

    def call(self) -> None:
        text = " ".join(self.args)
        if not text.strip():
            return
        stmts = self.shell.bashparser.parse(text)
        err = self.shell._find_syntax_error(stmts)
        if err is not None:
            pre = f"{self.pre()}eval: line {err.lineno or 1}: "
            if err.incomplete and err.opener:
                last = text.count("\n") + 2
                self.errorWrite(f"{pre}unexpected EOF while looking for matching `{err.opener}'\n"
                                f"{self.pre()}eval: line {last}: syntax error: unexpected end of file\n")
            elif err.incomplete or not err.token:
                self.errorWrite(f"{pre}syntax error: unexpected end of file\n")
            else:
                lines = text.split("\n") or [""]
                src = lines[min(max((err.lineno or 1) - 1, 0), len(lines) - 1)]
                self.errorWrite(f"{pre}syntax error near unexpected token `{err.token}'\n{pre}`{src}'\n")
            self.exit_code = 2
            return
        splice_source(self.shell, text)


class Command_coproc(Base):
    """round 9: coproc CMD -- a background job with COPROC=(63 60) and COPROC_PID; nothing is wired to its fds."""

    def call(self) -> None:
        import random as _r
        import time as _t
        from cowrie.shell import hh_shell as _HH
        if not self.args:
            return
        proto = self.protocol
        try:
            pid = proto.next_pid()
        except Exception:
            pid = _r.randint(2000, 30000)
        jobs = _HH.jobs_of(self.shell)
        n = (max(j["n"] for j in jobs) + 1) if jobs else 1
        jobs.append({"n": n, "pid": pid, "cmd": "coproc " + " ".join(self.args), "status": 0,
                     "end": None, "start": _t.time()})
        self.environ["COPROC"] = _HH.arr_encode(["63", "60"])
        self.environ["COPROC_PID"] = str(pid)
        self.environ["!"] = str(pid)
        o = _HH.owner(self.shell)
        if getattr(o, "interactive", False):
            self.errorWrite(f"[{n}] {pid}\n")


class Command_hh_readfile(Base):
    """round 9: $(< file) -- the file's bytes, or bash's error."""

    def call(self) -> None:
        if not self.args:
            return
        fname = self.args[0]
        path = self.fs.resolve_path(fname, self.cwd)
        if not self.fs.exists(path):
            self.err(f"{fname}: No such file or directory", 1)
            return
        if self.fs.isdir(path):
            self.err(f"{fname}: Is a directory", 1)
            return
        try:
            self.writeBytes(bytes(self.fs.file_contents(path) or b""))
        except Exception:
            self.err(f"{fname}: Permission denied", 1)


# ---------------------------------------------------------------- getopts

class Command_getopts(Base):
    def call(self) -> None:
        args = list(self.args)
        if args and args[0] == "--":
            args.pop(0)
        if len(args) < 2:
            self.usage("getopts", "getopts optstring name [arg ...]")
            self.exit_code = 2
            return
        optstring, name = args[0], args[1]
        if not self.valid_name(name):
            self.err(f"getopts: `{name}': not a valid identifier", 1)
            return
        if len(args) > 2:
            words = args[2:]
        else:
            try:
                n = int(self.environ.get("#", "0") or 0)
            except ValueError:
                n = 0
            words = [self.environ.get(str(i), "") for i in range(1, n + 1)]
        st = self.st
        silent = optstring.startswith(":")
        spec = optstring[1:] if silent else optstring
        try:
            optind = int(self.get_var("OPTIND") or 1)
        except ValueError:
            optind = 1
        optind = max(optind, 1)
        if st["getopts_last"] != optind:
            st["sp"] = 0  # OPTIND was reset by the script
        sp = st["sp"]
        verbose = self.get_var("OPTERR") != "0" and not silent
        self.environ.pop("OPTARG", None)
        idx = optind - 1
        result, rc = "?", 1
        w = words[idx] if idx < len(words) else None
        if w is not None and sp == 0:
            if w == "--":
                idx += 1
                w = None
            elif not w.startswith("-") or w == "-":
                w = None
            else:
                sp = 1
        if w is None:
            sp = 0
        else:
            c = w[sp]
            sp += 1
            pos = spec.find(c) if c != ":" else -1
            rc = 0
            if pos < 0:
                if silent:
                    self.environ["OPTARG"] = c
                elif verbose:
                    self.errorWrite(f"{self.shell.name}: illegal option -- {c}\n")
                if sp >= len(w):
                    idx += 1
                    sp = 0
            elif spec[pos + 1:pos + 2] == ":":
                if sp < len(w):
                    self.environ["OPTARG"] = w[sp:]
                    result = c
                    idx += 1
                elif idx + 1 < len(words):
                    self.environ["OPTARG"] = words[idx + 1]
                    result = c
                    idx += 2
                else:
                    idx += 1
                    if silent:
                        result = ":"
                        self.environ["OPTARG"] = c
                    elif verbose:
                        self.errorWrite(f"{self.shell.name}: option requires an argument -- {c}\n")
                sp = 0
            else:
                result = c
                if sp >= len(w):
                    idx += 1
                    sp = 0
        self.environ[name] = result
        self.environ["OPTIND"] = str(idx + 1)
        st["sp"] = sp
        st["getopts_last"] = idx + 1
        self.exit_code = rc


# ---------------------------------------------------------------- jobs

class Command_wait(Base):
    def call(self) -> None:
        for a in (x for x in self.args if x not in ("-n", "-f", "--")):
            if a.startswith("%"):
                self.err(f"wait: {a}: no such job", 127)
            elif a.isdigit():
                self.err(f"wait: pid {a} is not a child of this shell", 127)
            else:
                self.err(f"wait: `{a}': not a pid or valid job spec", 1)


class _JobCmd(Base):
    cmdname = ""

    def call(self) -> None:
        n = self.cmdname
        if not self.interactive:
            self.err(f"{n}: no job control", 1)
            return
        flags = [a for a in self.args if a in ("-a", "-r", "-h")] if n == "disown" else []
        args = [a for a in self.args if a != "--" and a not in flags]
        if flags and "-h" not in flags and not args:
            return
        if not args:
            self.err(f"{n}: current: no such job" if n == "disown" else f"{n}: no current job", 1)
            return
        for a in args:
            self.err(f"{n}: {a}: no such job", 1)


class Command_fg(_JobCmd):
    cmdname = "fg"


class Command_bg(_JobCmd):
    cmdname = "bg"


class Command_disown(_JobCmd):
    cmdname = "disown"


class Command_times(Base):
    """round 10: the session's CPU counters (hh_r10), the same ones the `time` keyword reads."""

    def call(self) -> None:
        if self.args and self.args[0] not in ("--",):
            if self.args[0].startswith("-") and self.args[0] != "-":
                self.bad_option("times", self.args[0][:2], "times")
                return
        from cowrie.shell import hh_r10
        u, s, cu, cs = hh_r10.times_values(self.shell)
        f = hh_r10.fmt_times
        self.write(f"{f(u)} {f(s)}\n{f(cu)} {f(cs)}\n")


ENV_HELP = """Usage: env [OPTION]... [-] [NAME=VALUE]... [COMMAND [ARG]...]
Set each NAME to VALUE in the environment and run COMMAND.

Mandatory arguments to long options are mandatory for short options too.
  -i, --ignore-environment  start with an empty environment
  -0, --null           end each output line with NUL, not newline
  -u, --unset=NAME     remove variable from the environment
  -C, --chdir=DIR      change working directory to DIR
  -S, --split-string=S  process and split S into separate arguments;
                        used to pass multiple arguments on shebang lines
      --block-signal[=SIG]    block delivery of SIG signal(s) to COMMAND
      --default-signal[=SIG]  reset handling of SIG signal(s) to the default
      --ignore-signal[=SIG]   set handling of SIG signal(s) to do nothing
      --list-signal-handling  list non default signal handling to stderr
  -v, --debug          print verbose information for each processing step
      --help        display this help and exit
      --version     output version information and exit

A mere - implies -i.  If no COMMAND, print the resulting environment.

SIG may be a signal name like 'PIPE', or a signal number like '13'.
Without SIG, all known signals are included.  Multiple signals can be
comma-separated.  An empty SIG argument is a no-op.

Exit status:
  125  if the env command itself fails
  126  if COMMAND is found but cannot be invoked
  127  if COMMAND cannot be found
  -    the exit status of COMMAND otherwise

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Full documentation <https://www.gnu.org/software/coreutils/env>
or available locally via: info '(coreutils) env invocation'
"""

ENV_VERSION = """env (GNU coreutils) 9.1
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Richard Mlynarik, David MacKenzie, and Assaf Gordon.
"""


class Command_env(HoneyPotCommand):
    """round 10: GNU env 9.1 that really runs COMMAND with the modified environment (-i, -u, NAME=VALUE ...)."""

    LONG = ("ignore-environment", "null", "unset", "chdir", "split-string", "block-signal", "default-signal",
            "ignore-signal", "list-signal-handling", "debug", "help", "version")

    def fail(self, msg: str, code: int = 125) -> None:
        self.errorWrite(msg)
        self.exit(code)

    def start(self) -> None:
        args = list(self.args)
        env = dict(self.environ)
        exported = getattr(self, "exported", None)
        if exported is not None:
            env = {k: v for k, v in env.items() if k in exported and not str(v).startswith("\x1e\x1f")}
        null = False
        chdir = None
        debug = False
        unset = []
        ignore = False
        try_more = "Try 'env --help' for more information.\n"
        i = 0
        while i < len(args):
            a = args[i]
            if a == "--":
                i += 1
                break
            if a == "-":
                ignore = True
                i += 1
                break
            if a.startswith("--"):
                name, eq, val = a[2:].partition("=")
                cands = [x for x in self.LONG if x.startswith(name)] if name else []
                if name in self.LONG:
                    cands = [name]
                if len(cands) != 1:
                    if not cands:
                        return self.fail(f"env: unrecognized option '{a}'\n{try_more}")
                    return self.fail(f"env: option '{a}' is ambiguous\n{try_more}")
                opt = cands[0]
                if opt in ("unset", "chdir", "split-string") and not eq:
                    if i + 1 >= len(args):
                        return self.fail(f"env: option '--{opt}' requires an argument\n{try_more}")
                    i += 1
                    val = args[i]
                if opt == "help":
                    self.write(ENV_HELP)
                    return self.exit(0)
                if opt == "version":
                    self.write(ENV_VERSION)
                    return self.exit(0)
                if opt == "ignore-environment":
                    ignore = True
                elif opt == "null":
                    null = True
                elif opt == "unset":
                    unset.append(val)
                elif opt == "chdir":
                    chdir = val
                elif opt == "debug":
                    debug = True
                elif opt == "split-string":
                    args[i + 1:i + 1] = val.split()
                i += 1
                continue
            if a.startswith("-") and len(a) > 1:
                j = 1
                while j < len(a):
                    ch = a[j]
                    if ch == "i":
                        ignore = True
                    elif ch == "0":
                        null = True
                    elif ch == "v":
                        debug = True
                    elif ch in "uCS":
                        val = a[j + 1:]
                        if not val:
                            if i + 1 >= len(args):
                                return self.fail(f"env: option requires an argument -- '{ch}'\n{try_more}")
                            i += 1
                            val = args[i]
                        if ch == "u":
                            unset.append(val)
                        elif ch == "C":
                            chdir = val
                        else:
                            args[i + 1:i + 1] = val.split()
                        break
                    else:
                        return self.fail(f"env: invalid option -- '{ch}'\n{try_more}")
                    j += 1
                i += 1
                continue
            break
        rest = args[i:]
        if ignore:
            env = {}
            if debug:
                self.errorWrite("cleaning environ\n")
        for name in unset:
            if not name or "=" in name:
                return self.fail(f"env: cannot unset \u2018{name}\u2019: Invalid argument\n")
            if debug:
                self.errorWrite(f"unset:    {name}\n")
            env.pop(name, None)
        while rest and "=" in rest[0] and not rest[0].startswith("="):
            k, _, v = rest.pop(0).partition("=")
            if debug:
                self.errorWrite(f"setenv:   {k}={v}\n")
            env.pop(k, None)
            env[k] = v
        if not rest:
            if chdir is not None:
                return self.fail(f"env: must specify command with --chdir (-C)\n{try_more}")
            end = "\0" if null else "\n"
            self.write("".join(f"{k}={v}{end}" for k, v in env.items()))
            return self.exit(0)
        if null:
            return self.fail(f"env: cannot specify --null (-0) with command\n{try_more}")
        cwd = self.cwd
        if chdir is not None:
            d = self.fs.resolve_path(chdir, self.cwd)
            if not self.fs.isdir(d):
                return self.fail(f"env: cannot change directory to \u2018{chdir}\u2019: No such file or directory\n")
            cwd = d
            if debug:
                self.errorWrite(f"chdir:    '{chdir}'\n")
        name = rest[0]
        path = None
        if "/" in name:
            path = self.fs.resolve_path(name, cwd)
            if not self.fs.exists(path):
                path = None
        else:
            for dpath in (env.get("PATH") or "/bin:/usr/bin").split(":"):
                cand = f"{self.fs.resolve_path(dpath or '.', cwd)}/{name}"
                if self.fs.exists(cand) and not self.fs.isdir(cand):
                    path = cand
                    break
        if path is None:
            return self.fail(f"env: \u2018{name}\u2019: No such file or directory\n", 127)
        if self.fs.isdir(path):
            return self.fail(f"env: \u2018{name}\u2019: Permission denied\n", 126)
        cls = self.protocol.getCommand(name, (env.get("PATH") or "/bin:/usr/bin").split(":"), cwd)
        if cls is None:
            cls = self.protocol.getCommand(path, [], cwd)
        if cls is None:
            return self.fail(f"env: \u2018{name}\u2019: Permission denied\n", 126)
        if debug:
            self.errorWrite(f"executing: {name}\n" + "".join(f"   arg[{n}]= '{x}'\n" for n, x in enumerate(rest)))
        pp = self.pp
        try:
            pp.argv0 = name
            pp.hh_env = (env, set(env))
            pp.hh_exec = True
            pp.hh_lookup = False
        except Exception:
            pass
        sh = self.shell
        old = sh.cwd
        sh.cwd = cwd
        try:
            self.exec_command(pp, cls, *rest[1:])
        finally:
            if sh.cwd == cwd:
                sh.cwd = old


# ---------------------------------------------------------------- directory stack# ---------------------------------------------------------------- directory stack

class _DirBase(Base):
    def show(self, d: str, long: bool = False) -> str:
        home = self.home().rstrip("/")
        if not long and home and (d == home or d.startswith(home + "/")):
            return "~" + d[len(home):]
        return d

    def stack(self) -> list[str]:
        return [self.shell.cwd, *self.st["dirstack"]]

    def set_stack(self, stk: list[str]) -> None:
        new = stk[0]
        if new != self.shell.cwd:
            self.environ["OLDPWD"] = self.shell.cwd
        self.shell.cwd = new
        self.environ["PWD"] = new
        self.st["dirstack"] = stk[1:]

    def print_stack(self) -> None:
        self.write(" ".join(self.show(d) for d in self.stack()) + "\n")

    def index(self, a: str, n: int, name: str):
        """+N / -N -> index into the stack, or None after printing the error."""
        k = int(a[1:])
        if k >= n:
            self.err(f"{name}: {a}: directory stack index out of range", 1)
            return None
        return k if a[0] == "+" else n - 1 - k


class Command_pushd(_DirBase):
    def call(self) -> None:
        args = list(self.args)
        no_cd = False
        while args and args[0] in ("-n", "--"):
            if args.pop(0) == "--":
                break
            no_cd = True
        stk = self.stack()
        if args and args[0].startswith("-") and len(args[0]) > 1 and not args[0][1:].isdigit():
            self.bad_option("pushd", args[0][:2], "pushd [-n] [+N | -N | dir]")
            return
        if not args:
            if len(stk) < 2:
                self.err("pushd: no other directory", 1)
                return
            stk[0], stk[1] = stk[1], stk[0]
            self.set_stack(stk)
            self.print_stack()
            return
        a = args[0]
        if a[0] in "+-" and a[1:].isdigit():
            k = self.index(a, len(stk), "pushd")
            if k is None:
                return
            self.set_stack(stk[k:] + stk[:k])
            self.print_stack()
            return
        try:
            path = self.fs.resolve_path(a, self.cwd)
            node = self.fs.getfile(path)
        except Exception:
            node = None
        if not node:
            self.err(f"pushd: {a}: No such file or directory", 1)
            return
        if not self.fs.isdir(path):
            self.err(f"pushd: {a}: Not a directory", 1)
            return
        if no_cd:
            stk.insert(1, path)
            self.st["dirstack"] = stk[1:]
        else:
            self.set_stack([path, *stk])
        self.print_stack()


class Command_popd(_DirBase):
    def call(self) -> None:
        args = [a for a in self.args if a != "--"]
        no_cd = "-n" in args
        args = [a for a in args if a != "-n"]
        stk = self.stack()
        if len(stk) < 2:
            self.err("popd: directory stack empty", 1)
            return
        k = 0
        if args:
            a = args[0]
            if a[0] in "+-" and a[1:].isdigit():
                k = self.index(a, len(stk), "popd")
                if k is None:
                    return
            else:
                self.bad_option("popd", a[:2], "popd [-n] [+N | -N]")
                return
        elif no_cd:
            k = 1
        del stk[k]
        if k == 0:
            self.set_stack(stk)
        else:
            self.st["dirstack"] = stk[1:]
        self.print_stack()


class Command_dirs(_DirBase):
    def call(self) -> None:
        long = per_line = verbose = False
        idx = None
        for a in self.args:
            if a == "-c":
                self.st["dirstack"] = []
                return
            if a.startswith("-") and len(a) > 1 and not a[1:].isdigit():
                for ch in a[1:]:
                    if ch == "l":
                        long = True
                    elif ch == "p":
                        per_line = True
                    elif ch == "v":
                        verbose = True
                    else:
                        self.bad_option("dirs", f"-{ch}", "dirs [-clpv] [+N] [-N]")
                        return
            elif a[:1] in ("+", "-") and a[1:].isdigit():
                idx = a
        stk = self.stack()
        if idx is not None:
            k = self.index(idx, len(stk), "dirs")
            if k is None:
                return
            sel = [(k, stk[k])]
        else:
            sel = list(enumerate(stk))
        if verbose:
            for i, d in sel:
                self.write(f"{i:2d}  {self.show(d, long)}\n")
        elif per_line:
            for _, d in sel:
                self.write(self.show(d, long) + "\n")
        else:
            self.write(" ".join(self.show(d, long) for _, d in sel) + "\n")


# ---------------------------------------------------------------- misc builtins

class Command_builtin(Base):
    def start(self):
        args = list(self.args)
        if args and args[0] == "--":
            args.pop(0)
        if not args:
            self.exit()
            return
        name = args[0]
        cls = self.protocol.commands.get(name)
        if name not in BUILTINS or cls is None:
            if name not in BUILTINS:
                self.err(f"builtin: {name}: not a shell builtin", 1)
            self.exit()
            return
        try:
            self.pp.argv0 = name
        except Exception:
            pass
        self.exec_command(self.pp, cls, *args[1:])


class Command_enable(Base):
    USAGE = "enable [-a] [-dnps] [-f filename] [name ...]"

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
        if not args:
            if "n" in o and "a" not in o:
                return
            for n in sorted(SPECIAL_BUILTINS if "s" in o else BUILTINS):
                self.write(f"enable {n}\n")
            return
        for n in args:
            if n not in BUILTINS:
                self.err(f"enable: {n}: not a shell builtin", 1)


class Command_compgen(Base):
    USAGE = ("compgen [-abcdefgjksuv] [-o option] [-A action] [-G globpat] [-W wordlist] [-F function] "
             "[-C command] [-X filterpat] [-P prefix] [-S suffix] [word]")
    FLAGMAP = {"a": "alias", "b": "builtin", "c": "command", "d": "directory", "e": "export", "f": "file",
               "g": "group", "j": "job", "k": "keyword", "s": "service", "u": "user", "v": "variable"}

    def call(self) -> None:
        args = list(self.args)
        actions, words, pre, suf = [], None, "", ""
        while args and args[0].startswith("-") and len(args[0]) > 1:
            a = args.pop(0)
            if a == "--":
                break
            i = 1
            while i < len(a):
                ch = a[i]
                if ch in self.FLAGMAP:
                    actions.append(self.FLAGMAP[ch])
                elif ch in "AWPSoFCGX":
                    val = a[i + 1:] or (args.pop(0) if args else None)
                    if val is None:
                        self.err(f"compgen: -{ch}: option requires an argument", 2)
                        self.usage("compgen", self.USAGE)
                        return
                    if ch == "A":
                        actions.append(val)
                    elif ch == "W":
                        words = val
                    elif ch == "P":
                        pre = val
                    elif ch == "S":
                        suf = val
                    break
                else:
                    self.bad_option("compgen", f"-{ch}", self.USAGE)
                    return
                i += 1
        word = args[0] if args else ""
        out: list[str] = []
        for act in actions:
            out += self.gen(act, word)
        if words is not None:
            out += [w for w in re.split(r"[ \t\n]+", words) if w]
        seen, res = set(), []
        for w in out:
            if w.startswith(word) and w not in seen:
                seen.add(w)
                res.append(w)
        if not res:
            self.exit_code = 1
            return
        for w in res:
            self.write(f"{pre}{w}{suf}\n")

    def gen(self, act: str, word: str) -> list[str]:
        funcs = sorted(getattr(self.shell, "functions", {}))
        if act == "alias":
            return sorted(self.aliases())
        if act == "builtin":
            return list(BUILTINS)
        if act == "keyword":
            return list(KEYWORDS)
        if act == "function":
            return funcs
        if act == "shopt":
            return list(SHOPT_OPTS)
        if act == "setopt":
            return list(SET_O_OPTS)
        if act in ("variable", "export"):
            names = [k for k in self.environ if self.valid_name(k)]
            if act == "export":
                names = [k for k in names if k in self.exported]
            else:
                names += ["BASH", "BASHOPTS", "BASHPID", "BASH_VERSION", "EUID", "HOSTNAME", "IFS", "OPTIND",
                          "PPID", "RANDOM", "SECONDS", "SHELLOPTS", "UID"]
            return sorted(set(names))
        if act == "user":
            return self.names_in("/etc/passwd")
        if act == "group":
            return self.names_in("/etc/group")
        if act in ("directory", "file"):
            return self.files(word, act == "directory")
        if act == "command":
            ex = set()
            for d in self.path_dirs():
                try:
                    for e in self.fs.get_path(self.fs.resolve_path(d or ".", self.cwd)):
                        full = self.fs.resolve_path(f"{d}/{e[0]}", self.cwd)
                        if self.fs.isfile(full) and self.fs.is_executable(full, self.user["uid"], self.user["gid"]):
                            ex.add(e[0])
                except Exception:
                    continue
            return sorted(self.aliases()) + list(KEYWORDS) + funcs + list(BUILTINS) + sorted(ex)
        return []

    def names_in(self, path: str) -> list[str]:
        try:
            raw = self.fs.file_contents(path).decode(errors="replace")
            return sorted({ln.split(":")[0] for ln in raw.splitlines() if ln and not ln.startswith("#")})
        except Exception:
            return ["root"]

    def files(self, word: str, dirs_only: bool) -> list[str]:
        head = word.rpartition("/")[0]
        base = (head + "/") if "/" in word else ""
        try:
            d = self.fs.resolve_path(head or ("/" if word.startswith("/") else "."), self.cwd)
            names = [e[0] for e in self.fs.get_path(d)]
        except Exception:
            return []
        out = []
        for n in sorted(names):
            if dirs_only and not self.fs.isdir(self.fs.resolve_path(n, d)):
                continue
            out.append(base + n)
        return out


class Command_complete(Base):
    def call(self) -> None:
        args = list(self.args)
        reg = self.st["complete"]
        if not args or args == ["-p"]:
            for n, spec in sorted(reg.items()):
                self.write(f"complete {spec} {n}\n".replace("  ", " "))
            return
        if args[0] == "-r":
            if len(args) == 1:
                reg.clear()
            for n in args[1:]:
                if n in reg:
                    del reg[n]
                else:
                    self.err(f"complete: {n}: no completion specification", 1)
            return
        if args[0] == "-p":
            for n in args[1:]:
                if n in reg:
                    self.write(f"complete {reg[n]} {n}\n")
                else:
                    self.err(f"complete: {n}: no completion specification", 1)
            return
        opts, names, i = [], [], 0
        while i < len(args):
            a = args[i]
            if a.startswith("-") and len(a) > 1 and not names:
                if len(a) == 2 and a[1] in "AWFCGXPSo" and i + 1 < len(args):
                    opts.append(f"{a} {args[i + 1]}")
                    i += 2
                    continue
                opts.append(a)
            else:
                names.append(a)
            i += 1
        for n in names:
            reg[n] = " ".join(opts)


class Command_compopt(Base):
    def call(self) -> None:
        self.err("compopt: not currently executing completion function", 1)


class Command_caller(Base):
    def call(self) -> None:
        self.exit_code = 1


class Command_bind(Base):
    KEYS = (("\\C-a", "beginning-of-line"), ("\\C-b", "backward-char"), ("\\C-d", "delete-char"),
            ("\\C-e", "end-of-line"), ("\\C-f", "forward-char"), ("\\C-k", "kill-line"),
            ("\\C-l", "clear-screen"), ("\\C-n", "next-history"), ("\\C-p", "previous-history"),
            ("\\C-r", "reverse-search-history"), ("\\C-u", "unix-line-discard"),
            ("\\C-w", "unix-word-rubout"), ("\\C-y", "yank"))

    def call(self) -> None:
        args = list(self.args)
        if not self.interactive:
            self.err("bind: warning: line editing not enabled")
        if "-l" in args:
            for f in READLINE_FUNCS:
                self.write(f + "\n")
        elif "-P" in args:
            for key, fn in self.KEYS:
                self.write(f'{fn} can be found on "{key}".\n')
        elif "-p" in args:
            for key, fn in self.KEYS:
                self.write(f'"{key}": {fn}\n')


class Command_fc(Base):
    def call(self) -> None:
        hist = [h.decode(errors="replace") for h in getattr(self.protocol, "historyLines", [])]
        opts = "".join(a for a in self.args if a.startswith("-") and not a[1:].isdigit())
        if "l" not in opts:
            return
        nums = [a for a in self.args if not a.startswith("-") or a[1:].isdigit()]
        n = len(hist)
        if n == 0:
            return

        def resolve(x, default):
            if x is None:
                return default
            try:
                v = int(x)
            except ValueError:
                for i in range(n - 1, -1, -1):
                    if hist[i].startswith(x):
                        return i + 1
                return default
            return n + v + 1 if v < 0 else v
        first = resolve(nums[0] if nums else None, max(1, n - 15))
        last = resolve(nums[1] if len(nums) > 1 else None, n)
        rng = list(range(first, last + 1) if first <= last else range(first, last - 1, -1))
        if "r" in opts:
            rng.reverse()
        for i in rng:
            if 1 <= i <= n:
                self.write(f"\t{hist[i - 1]}\n" if "n" in opts else f"{i}\t {hist[i - 1]}\n")


class Command_mapfile(Base):
    consumes_stdin = True
    cmdname = "mapfile"
    USAGE = "mapfile [-d delim] [-n count] [-O origin] [-s count] [-t] [-u fd] [-C callback] [-c quantum] [array]"

    def call(self) -> None:
        args = list(self.args)
        trim, delim, count, skip = False, "\n", 0, 0
        while args and args[0].startswith("-") and len(args[0]) > 1:
            a = args.pop(0)
            if a == "--":
                break
            ch = a[1]
            if ch == "t":
                trim = True
            elif ch in "dnOsuCc":
                val = a[2:] or (args.pop(0) if args else "")
                if ch == "d":
                    delim = val[:1] or "\0"
                elif ch == "n":
                    count = int(val) if val.isdigit() else 0
                elif ch == "s":
                    skip = int(val) if val.isdigit() else 0
            else:
                self.bad_option(self.cmdname, a[:2], self.USAGE)
                return
        name = args[0] if args else "MAPFILE"
        if not self.valid_name(name):
            self.err(f"{self.cmdname}: `{name}': not a valid identifier", 1)
            return
        text = (self.input_data or b"").decode(errors="replace")
        self.input_data = b""
        parts = text.split(delim)
        items = [p + delim for p in parts[:-1]]
        if parts[-1]:
            items.append(parts[-1])
        items = items[skip:]
        if count:
            items = items[:count]
        if trim:
            items = [x[:-1] if x.endswith(delim) else x for x in items]
        # round 9: a real indexed array (hh_shell encoding)
        from cowrie.shell import hh_shell as _HH
        self.environ[name] = _HH.arr_encode(items)


class Command_readarray(Command_mapfile):
    cmdname = "readarray"


# ---------------------------------------------------------------- tty / stty

class Command_tty(Base):
    def have_tty(self) -> bool:
        if not self.interactive:
            return False
        return not (self.input_data is not None or getattr(self.pp, "stdin_from_pipe", False))

    def call(self) -> None:
        silent = False
        extra = []
        for a in self.args:
            if a in ("-s", "--silent", "--quiet"):
                silent = True
            elif a.startswith("-") and len(a) > 1:
                self.errorWrite(f"tty: invalid option -- '{a.lstrip('-')[:1]}'\n"
                                "Try 'tty --help' for more information.\n")
                self.exit_code = 2
                return
            else:
                extra.append(a)
        if extra:
            self.errorWrite(f"tty: extra operand '{extra[0]}'\nTry 'tty --help' for more information.\n")
            self.exit_code = 2
            return
        if self.have_tty():
            if not silent:
                self.write((self.environ.get("SSH_TTY") or "/dev/pts/0") + "\n")
        else:
            if not silent:
                self.write("not a tty\n")
            self.exit_code = 1


class Command_stty(Command_tty):
    WORDS = set(
        "sane raw cooked cbreak echo -echo icanon -icanon isig -isig icrnl -icrnl onlcr -onlcr opost -opost ixon "
        "-ixon ixoff -ixoff ixany -ixany iexten -iexten echoe -echoe echok -echok echoctl -echoctl echoke -echoke "
        "crterase -crterase brkint -brkint inpck -inpck istrip -istrip inlcr -inlcr igncr -igncr ignbrk -ignbrk "
        "parenb -parenb parodd -parodd cread -cread clocal -clocal hupcl -hupcl hup -hup cstopb -cstopb crtscts "
        "-crtscts cs5 cs6 cs7 cs8 tostop -tostop noflsh -noflsh lcase -lcase iutf8 -iutf8 imaxbel -imaxbel "
        "parity -parity evenp oddp pass8 -pass8 nl -nl ek tabs -tabs tab0 tab3 litout -litout decctlq -decctlq "
        "extproc -extproc flusho -flusho xcase -xcase ignpar -ignpar parmrk -parmrk iuclc -iuclc olcuc -olcuc "
        "ocrnl -ocrnl onocr -onocr onlret -onlret ofill -ofill ofdel -ofdel cmspar -cmspar echonl -echonl "
        "echoprt -echoprt prterase -prterase".split()
    )
    NEEDS_ARG = {"rows", "cols", "columns", "speed", "ispeed", "ospeed", "intr", "quit", "erase", "kill", "eof",
                 "eol", "eol2", "swtch", "start", "stop", "susp", "rprnt", "werase", "lnext", "discard", "min",
                 "time", "line", "flush"}

    def call(self) -> None:
        args = list(self.args)
        for i, a in enumerate(args):
            if a in ("-F", "--file") and i + 1 < len(args):
                self.errorWrite(f"stty: {args[i + 1]}: No such file or directory\n")
                self.exit_code = 1
                return
        if not self.have_tty():
            self.errorWrite("stty: 'standard input': Inappropriate ioctl for device\n")
            self.exit_code = 1
            return
        rows = self.environ.get("LINES") or "24"
        cols = self.environ.get("COLUMNS") or "80"
        if not args:
            self.write("speed 38400 baud; line = 0;\n-brkint -imaxbel iutf8\n")
            return
        if args[0] in ("-a", "--all"):
            self.write(
                f"speed 38400 baud; rows {rows}; columns {cols}; line = 0;\n"
                "intr = ^C; quit = ^\\; erase = ^?; kill = ^U; eof = ^D; eol = <undef>; eol2 = <undef>; "
                "swtch = <undef>; start = ^Q; stop = ^S; susp = ^Z; rprnt = ^R; werase = ^W; lnext = ^V; "
                "discard = ^O; min = 1; time = 0;\n"
                "-parenb -parodd -cmspar cs8 -hupcl -cstopb cread -clocal -crtscts\n"
                "-ignbrk -brkint -ignpar -parmrk -inpck -istrip -inlcr -igncr icrnl ixon -ixoff -iuclc -ixany "
                "-imaxbel iutf8\n"
                "opost -olcuc -ocrnl onlcr -onocr -onlret -ofill -ofdel nl0 cr0 tab0 bs0 vt0 ff0\n"
                "isig icanon iexten echo echoe echok -echonl -noflsh -xcase -tostop -echoprt echoctl echoke "
                "-flusho -extproc\n")
            return
        if args[0] in ("-g", "--save"):
            self.write("500:5:bf:8a3b:3:1c:7f:15:4:0:1:0:11:13:1a:0:12:f:17:16:0:0:0:0:0:0:0:0:0:0:0:0:0:0:0:0\n")
            return
        if args[0] == "size":
            self.write(f"{rows} {cols}\n")
            return
        i = 0
        while i < len(args):
            a = args[i]
            if a in self.NEEDS_ARG:
                if i + 1 >= len(args):
                    self.errorWrite(f"stty: missing argument to '{a}'\nTry 'stty --help' for more information.\n")
                    self.exit_code = 1
                    return
                if a in ("rows", "cols", "columns") and args[i + 1].isdigit():
                    self.environ["LINES" if a == "rows" else "COLUMNS"] = args[i + 1]
                i += 2
                continue
            if a in self.WORDS or re.fullmatch(r"\d+", a) or re.fullmatch(r"[0-9a-f:]{20,}", a):
                i += 1
                continue
            self.errorWrite(f"stty: invalid argument '{a}'\nTry 'stty --help' for more information.\n")
            self.exit_code = 1
            return


for _name, _cls in {
    "type": Command_type, "hash": Command_hash, "alias": Command_alias, "unalias": Command_unalias,
    "umask": Command_umask, "declare": Command_declare, "typeset": Command_typeset, "local": Command_local,
    "readonly": Command_readonly, "let": Command_let, "shopt": Command_shopt, "source": Command_source,
    ".": Command_dot, "getopts": Command_getopts, "wait": Command_wait, "fg": Command_fg, "bg": Command_bg,
    "disown": Command_disown, "times": Command_times, "pushd": Command_pushd, "popd": Command_popd,
    "dirs": Command_dirs, "builtin": Command_builtin, "enable": Command_enable, "compgen": Command_compgen,
    "complete": Command_complete, "compopt": Command_compopt, "caller": Command_caller, "bind": Command_bind,
    "fc": Command_fc, "mapfile": Command_mapfile, "coproc": Command_coproc, "readarray": Command_readarray,
    "tty": Command_tty, "/usr/bin/tty": Command_tty, "stty": Command_stty, "/usr/bin/stty": Command_stty,
    "eval": Command_eval, "__hh_readfile": Command_hh_readfile,
    "env": Command_env, "/usr/bin/env": Command_env,
}.items():
    commands[_name] = _cls
