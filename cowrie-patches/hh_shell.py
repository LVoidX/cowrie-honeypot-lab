# lab realism patch: shell r8 -- runtime helpers for bashparse.py / honeypot.py / protocol.py
# Installed as src/cowrie/shell/hh_shell.py by apply.sh; shell_r8.py adds the hooks that call into it.
# Brace expansion, the full ${...} operator set, indexed arrays, [[ ]] word handling, $- / $! / BASH_SUBSHELL,
# background jobs (&, jobs, wait), pipefail + PIPESTATUS, persistent ~/.bash_history.
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import random
import re
import time

AMARK = "\x1e\x1fA"  # value prefix of an indexed array kept in shell.environ


# ------------------------------------------------------------------ arrays
HOLE = "\x1e\x1dU"  # r14: an unset element of a sparse indexed array (bash keeps the other indexes)


def arr_encode(items) -> str:
    items = list(items)
    while items and items[-1] == HOLE:
        items.pop()
    return AMARK + "\x1f".join(items)


def arr_full(value) -> list:
    """r14: every slot of an indexed array, holes included (a plain string is element 0)."""
    if value is None:
        return []
    a = arr_decode(value)
    return list(a) if a is not None else [value]


def arr_pairs(value) -> list:
    """r14: (index, value) of the set elements, in index order."""
    return [(i, v) for i, v in enumerate(arr_full(value)) if v != HOLE]


def arr_decode(value):
    """list for an array value, None for a plain string."""
    if value is None or not value.startswith(AMARK):
        return None
    body = value[len(AMARK):]
    return body.split("\x1f") if body else []


def arr_first(value: str) -> str:
    h = h_decode(value)
    if h is not None:
        return h.get("0", "")
    a = arr_decode(value)
    if a is None:
        return value
    return a[0] if a and a[0] != HOLE else ""


def arr_items(value):
    if value is None:
        return []
    h = h_decode(value)
    if h is not None:
        return [h[k] for k in h_order(h)]
    a = arr_decode(value)
    return [value] if a is None else [x for x in a if x != HOLE]


# round 9: associative arrays (declare -A): HMARK + "key\x1dvalue" entries joined by \x1f, insertion order kept;
# listed in bash's hash-bucket order (FNV-1 32-bit & 1023, newest first within a bucket).
# KMARK: an array literal with [key]=value elements, resolved by the assignment (indexed or associative).
HMARK = "\x1e\x1fH"
KMARK = "\x1e\x1fK"


def _kv_decode(value, mark):
    if value is None or not value.startswith(mark):
        return None
    body = value[len(mark):]
    out = {}
    if body:
        for ent in body.split("\x1f"):
            k, _s, v = ent.partition("\x1d")
            out.pop(k, None)
            out[k] = v
    return out


def h_decode(value):
    return _kv_decode(value, HMARK)


def k_decode(value):
    return _kv_decode(value, KMARK)


def h_encode(d) -> str:
    return HMARK + "\x1f".join(f"{k}\x1d{v}" for k, v in d.items())


def k_encode(pairs) -> str:
    return KMARK + "\x1f".join(f"{k}\x1d{v}" for k, v in pairs)


def _fnv(s: str) -> int:
    h = 2166136261
    for c in s.encode("utf-8", "surrogateescape"):
        h = (h * 16777619) & 0xFFFFFFFF
        h ^= c
    return h & 1023


def h_order(d):
    keys = list(d)
    return sorted(keys, key=lambda k: (_fnv(k), -keys.index(k)))


def is_assoc(shell, name) -> bool:
    try:
        if h_decode((getattr(shell, "environ", {}) or {}).get(name)) is not None:
            return True
        o = owner(shell)
        return "A" in (((o.__dict__.get("hh_bits") or {}).get("attrs") or {}).get(name, ()))
    except Exception:
        return False


def k_to_indexed(pairs: dict, shell=None, base=None):
    items = list(base or [])
    nxt = len(items) if base is not None else 0
    for k, v in pairs.items():
        if k.startswith("\x00"):
            idx = nxt
        else:
            try:
                from cowrie.shell import arithmetic
                idx = int(arithmetic.evaluate(k, shell.get_variable if shell else (lambda n: None))) if k.strip() else 0
            except Exception:
                idx = 0
        if idx < 0:
            idx = 0
        while len(items) <= idx:
            items.append(HOLE)
        items[idx] = v
        nxt = idx + 1
    return items


# ------------------------------------------------------------------ owner shell / flags
def owner(shell):
    """The non-transient shell around `shell` (pipeline stages, (...) and $(...) carry a `done` Deferred)."""
    try:
        stack = [x for x in shell.protocol.cmdstack if hasattr(x, "queue_line")]
        i = stack.index(shell)
    except Exception:
        return shell
    while i > 0 and getattr(stack[i], "done", None) is not None:
        i -= 1
    return stack[i]


def subshell_depth(shell) -> int:
    try:
        stack = [x for x in shell.protocol.cmdstack if hasattr(x, "queue_line")]
        i = stack.index(shell)
    except Exception:
        return 0
    n = 0
    while i > 0 and getattr(stack[i], "done", None) is not None:
        n += 1
        i -= 1
    return n


SET_O_ON = {"braceexpand", "emacs", "hashall", "histexpand", "history", "interactive-comments", "monitor"}
SET_O_OPTS = ("allexport braceexpand emacs errexit errtrace functrace hashall histexpand history ignoreeof "
              "interactive-comments keyword monitor noclobber noexec noglob nolog notify nounset onecmd physical "
              "pipefail posix privileged verbose vi xtrace").split()
FLAG_OF = {"allexport": "a", "notify": "b", "errexit": "e", "noglob": "f", "hashall": "h", "keyword": "k",
           "monitor": "m", "noexec": "n", "privileged": "p", "onecmd": "t", "nounset": "u", "verbose": "v",
           "xtrace": "x", "braceexpand": "B", "noclobber": "C", "errtrace": "E", "histexpand": "H",
           "physical": "P", "functrace": "T"}
FLAG_ORDER = "abefhikmnprtuvxBCEHPT"


def setopts(shell) -> dict:
    """set -o table of the owner shell (shared with shellbits' shopt -o / set -o)."""
    o = owner(shell)
    st = o.__dict__.get("hh_bits")
    if st is None:
        st = o.__dict__["hh_bits"] = {"aliases": None, "dirstack": [], "umask": 0o022, "shopt": None,
                                      "setopts": None, "attrs": {}, "sp": 0, "getopts_last": None, "complete": {}}
    if st.get("setopts") is None:
        tab = {n: n in SET_O_ON for n in SET_O_OPTS}
        if not o.interactive:
            for n in ("history", "histexpand", "monitor", "emacs"):
                tab[n] = False
        st["setopts"] = tab
    return st["setopts"]


def dollar_dash(shell) -> str:
    o = owner(shell)
    tab = setopts(shell)
    on = {FLAG_OF[n] for n, v in tab.items() if v and n in FLAG_OF}
    if o.interactive:
        on.add("i")
    s = "".join(c for c in FLAG_ORDER if c in on)
    if getattr(o, "syntax_label", None) == "-c":
        s += "c"
    elif o.interactive or getattr(o, "reads_stdin", False):
        s += "s"
    return s


def shellopts(shell) -> str:
    tab = setopts(shell)
    return ":".join(n for n in SET_O_OPTS if tab.get(n))


def bashopts(shell) -> str:
    o = owner(shell)
    st = o.__dict__.get("hh_bits") or {}
    sh = st.get("shopt")
    if sh:
        return ":".join(n for n, v in sh.items() if v)
    on = set("checkwinsize cmdhist complete_fullquote expand_aliases extglob extquote force_fignore globasciiranges "
             "globskipdots hostcomplete interactive_comments login_shell patsub_replacement progcomp promptvars "
             "sourcepath".split())
    if not o.interactive:
        on -= {"checkwinsize", "cmdhist", "expand_aliases", "extglob"}
    if not getattr(o, "is_login_shell", False):
        on.discard("login_shell")
    if o.interactive and (o.user or {}).get("uid", 0) != 0:
        on.add("histappend")
    return ":".join(sorted(on))


def dynamic_array(shell, name):
    """Built-in array variables, encoded; None when not one of them (or unset)."""
    if name in getattr(shell, "hh_unset", ()):
        return None
    if name == "BASH_VERSINFO":
        return arr_encode(["5", "2", "15", "1", "release", "x86_64-pc-linux-gnu"])
    if name == "GROUPS":
        return arr_encode([str((owner(shell).user or {}).get("gid", 0))])
    if name in ("BASH_ARGC", "BASH_ARGV", "BASH_SOURCE", "FUNCNAME"):
        return arr_encode([])
    if name == "BASH_LINENO":
        return arr_encode(["0"])
    return None


BASH_OWN_VARS = ("BASH BASHOPTS BASHPID BASH_ALIASES BASH_ARGC BASH_ARGV BASH_ARGV0 BASH_CMDS BASH_COMMAND "
                 "BASH_LINENO BASH_LOADABLES_PATH BASH_SOURCE BASH_SUBSHELL BASH_VERSINFO BASH_VERSION COLUMNS "
                 "COMP_WORDBREAKS DIRSTACK EPOCHREALTIME EPOCHSECONDS EUID FUNCNAME GROUPS HISTCMD HISTFILE "
                 "HISTFILESIZE HISTSIZE HOSTNAME HOSTTYPE IFS LINENO LINES MACHTYPE MAILCHECK OPTERR OPTIND OSTYPE "
                 "PIPESTATUS PPID PS1 PS2 PS4 RANDOM SECONDS SHELLOPTS SRANDOM UID").split()


def dynamic(shell, name):
    """Variables computed from shell state; None = not handled here (fall through to shell_basics)."""
    if name == "BASH_LOADABLES_PATH":
        return "/usr/local/lib/bash:/usr/lib/bash:/opt/local/lib/bash:/usr/pkg/lib/bash:/opt/pkg/lib/bash:."
    if name == "PPID":
        return str(owner(shell).ppid)
    if name == "BASH_SUBSHELL":
        return str(subshell_depth(shell))
    if name == "LINENO" and name not in getattr(shell, "hh_unset", ()):
        # interactive bash counts every line read since login; a script/-c starts at 1
        o = owner(shell)
        if not getattr(o, "interactive", False):
            return "1"
        return str(max(getattr(getattr(o, "protocol", None), "hh_lineno", 1), 1))
    if name == "SHELLOPTS":
        return shellopts(shell)
    if name == "BASHOPTS":
        return bashopts(shell)
    if name == "-":
        return dollar_dash(shell)
    arr = dynamic_array(shell, name)
    if arr is not None:
        return arr_first(arr)
    if name == "PS1":
        o = owner(shell)
        if not o.interactive:
            return None
        if (o.user or {}).get("uid", 0) == 0:
            return r"${debian_chroot:+($debian_chroot)}\u@\h:\w\$ "
        return (r"${debian_chroot:+($debian_chroot)}\[\033[01;32m\]\u@\h\[\033[00m\]:"
                r"\[\033[01;34m\]\w\[\033[00m\]\$ ")
    return None


# ------------------------------------------------------------------ brace expansion
_RANGE_N = re.compile(r"^([-+]?\d+)\.\.([-+]?\d+)(?:\.\.([-+]?\d+))?$")
_RANGE_C = re.compile(r"^([A-Za-z])\.\.([A-Za-z])(?:\.\.([-+]?\d+))?$")
_MAXB = 20000


def _match_close(s: str, i: int) -> int:
    depth = 0
    j = i
    while j < len(s):
        c = s[j]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return -1


def _split_top(inner: str):
    parts, depth, cur = [], 0, ""
    for c in inner:
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        if c == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += c
    parts.append(cur)
    return parts


def _range(inner: str):
    m = _RANGE_N.match(inner)
    if m:
        a, b = int(m.group(1)), int(m.group(2))
        step = abs(int(m.group(3) or 1)) or 1
        width = 0
        for t in (m.group(1), m.group(2)):
            tt = t.lstrip("+-")
            if len(tt) > 1 and tt.startswith("0"):
                width = max(width, len(t))
        if abs(b - a) // step > _MAXB:
            return None
        seq = range(a, b + 1, step) if a <= b else range(a, b - 1, -step)
        out = []
        for v in seq:
            if width:
                out.append(("-" if v < 0 else "") + str(abs(v)).zfill(width - (1 if v < 0 else 0)))
            else:
                out.append(str(v))
        return out
    m = _RANGE_C.match(inner)
    if m:
        a, b = ord(m.group(1)), ord(m.group(2))
        step = abs(int(m.group(3) or 1)) or 1
        seq = range(a, b + 1, step) if a <= b else range(a, b - 1, -step)
        return [chr(v) for v in seq]
    return None


def brace_expand(s: str, depth: int = 0):
    if depth > 10 or "{" not in s:
        return [s]
    i = s.find("{")
    while i != -1:
        j = _match_close(s, i)
        if j == -1:
            return [s]
        inner = s[i + 1:j]
        parts = _split_top(inner)
        alts = None
        if len(parts) >= 2:
            alts = []
            for p in parts:
                alts.extend(brace_expand(p, depth + 1))
        else:
            alts = _range(inner)
        if alts is not None:
            pre, post = s[:i], s[j + 1:]
            rest = brace_expand(post, depth + 1)
            out = []
            for a in alts:
                for r in rest:
                    out.append(pre + a + r)
                    if len(out) > _MAXB:
                        return out
            return out
        i = s.find("{", i + 1)
    return [s]


def brace_words(word):
    """Brace-expand a parsed word (lark Tree). None when nothing to do, else a list of new word Trees."""
    from lark import Token, Tree
    kids = word.children
    if not any(isinstance(k, Token) and k.type == "LITERAL" and "{" in k for k in kids):
        return None
    ph = []
    s = ""
    for k in kids:
        if isinstance(k, Token) and k.type in ("LITERAL", "HASH_LITERAL"):
            s += str(k)
        else:
            s += "\x00" + chr(0xE000 + len(ph)) + "\x00"
            ph.append(k)
    res = brace_expand(s)
    if len(res) == 1 and res[0] == s:
        return None
    words = []
    for r in res:
        children = []
        for n, piece in enumerate(re.split("\x00(.)\x00", r)):
            if n % 2:
                children.append(ph[ord(piece) - 0xE000])
            elif piece:
                children.append(Token("LITERAL", piece))
        t = Tree("word", children)
        try:
            t._meta = word._meta
        except Exception:
            pass
        words.append(t)
    return words


# ------------------------------------------------------------------ word expansion helpers (async, use the parser)
def _glob_escape(s: str) -> str:
    return "".join("[" + c + "]" if c in "*?[(" else c for c in s)  # r14: "(" too (no extglob from quoted text)


def _scan_dollar(text: str, i: int) -> int:
    """End index of a $(...) / ${...} / $((...)) starting at text[i] == '$'."""
    open_c = text[i + 1]
    close_c = ")" if open_c == "(" else "}"
    depth = 0
    j = i + 1
    q = None
    while j < len(text):
        c = text[j]
        if q:
            if c == "\\" and q == '"':
                j += 2
                continue
            if c == q:
                q = None
        elif c in "'\"" and open_c == "(":
            q = c
        elif c == "\\":
            j += 2
            continue
        elif c == open_c:
            depth += 1
        elif c == close_c:
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    return len(text)


async def expand_word(bp, text: str, mode: str = "plain") -> str:
    """Expand a word operand: quotes removed, $var/${}/$()/`` expanded. mode: plain | glob | regex
    (in glob/regex mode quoted parts are made literal)."""
    out = []
    i = 0
    n = len(text)
    run = ""

    async def flush():
        nonlocal run
        if run:
            out.append(await bp._expand_heredoc(run))
            run = ""

    def lit(s):
        if mode == "glob":
            return _glob_escape(s)
        if mode == "regex":
            return re.escape(s)
        return s

    while i < n:
        c = text[i]
        if c == "'":
            j = text.find("'", i + 1)
            j = n if j == -1 else j
            await flush()
            out.append(lit(text[i + 1:j]))
            i = j + 1
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                if text[j] == "\\":
                    j += 1
                elif text[j] == "$" and j + 1 < n and text[j + 1] in "({":
                    j = _scan_dollar(text, j) - 1
                j += 1
            await flush()
            out.append(lit(await bp._expand_heredoc(text[i + 1:j].replace('\\"', '"'))))
            i = j + 1
        elif c == "\\" and i + 1 < n:
            await flush()
            out.append(lit(text[i + 1]) if mode != "plain" else text[i + 1])
            i += 2
        elif c == "$" and i + 1 < n and text[i + 1] in "({":
            j = _scan_dollar(text, i)
            run += text[i:j]
            i = j
        else:
            run += c
            i += 1
    await flush()
    return "".join(out)


class BadSubst(Exception):
    pass


def _err(msg):
    from cowrie.shell.arithmetic import ArithmeticExpansionError
    e = ArithmeticExpansionError("x", "y", "z")
    e.args = (msg,)
    return e


_NAME = re.compile(r"([A-Za-z_][A-Za-z0-9_]*|[0-9]+|[-@*#?$!])(\[[^\]]*\])?")


def _arith(bp, expr: str) -> int:
    from cowrie.shell import arithmetic
    expr = expr.strip()
    if not expr:
        return 0
    return int(arithmetic.evaluate(expr, bp.context.get_variable))


def _raw(bp, name):
    ctx = bp.context
    if name == "?":
        return ctx.get_status()
    if name == "$":
        return ctx.get_pid()
    if name in ("@", "*"):
        return arr_encode(bp._positional_params())
    if name == "#":
        v = ctx.get_variable("#")
        return v if v is not None else "0"
    if name == "!":
        return ctx.get_variable("!")
    if name == "-":
        return dollar_dash(ctx)
    env = getattr(ctx, "environ", {})
    if name in env:
        return env[name]
    arr = dynamic_array(ctx, name)
    if arr is not None:
        return arr
    return ctx.get_variable(name)


def _get(bp, name, sub):
    """(value or None, is_list, items)"""
    raw = _raw(bp, name)
    if sub is None:
        if name in ("@", "*"):
            return raw, True, arr_items(raw)
        if raw is None:
            return None, False, []
        return arr_first(raw), False, [arr_first(raw)]
    key = sub[1:-1]
    items = arr_items(raw)
    if key in ("@", "*"):
        if raw is None:
            return None, True, []
        return arr_encode(items), True, items
    _h = h_decode(raw)
    if _h is not None:  # round 9: ${m[key]}
        from cowrie.shell import hh_r9
        hv = _h.get(hh_r9._subkey(bp.context, key))
        return hv, False, ([] if hv is None else [hv])
    try:
        idx = _arith(bp, key)
    except Exception:
        idx = 0
    full = arr_full(raw)  # r14: sparse arrays keep their indexes
    if idx < 0:
        idx += len(full)
    if raw is None or idx < 0 or idx >= len(full) or full[idx] == HOLE:
        return None, False, []
    return full[idx], False, [full[idx]]


def _rm_prefix(v, pat, longest):
    cuts = range(len(v) + 1)
    for cut in (reversed(cuts) if longest else cuts):
        if fnmatch.fnmatchcase(v[:cut], pat):
            return v[cut:]
    return v


def _rm_suffix(v, pat, longest):
    cuts = range(len(v) + 1)
    for cut in (cuts if longest else reversed(cuts)):
        if fnmatch.fnmatchcase(v[cut:], pat):
            return v[:cut]
    return v


def _subst(v, pat, rep, mode):
    if pat == "" or len(v) > 4096:
        return v
    n = len(v)
    if mode == "#":
        for j in range(n, -1, -1):
            if fnmatch.fnmatchcase(v[:j], pat):
                return rep + v[j:]
        return v
    if mode == "%":
        for i in range(0, n + 1):
            if fnmatch.fnmatchcase(v[i:], pat):
                return v[:i] + rep
        return v
    out = ""
    i = 0
    done = False
    while i <= n:
        hit = -1
        if not done:
            for j in range(n, i, -1):
                if fnmatch.fnmatchcase(v[i:j], pat):
                    hit = j
                    break
        if hit != -1:
            out += rep
            i = hit
            if mode != "//":
                done = True
            continue
        if i < n:
            out += v[i]
        i += 1
    return out


def _case(v, op, pat):
    if not v:
        return v
    if not pat:
        pat = "?"

    def conv(ch):
        if not fnmatch.fnmatchcase(ch, pat):
            return ch
        if op[0] == "^":
            return ch.upper()
        if op[0] == ",":
            return ch.lower()
        return ch.swapcase()
    if len(op) == 2:
        return "".join(conv(c) for c in v)
    return conv(v[0]) + v[1:]


def _quote_q(v):
    if v == "":
        return "''"
    if any(ord(c) < 32 or ord(c) == 127 for c in v):
        return "$'" + v.encode("unicode_escape").decode().replace("'", "\\'") + "'"
    return "'" + v.replace("'", "'\\''") + "'"


async def param(bp, body: str):
    """Expand ${body}. Returns a string; list results are joined with spaces (the "$@"-like quoted form is handled
    by at_items())."""
    orig = "${" + body + "}"
    ctx = bp.context
    if body.startswith("#") and len(body) > 1 and body[1] not in ":}":
        m = _NAME.fullmatch(body[1:])
        if not m:
            raise _err(f"{orig}: bad substitution")
        name, sub = m.group(1), m.group(2)
        v, is_list, items = _get(bp, name, sub)
        if is_list or name in ("@", "*"):
            return str(len(items))
        return str(len(v or ""))
    indirect = False
    if body.startswith("!") and len(body) > 1:
        rest = body[1:]
        m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)([*@])", rest)
        if m:
            env = getattr(ctx, "environ", {})
            gone = getattr(ctx, "hh_unset", ())
            pool = set(k for k in env if re.fullmatch(r"[A-Za-z_]\w*", k))
            pool |= {k for k in BASH_OWN_VARS if k not in gone}  # round 9: $BASH_VERSION & co. are listed too
            names = sorted(k for k in pool if k.startswith(m.group(1)))
            return " ".join(names)
        m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\[([@*])\]", rest)
        if m:
            raw = _raw(bp, m.group(1))
            _h = h_decode(raw)
            if _h is not None:  # round 9: associative keys
                return " ".join(h_order(_h))
            return " ".join(str(i) for i, _v in arr_pairs(raw)) if raw is not None else ""
        indirect = True
        body = rest
    m = _NAME.match(body)
    if not m:
        raise _err(f"{orig}: bad substitution")
    name, sub = m.group(1), m.group(2)
    op = body[m.end():]
    if indirect:
        target, _l, _i = _get(bp, name, sub)
        if not target:
            if op:
                name, sub = "\x00none", None
            else:
                return ""
        else:
            m2 = _NAME.fullmatch(target)
            if not m2:
                raise _err(f"{target}: invalid variable name")
            name, sub = m2.group(1), m2.group(2)
    v, is_list, items = _get(bp, name, sub)
    joined = " ".join(items) if is_list else (v or "")
    if op == "":
        return joined
    # default / assign / alternate / error
    m = re.match(r"(:?)([-=+?])", op)
    if m:
        colon, kind = m.group(1), m.group(2)
        word = op[m.end():]
        is_set = v is not None and (not colon or joined != "")
        if kind == "-":
            return joined if is_set else await expand_word(bp, word)
        if kind == "+":
            return await expand_word(bp, word) if is_set else ""
        if kind == "=":
            if is_set:
                return joined
            val = await expand_word(bp, word)
            if not re.fullmatch(r"[A-Za-z_]\w*", name) or sub is not None:
                raise _err(f"${name}: cannot assign in this way")
            env = getattr(ctx, "environ", None)
            if env is not None:
                env[name] = val
            return val
        if kind == "?":
            if is_set:
                return joined
            msg = await expand_word(bp, word) if word else (
                "parameter null or not set" if colon else "parameter not set")
            raise _err(f"{name}: {msg}")
    if op[0] == ":":
        # substring
        spec = op[1:]
        parts = spec.split(":", 1)
        try:
            off = _arith(bp, parts[0])
            ln = _arith(bp, parts[1]) if len(parts) > 1 else None
        except Exception:
            raise _err(f"{spec}: syntax error: operand expected") from None
        seq = items if (is_list or name in ("@", "*")) else (v or "")
        if name in ("@", "*") and sub is None:
            seq = [bp.context.get_variable("0") or ""] + list(items)
        L = len(seq)
        if off < 0:
            off = max(L + off, 0) if L + off >= 0 else L + 1
        if off > L:
            return ""
        if ln is None:
            res = seq[off:]
        elif ln < 0:
            end = L + ln
            if end < off:
                raise _err(f"{parts[1].strip()}: substring expression < 0")
            res = seq[off:end]
        else:
            res = seq[off:off + ln]
        return " ".join(res) if isinstance(res, list) else res
    vals = items if is_list else [v or ""]
    if op[:2] in ("##", "%%") or op[0] in "#%":
        longest = op[:2] in ("##", "%%")
        pat = await expand_word(bp, op[2 if longest else 1:], "glob")
        f = _rm_prefix if op[0] == "#" else _rm_suffix
        return " ".join(f(x, pat, longest) for x in vals)
    if op[0] == "/":
        rest = op[1:]
        mode = "/"
        if rest[:1] == "/":
            mode, rest = "//", rest[1:]
        elif rest[:1] == "#":
            mode, rest = "#", rest[1:]
        elif rest[:1] == "%":
            mode, rest = "%", rest[1:]
        pat_s, _sl, rep_s = _split_unquoted(rest, "/")
        pat = await expand_word(bp, pat_s, "glob")
        rep = await expand_word(bp, rep_s) if _sl else ""
        return " ".join(_subst(x, pat, rep, mode) for x in vals)
    if op[0] in "^,~":
        k = 2 if op[:2] in ("^^", ",,", "~~") else 1
        pat = await expand_word(bp, op[k:], "glob")
        return " ".join(_case(x, op[:k], pat) for x in vals)
    if op[0] == "@" and len(op) == 2:
        t = op[1]
        if t == "Q":
            return " ".join(_quote_q(x) for x in vals) if v is not None or is_list else ""
        if t == "U":
            return " ".join(x.upper() for x in vals)
        if t == "u":
            return " ".join(x[:1].upper() + x[1:] for x in vals)
        if t == "L":
            return " ".join(x.lower() for x in vals)
        if t == "E":
            return " ".join(x.encode("latin-1", "backslashreplace").decode("unicode_escape", "replace") for x in vals)
        if t == "P":
            return joined
        if t == "A":
            return f"{name}={_quote_q(joined)}" if v is not None else ""
        if t == "a":
            return "a" if is_list else ""
        if t == "K":
            return " ".join(_quote_q(x) for x in vals)
    raise _err(f"{orig}: bad substitution")


def _split_unquoted(s, sep):
    q = None
    i = 0
    while i < len(s):
        c = s[i]
        if q:
            if c == q:
                q = None
        elif c in "'\"":
            q = c
        elif c == "\\":
            i += 2
            continue
        elif c == sep:
            return s[:i], True, s[i + 1:]
        i += 1
    return s, False, ""


def at_items(bp, body: str):
    """For "${a[@]}" / "${@}" inside double quotes: the list of fields, else None."""
    m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\[@\]", body)
    if m:
        raw = _raw(bp, m.group(1))
        return arr_items(raw) if raw is not None else []
    m = re.fullmatch(r"!([A-Za-z_][A-Za-z0-9_]*)\[@\]", body)  # r14: "${!a[@]}" = one field per index
    if m:
        raw = _raw(bp, m.group(1))
        if raw is None:
            return []
        _h = h_decode(raw)
        if _h is not None:
            return list(h_order(_h))
        return [str(i) for i, _v in arr_pairs(raw)]
    return None


# ------------------------------------------------------------------ arrays: literal + assignment
def _split_elems(text: str):
    out, cur, i, q, have = [], "", 0, None, False
    while i < len(text):
        c = text[i]
        if q:
            cur += c
            if c == "\\" and q == '"' and i + 1 < len(text):
                cur += text[i + 1]
                i += 1
            elif c == q:
                q = None
        elif c in "'\"":
            q = c
            cur += c
            have = True
        elif c == "\\" and i + 1 < len(text):
            cur += text[i:i + 2]
            i += 1
            have = True
        elif c == "$" and i + 1 < len(text) and text[i + 1] in "({":
            j = _scan_dollar(text, i)
            cur += text[i:j]
            i = j - 1
            have = True
        elif c in " \t\n":
            if cur or have:
                out.append(cur)
            cur, have = "", False
        else:
            cur += c
            have = True
        i += 1
    if cur or have:
        out.append(cur)
    return out


def _quoted(word: str) -> bool:
    return any(c in word for c in "'\"\\")


async def array_literal(bp, text: str) -> str:
    """'a=(x "y z" $v)' -> 'a=' + encoded array ('a+=(...)' keeps the '+')."""
    eq = text.index("=(")
    head = text[:eq + 1]
    inner = text[eq + 2:-1]
    items = []
    pairs = []  # round 9: [key]=value elements
    keyed = False
    for w in _split_elems(inner):
        km = re.match(r"^\[([^\]]*)\](\+?)=", w)
        if km:
            keyed = True
            key = await expand_word(bp, km.group(1))
            pairs.append((key, await expand_word(bp, w[km.end():])))
            continue
        val = await expand_word(bp, w)
        vals = [val] if _quoted(w) else val.split()
        items.extend(vals)
        pairs.extend((f"\x00{len(pairs) + i}", v) for i, v in enumerate(vals))
    name = head.rstrip("+=")
    if keyed or is_assoc(bp.context, name):
        return head + k_encode(pairs)
    return head + arr_encode(items)


_EXT_ASSIGN = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)(\[[^\]]*\])?(\+?)=")


def is_ext_assign(piece: str) -> bool:
    m = _EXT_ASSIGN.match(piece)
    return bool(m) and bool(m.group(2) or m.group(3))


def _var_attrs(shell, name) -> str:
    try:
        o = owner(shell)
        return "".join(((o.__dict__.get("hh_bits") or {}).get("attrs") or {}).get(name, ()))
    except Exception:
        return ""


def split_assign(piece: str, environ: dict, shell=None):
    """round 9: honours declare -i / -l / -u on plain assignments (n+=3, lw=ABC)."""
    m = _EXT_ASSIGN.match(piece)
    fl = _var_attrs(shell, m.group(1)) if (m and shell is not None) else ""
    if fl and m.group(2) is None and not piece[m.end():].startswith((AMARK, KMARK)) and \
            arr_decode(environ.get(m.group(1))) is None and h_decode(environ.get(m.group(1))) is None:
        name, val = m.group(1), piece[m.end():]
        if "i" in fl:
            from cowrie.shell import hh_r9
            v = hh_r9.evaluate(val or "0", shell.get_variable)
            if m.group(3):
                v += hh_r9.evaluate(environ.get(name) or "0", shell.get_variable)
            return name, str(v)
        val = (environ.get(name) or "") + val if m.group(3) else val
        if "l" in fl:
            val = val.lower()
        if "u" in fl:
            val = val.upper()
        return name, val
    return _split_assign_raw(piece, environ, shell)


def _split_assign_raw(piece: str, environ: dict, shell=None):
    m = _EXT_ASSIGN.match(piece)
    if not m:
        return piece.split("=", 1)
    name, sub, plus = m.group(1), m.group(2), m.group(3)
    val = piece[m.end():]
    old = environ.get(name)
    oh = h_decode(old)
    kv = k_decode(val)
    assoc = oh is not None or (shell is not None and is_assoc(shell, name))
    if assoc:  # round 9: associative arrays
        d = dict(oh or {})
        if sub is None:
            av = arr_decode(val)
            if av is not None:  # m=(a b): word pairs, like bash 5.1+
                if not plus:
                    d = {}
                for i in range(0, len(av) - 1, 2):
                    d[av[i]] = av[i + 1]
                return name, h_encode(d)
            if kv is not None:
                if not plus:
                    d = {}
                for k, v in kv.items():
                    if k.startswith("\x00"):
                        continue
                    d[k] = (d.get(k, "") + v) if plus and k in d else v
                return name, h_encode(d)
            d["0"] = (d.get("0", "") + val) if plus else val
            return name, h_encode(d)
        from cowrie.shell import hh_r9
        key = hh_r9._subkey(shell, sub[1:-1]) if shell is not None else sub[1:-1]
        d[key] = (d.get(key, "") + val) if plus else val
        return name, h_encode(d)
    if kv is not None:
        base = arr_full(old) if (plus and old is not None) else None
        return name, arr_encode(k_to_indexed(kv, shell, base))
    if sub is None:
        if not plus:
            return name, val
        if arr_decode(val) is not None:
            base = arr_full(old)  # r14: a+=(x) goes after the highest index
            while base and base[-1] == HOLE:
                base.pop()
            return name, arr_encode(base + arr_items(val))
        oa = arr_decode(old) if old is not None else None
        if oa is not None:
            oa = list(oa) or [""]
            oa[0] = ("" if oa[0] == HOLE else oa[0]) + val
            return name, arr_encode(oa)
        return name, (old or "") + val
    key = sub[1:-1]
    items = arr_full(old)  # r14: holes stay holes
    try:
        from cowrie.shell import arithmetic
        idx = int(arithmetic.evaluate(key, (shell.get_variable if shell else environ.get))) if key.strip() else 0
    except Exception:
        idx = 0
    if idx < 0:
        idx += len(items)
    if idx < 0:
        idx = 0
    while len(items) <= idx:
        items.append(HOLE)
    items[idx] = (("" if items[idx] == HOLE else items[idx]) + val) if plus else val
    return name, arr_encode(items)


# ------------------------------------------------------------------ [[ ... ]]
DB_OPS = {"&&", "||", "(", ")", "!"}
PAT_OPS = {"==", "=", "!=", "=~"}


def _db_tokens(inner: str):
    toks = []
    i, n = 0, len(inner)
    regex_next = False
    while i < n:
        c = inner[i]
        if c in " \t\n":
            i += 1
            continue
        if not regex_next:
            two = inner[i:i + 2]
            if two in ("&&", "||"):
                toks.append(("op", two))
                i += 2
                continue
            if c in "()" :
                toks.append(("op", c))
                i += 1
                continue
        j = i
        q = None
        depth = 0
        while j < n:
            ch = inner[j]
            if q:
                if ch == "\\" and q == '"':
                    j += 2
                    continue
                if ch == q:
                    q = None
                j += 1
                continue
            if ch in "'\"":
                q = ch
            elif ch == "\\":
                j += 2
                continue
            elif ch == "$" and j + 1 < n and inner[j + 1] in "({":
                j = _scan_dollar(inner, j)
                continue
            elif not regex_next and ch in "?*+@!" and j + 1 < n and inner[j + 1] == "(":
                k, d2 = j + 1, 0  # r14: extglob group @(a|b) is part of the word
                while k < n:
                    if inner[k] == "(":
                        d2 += 1
                    elif inner[k] == ")":
                        d2 -= 1
                        if d2 == 0:
                            break
                    k += 1
                j = k + 1
                continue
            elif regex_next and ch == "(":
                depth += 1
            elif regex_next and ch == ")" and depth > 0:
                depth -= 1
            elif ch in " \t\n" and depth == 0:
                break
            elif not regex_next and (ch in "()" or inner[j:j + 2] in ("&&", "||")):
                break
            j += 1
        w = inner[i:j]
        toks.append(("re" if regex_next else "w", w))
        regex_next = (w == "=~")
        i = j
    return toks


async def dbracket_fields(bp, text: str):
    inner = text[2:-2]
    fields = ["[["]
    toks = _db_tokens(inner)
    for k, (kind, w) in enumerate(toks):
        if kind == "op":
            fields.append("\x00O" + w)
            continue
        prev = toks[k - 1][1] if k else None
        if w in ("!",) and not _quoted(w):
            fields.append("\x00O!")
            continue
        if kind == "re":
            fields.append("\x00R" + await expand_word(bp, w, "regex"))
        elif prev in ("==", "=", "!=") and toks[k - 1][0] == "w":
            fields.append("\x00G" + await expand_word(bp, w, "glob"))
        else:
            if not _quoted(w) and (w in PAT_OPS or w in ("<", ">") or re.fullmatch(r"-[a-zA-Z]{1,2}", w)):
                fields.append("\x00O" + w)
            else:
                fields.append(await expand_word(bp, w))
    fields.append("]]")
    return fields


# ------------------------------------------------------------------ background jobs
def _stmt_text(stmt) -> str:
    """Source text of a statement, from the positions of its word trees."""
    from lark import Tree
    spans = []
    line = None

    def walk(o, d=0):
        nonlocal line
        if d > 12:
            return
        if isinstance(o, Tree):
            try:
                if not o.meta.empty:
                    spans.append((o.meta.start_pos, o.meta.end_pos))
            except Exception:
                pass
            return
        if isinstance(o, (list, tuple)):
            for x in o:
                walk(x, d + 1)
            return
        if hasattr(o, "__dataclass_fields__"):
            if line is None and isinstance(getattr(o, "line", None), str):
                line = o.line
            for f in o.__dataclass_fields__:
                if f in ("op", "line", "lineno"):
                    continue
                walk(getattr(o, f, None), d + 1)
    walk(stmt)
    if not spans or line is None:
        return ""
    a = min(s for s, _e in spans)
    b = max(e for _s, e in spans)
    return " ".join(line[a:b].split())


def jobs_of(shell):
    o = owner(shell)
    j = o.__dict__.get("hh_jobs")
    if j is None:
        j = o.__dict__["hh_jobs"] = []
    return j


def job_marks(jobs):
    m = {}
    if jobs:
        m[jobs[-1]["n"]] = "+"
    if len(jobs) > 1:
        m[jobs[-2]["n"]] = "-"
    return m


def job_state(job, now=None):
    now = time.time() if now is None else now
    if job["end"] is not None and job["end"] <= now:
        if job.get("sig"):
            return _SIGNAMES.get(job["sig"], f"Signal {job['sig']}")
        st = job["status"]
        return "Done" if st == 0 else f"Exit {st}"
    return job.get("stopped") or "Running"


def job_line(job, mark, state, with_pid=False):
    cmd = job["cmd"] + (" &" if state == "Running" else "")
    if with_pid:
        return f"[{job['n']}]{mark} {job['pid']} {state:<24}{cmd}\n"
    return f"[{job['n']}]{mark}  {state:<24}{cmd}\n"


def notify(shell):
    """Before a prompt: report finished background jobs, like bash."""
    try:
        from cowrie.shell import hh_r9
        hh_r9.clear(shell)  # round 9: process substitutions of the last line are gone
    except Exception:
        pass
    try:
        o = owner(shell)
        jobs = o.__dict__.get("hh_jobs")
        if not jobs:
            return
        now = time.time()
        marks = job_marks(jobs)
        out = ""
        keep = []
        for j in jobs:
            st = job_state(j, now)
            if st.startswith("Stopped"):
                if not j.get("stop_told"):
                    out += job_line(j, marks.get(j["n"], " "), st)
                    j["stop_told"] = True
                keep.append(j)
            elif st != "Running":
                out += job_line(j, marks.get(j["n"], " "), st)
            else:
                keep.append(j)
        jobs[:] = keep
        if out:
            o._write_shell_error(out.encode())
    except Exception:
        pass


_SLEEP = re.compile(r"^(?:nohup\s+)?(?:/usr/bin/|/bin/)?sleep\s+(\d+(?:\.\d+)?)([smhd]?)$")
_SLEEP_INF = re.compile(r"^(?:nohup\s+)?(?:/usr/bin/|/bin/)?sleep\s+(?:inf|infinity)$")
# round 10b: the shell has ONE command stack, so a real asynchronous child (still running while the prompt is back)
# is not possible without rewriting cowrie's input routing. Known long-running programs are emulated instead: the job
# gets a pid, a ps row, `jobs`/`kill`/`wait`/`fg` see it, and only its observable start-up (tail's first lines,
# ping's PING line, nohup's notice) is produced. Anything else still runs to completion before the prompt returns.
_SIGNAMES = {1: "Hangup", 2: "Interrupt", 3: "Quit", 4: "Illegal instruction", 5: "Trace/breakpoint trap",
             6: "Aborted", 7: "Bus error", 8: "Floating point exception", 9: "Killed", 10: "User defined signal 1",
             11: "Segmentation fault", 12: "User defined signal 2", 13: "Broken pipe", 14: "Alarm clock",
             15: "Terminated", 16: "Stack fault", 24: "CPU time limit exceeded", 25: "File size limit exceeded",
             26: "Virtual timer expired", 27: "Profiling timer expired", 29: "I/O possible", 30: "Power failure",
             31: "Bad system call"}
_SIG_IGNORED = (17, 18, 23, 28)  # CHLD CONT URG WINCH: default action is ignore
_SIG_STOP = {19: "Stopped (signal)", 20: "Stopped", 21: "Stopped (tty input)", 22: "Stopped (tty output)"}


def kill_job(job, sig: int) -> bool:
    """Deliver `sig` to an emulated background job (kill %N / kill PID / pkill). True = it changed state."""
    now = time.time()
    if sig == 0 or (job.get("end") is not None and job["end"] <= now):
        return False
    if sig == 18:
        job.pop("stopped", None)
        job.pop("stop_told", None)
        return True
    if sig in _SIG_IGNORED:
        return False
    if sig in _SIG_STOP:
        job["stopped"] = _SIG_STOP[sig]
        return True
    job["sig"] = sig
    job["status"] = 128 + sig
    job["end"] = now
    job.pop("stopped", None)
    cb = job.pop("on_kill", None)
    if cb is not None:
        try:
            cb()
        except Exception:
            pass
    return True


def kill_pid(proto, pid: int, sig: int) -> bool:
    """kill_job() for whichever shell of this session owns background job `pid` (pkill, /usr/bin/kill)."""
    for sh in list(getattr(proto, "cmdstack", None) or []):
        for j in list(sh.__dict__.get("hh_jobs") or []):
            if isinstance(j, dict) and j.get("pid") == pid:
                return kill_job(j, sig)
    return False


def _words(cmdobj) -> list:
    """[(kind, text)] of a bashparse Command: ("w", word source) / ("op", redirection operator)."""
    out = []
    line = getattr(cmdobj, "line", "") or ""
    for it in getattr(cmdobj, "items", None) or []:
        if isinstance(it, str):
            out.append(("op", it))
            continue
        try:
            out.append(("w", line[it.meta.start_pos:it.meta.end_pos]))
        except Exception:
            out.append(("w", "?"))
    return out


def _split_redirs(ws, raw=None):
    """(argv words, {fd: target}) from _words(): `> /dev/null`, `2>&1`, `&> f` ...; `raw` collects the redirections'
    source text and the source of every argv word ({"argv": [...], "redir": [...]}) for re-running them."""
    argv, red = [], {}
    i = 0
    while i < len(ws):
        k, t = ws[i]
        if k == "op":
            tgt = ws[i + 1][1] if i + 1 < len(ws) else ""
            if raw is not None:
                raw["redir"].append(f"{t}{tgt}" if t.endswith("&") else f"{t} {tgt}")
            i += 2
            m = re.match(r"^(\d*)(>>|>&|&>>|&>|>\||>|<<<|<<-|<<|<&|<)$", t)
            if not m:
                continue
            fd, op = m.group(1), m.group(2)
            if op in ("&>", "&>>"):
                red[1] = red[2] = tgt
            elif op in (">", ">>", ">|"):
                red[int(fd or 1)] = tgt
            elif op == ">&":
                n = int(fd or 1)
                red[n] = red.get(int(tgt), "tty") if tgt.isdigit() else tgt
            elif op in ("<", "<&", "<<<", "<<", "<<-"):
                red[int(fd or 0)] = "<"
            continue
        argv.append(_unq(t))
        if raw is not None:
            raw["argv"].append(t)
        i += 1
    return argv, red


def _unq(w: str) -> str:
    if len(w) >= 2 and w[0] == w[-1] and w[0] in "'\"":
        return w[1:-1]
    return w


def _assignment(w: str) -> bool:
    return bool(re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", w))


def _endless_py(code: str) -> bool:
    return bool(re.search(r"\bwhile\s*\(?\s*(True|1)\s*\)?\s*:", code)) and not re.search(r"\b(break|return|exit|_exit|raise)\b", code)


def _endless_pl(code: str) -> bool:
    return bool(re.search(r"\bwhile\s*\(\s*(1|!0)?\s*\)|\bfor\s*\(\s*;\s*;\s*\)|\bwhile\s*\(\s*1\s*\)", code)) and \
        not re.search(r"\b(last|exit|die|return)\b", code)


def _classify(shell, command):
    """What an emulated background job does: None (run it the normal way) or a dict
    {"argv", "end" (None = until killed), "stat", "first" (text to run now for its output), "fail_ok"}."""
    try:
        from cowrie.shell.bashparse import Command as _Cmd, WhileClause as _While
    except Exception:
        return None
    if isinstance(command, _While):
        cond = command.condition
        if command.until or len(cond) != 1 or not isinstance(cond[0], _Cmd):
            return None
        cw = [_unq(t) for k, t in _words(cond[0]) if k == "w"]
        if cw not in (["true"], [":"], ["/bin/true"], ["[", "1", "]"], ["((", "1", "))"]):
            return None
        body = " ; ".join(_stmt_text(s) for s in command.body)
        if re.search(r"\b(break|exit|return)\b", body) or not body.strip():
            return None
        red = _split_redirs(_words(command.redirections))[1] if command.redirections is not None else {}
        busy = not re.search(r"\b(sleep|read|wait|tail|ping|nc|curl|wget)\b", body)
        if busy and red.get(1) != "/dev/null" and re.search(r"\b(echo|printf|cat|yes)\b", body):
            return None  # would flood the terminal
        return {"argv": ["-bash"], "end": None, "stat": "R" if busy else "S", "first": None}
    if not isinstance(command, _Cmd):
        return None
    raw = {"argv": [], "redir": []}
    argv, red = _split_redirs(_words(command), raw)
    src = raw["argv"]
    while argv and _assignment(argv[0]):
        argv, src = argv[1:], src[1:]
    if not argv:
        return None
    nohup = False
    if argv[0] in ("nohup", "/usr/bin/nohup"):
        nohup, argv, src = True, argv[1:], src[1:]
    if not argv:
        return None
    prog = argv[0].rsplit("/", 1)[-1]
    out_null = red.get(1) == "/dev/null"
    res = None
    if prog == "sleep" and len(argv) == 2:
        m = re.match(r"^(\d+(?:\.\d+)?)([smhd]?)$", argv[1])
        if m:
            mult = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
            res = {"end": time.time() + float(m.group(1)) * mult}
        elif argv[1] in ("inf", "infinity"):
            res = {"end": None}
    elif prog == "tail":
        follow, retry, files, keep = False, False, [], [src[0]]
        i = 1
        while i < len(argv):
            a = argv[i]
            i += 1
            if a.startswith("--follow") or a == "--retry":
                follow = True
                retry = retry or a == "--retry" or a == "--follow=name"
                continue
            if a.startswith("--"):
                keep.append(src[i - 1])
                if a in ("--lines", "--bytes", "--pid", "--sleep-interval", "--max-unchanged-stats") and i < len(argv):
                    keep.append(src[i])
                    i += 1
                continue
            if a.startswith("-") and len(a) > 1 and re.match(r"^-[a-zA-Z0-9+]+$", a):
                letters = a[1:]
                if "f" in letters or "F" in letters:
                    follow = True
                    retry = retry or "F" in letters
                    letters = letters.replace("f", "").replace("F", "")
                if letters:
                    keep.append("-" + letters)
                    if letters[-1] in "ncs" and not re.search(r"\d", letters) and i < len(argv):
                        keep.append(src[i])
                        i += 1
                continue
            files.append(a)
            keep.append(src[i - 1])
        if follow and files:
            res = {"end": None, "first": " ".join(keep + raw["redir"]), "fail_ok": retry}
    elif prog == "ping":
        opts = " ".join(argv[1:])
        tgt = argv[-1]
        if not re.search(r"(^|\s)-\w*[cw]", opts) and re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", tgt) and len(argv) >= 2:
            try:
                import ipaddress
                ip = ipaddress.ip_address(tgt)
                gw = (getattr(shell.protocol, "kippoIP", None) or "10.0.3.15").rsplit(".", 1)[0] + ".1"
                if not ip.is_loopback and tgt != gw and not ip.is_unspecified and not ip.is_multicast:
                    res = {"end": None, "say": f"PING {tgt} ({tgt}) 56(84) bytes of data.\n"}
            except ValueError:
                pass
    elif prog == "yes" and out_null:
        res = {"end": None, "stat": "R"}
    elif prog == "cat" and out_null and len(argv) == 2 and argv[1] in ("/dev/zero", "/dev/urandom", "/dev/random"):
        res = {"end": None, "stat": "R"}
    elif prog == "dd" and not any(a.startswith("count=") for a in argv) and \
            any(a in ("if=/dev/zero", "if=/dev/urandom") for a in argv) and \
            (("of=/dev/null" in argv) or (out_null and not any(a.startswith("of=") for a in argv))):
        res = {"end": None, "stat": "R"}
    elif prog in ("python3", "python3.11") and len(argv) >= 3 and argv[1] == "-c":
        code = argv[2]
        if _endless_py(code) and (out_null or not re.search(r"\b(print|write)\b", code)):
            busy = not re.search(r"\b(sleep|input|accept|recv|select|pause|wait|join)\b", code)
            res = {"end": None, "stat": "R" if busy else "S"}
    elif prog == "perl" and len(argv) >= 3 and argv[1] == "-e":
        code = argv[2]
        if _endless_pl(code) and (out_null or not re.search(r"\b(print|printf|say|syswrite)\b", code)):
            busy = not re.search(r"\b(sleep|select|accept|recv|wait)\b", code)
            res = {"end": None, "stat": "R" if busy else "S"}
    if res is None:
        return None
    res.setdefault("stat", "S")
    res.setdefault("first", None)
    res["argv"] = argv
    res["nohup"] = nohup
    res["red"] = red
    return res


def _nohup_notice(shell, red) -> str:
    """coreutils nohup: stdin a terminal -> ignored; stdout a terminal -> appended to nohup.out (created here)."""
    out_tty = 1 not in red
    err_tty = 2 not in red
    if not out_tty and not err_tty:
        return ""
    if out_tty:
        try:
            fs = shell.protocol.fs
            path = (shell.cwd.rstrip("/") or "") + "/nohup.out"
            if not fs.exists(path):
                u = shell.user
                fs.mkfile(path, u.get("uid", 0), u.get("gid", 0), 0, 0o100600)
        except Exception:
            pass
        return "nohup: ignoring input and appending output to 'nohup.out'\n"
    return "nohup: ignoring input\n"


def start_bg(shell, command) -> None:
    """Run `command &`: announce the job, set $!, then either emulate it (sleep, tail -f, ping, endless loops ...:
    the prompt comes back at once and the job keeps "running" until killed / its end time) or run it to completion."""
    import copy as _copy
    proto = shell.protocol
    try:
        pid = proto.next_pid()
    except Exception:
        pid = random.randint(2000, 30000)
    o = owner(shell)
    jobs = jobs_of(shell)
    n = (max(j["n"] for j in jobs) + 1) if jobs else 1
    text = _stmt_text(command) or "job"
    try:
        from cowrie.shell.bashparse import WhileClause as _While
        if isinstance(command, _While):
            text = ("until " if command.until else "while ") + "; ".join(_stmt_text(s) for s in command.condition) + \
                "; do\n    " + ";\n    ".join(_stmt_text(s) for s in command.body) + ";\ndone"
            if command.redirections is not None:
                text += " " + " ".join(t for _k, t in _words(command.redirections))
    except Exception:
        pass
    job = {"n": n, "pid": pid, "cmd": text, "status": 0, "end": None, "start": time.time()}
    jobs.append(job)
    shell.environ["!"] = str(pid)
    if o.interactive and o is shell:
        shell._write_shell_error(f"[{n}] {pid}\n".encode())
    try:
        em = _classify(shell, command)
    except Exception:
        em = None
    if em is not None:
        job["argv"] = em["argv"]
        job["stat"] = em["stat"]
        job["end"] = em["end"]
        if em.get("nohup"):
            msg = _nohup_notice(shell, em["red"])
            if msg:
                shell._write_shell_error(msg.encode())
        if em.get("say") and 1 not in em["red"]:
            shell._write_shell_error(em["say"].encode())
        line = em.get("first")
        if line:
            # tail -f: print the starting lines now (same words, same redirections), then keep "following"
            try:
                stmts = shell._resolve_eof(shell.bashparser.parse(line), line, 1)
            except Exception:
                stmts = None
            if stmts:
                def fin_first(child):
                    if child.last_exit_code != 0 and not em.get("fail_ok"):
                        if 2 not in em["red"]:
                            shell._write_shell_error(b"tail: no files remaining\n")
                        job["status"] = 1
                        job["end"] = time.time()
                    shell.last_exit_code = 0
                    shell._advance()
                shell.run_child(stmts, fds=dict(shell.fds), capture_buf=shell._capture, stdin=b"",
                                inherits_stdin=False).addCallback(fin_first)
                return
        shell.last_exit_code = 0
        shell._advance()
        return
    c2 = _copy.copy(command)
    try:
        c2.hh_bg = False
        c2.op = None
    except Exception:
        pass

    def fin(child):
        job["status"] = child.last_exit_code
        job["end"] = time.time()
        shell.last_exit_code = 0
        shell._advance()

    shell.run_child([c2], fds=dict(shell.fds), capture_buf=shell._capture, stdin=b"",
                    inherits_stdin=False).addCallback(fin)



# ------------------------------------------------------------------ pipelines
def pipe_done(shell, statuses) -> None:
    if not statuses:
        return
    shell.environ["PIPESTATUS"] = arr_encode([str(s) for s in statuses])
    try:
        if setopts(shell).get("pipefail"):
            nz = [s for s in statuses if s]
            shell.last_exit_code = nz[-1] if nz else 0
    except Exception:
        pass


# ------------------------------------------------------------------ history persistence
HIST_MAX_FILE = 2000
HIST_MAX_MEM = 1000


def _state_dir():
    try:
        from cowrie.core.config import CowrieConfig
        base = CowrieConfig.get("honeypot", "state_path", fallback="var/lib/cowrie")
    except Exception:
        base = "var/lib/cowrie"
    return os.path.join(base, "hh-history")


def _key(proto) -> str:
    ip = str(getattr(proto, "realClientIP", "") or "")
    try:
        user = str(proto.user.username)
    except Exception:
        user = "?"
    return hashlib.sha256(f"hh-hist|{ip}|{user}".encode()).hexdigest()[:24]


def _pristine_hist(path):
    """The history file as the image ships it (honeyfs file or pickle contents), b"" if it has none, None if unknown."""
    try:
        from cowrie.core import honeyfs
        from cowrie.core.config import CowrieConfig
        from cowrie.shell import fs as F
        node = honeyfs.get_tree()
        for piece in [x for x in path.split("/") if x]:
            if not isinstance(node, list) or node[F.A_TYPE] != F.T_DIR:
                return b""
            node = next((c for c in node[F.A_CONTENTS] if c[F.A_NAME] == piece), None)
            if node is None:
                return b""
        if node[F.A_TYPE] != F.T_FILE:
            return b""
        if isinstance(node[F.A_CONTENTS], (bytes, bytearray)):
            return bytes(node[F.A_CONTENTS])
        cp = CowrieConfig.get("honeypot", "contents_path", fallback="")
        real = os.path.join(cp, path.lstrip("/")) if cp else ""
        if real and os.path.isfile(real):
            with open(real, "rb") as f:
                return f.read()
        return b""
    except Exception:
        return None


def hist_load(proto) -> None:
    try:
        shell = proto.cmdstack[0]
        proto.hh_top_shell = shell
        home = shell.user.get("home") or "/root"
        path = home.rstrip("/") + "/.bash_history"
        saved, mtime = [], None
        fn = os.path.join(_state_dir(), _key(proto) + ".json")
        try:
            with open(fn, encoding="utf-8") as f:
                d = json.load(f)
            saved = [str(x) for x in d.get("lines", [])][-HIST_MAX_FILE:]
            mtime = float(d.get("mtime") or 0) or None
        except Exception:
            pass
        fs = proto.fs
        base = b""
        node = None
        try:
            if fs.exists(path):
                node = fs.getfile(path)
                base = bytes(fs.file_contents(path) or b"")
        except Exception:
            node = None
        pristine = _pristine_hist(path)
        if pristine is not None and saved:
            # round 11b (audit a9: mark's history repeated in blocks): the base is the image's file, never the session's
            # copy - hh-persist restores /home with last time's merged file, and adding `saved` to that doubled it
            base = pristine
        lines = base.decode("utf-8", "replace").splitlines()
        if saved:
            lines = (lines + saved)[-HIST_MAX_FILE:]
            data = ("\n".join(lines) + "\n").encode()
            from cowrie.shell import fs as F
            if node is None:
                uid, gid = int(shell.user.get("uid", 0)), int(shell.user.get("gid", 0))
                fs.mkfile(path, uid, gid, len(data), 0o100600)
                node = fs.getfile(path)
            node[F.A_CONTENTS] = data
            node[F.A_SIZE] = len(data)
            try:
                node[F.A_REALFILE] = None
            except Exception:
                pass
            if mtime:
                node[F.A_CTIME] = mtime
        proto.historyLines = [x.encode("utf-8") for x in lines[-HIST_MAX_MEM:]]
        proto.historyPosition = len(proto.historyLines)
        proto.hh_hist_start = len(proto.historyLines)
    except Exception:
        proto.hh_hist_start = len(getattr(proto, "historyLines", []) or [])


def hist_save(proto) -> None:
    try:
        if getattr(proto, "hh_hist_saved", False):
            return
        proto.hh_hist_saved = True
        shell = getattr(proto, "hh_top_shell", None)
        if shell is None:
            return
        start = getattr(proto, "hh_hist_start", 0)
        new = [x.decode("utf-8", "replace") for x in (proto.historyLines or [])[start:]]
        if not new:
            return
        env = shell.environ or {}
        home = (shell.user or {}).get("home") or "/root"
        hf = env.get("HISTFILE")
        if hf is None and "HISTFILE" in getattr(shell, "hh_unset", ()):
            return
        if hf is not None and hf != home.rstrip("/") + "/.bash_history":
            return
        hs = env.get("HISTSIZE")
        if hs is not None and hs.strip() in ("0",):
            return
        st = shell.__dict__.get("hh_bits") or {}
        if (st.get("setopts") or {}).get("history") is False:
            return
        d = _state_dir()
        os.makedirs(d, exist_ok=True)
        fn = os.path.join(d, _key(proto) + ".json")
        old = []
        try:
            with open(fn, encoding="utf-8") as f:
                old = json.load(f).get("lines", [])
        except Exception:
            pass
        lines = (old + new)[-HIST_MAX_FILE:]
        blob = json.dumps({"lines": lines, "mtime": time.time()})
        if len(blob) > 400_000:
            while lines and len(json.dumps({"lines": lines, "mtime": 0})) > 400_000:
                lines = lines[len(lines) // 4:]
            blob = json.dumps({"lines": lines, "mtime": time.time()})
        tmp = fn + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(blob)
        os.replace(tmp, fn)
        if random.random() < 0.03:
            cutoff = time.time() - 90 * 86400
            for x in os.listdir(d):
                p = os.path.join(d, x)
                try:
                    if os.path.getmtime(p) < cutoff:
                        os.remove(p)
                except OSError:
                    pass
    except Exception:
        pass


def hist_keep(proto, line: bytes) -> bool:
    """HISTCONTROL=ignoreboth: no lines starting with a space, no immediate duplicates."""
    proto.hh_lineno = getattr(proto, "hh_lineno", 0) + 1  # $LINENO of an interactive shell
    if not line or line[:1] in (b" ", b"\t"):
        return False
    h = getattr(proto, "historyLines", None) or []
    return not (h and h[-1] == line)


# ------------------------------------------------------------------ UTF-8 keystrokes
def utf8_key(proto, keyID):
    """Group UTF-8 bytes into one character; returns the complete char bytes, b'' while incomplete, None = not UTF-8."""
    if not isinstance(keyID, bytes) or len(keyID) != 1:
        return None
    b = keyID[0]
    pend = proto.__dict__.get("_hh_u8", b"")
    if b < 0x80:
        proto._hh_u8 = b""
        return None
    if 0xC0 <= b:
        pend = keyID
    else:
        pend = pend + keyID if pend else b""
        if not pend:
            return b""
    proto._hh_u8 = pend
    lead = pend[0]
    need = 2 if lead < 0xE0 else 3 if lead < 0xF0 else 4
    if len(pend) >= need:
        proto._hh_u8 = b""
        return pend[:need]
    return b""


try:  # round 9: installs the bash 5.2 arithmetic evaluator (cowrie.shell.arithmetic.evaluate) at startup
    from cowrie.shell import hh_r9 as _hh_r9  # noqa: F401
except Exception:
    pass
