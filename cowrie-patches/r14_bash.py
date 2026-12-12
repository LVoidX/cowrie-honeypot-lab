# lab realism patch r14 (2026-12-11): bash 5.2 behaviour the hunter report found missing.
#  1. arithmetic is not a here-document: "<<" inside $(( )), (( )) and for (( )) is a shift (prescan frames)
#  2. history expansion (!! !$ !-2 !str !?str? ^a^b, word designators, :h :t :r :e :p :s :gs :& :q :x),
#     echoed before it runs, "-bash: !x: event not found", nothing inside '..', "hi!" / x!=y / $! / ${!v} / [!a]
#  3. extglob ?() *() +() @() !() in pathname expansion, case patterns, [[ == ]] and ${v#pat}-style operators
#  4. RANDOM=n seeds bash's own generator (Park-Miller "minimal standard" + 5.2 fold), same sequence as bash
#  5. set -x / bash -x / sh -x: "+ cmd args" traces on stderr (PS4, "++" inside $( ), for/case/(( )) headers)
#  6. FUNCNAME / ${FUNCNAME[@]} inside functions ("main" at the bottom in a script); IFS=: read -a splits on IFS
#     (sparse arrays live in hh_shell.py / r8cmds.py / shellbits.py)
# Installed as src/cowrie/commands/r14_bash.py (a command module, so it loads after the shell modules).
from __future__ import annotations

import fnmatch as _fnmatch_mod
import random
import re
from typing import Any

from twisted.logger import Logger

commands: dict[str, Any] = {}
_log = Logger()


def _warn(what: str, exc: Exception) -> None:
    try:
        _log.warn("r14_bash: {what} not installed: {exc!r}", what=what, exc=exc)
    except Exception:
        pass


# ====================================================================================== 1. arithmetic vs here-docs
class _Frame(str):
    """A prescan frame that compares equal to ")" (an unfinished one reads as an open "$(" / "(") but is
    told apart by identity."""


_ARITH_D = _Frame(")")  # $(( ... ))
_ARITH_C = _Frame(")")  # (( ... )) / for (( ... ))
_APAREN = _Frame(")")  # a "(" nested inside arithmetic
_EXTG_F = _Frame(")")  # an extglob group ?( *( +( @( !(

try:
    from cowrie.shell import prescan as _ps

    _orig_in_command = _ps._Scanner._in_command

    def _in_arith(self) -> None:
        text, i, n = self.text, self.i, self.n
        c = text[i]
        top = self.stack[-1][0]
        if c == "\n":
            self.line += 1
            self.i += 1
            return
        if c == "\\":
            self.i += 2
            return
        if c in ("'", '"', "`"):
            self.stack.append((c, self.line))
            self.i += 1
            return
        if c == "$" and text.startswith("$((", i):
            self.stack.append((_ARITH_D, self.line))
            self.i += 3
            return
        if c == "$" and text.startswith("$(", i):
            self.stack.append((_ps._CMDSUB, self.line))
            self.i += 2
            return
        if c == "$" and text.startswith("${", i):
            self.stack.append((_ps._BRACE, self.line))
            self.i += 2
            return
        if c == "(":
            self.stack.append((_APAREN, self.line))
            self.i += 1
            return
        if c == ")":
            if top is _APAREN:
                self.stack.pop()
                self.i += 1
                return
            if text.startswith("))", i):
                self.stack.pop()
                self.i += 2
                self.word_start = False
                return
            # a lone ")": it was "$( (" / "( (" -- nested groups after all; this closes the inner one
            opened = self.stack.pop()[1]
            self.stack.append((_ps._CMDSUB if top is _ARITH_D else _ps._PAREN, opened))
            self.i += 1
            self.word_start = True
            return
        self.i += 1

    def _in_extglob(self) -> None:
        """Inside ?(...): everything up to the matching ")" belongs to the word (bash's parse_matched_pair)."""
        c = self.text[self.i]
        if c == "\\":
            self.i += 2
            return
        if c in ("'", '"', "`"):
            self.stack.append((c, self.line))
        elif c == "(":
            self.stack.append((_EXTG_F, self.line))
        elif c == ")":
            self.stack.pop()
        elif c == "\n":
            self.line += 1
        self.i += 1

    def _in_command(self) -> None:
        top = self.stack[-1][0] if self.stack else None
        if top is _ARITH_D or top is _ARITH_C or top is _APAREN:
            return _in_arith(self)
        if top is _EXTG_F:
            return _in_extglob(self)
        text, i = self.text, self.i
        if text.startswith("$((", i):
            self.stack.append((_ARITH_D, self.line))
            self.i += 3
            self.word_start = False
            return
        if text[i] in "?*+@!" and text.startswith("(", i + 1) and (i == 0 or text[i - 1] != "$"):
            # an extglob group: open until its ")" (bash keeps reading at "> " / "unexpected EOF ... `)'")
            self.stack.append((_EXTG_F, self.line))
            self.i += 2
            self.word_start = False
            return
        if self.word_start and text.startswith("((", i):
            self.stack.append((_ARITH_C, self.line))
            self.i += 2
            self.word_start = False
            return
        return _orig_in_command(self)

    _ps._Scanner._in_command = _in_command

    _orig_run = _ps._Scanner.run

    def run(self):
        res = _orig_run(self)
        if self.stack and self.stack[-1][0] is _EXTG_F:
            res.incomplete_line = self.line  # "line 1: unexpected EOF while looking for matching `)'"
        return res

    _ps._Scanner.run = run

    _orig_in_dq = _ps._Scanner._in_double_quotes

    def _in_double_quotes(self) -> None:
        if self.text.startswith("$((", self.i):
            self.stack.append((_ARITH_D, self.line))
            self.i += 3
            return
        return _orig_in_dq(self)

    _ps._Scanner._in_double_quotes = _in_double_quotes
except Exception as e:  # pragma: no cover
    _warn("arithmetic prescan", e)


# ====================================================================================== 3. extglob matcher
_EXT_OPS = "?*+@!"
_EXT_RX = re.compile(r"[?*+@!]\(")
_POSIX = {"alpha": "a-zA-Z", "digit": "0-9", "alnum": "a-zA-Z0-9", "upper": "A-Z", "lower": "a-z",
          "space": " \\t\\n\\r\\f\\v", "blank": " \\t", "xdigit": "0-9A-Fa-f", "cntrl": "\\x00-\\x1f\\x7f",
          "print": "\\x20-\\x7e", "graph": "\\x21-\\x7e", "word": "\\w",
          "punct": re.escape("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")}


def _bracket(pairs, k):
    """[...] at pairs[k] -> (compiled one-char regex, index after "]") or (None, k) when it does not close."""
    n = len(pairs)
    j = k + 1
    neg = False
    if j < n and pairs[j][0] in "!^":
        neg = True
        j += 1
    body = []
    first = True
    while j < n:
        c = pairs[j][0]
        if c == "]" and not first:
            break
        first = False
        if c == "[" and j + 1 < n and pairs[j + 1][0] == ":":
            end = j + 2
            while end + 1 < n and not (pairs[end][0] == ":" and pairs[end + 1][0] == "]"):
                end += 1
            name = "".join(p[0] for p in pairs[j + 2:end])
            if end + 1 < n and name in _POSIX:
                body.append(_POSIX[name])
                j = end + 2
                continue
        if c in "\\^[]":
            body.append("\\" + c)
        else:
            body.append(c)
        j += 1
    if j >= n:
        return None, k
    try:
        return re.compile("[" + ("^" if neg else "") + "".join(body) + "]", re.S), j + 1
    except re.error:
        return None, k


def _closes(pairs, k) -> bool:
    depth = 0
    for c, a in pairs[k:]:
        if not a:
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return True
    return False


def ext_compile(pairs):
    """(char, active) pairs -> pattern tree: tuple of nodes ("c", ch) ("?",) ("*",) ("[", rx) ("x", op, alts)."""
    pos = [0]
    n = len(pairs)

    def seq(in_group):
        alts, cur = [], []
        while pos[0] < n:
            c, a = pairs[pos[0]]
            if in_group and a and c == "|":
                alts.append(tuple(cur))
                cur = []
                pos[0] += 1
                continue
            if in_group and a and c == ")":
                alts.append(tuple(cur))
                pos[0] += 1
                return tuple(alts)
            if a and c in _EXT_OPS and pos[0] + 1 < n and pairs[pos[0] + 1] == ("(", True) and _closes(pairs, pos[0] + 1):
                pos[0] += 2
                cur.append(("x", c, seq(True)))
                continue
            if a and c == "*":
                if not (cur and cur[-1] == ("*",)):
                    cur.append(("*",))
                pos[0] += 1
                continue
            if a and c == "?":
                cur.append(("?",))
                pos[0] += 1
                continue
            if a and c == "[":
                rx, j = _bracket(pairs, pos[0])
                if rx is not None:
                    cur.append(("[", rx))
                    pos[0] = j
                    continue
            cur.append(("c", c))
            pos[0] += 1
        if in_group:
            alts.append(tuple(cur))
            return tuple(alts)
        return tuple(cur)

    return seq(False)


def _has_neg(tree) -> bool:
    for node in tree:
        if node[0] == "x":
            if node[1] == "!" or any(_has_neg(a) for a in node[2]):
                return True
    return False


def _to_regex(tree) -> str:
    out = []
    for node in tree:
        t = node[0]
        if t == "c":
            out.append(re.escape(node[1]))
        elif t == "?":
            out.append(".")
        elif t == "*":
            out.append(".*")
        elif t == "[":
            out.append(node[1].pattern)
        else:
            inner = "|".join(_to_regex(a) for a in node[2])
            if node[1] == "!":  # approximation, only used for very long strings
                out.append(f"(?:(?!(?:{inner})$).*?)")
            else:
                out.append(f"(?:{inner})" + {"@": "", "?": "?", "*": "*", "+": "+"}[node[1]])
    return "".join(out)


def ext_match(tree, s: str) -> bool:
    if not _has_neg(tree) or len(s) > 2000:
        try:
            return re.fullmatch(_to_regex(tree), s, re.S) is not None
        except re.error:
            return False
    n = len(s)
    memo: dict = {}

    def seq_ends(sq, p):
        key = (id(sq), p)
        r = memo.get(key)
        if r is not None:
            return r
        cur = {p}
        for node in sq:
            nxt = set()
            for q in cur:
                nxt |= node_ends(node, q)
            cur = nxt
            if not cur:
                break
        memo[key] = cur
        return cur

    def alts_ends(alts, p):
        r = set()
        for a in alts:
            r |= seq_ends(a, p)
        return r

    def node_ends(node, p):
        t = node[0]
        if t == "c":
            return {p + 1} if p < n and s[p] == node[1] else set()
        if t == "?":
            return {p + 1} if p < n else set()
        if t == "*":
            return set(range(p, n + 1))
        if t == "[":
            return {p + 1} if p < n and node[1].match(s[p]) else set()
        key = (id(node), p)
        r = memo.get(key)
        if r is not None:
            return r
        op, alts = node[1], node[2]
        if op == "@":
            r = alts_ends(alts, p)
        elif op == "?":
            r = {p} | alts_ends(alts, p)
        elif op in "*+":
            r = set()
            frontier = {p}
            while frontier:
                new = set()
                for q in frontier:
                    new |= alts_ends(alts, q)
                new -= r
                r |= new
                frontier = new
            if op == "*":
                r.add(p)
        else:  # "!": anything here that no alternative matches as a whole
            r = set(range(p, n + 1)) - alts_ends(alts, p)
        memo[key] = r
        return r

    return n in seq_ends(tree, 0)


def has_ext(pairs) -> bool:
    for k in range(len(pairs) - 1):
        c, a = pairs[k]
        if a and c in _EXT_OPS and pairs[k + 1] == ("(", True) and _closes(pairs, k + 1):
            return True
    return False


def _fn_pairs(pat: str):
    """An fnmatch-style pattern (quoted chars already escaped as [c]) -> pairs; a backslash quotes."""
    out = []
    i = 0
    while i < len(pat):
        c = pat[i]
        if c == "\\" and i + 1 < len(pat):
            out.append((pat[i + 1], False))
            i += 2
            continue
        out.append((c, True))
        i += 1
    return out


def _raw_pairs(pattern: str):
    """A raw case pattern ('..', "..", \\x quoted) -> pairs."""
    out = []
    i, n = 0, len(pattern)
    while i < n:
        c = pattern[i]
        if c == "'":
            j = pattern.find("'", i + 1)
            j = n if j < 0 else j
            out.extend((x, False) for x in pattern[i + 1:j])
            i = j + 1
        elif c == '"':
            j = i + 1
            while j < n and pattern[j] != '"':
                if pattern[j] == "\\" and j + 1 < n and pattern[j + 1] in '"\\$`':
                    j += 1
                out.append((pattern[j], False))
                j += 1
            i = j + 1
        elif c == "\\" and i + 1 < n:
            out.append((pattern[i + 1], False))
            i += 2
        else:
            out.append((c, True))
            i += 1
    return out


class _FnmatchShim:
    """Stands in for the fnmatch module in hh_shell / r8cmds: extglob patterns go to ext_match."""

    def __getattr__(self, name):
        return getattr(_fnmatch_mod, name)

    @staticmethod
    def fnmatchcase(name, pat):
        if isinstance(pat, str) and isinstance(name, str) and _EXT_RX.search(pat):
            pairs = _fn_pairs(pat)
            if has_ext(pairs):
                return ext_match(ext_compile(pairs), name)
        return _fnmatch_mod.fnmatchcase(name, pat)

    def fnmatch(self, name, pat):
        return self.fnmatchcase(name, pat)


_SHIM = _FnmatchShim()

try:
    from cowrie.shell import hh_shell as _HH

    _HH.fnmatch = _SHIM
except Exception as e:  # pragma: no cover
    _warn("extglob in ${v#pat}", e)
try:
    from cowrie.commands import r8cmds as _R8

    _R8.fnmatch = _SHIM
except Exception as e:  # pragma: no cover
    _warn("extglob in [[ ]]", e)

try:
    from cowrie.shell import honeypot as _HP

    _orig_case_match = _HP._case_match

    def _case_match(word, pattern):
        if _EXT_RX.search(pattern):
            pairs = _raw_pairs(pattern)
            if has_ext(pairs):
                return ext_match(ext_compile(pairs), word)
        return _orig_case_match(word, pattern)

    _HP._case_match = _case_match
except Exception as e:  # pragma: no cover
    _warn("extglob in case", e)

# the grammar: an extglob group is part of a word (it was "word" + "(" = syntax error)
try:
    from lark import Lark

    from cowrie.shell import bashparse as _BP

    _I0 = r"""[^()'"`\\$]"""
    _G1 = r"[?*+@!]?\((?:" + _I0 + r")*\)"
    _G2 = r"[?*+@!]?\((?:" + _I0 + "|" + _G1 + r")*\)"
    _EXTG = r"[?*+@!]\((?:" + _I0 + "|" + _G2 + r")*\)"
    _OLD_TAIL = "[^ \\t\\r\\n|&;<>()$`'\"\\\\]+/"
    _NEW_TAIL = ("(?:[^ \\t\\r\\n|&;<>()$`'\"\\\\?*+@!]|[?*+@!](?!\\()|" + _EXTG + ")+/")
    _g = _BP._GRAMMAR
    _lines = _g.split("\n")
    _idx = [k for k, ln in enumerate(_lines) if ln.startswith("LITERAL: /")]
    if len(_idx) == 1 and _lines[_idx[0]].endswith(_OLD_TAIL):
        _lines[_idx[0]] = _lines[_idx[0]][: -len(_OLD_TAIL)] + _NEW_TAIL
        _new_g = "\n".join(_lines)
        _BP._parser = Lark(_new_g, start=["start", "heredoc_body"], parser="earley", lexer="dynamic",
                           propagate_positions=True)
        _BP._GRAMMAR = _new_g
    else:
        _log.warn("r14_bash: LITERAL rule not found, extglob words stay syntax errors")
except Exception as e:  # pragma: no cover
    _warn("extglob grammar", e)

# pathname expansion with extglob (normal globs keep the original matcher)
try:
    from cowrie.shell import bashparse as _BP2

    _orig_glob = _BP2.BashParser._glob_expand

    def _glob_expand(self, gparts):
        chars = [(c, a) for t, a in gparts for c in t]
        if not has_ext(chars):
            return _orig_glob(self, gparts)
        import posixpath
        comps = [[]]
        depth = 0
        for c, a in chars:
            if a and c == "(":
                depth += 1
            elif a and c == ")":
                depth = max(0, depth - 1)
            if c == "/" and depth == 0:
                comps.append([])
            else:
                comps[-1].append((c, a))
        absolute = bool(chars) and chars[0][0] == "/"
        proto = getattr(self.context, "protocol", None)
        fs = getattr(proto, "fs", None)
        cwd = getattr(self.context, "cwd", None) or getattr(proto, "cwd", None) or "/"
        if fs is None:
            return []
        usr = getattr(self.context, "user", None)

        def pc(p, w):
            return fs.perm_check(p, usr, w) if hasattr(fs, "perm_check") else True

        def is_glob(comp):
            return any(a and c in "*?[" for c, a in comp) or has_ext(comp)

        results = [("", "/")] if absolute else [("", cwd)]
        if absolute:
            comps = comps[1:]
        for k, comp in enumerate(comps):
            last = k == len(comps) - 1
            text = "".join(c for c, _ in comp)
            nxt = []
            tree = ext_compile(comp) if is_glob(comp) else None
            for shown, real in results:
                if tree is None:
                    rp = posixpath.normpath(posixpath.join(real, text)) if text else real
                    if text in ("", ".", "..") or (fs.exists(rp) and pc(rp, "")):
                        nxt.append((shown + text + ("" if last else "/"), rp))
                    continue
                try:
                    names = fs.listdir(real) if fs.isdir(real) and pc(real, "r") else []
                except Exception:
                    names = []
                dot_ok = bool(comp) and comp[0][0] == "."
                for name in sorted(names):
                    if name in (".", ".."):
                        continue
                    if name.startswith(".") and not dot_ok:
                        continue
                    if ext_match(tree, name):
                        rp = posixpath.join(real, name)
                        if not last and not fs.isdir(rp):
                            continue
                        nxt.append((shown + name + ("" if last else "/"), rp))
            results = nxt
            if not results:
                return []
        if absolute:
            return ["/" + shown for shown, _ in results]
        return [shown for shown, _ in results]

    _BP2.BashParser._glob_expand = _glob_expand
except Exception as e:  # pragma: no cover
    _warn("extglob pathname expansion", e)


# ====================================================================================== 2. history expansion
class HistError(Exception):
    pass


_SEARCH_DELIMS = ";&()|<>"
_EVENT_DELIMS = "^$*%-"
_WORD_DELIMS = " \t\n;&()|<>"
_LAST = object()  # the "$" word index


def _tokenize(line: str):
    """history_tokenize(): shell words, quotes kept, operators as their own words."""
    out = []
    i, n = 0, len(line)
    while i < n:
        if line[i] in " \t\n":
            i += 1
            continue
        start = i
        if line[i] in ";&|<>()":
            two = line[i:i + 2]
            if two in ("&&", "||", ";;", ">>", "<<", "&>", ">&", "<&", "|&", ">|", "<>"):
                i += 2
                if line[i - 2:i + 1] in ("<<<", "<<-", "&>>"):
                    i += 1
            else:
                i += 1
            out.append(line[start:i])
            continue
        depth = 0
        while i < n:
            c = line[i]
            if c == "\\" and i + 1 < n:
                i += 2
                continue
            if c in "'\"`":
                j = i + 1
                while j < n and line[j] != c:
                    if line[j] == "\\" and c != "'":
                        j += 1
                    j += 1
                i = j + 1
                continue
            if c == "$" and line[i + 1:i + 2] in ("(", "{"):
                depth += 1
                i += 2
                continue
            if depth and c in "({":
                depth += 1
            elif depth and c in ")}":
                depth -= 1
            elif not depth and (c in " \t\n" or c in ";&|<>()"):
                if c in "<>" and line[start:i].isdigit():  # 2>file: the fd belongs to the operator
                    pass
                break
            i += 1
        out.append(line[start:i])
    return out


def _arg_extract(first, last, line):
    words = _tokenize(line)
    ln = len(words)
    if last is _LAST:
        last = ln - 1
    elif last < 0:
        last = ln + last - 1
    if first is _LAST:
        first = ln - 1
    last += 1
    if first >= ln or last > ln or first < 0 or last < 0 or first > last:
        return None
    return " ".join(words[first:last])


def _word_spec(s, i, event):
    """get_history_word_specifier(); -> (text or None for 'none', new i); raises 'bad' as KeyError."""
    expecting = False
    i0 = i
    if i < len(s) and s[i] == ":":
        i += 1
        expecting = True
    c = s[i] if i < len(s) else ""
    if c == "%":
        return (_HSTATE_CUR.get("search_match") or ""), i + 1
    if c == "*":
        r = _arg_extract(1, _LAST, event)
        return (r if r is not None else ""), i + 1
    if c == "$":
        r = _arg_extract(_LAST, _LAST, event)
        if r is None:
            raise KeyError(i + 1)
        return r, i + 1
    if c == "-":
        first = 0
    elif c == "^":
        first = 1
        i += 1
    elif c.isdigit() and expecting:
        first = 0
        while i < len(s) and s[i].isdigit():
            first = first * 10 + int(s[i])
            i += 1
    else:
        return None, i0
    c = s[i] if i < len(s) else ""
    if c in ("^", "*"):
        last = 1 if c == "^" else _LAST
        i += 1
    elif c != "-":
        last = first
    else:
        i += 1
        c = s[i] if i < len(s) else ""
        if c.isdigit():
            last = 0
            while i < len(s) and s[i].isdigit():
                last = last * 10 + int(s[i])
                i += 1
        elif c == "$":
            i += 1
            last = _LAST
        elif c == "^":
            i += 1
            last = 1
        else:
            last = -1
    r = None
    if last is _LAST or last < 0 or last >= first:
        r = _arg_extract(first, last, event)
    if r is None:
        raise KeyError(i)
    return r, i


_HSTATE_CUR: dict = {}


def _get_event(s, i, qc, hist):
    """get_history_event() at s[i] == "!" -> (line or None, new i)."""
    i += 1
    if i < len(s) and s[i] == "!":
        return (hist[-1] if hist else None), i + 1
    sign = 1
    if i < len(s) and s[i] == "-" and s[i + 1:i + 2].isdigit():
        sign = -1
        i += 1
    if i < len(s) and s[i].isdigit():
        which = 0
        while i < len(s) and s[i].isdigit():
            which = which * 10 + int(s[i])
            i += 1
        idx = (len(hist) + 1 - which) if sign < 0 else which
        return (hist[idx - 1] if 1 <= idx <= len(hist) else None), i
    sub = False
    if i < len(s) and s[i] == "?":
        sub = True
        i += 1
    start = i
    while i < len(s):
        c = s[i]
        if (not sub and (c in " \t" or c == ":" or (i > start and c == "-")
                         or (c != "-" and c in _EVENT_DELIMS) or c in _SEARCH_DELIMS
                         or (qc and c == qc))) or c == "\n" or (sub and c == "?"):
            break
        i += 1
    text = s[start:i]
    if sub and i < len(s) and s[i] == "?":
        i += 1
    if not text and sub:
        text = _HSTATE_CUR.get("search_string") or ""
        if not text:
            return None, i
    for line in reversed(hist):
        if (text in line) if sub else line.startswith(text):
            if sub:
                _HSTATE_CUR["search_string"] = text
                m = next((w for w in _tokenize(line) if text in w), None)
                _HSTATE_CUR["search_match"] = m
            return line, i
    return None, i


def _subst_pattern(s, i, delim, is_rhs):
    si = i
    while si < len(s) and s[si] != delim:
        if s[si] == "\\" and s[si + 1:si + 2] == delim:
            si += 1
        si += 1
    res = None
    if si > i or is_rhs:
        out = []
        k = i
        while k < si:
            if s[k] == "\\" and s[k + 1:k + 2] == delim:
                k += 1
            out.append(s[k])
            k += 1
        res = "".join(out)
    i = si
    if i < len(s):
        i += 1
    return res, i


def _sq(w: str) -> str:
    return "'" + w.replace("'", "'\\''") + "'"


def _expand_one(s, start, qc, hist, cur_line):
    """history_expand_internal(); -> (text, end index (last char used), print_only)."""
    i = start
    nxt = s[i + 1] if i + 1 < len(s) else ""
    if nxt and nxt in ":$*%^":
        i += 1
        event = hist[-1] if hist else None
    elif nxt == "#":
        i += 2
        event = cur_line
    else:
        event, i = _get_event(s, i, qc, hist)
    if event is None:
        raise HistError(f"{s[start:i]}: event not found")
    spec_start = i
    try:
        word, i = _word_spec(s, i, event)
    except KeyError as e:
        raise HistError(f"{s[spec_start:e.args[0]]}: bad word specifier") from None
    temp = event if word is None else word
    quotes = None
    print_only = False
    mod_start = i
    while i < len(s) and s[i] == ":":
        c = s[i + 1] if i + 1 < len(s) else ""
        glob = False
        if c in ("g", "a"):
            glob = True
            i += 1
            c = s[i + 1] if i + 1 < len(s) else ""
        elif c == "G":
            glob = True
            i += 1
            c = s[i + 1] if i + 1 < len(s) else ""
        if c == "q":
            quotes = "q"
        elif c == "x":
            quotes = "x"
        elif c == "p":
            print_only = True
        elif c == "t":
            if "/" in temp:
                temp = temp[temp.rfind("/") + 1:]
        elif c == "h":
            if "/" in temp:
                temp = temp[:temp.rfind("/")]
        elif c == "r":
            if "." in temp:
                temp = temp[:temp.rfind(".")]
        elif c == "e":
            if "." in temp:
                temp = temp[temp.rfind("."):]
        elif c in ("s", "&"):
            if c == "s":
                if i + 2 >= len(s):
                    i += 2
                    continue
                delim = s[i + 2]
                i += 3
                lhs, i = _subst_pattern(s, i, delim, False)
                if lhs is not None:
                    _HSTATE_CUR["lhs"] = lhs
                elif not _HSTATE_CUR.get("lhs"):
                    _HSTATE_CUR["lhs"] = _HSTATE_CUR.get("search_string") or ""
                rhs, i = _subst_pattern(s, i, delim, True)
                lhs_now = _HSTATE_CUR.get("lhs") or ""
                if "&" in rhs:
                    rhs = re.sub(r"\\&|&", lambda m: "&" if m.group(0) == "\\&" else lhs_now, rhs)
                _HSTATE_CUR["rhs"] = rhs
            else:
                i += 2
            lhs = _HSTATE_CUR.get("lhs") or ""
            rhs = _HSTATE_CUR.get("rhs") or ""
            if not lhs:
                raise HistError(f"{s[mod_start:i]}: no previous substitution")
            if lhs not in temp:
                raise HistError(f"{s[mod_start:i]}: substitution failed")
            temp = temp.replace(lhs, rhs) if glob else temp.replace(lhs, rhs, 1)
            continue
        else:
            raise HistError(f"{c}: unrecognized history modifier")
        i += 2
    if quotes == "q":
        temp = _sq(temp)
    elif quotes == "x":
        temp = " ".join(_sq(w) for w in temp.split())
    return temp, i - 1, print_only


def _inhibit(s, i, extglob) -> bool:
    """bash_history_inhibit_expansion()."""
    if i > 0 and s[i - 1] == "[" and "]" in s[i + 1:]:
        return True
    if i > 1 and s[i - 1] == "{" and s[i - 2] == "$" and "}" in s[i + 1:]:
        return True
    if i > 1 and s[i - 1] == "$":
        return True
    if extglob and i > 1 and s[i + 1:i + 2] == "(" and ")" in s[i + 2:]:
        return True
    return False


def hist_expand(line: str, hist: list, state: dict, extglob: bool = True):
    """history_expand(): -> (new line, expanded?, print_only?); raises HistError(message)."""
    global _HSTATE_CUR
    _HSTATE_CUR = state
    if "!" not in line and not line.startswith("^"):
        return line, False, False
    s = ("!!:s" + line) if line.startswith("^") else line
    out = []
    i, n = 0, len(s)
    dquote = False
    modified = False
    print_only = False
    while i < n:
        c = s[i]
        if c == "\\":
            out.append(s[i:i + 2])
            i += 2
            continue
        if c == '"':
            dquote = not dquote
            out.append(c)
        elif c == "'" and not dquote:
            j = i + 1
            dollar = i > 0 and s[i - 1] == "$"
            while j < n and s[j] != "'":
                if dollar and s[j] == "\\":
                    j += 1
                j += 1
            out.append(s[i:j + 1])
            i = j + 1
            continue
        elif c == "#" and (i == 0 or s[i - 1] in _WORD_DELIMS) and not dquote:
            out.append(s[i:])
            break
        elif c == "!":
            cc = s[i + 1] if i + 1 < n else ""
            if (not cc or cc in " \t\n\r=" or (dquote and cc == '"') or _inhibit(s, i, extglob)):
                out.append(c)
            else:
                text, end, po = _expand_one(s, i, '"' if dquote else "", hist, "".join(out))
                modified = True
                print_only = print_only or po
                out.append(text)
                i = end + 1
                continue
        else:
            out.append(c)
        i += 1
    return "".join(out), modified, print_only


def _install_hist() -> None:
    from cowrie.shell import hh_shell as _HHh
    from cowrie.shell.honeypot import HoneyPotShell as _Shell
    from cowrie.shell.protocol import HoneyPotInteractiveProtocol as _IP
    from cowrie.shell.prescan import scan as _scan

    _orig_return = _IP.handle_RETURN

    def _in_heredoc(sh) -> bool:
        if not sh._pending:
            return False
        try:
            return _scan(sh._pending_text(), max_heredoc=1 << 20).incomplete == "heredoc"
        except Exception:
            return False

    def _hist_return(self) -> bool:
        if not self.lineBuffer or not self.cmdstack:
            return False
        top = self.cmdstack[-1]
        if not isinstance(top, _Shell) or not top.interactive:
            return False
        raw = b"".join(self.lineBuffer)
        nested = len(self.cmdstack) > 1
        line = raw.decode("utf-8", "surrogateescape")
        if nested:
            hist = top.__dict__.setdefault("_r14_hist", [])
        else:
            hist = [h.decode("utf-8", "surrogateescape") if isinstance(h, bytes) else str(h)
                    for h in (self.historyLines or [])]
        if ("!" not in line and not line.startswith("^")) or not _HHh.setopts(top).get("histexpand", True) \
                or _in_heredoc(top):
            if nested and line[:1] not in (" ", "\t") and (not hist or hist[-1] != line):
                hist.append(line)
            return False
        state = self.__dict__.setdefault("_r14_hstate", {})
        try:
            new, expanded, print_only = hist_expand(line, hist, state)
        except HistError as e:
            self.lineBuffer = []
            self.lineBufferIndex = 0
            if not nested:
                self.historyPosition = len(self.historyLines)
                self.hh_lineno = getattr(self, "hh_lineno", 0) + 1
            self.terminal.nextLine()
            self.terminal.write(f"{top.error_prefix()}{e}".encode("utf-8", "surrogateescape"))
            self.terminal.nextLine()
            top.showPrompt()
            return True
        if not expanded:
            if nested and line[:1] not in (" ", "\t") and (not hist or hist[-1] != line):
                hist.append(line)
            return False
        nb = new.encode("utf-8", "surrogateescape")
        if nested:
            if new[:1] not in (" ", "\t") and (not hist or hist[-1] != new):
                hist.append(new)
        else:
            if _HHh.hist_keep(self, nb):
                self.historyLines.append(nb)
            self.historyPosition = len(self.historyLines)
        self.lineBuffer = []
        self.lineBufferIndex = 0
        self.terminal.nextLine()
        self.terminal.write(nb)
        self.terminal.nextLine()
        try:
            self.events.dispatch("cowrie.command.histexpand", "history expansion: %(input)s -> %(output)s",
                                 input=line, output=new)
        except Exception:
            pass
        if print_only:
            top.showPrompt()
            return True
        self.lineReceived(nb)
        return True

    def handle_RETURN(self) -> None:
        try:
            if _hist_return(self):
                return
        except Exception as e:
            _log.failure("r14_bash: history expansion failed") if False else _warn("history expansion", e)
        return _orig_return(self)

    _IP.handle_RETURN = handle_RETURN


def _install_hist_safe() -> None:
    try:
        _install_hist()
    except Exception as e:  # pragma: no cover
        _warn("history expansion", e)


try:  # cowrie.shell.protocol imports the command modules: patch it once it has finished loading
    from twisted.internet import reactor as _reactor

    if _reactor.running:
        _reactor.callLater(0, _install_hist_safe)
    else:
        _reactor.callWhenRunning(_install_hist_safe)
except Exception as e:  # pragma: no cover
    _warn("history expansion", e)


# ====================================================================================== 4. RANDOM
def _intrand32(last: int) -> int:
    ret = 123459876 if last == 0 else last
    h = ret // 127773
    lo = ret - 127773 * h
    t = 16807 * lo - 2836 * h
    if t < 0:
        t += 0x7FFFFFFF
    return t & 0xFFFFFFFF


def _random_next(sh) -> str:
    """Each shell process has its own generator, as in bash: a subshell / $( ) / bash -c reseeds on first use
    (so the parent's sequence goes on unchanged); RANDOM=n in a shell reseeds that shell's generator."""
    st = sh.__dict__.get("_r14_rand")
    v = sh.environ.get("RANDOM")
    if st is None:
        st = sh.__dict__["_r14_rand"] = {"seed": random.getrandbits(31) or 1, "last": 0}
        if v is not None and v is sh.__dict__.get("_r14_rinherit"):
            v = None  # copied from the parent, not assigned here
            sh.environ.pop("RANDOM", None)
    if v is not None:
        sh.environ.pop("RANDOM", None)
        m = re.fullmatch(r"\s*([-+]?\d+)\s*", v)
        if m:
            st["seed"] = int(m.group(1)) & 0xFFFFFFFF
            st["last"] = 0
    while True:
        st["seed"] = _intrand32(st["seed"])
        rv = ((st["seed"] >> 16) ^ (st["seed"] & 0xFFFF)) & 0x7FFF
        if rv != st["last"]:
            break
    st["last"] = rv
    return str(rv)


try:
    from cowrie.shell.honeypot import HoneyPotShell as _Shell2

    _orig_get_variable = _Shell2.get_variable

    def get_variable(self, name):
        if name == "RANDOM" and name not in getattr(self, "hh_unset", ()):
            return _random_next(self)
        return _orig_get_variable(self, name)

    _Shell2.get_variable = get_variable
except Exception as e:  # pragma: no cover
    _warn("RANDOM", e)


# ====================================================================================== 6. FUNCNAME, read -a IFS
def _funcstack(shell):
    st = shell.__dict__.get("_r14_fn")
    if st:
        return st
    try:
        stack = [x for x in shell.protocol.cmdstack if hasattr(x, "queue_line")]
        i = stack.index(shell)
    except Exception:
        return []
    while i > 0 and getattr(stack[i], "done", None) is not None:
        i -= 1
        st = stack[i].__dict__.get("_r14_fn")
        if st:
            return st
    return []


try:
    from cowrie.shell import hh_shell as _HH3
    from cowrie.shell.honeypot import HoneyPotShell as _Shell3
    from cowrie.shell.honeypot import _Continuation

    _orig_dynamic_array = _HH3.dynamic_array

    def dynamic_array(shell, name):
        if name == "FUNCNAME" and name not in getattr(shell, "hh_unset", ()):
            st = _funcstack(shell)
            if st:
                items = list(reversed(st))
                o = _HH3.owner(shell)
                if not getattr(o, "interactive", False) and getattr(o, "syntax_label", "-c") != "-c" \
                        and not getattr(o, "reads_stdin", False):
                    items.append("main")
                return _HH3.arr_encode(items)
        return _orig_dynamic_array(shell, name)

    _HH3.dynamic_array = dynamic_array

    def _call_function(self, name: str, args: list) -> None:
        """honeypot._call_function + the FUNCNAME stack (and the xtrace "+ f" comes from _run_expanded)."""
        body = self.functions[name]
        saved = self._positional_params()
        self.replace_positional_params(args)
        saved_loop_depth, self._loop_depth = self._loop_depth, 0
        frames = self.__dict__.setdefault("_local_frames", [])
        frames.append({})
        fstack = self.__dict__.setdefault("_r14_fn", [])
        fstack.append(name)

        def restore() -> None:
            if fstack:
                fstack.pop()
            for key in self._positional_params():
                del self.environ[key]
            self.environ.update(saved)
            self._loop_depth = saved_loop_depth
            frame = frames.pop() if frames else {}
            for key, old in frame.items():
                if old is None:
                    self.environ.pop(key, None)
                else:
                    self.environ[key] = old
            self._advance()

        self.cmdpending[0:0] = [*body, _Continuation(restore)]
        self._advance()

    _call_function.__qualname__ = "HoneyPotShell._call_function"
    _Shell3._call_function = _call_function
except Exception as e:  # pragma: no cover
    _warn("FUNCNAME", e)

try:
    from cowrie.shell import hh_r9 as _R9

    _orig_read_finish = _R9.read_finish

    def read_finish(cmd) -> bool:
        """IFS=: read -a arr: the IFS given to read itself splits the fields."""
        pp = getattr(cmd, "pp", None)
        ifs = getattr(pp, "assignments", {}).get("IFS") if pp is not None else None
        if ifs is None or getattr(cmd, "_hh9_a", None) is None or cmd._hh9_noassign:
            return _orig_read_finish(cmd)
        saved = cmd.environ.get("IFS")
        cmd.environ["IFS"] = ifs
        try:
            return _orig_read_finish(cmd)
        finally:
            if cmd._hh9_a != "IFS":
                if saved is None:
                    cmd.environ.pop("IFS", None)
                else:
                    cmd.environ["IFS"] = saved

    _R9.read_finish = read_finish

    _orig_var_get = _R9.var_get

    def var_get(sh, name, sub):
        """$(( a[i] )) on a sparse array: the index is the real index."""
        if sub is None:
            return _orig_var_get(sh, name, sub)
        from cowrie.shell import hh_shell as HH
        raw = sh.environ.get(name)
        if raw is None or HH.h_decode(raw) is not None or HH.arr_decode(raw) is None:
            return _orig_var_get(sh, name, sub)
        full = HH.arr_full(raw)
        idx = _R9.evaluate(sub, sh.get_variable) if sub.strip() else 0
        if idx < 0:
            idx += len(full)
        if 0 <= idx < len(full) and full[idx] != HH.HOLE:
            return full[idx]
        return None

    _R9.var_get = var_get
except Exception as e:  # pragma: no cover
    _warn("read -a IFS / sparse arithmetic", e)


# ====================================================================================== 5. xtrace
_METAS = set(" \t\n'\"\\|&;()<>!{}*[?]^$`")


def xquote(w: str) -> str:
    """bash's xtrace word quoting (sh_contains_shell_metas -> '...', control chars -> $'...')."""
    if w == "":
        return "''"
    need = w[0] in "#~" or any(c in _METAS for c in w)
    if not need:
        for k in range(1, len(w)):
            if w[k] == "~" and w[k - 1] in "=:":
                need = True
                break
    if need:
        if any(ord(c) < 32 or ord(c) == 127 for c in w):
            return _ansic(w)
        return _sq(w)
    if any(ord(c) < 32 or ord(c) == 127 for c in w):
        return _ansic(w)
    return w


def _ansic(w: str) -> str:
    esc = {"\a": "\\a", "\b": "\\b", "\x1b": "\\E", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t",
           "\v": "\\v", "\\": "\\\\", "'": "\\'"}
    out = []
    for c in w:
        if c in esc:
            out.append(esc[c])
        elif ord(c) < 32 or ord(c) == 127:
            out.append("\\%03o" % ord(c))
        else:
            out.append(c)
    return "$'" + "".join(out) + "'"


def _xlevel(sh) -> int:
    return getattr(sh, "_r14_xlevel", 0)


def xtrace_on(sh) -> bool:
    try:
        from cowrie.shell import hh_shell as HH
        return bool(HH.setopts(sh).get("xtrace"))
    except Exception:
        return False


def xtrace(sh, text: str) -> None:
    try:
        ps4 = sh.get_variable("PS4")
        if ps4 is None:
            ps4 = "+ "
        prefix = (ps4[:1] * (_xlevel(sh) + 1) + ps4[1:]) if ps4 else ""
        sh._write_shell_error((prefix + text + "\n").encode("utf-8", "surrogateescape"))
    except Exception:
        pass


def _strip_mark(w: str) -> str:
    if w.startswith("\x00") and len(w) >= 2:
        return w[2:]
    return w


_PENDING_X = {"proto": None, "opts": None, "fresh": False}
_CS_NEXT = {"level": None}

try:
    from cowrie.shell import honeypot as _HP5
    from cowrie.shell.honeypot import HoneyPotShell as _Shell5

    _ASSIGN = _HP5.ASSIGNMENT_WORD

    _orig_init = _Shell5.__init__

    def __init__(self, protocol, *a, **kw):
        _orig_init(self, protocol, *a, **kw)
        self._r14_rinherit = self.environ.get("RANDOM")
        try:
            lvl = _CS_NEXT["level"]
            if lvl is not None:
                _CS_NEXT["level"] = None
                self._r14_xlevel = lvl
            else:
                parent = protocol.cmdstack[-1] if protocol.cmdstack else None
                if isinstance(parent, _Shell5):
                    self._r14_xlevel = getattr(parent, "_r14_xlevel", 0)
            if _PENDING_X["proto"] is protocol and _PENDING_X["opts"]:
                opts, _PENDING_X["opts"] = _PENDING_X["opts"], None
                from cowrie.shell import hh_shell as HH
                st = self.__dict__.get("hh_bits")
                if st is not None:
                    st["setopts"] = None
                tab = HH.setopts(self)
                for o, v in opts.items():
                    tab[o] = v
        except Exception:
            pass

    _Shell5.__init__ = __init__

    _orig_cs = _Shell5.command_substitution

    def command_substitution(self, source):
        _CS_NEXT["level"] = _xlevel(self) + 1
        try:
            return _orig_cs(self, source)
        finally:
            _CS_NEXT["level"] = None

    _Shell5.command_substitution = command_substitution

    def _trace_words(self, cmdAndArgs) -> None:
        from cowrie.shell import hh_shell as HH
        toks = list(cmdAndArgs)
        lines = []
        while toks and isinstance(toks[0], str) and (_ASSIGN.match(toks[0]) or HH.is_ext_assign(toks[0])):
            piece = str(toks.pop(0))
            m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=)(.*)\Z", piece, re.S)
            if not m:
                lines.append(piece)
                continue
            head, val = m.group(1), m.group(2)
            items = HH.arr_decode(val)
            kv = HH.k_decode(val)
            if items is not None:
                lines.append(head + "(" + " ".join(_sq(x) for x in items) + ")")
            elif kv is not None:
                lines.append(head + "(" + " ".join(_sq(v) for v in kv.values()) + ")")
            else:
                lines.append(head + (xquote(val) if val else ""))
        if toks:
            try:
                words, _ops = self.parser.parse_redirections(list(toks))
            except Exception:
                words = [t for t in toks if isinstance(t, str)]
            words = [str(w) for w in words]
            if words and words[0] == "[[":
                pass  # traced test by test as [[ evaluates them (below)
            elif words:
                lines.append(" ".join(xquote(w) for w in words))
        for ln in lines:
            xtrace(self, ln)

    def _raw_words(cmd):
        """The for list as typed (bash traces the words unexpanded)."""
        try:
            line = cmd.line
            out = []
            for it in cmd.items:
                meta = getattr(it, "meta", None)
                if meta is None or getattr(meta, "empty", True):
                    return None
                out.append(line[meta.start_pos:meta.end_pos])
            return " ".join(out)
        except Exception:
            return None

    _orig_run_expanded = _Shell5._run_expanded

    def _run_expanded(self, cmdAndArgs):
        if xtrace_on(self):
            try:
                _trace_words(self, cmdAndArgs)
            except Exception:
                pass
        return _orig_run_expanded(self, cmdAndArgs)

    _Shell5._run_expanded = _run_expanded

    _orig_for = _Shell5._run_for_expanded

    def _run_for_expanded(self, values, node):
        if not xtrace_on(self):
            return _orig_for(self, values, node)
        values = values[:_HP5.MAX_FOR_ITEMS]
        head = f"for {node.var} in " + (_raw_words(node.items) or " ".join(xquote(str(v)) for v in values))
        if not values:
            xtrace(self, head.rstrip())
            self.last_exit_code = 0
            self._advance()
            return
        self._loop_depth += 1
        index = 0

        def step() -> None:
            nonlocal index
            if index >= len(values):
                self._end_loop()
                return
            xtrace(self, head)
            self.environ[node.var] = values[index]
            index += 1
            self.cmdpending[0:0] = [*node.body, self._loop_body_end(step)]
            self._advance()

        step()

    _Shell5._run_for_expanded = _run_for_expanded

    _orig_case = _Shell5._run_case_expanded

    def _run_case_expanded(self, tokens, node):
        if xtrace_on(self):
            xtrace(self, "case " + xquote(" ".join(tokens)) + " in")
        return _orig_case(self, tokens, node)

    _Shell5._run_case_expanded = _run_case_expanded

    from cowrie.shell import hh_r9 as _R9x

    _orig_on_statement = _R9x.on_statement

    def on_statement(sh, command) -> bool:
        if isinstance(command, _R9x.ArithCmd) and xtrace_on(sh) and not getattr(command, "hh_bg", False):
            try:
                expr = command.expr
                if "$" in expr:
                    expr = re.sub(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?",
                                  lambda m: sh.get_variable(m.group(1)) or "", expr)
                xtrace(sh, f"(( {expr} ))")
            except Exception:
                pass
        return _orig_on_statement(sh, command)

    _R9x.on_statement = on_statement
except Exception as e:  # pragma: no cover
    _warn("xtrace", e)

# [[ ]]: bash traces each test as it is evaluated: "+ [[ 5 == 5 ]]", "+ [[ ! -z x ]]"
try:
    from cowrie.commands import r8cmds as _R8x

    _DB = _R8x.Command_dbracket
    _orig_not = _DB.not_

    def _db_word(t):
        if t.startswith("\x00O"):
            return t[2:]
        v = t[2:] if t.startswith("\x00") else t
        return v if v else "''"

    def not_(self):
        if getattr(self, "_r14_nd", False):
            return _orig_not(self)
        start = self.i
        j = start
        while self.is_op(self.peek(j - start), "!"):
            j += 1
        if self.is_op(self.peek(j - start), "("):
            return _orig_not(self)
        self._r14_nd = True
        try:
            r = _orig_not(self)
        finally:
            self._r14_nd = False
        try:
            sh = getattr(self, "shell", None) or self.protocol.cmdstack[0]
            if not getattr(self, "_r14_skip", 0) and xtrace_on(sh):
                xtrace(sh, "[[ " + " ".join(_db_word(t) for t in self.toks[start:self.i]) + " ]]")
        except Exception:
            pass
        return r

    _DB.not_ = not_

    def _chain(self, op, short_on):
        r = self.not_() if op == "&&" else self.and_()
        while self.is_op(self.peek(), op):
            self.i += 1
            skip = bool(r) == short_on  # bash does not evaluate (or trace) the right side
            if skip:
                self._r14_skip = getattr(self, "_r14_skip", 0) + 1
            try:
                r2 = self.not_() if op == "&&" else self.and_()
            finally:
                if skip:
                    self._r14_skip -= 1
            r = (r and r2) if op == "&&" else (r or r2)
        return r

    _DB.and_ = lambda self: _chain(self, "&&", False)
    _DB.or_ = lambda self: _chain(self, "||", True)
except Exception as e:  # pragma: no cover
    _warn("[[ xtrace", e)

# bash -x / sh -x / bash -o xtrace: the new shell starts with the option set
try:
    from cowrie.commands import r8cmds as _R8b

    _SETFLAG = {"x": "xtrace", "e": "errexit", "u": "nounset", "v": "verbose", "f": "noglob", "C": "noclobber",
                "a": "allexport", "n": "noexec"}
    _orig_bash_start = _R8b.Command_bash.start

    def _bash_start(self) -> None:
        opts = {}
        try:
            args = list(self.args)
            i = 0
            while i < len(args):
                a = args[i]
                if a in ("--", "-") or a.startswith("--") or a[:1] not in "-+" or len(a) < 2:
                    break
                on = a[0] == "-"
                stop = False
                for ch in a[1:]:
                    if ch in _SETFLAG:
                        opts[_SETFLAG[ch]] = on
                    elif ch == "o" and i + 1 < len(args):
                        i += 1
                        opts[args[i]] = on
                    elif ch == "c":
                        stop = True
                i += 1
                if stop:
                    break
        except Exception:
            opts = {}
        if not opts:
            return _orig_bash_start(self)
        _PENDING_X["proto"] = self.protocol
        _PENDING_X["opts"] = opts
        try:
            return _orig_bash_start(self)
        finally:
            _PENDING_X["opts"] = None
            _PENDING_X["proto"] = None

    _R8b.Command_bash.start = _bash_start
except Exception as e:  # pragma: no cover
    _warn("bash -x", e)
