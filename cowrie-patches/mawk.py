"""lab realism patch (2026-12-10): a real awk interpreter (mawk 1.3.4 20200120 flavour) for Cowrie.

Stock Cowrie's awk was a regex hack: `awk 'BEGIN{print 1}'` printed nothing (audit finding 1c).
This is a small but complete interpreter: tokenizer -> recursive-descent parser -> tree-walking evaluator.
Strings are handled as latin-1 so everything is byte based like mawk (length("é") == 2).
Regexes run through the `regex` module with a timeout and the whole program has a CPU-time budget,
so an attacker's program can never block the reactor: past the budget it "hangs" until Ctrl-C, like
a real endless loop would. system() and `cmd | getline` run nothing.
Installed as src/cowrie/commands/mawk.py, listed in command_modules before binstubs (binstubs aliases
/usr/bin/mawk + nawk onto whatever `awk` is at import time)."""

from __future__ import annotations

import math
import random
import re as _re
import time

try:
    import regex as _rx
except Exception:  # pragma: no cover
    _rx = None

from cowrie.shell.command import HoneyPotCommand

commands = {}

VERSION = ("mawk 1.3.4 20200120\nCopyright 2008-2019,2020, Thomas E. Dickey\n"
           "Copyright 1991-1996,2014, Michael D. Brennan\n\nrandom-funcs:       srandom/random\n"
           "regex-funcs:        internal\ncompiled limits:\nsprintf buffer      8192\n"
           "maximum-integer     2147483647\n")
USAGE = """Usage: mawk [Options] [Program] [file ...]

Program:
    The -f option value is the name of a file containing program text.
    If no -f option is given, a "--" ends option processing; the following
    parameters are the program text.

Options:
    -f program-file  Program  text is read from file instead of from the
                     command-line.  Multiple -f options are accepted.
    -F value         sets the field separator, FS, to value.
    -v var=value     assigns value to program variable var.
    --               unambiguous end of options.

    Implementation-specific options are prefixed with "-W".  They can be
    abbreviated:

    -W version       show version information and exit.
    -W dump          show assembler-like listing of program and exit.
    -W help          show this message and exit.
    -W interactive   set unbuffered output, line-buffered input.
    -W exec file     use file as program as well as last option.
    -W random=number set initial random seed.
    -W sprintf=number adjust size of sprintf buffer.
    -W posix_space   do not consider "\\n" a space.
    -W usage         show this message and exit.
"""

CPU_BUDGET = 1.0          # seconds of interpreter time before we pretend to hang
STR_CAP = 32 << 20        # longest string we build before "mawk: out of memory"
ARR_CAP = 400000          # most elements in one array
OUT_CAP = 1 << 20         # bytes of stdout kept before the rest is dropped
RX_TIMEOUT = 0.05


# ============================================================================ errors / control flow
class AwkSyntax(Exception):
    pass


class AwkRuntime(Exception):
    pass


class AwkFatal(Exception):  # message already formatted, exit 2
    pass


class Hang(Exception):
    pass


class NextEx(Exception):
    pass


class NextFileEx(Exception):
    pass


class ExitEx(Exception):
    def __init__(self, code):
        self.code = code


class BreakEx(Exception):
    pass


class ContinueEx(Exception):
    pass


class ReturnEx(Exception):
    def __init__(self, val):
        self.val = val


# ============================================================================ values
class StrNum(str):
    """A string that came from input and looks numeric (or the uninitialized value)."""

    num = 0.0


def mk_strnum(s: str):
    m = _NUMLIKE.match(s)
    if m:
        v = StrNum(s)
        v.num = float(s.strip())
        return v
    return s


UNINIT = StrNum("")
UNINIT.num = 0.0
_NUMLIKE = _re.compile(r"^[ \t\n]*[-+]?(?:\d+\.?\d*(?:[eE][-+]?\d+)?|\.\d+(?:[eE][-+]?\d+)?)[ \t\n]*$")
_NUMPREFIX = _re.compile(r"^[ \t\n\r\f\v]*([-+]?(?:\d+\.?\d*(?:[eE][-+]?\d+)?|\.\d+(?:[eE][-+]?\d+)?))")


def to_num(v) -> float:
    if isinstance(v, float):
        return v
    if isinstance(v, StrNum):
        return v.num
    if isinstance(v, int):
        return float(v)
    m = _NUMPREFIX.match(v)
    if not m:
        return 0.0
    try:
        return float(m.group(1))
    except ValueError:
        return 0.0


def fmt_num(d: float, fmt: str) -> str:
    if d != d:
        return "-nan" if math.copysign(1.0, d) < 0 else "nan"
    if d in (math.inf, -math.inf):
        return "inf" if d > 0 else "-inf"
    if d == int(d) and abs(d) < 9.2e18:
        return "%d" % int(d)
    try:
        return c_format(fmt, [d])
    except Exception:
        return "%.6g" % d


class AwkArray(dict):
    pass


def is_numeric(v) -> bool:
    return isinstance(v, float) or isinstance(v, StrNum)


# ============================================================================ regex translation
_rx_cache: dict = {}


def ere_to_py(src: str) -> str:
    out = []
    i, n = 0, len(src)
    in_br = False
    while i < n:
        c = src[i]
        if in_br:
            if c == "[" and i + 1 < n and src[i + 1] in ":.=":
                end = src.find(src[i + 1] + "]", i + 2)
                if end != -1:
                    out.append(src[i:end + 2])
                    i = end + 2
                    continue
            if c == "]" and not br_first:
                in_br = False
                out.append("]")
            elif c == "\\" and i + 1 < n:
                out.append(src[i:i + 2])
                i += 2
                br_first = False
                continue
            elif c == "[":
                out.append("\\[")
            else:
                out.append(c)
            br_first = False
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            nx = src[i + 1]
            esc = {"n": "\\n", "t": "\\t", "r": "\\r", "f": "\\f", "v": "\\v", "a": "\\a", "b": "\\x08",
                   "/": "/", "\"": "\""}
            if nx in esc:
                out.append(esc[nx])
            elif nx.isalnum():
                out.append(_re.escape(nx))  # \y \B etc are plain letters in mawk's ERE
            else:
                out.append("\\" + nx)
            i += 2
            continue
        if c == "[":
            in_br = True
            br_first = True
            out.append("[")
            i += 1
            if i < n and src[i] == "^":
                out.append("^")
                i += 1
            if i < n and src[i] == "]":
                out.append("\\]")
                i += 1
                br_first = False
            continue
        if c == "$":
            out.append("\\Z")
        elif c in "{}":
            out.append("\\" + c)  # mawk 20200120 has no {n,m} repetitions: braces are literal
        else:
            out.append(c)
        i += 1
    if in_br:
        raise AwkRuntime("bad class -- [], [^] or [")
    return "".join(out)


def compile_re(src: str):
    r = _rx_cache.get(src)
    if r is not None:
        return r
    py = ere_to_py(src)
    lib = _rx if _rx is not None else _re
    try:
        r = lib.compile(py, lib.DOTALL)
    except Exception:
        try:
            r = lib.compile(_re.escape(src), lib.DOTALL)
        except Exception:
            raise AwkRuntime(f"regular expression compile failed (missing operand)\n{src}")
    if len(_rx_cache) > 500:
        _rx_cache.clear()
    _rx_cache[src] = r
    return r


def rx_search(r, s: str, pos: int = 0):
    try:
        if _rx is not None:
            return r.search(s, pos, timeout=RX_TIMEOUT)
        return r.search(s, pos)
    except TimeoutError:
        return None


# ============================================================================ printf
_FMT_SPEC = _re.compile(r"%([-+ #0]*)(\*|\d+)?(?:\.(\*|\d*))?([a-zA-Z%])")


def c_format(fmt: str, args: list, to_str=None) -> str:
    out = []
    pos = 0
    ai = 0

    def nxt():
        nonlocal ai
        if ai < len(args):
            v = args[ai]
            ai += 1
            return v
        ai += 1
        return UNINIT

    while True:
        j = fmt.find("%", pos)
        if j < 0:
            out.append(fmt[pos:])
            break
        out.append(fmt[pos:j])
        m = _FMT_SPEC.match(fmt, j)
        if not m:
            out.append(fmt[j:])
            break
        flags, width, prec, conv = m.groups()
        pos = m.end()
        if conv == "%":
            out.append("%")
            continue
        if width == "*":
            w = int(to_num(nxt()))
            if w < 0:
                flags += "-"
                w = -w
            width = str(w)
        if prec == "*":
            prec = str(max(0, int(to_num(nxt()))))
        if int(width or 0) > 8192 or int(prec or 0) > 8192:
            raise AwkFatal("mawk: program limit exceeded: sprintf buffer size=8192")
        spec = "%" + flags + (width or "") + ("." + prec if prec is not None else "")
        if conv in "di":
            v = to_num(nxt())
            if v != v or v in (math.inf, -math.inf):
                iv = -9223372036854775808 if v != v or v < 0 else 9223372036854775807
            else:
                iv = int(v)
                iv = max(-9223372036854775808, min(9223372036854775807, iv))
            out.append((spec + "d") % iv)
        elif conv in "ouxX":
            v = to_num(nxt())
            iv = int(v) if v == v and v not in (math.inf, -math.inf) else 0
            if iv < 0:
                iv &= 0xFFFFFFFFFFFFFFFF
            out.append((spec + ("d" if conv == "u" else conv)) % iv)
        elif conv in "eEfFgG":
            v = to_num(nxt())
            if v != v or v in (math.inf, -math.inf):
                s = fmt_num(v, "%.6g")
                if conv.isupper():
                    s = s.upper()
                out.append(("%" + flags.replace("0", "") + (width or "") + "s") % s)
            else:
                out.append((spec + conv) % v)
        elif conv == "c":
            v = nxt()
            if is_numeric(v) and not (isinstance(v, StrNum) and v == ""):
                ch = chr(int(to_num(v)) & 0xFF)
            else:
                s = v if isinstance(v, str) else (to_str(v) if to_str else str(v))
                ch = s[:1]
            out.append(("%" + flags.replace("0", "") + (width or "") + "s") % ch)
        elif conv == "s":
            v = nxt()
            s = v if isinstance(v, str) else (to_str(v) if to_str else fmt_num(v, "%.6g"))
            out.append(("%" + flags.replace("0", "") + (width or "") + ("." + prec if prec is not None else "") + "s") % s)
        else:
            raise AwkRuntime(f'bad conversion in [s]printf("{fmt}")')
    return "".join(out)


# ============================================================================ lexer
KEYWORDS = {"BEGIN", "END", "function", "func", "if", "else", "while", "for", "do", "break", "continue", "next",
            "nextfile", "exit", "return", "delete", "in", "getline", "print", "printf"}
BUILTINS = {"length", "substr", "index", "split", "sub", "gsub", "match", "sprintf", "sin", "cos", "atan2", "exp",
            "log", "sqrt", "int", "rand", "srand", "tolower", "toupper", "system", "close", "fflush"}
OPS = ["**=", "^=", "+=", "-=", "*=", "/=", "%=", "==", "<=", ">=", "!=", "!~", "++", "--", "&&", "||", ">>", "**",
       "{", "}", "(", ")", "[", "]", ";", ",", "+", "-", "*", "/", "%", "^", "!", ">", "<", "|", "?", ":", "~", "$",
       "="]


class Tok:
    __slots__ = ("type", "val", "line", "text")

    def __init__(self, type_, val, line, text):
        self.type, self.val, self.line, self.text = type_, val, line, text

    def __repr__(self):
        return f"Tok({self.type},{self.val!r})"


STR_ESC = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "\"": "\"", "/": "/", "a": "\a", "b": "\b", "f": "\f",
           "v": "\v"}


def unescape(s: str) -> str:
    out = []
    i = 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            nx = s[i + 1]
            if nx in STR_ESC:
                out.append(STR_ESC[nx])
                i += 2
                continue
            if nx in "01234567":
                j = i + 1
                while j < len(s) and j < i + 4 and s[j] in "01234567":
                    j += 1
                out.append(chr(int(s[i + 1:j], 8) & 0xFF))
                i = j
                continue
            out.append("\\" + nx)
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def tokenize(src: str):
    toks = []
    i, n, line = 0, len(src), 1
    prev = None

    def regex_ok():
        if prev is None:
            return True
        if prev.type in ("NUMBER", "STRING", "ERE", "NAME", "FUNC_NAME", "BUILTIN"):
            return False
        if prev.type == "KW":
            return prev.val not in ("getline",)
        if prev.type == "OP":
            return prev.val not in (")", "]", "$", "++", "--")
        return True

    while i < n:
        c = src[i]
        if c in " \t\r":
            i += 1
            continue
        if c == "\\" and i + 1 < n and src[i + 1] == "\n":
            i += 2
            line += 1
            continue
        if c == "\\" and src[i + 1:i + 3] == "\r\n":
            i += 3
            line += 1
            continue
        if c == "#":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if c == "\n":
            t = Tok("NEWLINE", "\n", line, "end of line")
            toks.append(t)
            prev = t
            line += 1
            i += 1
            continue
        if c == "\"":
            j = i + 1
            buf = []
            while j < n and src[j] != "\"":
                if src[j] == "\n":
                    break
                if src[j] == "\\" and j + 1 < n:
                    if src[j + 1] == "\n":
                        j += 2
                        continue
                    buf.append(src[j:j + 2])
                    j += 2
                    continue
                buf.append(src[j])
                j += 1
            if j >= n or src[j] != "\"":
                raise AwkSyntax(f"line {line}: runaway string constant \"{src[i + 1:i + 11]} ...")
            t = Tok("STRING", unescape("".join(buf)), line, src[i:j + 1])
            toks.append(t)
            prev = t
            i = j + 1
            continue
        if c == "/" and regex_ok():
            j = i + 1
            buf = []
            in_br = False
            while j < n:
                ch = src[j]
                if ch == "\n":
                    break
                if ch == "\\" and j + 1 < n:
                    buf.append("/" if src[j + 1] == "/" else src[j:j + 2])
                    j += 2
                    continue
                if ch == "[" and not in_br:
                    in_br = True
                elif ch == "]" and in_br and buf and buf[-1] not in ("[", "^"):
                    in_br = False
                elif ch == "/" and not in_br:
                    break
                buf.append(ch)
                j += 1
            if j >= n or src[j] != "/":
                raise AwkSyntax(f"line {line}: runaway regular expression {src[i:i + 10]} ...")
            t = Tok("ERE", "".join(buf), line, src[i:j + 1])
            toks.append(t)
            prev = t
            i = j + 1
            continue
        if c.isdigit() or (c == "." and i + 1 < n and src[i + 1].isdigit()):
            m = _re.match(r"(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?", src[i:])
            txt = m.group(0)
            t = Tok("NUMBER", float(txt), line, txt)
            toks.append(t)
            prev = t
            i += len(txt)
            continue
        if c.isalpha() or c == "_":
            m = _re.match(r"[A-Za-z_][A-Za-z0-9_]*", src[i:])
            w = m.group(0)
            i += len(w)
            if w in KEYWORDS:
                t = Tok("KW", "function" if w == "func" else w, line, w)
            elif w in BUILTINS:
                t = Tok("BUILTIN", w, line, w)
            elif i < n and src[i] == "(":
                t = Tok("FUNC_NAME", w, line, w)
            else:
                t = Tok("NAME", w, line, w)
            toks.append(t)
            prev = t
            continue
        for op in OPS:
            if src.startswith(op, i):
                t = Tok("OP", op, line, op)
                toks.append(t)
                prev = t
                i += len(op)
                break
        else:
            raise AwkSyntax(f"line {line}: syntax error at or near {c}")
    toks.append(Tok("EOF", None, line, "end of file"))
    return toks


# ============================================================================ AST (tuples: (kind, ...))
LVALUES = ("var", "index", "field")


class Parser:
    def __init__(self, toks):
        self.toks = toks
        self.p = 0
        self.no_gt = [False]
        self.no_in = [False]
        self.funcs = {}
        self.begin, self.end, self.rules = [], [], []
        self.brace = 0

    # -- helpers
    @property
    def t(self):
        return self.toks[self.p]

    def peek(self, k=1):
        return self.toks[min(self.p + k, len(self.toks) - 1)]

    def is_op(self, *vals):
        return self.t.type == "OP" and self.t.val in vals

    def is_kw(self, *vals):
        return self.t.type == "KW" and self.t.val in vals

    def adv(self):
        tok = self.t
        self.p += 1
        return tok

    def err(self, tok=None):
        tok = tok or self.t
        if tok.type == "EOF" and self.brace > 0:
            raise AwkSyntax(f"line {tok.line}: missing }} near end of file")
        raise AwkSyntax(f"line {tok.line}: syntax error at or near {tok.text}")

    def expect_op(self, v):
        if not self.is_op(v):
            self.err()
        return self.adv()

    def skip_nl(self):
        while self.t.type == "NEWLINE":
            self.p += 1

    def skip_terms(self):
        while self.t.type == "NEWLINE" or self.is_op(";"):
            self.p += 1

    # -- program
    def program(self):
        self.skip_terms()
        while self.t.type != "EOF":
            self.item()
            self.skip_terms()
        return self

    def item(self):
        if self.is_kw("BEGIN"):
            self.adv()
            self.skip_nl()
            if not self.is_op("{"):
                self.err()
            self.begin.append(self.block())
            return
        if self.is_kw("END"):
            self.adv()
            self.skip_nl()
            if not self.is_op("{"):
                self.err()
            self.end.append(self.block())
            return
        if self.is_kw("function"):
            self.adv()
            if self.t.type not in ("NAME", "FUNC_NAME"):
                self.err()
            name = self.adv().val
            if name in self.funcs:
                raise AwkSyntax(f"line {self.t.line}: function {name} redefined")
            self.expect_op("(")
            params = []
            self.skip_nl()
            while not self.is_op(")"):
                if self.t.type != "NAME":
                    self.err()
                params.append(self.adv().val)
                self.skip_nl()
                if self.is_op(","):
                    self.adv()
                    self.skip_nl()
                elif not self.is_op(")"):
                    self.err()
            self.adv()
            self.skip_nl()
            if not self.is_op("{"):
                self.err()
            self.funcs[name] = (params, self.block())
            return
        if self.is_op("{"):
            self.rules.append((None, None, self.block()))
            return
        pat = self.expr()
        pat2 = None
        if self.is_op(","):
            self.adv()
            self.skip_nl()
            pat2 = self.expr()
        if self.is_op("{"):
            self.rules.append((pat, pat2, self.block()))
        else:
            if not (self.t.type in ("NEWLINE", "EOF") or self.is_op(";")):
                self.err()
            self.rules.append((pat, pat2, None))

    def block(self):
        self.expect_op("{")
        self.brace += 1
        stmts = []
        self.skip_terms()
        while not self.is_op("}"):
            if self.t.type == "EOF":
                self.err()
            stmts.append(self.stmt())
            self.skip_terms()
        self.adv()
        self.brace -= 1
        return ("block", stmts)

    def end_simple(self):
        if self.is_op(";") or self.t.type == "NEWLINE":
            self.adv()
            return
        if self.is_op("}") or self.t.type == "EOF":
            return
        self.err()

    def simple_or_block(self):
        self.skip_nl()
        if self.is_op(";"):
            self.adv()
            return ("block", [])
        return self.stmt()

    def stmt(self):
        t = self.t
        if self.is_op("{"):
            return self.block()
        if t.type == "KW":
            v = t.val
            if v == "if":
                self.adv()
                self.expect_op("(")
                cond = self.expr()
                self.expect_op(")")
                body = self.simple_or_block()
                # optional else, possibly after newlines / ;
                save = self.p
                self.skip_terms()
                if self.is_kw("else"):
                    self.adv()
                    return ("if", cond, body, self.simple_or_block())
                self.p = save
                return ("if", cond, body, None)
            if v == "while":
                self.adv()
                self.expect_op("(")
                cond = self.expr()
                self.expect_op(")")
                if self.is_op(";"):
                    self.adv()
                    return ("while", cond, ("block", []))
                return ("while", cond, self.simple_or_block())
            if v == "do":
                self.adv()
                body = self.simple_or_block()
                self.skip_terms()
                if not self.is_kw("while"):
                    self.err()
                self.adv()
                self.expect_op("(")
                cond = self.expr()
                self.expect_op(")")
                self.end_simple()
                return ("do", body, cond)
            if v == "for":
                self.adv()
                self.expect_op("(")
                if (self.t.type == "NAME" and self.peek().type == "KW" and self.peek().val == "in"
                        and self.peek(2).type == "NAME" and self.peek(3).type == "OP" and self.peek(3).val == ")"):
                    var = self.adv().val
                    self.adv()
                    arr = self.adv().val
                    self.adv()
                    return ("forin", var, arr, self.simple_or_block())
                if (self.is_op("(") and self.peek().type == "NAME" and self.peek(2).type == "KW"
                        and self.peek(2).val == "in" and self.peek(3).type == "NAME" and self.peek(4).type == "OP"
                        and self.peek(4).val == ")" and self.peek(5).type == "OP" and self.peek(5).val == ")"):
                    self.adv()
                    var = self.adv().val
                    self.adv()
                    arr = self.adv().val
                    self.adv()
                    self.adv()
                    return ("forin", var, arr, self.simple_or_block())
                init = None if self.is_op(";") else self.simple_expr_stmt()
                self.expect_op(";")
                self.skip_nl()
                cond = None if self.is_op(";") else self.expr()
                self.expect_op(";")
                self.skip_nl()
                inc = None if self.is_op(")") else self.simple_expr_stmt()
                self.expect_op(")")
                if self.is_op(";"):
                    self.adv()
                    return ("for", init, cond, inc, ("block", []))
                return ("for", init, cond, inc, self.simple_or_block())
            if v in ("next", "nextfile", "break", "continue"):
                self.adv()
                self.end_simple()
                return (v,)
            if v in ("exit", "return"):
                self.adv()
                e = None
                if not (self.is_op(";", "}") or self.t.type in ("NEWLINE", "EOF")):
                    e = self.expr()
                self.end_simple()
                return (v, e)
            if v == "delete":
                self.adv()
                if self.t.type != "NAME":
                    self.err()
                name = self.adv().val
                if self.is_op("["):
                    self.adv()
                    idx = self.expr_list("]")
                    self.expect_op("]")
                    self.end_simple()
                    return ("delete", name, idx)
                self.end_simple()
                return ("delete", name, None)
            if v in ("print", "printf"):
                s = self.print_stmt()
                self.end_simple()
                return s
        if self.is_op(";"):
            self.adv()
            return ("block", [])
        e = self.expr()
        self.end_simple()
        return ("expr", e)

    def simple_expr_stmt(self):
        return ("expr", self.expr())

    def print_stmt(self):
        kind = self.adv().val
        args = []
        save = self.p
        grouped = False
        if self.is_op("("):
            self.adv()
            self.no_gt.append(False)
            try:
                lst = self.expr_list(")")
                if self.is_op(")"):
                    self.adv()
                    if self.is_op(";", "}", ">", ">>", "|") or self.t.type in ("NEWLINE", "EOF"):
                        args = lst
                        grouped = True
            except AwkSyntax:
                pass
            self.no_gt.pop()
            if not grouped:
                self.p = save
        if not grouped and not (self.is_op(";", "}", ">", ">>", "|") or self.t.type in ("NEWLINE", "EOF")):
            self.no_gt.append(True)
            args = [self.expr()]
            while self.is_op(","):
                self.adv()
                self.skip_nl()
                args.append(self.expr())
            self.no_gt.pop()
        redir = None
        if self.is_op(">", ">>", "|"):
            op = self.adv().val
            self.no_gt.append(True)
            target = self.concat_expr()
            self.no_gt.pop()
            redir = (op, target)
        if kind == "printf" and not args:
            self.err()
        return (kind, args, redir)

    def expr_list(self, closer):
        out = []
        self.skip_nl()
        if self.is_op(closer):
            return out
        self.no_gt.append(False)
        out.append(self.expr())
        self.skip_nl()
        while self.is_op(","):
            self.adv()
            self.skip_nl()
            out.append(self.expr())
            self.skip_nl()
        self.no_gt.pop()
        return out

    # -- expressions
    def expr(self):
        left = self.ternary()
        if self.t.type == "OP" and self.t.val in ("=", "+=", "-=", "*=", "/=", "%=", "^=", "**="):
            if left[0] not in LVALUES:
                if left[0] == "regex" and self.t.val == "/=":
                    pass
                self.err()
            op = self.adv().val
            self.skip_nl()
            right = self.expr()
            return ("assign", op.replace("**", "^"), left, right)
        return left

    def ternary(self):
        cond = self.or_expr()
        if self.is_op("?"):
            self.adv()
            self.skip_nl()
            a = self.expr()
            self.skip_nl()
            self.expect_op(":")
            self.skip_nl()
            b = self.expr()
            return ("cond", cond, a, b)
        return cond

    def or_expr(self):
        left = self.and_expr()
        while self.is_op("||"):
            self.adv()
            self.skip_nl()
            left = ("or", left, self.and_expr())
        return left

    def and_expr(self):
        left = self.in_expr()
        while self.is_op("&&"):
            self.adv()
            self.skip_nl()
            left = ("and", left, self.in_expr())
        return left

    def in_expr(self):
        left = self.match_expr()
        while self.is_kw("in"):
            self.adv()
            if self.t.type != "NAME":
                self.err()
            left = ("in", [left], self.adv().val)
        return left

    def match_expr(self):
        left = self.cmp_expr()
        while self.is_op("~", "!~"):
            op = self.adv().val
            right = self.cmp_expr()
            left = ("match", op == "!~", left, right)
        return left

    def cmp_expr(self):
        left = self.concat_expr()
        while True:
            if self.is_op("<", "<=", "!=", "==", ">=") or (self.is_op(">") and not self.no_gt[-1]):
                op = self.adv().val
                right = self.concat_expr()
                left = ("cmp", op, left, right)
                continue
            if self.is_op("|") and self.peek().type == "KW" and self.peek().val == "getline":
                self.adv()
                self.adv()
                var = self.opt_lvalue()
                left = ("cmdgetline", left, var)
                continue
            return left

    def starts_operand(self):
        t = self.t
        if t.type in ("NUMBER", "STRING", "ERE", "NAME", "FUNC_NAME", "BUILTIN"):
            return True
        if t.type == "OP" and t.val in ("$", "(", "++", "--", "!", "-", "+"):
            return t.val not in ("-", "+", "!")
        return False

    def concat_expr(self):
        left = self.additive()
        while self.starts_operand():
            left = ("concat", left, self.additive())
        return left

    def additive(self):
        left = self.mul()
        while self.is_op("+", "-"):
            op = self.adv().val
            left = ("bin", op, left, self.mul())
        return left

    def mul(self):
        left = self.unary()
        while self.is_op("*", "/", "%"):
            op = self.adv().val
            left = ("bin", op, left, self.unary())
        return left

    def unary(self):
        if self.is_op("!"):
            self.adv()
            return ("not", self.unary())
        if self.is_op("-"):
            self.adv()
            return ("neg", self.unary())
        if self.is_op("+"):
            self.adv()
            return ("pos", self.unary())
        return self.power()

    def power(self):
        base = self.postfix()
        if self.is_op("^", "**"):
            self.adv()
            if self.is_op("-"):
                self.adv()
                return ("bin", "^", base, ("neg", self.power_rhs()))
            if self.is_op("+"):
                self.adv()
            return ("bin", "^", base, self.power_rhs())
        return base

    def power_rhs(self):
        return self.power()

    def postfix(self):
        if self.is_op("++", "--"):
            op = self.adv().val
            lv = self.postfix()
            if lv[0] not in LVALUES:
                self.err()
            return ("preinc", 1 if op == "++" else -1, lv)
        e = self.primary()
        if e[0] in LVALUES and self.is_op("++", "--"):
            op = self.adv().val
            return ("postinc", 1 if op == "++" else -1, e)
        return e

    def opt_lvalue(self):
        if self.t.type == "NAME":
            name = self.adv().val
            if self.is_op("["):
                self.adv()
                idx = self.expr_list("]")
                self.expect_op("]")
                return ("index", name, idx)
            return ("var", name)
        if self.is_op("$"):
            self.adv()
            return ("field", self.field_operand())
        return None

    def field_operand(self):
        if self.is_op("++", "--"):
            op = self.adv().val
            lv = self.postfix()
            return ("preinc", 1 if op == "++" else -1, lv)
        if self.is_op("-"):
            self.adv()
            return ("neg", self.field_operand())
        return self.primary()

    def primary(self):
        t = self.t
        if t.type == "NUMBER":
            self.adv()
            return ("num", t.val)
        if t.type == "STRING":
            self.adv()
            return ("str", t.val)
        if t.type == "ERE":
            self.adv()
            return ("regex", t.val)
        if self.is_op("$"):
            self.adv()
            return ("field", self.field_operand())
        if self.is_op("("):
            self.adv()
            self.no_gt.append(False)
            self.skip_nl()
            first = self.expr()
            self.skip_nl()
            if self.is_op(","):
                lst = [first]
                while self.is_op(","):
                    self.adv()
                    self.skip_nl()
                    lst.append(self.expr())
                    self.skip_nl()
                self.expect_op(")")
                self.no_gt.pop()
                if not self.is_kw("in"):
                    self.err()
                self.adv()
                if self.t.type != "NAME":
                    self.err()
                return ("in", lst, self.adv().val)
            self.expect_op(")")
            self.no_gt.pop()
            return ("group", first)
        if t.type == "KW" and t.val == "getline":
            self.adv()
            var = self.opt_lvalue()
            if self.is_op("<"):
                self.adv()
                src = self.postfix_noconcat()
                return ("getline", var, src)
            return ("getline", var, None)
        if t.type == "BUILTIN":
            self.adv()
            name = t.val
            if self.is_op("("):
                self.adv()
                args = self.expr_list(")")
                self.expect_op(")")
            else:
                if name != "length":
                    self.err()
                args = []
            return ("builtin", name, args)
        if t.type == "FUNC_NAME":
            self.adv()
            self.expect_op("(")
            args = self.expr_list(")")
            self.expect_op(")")
            return ("call", t.val, args)
        if t.type == "NAME":
            self.adv()
            if self.is_op("["):
                self.adv()
                idx = self.expr_list("]")
                if not idx:
                    self.err()
                self.expect_op("]")
                return ("index", t.val, idx)
            return ("var", t.val)
        if self.is_op("-"):
            self.adv()
            return ("neg", self.unary())
        if self.is_op("+"):
            self.adv()
            return ("pos", self.unary())
        if self.is_op("!"):
            self.adv()
            return ("not", self.unary())
        if self.is_op("++", "--"):
            return self.postfix()
        self.err()

    def postfix_noconcat(self):
        return self.postfix()


# ============================================================================ interpreter
class Interp:
    SPECIAL = {"NF", "NR", "FNR", "FS", "OFS", "ORS", "RS", "FILENAME", "SUBSEP", "RSTART", "RLENGTH", "CONVFMT",
               "OFMT", "ENVIRON", "ARGC", "ARGV"}

    def __init__(self, cmd, prog: Parser):
        self.cmd = cmd
        self.prog = prog
        self.g = {
            "FS": " ", "OFS": " ", "ORS": "\n", "RS": "\n", "NR": 0.0, "FNR": 0.0, "FILENAME": "", "SUBSEP": "\x1c",
            "RSTART": 0.0, "RLENGTH": -1.0, "CONVFMT": "%.6g", "OFMT": "%.6g",
        }
        self.frames = []
        self.record = ""
        self.fields = None  # list of field strings ($1..), None = not split yet
        self.nf = 0
        self.range_on = {}
        self.deadline = time.monotonic() + CPU_BUDGET
        self.ticks = 0
        self.files = {}  # getline < file -> [records, pos]
        self.rng = random.Random()
        self.seed = 0.0
        self.main_iter = None
        self.depth = 0

    # -- budget
    def tick(self):
        self.ticks += 1
        if self.ticks & 63 == 0 and time.monotonic() > self.deadline:
            raise Hang()

    # -- conversions
    def to_str(self, v) -> str:
        if isinstance(v, str):
            return v
        if isinstance(v, AwkArray):
            raise AwkRuntime("can't use array in scalar context")
        conv = self.g.get("CONVFMT", "%.6g")
        return fmt_num(v, conv if isinstance(conv, str) else "%.6g")

    def to_out(self, v) -> str:
        if isinstance(v, str):
            return v
        ofmt = self.g.get("OFMT", "%.6g")
        return fmt_num(v, ofmt if isinstance(ofmt, str) else "%.6g")

    def to_bool(self, v) -> bool:
        if isinstance(v, float):
            return v != 0
        if isinstance(v, StrNum):
            return (v.num != 0) if v != "" else False
        return v != ""

    def key(self, idx_nodes):
        parts = []
        for e in idx_nodes:
            v = self.eval(e)
            parts.append(self.to_str(v))
        return parts[0] if len(parts) == 1 else self.to_str(self.g.get("SUBSEP", "\x1c")).join(parts)

    # -- record / fields
    def set_record(self, rec: str):
        self.record = rec
        self.fields = None

    def split_fields(self):
        if self.fields is None:
            self.fields = self.split_str(self.record, self.g.get("FS", " "))
            self.nf = len(self.fields)

    def split_str(self, s: str, fs, fs_is_re=False):
        if not fs_is_re:
            fs = self.to_str(fs)
            if s == "":
                return []
            if fs == " ":
                return [x for x in _re.split(r"[ \t\n]+", s.strip(" \t\n")) if x != ""] if s.strip(" \t\n") else []
            if fs == "":
                return list(s)
            if len(fs) == 1 and fs != "\\":
                return s.split(fs)
        if s == "":
            return []
        r = compile_re(fs)
        out = []
        pos = 0
        start = 0
        while pos <= len(s):
            self.tick()
            m = rx_search(r, s, pos)
            if m is None:
                break
            if m.end() == m.start():
                pos = m.end() + 1
                continue
            out.append(s[start:m.start()])
            start = pos = m.end()
        out.append(s[start:])
        return out

    def get_field(self, i: int):
        if i == 0:
            if self.fields is not None and self._dirty:
                self.rebuild()
            return mk_strnum(self.record)
        if i < 0:
            raise AwkRuntime(f"negative field index ${i}")
        self.split_fields()
        if i > self.nf:
            return UNINIT
        return mk_strnum(self.fields[i - 1])

    _dirty = False

    def rebuild(self):
        ofs = self.to_str(self.g.get("OFS", " "))
        self.record = ofs.join(self.fields[:self.nf])
        self._dirty = False

    def set_field(self, i: int, val: str):
        if i == 0:
            self.set_record(val)
            self._dirty = False
            return
        if i < 0:
            raise AwkRuntime(f"negative field index ${i}")
        if i > 32767:
            raise AwkRuntime(f"${i} exceeds maximum field(32767)")
        self.split_fields()
        while len(self.fields) < i:
            self.fields.append("")
        self.fields[i - 1] = val
        if i > self.nf:
            self.nf = i
        self.rebuild()

    def set_nf(self, n: int):
        self.split_fields()
        n = max(0, n)
        while len(self.fields) < n:
            self.fields.append("")
        self.fields = self.fields[:n]
        self.nf = n
        self.rebuild()

    # -- variables
    def lookup(self, name):
        if self.frames and name in self.frames[-1]:
            return self.frames[-1][name]
        if name == "NF":
            self.split_fields()
            return float(self.nf)
        return self.g.get(name, UNINIT)

    def assign(self, lv, val):
        kind = lv[0]
        if kind == "var":
            name = lv[1]
            if self.frames and name in self.frames[-1]:
                if isinstance(self.frames[-1][name], AwkArray):
                    raise AwkRuntime(f"can't assign to {name}; it's an array name.")
                self.frames[-1][name] = val
                return val
            if isinstance(self.g.get(name), AwkArray):
                raise AwkRuntime(f"can't assign to {name}; it's an array name.")
            if name == "NF":
                self.set_nf(int(to_num(val)))
            self.g[name] = val
            return val
        if kind == "index":
            arr = self.get_array(lv[1])
            key = self.key(lv[2])
            if key not in arr and len(arr) >= ARR_CAP:
                raise AwkFatal("mawk: out of memory")
            arr[key] = val
            return val
        if kind == "field":
            i = int(to_num(self.eval(lv[1])))
            self.set_field(i, self.to_str(val))
            return val
        raise AwkRuntime("assignment to non-lvalue")

    def get_array(self, name) -> AwkArray:
        if self.frames and name in self.frames[-1]:
            a = self.frames[-1][name]
            if not isinstance(a, AwkArray):
                if a is UNINIT or (isinstance(a, StrNum) and a == ""):
                    a = AwkArray()
                    self.frames[-1][name] = a
                else:
                    raise AwkRuntime(f"can't use scalar {name} as array")
            return a
        a = self.g.get(name)
        if a is None or a is UNINIT:
            a = AwkArray()
            self.g[name] = a
        if not isinstance(a, AwkArray):
            raise AwkRuntime(f"can't use scalar {name} as array")
        return a

    # -- statements
    def run_block(self, block):
        for s in block[1]:
            self.exec(s)

    def exec(self, s):
        self.tick()
        k = s[0]
        if k == "expr":
            self.eval(s[1])
        elif k == "print":
            args, redir = s[1], s[2]
            if not args:
                text = self.to_str(self.get_field(0))
            else:
                ofs = self.to_str(self.g.get("OFS", " "))
                text = ofs.join(self.to_out(self.eval(a)) for a in args)
            self.emit(text + self.to_str(self.g.get("ORS", "\n")), redir)
        elif k == "printf":
            vals = [self.eval(a) for a in s[1]]
            self.emit(c_format(self.to_str(vals[0]), vals[1:], self.to_str), s[2])
        elif k == "block":
            for x in s[1]:
                self.exec(x)
        elif k == "if":
            if self.to_bool(self.eval(s[1])):
                self.exec(s[2])
            elif s[3] is not None:
                self.exec(s[3])
        elif k == "while":
            while self.to_bool(self.eval(s[1])):
                self.tick()
                try:
                    self.exec(s[2])
                except BreakEx:
                    break
                except ContinueEx:
                    continue
        elif k == "do":
            while True:
                self.tick()
                try:
                    self.exec(s[1])
                except BreakEx:
                    break
                except ContinueEx:
                    pass
                if not self.to_bool(self.eval(s[2])):
                    break
        elif k == "for":
            if s[1] is not None:
                self.exec(s[1])
            while s[2] is None or self.to_bool(self.eval(s[2])):
                self.tick()
                try:
                    self.exec(s[4])
                except BreakEx:
                    break
                except ContinueEx:
                    pass
                if s[3] is not None:
                    self.exec(s[3])
        elif k == "forin":
            arr = self.get_array(s[2])
            for key in list(arr.keys()):
                self.tick()
                if key not in arr:
                    continue
                self.assign(("var", s[1]), key)
                try:
                    self.exec(s[3])
                except BreakEx:
                    break
                except ContinueEx:
                    pass
        elif k == "next":
            if self.in_begin_end:
                raise AwkRuntime("improper use of next")
            raise NextEx()
        elif k == "nextfile":
            raise NextFileEx()
        elif k == "break":
            raise BreakEx()
        elif k == "continue":
            raise ContinueEx()
        elif k == "exit":
            code = int(to_num(self.eval(s[1]))) & 0xFF if s[1] is not None else None
            raise ExitEx(code)
        elif k == "return":
            raise ReturnEx(self.eval(s[1]) if s[1] is not None else UNINIT)
        elif k == "delete":
            arr = self.get_array(s[1])
            if s[2] is None:
                arr.clear()
            else:
                arr.pop(self.key(s[2]), None)
        else:
            raise AwkRuntime(f"unknown statement {k}")

    in_begin_end = False
    skip_file = False

    def emit(self, text: str, redir):
        if redir is None:
            self.cmd.out(text)
            return
        op, target = redir
        dest = self.to_str(self.eval(target))
        if op == "|":
            return  # we run no commands
        if dest in ("/dev/stderr", "/dev/fd/2"):
            self.cmd.err(text)
        elif dest in ("/dev/stdout", "-", "/dev/fd/1"):
            self.cmd.out(text)
        # anything else: a file write on the fake fs is not modelled; dropped silently

    # -- expressions
    def eval(self, e):
        k = e[0]
        if k == "num":
            return e[1]
        if k == "str":
            return e[1]
        if k == "var":
            v = self.lookup(e[1])
            if isinstance(v, AwkArray):
                raise AwkRuntime(f"can't use array {e[1]} in scalar context")
            return v
        if k == "field":
            return self.get_field(int(to_num(self.eval(e[1]))))
        if k == "index":
            arr = self.get_array(e[1])
            key = self.key(e[2])
            if key not in arr:
                arr[key] = UNINIT
            return arr[key]
        if k == "group":
            return self.eval(e[1])
        if k == "regex":
            return 1.0 if rx_search(compile_re(e[1]), self.to_str(self.get_field(0))) else 0.0
        if k == "assign":
            op, lv, rhs = e[1], e[2], e[3]
            if op == "=":
                v = self.eval(rhs)
                if isinstance(v, AwkArray):
                    raise AwkRuntime("can't assign array")
                if isinstance(v, StrNum) and v is not UNINIT:
                    pass
                return self.assign(lv, v)
            rv = to_num(self.eval(rhs))
            cur = to_num(self.eval(lv))
            return self.assign(lv, self.arith(op[0], cur, rv))
        if k == "cond":
            return self.eval(e[2]) if self.to_bool(self.eval(e[1])) else self.eval(e[3])
        if k == "or":
            return 1.0 if (self.to_bool(self.eval(e[1])) or self.to_bool(self.eval(e[2]))) else 0.0
        if k == "and":
            return 1.0 if (self.to_bool(self.eval(e[1])) and self.to_bool(self.eval(e[2]))) else 0.0
        if k == "in":
            arr = self.get_array(e[2])
            return 1.0 if self.key(e[1]) in arr else 0.0
        if k == "match":
            s = self.to_str(self.eval(e[2]))
            r = self.regex_of(e[3])
            hit = rx_search(r, s) is not None
            return 1.0 if hit != e[1] else 0.0
        if k == "cmp":
            a, b = self.eval(e[2]), self.eval(e[3])
            op = e[1]
            if is_numeric(a) and is_numeric(b):
                x, y = to_num(a), to_num(b)
            else:
                x, y = self.to_str(a), self.to_str(b)
            r = {"<": x < y, "<=": x <= y, "==": x == y, "!=": x != y, ">": x > y, ">=": x >= y}[op]
            return 1.0 if r else 0.0
        if k == "concat":
            r = self.to_str(self.eval(e[1])) + self.to_str(self.eval(e[2]))
            if len(r) > STR_CAP:
                raise AwkFatal("mawk: out of memory")
            return r
        if k == "bin":
            return self.arith(e[1], to_num(self.eval(e[2])), to_num(self.eval(e[3])))
        if k == "neg":
            return -to_num(self.eval(e[1]))
        if k == "pos":
            return to_num(self.eval(e[1]))
        if k == "not":
            return 0.0 if self.to_bool(self.eval(e[1])) else 1.0
        if k == "preinc":
            v = to_num(self.eval(e[2])) + e[1]
            self.assign(e[2], v)
            return v
        if k == "postinc":
            v = to_num(self.eval(e[2]))
            self.assign(e[2], v + e[1])
            return v
        if k == "builtin":
            return self.builtin(e[1], e[2])
        if k == "call":
            return self.call(e[1], e[2])
        if k == "getline":
            return self.getline(e[1], e[2])
        if k == "cmdgetline":
            cmdline = self.to_str(self.eval(e[1]))
            st = self.files.get(cmdline)
            if st is None:
                st = [self.records_of(self.cmd.cmd_output(cmdline)), 0]
                self.files[cmdline] = st
            if st[1] >= len(st[0]):
                return 0.0
            rec = st[0][st[1]]
            st[1] += 1
            if e[2] is None:
                self.set_record(rec)
                self.g["NR"] = to_num(self.g["NR"]) + 1
            else:
                self.assign(e[2], mk_strnum(rec))
            return 1.0
        raise AwkRuntime(f"bad expression {k}")

    def regex_of(self, node):
        if node[0] == "regex":
            return compile_re(node[1])
        return compile_re(self.to_str(self.eval(node)))

    @staticmethod
    def arith(op, a, b):
        try:
            if op == "+":
                return a + b
            if op == "-":
                return a - b
            if op == "*":
                return a * b
            if op == "/":
                if b == 0:
                    if a == 0 or a != a:
                        return -math.nan
                    return math.copysign(math.inf, a) * (math.copysign(1, b))
                return a / b
            if op == "%":
                if b == 0:
                    return -math.nan
                return math.fmod(a, b)
            if op == "^":
                try:
                    r = a ** b
                    if isinstance(r, complex):
                        return -math.nan
                    return float(r)
                except OverflowError:
                    return math.inf
                except ZeroDivisionError:
                    return math.inf
        except OverflowError:
            return math.inf
        raise AwkRuntime(f"bad operator {op}")

    def call(self, name, args):
        f = self.prog.funcs.get(name)
        if f is None:
            raise AwkFatal(f"mawk: function {name} never defined")
        params, body = f
        if len(args) > len(params):
            raise AwkFatal(f"mawk: too many arguments in call to {name}")
        frame = {}
        for i, p in enumerate(params):
            if i < len(args):
                a = args[i]
                if a[0] == "var":
                    v = self.lookup(a[1])
                    if isinstance(v, AwkArray):
                        frame[p] = v
                        continue
                    if v is UNINIT and not (self.frames and a[1] in self.frames[-1]) and a[1] not in self.g:
                        arr = AwkArray()  # unset global passed: becomes an array if the callee uses it as one
                        frame[p] = _LazyArg(self.g, a[1], arr)
                        continue
                    frame[p] = v
                else:
                    frame[p] = self.eval(a)
            else:
                frame[p] = UNINIT
        for p, v in list(frame.items()):
            if isinstance(v, _LazyArg):
                frame[p] = UNINIT
                frame.setdefault("\0lazy", {})[p] = v
        self.depth += 1
        if self.depth > 300:
            raise AwkRuntime("function call nesting too deep")
        self.frames.append(frame)
        try:
            self.run_block(body)
            ret = UNINIT
        except ReturnEx as r:
            ret = r.val
        finally:
            fr = self.frames.pop()
            self.depth -= 1
            for p, lz in fr.get("\0lazy", {}).items():
                if isinstance(fr.get(p), AwkArray) and lz.name not in lz.g:
                    lz.g[lz.name] = fr[p]
        return ret

    # -- getline
    def getline(self, var, src):
        if src is None:
            if self.main_iter is None:
                return 0.0
            try:
                rec = next(self.main_iter)
            except StopIteration:
                return 0.0
            except AwkFatal:
                raise
            self.g["NR"] = to_num(self.g["NR"]) + 1
            self.g["FNR"] = to_num(self.g["FNR"]) + 1
            if var is None:
                self.set_record(rec)
            else:
                self.assign(var, mk_strnum(rec))
            return 1.0
        name = self.to_str(self.eval(src))
        st = self.files.get(name)
        if st is None:
            data = self.cmd.read_source(name)
            if data is None:
                return -1.0
            st = [self.records_of(data), 0]
            self.files[name] = st
        recs, pos = st
        if pos >= len(recs):
            return 0.0
        st[1] += 1
        rec = recs[pos]
        if var is None:
            self.set_record(rec)
            self.g["NR"] = to_num(self.g["NR"]) + 1
        else:
            self.assign(var, mk_strnum(rec))
        return 1.0

    def records_of(self, data: str):
        rs = self.to_str(self.g.get("RS", "\n"))
        if rs == "\n" or (len(rs) == 1):
            if data == "":
                return []
            parts = data.split(rs)
            if parts and parts[-1] == "":
                parts.pop()
            return parts
        if rs == "":
            data = data.lstrip("\n")
            parts = [p for p in _re.split(r"\n\n+", data)]
            if parts and parts[-1].strip("\n") == "":
                parts.pop()
            if parts:
                parts[-1] = parts[-1].rstrip("\n")
            return parts
        r = compile_re(rs)
        out, start, pos = [], 0, 0
        while pos <= len(data):
            m = rx_search(r, data, pos)
            if m is None or m.end() == m.start():
                break
            out.append(data[start:m.start()])
            start = pos = m.end()
        if start < len(data):
            out.append(data[start:])
        return out

    # -- builtins
    def builtin(self, name, args):
        ev = self.eval
        n = len(args)
        if name == "length":
            if n == 0:
                return float(len(self.to_str(self.get_field(0))))
            a = args[0]
            if a[0] == "var":
                v = self.lookup(a[1])
                if isinstance(v, AwkArray):
                    return float(len(v))
            return float(len(self.to_str(ev(a))))
        if name == "substr":
            if n not in (2, 3):
                raise AwkFatal(f"mawk: wrong number of arguments in call to substr")
            s = self.to_str(ev(args[0]))
            m = to_num(ev(args[1]))
            ln = len(s)
            if m != m:
                return ""
            start = _rint(m)
            if n == 3:
                cnt = to_num(ev(args[2]))
                if cnt != cnt:
                    return ""
                if cnt == math.inf:
                    end = ln + 1
                else:
                    end = _rint(m + cnt) if abs(m + cnt) < 1e18 else (ln + 1 if m + cnt > 0 else 0)
            else:
                end = ln + 1
            start = max(start, 1)
            end = min(end, ln + 1)
            if end <= start:
                return ""
            return s[start - 1:end - 1]
        if name == "index":
            s, t = self.to_str(ev(args[0])), self.to_str(ev(args[1]))
            return float(s.find(t) + 1)
        if name == "split":
            if n < 2:
                raise AwkFatal("mawk: wrong number of arguments in call to split")
            s = self.to_str(ev(args[0]))
            if args[1][0] != "var":
                raise AwkRuntime("split: second argument must be an array")
            arr = self.get_array(args[1][1])
            if n >= 3:
                if args[2][0] == "regex":
                    parts = self.split_str(s, args[2][1], True)
                else:
                    parts = self.split_str(s, ev(args[2]))
            else:
                parts = self.split_str(s, self.g.get("FS", " "))
            arr.clear()
            for i, p in enumerate(parts, 1):
                arr[str(i)] = mk_strnum(p)
            return float(len(parts))
        if name in ("sub", "gsub"):
            if n not in (2, 3):
                raise AwkFatal(f"mawk: wrong number of arguments in call to {name}")
            r = self.regex_of(args[0])
            repl = self.to_str(ev(args[1]))
            target = args[2] if n == 3 else ("field", ("num", 0.0))
            if target[0] not in LVALUES:
                target = None
            s = self.to_str(ev(args[2])) if n == 3 else self.to_str(self.get_field(0))
            count = 0
            total = 0
            out = []
            pos = 0
            last_end = -1
            while pos <= len(s):
                self.tick()
                m = rx_search(r, s, pos)
                if m is None:
                    break
                if m.start() == m.end() and m.start() == last_end:
                    if pos < len(s):
                        out.append(s[pos])
                    pos += 1
                    continue
                out.append(s[pos:m.start()])
                out.append(_expand_repl(repl, m.group(0)))
                total += len(out[-1]) + len(out[-2])
                if total > STR_CAP:
                    raise AwkFatal("mawk: out of memory")
                count += 1
                last_end = m.end()
                if m.end() == m.start():
                    if m.end() < len(s):
                        out.append(s[m.end()])
                    pos = m.end() + 1
                else:
                    pos = m.end()
                if name == "sub":
                    break
            if count:
                out.append(s[pos:])
                if target is not None:
                    self.assign(target, "".join(out))
            return float(count)
        if name == "match":
            s = self.to_str(ev(args[0]))
            m = rx_search(self.regex_of(args[1]), s)
            if m:
                self.g["RSTART"] = float(m.start() + 1)
                self.g["RLENGTH"] = float(m.end() - m.start())
            else:
                self.g["RSTART"] = 0.0
                self.g["RLENGTH"] = -1.0
            return self.g["RSTART"]
        if name == "sprintf":
            if not args:
                raise AwkFatal("mawk: wrong number of arguments in call to sprintf")
            vals = [ev(a) for a in args]
            return c_format(self.to_str(vals[0]), vals[1:], self.to_str)
        if name in ("sin", "cos", "exp", "log", "sqrt", "int"):
            x = to_num(ev(args[0])) if args else to_num(self.get_field(0))
            try:
                if name == "int":
                    return float(int(x)) if x == x and x not in (math.inf, -math.inf) else x
                if name == "sqrt":
                    return math.sqrt(x) if x >= 0 else -math.nan
                if name == "log":
                    return math.log(x) if x > 0 else (-math.inf if x == 0 else -math.nan)
                if name == "exp":
                    try:
                        return math.exp(x)
                    except OverflowError:
                        return math.inf
                return getattr(math, name)(x)
            except (ValueError, OverflowError):
                return -math.nan
        if name == "atan2":
            return math.atan2(to_num(ev(args[0])), to_num(ev(args[1])))
        if name == "rand":
            return self.rng.random()
        if name == "srand":
            prev = self.seed
            self.seed = to_num(ev(args[0])) if args else float(int(time.time()))
            self.rng.seed(self.seed)
            return prev
        if name in ("tolower", "toupper"):
            s = self.to_str(ev(args[0]))
            return s.translate(_LOWER if name == "tolower" else _UPPER)
        if name == "system":
            for a in args:
                ev(a)
            return 0.0
        if name == "close":
            nm = self.to_str(ev(args[0])) if args else ""
            if nm in self.files:
                del self.files[nm]
                return 0.0
            return -1.0
        if name == "fflush":
            return 0.0
        raise AwkRuntime(f"function {name} never defined")

    # -- main loop
    def match_rule(self, idx, pat, pat2):
        if pat is None:
            return True
        if pat2 is None:
            return self.to_bool(self.eval(pat))
        if self.range_on.get(idx):
            if self.to_bool(self.eval(pat2)):
                self.range_on[idx] = False
            return True
        if self.to_bool(self.eval(pat)):
            if not self.to_bool(self.eval(pat2)):
                self.range_on[idx] = True
            return True
        return False

    def do_record(self, rec: str):
        self.tick()
        self.g["NR"] = to_num(self.g["NR"]) + 1
        self.g["FNR"] = to_num(self.g["FNR"]) + 1
        self.set_record(rec)
        try:
            for idx, (pat, pat2, action) in enumerate(self.prog.rules):
                if self.match_rule(idx, pat, pat2):
                    if action is None:
                        self.cmd.out(self.to_str(self.get_field(0)) + self.to_str(self.g.get("ORS", "\n")))
                    else:
                        self.run_block(action)
        except NextEx:
            pass
        except NextFileEx:
            self.skip_file = True


_LOWER = {i: i + 32 for i in range(65, 91)}
_UPPER = {i: i - 32 for i in range(97, 123)}


class _LazyArg:
    def __init__(self, g, name, arr):
        self.g, self.name, self.arr = g, name, arr


def _rint(x: float) -> int:
    return int(round(x))


def _expand_repl(repl: str, matched: str) -> str:
    out = []
    i = 0
    while i < len(repl):
        c = repl[i]
        if c == "\\" and i + 1 < len(repl) and repl[i + 1] in "&\\":
            out.append(repl[i + 1])
            i += 2
            continue
        if c == "&":
            out.append(matched)
        else:
            out.append(c)
        i += 1
    return "".join(out)


def _l1(s: str) -> str:
    """unicode text (as Cowrie hands it over) -> latin-1 'byte string'"""
    return s.encode("utf-8", "surrogateescape").decode("latin-1")


# ============================================================================ the command
class Command_awk(HoneyPotCommand):
    consumes_stdin = True

    def start(self) -> None:
        self.hung = False
        self._out = []
        self._outn = 0
        self.interp = None
        self.streaming = False
        try:
            self._start()
        except Hang:
            self.flush()
            self.hung = True  # like an endless loop: only Ctrl-C ends it
        except Exception:
            self._log.error("mawk patch crashed: {e}", e=__import__("traceback").format_exc())
            self.flush()
            self.exit_code = 2
            self.exit()

    # output helpers
    def out(self, text: str):
        if self._outn > OUT_CAP:
            return
        self._out.append(text)
        self._outn += len(text)
        if len(self._out) > 256:
            self.flush()

    def err(self, text: str):
        self.flush()
        self.errorWrite(text.encode("latin-1", "replace").decode("utf-8", "replace"))

    def flush(self):
        if self._out:
            data = "".join(self._out).encode("latin-1", "replace")
            self._out = []
            self.writeBytes(data)

    def read_source(self, name: str):
        """file contents (latin-1 str) for getline < name, or None"""
        if name in ("-", "/dev/stdin"):
            return (self.input_data or b"").decode("latin-1")
        try:
            path = self.fs.resolve_path(name.encode("latin-1").decode("utf-8", "replace"), self.cwd)
            if not self.fs.exists(path) or self.fs.isdir(path):
                return None
            return bytes(self.fs.file_contents(path) or b"").decode("latin-1")
        except Exception:
            return None

    def cmd_output(self, cmdline: str) -> str:
        """`"cmd" | getline`: nothing is executed; a few harmless read-only commands get canned answers."""
        c = " ".join(cmdline.split())
        try:
            user = str(self.user["username"]) if hasattr(self, "user") else "root"
        except Exception:
            user = "root"
        try:
            host = str(self.protocol.hostname)
        except Exception:
            host = "localhost"
        if c == "whoami":
            return user + "\n"
        if c in ("hostname", "uname -n", "cat /etc/hostname"):
            return host + "\n"
        if c in ("uname", "uname -s"):
            return "Linux\n"
        if c in ("uname -m", "arch", "uname -p"):
            return "x86_64\n"
        if c == "id -u":
            try:
                return f"{int(self.user['uid'])}\n"
            except Exception:
                return "0\n"
        if c == "pwd":
            return _l1(str(self.cwd)) + "\n"
        if c in ("nproc", "getconf _NPROCESSORS_ONLN"):
            cpu = self.read_source("/proc/cpuinfo") or ""
            return f"{max(1, sum(1 for ln in cpu.splitlines() if ln.startswith('processor')))}\n"
        if c.startswith("date"):
            return time.strftime("%a %b %e %H:%M:%S %Z %Y", time.gmtime()).replace("GMT", "UTC") + "\n" if c == "date" else ""
        return ""

    def fail(self, msg: str, code: int = 2):
        self.flush()
        self.errorWrite(msg if msg.endswith("\n") else msg + "\n")
        self.exit_code = code
        self.exit()

    def _start(self) -> None:
        args = list(self.args)
        progs = []
        fs = None
        assigns = []
        i = 0
        while i < len(args):
            a = args[i]
            if a == "--":
                i += 1
                break
            if a in ("--version", "-Wversion", "-Wv", "-V") or (a == "-W" and i + 1 < len(args) and args[i + 1].startswith("v")):
                self.write(VERSION)
                self.exit()
                return
            if a in ("--help", "--usage", "-Wusage", "-Whelp") or (a == "-W" and i + 1 < len(args) and args[i + 1][:1] in ("u", "h")):
                self.write(USAGE)
                self.exit()
                return
            if not a.startswith("-") or a == "-":
                break
            if a.startswith("-F"):
                if len(a) > 2:
                    fs = a[2:]
                else:
                    i += 1
                    if i >= len(args):
                        return self.fail("mawk: option requires an argument -- F\n" + USAGE)
                    fs = args[i]
            elif a.startswith("-v"):
                if len(a) > 2:
                    val = a[2:]
                else:
                    i += 1
                    if i >= len(args):
                        return self.fail("mawk: option requires an argument -- v\n" + USAGE)
                    val = args[i]
                if "=" not in val or not _re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", val):
                    return self.fail(f"mawk: improper assignment: -v {val}")
                assigns.append(val)
            elif a.startswith("-f"):
                if len(a) > 2:
                    fn = a[2:]
                else:
                    i += 1
                    if i >= len(args):
                        return self.fail("mawk: option requires an argument -- f\n" + USAGE)
                    fn = args[i]
                src = self.read_source(_l1(fn))
                if src is None:
                    return self.fail(f"mawk: couldn't open file {fn}.")
                progs.append(src)
            elif a.startswith("-W"):
                if len(a) == 2:
                    i += 1
            else:
                return self.fail(f"mawk: not an option: {a}")
            i += 1
        rest = args[i:]
        if not progs:
            if not rest:
                return self.fail(USAGE)
            progs.append(_l1(rest.pop(0)))
        src = "\n".join(progs)
        try:
            prog = Parser(tokenize(src)).program()
        except AwkSyntax as e:
            return self.fail(f"mawk: {e}")
        except RecursionError:
            return self.fail("mawk: line 1: parse stack overflow")
        it = Interp(self, prog)
        self.interp = it
        it.g["ENVIRON"] = env = AwkArray()
        try:
            for k, v in dict(self.environ or {}).items():
                env[_l1(str(k))] = mk_strnum(_l1(str(v)))
        except Exception:
            pass
        argv = AwkArray()
        argv["0"] = "mawk"
        for j, r in enumerate(rest, 1):
            argv[str(j)] = mk_strnum(_l1(r))
        it.g["ARGV"] = argv
        it.g["ARGC"] = float(len(rest) + 1)
        if fs is not None:
            f = unescape(_l1(fs))
            it.g["FS"] = f
        for asg in assigns:
            k, _, v = _l1(asg).partition("=")
            it.g[k] = mk_strnum(unescape(v))
        self.exit_code = 0
        self.run_program()

    def run_program(self):
        it = self.interp
        code = None
        try:
            try:
                it.in_begin_end = True
                it.main_iter = self.records()  # lazy: a plain getline in BEGIN reads the main input
                for b in it.prog.begin:
                    it.run_block(b)
                it.in_begin_end = False
                if it.prog.rules or it.prog.end:
                    if self.has_file_operands() or self.input_data or self.began_input:
                        for rec in it.main_iter:
                            it.do_record(rec)
                    else:
                        # interactive stdin: process lines as they are typed, END at Ctrl-D
                        self.streaming = True
                        self.flush()
                        return
            except ExitEx as e:
                code = e.code
            it.in_begin_end = True
            if code is None or True:
                try:
                    for b in it.prog.end:
                        it.run_block(b)
                except ExitEx as e:
                    code = e.code if e.code is not None else code
            self.finish(code)
        except (NextEx, NextFileEx):
            self.finish(None)
        except AwkFatal as e:
            self.fail(str(e))
        except AwkRuntime as e:
            self.fail(self.rt_msg(str(e)))
        except RecursionError:
            self.fail(self.rt_msg("function call nesting too deep"))

    def rt_msg(self, msg):
        it = self.interp
        return (f"mawk: run time error: {msg}\n\tFILENAME=\"{it.to_str(it.g.get('FILENAME', ''))}\" "
                f"FNR={fmt_num(to_num(it.g['FNR']), '%.6g')} NR={fmt_num(to_num(it.g['NR']), '%.6g')}")

    def finish(self, code):
        self.flush()
        if code is not None:
            self.exit_code = code
        self.exit()

    def has_file_operands(self):
        argv = self.interp.g["ARGV"]
        for j in range(1, int(to_num(self.interp.g["ARGC"]))):
            v = argv.get(str(j), "")
            if isinstance(v, str) and v != "" and not _re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", v):
                return True
        return False

    began_input = False

    def records(self):
        self.began_input = True
        it = self.interp
        argv = it.g["ARGV"]
        used_file = False
        j = 1
        while j < int(to_num(it.g["ARGC"])):
            a = argv.get(str(j), "")
            j += 1
            if not isinstance(a, str) or a == "":
                continue
            m = _re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", a, _re.S)
            if m:
                it.g[m.group(1)] = mk_strnum(unescape(m.group(2)))
                continue
            used_file = True
            if a in ("-", "/dev/stdin"):
                data = (self.input_data or b"").decode("latin-1")
            else:
                data = self.read_source(a)
                if data is None:
                    shown = a.encode("latin-1").decode("utf-8", "replace")
                    path = self.fs.resolve_path(shown, self.cwd)
                    try:
                        isdir = self.fs.exists(path) and self.fs.isdir(path)
                    except Exception:
                        isdir = False
                    if isdir:
                        data = ""  # mawk reads a directory as empty input
                    else:
                        raise AwkFatal(f"mawk: cannot open {shown} (No such file or directory)")
            it.g["FILENAME"] = a
            it.g["FNR"] = 0.0
            it.skip_file = False
            for rec in it.records_of(data):
                if it.skip_file:
                    break
                yield rec
        if not used_file:
            data = (self.input_data or b"").decode("latin-1")
            for rec in it.records_of(data):
                yield rec

    # interactive input
    def lineReceived(self, line: str) -> None:
        if not self.streaming or self.hung or self.exited:
            return
        it = self.interp
        it.deadline = time.monotonic() + CPU_BUDGET
        try:
            it.do_record(_l1(line))
            self.flush()
        except ExitEx as e:
            self.streaming = False
            self._end(e.code)
        except Hang:
            self.flush()
            self.hung = True
        except AwkFatal as e:
            self.fail(str(e))
        except AwkRuntime as e:
            self.fail(self.rt_msg(str(e)))
        except Exception:
            self.finish(2)

    def _end(self, code):
        it = self.interp
        it.in_begin_end = True
        it.deadline = time.monotonic() + CPU_BUDGET
        try:
            for b in it.prog.end:
                it.run_block(b)
        except ExitEx as e:
            code = e.code if e.code is not None else code
        except Hang:
            self.flush()
            self.hung = True
            return
        except AwkRuntime as e:
            return self.fail(self.rt_msg(str(e)))
        except Exception:
            code = 2
        self.finish(code)

    def eofReceived(self) -> None:
        if self.streaming and not self.hung and not self.exited:
            self.streaming = False
            self._end(None)
        elif not self.hung and not self.exited:
            self.exit()

    def handle_CTRL_D(self) -> None:
        self.eofReceived()


for _n in ("awk", "mawk", "nawk"):
    commands[_n] = Command_awk
    commands[f"/usr/bin/{_n}"] = Command_awk
    commands[f"/bin/{_n}"] = Command_awk
commands["/etc/alternatives/awk"] = Command_awk
commands["/etc/alternatives/nawk"] = Command_awk
