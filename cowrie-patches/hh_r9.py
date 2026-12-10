"""lab realism patch: shell r9 runtime (round 9, 2026-12-10). Installed as src/cowrie/shell/hh_r9.py;
shell_r9.py hooks bashparse.py / honeypot.py into it.

- bash 5.2 arithmetic: assignments (= += ... <<=), ++/--, comma, ternary, **, bitwise/logical ops, base#n, arrays,
  short-circuit without side effects, bash 5.2 error texts. Replaces cowrie.shell.arithmetic.evaluate.
- (( expr )), for (( init; cond; step )), the `time` keyword (time -p, TIMEFORMAT), $'...' (ANSI-C quoting)
- process substitution <(cmd) / >(cmd) as /dev/fd/63, 62, ...
- set -e (errexit), set -u (nounset), an expansion error drops the rest of the line
"""
from __future__ import annotations

import posixpath
import random
import re
import stat
import time
from dataclasses import dataclass, field
from typing import Any

from cowrie.shell import arithmetic as _A

AExpErr = _A.ArithmeticExpansionError


def _err(msg: str):
    e = AExpErr("x", "y", "z")
    e.args = (msg,)
    return e


# ====================================================================================== arithmetic
_WRAP = 1 << 64
_DIG = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ@_"
_OPS = sorted(["<<=", ">>=", "**", "++", "--", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "+=", "-=", "*=", "/=",
               "%=", "&=", "^=", "|=", "=", "+", "-", "*", "/", "%", "<", ">", "&", "^", "|", "!", "~", "?", ":", ",",
               "(", ")"], key=len, reverse=True)
_ASSIGN = {"=", "+=", "-=", "*=", "/=", "%=", "<<=", ">>=", "&=", "^=", "|="}
_MAX_DEPTH = 64


def _w(v: int) -> int:
    v %= _WRAP
    return v - _WRAP if v >= (1 << 63) else v


def _match_bracket(s: str, i: int) -> int:
    depth = 0
    while i < len(s):
        if s[i] == "[":
            depth += 1
        elif s[i] == "]":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


class _Arith:
    def __init__(self, text: str, get, put, depth: int = 0):
        self.s = text
        self.get = get
        self.put = put
        self.depth = depth
        self.noeval = 0
        self.toks: list[tuple[str, Any, int]] = []
        self.i = 0
        self._lex()

    # -------------------------------------------------------------- errors
    def fail(self, msg: str, pos: int):
        raise _err(f"{self.s.lstrip()}: {msg} (error token is \"{self.s[pos:]}\")")

    def here(self) -> int:
        """Error position: the current token, or at the end the token before it."""
        k, _v, p = self.toks[self.i]
        if k == "end" and self.i > 0:
            return self.toks[self.i - 1][2]
        return p

    # -------------------------------------------------------------- lexer
    def _lex(self):
        s, i, n = self.s, 0, len(self.s)
        while i < n:
            c = s[i]
            if c in " \t\n\r":
                i += 1
                continue
            if c.isdigit():
                m = re.match(r"[0-9][0-9A-Za-z@_#]*", s[i:])
                self.toks.append(("num", m.group(0), i))
                i += m.end()
                continue
            m = re.match(r"\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)|([A-Za-z_]\w*)", s[i:])
            if m and (m.group(3) or m.group(1) or m.group(2)):
                name = m.group(1) or m.group(2) or m.group(3)
                j = i + m.end()
                sub = None
                if m.group(3) and j < n and s[j] == "[":
                    k = _match_bracket(s, j)
                    if k < 0:
                        self.toks.append(("end", None, n))
                        self.i = len(self.toks) - 1
                        self.fail("syntax error: invalid arithmetic operator", j)
                    sub = s[j + 1:k]
                    j = k + 1
                self.toks.append(("name", (name, sub), i))
                i = j
                continue
            for op in _OPS:
                if s.startswith(op, i):
                    self.toks.append(("op", op, i))
                    i += len(op)
                    break
            else:
                self.toks.append(("end", None, n))
                self.i = len(self.toks) - 1
                self.fail("syntax error: invalid arithmetic operator", i)
        self.toks.append(("end", None, n))

    def peek(self, k: int = 0):
        j = min(self.i + k, len(self.toks) - 1)
        return self.toks[j]

    def isop(self, *ops) -> bool:
        k, v, _p = self.toks[self.i]
        return k == "op" and v in ops

    def take(self):
        t = self.toks[self.i]
        if self.i < len(self.toks) - 1:
            self.i += 1
        return t

    # -------------------------------------------------------------- values
    def number(self, text: str, pos: int) -> int:
        try:
            if "#" in text:
                b, _h, digits = text.partition("#")
                base = int(b)
                if base < 2 or base > 64:
                    self.fail("invalid arithmetic base", pos)
                if not digits:
                    self.fail("invalid integer constant", pos)
                v = 0
                for ch in digits:
                    d = _DIG.find(ch.lower() if base <= 36 else ch)
                    if d < 0 or d >= base:
                        self.fail("value too great for base", pos)
                    v = v * base + d
                return _w(v)
            if text[:2] in ("0x", "0X"):
                if len(text) == 2:
                    self.fail("invalid integer constant", pos)
                for ch in text[2:]:
                    if ch.lower() not in "0123456789abcdef":
                        self.fail("value too great for base", pos)
                return _w(int(text[2:], 16))
            if text.startswith("0") and len(text) > 1:
                for ch in text[1:]:
                    if ch not in "01234567":
                        self.fail("value too great for base", pos)
                return _w(int(text, 8))
            if not text.isdigit():
                self.fail("value too great for base", pos)
            return _w(int(text))
        except AExpErr:
            raise
        except Exception:
            self.fail("value too great for base", pos)

    def value_of(self, name: str, sub, pos: int) -> int:
        if self.noeval:
            return 0
        raw = self.get(name, sub)
        if raw is None or raw.strip() == "":
            return 0
        raw = raw.strip()
        if re.fullmatch(r"-?[0-9]+", raw) and not (raw.lstrip("-").startswith("0") and len(raw.lstrip("-")) > 1):
            return _w(int(raw))
        if self.depth >= _MAX_DEPTH:
            self.fail("expression recursion level exceeded", pos)
        return _Arith(raw, self.get, self.put, self.depth + 1).run()

    def store(self, name: str, sub, v: int) -> int:
        if not self.noeval and self.put is not None:
            self.put(name, sub, str(v))
        return v

    # -------------------------------------------------------------- grammar
    def run(self) -> int:
        if self.toks[0][0] == "end":
            return 0
        v = self.comma()
        if self.toks[self.i][0] != "end":
            self.fail("syntax error in expression", self.toks[self.i][2])
        return v

    def comma(self) -> int:
        v = self.assign()
        while self.isop(","):
            self.take()
            v = self.assign()
        return v

    def assign(self) -> int:
        k, v, p = self.peek()
        k2, v2, p2 = self.peek(1)
        if k == "name" and k2 == "op" and v2 in _ASSIGN:
            self.take()
            self.take()
            rhs = self.assign()
            name, sub = v
            if v2 == "=":
                res = rhs
            else:
                cur = self.value_of(name, sub, p)
                res = self.binop(v2[:-1], cur, rhs, p2)
            return self.store(name, sub, _w(res))
        res = self.ternary()
        if self.isop(*_ASSIGN):
            self.fail("attempted assignment to non-variable", self.toks[self.i][2])
        return res

    def ternary(self) -> int:
        c = self.lor()
        if not self.isop("?"):
            return c
        self.take()
        if not c:
            self.noeval += 1
        a = self.comma_in_ternary()
        if not c:
            self.noeval -= 1
        if not self.isop(":"):
            self.fail("`:' expected for conditional expression", self.here())
        self.take()
        if c:
            self.noeval += 1
        b = self.ternary_rhs()
        if c:
            self.noeval -= 1
        return a if c else b

    def comma_in_ternary(self) -> int:
        return self.assign()

    def ternary_rhs(self) -> int:
        k, v, p = self.peek()
        k2, v2, _p2 = self.peek(1)
        if k == "name" and k2 == "op" and v2 in _ASSIGN:
            return self.assign()
        return self.ternary()

    def lor(self) -> int:
        v = self.land()
        while self.isop("||"):
            self.take()
            if v:
                self.noeval += 1
            r = self.land()
            if v:
                self.noeval -= 1
            v = 1 if (v or r) else 0
        return v

    def land(self) -> int:
        v = self.bor()
        while self.isop("&&"):
            self.take()
            if not v:
                self.noeval += 1
            r = self.bor()
            if not v:
                self.noeval -= 1
            v = 1 if (v and r) else 0
        return v

    def _level(self, ops, sub):
        v = sub()
        while self.isop(*ops):
            _k, op, p = self.take()
            r = sub()
            v = self.binop(op, v, r, p)
        return v

    def bor(self):
        return self._level(("|",), self.bxor)

    def bxor(self):
        return self._level(("^",), self.band)

    def band(self):
        return self._level(("&",), self.eq)

    def eq(self):
        return self._level(("==", "!="), self.rel)

    def rel(self):
        return self._level(("<", ">", "<=", ">="), self.shift)

    def shift(self):
        return self._level(("<<", ">>"), self.add)

    def add(self):
        return self._level(("+", "-"), self.mul)

    def mul(self):
        return self._level(("*", "/", "%"), self.power)

    def power(self) -> int:
        b = self.unary()
        if self.isop("**"):
            _k, _o, p = self.take()
            e = self.power()
            if self.noeval:
                return 0
            if e < 0:
                self.fail("exponent less than 0", self.here())
            return _w(pow(b, e, _WRAP))
        return b

    def binop(self, op: str, a: int, b: int, pos: int) -> int:
        if self.noeval:
            return 0
        if op in ("/", "%"):
            if b == 0:
                self.fail("division by 0", self.here())
            q = abs(a) // abs(b)
            if (a < 0) != (b < 0):
                q = -q
            return _w(q) if op == "/" else _w(a - b * q)
        if op == "+":
            return _w(a + b)
        if op == "-":
            return _w(a - b)
        if op == "*":
            return _w(a * b)
        if op == "**":
            return _w(pow(a, b, _WRAP)) if b >= 0 else 0
        if op == "<<":
            return _w(a << (b & 63))
        if op == ">>":
            return _w(a >> (b & 63))
        if op == "&":
            return _w(a & b)
        if op == "|":
            return _w(a | b)
        if op == "^":
            return _w(a ^ b)
        if op == "==":
            return int(a == b)
        if op == "!=":
            return int(a != b)
        if op == "<":
            return int(a < b)
        if op == ">":
            return int(a > b)
        if op == "<=":
            return int(a <= b)
        if op == ">=":
            return int(a >= b)
        return 0

    def unary(self) -> int:
        k, v, p = self.peek()
        if k == "op" and v in ("!", "~", "-", "+"):
            self.take()
            x = self.unary()
            return {"!": int(not x), "~": _w(~x), "-": _w(-x), "+": x}[v]
        if k == "op" and v in ("++", "--"):
            self.take()
            k2, v2, p2 = self.peek()
            if k2 != "name":
                # bash reads "++5" as two unary plus signs
                x = self.unary()
                return x
            self.take()
            name, sub = v2
            cur = self.value_of(name, sub, p2)
            return self.store(name, sub, _w(cur + (1 if v == "++" else -1)))
        return self.postfix()

    def postfix(self) -> int:
        k, v, p = self.peek()
        if k == "num":
            self.take()
            return self.number(v, p)
        if k == "name":
            self.take()
            name, sub = v
            cur = self.value_of(name, sub, p)
            if self.isop("++", "--"):
                _k, op, _p = self.take()
                self.store(name, sub, _w(cur + (1 if op == "++" else -1)))
            return cur
        if k == "op" and v == "(":
            self.take()
            x = self.comma()
            if not self.isop(")"):
                self.fail("missing `)'", self.here())
            self.take()
            return x
        self.fail("syntax error: operand expected", self.here())
        return 0


def _shell_of(lookup):
    sh = getattr(lookup, "__self__", None)
    if sh is not None and hasattr(sh, "environ") and hasattr(sh, "get_variable"):
        return sh
    return None


def _subkey(sh, sub: str) -> str:
    """An associative array subscript: quotes removed, $name expanded."""
    s = sub.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"":
        s = s[1:-1]
    return re.sub(r"\$\{?([A-Za-z_]\w*)\}?", lambda m: sh.get_variable(m.group(1)) or "", s)


def var_get(sh, name: str, sub):
    from cowrie.shell import hh_shell as HH
    if sub is None:
        return sh.get_variable(name)
    raw = sh.environ.get(name)
    if raw is None:
        raw = HH.dynamic_array(sh, name)
    if raw is None:
        return None
    h = HH.h_decode(raw)
    if h is not None:
        return h.get(_subkey(sh, sub))
    items = HH.arr_items(raw)
    idx = evaluate(sub, sh.get_variable) if sub.strip() else 0
    if idx < 0:
        idx += len(items)
    if 0 <= idx < len(items):
        return items[idx]
    return None


def var_put(sh, name: str, sub, val: str):
    from cowrie.shell import hh_shell as HH
    attrs = ((sh.__dict__.get("hh_bits") or {}).get("attrs") or {})
    o = HH.owner(sh)
    ro = ((o.__dict__.get("hh_bits") or {}).get("attrs") or {}).get(name, ()) or attrs.get(name, ())
    if "r" in ro:
        raise _err(f"{name}: readonly variable")
    if sub is None:
        old = sh.environ.get(name)
        if old is not None and (HH.arr_decode(old) is not None or HH.h_decode(old) is not None):
            sh.environ[name] = HH.split_assign(f"{name}[0]={val}", sh.environ, sh)[1]
        else:
            sh.environ[name] = val
        return
    k, v = HH.split_assign(f"{name}[{sub}]={val}", sh.environ, sh)
    sh.environ[k] = v


def evaluate(expression: str, lookup) -> int:
    """Drop-in for cowrie.shell.arithmetic.evaluate with bash's full operator set. When ``lookup`` is a shell's
    bound get_variable, assignments and ++/-- store into that shell."""
    sh = _shell_of(lookup)
    if sh is not None:
        get = lambda n, s: var_get(sh, n, s)  # noqa: E731
        put = lambda n, s, v: var_put(sh, n, s, v)  # noqa: E731
    else:
        get = lambda n, s: lookup(n)  # noqa: E731
        put = None
    return _Arith(expression, get, put).run()


_A.evaluate = evaluate  # every caller that goes through the module attribute gets the bash 5.2 evaluator


# ====================================================================================== $'...'
_SIMPLE = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v",
           "\\": "\\", "'": "'", '"': '"', "?": "?"}


def ansi_c(token: str) -> str:
    s = token[2:-1]
    out = []
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c != "\\" or i + 1 >= n:
            out.append(c)
            i += 1
            continue
        d = s[i + 1]
        if d in _SIMPLE:
            out.append(_SIMPLE[d])
            i += 2
        elif d in "01234567":
            m = re.match(r"[0-7]{1,3}", s[i + 1:])
            out.append(chr(int(m.group(0), 8) & 0xFF))
            i += 1 + m.end()
        elif d == "x":
            m = re.match(r"[0-9a-fA-F]{1,2}", s[i + 2:])
            if m:
                out.append(chr(int(m.group(0), 16)))
                i += 2 + m.end()
            else:
                out.append("\\x")
                i += 2
        elif d in "uU":
            m = re.match(r"[0-9a-fA-F]{1,%d}" % (4 if d == "u" else 8), s[i + 2:])
            if m:
                try:
                    out.append(chr(int(m.group(0), 16)))
                except ValueError:
                    pass
                i += 2 + m.end()
            else:
                out.append("\\" + d)
                i += 2
        elif d == "c" and i + 2 < n:
            out.append(chr(ord(s[i + 2].upper()) ^ 0x40) if s[i + 2] != "?" else "\x7f")
            i += 3
        else:
            out.append("\\" + d)
            i += 2
    return "".join(out)


# ====================================================================================== nodes
@dataclass
class TimeClause:
    inner: Any = None
    posix: bool = False
    op: str | None = None
    redirections: Any = None


@dataclass
class ArithCmd:
    expr: str = ""
    op: str | None = None
    redirections: Any = None


@dataclass
class ForArith:
    init: str = ""
    cond: str = ""
    step: str = ""
    body: list = field(default_factory=list)
    op: str | None = None
    redirections: Any = None


def _split_semis(text: str):
    parts, depth, cur = [], 0, ""
    for c in text:
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        if c == ";" and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += c
    parts.append(cur)
    return parts


def parse_time(bp, line, cursor, op):
    from cowrie.shell.bashparse import SyntaxError_
    cursor.next()  # "time"
    posix = False
    while bp._word_literal(cursor.peek()) == "-p":
        cursor.next()
        posix = True
    if bp._word_literal(cursor.peek()) == "--":
        cursor.next()
    node = cursor.peek()
    if node is None or bp._is_separator(node):
        return TimeClause(inner=None, posix=posix, op=op)
    if bp._token_type(node) == "PIPE":
        return SyntaxError_(token="|")
    inner = bp._parse_statement(line, cursor, None)
    if isinstance(inner, SyntaxError_):
        return inner
    return TimeClause(inner=inner, posix=posix, op=op)


def parse_for_arith(bp, line, cursor, op):
    from cowrie.shell.bashparse import SyntaxError_
    node = cursor.next()
    text = bp._leaf_value(node)[2:-2]
    parts = _split_semis(text)
    if len(parts) != 3:
        return SyntaxError_(token="((")
    bp._skip_separators(cursor)
    kw = bp._keyword(cursor.peek())
    if kw == "do":
        cursor.next()
        body = bp._parse_list(line, cursor, stop=frozenset({"done"}))
        error = bp._expect(cursor, "done")
        if error is not None:
            return error
    elif kw == "{":
        grp = bp._parse_brace_group(line, cursor, None)
        if isinstance(grp, SyntaxError_):
            return grp
        body = [grp]
    else:
        return bp._unexpected_error(line, cursor)
    if body and isinstance(body[-1], SyntaxError_):
        return body[-1]
    fa = ForArith(init=parts[0], cond=parts[1], step=parts[2], body=body, op=op)
    fa.redirections = bp._collect_redirections(line, cursor)
    return fa


# ====================================================================================== runtime helpers
def _expand_sync(sh, text: str) -> str:
    """$name / ${...} / $(...) in an arithmetic command, expanded like inside double quotes."""
    if "$" not in text and "`" not in text:
        return text
    from twisted.internet.defer import Deferred
    res: list = []
    d = Deferred.fromCoroutine(sh.bashparser._expand_heredoc(text))
    d.addBoth(res.append)
    if not res:
        return text
    r = res[0]
    if hasattr(r, "raiseException"):
        r.raiseException()
    return r


def _arith_now(sh, text: str) -> int:
    return evaluate(_expand_sync(sh, text), sh.get_variable)


def _shell_err(sh, msg: str) -> None:
    sh._write_shell_error(f"{sh.error_prefix()}{msg}\n".encode())


def _with_redirs(sh, node, run) -> None:
    if node.redirections is None:
        run()
        return
    from twisted.internet.defer import Deferred

    def apply(tokens):
        _, ops = sh.parser.parse_redirections(tokens)
        sh._run_with_redirections(ops, run)

    d = Deferred.fromCoroutine(sh.bashparser.evaluate(node.redirections))
    d.addCallback(apply)
    d.addErrback(sh._statement_failed)


def run_arith_cmd(sh, node: ArithCmd) -> None:
    try:
        v = _arith_now(sh, node.expr)
    except AExpErr as e:
        _shell_err(sh, f"((: {e}")
        sh.last_exit_code = 1
    else:
        sh.last_exit_code = 0 if v else 1
    sh._advance()


def run_for_arith(sh, node: ForArith) -> None:
    from cowrie.shell import honeypot as HP
    limit = getattr(HP, "MAX_WHILE_ITERATIONS", 10000)
    try:
        if node.init.strip():
            _arith_now(sh, node.init)
    except AExpErr as e:
        _shell_err(sh, f"((: {e}")
        sh.last_exit_code = 1
        sh._advance()
        return
    state = {"n": 0, "status": 0}

    def slow_from(where, idx, status) -> None:  # round 10: hh_r10's fast loop hands the rest back here
        state["status"] = status
        state["n"] = 1
        if where == "cond":
            test()
        elif where == "step":
            step()
        else:
            sh.cmdpending[0:0] = [*node.body[idx:], sh._loop_body_end(step)]
            sh._advance()

    try:
        from cowrie.shell import hh_r10
        if hh_r10.fast_for_arith(sh, node, slow_from):
            return
    except Exception:
        pass
    sh._loop_depth += 1

    def test() -> None:
        if state["n"]:
            state["status"] = sh.last_exit_code
        try:
            c = _arith_now(sh, node.cond) if node.cond.strip() else 1
        except AExpErr as e:
            _shell_err(sh, f"((: {e}")
            sh.last_exit_code = 1
            sh._end_loop()
            return
        if not c or state["n"] >= limit:
            sh.last_exit_code = state["status"]
            sh._end_loop()
            return
        state["n"] += 1
        sh.cmdpending[0:0] = [*node.body, sh._loop_body_end(step)]
        sh._advance()

    def step() -> None:
        state["status"] = sh.last_exit_code
        try:
            if node.step.strip():
                _arith_now(sh, node.step)
        except AExpErr as e:
            _shell_err(sh, f"((: {e}")
            sh.last_exit_code = 1
            sh._end_loop()
            return
        sh.last_exit_code = state["status"]
        state["n"] = max(state["n"], 1)
        test()

    test()


def _fmt_time(fmt: str, real: float, user: float, sys_: float) -> str:
    out = []
    i = 0
    while i < len(fmt):
        c = fmt[i]
        if c != "%":
            out.append(c)
            i += 1
            continue
        m = re.match(r"%(\d?)(l?)([RUSP%])", fmt[i:])
        if not m:
            out.append(c)
            i += 1
            continue
        i += m.end()
        what = m.group(3)
        if what == "%":
            out.append("%")
            continue
        if what == "P":
            out.append(f"{(user + sys_) * 100 / real:.2f}" if real > 0 else "0.00")
            continue
        val = {"R": real, "U": user, "S": sys_}[what]
        p = int(m.group(1)) if m.group(1) else 3
        p = min(p, 3)
        if m.group(2):
            mins = int(val // 60)
            secs = val - mins * 60
            out.append(f"{mins}m{secs:.{p}f}s")
        else:
            out.append(f"{val:.{p}f}")
    return "".join(out)


def _time_values(elapsed: float, inner, sh=None, c0=None) -> tuple[float, float, float]:
    if inner is None:
        return 0.0, 0.0, 0.0
    if sh is not None and c0 is not None:  # round 10: the session's CPU counters (hh_r10), shared with `times`
        try:
            from cowrie.shell import hh_r10
            return hh_r10.time_values(sh, max(elapsed, random.uniform(0.0008, 0.0035)), c0)
        except Exception:
            pass
    real = max(elapsed, random.uniform(0.0008, 0.0035))
    busy = min(real, random.uniform(0.0004, 0.0021) + min(real, 0.05) * 0.04)
    user = round(busy * random.uniform(0.15, 0.6), 3)
    sys_ = round(max(busy - user, 0.0) + random.choice((0.0, 0.0, 0.001)), 3)
    if user + sys_ > real:
        sys_ = max(0.0, round(real - user, 3))
    return real, user, sys_


def run_time(sh, node: TimeClause) -> None:
    from cowrie.shell.honeypot import _Continuation
    t0 = time.time()
    try:
        from cowrie.shell import hh_r10
        c0 = hh_r10.totals(sh.protocol)
    except Exception:
        c0 = None

    def report() -> None:
        real, user, sys_ = _time_values(time.time() - t0, node.inner, sh, c0)
        tf = sh.environ.get("TIMEFORMAT")
        if node.posix:
            fmt = "real %2R\nuser %2U\nsys %2S"
        elif tf is None:
            fmt = "\nreal\t%3lR\nuser\t%3lU\nsys\t%3lS"
        else:
            fmt = tf
        if fmt:
            text = _fmt_time(fmt, real, user, sys_) + "\n"
            sh._write_shell_error(text.encode())
        sh._advance()

    items = []
    if node.inner is not None:
        node.inner.op = None
        items.append(node.inner)
    else:
        sh.last_exit_code = 0
    sh.cmdpending[0:0] = [*items, _Continuation(report)]
    sh._advance()


# ====================================================================================== set -e
_COND_CONTS = ("<lambda>", "decide", "_invert_status")


def errexit_check(sh) -> bool:
    """Before the next queue item: did the statement just finished fail under set -e? Then the shell exits."""
    p = sh.__dict__.get("_hh9_prev")
    if p is None:
        return False
    sh._hh9_prev = None
    eligible, length = p
    if not eligible or sh.last_exit_code == 0 or len(sh.cmdpending) != length:
        return False
    try:
        from cowrie.shell import hh_shell as HH
        if not HH.setopts(sh).get("errexit"):
            return False
    except Exception:
        return False
    sh._terminate(sh.last_exit_code)
    return True


def _mark(sh, command) -> None:
    from cowrie.shell.honeypot import _Continuation, _strip_bang
    nxt = sh.cmdpending[0] if sh.cmdpending else None
    eligible = True
    if isinstance(nxt, _Continuation):
        if not nxt.is_loop_cont and getattr(nxt.fn, "__name__", "") in _COND_CONTS:
            eligible = False
    elif nxt is not None and getattr(nxt, "op", None) in ("&&", "||"):
        eligible = False
    try:
        if _strip_bang(command) is not None:
            eligible = False
    except Exception:
        pass
    if getattr(command, "hh_bg", False):
        eligible = False
    sh._hh9_prev = (eligible, len(sh.cmdpending))


def on_statement(sh, command) -> bool:
    """runCommand hook for each statement about to run. True = handled here."""
    _mark(sh, command)
    sh._hh9_fdn = 63
    if getattr(command, "hh_bg", False):
        return False
    if isinstance(command, TimeClause):
        _with_redirs(sh, command, lambda: run_time(sh, command))
        return True
    if isinstance(command, ArithCmd) and getattr(sh, "hh_dash", False):  # round 10: dash runs ((..)) as a command
        w = command.expr.split()
        sh._write_shell_error(f"{sh.name}: {sh.current_line}: {w[0] if w else '('}: not found\n".encode())
        sh.last_exit_code = 127
        sh._advance()
        return True
    if isinstance(command, ArithCmd):
        _with_redirs(sh, command, lambda: run_arith_cmd(sh, command))
        return True
    if isinstance(command, ForArith):
        _with_redirs(sh, command, lambda: run_for_arith(sh, command))
        return True
    return False


# ====================================================================================== set -u / expansion errors
def unbound(sh, name: str) -> None:
    try:
        from cowrie.shell import hh_shell as HH
        if not HH.setopts(sh).get("nounset"):
            return
    except Exception:
        return
    if name in ("@", "*"):
        return
    raise _err(f"{'$' + name if name.isdigit() else name}: unbound variable")


def abort_line(sh) -> None:
    """bash drops the rest of the input line after an expansion error (a non-interactive shell exits)."""
    from cowrie.shell.honeypot import _Continuation
    prev = sh._advancing
    sh._advancing = True
    try:
        while sh.cmdpending:
            it = sh.cmdpending.pop(0)
            if not isinstance(it, _Continuation):
                continue
            try:
                if it.on_discard is not None:
                    it.on_discard()
                elif it.is_loop_cont:
                    sh._loop_depth = max(0, sh._loop_depth - 1)
                elif getattr(it.fn, "__name__", "") == "restore":
                    it.fn()
            except Exception:
                pass
    finally:
        sh._advancing = prev
    sh._loop_signal = None
    sh._hh9_prev = None


# ====================================================================================== $(< file)
_READFILE = re.compile(r"^\s*<\s*([^\s;&|<>()]+)\s*$")


_RESERVED = frozenset("if then else elif fi do done while until for in case esac select function time ! { } [[ ]]".split())


def _cmd_words(seg: str):
    """Rough word split of one simple command (quotes kept together); None if it is not a plain one."""
    words, cur, q, i = [], "", None, 0
    while i < len(seg):
        c = seg[i]
        if q:
            cur += c
            if c == q:
                q = None
        elif c in "'\"":
            q = c
            cur += c
        elif c == "\\" and i + 1 < len(seg):
            cur += seg[i:i + 2]
            i += 1
        elif c.isspace():
            if cur:
                words.append(cur)
            cur = ""
        else:
            cur += c
        i += 1
    if q:
        return None
    if cur:
        words.append(cur)
    return words


def paren_token(prefix: str):
    """bash's token for a "(" that follows the words in `prefix` (the simple command so far).

    One word = a function definition head ``name (`` -> None (caller reports what follows);
    two or more words -> "(" itself.  "" when this is not that case.
    """
    seg = re.split(r"[;&|\n]", prefix)[-1]
    words = _cmd_words(seg)
    if not words or words[0] in _RESERVED or prefix.rstrip()[-1:] in "$<>=)":
        return ""
    if re.match(r"^[A-Za-z_][A-Za-z0-9_]*(\[[^]]*\])?\+?=", words[0]) and len(words) == 1:
        return ""
    return None if len(words) == 1 else "("


def dangling_paren(text: str):
    """An unclosed "(" after command words (`echo (`, `ls (x`): bash's error token, or None to keep waiting."""
    t = text.rstrip()
    i = t.rfind("(")
    if i < 0 or ")" in t[i:] or (i > 0 and t[i - 1] in "$<>=(") or t[i + 1:i + 2] == "(":
        return None
    tok = paren_token(t[:i])
    if tok == "":
        return None
    if tok is None:
        m = re.match(r"\s*([^\s)]+)", t[i + 1:])
        return m.group(1) if m else "newline"
    return tok


# ---------------------------------------------------------------- read -t / -a / -n / -d

def read_opts(cmd, optlist) -> bool:
    """Parse the options Cowrie's read ignores; True when read already failed."""
    cmd._hh9_t = cmd._hh9_a = cmd._hh9_n = cmd._hh9_d = None
    cmd._hh9_done = cmd._hh9_noassign = False
    pre = cmd.shell.error_prefix()
    for opt, arg in optlist:
        if opt == "-t":
            try:
                t = float(arg)
                if t < 0 or not re.fullmatch(r"\d*\.?\d*", arg) or arg in ("", "."):
                    raise ValueError
            except ValueError:
                cmd.errorWrite(f"{pre}read: {arg}: invalid timeout specification\n")
                cmd.fail(1)
                return True
            cmd._hh9_t = t
        elif opt == "-a":
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", arg):
                cmd.errorWrite(f"{pre}read: `{arg}': not a valid identifier\n")
                cmd.fail(1)
                return True
            cmd._hh9_a = arg
        elif opt in ("-n", "-N"):
            if not arg.isdigit():
                cmd.errorWrite(f"{pre}read: {arg}: invalid number\n")
                cmd.fail(1)
                return True
            cmd._hh9_n = int(arg)
        elif opt == "-d":
            cmd._hh9_d = arg[:1] or "\0"
    return False


def read_live(cmd) -> None:
    """Waiting for a typed line: -t makes it give up with status 142."""
    t = cmd._hh9_t
    if t is None:
        return
    from twisted.internet import reactor

    if t == 0:  # nothing typed ahead
        cmd._hh9_done = True
        cmd.exit(1)
        return

    def expire():
        if not cmd._hh9_done:
            cmd._hh9_done = True
            cmd.exit(142)

    reactor.callLater(max(t, 0.0), expire)


def read_take(cmd, data: bytes):
    """Buffered input: one record, honouring -t 0, -d DELIM and -n N."""
    if cmd._hh9_t == 0:
        cmd._hh9_noassign = True
        return [], bool(data), data
    if cmd._hh9_d is None and cmd._hh9_n is None:
        return cmd.take_line(data)
    from cowrie.commands.read import unescape
    delim = (cmd._hh9_d or "\n").encode()
    end = data.find(delim)
    seg, rest, complete = (data, b"", False) if end == -1 else (data[:end], data[end + 1:], True)
    if cmd._hh9_n is not None:
        text = seg.decode("utf-8", errors="replace")
        if len(text) >= cmd._hh9_n:
            head = text[:cmd._hh9_n].encode()
            rest = data[len(head):]
            seg, complete = head, True
    part, _ = unescape(seg.decode("utf-8", errors="replace"), cmd.raw)
    return part, complete, rest


def read_finish(cmd) -> bool:
    """True when the assignment was handled here (-a, -t 0)."""
    cmd._hh9_done = True
    if cmd._hh9_noassign:
        return True
    if cmd._hh9_a is None:
        return False
    from cowrie.commands.read import DEFAULT_IFS, split_fields
    from cowrie.shell import hh_shell as _HH
    ifs = cmd.environ.get("IFS", DEFAULT_IFS)
    n = len(cmd.chars) + 1
    fields = split_fields(cmd.chars, n, ifs) if cmd.chars else []
    while fields and fields[-1] == "":
        fields.pop()
    cmd.environ[cmd._hh9_a] = _HH.arr_encode(fields)
    return True


def cmdsub_source(source: str) -> str:
    m = _READFILE.match(source)
    if m:
        return f"__hh_readfile {m.group(1)}"
    return source


# ====================================================================================== process substitution
def _reg(fs) -> dict:
    d = fs.__dict__.get("_hh9_ps")
    if d is None:
        d = fs.__dict__["_hh9_ps"] = {}
    return d


_FDP = re.compile(r"^/(?:dev/fd|proc/self/fd|proc/thread-self/fd|proc/\d+/fd)/(\d+)$")


def _key(path) -> str | None:
    if not isinstance(path, str):
        return None
    try:
        p = posixpath.normpath(path)
    except Exception:
        return None
    m = _FDP.match(p)
    return f"/dev/fd/{m.group(1)}" if m else None


def _base_fs(fs):
    return getattr(fs, "_fs", fs)


def sink_buf(fs, path):
    e = _reg(_base_fs(fs)).get(_key(path) or "")
    if e is not None and e[0] is None:
        return e[1]
    return None


def clear(shell) -> None:
    try:
        fs = shell.protocol.fs
        _reg(fs).clear()
    except Exception:
        pass


def _install_fs_hooks() -> None:
    from cowrie.shell import fs as F
    H = F.HoneyPotFilesystem
    if getattr(H, "_hh9_ps_hooked", False):
        return
    og_get, og_contents = H.getfile, H.file_contents

    def _node(path, e):
        data = e[0] if e[0] is not None else b""
        return [posixpath.basename(path), F.T_FILE, 0, 0, len(data), stat.S_IFREG | 0o666, e[2], bytes(data),
                None, None]

    def getfile(self, path, follow_symlinks=True):
        reg = self.__dict__.get("_hh9_ps")
        if reg:
            k = _key(path)
            if k in reg:
                return _node(k, reg[k])
        return og_get(self, path, follow_symlinks)

    def file_contents(self, target):
        reg = self.__dict__.get("_hh9_ps")
        if reg:
            k = _key(target)
            if k in reg:
                e = reg[k]
                return bytes(e[0]) if e[0] is not None else b""
        return og_contents(self, target)

    H.getfile = getfile
    H.file_contents = file_contents
    H._hh9_ps_hooked = True


async def procsub(bp, line, atom) -> str:
    from cowrie.shell import pipe as P
    from cowrie.shell.honeypot import _Continuation
    sh = bp.context
    kind = str(atom.children[0])[0]
    src = bp._group_source(line, atom)
    n = sh.__dict__.get("_hh9_fdn", 63)
    sh._hh9_fdn = n - 1
    path = f"/dev/fd/{n}"
    _install_fs_hooks()
    fs = sh.protocol.fs
    reg = _reg(fs)
    if len(reg) > 64:
        reg.clear()
    statements = sh._resolve_eof(sh.bashparser.parse(src), src, 1)
    if kind == "<":
        saved = sh.last_exit_code
        fds, buf = sh._capture_fds()
        await sh.run_child(statements, fds=fds, capture_buf=buf)
        sh.last_exit_code = saved
        reg[path] = (bytes(buf), None, time.time())
        return path
    buf = bytearray()
    reg[path] = (None, buf, time.time())
    sh.fds[n] = (P.FD_CAPTURE, buf)

    def run_sink() -> None:
        sh.fds.pop(n, None)
        saved = sh.last_exit_code
        d = sh.run_child(statements, fds=dict(sh.fds), capture_buf=sh._capture, stdin=bytes(buf))

        def fin(_child):
            sh.last_exit_code = saved
            sh._advance()

        d.addCallback(fin)

    sh.cmdpending.insert(0, _Continuation(run_sink))
    return path
