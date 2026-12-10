# lab realism patch 2026-12-10 (round 8): a tiny SAFE Perl 5.36 evaluator for perl one-liners.
# Source is tokenised and parsed here into tuples and walked by this interpreter: nothing is ever handed to a real
# perl or to the host Python's eval. Side effects (output, files, sockets, child commands) go through `host`
# (pyperl.Host), i.e. the honeypot's fake filesystem/shell. Unsupported syntax gives a realistic perl syntax error.
from __future__ import annotations

commands: dict = {}  # helper module: no commands of its own (listed in command_modules for loading)

import math
import random
import re
import time

PERL_V = ("\nThis is perl 5, version 36, subversion 0 (v5.36.0) built for x86_64-linux-gnu-thread-multi\n"
          "(with 60 registered patches, see perl -V for more detail)\n\n"
          "Copyright 1987-2022, Larry Wall\n\n"
          "Perl may be copied only under the terms of either the Artistic License or the\n"
          "GNU General Public License, which may be found in the Perl 5 source kit.\n\n"
          "Complete documentation for Perl, including FAQ lists, should be found on\n"
          "this system using \"man perl\" or \"perldoc perl\".  If you have access to the\n"
          "Internet, point your browser at https://www.perl.org/, the Perl Home Page.\n\n")
INC = ("/etc/perl /usr/local/lib/x86_64-linux-gnu/perl/5.36.0 /usr/local/share/perl/5.36.0 "
       "/usr/lib/x86_64-linux-gnu/perl5/5.36 /usr/share/perl5 /usr/lib/x86_64-linux-gnu/perl-base "
       "/usr/lib/x86_64-linux-gnu/perl/5.36 /usr/share/perl/5.36 /usr/local/lib/site_perl")
MAX_STEPS = 1_000_000
MAX_STR = 20_000_000
ERRSTR = {2: "No such file or directory", 13: "Permission denied", 21: "Is a directory", 20: "Not a directory",
          17: "File exists", 110: "Connection timed out", 111: "Connection refused", 1: "Operation not permitted",
          3: "No such process", 28: "No space left on device", 39: "Directory not empty", 9: "Bad file descriptor",
          113: "No route to host", 22: "Invalid argument"}


class PerlSyntax(Exception):
    def __init__(self, near, line):
        super().__init__(near)
        self.near, self.line = near, line


class PerlDie(Exception):
    def __init__(self, msg, code=255):
        super().__init__(msg)
        self.msg, self.code = msg, code


class PerlExit(Exception):
    def __init__(self, code):
        super().__init__()
        self.code = code


class PerlExec(Exception):
    def __init__(self, argv):
        super().__init__()
        self.argv = argv


class Abort(BaseException):
    """The session is gone: unwind silently."""


class _Next(Exception):
    pass


class _Last(Exception):
    pass


class _Ret(Exception):
    def __init__(self, v):
        super().__init__()
        self.v = v


# =============================================================================================== lexer
KEYWORDS = {"if", "unless", "elsif", "else", "while", "until", "for", "foreach", "my", "our", "local", "sub", "use",
            "no", "return", "last", "next", "do", "eval", "and", "or", "not", "xor", "eq", "ne", "lt", "gt", "le",
            "ge", "cmp", "x", "BEGIN", "END", "package", "require", "qw", "q", "qq", "qx", "m", "s", "tr", "y"}
NAMED_UNARY = {"length", "uc", "lc", "ucfirst", "lcfirst", "chr", "ord", "abs", "int", "sqrt", "hex", "oct", "defined",
               "undef", "scalar", "chomp", "chop", "exists", "delete", "keys", "values", "shift", "pop", "rand",
               "srand", "exit", "sleep", "chdir", "rmdir", "readlink", "lc", "quotemeta", "log", "exp", "sin", "cos",
               "localtime", "gmtime", "caller", "getpwnam", "getpwuid", "getgrgid", "close", "fileno", "umask",
               "alarm", "each", "ref", "lock", "uc", "fc", "chroot", "readline", "getprotobyname", "inet_aton",
               "inet_ntoa", "gethostbyname", "require"}
NO_ARG = {"time", "wait", "fork", "getppid", "times", "wantarray", "getlogin", "break"}
PAIRS = {"(": ")", "[": "]", "{": "}", "<": ">"}


class Tok:
    __slots__ = ("k", "v", "pos", "line", "sp")

    def __init__(self, k, v, pos, line, sp=False):
        self.k, self.v, self.pos, self.line, self.sp = k, v, pos, line, sp

    def __repr__(self):
        return f"{self.k}:{self.v!r}"


class Lexer:
    OPS = sorted(["<=>", "**=", "||=", "&&=", "//=", "...", "->", "++", "--", "**", "=~", "!~", "==", "!=", "<=", ">=",
                  "&&", "||", "//", "..", "::", "+=", "-=", "*=", "/=", ".=", "%=", "x=", "|=", "&=", "^=", "<<", ">>",
                  "=>", "+", "-", "*", "/", "%", ".", "=", "<", ">", "!", "~", "\\", "?", ":", ",", ";", "(", ")",
                  "[", "]", "{", "}", "&", "|", "^", "@", "$"], key=len, reverse=True)

    def __init__(self, src, line0=1):
        self.s = src
        self.i = 0
        self.line = line0
        self.toks = []
        self.prev_operand = False

    def err(self, i=None):
        i = self.i if i is None else i
        rest = self.s[i:].split("\n")[0]
        raise PerlSyntax(rest[:40] if rest else self.s[max(0, i - 20):i], self.line)

    def delim(self, i, open_):
        """Read a quote-like body from i (just after the opening delimiter); return (body, new_i)."""
        close = PAIRS.get(open_, open_)
        depth = 1
        out = []
        while i < len(self.s):
            c = self.s[i]
            if c == "\\" and i + 1 < len(self.s):
                out.append(c + self.s[i + 1])
                i += 2
                continue
            if c == "\n":
                self.line += 1
            if open_ in PAIRS and c == open_:
                depth += 1
            elif c == close:
                depth -= 1
                if depth == 0:
                    return "".join(out), i + 1
            out.append(c)
            i += 1
        raise PerlSyntax("", self.line) if False else PerlDie(
            f"Can't find string terminator \"{close}\" anywhere before EOF at -e line {self.line}.\n")

    def run(self):
        s = self.s
        while True:
            sp = False
            while self.i < len(s):
                c = s[self.i]
                if c == "\n":
                    self.line += 1
                    self.i += 1
                    sp = True
                elif c in " \t\r\f":
                    self.i += 1
                    sp = True
                elif c == "#":
                    while self.i < len(s) and s[self.i] != "\n":
                        self.i += 1
                else:
                    break
            if self.i >= len(s):
                self.toks.append(Tok("eof", None, self.i, self.line))
                return self.toks
            st = self.i
            c = s[st]
            ln = self.line
            if s.startswith("__END__", st) or s.startswith("__DATA__", st):
                self.toks.append(Tok("eof", None, st, ln))
                return self.toks
            if c.isdigit() or (c == "." and st + 1 < len(s) and s[st + 1].isdigit() and not self.prev_operand):
                m = re.compile(r"0[xX][0-9a-fA-F_]+|0[bB][01_]+|\d[\d_]*(\.(?!\.)[\d_]*)?([eE][+-]?\d+)?|\.\d+([eE][+-]?\d+)?").match(s, st)
                t = m.group(0).replace("_", "")
                if t[:2].lower() == "0x":
                    v = int(t, 16)
                elif t[:2].lower() == "0b":
                    v = int(t, 2)
                elif re.fullmatch(r"0\d+", t):
                    v = int(t, 8)
                elif any(ch in t for ch in ".eE"):
                    v = float(t)
                else:
                    v = int(t)
                self.add("num", v, st, ln, sp)
                self.i = m.end()
                continue
            if c in "$@%&" and (c != "%" or not self.prev_operand) and (c != "&" or not self.prev_operand):
                m = re.compile(r"[$@%&](\^\w|::|[A-Za-z_][\w]*(?:::\w+)*|\d+|[!@/\\,;.0_&`'+|\]\[<>(){}?$~]|#\w+|#\{|#\$)").match(s, st)
                if c == "$" and s.startswith("$#", st):
                    m2 = re.compile(r"\$#(\{|\$?\w+)").match(s, st)
                    if m2:
                        self.add("var", "$#" + m2.group(1).lstrip("$") if m2.group(1) != "{" else "$#{", st, ln, sp)
                        self.i = m2.end()
                        continue
                if m and m.group(1) in ("{",) and c == "$":
                    # ${name} or ${ expr }
                    m3 = re.compile(r"\$\{\s*(\^?\w+)\s*\}").match(s, st)
                    if m3:
                        self.add("var", "$" + m3.group(1), st, ln, sp)
                        self.i = m3.end()
                        continue
                if m and c == "$" and m.group(1) == "$":
                    # $$ (pid) or $$name (deref)
                    if st + 2 < len(s) and (s[st + 2].isalpha() or s[st + 2] == "_" or s[st + 2] == "{"):
                        self.add("op", "$", st, ln, sp)
                        self.i = st + 1
                        continue
                    self.add("var", "$$", st, ln, sp)
                    self.i = st + 2
                    continue
                if m and m.group(1) not in ("{", "}", "[", "]") or (m and c == "$" and m.group(1) in ("<", ">", "(", ")", "[", "]") and False):
                    name = m.group(1)
                    if c in "@%" and name in ("$",):
                        self.add("op", c, st, ln, sp)
                        self.i = st + 1
                        continue
                    self.add("var", c + name, st, ln, sp)
                    self.i = m.end()
                    continue
                self.add("op", c, st, ln, sp)
                self.i = st + 1
                continue
            if c.isalpha() or c == "_":
                m = re.compile(r"[A-Za-z_]\w*(?:::\w+)*(?:::)?").match(s, st)
                w = m.group(0)
                self.i = m.end()
                nxt = s[self.i:self.i + 1]
                after = s[self.i:].lstrip(" \t")
                fat = after.startswith("=>")
                if not fat and w in ("q", "qq", "qw", "qx", "m", "s", "tr", "y") and after and not after[0].isalnum() and \
                        after[0] not in " ,;=)" and not (w in ("s", "y", "m", "q") and after[0] == "="):
                    j = self.i + (len(s[self.i:]) - len(after))
                    d = s[j]
                    body, j = self.delim(j + 1, d)
                    if w in ("s", "tr", "y"):
                        if d in PAIRS:
                            while j < len(s) and s[j] in " \t\n":
                                j += 1
                            d2 = s[j]
                            body2, j = self.delim(j + 1, d2)
                        else:
                            body2, j = self.delim(j, d)
                        fm = re.compile(r"[a-z]*").match(s, j)
                        self.add("subst" if w == "s" else "trans", (body, body2, fm.group(0)), st, ln, sp)
                        self.i = fm.end()
                        continue
                    if w == "m":
                        fm = re.compile(r"[a-z]*").match(s, j)
                        self.add("match", (body, fm.group(0), d), st, ln, sp)
                        self.i = fm.end()
                        continue
                    kind = {"q": "sq", "qq": "dq", "qw": "qw", "qx": "bt"}[w]
                    self.add(kind, body, st, ln, sp)
                    self.i = j
                    continue
                if w in ("x",) and self.prev_operand and not fat:
                    if nxt == "=":
                        self.add("op", "x=", st, ln, sp)
                        self.i += 1
                    else:
                        self.add("op", "x", st, ln, sp)
                    continue
                if w in ("lt", "gt", "le", "ge", "eq", "ne", "cmp", "and", "or", "not", "xor") and not fat:
                    self.add("op", w, st, ln, sp)
                    continue
                self.add("word", w, st, ln, sp, fat=fat)
                continue
            if c == "'":
                body, self.i = self.delim(st + 1, "'")
                self.add("sq", body, st, ln, sp)
                continue
            if c == '"':
                body, self.i = self.delim(st + 1, '"')
                self.add("dq", body, st, ln, sp)
                continue
            if c == "`":
                body, self.i = self.delim(st + 1, "`")
                self.add("bt", body, st, ln, sp)
                continue
            if c == "/" and not self.prev_operand:
                body, j = self.delim(st + 1, "/")
                fm = re.compile(r"[a-z]*").match(s, j)
                self.add("match", (body, fm.group(0), "/"), st, ln, sp)
                self.i = fm.end()
                continue
            if c == "<" and not self.prev_operand:
                m = re.compile(r"<(\$?\w*)>").match(s, st)
                if m:
                    self.add("readline", m.group(1), st, ln, sp)
                    self.i = m.end()
                    continue
            if c == "-" and not self.prev_operand:
                m = re.compile(r"-([edfrwxszl])\s+(?=[$'\"\w/])").match(s, st)
                if m:
                    self.add("ftest", m.group(1), st, ln, sp)
                    self.i = m.end()
                    continue
            for op in self.OPS:
                if s.startswith(op, st):
                    self.add("op", op, st, ln, sp)
                    self.i = st + len(op)
                    break
            else:
                self.err(st)

    def add(self, k, v, pos, line, sp, fat=False):
        t = Tok(k, v, pos, line, sp)
        if fat:
            t.k = "sq"
        self.toks.append(t)
        self.prev_operand = k in ("num", "var", "sq", "dq", "qw", "bt", "readline", "match", "subst", "trans") or \
            (k == "word" and not fat and v not in KEYWORDS and v not in NAMED_UNARY and v not in BUILTIN_LISTOPS
             and v not in ("print", "say", "return", "printf")) or \
            (k == "op" and v in (")", "]", "}")) or fat


# =============================================================================================== parser
class Parser:
    def __init__(self, src, fname="-e"):
        self.src = src
        self.fname = fname
        self.toks = Lexer(src).run()
        self.p = 0

    @property
    def t(self):
        return self.toks[self.p]

    def peek(self, n=1):
        return self.toks[min(self.p + n, len(self.toks) - 1)]

    def err(self, t=None):
        t = t or self.t
        if t.k == "eof":
            raise PerlSyntax("", t.line)
        prev = self.toks[self.p - 1] if self.p else t
        st = prev.pos if prev is not t and self.p else t.pos
        near = self.src[st:].split("\n")[0]
        raise PerlSyntax(near, t.line)

    def is_op(self, v, t=None):
        t = t or self.t
        return t.k == "op" and t.v == v

    def is_word(self, v):
        return self.t.k == "word" and self.t.v == v

    def eat(self, v):
        if not self.is_op(v):
            self.err()
        self.p += 1

    def program(self):
        out = []
        while self.t.k != "eof":
            s = self.statement()
            if s is not None:
                out.append(s)
        return ("block", out)

    def block(self):
        self.eat("{")
        out = []
        while not self.is_op("}"):
            if self.t.k == "eof":
                raise PerlDie(f"Missing right curly or square bracket at {self.fname} line {self.t.line}, at end of line\n"
                              f"syntax error at {self.fname} line {self.t.line}, at EOF\n")
            s = self.statement()
            if s is not None:
                out.append(s)
        self.eat("}")
        return ("block", out)

    def statement(self):
        t = self.t
        line = t.line
        if self.is_op(";"):
            self.p += 1
            return None
        if self.is_op("{"):
            return ("bare", self.block())
        if t.k == "word":
            w = t.v
            if w in ("if", "unless"):
                self.p += 1
                self.eat("(")
                c = self.expr()
                self.eat(")")
                b = self.block()
                branches = [(c if w == "if" else ("not", c), b)]
                other = None
                while self.is_word("elsif"):
                    self.p += 1
                    self.eat("(")
                    c2 = self.expr()
                    self.eat(")")
                    branches.append((c2, self.block()))
                if self.is_word("else"):
                    self.p += 1
                    other = self.block()
                return ("if", branches, other, line)
            if w in ("while", "until"):
                self.p += 1
                self.eat("(")
                c = self.expr() if not self.is_op(")") else ("num", 1)
                self.eat(")")
                b = self.block()
                return ("while", c if w == "while" else ("not", c), b, line)
            if w in ("for", "foreach"):
                self.p += 1
                var = None
                if self.is_word("my") or self.is_word("our"):
                    self.p += 1
                if self.t.k == "var" and self.t.v.startswith("$"):
                    var = self.t.v
                    self.p += 1
                self.eat("(")
                if var is None:
                    # C-style?
                    init = None if self.is_op(";") else self.expr()
                    if self.is_op(";"):
                        self.p += 1
                        cond = None if self.is_op(";") else self.expr()
                        self.eat(";")
                        step = None if self.is_op(")") else self.expr()
                        self.eat(")")
                        b = self.block()
                        return ("cfor", init, cond, step, b, line)
                    self.eat(")")
                    return ("foreach", "$_", init, self.block(), line)
                lst = self.expr() if not self.is_op(")") else ("list", [])
                self.eat(")")
                return ("foreach", var, lst, self.block(), line)
            if w == "sub" and self.peek().k == "word":
                name = self.peek().v
                self.p += 2
                return ("subdef", name, self.block())
            if w in ("use", "no"):
                self.p += 1
                if self.t.k == "num":
                    v = self.t.v
                    self.p += 1
                    self.skip_to_semi()
                    return ("usever", v, line)
                if self.t.k != "word":
                    self.err()
                mod = self.t.v
                self.p += 1
                args = None
                if not self.is_op(";") and self.t.k != "eof":
                    args = self.expr()
                if self.is_op(";"):
                    self.p += 1
                return ("use", mod, w, args, line)
            if w in ("BEGIN", "END") and self.is_op("{", self.peek()):
                self.p += 1
                return ("bare", self.block())
            if w == "package":
                self.p += 1
                self.skip_to_semi()
                return None
        e = self.expr()
        # statement modifiers
        if self.t.k == "word" and self.t.v in ("if", "unless", "while", "until", "for", "foreach"):
            m = self.t.v
            self.p += 1
            c = self.expr()
            if m == "if":
                e = ("if", [(c, ("block", [e]))], None, line)
            elif m == "unless":
                e = ("if", [(("not", c), ("block", [e]))], None, line)
            elif m == "while":
                e = ("while", c, ("block", [e]), line)
            elif m == "until":
                e = ("while", ("not", c), ("block", [e]), line)
            else:
                e = ("foreach", "$_", c, ("block", [e]), line)
        if self.is_op(";"):
            self.p += 1
        elif not self.is_op("}") and self.t.k != "eof":
            self.err()
        return ("stmt", e, line)

    def skip_to_semi(self):
        while not self.is_op(";") and self.t.k != "eof":
            self.p += 1
        if self.is_op(";"):
            self.p += 1

    # precedence climbing ---------------------------------------------------------------------------
    def expr(self):
        return self.lowor()

    def lowor(self):
        l = self.lowand()
        while self.t.k == "op" and self.t.v in ("or", "xor"):
            op = self.t.v
            self.p += 1
            l = (op, l, self.lowand())
        return l

    def lowand(self):
        l = self.lownot()
        while self.is_op("and"):
            self.p += 1
            l = ("and", l, self.lownot())
        return l

    def lownot(self):
        if self.is_op("not"):
            self.p += 1
            return ("not", self.lownot())
        return self.comma()

    def comma(self):
        first = self.assign()
        if not (self.is_op(",") or self.is_op("=>")):
            return first
        items = [first]
        while self.is_op(",") or self.is_op("=>"):
            self.p += 1
            if self.ends_list():
                break
            items.append(self.assign())
        return ("list", items)

    def ends_list(self):
        t = self.t
        return t.k == "eof" or (t.k == "op" and t.v in (")", "]", "}", ";", ":")) or \
            (t.k == "word" and t.v in ("if", "unless", "while", "until", "for", "foreach", "or", "and"))

    def assign(self):
        l = self.ternary()
        if self.t.k == "op" and self.t.v in ("=", "+=", "-=", "*=", "/=", ".=", "%=", "**=", "x=", "||=", "&&=", "//=", "|=", "&=", "^="):
            op = self.t.v
            self.p += 1
            r = self.assign()
            return ("assign", op, l, r)
        return l

    def ternary(self):
        c = self.range_()
        if self.is_op("?"):
            self.p += 1
            a = self.assign()
            self.eat(":")
            b = self.assign()
            return ("?:", c, a, b)
        return c

    def range_(self):
        l = self.oror()
        if self.is_op(".."):
            self.p += 1
            return ("range", l, self.oror())
        return l

    def oror(self):
        l = self.andand()
        while self.t.k == "op" and self.t.v in ("||", "//"):
            op = self.t.v
            self.p += 1
            l = ("or" if op == "||" else "dor", l, self.andand())
        return l

    def andand(self):
        l = self.bitor()
        while self.is_op("&&"):
            self.p += 1
            l = ("and", l, self.bitor())
        return l

    def bitor(self):
        l = self.bitand()
        while self.t.k == "op" and self.t.v in ("|", "^"):
            op = self.t.v
            self.p += 1
            l = ("bin", op, l, self.bitand())
        return l

    def bitand(self):
        l = self.equality()
        while self.is_op("&"):
            self.p += 1
            l = ("bin", "&", l, self.equality())
        return l

    def equality(self):
        l = self.relational()
        while self.t.k == "op" and self.t.v in ("==", "!=", "<=>", "eq", "ne", "cmp"):
            op = self.t.v
            self.p += 1
            l = ("bin", op, l, self.relational())
        return l

    def relational(self):
        l = self.uni()
        while self.t.k == "op" and self.t.v in ("<", ">", "<=", ">=", "lt", "gt", "le", "ge"):
            op = self.t.v
            self.p += 1
            l = ("bin", op, l, self.uni())
        return l

    def uni(self):
        return self.shift()

    def shift(self):
        l = self.additive()
        while self.t.k == "op" and self.t.v in ("<<", ">>"):
            op = self.t.v
            self.p += 1
            l = ("bin", op, l, self.additive())
        return l

    def additive(self):
        l = self.mult()
        while self.t.k == "op" and self.t.v in ("+", "-", "."):
            op = self.t.v
            self.p += 1
            l = ("bin", op, l, self.mult())
        return l

    def mult(self):
        l = self.bind()
        while self.t.k == "op" and self.t.v in ("*", "/", "%", "x"):
            op = self.t.v
            self.p += 1
            l = ("bin", op, l, self.bind())
        return l

    def bind(self):
        l = self.unary()
        while self.t.k == "op" and self.t.v in ("=~", "!~"):
            op = self.t.v
            self.p += 1
            r = self.unary()
            l = ("bind", op, l, r)
        return l

    def unary(self):
        t = self.t
        if t.k == "op" and t.v in ("!", "-", "+", "~", "\\"):
            self.p += 1
            v = self.unary()
            return {"!": ("not", v), "-": ("neg", v), "+": v, "~": ("bnot", v), "\\": ("ref", v)}[t.v]
        if t.k == "op" and t.v in ("++", "--"):
            self.p += 1
            return ("preinc", t.v, self.unary())
        if t.k == "ftest":
            self.p += 1
            return ("ftest", t.v, self.unary())
        return self.power()

    def power(self):
        l = self.postfix()
        if self.is_op("**"):
            self.p += 1
            return ("bin", "**", l, self.unary())
        return l

    def postfix(self):
        e = self.term()
        while True:
            if self.t.k == "op" and self.t.v in ("++", "--"):
                e = ("postinc", self.t.v, e)
                self.p += 1
            elif self.is_op("->"):
                self.p += 1
                if self.t.k == "word":
                    m = self.t.v
                    self.p += 1
                    args = self.call_args() if self.is_op("(") else ("list", [])
                    e = ("method", e, m, args, self.t.line)
                elif self.is_op("["):
                    self.p += 1
                    i = self.expr()
                    self.eat("]")
                    e = ("aelem_ref", e, i)
                elif self.is_op("{"):
                    self.p += 1
                    k = self.hkey()
                    self.eat("}")
                    e = ("helem_ref", e, k)
                else:
                    self.err()
            else:
                return e

    def call_args(self):
        self.eat("(")
        if self.is_op(")"):
            self.p += 1
            return ("list", [])
        a = self.expr()
        self.eat(")")
        return a if a[0] == "list" else ("list", [a])

    def hkey(self):
        if self.t.k == "word" and self.is_op("}", self.peek()):
            v = self.t.v
            self.p += 1
            return ("str", v)
        if self.is_op("-") and self.peek().k == "word" and self.is_op("}", self.peek(2)):
            v = "-" + self.peek().v
            self.p += 2
            return ("str", v)
        return self.expr()

    def term(self):
        t = self.t
        k = t.k
        if k == "num":
            self.p += 1
            return ("num", t.v)
        if k == "sq":
            self.p += 1
            return ("str", re.sub(r"\\([\\'])", r"\1", t.v))
        if k == "dq":
            self.p += 1
            return self.interp(t.v, t.line)
        if k == "qw":
            self.p += 1
            return ("list", [("str", w) for w in t.v.split()])
        if k == "bt":
            self.p += 1
            return ("backtick", self.interp(t.v, t.line), t.line)
        if k == "readline":
            self.p += 1
            return ("readline", t.v)
        if k == "match":
            self.p += 1
            return ("match", ("var", "$_"), self.interp(t.v[0], t.line, regex=True), t.v[1])
        if k == "subst":
            self.p += 1
            return ("subst", ("var", "$_"), self.interp(t.v[0], t.line, regex=True), t.v[1], t.v[2], t.line)
        if k == "trans":
            self.p += 1
            return ("trans", ("var", "$_"), t.v[0], t.v[1], t.v[2])
        if k == "var":
            self.p += 1
            name = t.v
            if name[0] == "$" and not name.startswith("$#"):
                if self.is_op("[") and not t.sp is None:
                    self.p += 1
                    i = self.expr()
                    self.eat("]")
                    return ("aelem", "@" + name[1:], i)
                if self.is_op("{"):
                    self.p += 1
                    kk = self.hkey()
                    self.eat("}")
                    return ("helem", "%" + name[1:], kk)
            if name[0] == "@" and self.is_op("["):
                self.p += 1
                i = self.expr()
                self.eat("]")
                return ("aslice", name, i)
            if name[0] == "&":
                args = self.call_args() if self.is_op("(") else ("list", [])
                return ("call", name[1:], args, t.line)
            return ("var", name)
        if k == "op":
            if t.v == "(":
                self.p += 1
                if self.is_op(")"):
                    self.p += 1
                    e = ("list", [])
                else:
                    e = self.expr()
                    self.eat(")")
                    if e[0] != "list":
                        e = ("list", [e])
                if self.is_op("["):
                    self.p += 1
                    i = self.expr()
                    self.eat("]")
                    return ("lslice", e, i)
                return e
            if t.v == "[":
                self.p += 1
                if self.is_op("]"):
                    self.p += 1
                    return ("aref", ("list", []))
                e = self.expr()
                self.eat("]")
                return ("aref", e)
            if t.v == "{":
                self.p += 1
                if self.is_op("}"):
                    self.p += 1
                    return ("href", ("list", []))
                e = self.expr()
                self.eat("}")
                return ("href", e)
            if t.v == "$":
                # $$ref / ${...}
                self.p += 1
                inner = self.term()
                return ("deref", "$", inner)
            if t.v in ("@", "%"):
                self.p += 1
                if self.is_op("{"):
                    self.p += 1
                    inner = self.expr()
                    self.eat("}")
                else:
                    inner = self.term()
                return ("deref", t.v, inner)
            if t.v == "<":
                self.err()
            self.err()
        if k == "word":
            return self.word()
        self.err()

    def word(self):
        t = self.t
        w = t.v
        line = t.line
        self.p += 1
        if w in ("my", "our", "local"):
            if self.is_op("("):
                self.p += 1
                vs = []
                while not self.is_op(")"):
                    if self.t.k != "var":
                        self.err()
                    vs.append(("var", self.t.v))
                    self.p += 1
                    if self.is_op(","):
                        self.p += 1
                self.p += 1
                return ("my", ("list", vs), w)
            if self.t.k != "var":
                if w == "local":
                    return ("my", self.term(), w)
                self.err()
            v = self.t.v
            self.p += 1
            if w == "local" and (self.is_op("{") or self.is_op("[")):
                self.p -= 1
                return ("my", self.term(), w)
            return ("my", ("var", v), w)
        if w == "sub" and self.is_op("{"):
            return ("anonsub", self.block())
        if w == "do":
            if self.is_op("{"):
                return ("doblock", self.block())
            a = self.unary()
            return ("call", "do", ("list", [a]), line)
        if w == "eval":
            if self.is_op("{"):
                return ("evalblock", self.block())
            a = self.unary() if not self.ends_list() else ("var", "$_")
            return ("evalstr", a, line)
        if w in ("return",):
            a = None if self.ends_list() else self.expr()
            return ("return", a)
        if w in ("last", "next", "redo"):
            if self.t.k == "word" and self.t.v.isupper():
                self.p += 1
            return (w,)
        if w == "__FILE__":
            return ("str", self.fname)
        if w == "__LINE__":
            return ("num", line)
        if w == "__PACKAGE__":
            return ("str", "main")
        if w in ("STDIN", "STDOUT", "STDERR") or (w.isupper() and not self.is_op("(") and w not in ("BEGIN", "END")):
            if self.is_op("->"):
                return ("fh", w)
            return ("fh", w) if not self.is_op("=>") else ("str", w)
        if w == "new" and self.t.k == "word":
            cls = self.t.v
            self.p += 1
            args = self.call_args() if self.is_op("(") else (("list", []) if self.ends_list() else self.list_args())
            return ("method", ("str", cls), "new", args, line)
        if "::" in w and self.is_op("->"):
            return ("str", w)
        if self.is_op("=>"):
            return ("str", w)
        if w in ("print", "say", "printf"):
            fh = None
            if self.is_op("("):
                save = self.p
                self.p += 1
                if self.t.k == "word" and self.t.v in ("STDERR", "STDOUT") or (self.is_op("{")):
                    pass
                self.p = save
            paren = self.is_op("(")
            if paren:
                self.p += 1
            if self.t.k == "word" and self.t.v in ("STDERR", "STDOUT", "STDIN") or (self.t.k == "word" and self.t.v.isupper() and self.peek().k in ("dq", "sq", "var")):
                fh = ("fh", self.t.v)
                self.p += 1
            elif self.is_op("{"):
                self.p += 1
                fh = self.expr()
                self.eat("}")
            elif self.t.k == "var" and self.t.v.startswith("$") and self.peek().k in ("dq", "sq", "var", "num") and not self.peek().k == "op":
                fh = ("var", self.t.v)
                self.p += 1
            if paren:
                a = ("list", []) if self.is_op(")") else self.expr()
                self.eat(")")
            else:
                a = ("list", []) if self.ends_list() else self.list_args()
            if a[0] != "list":
                a = ("list", [a])
            node = ("print", w, fh, a, line)
            return node
        if w in ("map", "grep", "sort") and self.is_op("{"):
            b = self.block()
            if self.is_op(","):
                self.p += 1
            a = self.list_args()
            return ("mapgrep", w, b, a, line)
        if w in ("map", "grep", "sort") and self.is_op("("):
            save = self.p
            self.p += 1
            if self.is_op("{"):
                b = self.block()
                if self.is_op(","):
                    self.p += 1
                a = self.expr()
                self.eat(")")
                return ("mapgrep", w, b, a if a[0] == "list" else ("list", [a]), line)
            self.p = save
        if w in NO_ARG:
            if self.is_op("("):
                self.p += 1
                self.eat(")")
            return ("call", w, ("list", []), line)
        if self.is_op("("):
            args = self.call_args()
            return ("call", w, args, line)
        if w in NAMED_UNARY:
            if self.ends_list() or (self.t.k == "op" and self.t.v in ("=", "==", "!=", "<", ">", "?", ",", "=>", ".", "+", "*", "eq", "ne", "||", "&&", "or", "and", "=~")):
                return ("call", w, ("list", []), line)
            a = self.unary() if self.t.k != "word" or self.t.v not in ("if", "unless") else None
            return ("call", w, ("list", [a] if a is not None else []), line)
        if w in BUILTIN_LISTOPS:
            if self.ends_list():
                return ("call", w, ("list", []), line)
            a = self.list_args()
            return ("call", w, a if a[0] == "list" else ("list", [a]), line)
        # unknown bareword: a user sub call with args, or a plain string
        if self.t.k in ("var", "dq", "sq", "num") and not self.t.sp is None:
            a = self.list_args()
            return ("call", w, a if a[0] == "list" else ("list", [a]), line)
        return ("bareword", w, line)

    def list_args(self):
        items = [self.assign()]
        while self.is_op(",") or self.is_op("=>"):
            self.p += 1
            if self.ends_list():
                break
            items.append(self.assign())
        return ("list", items)

    # string interpolation ---------------------------------------------------------------------------
    def interp(self, body, line, regex=False):
        parts = []
        buf = []
        i = 0
        n = len(body)
        while i < n:
            c = body[i]
            if c == "\\" and i + 1 < n:
                d = body[i + 1]
                if regex:
                    buf.append(c + d)
                    i += 2
                    continue
                esc = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "a": "\a", "e": "\x1b", "f": "\f"}
                if d in esc:
                    buf.append(esc[d])
                    i += 2
                elif d == "x":
                    m = re.compile(r"x\{([0-9a-fA-F]+)\}|x([0-9a-fA-F]{1,2})").match(body, i + 1)
                    if m:
                        buf.append(chr(int(m.group(1) or m.group(2), 16)))
                        i = m.end()
                    else:
                        buf.append("\0")
                        i += 2
                else:
                    buf.append(d)
                    i += 2
                continue
            if c in "$@" and i + 1 < n:
                if regex and c == "$" and (i + 1 >= n or body[i + 1] in ")|"):
                    buf.append(c)
                    i += 1
                    continue
                m = re.compile(r"[$@](\{\^?\w+\}|\$(?!\w)|\^\w|\w+(?:::\w+)*|[&0!@\]~])").match(body, i)
                if m and not (c == "@" and not re.match(r"[A-Za-z_{]", body[i + 1])):
                    nm = m.group(1).strip("{}")
                    j = m.end()
                    node = ("var", c + nm)
                    if c == "$" and j < n and body[j] == "[" and not regex:
                        k = body.find("]", j)
                        if k > 0:
                            node = ("aelem", "@" + nm, Parser(body[j + 1:k], self.fname).expr_only())
                            j = k + 1
                    elif c == "$" and j < n and body[j] == "{":
                        k = body.find("}", j)
                        if k > 0:
                            key = body[j + 1:k]
                            kn = ("str", key) if re.fullmatch(r"-?\w+", key) else Parser(key, self.fname).expr_only()
                            node = ("helem", "%" + nm, kn)
                            j = k + 1
                    elif c == "$" and body.startswith("->[", j):
                        k = body.find("]", j)
                        node = ("aelem_ref", node, Parser(body[j + 3:k], self.fname).expr_only())
                        j = k + 1
                    if buf:
                        parts.append(("str", "".join(buf)))
                        buf = []
                    parts.append(("join_if_array", node) if c == "@" else node)
                    i = j
                    continue
            buf.append(c)
            i += 1
        if buf:
            parts.append(("str", "".join(buf)))
        if not parts:
            return ("str", "")
        if len(parts) == 1 and parts[0][0] == "str":
            return parts[0]
        return ("concat", parts)

    def expr_only(self):
        e = self.expr()
        return e


BUILTIN_LISTOPS = {"join", "push", "unshift", "split", "sprintf", "die", "warn", "system", "exec", "kill", "unlink",
                   "open", "binmode", "reverse", "sort", "map", "grep", "mkdir", "socket", "connect", "bind", "listen",
                   "accept", "send", "recv", "sockaddr_in", "pack", "unpack", "index", "rindex", "substr", "select",
                   "waitpid", "chmod", "chown", "utime", "rename", "symlink", "link", "printf", "sprintf", "atan2",
                   "splice", "wantarray", "setsockopt", "shutdown", "opendir", "readdir", "closedir", "syswrite",
                   "sysread", "read", "seek", "tell", "eof", "lc", "local", "return", "fcntl", "ioctl", "exists",
                   "setpgrp", "getpgrp", "setpriority", "sprintf", "crypt", "sysopen", "truncate", "write", "format"}


# =============================================================================================== runtime
class FH:
    def __init__(self, name, kind, data=b"", path=None, mode="<"):
        self.name, self.kind, self.path, self.mode = name, kind, path, mode
        self.buf = data
        self.pos = 0
        self.out = bytearray()
        self.open = True
        self.sock = None


class Sock:
    def __init__(self):
        self.connected = None


def fmt_num(v):
    if isinstance(v, bool):
        return "1" if v else ""
    if isinstance(v, int):
        return str(v)
    if v != v:
        return "NaN"
    if v in (float("inf"), float("-inf")):
        return "Inf" if v > 0 else "-Inf"
    s = "%.15g" % v
    return s


class Interp:
    def __init__(self, host, fname="-e", argv=None):
        self.host = host
        self.fname = fname
        self.steps = 0
        self.line = 1
        self.scal = {"$0": fname, "$$": host.pid, "$,": None, "$\\": None, "$/": "\n", "$\"": " ", "$;": "\x1c",
                     "$]": "5.036000", "$^V": "v5.36.0", "$^O": "linux", "$^X": "/usr/bin/perl", "$^T": int(time.time()),
                     "$@": "", "$!": "", "$|": 0, "$^W": 0, "$<": host.uid, "$>": host.uid,
                     "$(": f"{host.gid} {host.gid}", "$)": f"{host.gid} {host.gid}"}
        self.arr = {"@ARGV": list(argv or []), "@INC": INC.split(), "@_": []}
        self.hsh = {"%ENV": dict(host.environ()), "%INC": {}, "%SIG": {}}
        self.subs = {}
        self.fhs = {"STDIN": FH("STDIN", "stdin"), "STDOUT": FH("STDOUT", "out"), "STDERR": FH("STDERR", "err")}
        self.sockets = {}
        self.out_line_sep = None
        self.lex = [{}]  # lexical scopes (my)

    # ---- plumbing
    def tick(self):
        self.steps += 1
        h = self.host
        if h.dead:
            raise Abort()
        if h.interrupted:
            h.interrupted = False
            raise PerlExit(130)
        if self.steps > MAX_STEPS:
            self.sleep(10 ** 8)
        if self.steps % 1500 == 0:  # round 10: give the reactor thread the GIL every ~40 ms (no convoy)
            w = self.__dict__.get("_y_worker")
            if w is None:
                import threading as _th
                w = self.__dict__["_y_worker"] = _th.current_thread() is not _th.main_thread()
            if w:
                t = time.perf_counter()
                y = self.__dict__.get("_y_at")
                if y is None:
                    self.__dict__["_y_at"] = t
                elif t - y > 0.04:
                    time.sleep(0.008)
                    self.__dict__["_y_at"] = time.perf_counter()

    def sleep(self, s):
        try:
            self.host.sleep(s)
        except Exception as e:
            if type(e).__name__ == "Interrupt":
                raise PerlExit(130)
            raise

    def die(self, msg, line=None):
        if not msg.endswith("\n"):
            msg += f" at {self.fname} line {line or self.line}.\n"
        raise PerlDie(msg)

    def warn(self, msg):
        self.host.out("err", msg)

    # ---- values
    def num(self, v):
        if v is None:
            return 0
        if isinstance(v, bool):
            return int(v)
        if isinstance(v, (int, float)):
            return v
        if isinstance(v, list):
            return len(v)
        if isinstance(v, (dict, FH, Sock, tuple)):
            return 94000000000000 + id(v) % 10 ** 9
        m = re.match(r"\s*([+-]?(?:\d+\.?\d*(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?|0[xX]))", str(v))
        if not m:
            s = str(v).strip().lower()
            if s.startswith(("inf", "+inf")):
                return float("inf")
            if s.startswith("-inf"):
                return float("-inf")
            if s.startswith("nan"):
                return float("nan")
            return 0
        t = m.group(1)
        try:
            return int(t)
        except ValueError:
            try:
                return float(t)
            except ValueError:
                return 0

    def str(self, v):
        if v is None:
            return ""
        if isinstance(v, str):
            return v
        if isinstance(v, (int, float, bool)):
            return fmt_num(v)
        if isinstance(v, list):
            return f"ARRAY(0x{(id(v) % 0x1000000) + 0x55d000000000:x})"
        if isinstance(v, dict):
            return f"HASH(0x{(id(v) % 0x1000000) + 0x55d000000000:x})"
        if isinstance(v, tuple) and v and v[0] == "code":
            return f"CODE(0x{(id(v) % 0x1000000) + 0x55d000000000:x})"
        if isinstance(v, (FH, Sock)):
            return f"GLOB(0x{(id(v) % 0x1000000) + 0x55d000000000:x})"
        if isinstance(v, bytes):
            return v.decode("latin-1")
        return str(v)

    def true(self, v):
        if isinstance(v, list):
            return bool(v)
        return not (v is None or v == "" or v == "0" or (isinstance(v, (int, float)) and v == 0))

    # ---- variables
    def find_lex(self, name):
        for sc in reversed(self.lex):
            if name in sc:
                return sc
        return None

    def get(self, name):
        sc = self.find_lex(name)
        if sc is not None:
            return sc[name]
        if name[0] == "$":
            if re.fullmatch(r"\$\d+", name) and name != "$0":
                g = getattr(self, "last_match", None)
                n = int(name[1:])
                try:
                    return g.group(n) if g else None
                except IndexError:
                    return None
            if name == "$&":
                g = getattr(self, "last_match", None)
                return g.group(0) if g else None
            if name == "$$":
                return self.host.pid
            if name == "$!" and isinstance(self.scal.get("$!"), int):
                return ERRSTR.get(self.scal["$!"], "")
            return self.scal.get(name)
        if name[0] == "@":
            return self.arr.setdefault(name, [])
        if name[0] == "%":
            return self.hsh.setdefault(name, {})
        return None

    def set(self, name, v):
        sc = self.find_lex(name)
        if sc is not None:
            sc[name] = v
            return
        if name[0] == "$":
            if name == "$0":
                v = self.str(v)
            self.scal[name] = v
        elif name[0] == "@":
            self.arr[name] = v
        else:
            self.hsh[name] = v

    # ---- running
    def run(self, src):
        p = Parser(src, self.fname)
        tree = p.program()
        self.check_compile(tree)
        self.exec_block(tree, new_scope=False)

    def check_compile(self, tree):
        """Compile-time effects: `use` of modules that do not exist on this host."""
        for st in tree[1]:
            if st[0] == "use":
                self.do_use(st, compile_only=True)

    def do_use(self, st, compile_only=False):
        _, mod, kind, args, line = st
        if mod in ("strict", "warnings", "utf8", "feature", "lib", "vars", "constant", "integer", "bytes", "overload",
                   "parent", "base", "fields", "locale", "open", "sort", "subs", "bigint", "bignum", "diagnostics",
                   "autodie", "less", "re", "if", "experimental", "builtin", "version"):
            return
        if not self.host.perl_module_exists(mod):
            path = mod.replace("::", "/") + ".pm"
            hint = f" (you may need to install the {mod} module)"
            raise PerlDie(f"Can't locate {path} in @INC{hint} (@INC contains: {INC}) at {self.fname} line {line}.\n"
                          f"BEGIN failed--compilation aborted at {self.fname} line {line}.\n", 2)
        self.hsh["%INC"][mod.replace("::", "/") + ".pm"] = "/usr/lib/x86_64-linux-gnu/perl-base/" + mod.replace("::", "/") + ".pm"

    def exec_block(self, blk, new_scope=True):
        if new_scope:
            self.lex.append({})
        try:
            last = None
            for st in blk[1]:
                last = self.exec_stmt(st)
            return last
        finally:
            if new_scope:
                self.lex.pop()

    def exec_stmt(self, st):
        self.tick()
        k = st[0]
        if k == "stmt":
            self.line = st[2]
            return self.ev(st[1], True)
        if k in ("if", "while", "foreach", "cfor"):
            return self.ev(st, True)
        if k == "bare":
            try:
                return self.exec_block(st[1])
            except _Last:
                return None
        if k == "subdef":
            self.subs[st[1]] = ("code", st[2])
            return None
        if k == "use":
            self.do_use(st)
            return None
        if k == "usever":
            v = st[1]
            if isinstance(v, (int, float)) and v > 5.036 and v < 6:
                raise PerlDie(f"Perl v{int(v)}.{int(round((v - int(v)) * 1000))}.0 required--this is only v5.36.0, stopped at {self.fname} line {st[2]}.\n"
                              f"BEGIN failed--compilation aborted at {self.fname} line {st[2]}.\n")
            return None
        return self.ev(st, True)

    # ---- expression evaluation (want=True: list context)
    def ev(self, n, want=False):
        k = n[0]
        if k == "num":
            return n[1]
        if k == "str":
            return n[1]
        if k == "concat":
            return "".join(self.str(self.ev(p)) if p[0] != "join_if_array" else
                           (self.scal.get('$"') or " ").join(self.str(x) for x in self.ev(p[1], True)) for p in n[1])
        if k == "var":
            name = n[1]
            if name.startswith("$#"):
                return len(self.get("@" + name[2:])) - 1
            v = self.get(name)
            if name[0] == "@":
                return list(v) if want else len(v)
            if name[0] == "%":
                if want:
                    out = []
                    for kk, vv in v.items():
                        out += [kk, vv]
                    return out
                return len(v)
            return v
        if k == "list":
            if not want:
                v = None
                for x in n[1]:
                    v = self.ev(x, False)
                return v
            out = []
            for x in n[1]:
                r = self.ev(x, True)
                if isinstance(r, list) and self.is_listy(x):
                    out += r
                else:
                    out.append(r)
            return out
        if k == "my":
            target = n[1]
            names = [target[1]] if target[0] == "var" else [x[1] for x in target[1]]
            if n[2] == "my":
                for nm in names:
                    self.lex[-1][nm] = [] if nm[0] == "@" else ({} if nm[0] == "%" else None)
            if target[0] == "list":
                return [self.get(x) for x in names] if want else None
            return self.ev(target, want)
        if k == "assign":
            return self.assign(n, want)
        if k == "aelem":
            a = self.get(n[1])
            i = int(self.num(self.ev(n[2])))
            try:
                return a[i]
            except IndexError:
                return None
        if k == "helem":
            h = self.get(n[1])
            return h.get(self.str(self.ev(n[2])))
        if k == "aelem_ref":
            r = self.ev(n[1])
            if not isinstance(r, list):
                if r is None:
                    return None
                self.die("Not an ARRAY reference")
            i = int(self.num(self.ev(n[2])))
            return r[i] if -len(r) <= i < len(r) else None
        if k == "helem_ref":
            r = self.ev(n[1])
            if not isinstance(r, dict):
                if r is None:
                    return None
                self.die("Not a HASH reference")
            return r.get(self.str(self.ev(n[2])))
        if k == "aslice":
            a = self.get("@" + n[1][1:])
            idx = self.ev(n[2], True)
            idx = idx if isinstance(idx, list) else [idx]
            return [a[int(self.num(i))] if -len(a) <= int(self.num(i)) < len(a) else None for i in idx]
        if k == "lslice":
            a = self.ev(n[1], True)
            idx = self.ev(n[2], True)
            idx = idx if isinstance(idx, list) else [idx]
            r = [a[int(self.num(i))] if -len(a) <= int(self.num(i)) < len(a) else None for i in idx]
            return r if want else (r[-1] if r else None)
        if k == "aref":
            v = self.ev(n[1], True)
            return list(v) if isinstance(v, list) else [v]
        if k == "href":
            v = self.ev(n[1], True)
            v = v if isinstance(v, list) else [v]
            return {self.str(v[i]): (v[i + 1] if i + 1 < len(v) else None) for i in range(0, len(v), 2)}
        if k == "deref":
            r = self.ev(n[2])
            if n[1] == "@":
                if isinstance(r, list):
                    return list(r) if want else len(r)
                self.die("Not an ARRAY reference")
            if n[1] == "%":
                if isinstance(r, dict):
                    return r
                self.die("Not a HASH reference")
            if isinstance(r, list) and r and r[0] == "scalarref":
                return r[1]
            self.die("Not a SCALAR reference")
        if k == "ref":
            v = self.ev(n[1], True)
            if n[1][0] == "var" and n[1][1][0] in "@%":
                return self.get(n[1][1])
            return ["scalarref", v]
        if k == "?:":
            return self.ev(n[2], want) if self.true(self.ev(n[1])) else self.ev(n[3], want)
        if k == "and":
            l = self.ev(n[1])
            return self.ev(n[2], want) if self.true(l) else l
        if k == "or":
            l = self.ev(n[1])
            return l if self.true(l) else self.ev(n[2], want)
        if k == "dor":
            l = self.ev(n[1])
            return l if l is not None else self.ev(n[2], want)
        if k == "xor":
            return self.true(self.ev(n[1])) != self.true(self.ev(n[2]))
        if k == "not":
            return "" if self.true(self.ev(n[1])) else 1
        if k == "neg":
            v = self.ev(n[1])
            if isinstance(v, str) and re.match(r"^[A-Za-z_]", v):
                return "-" + v
            x = self.num(v)
            return -x
        if k == "bnot":
            return (~int(self.num(self.ev(n[1])))) & 0xFFFFFFFFFFFFFFFF
        if k == "bin":
            return self.binop(n[1], self.ev(n[2]), self.ev(n[3]), n)
        if k == "range":
            a, b = self.ev(n[1]), self.ev(n[2])
            if isinstance(a, str) and not re.fullmatch(r"-?\d+", a) and a:
                out = []
                cur = a
                while len(out) < 100000 and len(cur) <= len(self.str(b)):
                    out.append(cur)
                    if cur == b:
                        break
                    cur = _str_inc(cur)
                return out
            lo, hi = int(self.num(a)), int(self.num(b))
            if hi - lo > 2_000_000:
                self.sleep(10 ** 8)
            return list(range(lo, hi + 1))
        if k == "preinc" or k == "postinc":
            target = n[2]
            old = self.ev(target)
            if n[1] == "++":
                new = _str_inc(old) if isinstance(old, str) and re.fullmatch(r"[a-zA-Z]*[0-9]*", old) and old and not old.isdigit() \
                    else self.num(old) + 1
            else:
                new = self.num(old) - 1
            self.store(target, new)
            return new if k == "preinc" else (old if old is not None else 0)
        if k == "bind":
            tgt = n[2]
            r = n[3]
            if r[0] in ("match", "subst", "trans"):
                r = (r[0], tgt) + r[2:]
                res = self.ev(r, want)
            else:
                pat = self.str(self.ev(r))
                res = self.ev(("match", tgt, ("str", pat), ""), want)
            if n[1] == "!~":
                return "" if self.true(res) else 1
            return res
        if k == "match":
            return self.do_match(n, want)
        if k == "subst":
            return self.do_subst(n)
        if k == "trans":
            return self.do_trans(n)
        if k == "print":
            return self.do_print(n)
        if k == "call":
            return self.call(n[1], n[2], n[3], want)
        if k == "method":
            return self.method(n, want)
        if k == "backtick":
            cmd = self.str(self.ev(n[1]))
            rc, out = self.host_run(cmd, True)
            self.scal["$?"] = rc << 8
            s = out.decode("utf-8", "replace")
            return s.splitlines(True) if want else s
        if k == "readline":
            return self.readline(n[1], want)
        if k == "fh":
            return self.fhs.get(n[1]) or FH(n[1], "closed")
        if k == "bareword":
            if n[1] in self.subs:
                return self.call(n[1], ("list", []), n[2], want)
            if n[1] in ("STDIN", "STDOUT", "STDERR"):
                return self.fhs[n[1]]
            if n[1] in SOCKET_CONSTS:
                return SOCKET_CONSTS[n[1]]
            if n[1] in ("time", "fork", "wait"):
                return self.call(n[1], ("list", []), n[2], want)
            return n[1]
        if k == "if":
            for c, b in n[1]:
                if self.true(self.ev(c)):
                    return self.exec_block(b)
            if n[2] is not None:
                return self.exec_block(n[2])
            return None
        if k == "while":
            cond = n[1]
            implicit = cond[0] == "readline" or (cond[0] == "assign" and cond[3][0] == "readline" and False)
            while True:
                self.tick()
                if implicit:
                    v = self.ev(cond)
                    if v is None:
                        break
                    self.set("$_", v)
                elif not self.true(self.ev(cond)):
                    break
                try:
                    self.exec_block(n[2])
                except _Next:
                    continue
                except _Last:
                    break
            return None
        if k == "foreach":
            var = n[1]
            items = self.ev(n[2], True)
            items = items if isinstance(items, list) else [items]
            self.lex.append({})
            try:
                for x in items:
                    self.tick()
                    self.lex[-1][var] = x
                    try:
                        self.exec_block(n[3])
                    except _Next:
                        continue
                    except _Last:
                        break
            finally:
                self.lex.pop()
            return None
        if k == "cfor":
            self.lex.append({})
            try:
                if n[1] is not None:
                    self.ev(n[1])
                while n[2] is None or self.true(self.ev(n[2])):
                    self.tick()
                    try:
                        self.exec_block(n[4])
                    except _Next:
                        pass
                    except _Last:
                        break
                    if n[3] is not None:
                        self.ev(n[3])
            finally:
                self.lex.pop()
            return None
        if k == "doblock":
            return self.exec_block(n[1])
        if k == "evalblock":
            try:
                r = self.exec_block(n[1])
                self.scal["$@"] = ""
                return r
            except PerlDie as e:
                self.scal["$@"] = e.msg
                return None
        if k == "evalstr":
            src = self.str(self.ev(n[1]))
            try:
                r = Interp.run_nested(self, src)
                self.scal["$@"] = ""
                return r
            except PerlSyntax as e:
                self.scal["$@"] = f"syntax error at (eval 1) line {e.line}, near \"{e.near}\"\n"
                return None
            except PerlDie as e:
                self.scal["$@"] = e.msg
                return None
        if k == "return":
            raise _Ret(self.ev(n[1], True) if n[1] is not None else None)
        if k == "last":
            raise _Last()
        if k == "next":
            raise _Next()
        if k == "redo":
            raise _Next()
        if k == "anonsub":
            return ("code", n[1])
        if k == "mapgrep":
            return self.mapgrep(n, want)
        if k == "ftest":
            return self.ftest(n[1], self.str(self.ev(n[2])))
        if k == "stmt":
            return self.ev(n[1], want)
        if k == "join_if_array":
            return self.ev(n[1], True)
        raise PerlSyntax(k, self.line)

    def run_nested(self, src):
        p = Parser(src, "(eval 1)")
        tree = p.program()
        return self.exec_block(tree)

    def is_listy(self, n):
        k = n[0]
        return k in ("list", "my", "aslice", "lslice", "range", "mapgrep", "backtick", "readline", "deref") or \
            (k == "var" and n[1][0] in "@%") or (k == "call" and n[1] in LIST_RETURNING) or \
            (k == "assign" and self.is_listy(n[2])) or k == "match" or k == "method" or \
            (k == "?:" and (self.is_listy(n[2]) or self.is_listy(n[3])))

    # ---- assignment
    def store(self, t, v):
        k = t[0]
        if k == "var":
            name = t[1]
            if name[0] == "@":
                self.set(name, list(v) if isinstance(v, list) else ([] if v is None else [v]))
            elif name[0] == "%":
                lst = v if isinstance(v, list) else [v]
                self.set(name, {self.str(lst[i]): (lst[i + 1] if i + 1 < len(lst) else None) for i in range(0, len(lst), 2)})
            else:
                if isinstance(v, str) and len(v) > MAX_STR:
                    self.die("Out of memory!")
                self.set(name, v)
        elif k == "my":
            self.ev(t)
            self.store(t[1], v)
        elif k == "aelem":
            a = self.get(t[1])
            i = int(self.num(self.ev(t[2])))
            if i > 1_000_000:
                self.die("Out of memory!")
            while len(a) <= i:
                a.append(None)
            a[i] = v
        elif k == "helem":
            self.get(t[1])[self.str(self.ev(t[2]))] = v
        elif k == "aelem_ref":
            r = self.ev(t[1])
            if isinstance(r, list):
                i = int(self.num(self.ev(t[2])))
                while len(r) <= i and i < 1_000_000:
                    r.append(None)
                r[i] = v
        elif k == "helem_ref":
            r = self.ev(t[1])
            if isinstance(r, dict):
                r[self.str(self.ev(t[2]))] = v
        elif k == "list":
            vals = v if isinstance(v, list) else [v]
            i = 0
            for x in t[1]:
                if x[0] == "var" and x[1][0] in "@%" or (x[0] == "my" and x[1][0] == "var" and x[1][1][0] in "@%"):
                    self.store(x, vals[i:])
                    i = len(vals)
                else:
                    self.store(x, vals[i] if i < len(vals) else None)
                    i += 1
        elif k == "?:":
            self.store(t[2] if self.true(self.ev(t[1])) else t[3], v)
        elif k == "call" and t[1] == "substr":
            pass
        else:
            self.die("Can't modify non-lvalue subroutine call")

    def assign(self, n, want):
        _, op, l, r = n
        listy = l[0] == "list" or (l[0] == "my" and l[1][0] == "list") or (l[0] == "var" and l[1][0] in "@%") or \
            (l[0] == "my" and l[1][0] == "var" and l[1][1][0] in "@%")
        if op == "=":
            v = self.ev(r, listy)
            if listy and not isinstance(v, list):
                v = [v]
            self.store(l, v)
            if listy and not want:
                return len(v)
            return self.ev(l if l[0] != "my" else l[1], want)
        if op in ("||=", "&&=", "//="):
            cur = self.ev(l)
            if (op == "||=" and self.true(cur)) or (op == "&&=" and not self.true(cur)) or (op == "//=" and cur is not None):
                return cur
            v = self.ev(r)
            self.store(l, v)
            return v
        if listy and l[0] == "var" and l[1][0] == "@" and op in ("x=",):
            pass
        cur = self.ev(l)
        v = self.binop(op[:-1], cur, self.ev(r), n)
        self.store(l, v)
        return v

    def binop(self, op, a, b, n=None):
        if op in ("+", "-", "*", "/", "%", "**", "<", ">", "<=", ">=", "==", "!=", "<=>", "<<", ">>", "&", "|", "^"):
            x, y = self.num(a), self.num(b)
            try:
                if op == "+":
                    r = x + y
                elif op == "-":
                    r = x - y
                elif op == "*":
                    r = x * y
                elif op == "/":
                    if y == 0:
                        self.die("Illegal division by zero")
                    r = x / y
                    if r == int(r) and abs(r) < 2 ** 53:
                        r = int(r)
                elif op == "%":
                    if int(y) == 0:
                        self.die("Illegal modulus zero")
                    r = int(x) % int(y)
                elif op == "**":
                    if isinstance(x, int) and isinstance(y, int) and y >= 0 and abs(x) > 1 and y * math.log2(abs(x)) > 1024:
                        return float("inf") if x > 0 or y % 2 == 0 else float("-inf")
                    r = float(x) ** y if not (isinstance(x, int) and isinstance(y, int) and y >= 0) else x ** y
                    if isinstance(r, int) and abs(r) >= 2 ** 53:
                        r = float(r)
                elif op == "<":
                    return 1 if x < y else ""
                elif op == ">":
                    return 1 if x > y else ""
                elif op == "<=":
                    return 1 if x <= y else ""
                elif op == ">=":
                    return 1 if x >= y else ""
                elif op == "==":
                    return 1 if x == y else ""
                elif op == "!=":
                    return 1 if x != y else ""
                elif op == "<=>":
                    return (x > y) - (x < y)
                elif op == "<<":
                    return (int(x) << min(int(y), 64)) & 0xFFFFFFFFFFFFFFFF
                elif op == ">>":
                    return int(x) >> int(y)
                elif op == "&":
                    if isinstance(a, str) and isinstance(b, str) and not re.fullmatch(r"\d+", a):
                        return "".join(chr(ord(p) & ord(q)) for p, q in zip(a, b))
                    return int(x) & int(y)
                elif op == "|":
                    return int(x) | int(y)
                else:
                    return int(x) ^ int(y)
            except (OverflowError, ValueError):
                return float("inf")
            if isinstance(r, int) and abs(r) >= 2 ** 64:
                r = float(r)
            return r
        if op == ".":
            s = self.str(a) + self.str(b)
            if len(s) > MAX_STR:
                self.die("Out of memory!")
            return s
        if op == "x":
            cnt = int(self.num(b))
            if isinstance(a, list):
                if len(a) * cnt > 1_000_000:
                    self.die("Out of memory!")
                return a * max(cnt, 0)
            s = self.str(a)
            if len(s) * cnt > MAX_STR:
                self.sleep(min(len(s) * cnt / 1e9, 30))
                self.die("Out of memory!")
            return s * max(cnt, 0)
        sa, sb = self.str(a), self.str(b)
        if op == "eq":
            return 1 if sa == sb else ""
        if op == "ne":
            return 1 if sa != sb else ""
        if op == "lt":
            return 1 if sa < sb else ""
        if op == "gt":
            return 1 if sa > sb else ""
        if op == "le":
            return 1 if sa <= sb else ""
        if op == "ge":
            return 1 if sa >= sb else ""
        if op == "cmp":
            return (sa > sb) - (sa < sb)
        raise PerlSyntax(op, self.line)

    # ---- regex
    def rx(self, pat, flags):
        f = 0
        if "i" in flags:
            f |= re.I
        if "m" in flags:
            f |= re.M
        if "s" in flags:
            f |= re.S
        if "x" in flags:
            f |= re.X
        p = pat.replace("\\z", "\\Z").replace("(?<", "(?P<") if "(?<=" not in pat and "(?<!" not in pat else pat
        p = re.sub(r"\$(?=\)|$|\|)", r"(?=\\n?\\Z)", p) if "m" not in flags else p
        if len(p) > 2000 or re.search(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]", p):
            self.sleep(10 ** 8)
        try:
            return re.compile(p, f)
        except re.error as e:
            self.die(f"Unmatched ( in regex; marked by <-- HERE in m/{pat} <-- HERE / " if "paren" in str(e) else
                     f"Quantifier follows nothing in regex; marked by <-- HERE in m/{pat} <-- HERE /")

    def do_match(self, n, want):
        tgt = n[1]
        s = self.str(self.ev(tgt))
        r = self.rx(self.str(self.ev(n[2])), n[3])
        if "g" in n[3]:
            ms = list(r.finditer(s))
            if ms:
                self.last_match = ms[-1]
            if want:
                out = []
                for m in ms:
                    out += list(m.groups()) if m.groups() else [m.group(0)]
                return out
            return 1 if ms else ""
        m = r.search(s)
        if m:
            self.last_match = m
            if want:
                return list(m.groups()) if m.groups() else [1]
            return 1
        return [] if want else ""

    def do_subst(self, n):
        tgt = n[1]
        s = self.str(self.ev(tgt))
        r = self.rx(self.str(self.ev(n[2])), n[4])
        rep_src = n[3]
        cnt = 0

        def rep(m):
            nonlocal cnt
            cnt += 1
            self.last_match = m
            if "e" in n[4]:
                return self.str(self.run_nested(rep_src))
            return self.str(self.ev(Parser("", self.fname).interp(rep_src, self.line)))
        out = r.sub(rep, s, count=0 if "g" in n[4] else 1)
        if "r" in n[4]:
            return out
        if cnt:
            self.store(tgt, out)
        return cnt if cnt else ""

    def do_trans(self, n):
        tgt = n[1]
        s = self.str(self.ev(tgt))

        def expand(x):
            out = []
            i = 0
            x = x.replace("\\n", "\n").replace("\\t", "\t").replace("\\\\", "\\").replace("\\-", "\x00DASH")
            while i < len(x):
                if i + 2 < len(x) and x[i + 1] == "-":
                    out += [chr(c) for c in range(ord(x[i]), ord(x[i + 2]) + 1)]
                    i += 3
                else:
                    out.append(x[i])
                    i += 1
            return ["-" if c == "\x00DASH" else c for c in out]
        a, b, fl = expand(n[2]), expand(n[3]), n[4]
        if "d" not in fl and b and len(b) < len(a):
            b = b + [b[-1]] * (len(a) - len(b))
        cnt = 0
        out = []
        for ch in s:
            if ch in a:
                cnt += 1
                i = a.index(ch)
                if not b and "d" not in fl:
                    out.append(ch)
                elif i < len(b):
                    out.append(b[i])
            else:
                out.append(ch)
        res = "".join(out)
        if "r" in fl:
            return res
        if res != s:
            self.store(tgt, res)
        return cnt

    # ---- I/O
    def do_print(self, n):
        _, w, fhn, args, line = n
        fh = self.fhs["STDOUT"] if fhn is None else self.ev(fhn)
        if isinstance(fh, str):
            fh = self.fhs.get(fh)
        if w == "printf":
            vals = self.ev(args, True)
            if not vals:
                return 1
            s = self.sprintf(self.str(vals[0]), vals[1:])
        else:
            vals = self.ev(args, True) if args[1] else [self.get("$_")]
            sep = self.scal.get("$,") or ""
            s = sep.join(self.str(v) for v in vals)
            if w == "say":
                s += "\n"
            elif self.scal.get("$\\"):
                s += self.scal["$\\"]
        return self.fh_write(fh, s)

    def fh_write(self, fh, s):
        if not isinstance(fh, FH) or not fh.open:
            if isinstance(fh, Sock):
                return 1 if fh.connected else ""
            self.warn(f"print() on closed filehandle {getattr(fh, 'name', 'GEN0')} at {self.fname} line {self.line}.\n") if False else None
            return ""
        if fh.kind == "out":
            self.host.out("out", s)
        elif fh.kind == "err":
            self.host.out("err", s)
        elif fh.kind == "file" and fh.mode in (">", ">>", "+<", "+>"):
            fh.out += s.encode("utf-8", "surrogateescape") if isinstance(s, str) else s
            if len(fh.out) > 8 << 20:
                self.scal["$!"] = 28
                return ""
        elif fh.kind == "sock":
            return 1 if fh.sock and fh.sock.connected else ""
        else:
            return ""
        return 1

    def readline(self, name, want):
        if name in ("", "STDIN", "ARGV"):
            if name == "" and self.arr["@ARGV"]:
                fh = self.fhs.get("ARGV")
                if fh is None:
                    data = b""
                    for f in list(self.arr["@ARGV"]):
                        try:
                            _, d = self.host.fs_open(self.str(f), "r")
                            data += d
                        except Exception as e:
                            en = getattr(e, "errno", 2)
                            self.warn(f"Can't open {f}: {ERRSTR.get(en, 'No such file or directory')} at {self.fname} line {self.line}.\n")
                    self.arr["@ARGV"] = []
                    fh = self.fhs["ARGV"] = FH("ARGV", "file", data)
                return self.fh_read(fh, want)
            if want:
                out = []
                while True:
                    ln = self.host_line()
                    if ln is None:
                        return out
                    out.append(ln)
            return self.host_line()
        fh = self.get(name) if name.startswith("$") else self.fhs.get(name)
        if isinstance(fh, FH):
            return self.fh_read(fh, want)
        if isinstance(fh, Sock):
            if fh.connected:
                self.sleep(10 ** 8)
            return [] if want else None
        return [] if want else None

    def host_line(self):
        try:
            ln = self.host.read_line()
        except Exception as e:
            if type(e).__name__ == "Interrupt":
                raise PerlExit(130)
            raise
        return None if ln is None else ln + "\n"

    def fh_read(self, fh, want):
        if fh.kind == "stdin":
            return self.readline("STDIN", want)
        if fh.kind != "file" or "<" not in fh.mode and fh.mode != "+<":
            return [] if want else None
        data = fh.buf
        if want:
            rest = data[fh.pos:]
            fh.pos = len(data)
            return [x.decode("utf-8", "surrogateescape") for x in rest.splitlines(True)]
        if fh.pos >= len(data):
            return None
        i = data.find(b"\n", fh.pos)
        end = len(data) if i < 0 else i + 1
        r = data[fh.pos:end]
        fh.pos = end
        return r.decode("utf-8", "surrogateescape")

    def do_open(self, args):
        if not args:
            self.die("Not enough arguments for open")
        target = args[0]
        if len(args) >= 3:
            mode, path = self.str(self.ev(args[1])).strip(), self.str(self.ev(args[2]))
        else:
            spec = self.str(self.ev(args[1])) if len(args) > 1 else ""
            m = re.match(r"^\s*(\+?[<>]{1,2}&?=?|\|)?\s*(.*?)\s*(\|)?\s*$", spec)
            mode = (m.group(1) or "<") if m else "<"
            path = m.group(2) if m else spec
            if m and m.group(3):
                mode = "-|"
        name = target[1] if target[0] in ("fh", "bareword") else None
        fh = FH(name or "$fh", "file", b"", path, mode)
        if mode in ("-|", "|", "|-"):
            rc, out = self.host_run(path, True)
            fh.buf = out
            fh.mode = "<"
        elif "&" in mode:
            src = path.lstrip("=")
            other = self.fhs.get(src) or (self.get("$" + src) if not src.startswith("$") else self.get(src))
            if isinstance(other, Sock) or (isinstance(other, FH) and other.kind == "sock"):
                self.scal["$!"] = 107 if False else 9
                return ""
            if isinstance(other, FH):
                fh = other
            else:
                self.scal["$!"] = 9
                return ""
        else:
            try:
                ap, data = self.host.fs_open(path, "r" if mode == "<" else ("a" if mode == ">>" else ("r+" if mode == "+<" else "w")))
                fh.buf = data
                fh.path = ap
                if mode == ">>":
                    fh.out = bytearray(data)
            except Exception as e:
                en = getattr(e, "errno", None)
                if en is None:
                    raise
                self.scal["$!"] = en
                return ""
        if target[0] in ("fh", "bareword"):
            self.fhs[target[1]] = fh
        else:
            self.store(target, fh)
        return 1

    def do_close(self, fh):
        if isinstance(fh, FH):
            if fh.kind == "file" and fh.mode in (">", ">>", "+<", "+>") and fh.path:
                try:
                    self.host.write_file(fh.path, bytes(fh.out))
                except Exception as e:
                    self.scal["$!"] = getattr(e, "errno", 5)
                    return ""
            fh.open = False
            return 1
        return ""

    def flush_files(self):
        for fh in list(self.fhs.values()):
            if fh.kind == "file" and fh.open and fh.mode in (">", ">>", "+<", "+>"):
                self.do_close(fh)
        for sc in self.lex:
            for v in sc.values():
                if isinstance(v, FH) and v.open and v.kind == "file" and v.mode in (">", ">>", "+<", "+>"):
                    self.do_close(v)
        for v in self.scal.values():
            if isinstance(v, FH) and v.open and v.kind == "file" and v.mode in (">", ">>", "+<", "+>"):
                self.do_close(v)

    def host_run(self, cmd, capture):
        try:
            return self.host.run_shell(cmd, capture)
        except Exception as e:
            if type(e).__name__ == "Interrupt":
                raise PerlExit(130)
            raise

    def ftest(self, op, path):
        st = self.host.perl_stat(path)
        if st is None:
            self.scal["$!"] = 2
            return ""
        ftype, size, r, w, x = st
        if op == "e":
            return 1
        if op == "f":
            return 1 if ftype == "f" else ""
        if op == "d":
            return 1 if ftype == "d" else ""
        if op == "l":
            return 1 if ftype == "l" else ""
        if op == "s":
            return size if size else ""
        if op == "z":
            return 1 if not size else ""
        return 1 if {"r": r, "w": w, "x": x}[op] else ""

    # ---- sprintf
    def sprintf(self, fmt, vals):
        vals = list(vals)
        out = []
        i = 0
        while i < len(fmt):
            c = fmt[i]
            if c != "%":
                out.append(c)
                i += 1
                continue
            m = re.compile(r"%([-+ 0#]*)(\*|\d+)?(?:\.(\*|\d+))?([hlqLV]*)([%csduoxXeEfFgGbBin])").match(fmt, i)
            if not m:
                out.append(c)
                i += 1
                continue
            flags, width, prec, _, conv = m.groups()
            i = m.end()
            if conv == "%":
                out.append("%")
                continue
            if width == "*":
                width = str(int(self.num(vals.pop(0) if vals else 0)))
            if prec == "*":
                prec = str(int(self.num(vals.pop(0) if vals else 0)))
            v = vals.pop(0) if vals else None
            spec = "%" + flags + (width or "") + ("." + prec if prec is not None else "")
            try:
                if conv == "s":
                    out.append((spec + "s") % self.str(v))
                elif conv == "c":
                    out.append((spec + "s") % chr(int(self.num(v)) % 0x110000))
                elif conv in "di":
                    out.append((spec + "d") % int(self.num(v)))
                elif conv == "u":
                    out.append((spec + "d") % (int(self.num(v)) & 0xFFFFFFFFFFFFFFFF))
                elif conv in "oxX":
                    out.append((spec + conv) % (int(self.num(v)) & 0xFFFFFFFFFFFFFFFF))
                elif conv in "bB":
                    out.append(format(int(self.num(v)), (flags.replace("#", "") + (width or "")) + "b"))
                elif conv in "eEfFgG":
                    out.append((spec + conv) % float(self.num(v)))
                else:
                    out.append("")
            except (ValueError, TypeError, OverflowError):
                out.append(self.str(v))
        return "".join(out)

    # ---- functions
    def args_of(self, a, want=True):
        v = self.ev(a, True)
        return v if isinstance(v, list) else [v]

    def call(self, name, a, line, want):
        self.line = line or self.line
        self.tick()
        if name in self.subs:
            args = self.args_of(a)
            code = self.subs[name]
            return self.call_code(code, args, want)
        f = getattr(self, "f_" + name.replace("::", "__"), None)
        if f is None:
            if name in ("POSIX__uname", "POSIX::uname"):
                f = self.f_uname
            else:
                self.die(f"Undefined subroutine &main::{name} called")
        return f(a, want)

    def call_code(self, code, args, want):
        if not (isinstance(code, tuple) and code and code[0] == "code"):
            self.die("Not a CODE reference")
        saved = self.arr.get("@_")
        self.arr["@_"] = list(args)
        try:
            r = self.exec_block(code[1])
        except _Ret as e:
            r = e.v
        finally:
            self.arr["@_"] = saved
        if isinstance(r, list) and not want:
            return r[-1] if r else None
        return r

    def first(self, a, default="$_"):
        items = a[1] if a[0] == "list" else [a]
        if not items:
            return self.get(default) if default else None
        return self.ev(items[0])

    def f_length(self, a, w):
        v = self.first(a)
        return None if v is None else len(self.str(v))

    def f_uc(self, a, w):
        return self.str(self.first(a)).upper()

    def f_lc(self, a, w):
        return self.str(self.first(a)).lower()

    def f_ucfirst(self, a, w):
        s = self.str(self.first(a))
        return s[:1].upper() + s[1:]

    def f_lcfirst(self, a, w):
        s = self.str(self.first(a))
        return s[:1].lower() + s[1:]

    def f_quotemeta(self, a, w):
        return re.sub(r"(\W)", r"\\\1", self.str(self.first(a)))

    def f_chr(self, a, w):
        return chr(int(self.num(self.first(a))) % 0x110000)

    def f_ord(self, a, w):
        s = self.str(self.first(a))
        return ord(s[0]) if s else 0

    def f_abs(self, a, w):
        return abs(self.num(self.first(a)))

    def f_int(self, a, w):
        v = self.num(self.first(a))
        return int(v) if v == v and abs(v) != float("inf") else v

    def f_sqrt(self, a, w):
        v = self.num(self.first(a))
        if v < 0:
            self.die(f"Can't take sqrt of {fmt_num(v)}")
        r = math.sqrt(v)
        return int(r) if r == int(r) else r

    def f_log(self, a, w):
        v = self.num(self.first(a))
        if v <= 0:
            self.die(f"Can't take log of {fmt_num(v)}")
        return math.log(v)

    def f_exp(self, a, w):
        return math.exp(min(self.num(self.first(a)), 709))

    def f_sin(self, a, w):
        return math.sin(self.num(self.first(a)))

    def f_cos(self, a, w):
        return math.cos(self.num(self.first(a)))

    def f_atan2(self, a, w):
        x = self.args_of(a)
        return math.atan2(self.num(x[0]), self.num(x[1] if len(x) > 1 else 0))

    def f_hex(self, a, w):
        s = self.str(self.first(a)).lower().replace("0x", "").replace("_", "")
        try:
            return int(s or "0", 16)
        except ValueError:
            return 0

    def f_oct(self, a, w):
        s = self.str(self.first(a)).strip().lower().replace("_", "")
        try:
            if s.startswith("0x"):
                return int(s[2:], 16)
            if s.startswith("0b"):
                return int(s[2:], 2)
            return int(s.lstrip("0o") or "0", 8)
        except ValueError:
            return 0

    def f_rand(self, a, w):
        items = a[1] if a[0] == "list" else [a]
        n = self.num(self.ev(items[0])) if items else 1
        return random.random() * (n or 1)

    def f_srand(self, a, w):
        items = a[1] if a[0] == "list" else [a]
        s = int(self.num(self.ev(items[0]))) if items else int(time.time())
        random.seed(s)
        return s

    def f_time(self, a, w):
        return int(time.time())

    def f_times(self, a, w):
        return [0.02, 0.0, 0.0, 0.0]

    def f_localtime(self, a, w, utc=False):
        items = a[1] if a[0] == "list" else [a]
        t = self.num(self.ev(items[0])) if items else time.time()
        tm = time.gmtime(t) if utc else time.localtime(t)
        if w:
            return [tm.tm_sec, tm.tm_min, tm.tm_hour, tm.tm_mday, tm.tm_mon - 1, tm.tm_year - 1900, (tm.tm_wday + 1) % 7,
                    tm.tm_yday - 1, tm.tm_isdst]
        return time.strftime("%a %b ", tm) + f"{tm.tm_mday:2d}" + time.strftime(" %H:%M:%S %Y", tm)

    def f_gmtime(self, a, w):
        return self.f_localtime(a, w, utc=True)

    def f_sleep(self, a, w):
        items = a[1] if a[0] == "list" else [a]
        n = int(self.num(self.ev(items[0]))) if items else 10 ** 8
        self.sleep(max(n, 0))
        return n

    def f_exit(self, a, w):
        items = a[1] if a[0] == "list" else [a]
        raise PerlExit(int(self.num(self.ev(items[0]))) & 0xFF if items else 0)

    def f_die(self, a, w):
        vals = self.args_of(a)
        msg = "".join(self.str(v) for v in vals) or "Died"
        self.die(msg)

    def f_warn(self, a, w):
        vals = self.args_of(a)
        msg = "".join(self.str(v) for v in vals) or "Warning: something's wrong"
        if not msg.endswith("\n"):
            msg += f" at {self.fname} line {self.line}.\n"
        self.warn(msg)
        return 1

    def f_join(self, a, w):
        vals = self.args_of(a)
        if not vals:
            return ""
        return self.str(vals[0]).join(self.str(v) for v in vals[1:])

    def f_reverse(self, a, w):
        vals = self.args_of(a)
        if w:
            return list(reversed(vals))
        return "".join(self.str(v) for v in (vals or [self.get("$_")]))[::-1]

    def f_scalar(self, a, w):
        items = a[1] if a[0] == "list" else [a]
        return self.ev(items[0], False) if items else None

    def f_defined(self, a, w):
        items = a[1] if a[0] == "list" else [a]
        if not items:
            return 1 if self.get("$_") is not None else ""
        x = items[0]
        if x[0] == "call" or x[0] == "bareword":
            return 1 if x[1] in self.subs else ""
        if x[0] == "var" and x[1][0] == "@":
            return 1 if self.get(x[1]) else ""
        return 1 if self.ev(x) is not None else ""

    def f_undef(self, a, w):
        items = a[1] if a[0] == "list" else [a]
        if items:
            x = items[0]
            self.store(x, [] if x[0] == "var" and x[1][0] in "@%" else None)
        return None

    def f_exists(self, a, w):
        x = self.first(a, None) if False else None
        items = a[1] if a[0] == "list" else [a]
        n = items[0] if items else None
        if n is None:
            return ""
        if n[0] == "helem":
            return 1 if self.str(self.ev(n[2])) in self.get(n[1]) else ""
        if n[0] == "aelem":
            return 1 if int(self.num(self.ev(n[2]))) < len(self.get(n[1])) else ""
        if n[0] in ("call", "bareword"):
            return 1 if n[1] in self.subs else ""
        return 1 if x is not None else ""

    def f_delete(self, a, w):
        items = a[1] if a[0] == "list" else [a]
        n = items[0] if items else None
        if n and n[0] == "helem":
            return self.get(n[1]).pop(self.str(self.ev(n[2])), None)
        return None

    def f_keys(self, a, w):
        items = a[1] if a[0] == "list" else [a]
        n = items[0]
        h = self.get(n[1]) if n[0] == "var" and n[1][0] == "%" else self.ev(n)
        if isinstance(h, dict):
            return list(h.keys()) if w else len(h)
        if isinstance(h, list):
            return list(range(len(h))) if w else len(h)
        self.die("Experimental keys on scalar is now forbidden")

    def f_values(self, a, w):
        items = a[1] if a[0] == "list" else [a]
        n = items[0]
        h = self.get(n[1]) if n[0] == "var" and n[1][0] == "%" else self.ev(n)
        if isinstance(h, dict):
            return list(h.values()) if w else len(h)
        return list(h) if w else len(h)

    def f_each(self, a, w):
        return []

    def _arr_target(self, a):
        items = a[1] if a[0] == "list" else [a]
        if not items:
            return self.get("@ARGV" if self.lex[-1] is self.lex[0] else "@_"), []
        n = items[0]
        if n[0] == "var" and n[1][0] == "@":
            return self.get(n[1]), items[1:]
        if n[0] == "my" and n[1][0] == "var":
            self.ev(n)
            return self.get(n[1][1]), items[1:]
        r = self.ev(n)
        if isinstance(r, list):
            return r, items[1:]
        self.die("Type of arg 1 to push must be array (not constant item)")

    def f_push(self, a, w):
        arr, rest = self._arr_target(a)
        for x in rest:
            v = self.ev(x, True)
            arr.extend(v if isinstance(v, list) and self.is_listy(x) else [v])
            if len(arr) > 1_000_000:
                self.die("Out of memory!")
        return len(arr)

    def f_unshift(self, a, w):
        arr, rest = self._arr_target(a)
        new = []
        for x in rest:
            v = self.ev(x, True)
            new.extend(v if isinstance(v, list) and self.is_listy(x) else [v])
        arr[:0] = new
        return len(arr)

    def f_pop(self, a, w):
        arr, _ = self._arr_target(a)
        return arr.pop() if arr else None

    def f_shift(self, a, w):
        arr, _ = self._arr_target(a)
        return arr.pop(0) if arr else None

    def f_splice(self, a, w):
        arr, rest = self._arr_target(a)
        off = int(self.num(self.ev(rest[0]))) if rest else 0
        ln = int(self.num(self.ev(rest[1]))) if len(rest) > 1 else len(arr) - off
        rem = arr[off:off + ln]
        repl = []
        for x in rest[2:]:
            v = self.ev(x, True)
            repl.extend(v if isinstance(v, list) else [v])
        arr[off:off + ln] = repl
        return rem if w else (rem[-1] if rem else None)

    def f_chomp(self, a, w):
        items = a[1] if a[0] == "list" else [a]
        tgt = items[0] if items else ("var", "$_")
        if tgt[0] == "my":
            tgt = tgt[1]
        if tgt[0] == "assign":
            self.ev(tgt)
            tgt = tgt[2] if tgt[2][0] != "my" else tgt[2][1]
        if tgt[0] == "var" and tgt[1][0] == "@":
            arr = self.get(tgt[1])
            n = 0
            for i, v in enumerate(arr):
                s = self.str(v)
                if s.endswith("\n"):
                    arr[i] = s[:-1]
                    n += 1
            return n
        v = self.ev(tgt)
        if v is None:
            return 0
        s = self.str(v)
        if s.endswith("\n"):
            self.store(tgt, s[:-1])
            return 1
        return 0

    def f_chop(self, a, w):
        items = a[1] if a[0] == "list" else [a]
        tgt = items[0] if items else ("var", "$_")
        s = self.str(self.ev(tgt))
        self.store(tgt, s[:-1])
        return s[-1:] if s else ""

    def f_split(self, a, w):
        items = a[1] if a[0] == "list" else [a]
        if not items:
            pat, s, lim = " ", self.str(self.get("$_")), 0
        else:
            p0 = items[0]
            s = self.str(self.ev(items[1])) if len(items) > 1 else self.str(self.get("$_"))
            lim = int(self.num(self.ev(items[2]))) if len(items) > 2 else 0
            if p0[0] == "match":
                pat = self.str(self.ev(p0[2]))
                flags = p0[3]
            else:
                pat = self.str(self.ev(p0))
                flags = ""
            if pat != " ":
                r = self.rx(pat if pat else "(?!)", flags) if pat else None
                if r is None:
                    parts = list(s)
                else:
                    parts = r.split(s, maxsplit=max(lim - 1, 0) if lim > 0 else 0)
                    if parts and parts[0] == "" and r.match(s) and r.match(s).end() > 0:
                        pass
                if lim <= 0:
                    while parts and (parts[-1] == "" or parts[-1] is None):
                        parts.pop()
                return parts if w else len(parts)
        parts = s.split(None, lim - 1) if lim > 0 else s.split()
        return parts if w else len(parts)

    def f_index(self, a, w):
        v = self.args_of(a)
        s, t = self.str(v[0]), self.str(v[1] if len(v) > 1 else "")
        pos = int(self.num(v[2])) if len(v) > 2 else 0
        return s.find(t, max(pos, 0))

    def f_rindex(self, a, w):
        v = self.args_of(a)
        s, t = self.str(v[0]), self.str(v[1] if len(v) > 1 else "")
        return s.rfind(t) if len(v) < 3 else s.rfind(t, 0, int(self.num(v[2])) + len(t))

    def f_substr(self, a, w):
        v = self.args_of(a)
        s = self.str(v[0])
        off = int(self.num(v[1])) if len(v) > 1 else 0
        if off < 0:
            off = max(len(s) + off, 0)
        if len(v) > 2 and v[2] is not None:
            ln = int(self.num(v[2]))
            end = off + ln if ln >= 0 else len(s) + ln
            return s[off:end]
        return s[off:]

    def f_sprintf(self, a, w):
        v = self.args_of(a)
        return self.sprintf(self.str(v[0]) if v else "", v[1:])

    def f_lc_(self, a, w):
        return self.f_lc(a, w)

    def f_sort(self, a, w):
        v = self.args_of(a)
        return sorted(v, key=self.str)

    def mapgrep(self, n, want):
        _, kind, blk, a, line = n
        items = self.args_of(a)
        out = []
        if kind == "sort":
            import functools

            def cmp(x, y):
                self.scal["$a"], self.scal["$b"] = x, y
                r = self.exec_block(blk)
                return int(self.num(r))
            return sorted(items, key=functools.cmp_to_key(cmp))
        saved = self.get("$_")
        for x in items:
            self.tick()
            self.scal["$_"] = x
            r = self.exec_block(blk) if blk[0] == "block" else self.ev(blk)
            if kind == "grep":
                if self.true(r):
                    out.append(x)
            else:
                out.extend(r if isinstance(r, list) else [r])
        self.scal["$_"] = saved
        return out if want else len(out)

    def f_map(self, a, w):
        v = self.args_of(a)
        return v

    def f_grep(self, a, w):
        return self.args_of(a)

    def f_wantarray(self, a, w):
        return 1

    def f_getppid(self, a, w):
        return self.host.ppid

    def f_getlogin(self, a, w):
        return self.host.login

    def f_fork(self, a, w):
        return self.host.next_pid()

    def f_wait(self, a, w):
        return -1

    def f_waitpid(self, a, w):
        return -1

    def f_kill(self, a, w):
        v = self.args_of(a)
        if not v:
            return 0
        n = 0
        for pid in v[1:]:
            try:
                self.host.kill(int(self.num(pid)), 0)
                n += 1
            except Exception as e:
                self.scal["$!"] = getattr(e, "errno", None) or 1
        return n

    def f_system(self, a, w):
        v = self.args_of(a)
        if not v:
            return -1
        import shlex
        cmd = self.str(v[0]) if len(v) == 1 else shlex.join(self.str(x) for x in v)
        self.check_shell_exec(cmd)
        rc, _ = self.host_run(cmd, False)
        self.scal["$?"] = rc << 8
        return rc << 8

    def check_shell_exec(self, cmd):
        import shlex
        try:
            toks = shlex.split(cmd)
        except ValueError:
            return
        if self.host.has_pty and toks and toks[0].rsplit("/", 1)[-1] in ("sh", "bash", "dash") and \
                all(t in ("-i", "-l", "-p", "--login") for t in toks[1:]):
            raise PerlExec(toks)

    def f_exec(self, a, w):
        v = self.args_of(a)
        if not v:
            return ""
        import shlex
        if len(v) == 1:
            cmd = self.str(v[0])
            try:
                argv = shlex.split(cmd)
            except ValueError:
                argv = cmd.split()
            if re.search(r"[|&;<>$`]", cmd):
                self.flush_files()
                rc, _ = self.host_run(cmd, False)
                raise PerlExit(rc)
        else:
            argv = [self.str(x) for x in v]
        if not argv or not self.host.which(argv[0]):
            self.scal["$!"] = 2
            return ""
        raise PerlExec(argv)

    def f_print(self, a, w):
        return self.do_print(("print", "print", None, a, self.line))

    def f_printf(self, a, w):
        return self.do_print(("print", "printf", None, a, self.line))

    def f_open(self, a, w):
        items = a[1] if a[0] == "list" else [a]
        return self.do_open(items)

    def f_close(self, a, w):
        items = a[1] if a[0] == "list" else [a]
        if not items:
            return ""
        fh = self.ev(items[0]) if items[0][0] != "bareword" else self.fhs.get(items[0][1])
        return self.do_close(fh)

    def f_binmode(self, a, w):
        return 1

    def f_select(self, a, w):
        return "main::STDOUT"

    def f_eof(self, a, w):
        return 1

    def f_fileno(self, a, w):
        fh = self.first(a, None)
        return {"STDIN": 0, "STDOUT": 1, "STDERR": 2}.get(getattr(fh, "name", ""), 3)

    def f_unlink(self, a, w):
        n = 0
        for p in self.args_of(a):
            try:
                self.host.remove(self.str(p))
                n += 1
            except Exception as e:
                self.scal["$!"] = getattr(e, "errno", None) or 2
        return n

    def f_mkdir(self, a, w):
        v = self.args_of(a)
        try:
            self.host.mkdir(self.str(v[0] if v else self.get("$_")))
            return 1
        except Exception as e:
            self.scal["$!"] = getattr(e, "errno", None) or 2
            return ""

    def f_rmdir(self, a, w):
        try:
            self.host.rmdir(self.str(self.first(a)))
            return 1
        except Exception as e:
            self.scal["$!"] = getattr(e, "errno", None) or 2
            return ""

    def f_chdir(self, a, w):
        try:
            self.host.chdir(self.str(self.first(a)) or self.host.home)
            return 1
        except Exception as e:
            self.scal["$!"] = getattr(e, "errno", None) or 2
            return ""

    def f_chmod(self, a, w):
        v = self.args_of(a)
        n = 0
        for p in v[1:]:
            try:
                self.host.chmod(self.str(p), int(self.num(v[0])))
                n += 1
            except Exception as e:
                self.scal["$!"] = getattr(e, "errno", None) or 1
        return n

    def f_rename(self, a, w):
        v = self.args_of(a)
        try:
            self.host.rename(self.str(v[0]), self.str(v[1]))
            return 1
        except Exception as e:
            self.scal["$!"] = getattr(e, "errno", None) or 2
            return ""

    def f_umask(self, a, w):
        return 0o022

    def f_alarm(self, a, w):
        return 0

    def f_require(self, a, w):
        items = a[1] if a[0] == "list" else [a]
        if items and items[0][0] in ("bareword", "str"):
            self.do_use(("use", items[0][1], "use", None, self.line))
        return 1

    def f_do(self, a, w):
        return None

    def f_ref(self, a, w):
        v = self.first(a)
        if isinstance(v, list):
            return "SCALAR" if v and v[0] == "scalarref" else "ARRAY"
        if isinstance(v, dict):
            return "HASH"
        if isinstance(v, tuple) and v and v[0] == "code":
            return "CODE"
        if isinstance(v, Sock):
            return "IO::Socket::INET"
        if isinstance(v, FH):
            return "GLOB"
        return ""

    def f_getpwuid(self, a, w):
        uid = int(self.num(self.first(a)))
        for f in self.host.passwd():
            if f[2] == str(uid):
                return [f[0], f[1], int(f[2]), int(f[3]), "", "", f[4], f[5], f[6]] if w else f[0]
        return [] if w else None

    def f_getpwnam(self, a, w):
        n = self.str(self.first(a))
        for f in self.host.passwd():
            if f[0] == n:
                return [f[0], f[1], int(f[2]), int(f[3]), "", "", f[4], f[5], f[6]] if w else int(f[2])
        return [] if w else None

    def f_uname(self, a, w):
        k = self.host.kernel
        return ["Linux", self.host.hostname, k[0], k[1], "x86_64"]

    def f_caller(self, a, w):
        return [] if w else None

    def f_crypt(self, a, w):
        v = self.args_of(a)
        return self.str(v[1] if len(v) > 1 else "")[:2] + "xQ1KxfRz2a.Ik"

    def f_pack(self, a, w):
        v = self.args_of(a)
        return "".join(self.str(x) for x in v[1:])

    def f_unpack(self, a, w):
        return []

    def f_lock(self, a, w):
        return 1

    def f_utime(self, a, w):
        return len(self.args_of(a)) - 2

    # ---- sockets
    def f_getprotobyname(self, a, w):
        n = self.str(self.first(a))
        return {"tcp": 6, "udp": 17, "icmp": 1}.get(n, None)

    def f_inet_aton(self, a, w):
        h = self.str(self.first(a))
        ip = self.host.resolve(h)
        return None if ip is None else ("ip", ip)

    def f_inet_ntoa(self, a, w):
        v = self.first(a)
        return v[1] if isinstance(v, tuple) and v and v[0] == "ip" else ""

    def f_gethostbyname(self, a, w):
        ip = self.host.resolve(self.str(self.first(a)))
        if ip is None:
            return [] if w else None
        return [self.str(self.first(a)), "", 2, 4, ("ip", ip)] if w else ("ip", ip)

    def f_sockaddr_in(self, a, w):
        v = self.args_of(a)
        if len(v) == 1:
            return [0, ("ip", "0.0.0.0")]
        return ("sin", int(self.num(v[0])), v[1])

    def f_pack_sockaddr_in(self, a, w):
        return self.f_sockaddr_in(a, w)

    def f_socket(self, a, w):
        items = a[1] if a[0] == "list" else [a]
        s = FH("SOCK", "sock")
        s.sock = Sock()
        if items:
            t = items[0]
            if t[0] in ("fh", "bareword"):
                self.fhs[t[1]] = s
            else:
                self.store(t, s)
        return 1

    def f_setsockopt(self, a, w):
        return 1

    def _connect(self, ip, port):
        if ip is None:
            self.scal["$!"] = 22
            return False
        if self.host.is_local(ip):
            if port == 22:
                return True
            self.scal["$!"] = 111
            return False
        self.sleep(random.uniform(129.5, 131.5))
        self.scal["$!"] = 110
        return False

    def f_connect(self, a, w):
        v = self.args_of(a)
        if len(v) < 2:
            self.die("Not enough arguments for connect")
        fh, addr = v[0], v[1]
        if isinstance(fh, str):
            fh = self.fhs.get(fh)
        if not (isinstance(addr, tuple) and addr and addr[0] == "sin"):
            self.scal["$!"] = 22
            return ""
        ipv = addr[2]
        ip = ipv[1] if isinstance(ipv, tuple) and ipv and ipv[0] == "ip" else None
        ok = self._connect(ip, addr[1])
        if ok and isinstance(fh, FH) and fh.sock:
            fh.sock.connected = (ip, addr[1])
        return 1 if ok else ""

    def f_bind(self, a, w):
        v = self.args_of(a)
        addr = v[1] if len(v) > 1 else None
        if isinstance(addr, tuple) and addr and addr[0] == "sin" and 0 < addr[1] < 1024 and not self.host.is_root:
            self.scal["$!"] = 13
            return ""
        return 1

    def f_listen(self, a, w):
        return 1

    def f_accept(self, a, w):
        self.sleep(10 ** 8)
        return ""

    def f_shutdown(self, a, w):
        return 1

    def f_send(self, a, w):
        return ""

    def f_recv(self, a, w):
        return None

    def f_syswrite(self, a, w):
        v = self.args_of(a)
        fh = v[0] if v else None
        s = self.str(v[1]) if len(v) > 1 else ""
        return len(s) if self.true(self.fh_write(fh, s)) else None

    def f_sysread(self, a, w):
        return 0

    def f_read(self, a, w):
        return 0

    def method(self, n, want):
        _, obj, m, args, line = n
        self.line = line
        o = self.ev(obj)
        if isinstance(o, str) and o in self.fhs and m in ("autoflush", "fdopen", "printflush", "flush", "close", "print", "printf", "say", "binmode"):
            o = self.fhs[o]
        if isinstance(o, str):
            cls = o
            if cls in ("IO::Socket::INET", "IO::Socket::IP", "IO::Socket") and m == "new":
                if not (self.hsh["%INC"].get("IO/Socket/INET.pm") or self.hsh["%INC"].get("IO/Socket.pm") or
                        self.hsh["%INC"].get("IO.pm") or self.hsh["%INC"].get("IO/Socket/IP.pm")):
                    self.die(f"Can't locate object method \"new\" via package \"{cls}\" (perhaps you forgot to load \"{cls}\"?)")
                kv = self.args_of(args)
                if len(kv) == 1:
                    kv = ["PeerAddr", kv[0]]
                d = {self.str(kv[i]).lstrip("-"): kv[i + 1] for i in range(0, len(kv) - 1, 2)}
                peer = self.str(d.get("PeerAddr") or d.get("PeerHost") or "")
                port = d.get("PeerPort")
                if ":" in peer and port is None:
                    peer, port = peer.rsplit(":", 1)
                if not peer:
                    s = FH("SOCK", "sock")
                    s.sock = Sock()
                    return s
                ip = self.host.resolve(peer)
                try:
                    p = int(self.num(port))
                except Exception:
                    p = 0
                if ip is None:
                    self.scal["$@"] = f"IO::Socket::INET: Bad hostname '{peer}'"
                    self.scal["$!"] = 22
                    return None
                if "Timeout" in d and not self.host.is_local(ip):
                    self.sleep(max(self.num(d["Timeout"]), 0))
                    self.scal["$@"] = "IO::Socket::INET: connect: timeout"
                    self.scal["$!"] = 110
                    return None
                if self._connect(ip, p):
                    s = FH("SOCK", "sock")
                    s.sock = Sock()
                    s.sock.connected = (ip, p)
                    return s
                self.scal["$@"] = f"IO::Socket::INET: connect: {ERRSTR.get(self.scal['$!'], '')}"
                return None
            if m in ("new",) and cls in ("IO::Handle", "IO::File", "FileHandle"):
                return FH("GEN0", "closed")
            if m == "VERSION":
                return "1.49"
            if self.host.perl_module_exists(cls) and cls not in self.hsh["%INC"].values():
                self.die(f"Can't locate object method \"{m}\" via package \"{cls}\" (perhaps you forgot to load \"{cls}\"?)")
            self.die(f"Can't locate object method \"{m}\" via package \"{cls}\" (perhaps you forgot to load \"{cls}\"?)")
        if o is None:
            self.die(f"Can't call method \"{m}\" on an undefined value")
        if isinstance(o, FH):
            if m in ("autoflush", "binmode", "flush", "printflush", "blocking"):
                return 1
            if m == "fdopen":
                v = self.args_of(args)
                src = v[0] if v else None
                if isinstance(src, FH) and src.kind == "sock":
                    return 1 if src.sock and src.sock.connected else ""
                return ""
            if m in ("print", "printf", "say"):
                return self.do_print(("print", m, ("fhval", o), args, line)) if False else \
                    self.fh_write(o, ("".join(self.str(x) for x in self.args_of(args)) + ("\n" if m == "say" else ""))
                                  if m != "printf" else self.sprintf(self.str(self.args_of(args)[0]), self.args_of(args)[1:]))
            if m == "close":
                return self.do_close(o)
            if m in ("getline",):
                return self.fh_read(o, False) if o.kind != "sock" else self.readline("$__", False)
            if m in ("send", "syswrite"):
                return "" if not (o.sock and o.sock.connected) else len(self.str(self.args_of(args)[0]))
            if m in ("recv", "sysread"):
                if o.sock and o.sock.connected:
                    self.sleep(10 ** 8)
                return None
            if m in ("peerhost", "peeraddr"):
                return o.sock.connected[0] if o.sock and o.sock.connected else None
            if m == "connected":
                return 1 if o.sock and o.sock.connected else None
            if m == "opened":
                return 1 if o.open else ""
            if m == "fileno":
                return 3
            self.die(f"Can't locate object method \"{m}\" via package \"IO::Socket::INET\"" if o.kind == "sock" else
                     f"Can't locate object method \"{m}\" via package \"IO::File\"")
        if isinstance(o, tuple) and o and o[0] == "code":
            return self.call_code(o, self.args_of(args), want)
        self.die(f"Can't call method \"{m}\" without a package or object reference")


LIST_RETURNING = {"split", "reverse", "sort", "keys", "values", "localtime", "gmtime", "map", "grep", "splice",
                  "getpwuid", "getpwnam", "uname", "gethostbyname", "caller", "unpack", "times", "sockaddr_in"}
SOCKET_CONSTS = {"PF_INET": 2, "AF_INET": 2, "SOCK_STREAM": 1, "SOCK_DGRAM": 2, "SOL_SOCKET": 1, "SO_REUSEADDR": 2,
                 "INADDR_ANY": ("ip", "0.0.0.0"), "IPPROTO_TCP": 6, "SOMAXCONN": 4096, "PF_UNIX": 1, "AF_UNIX": 1,
                 "O_RDONLY": 0, "O_WRONLY": 1, "O_RDWR": 2, "O_CREAT": 64, "WNOHANG": 1, "LOCK_EX": 2}


def _str_inc(s):
    if s is None or s == "":
        return 1
    if not re.fullmatch(r"[a-zA-Z]*[0-9]*", s):
        return 1
    chars = list(s)
    i = len(chars) - 1
    while i >= 0:
        c = chars[i]
        if c == "z":
            chars[i] = "a"
        elif c == "Z":
            chars[i] = "A"
        elif c == "9":
            chars[i] = "0"
        else:
            chars[i] = chr(ord(c) + 1)
            return "".join(chars)
        i -= 1
    first = s[0]
    return ("a" if first == "z" else "A" if first == "Z" else "1") + "".join(chars)
