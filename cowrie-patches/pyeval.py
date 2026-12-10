# lab realism patch 2026-12-10 (round 8): a small, SAFE Python 3.11 evaluator for python3 one-liners.
# Nothing the visitor types is ever compiled or executed by the host Python: source is parsed with ast and walked by
# this interpreter. Values are plain data (int/str/bytes/list/dict/...) or the wrapper classes below; attribute access
# on real objects goes through explicit per-type whitelists (no dunders, no str.format attribute traversal), so there
# is no path to host modules, files, sockets or processes. Everything with side effects goes through `host`
# (pyperl.PyHost): the honeypot's fake filesystem, the fake shell, fake sockets. Runs in a worker thread.
# Limits: step budget (then it "keeps running" until Ctrl-C, like a long loop would), big-number / big-string guards,
# a virtual clock so timing loops report CPython-like durations.
from __future__ import annotations

commands: dict = {}  # helper module: no commands of its own (listed in command_modules for loading)

import ast
import base64
import binascii
import datetime as _dt
import hashlib
import json
import math
import posixpath
import random
import re
import string
import time
import uuid as _uuid
import zlib

commands: dict = {}

PY_VER = "3.11.2"
SYS_VERSION = "3.11.2 (main, Mar 13 2023, 12:18:29) [GCC 12.2.0]"
BANNER = (f"Python {SYS_VERSION} on linux\n"
          "Type \"help\", \"copyright\", \"credits\" or \"license\" for more information.\n")
MAX_STEPS = 1_500_000
MAX_SEQ = 5_000_000
MAX_STR = 50_000_000
NS_PER_STEP = 30e-9

BUILTIN_MODULES = set("_abc _ast _bisect _blake2 _codecs _collections _csv _datetime _elementtree _functools _heapq _io "
                      "_locale _md5 _operator _pickle _posixsubprocess _random _sha1 _sha256 _sha3 _sha512 _signal "
                      "_socket _sre _stat _statistics _string _struct _symtable _thread _tracemalloc _warnings _weakref "
                      "array atexit binascii builtins cmath errno faulthandler fcntl gc grp itertools marshal math "
                      "posix pwd pyexpat select spwd sys syslog time unicodedata xxsubtype zlib".split())
FROZEN = {"abc", "codecs", "io", "_collections_abc", "_sitebuiltins", "genericpath", "ntpath", "posixpath", "os",
          "site", "stat", "importlib.util", "importlib.machinery", "runpy", "__hello__", "__phello__", "zipimport"}


# =============================================================================================== exceptions
class ExcClass:
    def __init__(self, name, base=None, module=None):
        self.name, self.base, self.module = name, base, module

    def __repr__(self):
        return f"<class '{self.module + '.' if self.module else ''}{self.name}'>"

    def issub(self, other) -> bool:
        c = self
        while c is not None:
            if c is other:
                return True
            c = c.base
        return False

    def qual(self):
        return f"{self.module}.{self.name}" if self.module else self.name


EXC: dict = {}


def _e(name, base, module=None):
    EXC[name] = ExcClass(name, EXC.get(base) if base else None, module)
    return EXC[name]


for _n, _b in [("BaseException", None), ("Exception", "BaseException"), ("SystemExit", "BaseException"),
               ("KeyboardInterrupt", "BaseException"), ("GeneratorExit", "BaseException"),
               ("ArithmeticError", "Exception"), ("ZeroDivisionError", "ArithmeticError"),
               ("OverflowError", "ArithmeticError"), ("FloatingPointError", "ArithmeticError"),
               ("LookupError", "Exception"), ("IndexError", "LookupError"), ("KeyError", "LookupError"),
               ("OSError", "Exception"), ("FileNotFoundError", "OSError"), ("PermissionError", "OSError"),
               ("FileExistsError", "OSError"), ("IsADirectoryError", "OSError"), ("NotADirectoryError", "OSError"),
               ("TimeoutError", "OSError"), ("ConnectionError", "OSError"), ("ConnectionRefusedError", "ConnectionError"),
               ("ConnectionResetError", "ConnectionError"), ("BrokenPipeError", "ConnectionError"),
               ("ConnectionAbortedError", "ConnectionError"), ("BlockingIOError", "OSError"),
               ("InterruptedError", "OSError"), ("ChildProcessError", "OSError"), ("ProcessLookupError", "OSError"),
               ("ValueError", "Exception"), ("UnicodeError", "ValueError"), ("UnicodeDecodeError", "UnicodeError"),
               ("UnicodeEncodeError", "UnicodeError"), ("TypeError", "Exception"), ("NameError", "Exception"),
               ("UnboundLocalError", "NameError"), ("AttributeError", "Exception"), ("ImportError", "Exception"),
               ("ModuleNotFoundError", "ImportError"), ("RuntimeError", "Exception"), ("RecursionError", "RuntimeError"),
               ("NotImplementedError", "RuntimeError"), ("StopIteration", "Exception"), ("AssertionError", "Exception"),
               ("EOFError", "Exception"), ("MemoryError", "Exception"), ("SyntaxError", "Exception"),
               ("IndentationError", "SyntaxError"), ("BufferError", "Exception"), ("ReferenceError", "Exception"),
               ("SystemError", "Exception"), ("Warning", "Exception"), ("UserWarning", "Warning"),
               ("DeprecationWarning", "Warning")]:
    _e(_n, _b)
EXC["IOError"] = EXC["OSError"]
EXC["EnvironmentError"] = EXC["OSError"]
GAIERROR = ExcClass("gaierror", EXC["OSError"], "socket")
HERROR = ExcClass("herror", EXC["OSError"], "socket")
CALLEDPROC = ExcClass("CalledProcessError", EXC["Exception"], "subprocess")
JSONERR = ExcClass("JSONDecodeError", EXC["ValueError"], "json.decoder")
URLERROR = ExcClass("URLError", EXC["OSError"], "urllib.error")
BINERR = ExcClass("Error", EXC["ValueError"], "binascii")
REERR = ExcClass("error", EXC["Exception"], "re")
ERRNO = {1: "Operation not permitted", 2: "No such file or directory", 3: "No such process", 9: "Bad file descriptor",
         13: "Permission denied", 17: "File exists", 20: "Not a directory", 21: "Is a directory", 28: "No space left on device",
         39: "Directory not empty", 104: "Connection reset by peer", 107: "Transport endpoint is not connected",
         110: "Connection timed out", 111: "Connection refused", 113: "No route to host", 32: "Broken pipe",
         22: "Invalid argument", 98: "Address already in use", 99: "Cannot assign requested address"}
ERRNO_CLS = {2: "FileNotFoundError", 13: "PermissionError", 1: "PermissionError", 17: "FileExistsError",
             21: "IsADirectoryError", 20: "NotADirectoryError", 110: "TimeoutError", 111: "ConnectionRefusedError",
             104: "ConnectionResetError", 32: "BrokenPipeError", 3: "ProcessLookupError"}


class ExcInst:
    def __init__(self, cls, args=(), **attrs):
        self.cls = cls
        self.args = tuple(args)
        self.attrs = attrs

    def __str__(self):
        if "strerror" in self.attrs and self.attrs.get("errno") is not None:
            s = f"[Errno {self.attrs['errno']}] {self.attrs['strerror']}"
            if self.attrs.get("filename") is not None:
                s += f": {self.attrs['filename']!r}"
            return s
        if self.cls.issub(EXC["KeyError"]) and len(self.args) == 1:
            return repr(self.args[0])
        if not self.args:
            return ""
        if len(self.args) == 1:
            return pstr(self.args[0])
        return prepr(self.args)

    def __repr__(self):
        return f"{self.cls.name}({', '.join(prepr(a) for a in self.args)})"


class PyExc(Exception):
    """A Python-level exception travelling through the interpreter."""

    def __init__(self, inst, tb=None):
        super().__init__()
        self.inst = inst
        self.tb = tb or []


def mkexc(name, *args, **attrs):
    cls = EXC[name] if isinstance(name, str) else name
    return PyExc(ExcInst(cls, args, **attrs))


def oserr(errno, filename=None, cls=None):
    name = cls or ERRNO_CLS.get(errno, "OSError")
    msg = ERRNO.get(errno, "Unknown error")
    a = (errno, msg) if filename is None else (errno, msg, filename)
    return PyExc(ExcInst(EXC[name] if isinstance(name, str) else name, a, errno=errno, strerror=msg, filename=filename))


class Exit(Exception):
    def __init__(self, code):
        super().__init__()
        self.code = code


class ExecReplace(Exception):
    """The process image is replaced (pty.spawn of a shell, os.exec*)."""

    def __init__(self, argv):
        super().__init__()
        self.argv = argv


class Interrupt(Exception):
    """^C arrived while the worker was blocked (sleep, input, a hung computation)."""


class Abort(BaseException):
    """The session is gone: unwind the worker silently."""


class Hang(Exception):
    """Budget exhausted: behave like a long-running computation (Ctrl-C ends it)."""


class _Break(Exception):
    pass


class _Continue(Exception):
    pass


class _Return(Exception):
    def __init__(self, v):
        super().__init__()
        self.v = v


# =============================================================================================== value wrappers
def _addr():
    return "0x7f" + "".join(random.choice("0123456789abcdef") for _ in range(9)) + "0"


class Module:
    def __init__(self, name, attrs=None, origin=None):
        self.name, self.attrs, self.origin = name, attrs or {}, origin

    def __repr__(self):
        if self.name in BUILTIN_MODULES:
            return f"<module '{self.name}' (built-in)>"
        if self.name in FROZEN:
            return f"<module '{self.name}' (frozen)>"
        return f"<module '{self.name}' from '{self.origin or '/usr/lib/python3.11/' + self.name.replace('.', '/') + '.py'}'>"


class Builtin:
    def __init__(self, name, fn, owner=None, kind="function"):
        self.name, self.fn, self.owner, self.kind = name, fn, owner, kind

    def __repr__(self):
        if self.kind == "method" and self.owner is not None:
            return f"<built-in method {self.name} of {type(self.owner).__name__} object at {_addr()}>"
        return f"<built-in function {self.name}>"


class TypeObj:
    def __init__(self, name, pytype=None, fn=None, module=None):
        self.name, self.pytype, self.fn, self.module = name, pytype, fn, module

    def __repr__(self):
        return f"<class '{self.module + '.' if self.module else ''}{self.name}'>"


class Func:
    def __init__(self, node, frame, name, defaults, kwdefaults, is_lambda=False):
        self.node, self.frame, self.name = node, frame, name
        self.defaults, self.kwdefaults, self.is_lambda = defaults, kwdefaults, is_lambda
        self.attrs = {}

    def __repr__(self):
        return f"<function {'<lambda>' if self.is_lambda else self.name} at {_addr()}>"


class BoundMeth:
    def __init__(self, func, obj):
        self.func, self.obj = func, obj

    def __repr__(self):
        return f"<bound method {getattr(self.func, 'name', '?')} of {prepr(self.obj)}>"


class ClassObj:
    def __init__(self, name, bases, ns):
        self.name, self.bases, self.ns = name, bases, ns

    def __repr__(self):
        return f"<class '__main__.{self.name}'>"

    def lookup(self, k):
        if k in self.ns:
            return self.ns[k], True
        for b in self.bases:
            if isinstance(b, ClassObj):
                v, ok = b.lookup(k)
                if ok:
                    return v, True
        return None, False

    def exc_base(self):
        for b in self.bases:
            if isinstance(b, ExcClass):
                return b
            if isinstance(b, ClassObj):
                e = b.exc_base()
                if e:
                    return e
        return None


class Inst:
    def __init__(self, cls, it=None):
        self.cls, self.attrs, self.it = cls, {}, it

    def __repr__(self):
        return f"<__main__.{self.cls.name} object at {_addr()}>"


class StructSeq(tuple):
    """sys.version_info, os.uname(), time.struct_time, os.stat_result ... extra = attributes that are not part of the
    tuple (os.stat_result: float st_atime/st_mtime/st_ctime, *_ns, st_blocks, st_blksize, st_rdev)."""
    _extra = None

    def __new__(cls, name, fields, values, extra=None):
        o = super().__new__(cls, values)
        o._name, o._fields = name, fields
        o._extra = extra
        return o

    def __getattr__(self, name):  # host-side code (os.path.getsize ...) reads fields as attributes too
        if name.startswith("_"):
            raise AttributeError(name)
        ex = self._extra
        if ex and name in ex:
            return ex[name]
        if name in self._fields:
            return self[self._fields.index(name)]
        raise AttributeError(name)

    def __repr__(self):
        return f"{self._name}(" + ", ".join(f"{f}={prepr(v)}" for f, v in zip(self._fields, self)) + ")"

    __str__ = __repr__


class Environ(dict):
    def __repr__(self):
        return "environ({" + ", ".join(f"{k!r}: {v!r}" for k, v in self.items()) + "})"


class NS:
    """A plain record (CompletedProcess, stat_result-ish, pwd entries)."""

    def __init__(self, rname, fields, **kw):
        self._rname, self._fields = rname, fields
        self.__dict__.update(kw)

    def __repr__(self):
        return f"{self._rname}(" + ", ".join(f"{f}={prepr(getattr(self, f))}" for f in self._fields) + ")"


# =============================================================================================== repr / str
def prepr(v) -> str:
    if isinstance(v, str):
        return repr(v)
    if isinstance(v, (list,)):
        return "[" + ", ".join(prepr(x) for x in v) + "]"
    if isinstance(v, StructSeq):
        return repr(v)
    if isinstance(v, tuple):
        return "(" + ", ".join(prepr(x) for x in v) + ("," if len(v) == 1 else "") + ")"
    if isinstance(v, Environ):
        return repr(v)
    if isinstance(v, dict):
        return "{" + ", ".join(f"{prepr(k)}: {prepr(x)}" for k, x in v.items()) + "}"
    if isinstance(v, (set, frozenset)):
        if not v:
            return "set()" if isinstance(v, set) else "frozenset()"
        s = "{" + ", ".join(prepr(x) for x in v) + "}"
        return s if isinstance(v, set) else f"frozenset({s})"
    if isinstance(v, ExcInst):
        return repr(v)
    if isinstance(v, Inst):
        return prepr_obj(v.it, v) if v.it is not None else repr(v)
    return repr(v)


def pstr(v) -> str:
    if isinstance(v, str):
        return v
    if isinstance(v, ExcInst):
        return str(v)
    if isinstance(v, (list, tuple, dict, set, frozenset)) and not isinstance(v, StructSeq):
        return prepr(v)
    return str(v) if not isinstance(v, (Module, Builtin, TypeObj, Func, ClassObj, Inst, BoundMeth, ExcClass)) else repr(v)


def tname(v) -> str:
    if isinstance(v, Module):
        return "module"
    if isinstance(v, (Builtin,)):
        return "builtin_function_or_method"
    if isinstance(v, Func):
        return "function"
    if isinstance(v, BoundMeth):
        return "method"
    if isinstance(v, (TypeObj, ClassObj, ExcClass)):
        return "type"
    if isinstance(v, Inst):
        return v.cls.name
    if isinstance(v, ExcInst):
        return v.cls.name
    if isinstance(v, StructSeq):
        return v._name.split(".")[-1]
    if isinstance(v, NS):
        return v._rname
    if isinstance(v, Environ):
        return "_Environ"
    if hasattr(v, "PYTYPE"):
        return v.PYTYPE
    return type(v).__name__


# =============================================================================================== safe attribute whitelists
STR_M = set("capitalize casefold center count encode endswith expandtabs find format format_map index isalnum isalpha "
            "isascii isdecimal isdigit isidentifier islower isnumeric isprintable isspace istitle isupper join ljust "
            "lower lstrip partition removeprefix removesuffix replace rfind rindex rjust rpartition rsplit rstrip split "
            "splitlines startswith strip swapcase title translate upper zfill".split())
BYTES_M = set("capitalize center count decode endswith expandtabs find hex index isalnum isalpha isascii isdigit "
              "islower isspace istitle isupper join ljust lower lstrip partition removeprefix removesuffix replace "
              "rfind rindex rjust rpartition rsplit rstrip split splitlines startswith strip swapcase title upper "
              "zfill".split())
LIST_M = set("append clear copy count extend index insert pop remove reverse sort".split())
DICT_M = set("clear copy get items keys pop popitem setdefault update values".split())
SET_M = set("add clear copy difference difference_update discard intersection intersection_update isdisjoint "
            "issubset issuperset pop remove symmetric_difference union update".split())
TUPLE_M = {"count", "index"}
INT_M = {"bit_length", "to_bytes", "conjugate", "as_integer_ratio", "bit_count"}
INT_A = {"real", "imag", "numerator", "denominator"}
FLOAT_M = {"is_integer", "hex", "conjugate", "as_integer_ratio"}
DT_A = set("year month day hour minute second microsecond tzinfo days seconds microseconds".split())
DT_M = set("strftime isoformat timestamp date time weekday isoweekday replace ctime total_seconds timetuple "
           "astimezone utctimetuple".split())
MATCH_M = {"group", "groups", "groupdict", "span", "start", "end"}
PAT_M = {"search", "match", "fullmatch", "findall", "finditer", "sub", "subn", "split"}
UUID_A = {"hex", "int", "version", "bytes", "urn"}


class SafeFormatter(string.Formatter):
    def __init__(self, it=None):
        super().__init__()
        self.it = it

    def get_field(self, field_name, args, kwargs):
        first, rest = field_name, ""
        m = re.match(r"^([^.\[]*)(.*)$", field_name)
        if m:
            first, rest = m.group(1), m.group(2)
        obj = self.get_value(int(first) if first.isdigit() else first, args, kwargs) if first != "" else \
            self.get_value(0, args, kwargs)
        for part in re.findall(r"\.[^.\[]+|\[[^\]]*\]", rest):
            if part.startswith("."):
                if self.it is None:
                    raise mkexc("AttributeError", f"'{tname(obj)}' object has no attribute '{part[1:]}'")
                obj = self.it.getattr(obj, part[1:])
                continue
            key = part[1:-1]
            obj = obj[int(key)] if key.isdigit() else obj[key]
        return obj, first

    def format_field(self, value, spec):
        if isinstance(value, (int, float, str, bytes, complex, _dt.date, _dt.timedelta)):
            return format(value, spec)
        if self.it is not None and not spec:
            return pstr_obj(self.it, value)
        if spec:
            raise mkexc("TypeError", f"unsupported format string passed to {tname(value)}.__format__")
        return pstr(value)

    def convert_field(self, value, conversion):
        if conversion == "r":
            return prepr(value)
        if conversion == "s":
            return pstr(value)
        if conversion == "a":
            return ascii(value)
        return value


SAFEFMT = SafeFormatter()


def guard_size(n):
    if isinstance(n, int) and n > MAX_STR:
        raise mkexc("MemoryError")


# =============================================================================================== frames
class Frame:
    def __init__(self, name, parent=None, globs=None, filename="<string>"):
        self.name = name
        self.vars = {}
        self.parent = parent  # enclosing function scope (closures)
        self.globs = globs if globs is not None else self.vars
        self.globals_decl = set()
        self.nonlocal_decl = set()
        self.filename = filename
        self.line = 1


# =============================================================================================== interpreter
class Interp:
    def __init__(self, host, filename="<string>", argv=None, src=""):
        self.host = host
        self.filename = filename
        self.src_lines = src.splitlines()
        self.steps = 0
        self.vclock = 0.0  # virtual seconds of CPU work done so far
        self.t0 = time.time()
        self.depth = 0
        self.argv = argv or ["-c"]
        self.modules = {}
        self.main = Frame("<module>", None, None, filename)
        self.main.vars["__name__"] = "__main__"
        self.main.vars["__builtins__"] = Module("builtins")
        self.main.vars["__doc__"] = None
        self.stdout = StdStream(self, "out", "<stdout>")
        self.stderr = StdStream(self, "err", "<stderr>")
        self.stdin = StdIn(self)
        self.builtins = make_builtins(self)
        self.fmt = SafeFormatter(self)

    # ---- time / host plumbing
    sock_default_timeout = None

    def now(self):
        return time.time()

    def cost(self, secs):
        """CPU work the real CPython would spend: paid for by actually waiting (so timings look right)."""
        self.vclock += secs
        self.debt += secs
        if self.debt > 0.05:
            d, self.debt = self.debt, 0.0
            self.sleep(d)

    debt = 0.0

    def sleep(self, s):
        if isinstance(s, bool) or not isinstance(s, (int, float)):
            raise mkexc("TypeError", f"'{tname(s)}' object cannot be interpreted as an integer")
        if s < 0:
            raise mkexc("ValueError", "sleep length must be non-negative")
        try:
            self.host.sleep(float(s))
        except Interrupt:
            raise mkexc("KeyboardInterrupt")

    def hang(self):
        """Something that would run (nearly) forever: wait for ^C like the real process would."""
        self.sleep(10 ** 8)
        raise mkexc("KeyboardInterrupt")

    def tick(self, n=1):
        self.steps += n
        h = self.host
        if h.dead:
            raise Abort()
        if h.interrupted:
            h.interrupted = False
            raise mkexc("KeyboardInterrupt")
        if self.steps > MAX_STEPS:
            self.hang()

    def system(self, cmd):
        if not isinstance(cmd, str):
            raise mkexc("TypeError", f"system() argument 'command' must be str, not {tname(cmd)}")
        rc, _ = self.run_cmd(cmd, True, capture=False)
        return (rc & 0xFF) << 8

    def run_cmd(self, args, shell, capture=False):
        import shlex
        h = self.host
        if isinstance(args, (bytes,)):
            args = args.decode()
        if isinstance(args, (list, tuple)):
            argv = [x.decode() if isinstance(x, bytes) else pstr(x) for x in args]
            if not argv:
                raise mkexc("IndexError", "list index out of range")
            line = argv[0] if shell else shlex.join(argv)
            prog = None if shell else argv[0]
        elif isinstance(args, str):
            line = args
            prog = None if shell else args
        else:
            raise mkexc("TypeError", f"expected str, bytes or os.PathLike object, not {tname(args)}")
        if prog is not None and not h.which(prog):
            raise oserr(2, prog)
        try:
            toks = shlex.split(line)
        except ValueError:
            toks = []
        if (not capture and h.has_pty and toks and toks[0].rsplit("/", 1)[-1] in ("sh", "bash", "dash", "rbash")
                and all(t in ("-i", "-l", "-p", "--login", "-li", "-il", "-pi", "-ip") for t in toks[1:])):
            raise ExecReplace(toks)
        try:
            return h.run_shell(line, capture)
        except Interrupt:
            raise mkexc("KeyboardInterrupt")

    def do_exec(self, kind, f, a):
        if kind == "spawn":
            argv = [a[0]] if isinstance(a[0], str) else [pstr(x) for x in a[0]]
        elif kind in ("execv", "execve", "execvp", "execvpe"):
            lst = list(a[0]) if a else []
            if not lst:
                raise mkexc("ValueError", f"{kind}() arg 2 must not be empty")
            argv = [pstr(f)] + [pstr(x) for x in lst[1:]]
        else:
            rest = list(a[:-1]) if kind in ("execle", "execlpe") else list(a)
            argv = [pstr(f)] + [pstr(x) for x in rest[1:]]
        if not self.host.which(argv[0]):
            raise oserr(2)
        raise ExecReplace(argv)

    # ---- running
    def run(self, src):
        tree = ast.parse(src, self.filename)
        self.src_lines = src.splitlines()
        self.block(tree.body, self.main)

    def block(self, body, fr):
        for st in body:
            self.stmt(st, fr)

    def stmt(self, st, fr):
        self.tick()
        self.vclock += NS_PER_STEP
        fr.line = getattr(st, "lineno", fr.line)
        try:
            try:
                self._stmt(st, fr)
            except Hang:
                self.hang()
            except RecursionError:
                raise mkexc("RecursionError", "maximum recursion depth exceeded")
        except PyExc as e:
            if not e.tb or e.tb[0][0] is not fr:
                e.tb.insert(0, (fr, fr.line, st))
            raise

    def _stmt(self, st, fr):
        T = type(st)
        if T is ast.Expr:
            self.ev(st.value, fr)
        elif T is ast.Assign:
            v = self.ev(st.value, fr)
            for t in st.targets:
                self.assign(t, v, fr)
        elif T is ast.AugAssign:
            if isinstance(st.target, ast.Name):
                cur = self.lookup(st.target.id, fr)
            else:
                cur = self.ev(st.target, fr)
            self.assign(st.target, self.binop(st.op, cur, self.ev(st.value, fr), inplace=True), fr)
        elif T is ast.AnnAssign:
            if st.value is not None:
                self.assign(st.target, self.ev(st.value, fr), fr)
        elif T is ast.If:
            self.block(st.body if truth(self.ev(st.test, fr)) else st.orelse, fr)
        elif T is ast.For:
            it = self.iterate(self.ev(st.iter, fr))
            broke = False
            for x in it:
                self.tick()
                self.assign(st.target, x, fr)
                try:
                    self.block(st.body, fr)
                except _Break:
                    broke = True
                    break
                except _Continue:
                    continue
            if not broke:
                self.block(st.orelse, fr)
        elif T is ast.While:
            broke = False
            while truth(self.ev(st.test, fr)):
                self.tick()
                try:
                    self.block(st.body, fr)
                except _Break:
                    broke = True
                    break
                except _Continue:
                    continue
            if not broke:
                self.block(st.orelse, fr)
        elif T is ast.Break:
            raise _Break()
        elif T is ast.Continue:
            raise _Continue()
        elif T is ast.Pass:
            pass
        elif T is ast.Import:
            for a in st.names:
                mod = self.import_mod(a.name)
                if a.asname:
                    self.setvar(a.asname, mod, fr)
                else:
                    top = a.name.split(".")[0]
                    self.setvar(top, self.import_mod(top), fr)
        elif T is ast.ImportFrom:
            if st.level:
                raise mkexc("ImportError", "attempted relative import with no known parent package")
            mod = self.import_mod(st.module)
            for a in st.names:
                if a.name == "*":
                    for k, v in mod.attrs.items():
                        if not k.startswith("_"):
                            self.setvar(k, v, fr)
                    continue
                if a.name in mod.attrs:
                    v = mod.attrs[a.name]
                else:
                    try:
                        v = self.import_mod(f"{st.module}.{a.name}")
                    except PyExc:
                        raise mkexc("ImportError", f"cannot import name '{a.name}' from '{st.module}' ({mod.origin or '/usr/lib/python3.11/' + st.module.replace('.', '/') + '.py'})")
                self.setvar(a.asname or a.name, v, fr)
        elif T in (ast.FunctionDef, ast.AsyncFunctionDef):
            f = self.make_func(st, fr)
            for d in reversed(st.decorator_list):
                f = self.call(self.ev(d, fr), [f], {})
            self.setvar(st.name, f, fr)
        elif T is ast.ClassDef:
            bases = [self.ev(b, fr) for b in st.bases]
            cf = Frame(st.name, fr if fr.parent is not None or fr is not self.main else None, fr.globs, fr.filename)
            cf.is_class = True
            self.block(st.body, cf)
            self.setvar(st.name, ClassObj(st.name, bases, cf.vars), fr)
        elif T is ast.Return:
            raise _Return(self.ev(st.value, fr) if st.value is not None else None)
        elif T is ast.Delete:
            for t in st.targets:
                if isinstance(t, ast.Name):
                    if t.id in fr.vars:
                        del fr.vars[t.id]
                    else:
                        raise mkexc("NameError", f"name '{t.id}' is not defined")
                elif isinstance(t, ast.Subscript):
                    o = self.ev(t.value, fr)
                    k = self.ev(t.slice, fr)
                    try:
                        del o[k]
                    except KeyError:
                        raise mkexc("KeyError", k)
                    except Exception as e:
                        raise conv_exc(e)
        elif T is ast.Global:
            fr.globals_decl.update(st.names)
        elif T is ast.Nonlocal:
            fr.nonlocal_decl.update(st.names)
        elif T is ast.Assert:
            if not truth(self.ev(st.test, fr)):
                raise mkexc("AssertionError", *([self.ev(st.msg, fr)] if st.msg else []))
        elif T is ast.Raise:
            if st.exc is None:
                cur = getattr(fr, "handling", None)
                if cur is None:
                    raise mkexc("RuntimeError", "No active exception to reraise")
                raise cur
            v = self.ev(st.exc, fr)
            raise self.to_exc(v)
        elif T in (ast.Try, getattr(ast, "TryStar", ast.Try)):
            self.do_try(st, fr)
        elif T in (ast.With, ast.AsyncWith):
            exits = []
            try:
                for item in st.items:
                    v = self.ev(item.context_expr, fr)
                    ent = v
                    if isinstance(v, (PyFile,)):
                        ent = v
                    if item.optional_vars is not None:
                        self.assign(item.optional_vars, ent, fr)
                    exits.append(v)
                self.block(st.body, fr)
            finally:
                for v in reversed(exits):
                    if isinstance(v, PyFile):
                        v.close()
                    elif isinstance(v, PySocket):
                        v.m_close()
        else:
            raise mkexc("SystemError", f"unsupported statement {T.__name__}")

    def do_try(self, st, fr):
        try:
            try:
                self.block(st.body, fr)
            except PyExc as e:
                for h in st.handlers:
                    if h.type is None or self.exc_matches(e, self.ev(h.type, fr)):
                        prev = getattr(fr, "handling", None)
                        fr.handling = e
                        if h.name:
                            self.setvar(h.name, e.inst, fr)
                        try:
                            self.block(h.body, fr)
                        finally:
                            fr.handling = prev
                        break
                else:
                    raise
            else:
                self.block(st.orelse, fr)
        finally:
            self.block(st.finalbody, fr)

    def exc_matches(self, e, t):
        if isinstance(t, tuple):
            return any(self.exc_matches(e, x) for x in t)
        inst = e.inst
        if isinstance(t, ExcClass):
            if isinstance(inst, ExcInst):
                return inst.cls.issub(t)
            if isinstance(inst, Inst):
                b = inst.cls.exc_base()
                return b is not None and b.issub(t)
        if isinstance(t, ClassObj) and isinstance(inst, Inst):
            c = [inst.cls]
            while c:
                x = c.pop()
                if x is t:
                    return True
                c += [b for b in x.bases if isinstance(b, ClassObj)]
        return False

    def to_exc(self, v):
        if isinstance(v, ExcClass):
            return PyExc(ExcInst(v, ()))
        if isinstance(v, ExcInst):
            return PyExc(v)
        if isinstance(v, ClassObj) and v.exc_base():
            return PyExc(self.call(v, [], {}))
        if isinstance(v, Inst) and v.cls.exc_base():
            return PyExc(v)
        return mkexc("TypeError", "exceptions must derive from BaseException")

    # ---- names
    def lookup(self, name, fr):
        f = fr
        if name in fr.globals_decl:
            f = None
        while f is not None:
            if name in f.vars:
                return f.vars[name]
            f = f.parent
        if name in fr.globs:
            return fr.globs[name]
        if name in self.builtins:
            return self.builtins[name]
        if fr is not self.main and name in self.local_names(fr):
            raise mkexc("UnboundLocalError", f"cannot access local variable '{name}' where it is not associated with a value")
        raise mkexc("NameError", f"name '{name}' is not defined")

    def local_names(self, fr):
        return getattr(fr, "assigned", set())

    def setvar(self, name, v, fr):
        if name in fr.globals_decl:
            fr.globs[name] = v
            return
        if name in fr.nonlocal_decl:
            f = fr.parent
            while f is not None:
                if name in f.vars:
                    f.vars[name] = v
                    return
                f = f.parent
        fr.vars[name] = v

    def assign(self, t, v, fr):
        if isinstance(t, ast.Name):
            self.setvar(t.id, v, fr)
        elif isinstance(t, (ast.Tuple, ast.List)):
            vals = list(self.iterate(v))
            star = [i for i, e in enumerate(t.elts) if isinstance(e, ast.Starred)]
            if star:
                i = star[0]
                after = len(t.elts) - i - 1
                if len(vals) < len(t.elts) - 1:
                    raise mkexc("ValueError", f"not enough values to unpack (expected at least {len(t.elts) - 1}, got {len(vals)})")
                for e, x in zip(t.elts[:i], vals[:i]):
                    self.assign(e, x, fr)
                self.assign(t.elts[i].value, vals[i:len(vals) - after], fr)
                for e, x in zip(t.elts[i + 1:], vals[len(vals) - after:]):
                    self.assign(e, x, fr)
                return
            if len(vals) != len(t.elts):
                if len(vals) > len(t.elts):
                    raise mkexc("ValueError", f"too many values to unpack (expected {len(t.elts)})")
                raise mkexc("ValueError", f"not enough values to unpack (expected {len(t.elts)}, got {len(vals)})")
            for e, x in zip(t.elts, vals):
                self.assign(e, x, fr)
        elif isinstance(t, ast.Subscript):
            o = self.ev(t.value, fr)
            k = self.ev(t.slice, fr)
            if isinstance(o, (list, dict, bytearray, Environ)):
                try:
                    o[k] = v
                except Exception as e:
                    raise conv_exc(e)
            elif isinstance(o, Inst):
                raise mkexc("TypeError", f"'{o.cls.name}' object does not support item assignment")
            else:
                raise mkexc("TypeError", f"'{tname(o)}' object does not support item assignment")
        elif isinstance(t, ast.Attribute):
            o = self.ev(t.value, fr)
            if isinstance(o, (Inst, Func)):
                o.attrs[t.attr] = v
            elif isinstance(o, ClassObj):
                o.ns[t.attr] = v
            elif isinstance(o, Module):
                o.attrs[t.attr] = v
            else:
                raise mkexc("AttributeError", f"'{tname(o)}' object attribute '{t.attr}' is read-only"
                            if t.attr in getattr_names(o) else f"'{tname(o)}' object has no attribute '{t.attr}'")
        elif isinstance(t, ast.Starred):
            self.assign(t.value, v, fr)

    # ---- functions
    def make_func(self, node, fr, is_lambda=False):
        a = node.args
        defaults = [self.ev(d, fr) for d in a.defaults]
        kwd = {k.arg: self.ev(d, fr) for k, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None}
        f = Func(node, fr if fr is not self.main else None, getattr(node, "name", "<lambda>"), defaults, kwd, is_lambda)
        f.globs = fr.globs
        return f

    def call_func(self, f, args, kw):
        self.depth += 1
        if self.depth > 45:
            self.depth -= 1
            raise mkexc("RecursionError", "maximum recursion depth exceeded")
        try:
            a = f.node.args
            fr = Frame(f.name, f.frame, f.globs, self.filename)
            params = [p.arg for p in a.posonlyargs + a.args]
            nd = len(f.defaults)
            for i, p in enumerate(params):
                if i < len(args):
                    fr.vars[p] = args[i]
                elif p in kw:
                    fr.vars[p] = kw.pop(p)
                elif i >= len(params) - nd:
                    fr.vars[p] = f.defaults[i - (len(params) - nd)]
                else:
                    missing = [q for q in params[i:] if q not in kw and params.index(q) < len(params) - nd]
                    raise mkexc("TypeError", f"{f.name}() missing {len(missing)} required positional argument"
                                f"{'s' if len(missing) > 1 else ''}: " + " and ".join(f"'{m}'" for m in missing))
            extra = list(args[len(params):])
            if a.vararg:
                fr.vars[a.vararg.arg] = tuple(extra)
            elif extra:
                raise mkexc("TypeError", f"{f.name}() takes {len(params)} positional argument{'s' if len(params) != 1 else ''} but {len(args)} were given")
            for k in a.kwonlyargs:
                if k.arg in kw:
                    fr.vars[k.arg] = kw.pop(k.arg)
                elif k.arg in f.kwdefaults:
                    fr.vars[k.arg] = f.kwdefaults[k.arg]
                else:
                    raise mkexc("TypeError", f"{f.name}() missing 1 required keyword-only argument: '{k.arg}'")
            if a.kwarg:
                fr.vars[a.kwarg.arg] = dict(kw)
            elif kw:
                raise mkexc("TypeError", f"{f.name}() got an unexpected keyword argument '{next(iter(kw))}'")
            fr.assigned = assigned_names(f.node)
            if f.is_lambda:
                return self.ev(f.node.body, fr)
            try:
                self.block(f.node.body, fr)
            except _Return as r:
                return r.v
            return None
        finally:
            self.depth -= 1

    def call(self, f, args, kw):
        self.tick()
        if isinstance(f, Builtin):
            try:
                return f.fn(*args, **kw)
            except (PyExc, Hang, Abort, ExecReplace, Exit, _Return, _Break, _Continue):
                raise
            except Interrupt:
                raise mkexc("KeyboardInterrupt")
            except RecursionError:
                raise mkexc("RecursionError", "maximum recursion depth exceeded")
            except TypeError as e:
                raise mkexc("TypeError", str(e).replace("<lambda>", f.name).replace("fn()", f.name + "()"))
            except Exception as e:
                raise conv_exc(e)
        if isinstance(f, TypeObj) and f.fn is not None:
            try:
                return f.fn(*args, **kw)
            except (PyExc, Hang, Abort, ExecReplace, Exit):
                raise
            except Interrupt:
                raise mkexc("KeyboardInterrupt")
            except TypeError as e:
                raise mkexc("TypeError", str(e).replace("<lambda>", f.name).replace("fn()", f.name + "()"))
            except Exception as e:
                raise conv_exc(e)
        if isinstance(f, Func):
            return self.call_func(f, list(args), dict(kw))
        if isinstance(f, BoundMeth):
            return self.call(f.func, [f.obj] + list(args), kw)
        if isinstance(f, TypeObj):
            if f.fn is None:
                raise mkexc("TypeError", f"cannot create '{f.name}' instances")
            return f.fn(*args, **kw)
        if isinstance(f, ExcClass):
            attrs = {}
            if f.issub(EXC["OSError"]) and len(args) >= 2 and isinstance(args[0], int):
                attrs = dict(errno=args[0], strerror=args[1], filename=args[2] if len(args) > 2 else None)
            return ExcInst(f, args, **attrs)
        if isinstance(f, ClassObj):
            o = Inst(f, self)
            init, ok = f.lookup("__init__")
            if ok:
                self.call(init, [o] + list(args), kw)
            elif args and f.exc_base():
                o.attrs["args"] = tuple(args)
            elif args or kw:
                raise mkexc("TypeError", f"{f.name}() takes no arguments")
            return o
        if isinstance(f, Inst):
            m, ok = f.cls.lookup("__call__")
            if ok:
                return self.call(m, [f] + list(args), kw)
        raise mkexc("TypeError", f"'{tname(f)}' object is not callable")

    def pycallable(self, f):
        """A host-callable wrapper for sorted(key=...), map(), ..."""
        if f is None:
            return None
        if isinstance(f, TypeObj) and f.pytype is not None:
            return f.fn
        return lambda *a: self.call(f, list(a), {})

    # ---- expressions
    def ev(self, n, fr):
        T = type(n)
        if T is ast.Constant:
            return n.value
        if T is ast.Name:
            return self.lookup(n.id, fr)
        self.tick()
        if T is ast.BinOp:
            return self.binop(n.op, self.ev(n.left, fr), self.ev(n.right, fr))
        if T is ast.Call:
            f = self.ev(n.func, fr)
            args = []
            for a in n.args:
                if isinstance(a, ast.Starred):
                    args += list(self.iterate(self.ev(a.value, fr)))
                else:
                    args.append(self.ev(a, fr))
            kw = {}
            for k in n.keywords:
                if k.arg is None:
                    d = self.ev(k.value, fr)
                    if not isinstance(d, dict):
                        raise mkexc("TypeError", f"argument after ** must be a mapping, not {tname(d)}")
                    kw.update(d)
                else:
                    kw[k.arg] = self.ev(k.value, fr)
            return self.call(f, args, kw)
        if T is ast.Attribute:
            return self.getattr(self.ev(n.value, fr), n.attr)
        if T is ast.Compare:
            left = self.ev(n.left, fr)
            for op, c in zip(n.ops, n.comparators):
                right = self.ev(c, fr)
                if not self.compare(op, left, right):
                    return False
                left = right
            return True
        if T is ast.BoolOp:
            if isinstance(n.op, ast.And):
                v = True
                for x in n.values:
                    v = self.ev(x, fr)
                    if not truth(v):
                        return v
                return v
            v = False
            for x in n.values:
                v = self.ev(x, fr)
                if truth(v):
                    return v
            return v
        if T is ast.UnaryOp:
            v = self.ev(n.operand, fr)
            if isinstance(n.op, ast.Not):
                return not truth(v)
            try:
                if isinstance(n.op, ast.USub):
                    return -v
                if isinstance(n.op, ast.UAdd):
                    return +v
                return ~v
            except TypeError:
                sym = {ast.USub: "-", ast.UAdd: "+", ast.Invert: "~"}[type(n.op)]
                raise mkexc("TypeError", f"bad operand type for unary {sym}: '{tname(v)}'")
        if T is ast.IfExp:
            return self.ev(n.body, fr) if truth(self.ev(n.test, fr)) else self.ev(n.orelse, fr)
        if T is ast.Subscript:
            o = self.ev(n.value, fr)
            k = self.ev(n.slice, fr)
            return self.subscript(o, k)
        if T is ast.Slice:
            return slice(self.ev(n.lower, fr) if n.lower else None, self.ev(n.upper, fr) if n.upper else None,
                         self.ev(n.step, fr) if n.step else None)
        if T is ast.List:
            return self.seq(n.elts, fr)
        if T is ast.Tuple:
            return tuple(self.seq(n.elts, fr))
        if T is ast.Set:
            try:
                return set(self.seq(n.elts, fr))
            except TypeError as e:
                raise conv_exc(e)
        if T is ast.Dict:
            d = {}
            for k, v in zip(n.keys, n.values):
                if k is None:
                    d.update(self.ev(v, fr))
                else:
                    try:
                        d[self.ev(k, fr)] = self.ev(v, fr)
                    except TypeError as e:
                        raise conv_exc(e)
            return d
        if T is ast.JoinedStr:
            out = []
            for v in n.values:
                if isinstance(v, ast.Constant):
                    out.append(v.value)
                else:
                    x = self.ev(v.value, fr)
                    if v.conversion == ord("r"):
                        x = prepr(x)
                    elif v.conversion == ord("s"):
                        x = pstr(x)
                    elif v.conversion == ord("a"):
                        x = ascii(x)
                    spec = self.ev(v.format_spec, fr) if v.format_spec else ""
                    out.append(self.fmt.format_field(x, spec) if spec else pstr_obj(self, x))
            return "".join(out)
        if T is ast.FormattedValue:
            return pstr(self.ev(n.value, fr))
        if T in (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp):
            return self.comp(n, fr)
        if T is ast.Lambda:
            return self.make_func(n, fr, is_lambda=True)
        if T is ast.NamedExpr:
            v = self.ev(n.value, fr)
            self.assign(n.target, v, fr)
            return v
        if T is ast.Starred:
            return self.ev(n.value, fr)
        if T is ast.Await or T is ast.Yield or T is ast.YieldFrom:
            raise mkexc("SyntaxError", "'yield' outside function")
        raise mkexc("SystemError", f"unsupported expression {T.__name__}")

    def seq(self, elts, fr):
        out = []
        for e in elts:
            if isinstance(e, ast.Starred):
                out += list(self.iterate(self.ev(e.value, fr)))
            else:
                out.append(self.ev(e, fr))
            if len(out) > MAX_SEQ:
                raise mkexc("MemoryError")
        return out

    def comp(self, n, fr):
        cf = Frame("<listcomp>", fr, fr.globs, fr.filename)
        gens = n.generators
        first_iter = self.ev(gens[0].iter, fr)

        def rec(i):
            g = gens[i]
            src = first_iter if i == 0 else self.ev(g.iter, cf)
            for x in self.iterate(src):
                self.tick()
                self.assign(g.target, x, cf)
                if all(truth(self.ev(c, cf)) for c in g.ifs):
                    if i + 1 == len(gens):
                        yield cf
                    else:
                        yield from rec(i + 1)

        if isinstance(n, ast.GeneratorExp):
            def gen():
                for _ in rec(0):
                    yield self.ev(n.elt, cf)
            return gen()
        if isinstance(n, ast.DictComp):
            d = {}
            for _ in rec(0):
                d[self.ev(n.key, cf)] = self.ev(n.value, cf)
            return d
        out = []
        for _ in rec(0):
            out.append(self.ev(n.elt, cf))
            if len(out) > MAX_SEQ:
                raise mkexc("MemoryError")
        return set(out) if isinstance(n, ast.SetComp) else out

    def iterate(self, v):
        if isinstance(v, (list, tuple, str, bytes, bytearray, dict, set, frozenset, range)):
            return iter(v)
        if isinstance(v, PyFile):
            return iter(v.m_readlines())
        if isinstance(v, StdIn):
            return iter(v.m_readlines())
        if hasattr(v, "__next__") and type(v).__module__ in ("builtins", __name__, "itertools"):
            return v
        if isinstance(v, (type({}.keys()), type({}.values()), type({}.items()))):
            return iter(v)
        if isinstance(v, Inst):
            m, ok = v.cls.lookup("__iter__")
            if ok:
                return self.iterate(self.call(m, [v], {}))
        raise mkexc("TypeError", f"'{tname(v)}' object is not iterable")

    def subscript(self, o, k):
        if isinstance(o, (list, tuple, str, bytes, bytearray, dict, range, Environ)):
            try:
                r = o[k]
            except KeyError:
                raise mkexc("KeyError", k)
            except IndexError as e:
                raise mkexc("IndexError", str(e))
            except TypeError as e:
                raise conv_exc(e)
            if isinstance(o, StructSeq) and isinstance(k, slice):
                return tuple(r)
            return r
        if isinstance(o, re.Match):
            try:
                return o[k]
            except Exception as e:
                raise conv_exc(e)
        if isinstance(o, (TypeObj,)):
            return o  # list[int] annotations
        raise mkexc("TypeError", f"'{tname(o)}' object is not subscriptable")

    def compare(self, op, a, b):
        T = type(op)
        try:
            if T is ast.Eq:
                return a == b
            if T is ast.NotEq:
                return a != b
            if T is ast.Is:
                return a is b
            if T is ast.IsNot:
                return a is not b
            if T is ast.In:
                if isinstance(b, (PyFile,)) or not isinstance(b, (list, tuple, str, bytes, bytearray, dict, set, frozenset, range, Environ)) \
                        and not isinstance(b, (type({}.keys()), type({}.values()), type({}.items()))):
                    return a in list(self.iterate(b))
                return a in b
            if T is ast.NotIn:
                return not self.compare(ast.In(), a, b)
            if T is ast.Lt:
                return a < b
            if T is ast.LtE:
                return a <= b
            if T is ast.Gt:
                return a > b
            if T is ast.GtE:
                return a >= b
        except TypeError:
            sym = {ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">="}.get(T, "in")
            if sym == "in":
                raise mkexc("TypeError", f"argument of type '{tname(b)}' is not iterable")
            raise mkexc("TypeError", f"'{sym}' not supported between instances of '{tname(a)}' and '{tname(b)}'")
        return False

    def binop(self, op, a, b, inplace=False):
        T = type(op)
        num = (int, float, complex)
        if T is ast.Pow and isinstance(a, int) and isinstance(b, int) and b > 0 and abs(a) > 1:
            bits = b * math.log2(abs(a))
            if bits > 4_000_000:
                raise Hang()
            self.cost(bits * 2e-9)
        if T is ast.LShift and isinstance(b, int) and b > 4_000_000:
            raise Hang()
        if T is ast.Mult:
            for x, y in ((a, b), (b, a)):
                if isinstance(x, (str, bytes, list, tuple, bytearray)) and isinstance(y, int) and not isinstance(y, bool):
                    if len(x) * y > (MAX_STR if isinstance(x, (str, bytes, bytearray)) else MAX_SEQ):
                        raise mkexc("MemoryError")
        if T is ast.Mod and isinstance(a, (str, bytes)):
            try:
                if isinstance(b, (Inst, Module, Builtin, Func)):
                    b = pstr(b)
                if isinstance(b, tuple):
                    b = tuple(pstr(x) if isinstance(x, (Inst, Module, Builtin, Func, ExcInst)) else x for x in b)
                return a % b
            except Exception as e:
                raise conv_exc(e)
        if T is ast.Add and isinstance(a, (str, bytes, list, tuple)) and isinstance(b, type(a)):
            if len(a) + len(b) > MAX_STR:
                raise mkexc("MemoryError")
        if T is ast.Div and (isinstance(a, PathObj) or isinstance(b, PathObj)) and isinstance(a, (str, PathObj)) and isinstance(b, (str, PathObj)):
            pa, pb = (a.p if isinstance(a, PathObj) else a), (b.p if isinstance(b, PathObj) else b)
            return PathObj(self, posixpath.join(pa, pb))
        prims = (int, float, complex, str, bytes, bytearray, list, tuple, set, frozenset, dict, bool, type(None),
                 _dt.datetime, _dt.date, _dt.timedelta)
        if not isinstance(a, prims) or not isinstance(b, prims):
            sym = OPSYM.get(T, "?")
            raise mkexc("TypeError", f"unsupported operand type(s) for {sym}: '{tname(a)}' and '{tname(b)}'")
        try:
            if T is ast.Add:
                return a + b
            if T is ast.Sub:
                return a - b
            if T is ast.Mult:
                return a * b
            if T is ast.Div:
                return a / b
            if T is ast.FloorDiv:
                return a // b
            if T is ast.Mod:
                return a % b
            if T is ast.Pow:
                return a ** b
            if T is ast.LShift:
                return a << b
            if T is ast.RShift:
                return a >> b
            if T is ast.BitOr:
                return a | b
            if T is ast.BitAnd:
                return a & b
            if T is ast.BitXor:
                return a ^ b
            if T is ast.MatMult:
                raise TypeError(f"unsupported operand type(s) for @: '{tname(a)}' and '{tname(b)}'")
        except ZeroDivisionError as e:
            msg = str(e)
            if T is ast.Div and isinstance(a, int) and isinstance(b, int):
                msg = "division by zero"
            elif T in (ast.FloorDiv, ast.Mod) and isinstance(b, int):
                msg = "integer division or modulo by zero"
            elif T is ast.Div:
                msg = "float division by zero"
            raise mkexc("ZeroDivisionError", msg)
        except OverflowError as e:
            raise mkexc("OverflowError", str(e).replace("(34, 'Numerical result out of range')", "(34, 'Numerical result out of range')"))
        except TypeError as e:
            raise mkexc("TypeError", str(e))
        except ValueError as e:
            raise mkexc("ValueError", str(e))
        _ = num
        return None

    # ---- attributes
    def getattr(self, o, name):
        if name == "__class__" and not isinstance(o, Inst):
            return self.builtins["type"].fn(o)
        if name in ("__bases__", "__mro__") and isinstance(o, (TypeObj, ExcClass)):
            return (self.builtins["object"],) if name == "__bases__" else (o, self.builtins["object"])
        if isinstance(o, Module):
            if name in o.attrs:
                return o.attrs[name]
            if name == "__name__":
                return o.name
            if name == "__file__" and o.name not in BUILTIN_MODULES:
                return o.origin or f"/usr/lib/python3.11/{o.name.replace('.', '/')}.py"
            if name == "__version__" and o.name in ("json",):
                return "2.0.9"
            raise mkexc("AttributeError", f"module '{o.name}' has no attribute '{name}'")
        if isinstance(o, Inst):
            if name in o.attrs:
                return o.attrs[name]
            v, ok = o.cls.lookup(name)
            if ok:
                return BoundMeth(v, o) if isinstance(v, Func) else v
            if name == "__class__":
                return o.cls
            if name == "args" and o.cls.exc_base():
                return o.attrs.get("args", ())
            raise mkexc("AttributeError", f"'{o.cls.name}' object has no attribute '{name}'")
        if isinstance(o, ClassObj):
            v, ok = o.lookup(name)
            if ok:
                return v
            if name == "__name__":
                return o.name
            raise mkexc("AttributeError", f"type object '{o.name}' has no attribute '{name}'")
        if isinstance(o, ExcInst):
            if name == "args":
                return o.args
            if name in o.attrs:
                return o.attrs[name]
            if name in ("errno", "strerror", "filename") and o.cls.issub(EXC["OSError"]):
                return None
            if name == "returncode" and "returncode" in o.attrs:
                return o.attrs["returncode"]
            raise mkexc("AttributeError", f"'{o.cls.name}' object has no attribute '{name}'")
        if isinstance(o, (ExcClass, TypeObj)):
            if name == "__name__":
                return o.name
            if isinstance(o, TypeObj) and o.pytype is not None and name in METHODS_OF.get(o.pytype, set()):
                return Builtin(name, lambda *a, **k: self.prim_call(a[0] if a else None, name, a[1:], k, o.pytype))
            if isinstance(o, TypeObj) and o.pytype in (int,) and name == "from_bytes":
                return Builtin("from_bytes", lambda b, byteorder="big", signed=False: int.from_bytes(b, byteorder, signed=signed))
            if isinstance(o, TypeObj) and o.pytype in (bytes,) and name == "fromhex":
                return Builtin("fromhex", lambda s: _wrap(bytes.fromhex, s))
            if isinstance(o, TypeObj) and o.pytype is dict and name == "fromkeys":
                return Builtin("fromkeys", lambda k, v=None: dict.fromkeys(list(self.iterate(k)), v))
            if isinstance(o, TypeObj) and o.pytype is str and name == "maketrans":
                return Builtin("maketrans", lambda *a: _wrap(str.maketrans, *a))
            raise mkexc("AttributeError", f"type object '{o.name}' has no attribute '{name}'")
        if isinstance(o, Func):
            if name == "__name__":
                return o.name
            if name in o.attrs:
                return o.attrs[name]
            raise mkexc("AttributeError", f"'function' object has no attribute '{name}'")
        if isinstance(o, Builtin) and name == "__name__":
            return o.name
        if isinstance(o, NS):
            if name in o._fields or (not name.startswith("_") and name in o.__dict__):
                v = o.__dict__[name]
                return v
            raise mkexc("AttributeError", f"'{o._rname}' object has no attribute '{name}'")
        if isinstance(o, StructSeq):
            if o._extra and name in o._extra:
                return o._extra[name]
            if name in o._fields:
                return o[o._fields.index(name)]
            if name in TUPLE_M:
                return self.prim_meth(o, name)
            raise mkexc("AttributeError", f"'{tname(o)}' object has no attribute '{name}'")
        if hasattr(o, "PYTYPE"):  # host-side objects (files, sockets, popen, hashes)
            m = getattr(o, "m_" + name, None)
            if m is not None:
                return Builtin(name, m, o, "method")
            a = getattr(o, "a_" + name, None) if not name.startswith("_") else None
            if a is not None or ("a_" + name) in getattr(o, "__dict__", {}):
                return a
            raise mkexc("AttributeError", f"'{o.PYTYPE}' object has no attribute '{name}'")
        if isinstance(o, (str, bytes, bytearray, list, dict, set, frozenset, tuple, Environ)):
            allowed = METHODS_OF.get(type(o)) or (DICT_M if isinstance(o, dict) else set())
            if name in allowed:
                return self.prim_meth(o, name)
            raise mkexc("AttributeError", f"'{tname(o)}' object has no attribute '{name}'")
        if isinstance(o, bool) or isinstance(o, int):
            if name in INT_A:
                return getattr(o, name)
            if name in INT_M:
                return self.prim_meth(o, name)
        if isinstance(o, float):
            if name in ("real", "imag"):
                return getattr(o, name)
            if name in FLOAT_M:
                return self.prim_meth(o, name)
        if isinstance(o, complex) and name in ("real", "imag"):
            return getattr(o, name)
        if isinstance(o, (_dt.datetime, _dt.date, _dt.time, _dt.timedelta)):
            if name in DT_A:
                return getattr(o, name)
            if name in DT_M and hasattr(o, name):
                return self.prim_meth(o, name)
        if isinstance(o, re.Match) and name in MATCH_M:
            return self.prim_meth(o, name)
        if isinstance(o, re.Pattern):
            if name == "pattern":
                return o.pattern
            if name in PAT_M:
                return Builtin(name, lambda *a, **k: re_call(self, name, o.pattern, *a, flags=o.flags, **k), o, "method")
        if isinstance(o, _uuid.UUID) and name in UUID_A:
            return getattr(o, name)
        raise mkexc("AttributeError", f"'{tname(o)}' object has no attribute '{name}'")

    def prim_meth(self, o, name):
        return Builtin(name, lambda *a, **k: self.prim_call(o, name, a, k), o, "method")

    def prim_call(self, o, name, a, k, pytype=None):
        if pytype is not None and not isinstance(o, pytype):
            raise mkexc("TypeError", f"descriptor '{name}' for '{pytype.__name__}' objects doesn't apply to a '{tname(o)}' object")
        if isinstance(o, str) and name in ("format", "format_map"):
            try:
                return self.fmt.vformat(o, a, k) if name == "format" else self.fmt.vformat(o, (), a[0])
            except PyExc:
                raise
            except Exception as e:
                raise conv_exc(e)
        for x in list(a) + list(k.values()):
            if isinstance(x, int) and not isinstance(x, bool) and x > MAX_STR and name in ("center", "ljust", "rjust", "zfill", "expandtabs", "to_bytes"):
                raise mkexc("MemoryError")
        if name in ("replace",) and isinstance(o, (str, bytes)) and len(a) >= 2 and len(o) * max(1, len(a[1])) > MAX_STR:
            raise mkexc("MemoryError")
        if name == "join" and a:
            items = list(self.iterate(a[0]))
            for i, x in enumerate(items):
                if not isinstance(x, (str,) if isinstance(o, str) else (bytes, bytearray)):
                    raise mkexc("TypeError", f"sequence item {i}: expected {'str' if isinstance(o, str) else 'a bytes-like object'} instance, {tname(x)} found")
            a = (items,) + tuple(a[1:])
        if name == "sort" and isinstance(o, list):
            k = dict(k)
            if "key" in k:
                k["key"] = self.pycallable(k["key"])
        if name in ("extend", "update", "union", "intersection", "difference", "issubset", "issuperset") and a:
            a = tuple(list(self.iterate(x)) if not isinstance(x, (dict, set, frozenset, list, tuple, str, bytes)) else x for x in a)
        if name == "decode" and isinstance(o, (bytes, bytearray)):
            try:
                return o.decode(*a, **k)
            except UnicodeDecodeError as e:
                raise mkexc("UnicodeDecodeError", str(e))
        try:
            r = getattr(o, name)(*a, **k)
        except PyExc:
            raise
        except Exception as e:
            raise conv_exc(e)
        if isinstance(r, (str, bytes)) and len(r) > MAX_STR:
            raise mkexc("MemoryError")
        return r

    # ---- imports
    def import_mod(self, name):
        if name in self.modules:
            return self.modules[name]
        mod = make_module(self, name)
        if mod is None:
            raise mkexc("ModuleNotFoundError", f"No module named '{name}'")
        self.modules[name] = mod
        return mod


OPSYM = {ast.Add: "+", ast.Sub: "-", ast.Mult: "*", ast.Div: "/", ast.FloorDiv: "//", ast.Mod: "%", ast.Pow: "** or pow()",
         ast.LShift: "<<", ast.RShift: ">>", ast.BitOr: "|", ast.BitAnd: "&", ast.BitXor: "^", ast.MatMult: "@"}
METHODS_OF = {str: STR_M, bytes: BYTES_M, bytearray: BYTES_M | {"append", "extend", "pop", "clear"}, list: LIST_M,
              dict: DICT_M, Environ: DICT_M, set: SET_M, frozenset: SET_M - {"add", "clear", "pop", "remove", "update",
                                                                             "discard", "difference_update",
                                                                             "intersection_update"},
              tuple: TUPLE_M, int: INT_M, float: FLOAT_M}


def getattr_names(o):
    return METHODS_OF.get(type(o), set())


def assigned_names(fnode):
    out = set()
    for n in ast.walk(fnode):
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
            out.add(n.id)
    return out


def truth(v):
    if isinstance(v, (Module, Builtin, Func, TypeObj, ClassObj, ExcClass, ExcInst, BoundMeth)):
        return True
    try:
        return bool(v)
    except Exception:
        return True


def _wrap(fn, *a, **k):
    try:
        return fn(*a, **k)
    except PyExc:
        raise
    except Exception as e:
        raise conv_exc(e)


def conv_exc(e):
    if isinstance(e, PyExc):
        return e
    name = type(e).__name__
    if isinstance(e, KeyError):
        return mkexc("KeyError", *e.args)
    if isinstance(e, json.JSONDecodeError):
        return PyExc(ExcInst(JSONERR, (str(e),)))
    if isinstance(e, binascii.Error):
        return PyExc(ExcInst(BINERR, (str(e),)))
    if isinstance(e, re.error):
        return PyExc(ExcInst(REERR, (str(e),)))
    if isinstance(e, OSError) and e.errno:
        return oserr(e.errno, e.filename)
    if name in EXC:
        return mkexc(name, *[a for a in e.args if isinstance(a, (str, int, float, bytes))][:1] or [str(e)] if str(e) else [])
    return mkexc("ValueError", str(e))


# =============================================================================================== stdio objects
class StdStream:
    PYTYPE = "TextIOWrapper"

    def __init__(self, it, kind, name):
        self.it, self.kind, self.name = it, kind, name

    def __repr__(self):
        return f"<_io.TextIOWrapper name='{self.name}' mode='w' encoding='utf-8'>"

    def m_write(self, s):
        if not isinstance(s, str):
            raise mkexc("TypeError", f"write() argument must be str, not {tname(s)}")
        self.it.host.out(self.kind, s)
        return len(s)

    def m_flush(self):
        return None

    def m_isatty(self):
        return self.it.host.has_pty

    def m_fileno(self):
        return 1 if self.kind == "out" else 2

    def m_writelines(self, lines):
        for x in self.it.iterate(lines):
            self.m_write(x)

    @property
    def a_buffer(self):
        return StdBuf(self)

    a_encoding = "utf-8"


class StdBuf:
    PYTYPE = "BufferedWriter"

    def __init__(self, s):
        self.s = s

    def __repr__(self):
        return f"<_io.BufferedWriter name='{self.s.name}'>"

    def m_write(self, b):
        self.s.it.host.out(self.s.kind, bytes(b).decode("utf-8", "replace"))
        return len(b)

    def m_flush(self):
        return None


class StdIn:
    PYTYPE = "TextIOWrapper"

    def __init__(self, it):
        self.it = it

    def __repr__(self):
        return "<_io.TextIOWrapper name='<stdin>' mode='r' encoding='utf-8'>"

    def m_readline(self, *a):
        ln = self.it.host.read_line()
        return "" if ln is None else ln + "\n"

    def m_read(self, *a):
        out = []
        while True:
            ln = self.it.host.read_line()
            if ln is None:
                break
            out.append(ln + "\n")
        return "".join(out)

    def m_readlines(self, *a):
        return self.m_read().splitlines(True)

    def m_isatty(self):
        return self.it.host.has_pty and not self.it.host.stdin_piped

    def m_fileno(self):
        return 0

    a_encoding = "utf-8"


def _fsp(p):
    """os.fspath: str/bytes as they are, pathlib paths as their string."""
    if isinstance(p, PathObj):
        return p.p
    if isinstance(p, bytes):
        return p.decode("utf-8", "surrogateescape")
    if isinstance(p, str):
        return p
    raise mkexc("TypeError", f"expected str, bytes or os.PathLike object, not {tname(p)}")


def _typed(h, top):
    """[(name, is_dir (follows links), is_link)] in one host round trip when the host offers it."""
    if hasattr(h, "listdir_typed"):
        return h.listdir_typed(top)
    out = []
    for nm in h.listdir(top):
        full = posixpath.join(top, nm)
        out.append((nm, h.isdir(full), h.islink(full)))
    return out


def _os_walk(h, top, topdown=True, followlinks=False):
    """os.walk as a generator: the caller may prune dirs in place (topdown) like CPython. A symlink to a directory
    is listed in dirs but only descended into with followlinks=True."""
    try:
        ents = _typed(h, top)
    except PyExc:
        return
    dirs, files, links = [], [], set()
    for nm, isd, isl in ents:
        (dirs if isd else files).append(nm)
        if isd and isl:
            links.add(nm)
    if topdown:
        yield top, dirs, files
    for d in list(dirs):
        if followlinks or d not in links:
            yield from _os_walk(h, posixpath.join(top, d), topdown, followlinks)
    if not topdown:
        yield top, dirs, files


class DirEntry:
    """posix.DirEntry from os.scandir()."""
    PYTYPE = "posix.DirEntry"

    def __init__(self, h, top, name, isd=None, isl=None):
        self.h, self.a_name = h, name
        self.a_path = name if top in (".", "") else posixpath.join(top, name)
        self._isd, self._isl = isd, isl  # d_type from the directory read, like CPython (no extra stat)

    def __repr__(self):
        return f"<DirEntry {self.a_name!r}>"

    def _t(self):
        if self._isd is None:
            self._isd, self._isl = self.h.isdir(self.a_path), self.h.islink(self.a_path)
        return self._isd, self._isl

    def m_is_dir(self, *, follow_symlinks=True):
        d, l = self._t()
        return d if follow_symlinks else (d and not l)

    def m_is_file(self, *, follow_symlinks=True):
        if follow_symlinks:
            return self.h.isfile(self.a_path)
        d, l = self._t()
        return not d and not l

    def m_is_symlink(self):
        return self._t()[1]

    def m_stat(self, *, follow_symlinks=True):
        return self.h.stat(self.a_path, follow=follow_symlinks)

    def m_inode(self):
        return self.h.stat(self.a_path, follow=False)[1]

    def m_is_junction(self):
        return False

    def m___fspath__(self):
        return self.a_path


class PathObj:
    """pathlib.PosixPath (the parts scripts use to look at files)."""
    PYTYPE = "PosixPath"

    def __init__(self, it, *parts):
        self.it = it
        ps = [_fsp(x) for x in parts] or ["."]
        p = posixpath.join(*ps) if ps else "."
        if p != "/":
            p = re.sub(r"/+", "/", p).rstrip("/") or "/"
            if p.startswith("./") and len(p) > 2:
                p = p[2:]
        self.p = p

    def __repr__(self):
        return f"PosixPath({self.p!r})"

    def __str__(self):
        return self.p

    def __eq__(self, o):
        return isinstance(o, PathObj) and o.p == self.p

    def __hash__(self):
        return hash(("PathObj", self.p))

    @property
    def a_name(self):
        return "" if self.p == "/" else posixpath.basename(self.p)

    @property
    def a_suffix(self):
        n = self.a_name
        i = n.rfind(".")
        return n[i:] if 0 < i < len(n) - 1 else ""

    @property
    def a_stem(self):
        n, s = self.a_name, self.a_suffix
        return n[: len(n) - len(s)] if s else n

    @property
    def a_parent(self):
        d = posixpath.dirname(self.p)
        return PathObj(self.it, d or ".")

    @property
    def a_parts(self):
        xs = [x for x in self.p.split("/") if x]
        return tuple((["/"] if self.p.startswith("/") else []) + xs)

    @property
    def a_suffixes(self):
        n = self.a_name.lstrip(".")
        return ["." + x for x in n.split(".")[1:]]

    def m_stat(self, *, follow_symlinks=True):
        return self.it.host.stat(self.p, follow=follow_symlinks)

    def m_lstat(self):
        return self.it.host.stat(self.p, follow=False)

    def m_exists(self, *, follow_symlinks=True):
        return self.it.host.exists(self.p, follow=follow_symlinks)

    def m_is_dir(self):
        return self.it.host.isdir(self.p)

    def m_is_file(self):
        return self.it.host.isfile(self.p)

    def m_is_symlink(self):
        return self.it.host.islink(self.p)

    def m_is_absolute(self):
        return self.p.startswith("/")

    def m_iterdir(self):
        return iter([PathObj(self.it, self.p, x) for x in self.it.host.listdir(self.p)])

    def m_read_bytes(self):
        f = self.it.builtins["open"].fn(self.p, "rb")
        return f.m_read()

    def m_read_text(self, encoding=None, errors=None):
        f = self.it.builtins["open"].fn(self.p, "r")
        return f.m_read()

    def m_resolve(self, strict=False):
        return PathObj(self.it, self.it.host.realpath(posixpath.join(self.it.host.cwd, self.p)))

    def m_absolute(self):
        return PathObj(self.it, posixpath.join(self.it.host.cwd, self.p))

    def m_joinpath(self, *a):
        return PathObj(self.it, self.p, *a)

    def m_with_suffix(self, suf):
        return PathObj(self.it, self.p[: len(self.p) - len(self.a_suffix)] + suf)

    def m_with_name(self, nm):
        return PathObj(self.it, posixpath.join(posixpath.dirname(self.p), nm))

    def m_open(self, mode="r", *a, **k):
        return self.it.builtins["open"].fn(self.p, mode)

    def _match(self, pat, recursive):
        import fnmatch
        out = []
        for top, dirs, files in _os_walk(self.it.host, self.p, True):
            rel = posixpath.relpath(top, self.p)
            for nm in dirs + files:
                r = nm if rel == "." else posixpath.join(rel, nm)
                if (fnmatch.fnmatchcase(nm, pat) if recursive else fnmatch.fnmatchcase(r, pat)):
                    out.append(PathObj(self.it, top, nm))
            if not recursive and "/" not in pat and "**" not in pat:
                break
            if len(out) > 20000:
                break
        return out

    def m_glob(self, pat):
        if pat.startswith("**/"):
            return iter(self._match(pat[3:], True))
        return iter(self._match(pat, False))

    def m_rglob(self, pat):
        return iter(self._match(pat, True))


class PyFile:
    PYTYPE = "TextIOWrapper"

    def __init__(self, it, name, mode, data, path):
        self.it, self.name, self.mode, self.path = it, name, mode, path
        self.binary = "b" in mode
        self.writing = any(c in mode for c in "wax+")
        self.closed = False
        self.buf = bytearray(data or b"")
        self.pos = len(self.buf) if "a" in mode else 0
        self.dirty = False

    def __repr__(self):
        if self.binary:
            return f"<_io.Buffered{'Writer' if self.writing else 'Reader'} name={self.name!r}>"
        return f"<_io.TextIOWrapper name={self.name!r} mode={self.mode!r} encoding='UTF-8'>"

    def _chk(self):
        if self.closed:
            raise mkexc("ValueError", "I/O operation on closed file.")

    def _out(self, b):
        return bytes(b) if self.binary else bytes(b).decode("utf-8", "replace")

    def m_read(self, n=-1):
        self._chk()
        if self.writing and "+" not in self.mode:
            raise mkexc("io.UnsupportedOperation" if False else "OSError", "not readable")
        if n is None or n < 0:
            r = self.buf[self.pos:]
        else:
            r = self.buf[self.pos:self.pos + n]
        self.pos += len(r)
        return self._out(r)

    def m_readline(self, *a):
        self._chk()
        i = self.buf.find(b"\n", self.pos)
        end = len(self.buf) if i < 0 else i + 1
        r = self.buf[self.pos:end]
        self.pos = end
        return self._out(r)

    def m_readlines(self, *a):
        self._chk()
        r = self.buf[self.pos:]
        self.pos = len(self.buf)
        return [self._out(x) for x in bytes(r).splitlines(True)]

    def m_write(self, s):
        self._chk()
        if not self.writing:
            raise mkexc("OSError", "not writable")
        if self.binary and isinstance(s, str):
            raise mkexc("TypeError", f"a bytes-like object is required, not 'str'")
        if not self.binary and not isinstance(s, str):
            raise mkexc("TypeError", f"write() argument must be str, not {tname(s)}")
        b = s.encode() if isinstance(s, str) else bytes(s)
        if len(self.buf) + len(b) > 8 << 20:
            raise oserr(28)
        self.buf[self.pos:self.pos + len(b)] = b
        self.pos += len(b)
        self.dirty = True
        return len(s)

    def m_writelines(self, lines):
        for x in self.it.iterate(lines):
            self.m_write(x)

    def m_seek(self, off, whence=0):
        self.pos = max(0, off if whence == 0 else (self.pos + off if whence == 1 else len(self.buf) + off))
        return self.pos

    def m_tell(self):
        return self.pos

    def m_flush(self):
        self._save()

    def m_fileno(self):
        return 3

    def m_isatty(self):
        return False

    def _save(self):
        if self.dirty and self.path:
            self.it.host.write_file(self.path, bytes(self.buf))
            self.dirty = False

    def close(self):
        if not self.closed:
            self._save()
            self.closed = True

    def m_close(self):
        self.close()

    @property
    def a_closed(self):
        return self.closed

    @property
    def a_name(self):
        return self.name

    @property
    def a_mode(self):
        return self.mode


class PySocket:
    PYTYPE = "socket"

    def __init__(self, it, family=2, type_=1, proto=0):
        self.it, self.family, self.type, self.proto = it, family, type_, proto
        self.timeout = it.sock_default_timeout
        self.connected = None
        self.bound = None
        self.closed = False

    def __repr__(self):
        if self.closed:
            return f"<socket.socket [closed] fd=-1, family={self.family}, type={self.type}, proto={self.proto}>"
        return (f"<socket.socket fd=3, family={self.family}, type={self.type}, proto={self.proto}, "
                f"laddr=('0.0.0.0', 0)>")

    def m_settimeout(self, t):
        self.timeout = t

    def m_gettimeout(self):
        return self.timeout

    def m_setblocking(self, b):
        self.timeout = None if b else 0.0

    def m_setsockopt(self, *a):
        return None

    def m_getsockopt(self, *a):
        return 0

    def m_fileno(self):
        return -1 if self.closed else 3

    def m_close(self):
        self.closed = True

    def m_shutdown(self, *a):
        if not self.connected:
            raise oserr(107)

    def _addr(self, addr):
        if not isinstance(addr, tuple) or len(addr) != 2:
            raise mkexc("TypeError", "AF_INET address must be tuple, not " + tname(addr))
        host, port = addr
        if not isinstance(port, int):
            raise mkexc("TypeError", "'str' object cannot be interpreted as an integer")
        if not 0 <= port <= 65535:
            raise mkexc("OverflowError", "connect_ex(): port must be 0-65535.")
        return str(host), port

    def _connect(self, addr):
        host, port = self._addr(addr)
        ip = self.it.host.resolve(host)
        if ip is None:
            raise PyExc(ExcInst(GAIERROR, (-2, "Name or service not known"), errno=-2, strerror="Name or service not known"))
        if self.it.host.is_local(ip):
            if port == 22:
                self.connected = (ip, port)
                return 0
            return 111
        # egress firewall drops everything: SYN retries until the kernel gives up (or our timeout)
        if self.timeout is not None:
            self.it.sleep(self.timeout)
            return "timeout"
        self.it.sleep(random.uniform(129.5, 131.5))
        return 110

    def m_connect(self, addr):
        r = self._connect(addr)
        if r == "timeout":
            raise mkexc("TimeoutError", "timed out")
        if r:
            raise oserr(r)

    def m_connect_ex(self, addr):
        r = self._connect(addr)
        return 11 if r == "timeout" else r

    def m_bind(self, addr):
        host, port = self._addr(addr)
        if 0 < port < 1024 and not self.it.host.is_root:
            raise oserr(13)
        if port in (22, 873) or (port == 25 and host in ("127.0.0.1", "localhost")):
            raise oserr(98)
        self.bound = (host, port)

    def m_listen(self, *a):
        return None

    def m_accept(self):
        self.it.sleep(10 ** 7)  # nobody ever connects: blocks until ^C

    def m_send(self, data):
        if not self.connected:
            raise oserr(32 if self.bound is None and False else 107)
        return len(data)

    m_sendall = m_send

    def m_recv(self, n, *a):
        if not self.connected:
            raise oserr(107)
        self.it.sleep(10 ** 7)

    def m_makefile(self, *a, **k):
        if not self.connected:
            raise oserr(107)
        return PyFile(self.it, 3, "r", b"", None)

    def m_getpeername(self):
        if not self.connected:
            raise oserr(107)
        return self.connected

    def m_getsockname(self):
        return self.bound or ("0.0.0.0", 0)


class PyHash:
    PYTYPE = "_hashlib.HASH"

    def __init__(self, name, data=b""):
        self.name = name
        self.h = hashlib.new(name)
        if data:
            self.m_update(data)

    def __repr__(self):
        return f"<{self.name} _hashlib.HASH object @ {_addr()}>"

    def m_update(self, d):
        if isinstance(d, str):
            raise mkexc("TypeError", "Strings must be encoded before hashing")
        self.h.update(bytes(d))

    def m_hexdigest(self):
        return self.h.hexdigest()

    def m_digest(self):
        return self.h.digest()

    def m_copy(self):
        c = PyHash(self.name)
        c.h = self.h.copy()
        return c

    @property
    def a_digest_size(self):
        return self.h.digest_size

    @property
    def a_name(self):
        return self.name


class Popen:
    PYTYPE = "Popen"

    def __init__(self, it, args, kw):
        self.it = it
        self.args = args
        self.capture = kw.get("stdout") == -1
        self.capture_err = kw.get("stderr") == -1
        self.text = bool(kw.get("text") or kw.get("universal_newlines") or kw.get("encoding"))
        rc, out = it.run_cmd(args, kw.get("shell", False), capture=self.capture)
        self.returncode = rc
        self.out = out
        self.a_pid = it.host.next_pid()

    def __repr__(self):
        return f"<Popen: returncode: {self.returncode} args: {prepr(self.args)}>"

    def _o(self, b):
        if b is None:
            return None
        return b.decode("utf-8", "replace") if self.text else b

    def m_communicate(self, *a, **k):
        return (self._o(self.out) if self.capture else None, self._o(b"") if self.capture_err else None)

    def m_wait(self, *a, **k):
        return self.returncode

    def m_poll(self):
        return self.returncode

    def m_kill(self):
        return None

    m_terminate = m_kill

    @property
    def a_returncode(self):
        return self.returncode

    @property
    def a_stdout(self):
        return PyFile(self.it, 3, "r" if self.text else "rb", self.out or b"", None) if self.capture else None


# =============================================================================================== builtins
def make_builtins(it):
    B = {}

    def bf(name):
        def deco(fn):
            B[name] = Builtin(name, fn)
            return fn
        return deco

    @bf("print")
    def _print(*args, sep=" ", end="\n", file=None, flush=False):
        if sep is None:
            sep = " "
        if end is None:
            end = "\n"
        s = sep.join(pstr_obj(it, a) for a in args) + end
        if file is None or file is it.stdout:
            it.host.out("out", s)
        elif file is it.stderr:
            it.host.out("err", s)
        elif isinstance(file, (PyFile, StdStream)):
            file.m_write(s)
        else:
            raise mkexc("AttributeError", f"'{tname(file)}' object has no attribute 'write'")

    @bf("input")
    def _input(prompt=""):
        if prompt:
            it.host.out("out", pstr(prompt))
        ln = it.host.read_line()
        if ln is None:
            raise mkexc("EOFError", "EOF when reading a line")
        return ln

    @bf("open")
    def _open(path, mode="r", *a, **k):
        if isinstance(path, int):
            raise oserr(9)
        if isinstance(path, PathObj):
            path = path.p
        if not isinstance(path, (str, bytes)):
            raise mkexc("TypeError", f"expected str, bytes or os.PathLike object, not {tname(path)}")
        path = path.decode() if isinstance(path, bytes) else path
        if not re.fullmatch(r"[rwxab+tU]+", mode or "r") or sum(mode.count(c) for c in "rwxa") != 1:
            raise mkexc("ValueError", f"invalid mode: '{mode}'")
        return it.host.open(it, path, mode)

    for n, f in [("len", None), ("abs", abs), ("round", round), ("divmod", divmod), ("hex", hex), ("oct", oct),
                 ("bin", bin), ("chr", chr), ("ord", ord), ("ascii", ascii), ("callable", lambda x: isinstance(x, (Builtin, Func, TypeObj, ClassObj, ExcClass, BoundMeth))),
                 ("hash", hash), ("format", None)]:
        if f is not None:
            B[n] = Builtin(n, (lambda f: lambda *a, **k: _wrap(f, *a, **k))(f))

    @bf("len")
    def _len(x):
        if isinstance(x, (str, bytes, bytearray, list, tuple, dict, set, frozenset, range, Environ)):
            return len(x)
        if isinstance(x, (type({}.keys()), type({}.values()), type({}.items()))):
            return len(x)
        raise mkexc("TypeError", f"object of type '{tname(x)}' has no len()")

    @bf("format")
    def _format(v, spec=""):
        return SAFEFMT.format_field(v, spec)

    @bf("repr")
    def _repr(x):
        return prepr_obj(it, x)

    def seqfn(name, fn):
        B[name] = TypeObj(name, None, lambda *a, **k: _wrap(fn, *[list(it.iterate(x)) if not isinstance(x, (list, tuple, str, bytes, dict, set, range)) else x for x in a], **k))

    @bf("sum")
    def _sum(x, start=0):
        if isinstance(x, range) and isinstance(start, int):
            n = len(x)
            it.cost(n * 9e-9)
            it.tick(max(1, n // 1000000))
            if n == 0:
                return start
            return start + (x[0] + x[-1]) * n // 2
        tot = start
        for v in it.iterate(x):
            it.tick()
            tot = it.binop(ast.Add(), tot, v)
        return tot

    @bf("min")
    def _min(*a, key=None, default=None):
        seq = list(it.iterate(a[0])) if len(a) == 1 else list(a)
        if not seq:
            if default is not None:
                return default
            raise mkexc("ValueError", "min() arg is an empty sequence")
        return _wrap(min, seq, key=it.pycallable(key)) if key else _wrap(min, seq)

    @bf("max")
    def _max(*a, key=None, default=None):
        seq = list(it.iterate(a[0])) if len(a) == 1 else list(a)
        if not seq:
            if default is not None:
                return default
            raise mkexc("ValueError", "max() arg is an empty sequence")
        return _wrap(max, seq, key=it.pycallable(key)) if key else _wrap(max, seq)

    @bf("sorted")
    def _sorted(x, key=None, reverse=False):
        seq = list(it.iterate(x))
        it.cost(len(seq) * 50e-9)
        return _wrap(sorted, seq, key=it.pycallable(key), reverse=reverse)

    @bf("any")
    def _any(x):
        return any(truth(v) for v in it.iterate(x))

    @bf("all")
    def _all(x):
        return all(truth(v) for v in it.iterate(x))

    @bf("enumerate")
    def _enumerate(x, start=0):
        return enumerate(it.iterate(x), start)

    @bf("zip")
    def _zip(*a, strict=False):
        return zip(*[it.iterate(x) for x in a])

    @bf("map")
    def _map(f, *a):
        fn = it.pycallable(f)
        return map(fn, *[it.iterate(x) for x in a])

    @bf("filter")
    def _filter(f, x):
        fn = it.pycallable(f)
        return filter((lambda v: truth(fn(v))) if fn else None, it.iterate(x))

    @bf("reversed")
    def _reversed(x):
        if isinstance(x, (list, tuple, str, range, bytes)):
            return reversed(x)
        raise mkexc("TypeError", f"'{tname(x)}' object is not reversible")

    @bf("iter")
    def _iter(x, *a):
        return it.iterate(x)

    @bf("next")
    def _next(x, *default):
        try:
            return next(x)
        except StopIteration:
            if default:
                return default[0]
            raise mkexc("StopIteration")
        except TypeError:
            raise mkexc("TypeError", f"'{tname(x)}' object is not an iterator")

    @bf("pow")
    def _pow(a, b, m=None):
        if m is not None:
            return _wrap(pow, a, b, m)
        return it.binop(ast.Pow(), a, b)

    @bf("isinstance")
    def _isinstance(o, t):
        if isinstance(t, tuple):
            return any(_isinstance(o, x) for x in t)
        if isinstance(t, TypeObj) and t.pytype is not None:
            if t.pytype is int and isinstance(o, bool) is False and isinstance(o, int):
                return True
            return isinstance(o, t.pytype)
        if isinstance(t, ExcClass):
            return isinstance(o, ExcInst) and o.cls.issub(t)
        if isinstance(t, ClassObj):
            return isinstance(o, Inst) and (o.cls is t or t in o.cls.bases)
        if isinstance(t, TypeObj):
            return False
        raise mkexc("TypeError", "isinstance() arg 2 must be a type, a tuple of types, or a union")

    @bf("issubclass")
    def _issubclass(a, b):
        if isinstance(a, ExcClass) and isinstance(b, ExcClass):
            return a.issub(b)
        return a is b

    @bf("type")
    def _type(o, *a):
        if a:
            raise mkexc("TypeError", "type() takes 1 or 3 arguments")
        if isinstance(o, Inst):
            return o.cls
        if isinstance(o, ExcInst):
            return o.cls
        if isinstance(o, StructSeq) and "." in o._name:
            mod_, _, nm_ = o._name.rpartition(".")
            return TypeObj(nm_, None, None, mod_)
        n = tname(o)
        for k, v in B.items():
            if isinstance(v, TypeObj) and v.name == n:
                return v
        mod = {"module": None, "function": None, "builtin_function_or_method": None, "method": None}
        return TypeObj(n, None, None, None if n in mod else ("_io" if n == "TextIOWrapper" else None))

    @bf("id")
    def _id(o):
        return 140000000000000 + (hash(repr(type(o))) % 10 ** 9) * 16 if isinstance(o, (Module, TypeObj)) else 139800000000000 + random.randint(0, 10 ** 8) * 16

    @bf("dir")
    def _dir(*a):
        if not a:
            return sorted(set(it.main.vars))
        o = a[0]
        if isinstance(o, Module):
            return sorted(o.attrs) + ["__doc__", "__file__", "__loader__", "__name__", "__package__", "__spec__"]
        if isinstance(o, (str, list, dict, set, tuple, bytes, int, float)):
            return sorted(METHODS_OF.get(type(o), set()) | {"__class__", "__doc__", "__eq__", "__hash__", "__init__", "__len__", "__repr__", "__str__"})
        if isinstance(o, Inst):
            return sorted(set(o.attrs) | set(o.cls.ns))
        return ["__class__", "__doc__", "__init__", "__repr__", "__str__"]

    @bf("vars")
    def _vars(*a):
        if not a:
            return dict(it.main.vars)
        if isinstance(a[0], Inst):
            return a[0].attrs
        if isinstance(a[0], Module):
            return dict(a[0].attrs)
        raise mkexc("TypeError", "vars() argument must have __dict__ attribute")

    @bf("globals")
    def _globals():
        return it.main.vars

    @bf("locals")
    def _locals():
        return it.main.vars

    @bf("getattr")
    def _getattr(o, name, *default):
        if not isinstance(name, str):
            raise mkexc("TypeError", "attribute name must be string, not '" + tname(name) + "'")
        if name.startswith("__") and name not in ("__name__", "__class__", "__file__", "__doc__"):
            if default:
                return default[0]
            raise mkexc("AttributeError", f"'{tname(o)}' object has no attribute '{name}'")
        try:
            return it.getattr(o, name)
        except PyExc as e:
            if default and isinstance(e.inst, ExcInst) and e.inst.cls.issub(EXC["AttributeError"]):
                return default[0]
            raise

    @bf("hasattr")
    def _hasattr(o, name):
        try:
            _getattr(o, name)
            return True
        except PyExc:
            return False

    @bf("setattr")
    def _setattr(o, name, v):
        if isinstance(o, (Inst, Func)):
            o.attrs[name] = v
        elif isinstance(o, Module):
            o.attrs[name] = v
        else:
            raise mkexc("AttributeError", f"'{tname(o)}' object has no attribute '{name}'")

    @bf("exit")
    def _exit(code=None):
        raise Exit(code)

    B["quit"] = Builtin("quit", _exit)

    @bf("help")
    def _help(*a):
        if not a:
            it.host.out("out", "\nWelcome to Python 3.11's help utility!\n\nIf this is your first time using Python, you should "
                               "definitely check out\nthe tutorial on the internet at https://docs.python.org/3.11/tutorial/.\n\n")
            raise mkexc("EOFError")
        it.host.out("out", f"Help on {tname(a[0])} object:\n\n")

    @bf("__import__")
    def _imp(name, *a, **k):
        return it.import_mod(name.split(".")[0]) if not k.get("fromlist") else it.import_mod(name)

    # NOTE: the visitor's eval()/exec() are interpreted by THIS evaluator (ast.parse + Interp walk);
    # the host's eval/exec/compile are never called anywhere in this module.
    @bf("eval")
    def _eval(src, g=None, l=None):
        if not isinstance(src, str):
            raise mkexc("TypeError", "eval() arg 1 must be a string, bytes or code object")
        try:
            tree = ast.parse(src.strip(), "<string>", mode="eval")
        except SyntaxError as e:
            raise mkexc("SyntaxError", e.msg)
        return it.ev(tree.body, it.main)

    @bf("exec")
    def _exec(src, g=None, l=None):
        if not isinstance(src, (str, bytes)):
            raise mkexc("TypeError", "exec() arg 1 must be a string, bytes or code object")
        src = src.decode() if isinstance(src, bytes) else src
        try:
            tree = ast.parse(src, "<string>")
        except SyntaxError as e:
            raise mkexc("SyntaxError", e.msg)
        it.block(tree.body, it.main)

    @bf("compile")
    def _compile(src, fn, mode, *a, **k):
        raise mkexc("TypeError", "compile() is not available")

    # types
    def conv(pt, name):
        def fn(*a, **k):
            if pt is str and len(a) == 1 and not k:
                return pstr_obj(it, a[0])
            if pt in (list, tuple, set, frozenset) and a:
                seq = list(it.iterate(a[0]))
                if len(seq) > MAX_SEQ:
                    raise mkexc("MemoryError")
                return pt(seq)
            if pt is dict and a and not isinstance(a[0], dict):
                return _wrap(dict, list(it.iterate(a[0])), **k)
            if pt is bytes and a and isinstance(a[0], int) and a[0] > MAX_STR:
                raise mkexc("MemoryError")
            if pt in (int, float) and a and isinstance(a[0], (Inst, Module, Builtin, Func, ExcInst)):
                raise mkexc("TypeError", f"{name}() argument must be a string, a bytes-like object or a real number, not '{tname(a[0])}'")
            if pt is range:
                return _wrap(range, *a)
            return _wrap(pt, *a, **k)
        return TypeObj(name, pt, fn)

    for pt in (int, float, str, bool, list, tuple, dict, set, frozenset, bytes, bytearray, complex, range, slice):
        B[pt.__name__] = conv(pt, pt.__name__)
    B["object"] = TypeObj("object", object, lambda: Inst(ClassObj("object", [], {})))
    for n, c in EXC.items():
        if n not in B:
            B[n] = c
    B["NotImplemented"] = NotImplemented
    B["Ellipsis"] = Ellipsis
    B["__name__"] = "builtins"
    return B


def pstr_obj(it, a):
    if isinstance(a, Inst):
        m, ok = a.cls.lookup("__str__")
        if ok:
            return pstr(it.call(m, [a], {}))
        m, ok = a.cls.lookup("__repr__")
        if ok:
            return pstr(it.call(m, [a], {}))
        if a.cls.exc_base():
            args = a.attrs.get("args", ())
            return pstr(args[0]) if len(args) == 1 else ("" if not args else prepr(args))
    return pstr(a)


def prepr_obj(it, a):
    if isinstance(a, Inst) and it is not None:
        m, ok = a.cls.lookup("__repr__")
        if ok:
            return pstr(it.call(m, [a], {}))
    return prepr(a)


# =============================================================================================== regex (guarded)
_NESTED = re.compile(r"\((?:[^()\\]|\\.)*[+*}](?:[^()\\]|\\.)*\)[+*{]")


def re_guard(pattern, s=None):
    p = pattern.pattern if isinstance(pattern, re.Pattern) else pattern
    if isinstance(p, bytes):
        p = p.decode("latin-1")
    if len(p) > 2000 or _NESTED.search(p) or (s is not None and len(s) > 1_000_000):
        raise Hang()


def re_call(it, fn, pattern, *a, flags=0, **k):
    try:
        if fn == "compile":
            re_guard(pattern)
            return re.compile(pattern, flags or (a[0] if a else 0))
        s = a[0] if a else k.get("string", "")
        re_guard(pattern, s)
        rest = list(a[1:])
        if fn in ("sub", "subn"):
            repl = a[0]
            s = a[1]
            re_guard(pattern, s)
            if not isinstance(repl, (str, bytes)):
                f = it.pycallable(repl)
                repl = lambda m: f(m)  # noqa: E731
            return getattr(re, fn)(pattern, repl, s, *a[2:], **({"flags": flags} if flags else {}), **k)
        if fn == "finditer":
            return iter(list(re.finditer(pattern, s, *rest, **({"flags": flags} if flags else {}))))
        return getattr(re, fn)(pattern, s, *rest, **({"flags": flags} if flags else {}), **k)
    except re.error as e:
        raise PyExc(ExcInst(REERR, (str(e),)))
    except PyExc:
        raise
    except Hang:
        raise
    except Exception as e:
        raise conv_exc(e)


# =============================================================================================== modules
def make_module(it, name):
    h = it.host
    top = name.split(".")[0]
    if not h.module_exists(name):
        return None
    M = Module(name, {}, h.module_origin(name))
    A = M.attrs
    B = Builtin

    if name == "sys":
        A.update(version=SYS_VERSION, executable="/usr/bin/python3", platform="linux", argv=list(it.argv),
                 byteorder="little", maxsize=9223372036854775807, prefix="/usr", exec_prefix="/usr",
                 base_prefix="/usr", hexversion=0x30B02F0, api_version=1013, copyright="Copyright (c) 2001-2023 Python Software Foundation.\nAll Rights Reserved.",
                 version_info=StructSeq("sys.version_info", ("major", "minor", "micro", "releaselevel", "serial"), (3, 11, 2, "final", 0)),
                 path=["", "/usr/lib/python311.zip", "/usr/lib/python3.11", "/usr/lib/python3.11/lib-dynload",
                       "/usr/local/lib/python3.11/dist-packages", "/usr/lib/python3/dist-packages"],
                 stdout=it.stdout, stderr=it.stderr, stdin=it.stdin, __stdout__=it.stdout, __stderr__=it.stderr,
                 modules={k: v for k, v in it.modules.items()}, builtin_module_names=tuple(sorted(BUILTIN_MODULES)),
                 implementation=NS("namespace", ("name", "cache_tag", "version"), name="cpython", cache_tag="cpython-311",
                                   version=StructSeq("sys.version_info", ("major", "minor", "micro", "releaselevel", "serial"), (3, 11, 2, "final", 0))),
                 float_info=StructSeq("sys.float_info", ("max", "max_exp", "max_10_exp", "min", "min_exp", "min_10_exp", "dig", "mant_dig", "epsilon", "radix", "rounds"),
                                      (1.7976931348623157e+308, 1024, 308, 2.2250738585072014e-308, -1021, -307, 15, 53, 2.220446049250313e-16, 2, 1)),
                 maxunicode=1114111, platlibdir="lib", pycache_prefix=None, dont_write_bytecode=False, ps1=">>> ", ps2="... ")
        A["exit"] = B("exit", lambda code=None: (_ for _ in ()).throw(Exit(code)))
        A["getrecursionlimit"] = B("getrecursionlimit", lambda: 1000)
        A["setrecursionlimit"] = B("setrecursionlimit", lambda n: None)
        A["getdefaultencoding"] = B("getdefaultencoding", lambda: "utf-8")
        A["getfilesystemencoding"] = B("getfilesystemencoding", lambda: "utf-8")
        A["getsizeof"] = B("getsizeof", lambda o, *d: _wrap(__import__("sys").getsizeof, o) if isinstance(o, (int, float, str, bytes, list, tuple, dict, set)) else 56)
        A["getrefcount"] = B("getrefcount", lambda o: random.randint(2, 9))
        A["exc_info"] = B("exc_info", lambda: (None, None, None))
        A["intern"] = B("intern", lambda s: s)
        A["flags"] = NS("sys.flags", ("debug", "inspect", "interactive", "optimize", "dont_write_bytecode", "no_user_site",
                                      "no_site", "ignore_environment", "verbose", "bytes_warning", "quiet", "hash_randomization",
                                      "isolated", "dev_mode", "utf8_mode", "warn_default_encoding", "safe_path", "int_max_str_digits"),
                        debug=0, inspect=0, interactive=0, optimize=0, dont_write_bytecode=0, no_user_site=0, no_site=0,
                        ignore_environment=0, verbose=0, bytes_warning=0, quiet=0, hash_randomization=1, isolated=0,
                        dev_mode=False, utf8_mode=0, warn_default_encoding=0, safe_path=False, int_max_str_digits=-1)
        return M

    if name in ("os", "posix"):
        env = Environ(h.environ())
        uname = StructSeq("posix.uname_result", ("sysname", "nodename", "release", "version", "machine"),
                          ("Linux", h.hostname, h.kernel[0], h.kernel[1], "x86_64"))
        A.update(name="posix", sep="/", altsep=None, extsep=".", pathsep=":", linesep="\n", curdir=".", pardir="..",
                 devnull="/dev/null", defpath="/bin:/usr/bin", environ=env, environb=None,
                 O_RDONLY=0, O_WRONLY=1, O_RDWR=2, O_CREAT=64, O_APPEND=1024, O_TRUNC=512, F_OK=0, R_OK=4, W_OK=2, X_OK=1,
                 SEEK_SET=0, SEEK_CUR=1, SEEK_END=2, EX_OK=0, WNOHANG=1)
        A["getenv"] = B("getenv", lambda k, d=None: env.get(k, d))
        A["putenv"] = B("putenv", lambda k, v: None)
        A["getpid"] = B("getpid", lambda: h.pid)
        A["getppid"] = B("getppid", lambda: h.ppid)
        A["getuid"] = A["geteuid"] = B("getuid", lambda: h.uid)
        A["getgid"] = A["getegid"] = B("getgid", lambda: h.gid)
        A["getgroups"] = B("getgroups", lambda: h.groups())
        A["getlogin"] = B("getlogin", lambda: h.login)
        A["getcwd"] = B("getcwd", lambda: h.cwd)
        A["getcwdb"] = B("getcwdb", lambda: h.cwd.encode())
        A["chdir"] = B("chdir", lambda p: h.chdir(p))
        A["uname"] = B("uname", lambda: uname)
        A["urandom"] = B("urandom", lambda n: __import__("os").urandom(min(int(n), MAX_STR)) if int(n) >= 0 else (_ for _ in ()).throw(mkexc("ValueError", "negative argument not allowed")))
        A["cpu_count"] = B("cpu_count", lambda: 2)
        A["getloadavg"] = B("getloadavg", lambda: h.loadavg())
        A["listdir"] = B("listdir", lambda p=".": h.listdir(p))
        A["listdir"] = B("listdir", lambda p=".": h.listdir(_fsp(p)))
        A["scandir"] = B("scandir", lambda p=".": iter([DirEntry(h, _fsp(p), x, d, l) for x, d, l in _typed(h, _fsp(p))]))
        A["walk"] = B("walk", lambda top, topdown=True, onerror=None, followlinks=False: _os_walk(h, _fsp(top), topdown, followlinks))
        A["stat"] = B("stat", lambda p, *, dir_fd=None, follow_symlinks=True: h.stat(_fsp(p), follow=follow_symlinks))
        A["lstat"] = B("lstat", lambda p, *, dir_fd=None: h.stat(_fsp(p), follow=False))
        A["fspath"] = B("fspath", lambda p: _fsp(p))
        A["major"] = B("major", lambda d: (d >> 8) & 0xfff)
        A["minor"] = B("minor", lambda d: (d & 0xff) | ((d >> 12) & 0xfff00))
        A["makedev"] = B("makedev", lambda a, b: ((a & 0xfff) << 8) | (b & 0xff) | ((b & 0xfff00) << 12))
        A["access"] = B("access", lambda p, m: h.access(p, m))
        A["system"] = B("system", lambda c: it.system(c))
        A["popen"] = B("popen", lambda c, mode="r", *a: PyFile(it, c, "r", it.run_cmd(c, True, capture=True)[1], None))
        A["remove"] = A["unlink"] = B("remove", lambda p: h.remove(p))
        A["rmdir"] = B("rmdir", lambda p: h.rmdir(p))
        A["mkdir"] = B("mkdir", lambda p, mode=0o777, **k: h.mkdir(p))
        A["makedirs"] = B("makedirs", lambda p, mode=0o777, exist_ok=False: h.makedirs(p, exist_ok))
        A["rename"] = A["replace"] = B("rename", lambda a, b: h.rename(a, b))
        A["chmod"] = B("chmod", lambda p, m, **k: h.chmod(p, m))
        A["readlink"] = B("readlink", lambda p: h.readlink(p))
        A["kill"] = B("kill", lambda pid, sig: h.kill(pid, sig))
        A["fork"] = B("fork", lambda: h.next_pid())
        A["setsid"] = B("setsid", lambda: h.pid)
        A["umask"] = B("umask", lambda m: 0o022)
        A["dup2"] = B("dup2", lambda a, b, *c: b)
        A["dup"] = B("dup", lambda a: 4)
        A["close"] = B("close", lambda fd: None)
        A["isatty"] = B("isatty", lambda fd: h.has_pty and fd in (0, 1, 2))
        A["ttyname"] = B("ttyname", lambda fd: "/dev/pts/0" if h.has_pty else (_ for _ in ()).throw(oserr(25)))
        A["get_terminal_size"] = B("get_terminal_size", lambda *a: StructSeq("os.terminal_size", ("columns", "lines"), h.term_size()))
        A["waitpid"] = B("waitpid", lambda pid, o: (_ for _ in ()).throw(oserr(10, cls="ChildProcessError")))
        A["wait"] = B("wait", lambda: (_ for _ in ()).throw(oserr(10, cls="ChildProcessError")))
        A["nice"] = B("nice", lambda n: n)
        A["sync"] = B("sync", lambda: None)
        A["times"] = B("times", lambda: StructSeq("posix.times_result", ("user", "system", "children_user", "children_system", "elapsed"),
                                                  (round(it.vclock, 2), 0.01, 0.0, 0.0, round(time.time() - h.boot, 2))))
        A["strerror"] = B("strerror", lambda n: ERRNO.get(n, f"Unknown error {n}"))
        for nm in ("setuid", "setgid", "seteuid", "setegid", "setreuid", "setregid", "setresuid", "setresgid", "chroot",
                   "setgroups", "chown", "lchown"):
            A[nm] = B(nm, (lambda nm: lambda *a: h.priv_op(nm, *a))(nm))
        for nm in ("execv", "execve", "execl", "execle", "execlp", "execvp", "execvpe", "execlpe"):
            A[nm] = B(nm, (lambda nm: lambda f, *a: it.do_exec(nm, f, a))(nm))
        A["_exit"] = B("_exit", lambda c: (_ for _ in ()).throw(Exit(c)))
        A["path"] = make_module(it, "os.path") if name == "os" else None
        if name == "posix":
            A.pop("path")
        return M

    if name in ("os.path", "posixpath"):
        import posixpath as pp
        for nm in ("join", "basename", "dirname", "split", "splitext", "normpath", "isabs", "commonprefix", "relpath", "splitdrive"):
            A[nm] = B(nm, (lambda f: lambda *a: _wrap(f, *a))(getattr(pp, nm)))
        A["sep"] = "/"
        A["abspath"] = B("abspath", lambda p: pp.normpath(pp.join(h.cwd, p)))
        A["realpath"] = B("realpath", lambda p, **k: h.realpath(p))
        A["expanduser"] = B("expanduser", lambda p: h.home + p[1:] if p == "~" or p.startswith("~/") else p)
        A["expandvars"] = B("expandvars", lambda p: re.sub(r"\$(\w+)|\$\{(\w+)\}", lambda m: h.environ().get(m.group(1) or m.group(2), m.group(0)), p))
        A["exists"] = B("exists", lambda p: h.exists(p))
        A["lexists"] = B("lexists", lambda p: h.exists(p, follow=False))
        A["isfile"] = B("isfile", lambda p: h.isfile(p))
        A["isdir"] = B("isdir", lambda p: h.isdir(p))
        A["islink"] = B("islink", lambda p: h.islink(p))
        A["ismount"] = B("ismount", lambda p: pp.normpath(p) in ("/", "/boot", "/srv/backup", "/proc", "/sys", "/dev", "/run"))
        A["getsize"] = B("getsize", lambda p: h.stat(_fsp(p)).st_size)
        A["getmtime"] = B("getmtime", lambda p: h.stat(_fsp(p)).st_mtime)
        A["getctime"] = B("getctime", lambda p: h.stat(_fsp(p)).st_ctime)
        A["getatime"] = B("getatime", lambda p: h.stat(_fsp(p)).st_atime)
        return M

    if name == "pathlib":
        A["Path"] = A["PosixPath"] = TypeObj("PosixPath", None, lambda *a: PathObj(it, *a), "pathlib")
        A["PurePath"] = A["PurePosixPath"] = A["Path"]
        return M

    if name == "platform":
        u = StructSeq("uname_result", ("system", "node", "release", "version", "machine"),
                      ("Linux", h.hostname, h.kernel[0], h.kernel[1], "x86_64"))
        A.update({
            "system": B("system", lambda: "Linux"), "node": B("node", lambda: h.hostname),
            "release": B("release", lambda: h.kernel[0]), "version": B("version", lambda: h.kernel[1]),
            "machine": B("machine", lambda: "x86_64"), "processor": B("processor", lambda: ""),
            "uname": B("uname", lambda: u), "architecture": B("architecture", lambda *a: ("64bit", "ELF")),
            "python_version": B("python_version", lambda: PY_VER),
            "python_version_tuple": B("python_version_tuple", lambda: ("3", "11", "2")),
            "python_implementation": B("python_implementation", lambda: "CPython"),
            "python_compiler": B("python_compiler", lambda: "GCC 12.2.0"),
            "python_build": B("python_build", lambda: ("main", "Mar 13 2023 12:18:29")),
            "libc_ver": B("libc_ver", lambda *a: ("glibc", "2.36")),
            "platform": B("platform", lambda *a, **k: f"Linux-{h.kernel[0]}-x86_64-with-glibc2.36"),
            "freedesktop_os_release": B("freedesktop_os_release", lambda: h.os_release()),
        })
        return M

    if name == "socket":
        A.update(AF_INET=2, AF_INET6=10, AF_UNIX=1, AF_UNSPEC=0, SOCK_STREAM=1, SOCK_DGRAM=2, SOCK_RAW=3, SOL_SOCKET=1,
                 SO_REUSEADDR=2, SO_KEEPALIVE=9, SO_BROADCAST=6, IPPROTO_TCP=6, IPPROTO_UDP=17, IPPROTO_ICMP=1,
                 TCP_NODELAY=1, SHUT_RD=0, SHUT_WR=1, SHUT_RDWR=2, INADDR_ANY=0,
                 timeout=EXC["TimeoutError"], error=EXC["OSError"], gaierror=GAIERROR, herror=HERROR)

        def mksock(family=2, type=1, proto=0, fileno=None):
            if type == 3 and not h.is_root:
                raise oserr(1)
            return PySocket(it, family, type, proto)
        A["socket"] = TypeObj("socket", None, mksock, "socket")
        A["gethostname"] = B("gethostname", lambda: h.hostname)
        A["getfqdn"] = B("getfqdn", lambda *a: h.hostname if not a or a[0] in ("", h.hostname) else a[0])
        A["gethostbyname"] = B("gethostbyname", lambda n: h.resolve(n) or (_ for _ in ()).throw(
            PyExc(ExcInst(GAIERROR, (-2, "Name or service not known"), errno=-2, strerror="Name or service not known"))))
        A["gethostbyaddr"] = B("gethostbyaddr", lambda ip: (h.hostname, [], [ip]) if h.is_local(ip) else (_ for _ in ()).throw(
            PyExc(ExcInst(HERROR, (1, "Unknown host"), errno=1, strerror="Unknown host"))))

        def getaddrinfo(host, port, *a, **k):
            ip = h.resolve(str(host)) if host else "127.0.0.1"
            if ip is None:
                raise PyExc(ExcInst(GAIERROR, (-2, "Name or service not known"), errno=-2, strerror="Name or service not known"))
            return [(2, 1, 6, "", (ip, int(port or 0))), (2, 2, 17, "", (ip, int(port or 0)))]
        A["getaddrinfo"] = B("getaddrinfo", getaddrinfo)

        def create_connection(addr, timeout=None, *a, **k):
            s = PySocket(it)
            s.timeout = timeout
            s.m_connect(tuple(addr))
            return s
        A["create_connection"] = B("create_connection", create_connection)
        A["setdefaulttimeout"] = B("setdefaulttimeout", lambda t: setattr(it, "sock_default_timeout", t))
        A["getdefaulttimeout"] = B("getdefaulttimeout", lambda: it.sock_default_timeout)
        A["inet_aton"] = B("inet_aton", lambda s: _wrap(__import__("socket").inet_aton, s))
        A["inet_ntoa"] = B("inet_ntoa", lambda b: _wrap(__import__("socket").inet_ntoa, b))
        A["htons"] = B("htons", lambda x: ((x & 0xFF) << 8) | (x >> 8 & 0xFF))
        A["ntohs"] = A["htons"]
        return M

    if name == "subprocess":
        A.update(PIPE=-1, STDOUT=-2, DEVNULL=-3, CalledProcessError=CALLEDPROC, TimeoutExpired=ExcClass("TimeoutExpired", EXC["Exception"], "subprocess"))

        def run(args, *a, capture_output=False, shell=False, check=False, text=False, universal_newlines=False,
                stdout=None, stderr=None, input=None, encoding=None, timeout=None, **k):
            cap = capture_output or stdout == -1
            rc, out = it.run_cmd(args, shell, capture=cap)
            tx = text or universal_newlines or encoding
            o = (out.decode("utf-8", "replace") if tx else out) if cap else None
            e = ("" if tx else b"") if (capture_output or stderr == -1) else None
            if check and rc:
                raise PyExc(ExcInst(CALLEDPROC, (rc, args), returncode=rc, cmd=args, output=o, stdout=o, stderr=e),
                            ) if False else _cpe(rc, args, o)
            return NS("CompletedProcess", ("args", "returncode") + (("stdout",) if cap else ()) + (("stderr",) if e is not None else ()),
                      args=args, returncode=rc, stdout=o, stderr=e)
        A["run"] = B("run", run)
        A["call"] = B("call", lambda args, *a, shell=False, **k: it.run_cmd(args, shell, capture=False)[0])

        def check_call(args, *a, shell=False, **k):
            rc = it.run_cmd(args, shell, capture=False)[0]
            if rc:
                raise _cpe(rc, args, None)
            return 0
        A["check_call"] = B("check_call", check_call)

        def check_output(args, *a, shell=False, text=False, universal_newlines=False, encoding=None, stderr=None, **k):
            rc, out = it.run_cmd(args, shell, capture=True)
            o = out.decode("utf-8", "replace") if (text or universal_newlines or encoding) else out
            if rc:
                raise _cpe(rc, args, o)
            return o
        A["check_output"] = B("check_output", check_output)
        A["getoutput"] = B("getoutput", lambda c: it.run_cmd(c, True, capture=True)[1].decode("utf-8", "replace").rstrip("\n"))
        A["getstatusoutput"] = B("getstatusoutput", lambda c: (lambda r: (r[0], r[1].decode("utf-8", "replace").rstrip("\n")))(it.run_cmd(c, True, capture=True)))
        A["Popen"] = TypeObj("Popen", None, lambda args, *a, **k: Popen(it, args, k), "subprocess")
        return M

    if name == "pty":
        A["spawn"] = B("spawn", lambda argv, *a: it.do_exec("spawn", argv if isinstance(argv, str) else (list(argv)[0] if argv else "sh"),
                                                              ([argv] if isinstance(argv, str) else [list(argv)])))
        A["fork"] = B("fork", lambda: (h.next_pid(), 4))
        A["openpty"] = B("openpty", lambda: (3, 4))
        A.update(STDIN_FILENO=0, STDOUT_FILENO=1, STDERR_FILENO=2, CHILD=0)
        return M

    if name == "time":
        def struct(t, utc=False):
            tm = time.gmtime(t) if utc else time.localtime(t)
            return StructSeq("time.struct_time", ("tm_year", "tm_mon", "tm_mday", "tm_hour", "tm_min", "tm_sec", "tm_wday", "tm_yday", "tm_isdst"), tuple(tm)[:9])
        A["time"] = B("time", lambda: it.now())
        A["time_ns"] = B("time_ns", lambda: int(it.now() * 1e9))
        A["perf_counter"] = A["monotonic"] = B("perf_counter", lambda: (it.now() - h.boot))
        A["perf_counter_ns"] = A["monotonic_ns"] = B("perf_counter_ns", lambda: int((it.now() - h.boot) * 1e9))
        A["process_time"] = B("process_time", lambda: 0.02 + it.vclock)
        A["sleep"] = B("sleep", lambda s: it.sleep(s))
        A["ctime"] = B("ctime", lambda *t: time.ctime(t[0] if t and t[0] is not None else it.now()))
        A["asctime"] = B("asctime", lambda *t: time.asctime(tuple(t[0]) if t else time.localtime(it.now())))
        A["localtime"] = B("localtime", lambda *t: struct(t[0] if t and t[0] is not None else it.now()))
        A["gmtime"] = B("gmtime", lambda *t: struct(t[0] if t and t[0] is not None else it.now(), True))
        A["strftime"] = B("strftime", lambda f, *t: _wrap(time.strftime, f, tuple(t[0]) if t else time.localtime(it.now())))
        A["mktime"] = B("mktime", lambda t: _wrap(time.mktime, tuple(t)))
        A["timezone"] = 0
        A["tzname"] = ("UTC", "UTC")
        return M

    if name == "json":
        def dumps(o, indent=None, sort_keys=False, separators=None, default=None, ensure_ascii=True, **k):
            try:
                return json.dumps(o, indent=indent, sort_keys=sort_keys, separators=separators, ensure_ascii=ensure_ascii,
                                  default=(lambda x: (_ for _ in ()).throw(TypeError(f"Object of type {tname(x)} is not JSON serializable"))) if default is None else it.pycallable(default))
            except TypeError as e:
                raise mkexc("TypeError", str(e))
            except ValueError as e:
                raise mkexc("ValueError", str(e))
        A["dumps"] = B("dumps", dumps)
        A["loads"] = B("loads", lambda s, **k: _wrap(json.loads, s))
        A["dump"] = B("dump", lambda o, f, **k: f.m_write(dumps(o, **k)))
        A["load"] = B("load", lambda f, **k: _wrap(json.loads, f.m_read()))
        A["JSONDecodeError"] = JSONERR
        return M

    if name == "base64":
        for nm in ("b64encode", "b64decode", "b32encode", "b32decode", "b16encode", "b16decode", "urlsafe_b64encode",
                   "urlsafe_b64decode", "b85encode", "b85decode", "a85encode", "a85decode", "encodebytes", "decodebytes",
                   "standard_b64encode", "standard_b64decode"):
            A[nm] = B(nm, (lambda f: lambda *a, **k: _wrap(f, *a, **k))(getattr(base64, nm)))
        return M
    if name == "binascii":
        for nm in ("hexlify", "unhexlify", "b2a_hex", "a2b_hex", "b2a_base64", "a2b_base64", "crc32"):
            A[nm] = B(nm, (lambda f: lambda *a, **k: _wrap(f, *a, **k))(getattr(binascii, nm)))
        A["Error"] = BINERR
        return M
    if name == "zlib":
        for nm in ("compress", "decompress", "crc32", "adler32"):
            A[nm] = B(nm, (lambda f: lambda *a, **k: _wrap(f, *a, **k))(getattr(zlib, nm)))
        return M
    if name == "hashlib":
        algos = ["md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_256", "sha3_512", "blake2b", "blake2s"]
        for nm in algos:
            A[nm] = B(f"openssl_{nm}", (lambda nm: lambda d=b"", **k: PyHash(nm, d))(nm))
        A["new"] = B("new", lambda nm, d=b"", **k: PyHash(nm, d) if nm.lower() in algos else (_ for _ in ()).throw(mkexc("ValueError", f"unsupported hash type {nm}")))
        A["algorithms_available"] = set(algos)
        A["algorithms_guaranteed"] = set(algos)
        return M
    if name == "random":
        r = random.Random()
        for nm in ("random", "randint", "uniform", "choice", "randrange", "getrandbits", "gauss", "sample", "choices"):
            A[nm] = B(nm, (lambda f: lambda *a, **k: _wrap(f, *[list(it.iterate(x)) if not isinstance(x, (int, float, list, tuple, str, range)) else x for x in a], **k))(getattr(r, nm)))
        A["shuffle"] = B("shuffle", lambda x: _wrap(r.shuffle, x))
        A["seed"] = B("seed", lambda *a: _wrap(r.seed, *a))
        return M
    if name == "secrets":
        import secrets as S
        A["token_hex"] = B("token_hex", lambda n=32: S.token_hex(min(int(n), 1 << 20)))
        A["token_bytes"] = B("token_bytes", lambda n=32: S.token_bytes(min(int(n), 1 << 20)))
        A["token_urlsafe"] = B("token_urlsafe", lambda n=32: S.token_urlsafe(min(int(n), 1 << 20)))
        A["choice"] = B("choice", lambda s: _wrap(S.choice, s))
        A["randbelow"] = B("randbelow", lambda n: _wrap(S.randbelow, n))
        return M
    if name == "math":
        for nm in dir(math):
            if nm.startswith("_"):
                continue
            v = getattr(math, nm)
            if callable(v):
                if nm == "factorial":
                    A[nm] = B(nm, lambda n: (_ for _ in ()).throw(Hang()) if isinstance(n, int) and n > 20000 else _wrap(math.factorial, n))
                elif nm in ("comb", "perm", "prod", "lcm"):
                    A[nm] = B(nm, (lambda f: lambda *a: _wrap(f, *a) if all(not isinstance(x, int) or x < 100000 for x in a) else (_ for _ in ()).throw(Hang()))(v))
                else:
                    A[nm] = B(nm, (lambda f: lambda *a: _wrap(f, *a))(v))
            else:
                A[nm] = v
        return M
    if name == "string":
        for nm in ("ascii_letters", "ascii_lowercase", "ascii_uppercase", "digits", "hexdigits", "octdigits",
                   "punctuation", "printable", "whitespace"):
            A[nm] = getattr(string, nm)
        A["capwords"] = B("capwords", lambda s, sep=None: string.capwords(s, sep))
        return M
    if name == "getpass":
        A["getuser"] = B("getuser", lambda: h.environ().get("LOGNAME") or h.username)

        def getpass_(prompt="Password: ", stream=None):
            h.out("err" if False else "out", prompt)
            ln = h.read_line(echo=False)
            h.out("out", "\n")
            if ln is None:
                raise mkexc("EOFError")
            return ln
        A["getpass"] = B("getpass", getpass_)
        return M
    if name in ("pwd", "grp", "spwd"):
        if name == "pwd":
            def ent(f):
                return StructSeq("pwd.struct_passwd", ("pw_name", "pw_passwd", "pw_uid", "pw_gid", "pw_gecos", "pw_dir", "pw_shell"),
                                 (f[0], f[1], int(f[2]), int(f[3]), f[4], f[5], f[6]))
            rows = lambda: [ent(f) for f in h.passwd()]  # noqa: E731
            A["getpwall"] = B("getpwall", rows)
            A["getpwnam"] = B("getpwnam", lambda n: next((r for r in rows() if r[0] == n), None) or (_ for _ in ()).throw(mkexc("KeyError", f"getpwnam(): name not found: '{n}'")))
            A["getpwuid"] = B("getpwuid", lambda u: next((r for r in rows() if r[2] == u), None) or (_ for _ in ()).throw(mkexc("KeyError", f"getpwuid(): uid not found: {u}")))
        elif name == "grp":
            def gent(f):
                return StructSeq("grp.struct_group", ("gr_name", "gr_passwd", "gr_gid", "gr_mem"), (f[0], f[1], int(f[2]), [x for x in f[3].split(",") if x]))
            rows = lambda: [gent(f) for f in h.group()]  # noqa: E731
            A["getgrall"] = B("getgrall", rows)
            A["getgrnam"] = B("getgrnam", lambda n: next((r for r in rows() if r[0] == n), None) or (_ for _ in ()).throw(mkexc("KeyError", f"getgrnam(): name not found: '{n}'")))
            A["getgrgid"] = B("getgrgid", lambda g: next((r for r in rows() if r[2] == g), None) or (_ for _ in ()).throw(mkexc("KeyError", f"getgrgid(): gid not found: {g}")))
        else:
            A["getspnam"] = B("getspnam", lambda n: (_ for _ in ()).throw(mkexc("PermissionError", "No permission to read shadow password database")) if not h.is_root else
                              (_ for _ in ()).throw(mkexc("KeyError", f"getspnam(): name not found")))
        return M
    if name == "uuid":
        A["uuid4"] = B("uuid4", lambda: _uuid.uuid4())
        A["uuid1"] = B("uuid1", lambda *a: _uuid.uuid1())
        A["UUID"] = TypeObj("UUID", _uuid.UUID, lambda *a, **k: _wrap(_uuid.UUID, *a, **k), "uuid")
        A["getnode"] = B("getnode", lambda: h.mac_int())
        return M
    if name == "datetime":
        A["datetime"] = TypeObj("datetime", _dt.datetime, lambda *a, **k: _wrap(_dt.datetime, *a, **k), "datetime")
        A["date"] = TypeObj("date", _dt.date, lambda *a, **k: _wrap(_dt.date, *a, **k), "datetime")
        A["timedelta"] = TypeObj("timedelta", _dt.timedelta, lambda *a, **k: _wrap(_dt.timedelta, *a, **k), "datetime")
        A["timezone"] = Module("datetime.timezone", {"utc": _dt.timezone.utc})
        return M
    if name == "re":
        for nm in ("search", "match", "fullmatch", "findall", "finditer", "sub", "subn", "split", "compile"):
            A[nm] = B(nm, (lambda nm: lambda p, *a, **k: re_call(it, nm, p, *a, **k))(nm))
        A["escape"] = B("escape", lambda s: re.escape(s))
        A.update(I=re.I, IGNORECASE=re.I, M=re.M, MULTILINE=re.M, S=re.S, DOTALL=re.S, X=re.X, VERBOSE=re.X, A=re.A, ASCII=re.A,
                 error=REERR)
        return M
    if name == "shutil":
        A["which"] = B("which", lambda c, *a, **k: h.which(c))
        A["disk_usage"] = B("disk_usage", lambda p: NS("usage", ("total", "used", "free"), **h.disk_usage(p)))
        A["get_terminal_size"] = B("get_terminal_size", lambda *a: StructSeq("os.terminal_size", ("columns", "lines"), h.term_size()))
        A["copy"] = A["copyfile"] = A["copy2"] = B("copy", lambda a, b, **k: h.copy(a, b))
        A["move"] = B("move", lambda a, b, **k: h.rename(a, b) or b)
        A["rmtree"] = B("rmtree", lambda p, *a, **k: h.rmtree(p))
        return M
    if name in ("urllib", "urllib.request", "urllib.parse", "urllib.error", "http", "http.client", "ftplib", "smtplib", "telnetlib"):
        if name == "urllib":
            A["request"] = make_module(it, "urllib.request")
            A["parse"] = make_module(it, "urllib.parse")
            A["error"] = make_module(it, "urllib.error")
        if name == "urllib.error":
            A["URLError"] = URLERROR
            A["HTTPError"] = ExcClass("HTTPError", URLERROR, "urllib.error")
        if name == "urllib.parse":
            import urllib.parse as up
            for nm in ("quote", "unquote", "quote_plus", "unquote_plus", "urlencode", "urljoin"):
                A[nm] = B(nm, (lambda f: lambda *a, **k: _wrap(f, *a, **k))(getattr(up, nm)))
            A["urlparse"] = B("urlparse", lambda u: tuple(up.urlparse(u)))
        if name == "urllib.request":
            def urlopen(url, *a, timeout=None, **k):
                u = url if isinstance(url, str) else getattr(url, "url", "")
                host = re.sub(r"^[a-z]+://", "", str(u)).split("/")[0].split(":")[0]
                if not h.resolve(host):
                    raise PyExc(ExcInst(URLERROR, ("<urlopen error [Errno -2] Name or service not known>",)))
                it.sleep(timeout if timeout else random.uniform(129.5, 131.5))
                raise PyExc(ExcInst(URLERROR, ("<urlopen error timed out>" if timeout else "<urlopen error [Errno 110] Connection timed out>",)))
            A["urlopen"] = B("urlopen", urlopen)
            A["urlretrieve"] = B("urlretrieve", lambda url, *a, **k: urlopen(url))
            A["Request"] = TypeObj("Request", None, lambda url, *a, **k: NS("Request", ("url",), url=url), "urllib.request")
        return M
    if name in ("ssl", "ctypes", "threading", "multiprocessing", "signal", "select", "fcntl", "termios", "tty",
                "struct", "codecs", "itertools", "collections", "functools", "operator", "io", "tempfile", "glob",
                "stat", "errno", "argparse", "logging", "textwrap", "ipaddress", "hmac", "csv", "gzip", "tarfile",
                "zipfile", "sqlite3", "crypt", "asyncio", "queue", "traceback", "inspect", "types", "copy", "pprint",
                "decimal", "fractions", "statistics", "array", "mmap", "resource", "pickle", "shlex", "html", "xml",
                "email", "this", "__future__", "builtins", "warnings", "contextlib", "dataclasses", "enum", "typing",
                "abc", "atexit", "locale", "calendar", "heapq", "bisect", "weakref", "gc", "dis", "readline", "site",
                "unicodedata", "importlib", "venv", "ensurepip", "http.server", "socketserver", "selectors", "secrets",
                "borg", "msgpack", "packaging", "pdb", "timeit", "cmath", "marshal", "syslog", "grp", "pyexpat"):
        extra_module(it, name, A)
        return M
    extra_module(it, name, A)
    return M


def _cpe(rc, args, out):
    return PyExc(ExcInst(CALLEDPROC, (rc, args), returncode=rc, cmd=args, output=out, stdout=out),
                 ) if False else PyExc(_CPEInst(rc, args, out))


class _CPEInst(ExcInst):
    def __init__(self, rc, args, out):
        super().__init__(CALLEDPROC, (rc, args), returncode=rc, cmd=args, output=out, stdout=out, stderr=None)

    def __str__(self):
        cmd = self.attrs["cmd"]
        return f"Command {prepr(cmd)} returned non-zero exit status {self.attrs['returncode']}."


def extra_module(it, name, A):
    h = it.host
    B = Builtin
    if name == "this":
        h.out("out", "The Zen of Python, by Tim Peters\n\nBeautiful is better than ugly.\nExplicit is better than implicit.\n"
                     "Simple is better than complex.\nComplex is better than complicated.\nFlat is better than nested.\n"
                     "Sparse is better than dense.\nReadability counts.\nSpecial cases aren't special enough to break the rules.\n"
                     "Although practicality beats purity.\nErrors should never pass silently.\nUnless explicitly silenced.\n"
                     "In the face of ambiguity, refuse the temptation to guess.\nThere should be one-- and preferably only one --obvious way to do it.\n"
                     "Although that way may not be obvious at first unless you're Dutch.\nNow is better than never.\n"
                     "Although never is often better than *right* now.\nIf the implementation is hard to explain, it's a bad idea.\n"
                     "If the implementation is easy to explain, it may be a good idea.\nNamespaces are one honking great idea -- let's do more of those!\n")
    if name == "signal":
        A.update(SIGINT=2, SIGTERM=15, SIGKILL=9, SIGHUP=1, SIGCHLD=17, SIGPIPE=13, SIGALRM=14, SIG_IGN=1, SIG_DFL=0)
        A["signal"] = B("signal", lambda s, f: 0)
        A["alarm"] = B("alarm", lambda n: 0)
    if name == "threading":
        A["active_count"] = B("active_count", lambda: 1)
        A["Thread"] = TypeObj("Thread", None, lambda *a, target=None, args=(), **k: NS("Thread", (), start=B("start", lambda: it.call(target, list(args), {}) if target else None),
                                                                                    join=B("join", lambda *a: None)), "threading")
    if name == "struct":
        import struct as S
        for nm in ("pack", "unpack", "calcsize"):
            A[nm] = B(nm, (lambda f: lambda *a: _wrap(f, *a))(getattr(S, nm)))
    if name == "codecs":
        import codecs as C
        A["encode"] = B("encode", lambda o, enc="utf-8", *a: _wrap(C.encode, o, enc))
        A["decode"] = B("decode", lambda o, enc="utf-8", *a: _wrap(C.decode, o, enc))
    if name == "shlex":
        import shlex as S
        A["split"] = B("split", lambda s, *a, **k: _wrap(S.split, s))
        A["quote"] = B("quote", lambda s: _wrap(S.quote, s))
        A["join"] = B("join", lambda s: _wrap(S.join, list(s)))
    if name == "textwrap":
        import textwrap as T
        A["dedent"] = B("dedent", lambda s: T.dedent(s))
        A["fill"] = B("fill", lambda s, width=70, **k: T.fill(s, width))
        A["wrap"] = B("wrap", lambda s, width=70, **k: T.wrap(s, width))
        A["indent"] = B("indent", lambda s, p: T.indent(s, p))
    if name == "collections":
        A["Counter"] = TypeObj("Counter", None, lambda x=None: _counter(it, x), "collections")
        A["OrderedDict"] = TypeObj("OrderedDict", dict, lambda *a: dict(*a), "collections")
        A["defaultdict"] = TypeObj("defaultdict", dict, lambda *a: {}, "collections")
    if name == "itertools":
        import itertools as I
        for nm in ("count", "cycle", "repeat", "chain", "islice", "product", "permutations", "combinations", "accumulate"):
            A[nm] = B(nm, (lambda f, nm: lambda *a, **k: _wrap(f, *[it.iterate(x) if not isinstance(x, (int, str, list, tuple, range)) else x for x in a], **k))(getattr(I, nm), nm))
    if name == "errno":
        for k, v in ERRNO.items():
            pass
        A.update(EPERM=1, ENOENT=2, ESRCH=3, EINTR=4, EIO=5, EBADF=9, EAGAIN=11, ENOMEM=12, EACCES=13, EEXIST=17,
                 ENOTDIR=20, EISDIR=21, EINVAL=22, ENOSPC=28, EPIPE=32, ECONNREFUSED=111, ETIMEDOUT=110, ECONNRESET=104)
    if name == "stat":
        A.update(S_IRUSR=0o400, S_IWUSR=0o200, S_IXUSR=0o100, S_IRWXU=0o700, S_IRGRP=0o40, S_IXGRP=0o10, S_IROTH=0o4,
                 S_IXOTH=0o1, S_ISUID=0o4000, S_IFDIR=0o40000, S_IFREG=0o100000)
        A["S_ISDIR"] = B("S_ISDIR", lambda m: (m & 0o170000) == 0o40000)
        A["S_ISREG"] = B("S_ISREG", lambda m: (m & 0o170000) == 0o100000)
        A["filemode"] = B("filemode", lambda m: __import__("stat").filemode(m))
    if name == "glob":
        A["glob"] = B("glob", lambda p, **k: h.glob(p))
    if name == "tempfile":
        A["gettempdir"] = B("gettempdir", lambda: "/tmp")
        A["mktemp"] = B("mktemp", lambda *a, **k: "/tmp/tmp" + "".join(random.choice(string.ascii_lowercase + string.digits + "_") for _ in range(8)))
    if name == "ctypes":
        def cdll(n, *a, **k):
            if n in ("libc.so.6", "libc.so", None) or str(n).startswith("/lib/x86_64-linux-gnu/libc"):
                return Module("ctypes.CDLL", {})
            raise oserr(2, None) if False else mkexc("OSError", f"{n}: cannot open shared object file: No such file or directory")
        A["CDLL"] = TypeObj("CDLL", None, cdll, "ctypes")
    if name == "atexit":
        A["register"] = B("register", lambda f, *a, **k: f)
    if name == "multiprocessing":
        A["cpu_count"] = B("cpu_count", lambda: 2)
    if name == "resource":
        A["getrlimit"] = B("getrlimit", lambda r: (1024, 1048576) if r == 7 else (-1, -1))
        A["RLIMIT_NOFILE"] = 7
        A["getpagesize"] = B("getpagesize", lambda: 4096)
    if name == "locale":
        A["getlocale"] = B("getlocale", lambda *a: ("en_US", "UTF-8"))
        A["getpreferredencoding"] = B("getpreferredencoding", lambda *a: "UTF-8")
    if name == "importlib":
        A["import_module"] = B("import_module", lambda n, *a: it.import_mod(n))
    if name == "builtins":
        A.update(it.builtins)


def _counter(it, x):
    d = {}
    if x is not None:
        for v in it.iterate(x):
            d[v] = d.get(v, 0) + 1
    return d
