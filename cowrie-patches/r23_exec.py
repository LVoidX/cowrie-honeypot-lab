"""lab realism patch, round 23 (2026-12-12): execution-layer tells from blind audit #27 (explicit, 95% honeypot).

1. fstat on open files. python3: os.fstat(fd) returned None (pystd_r11 stub), f.fileno() was always 3. Now every
   open() file gets its own fd from the same table as os.open/os.pipe/sockets, os.fstat/os.stat(fd) return the same
   stat_result as os.stat(path) (= stat / ls -i), std fds are the pty (136,N) or a pipe (0,13) like lsof shows,
   unknown fds raise EBADF. perl: stat(FH)/lstat/-X FH/-X $fh, `_` (the last stat buffer), stat on unopened/closed
   handles (empty list, $! = EBADF), and the rest of perl's file tests (-p -S -b -c -u -g -k -t -T -B -M -A -C -o -O
   -R -W -X).
2. CPU-bound loops. mawk hung after its 1 s interpreter budget, perl after 1M steps (and built a 3M-element list for
   1..3000000), python ran ~10x slow. Counting loops whose body only accumulates (s += f(i), s *= c, n++, x = f(i))
   are now evaluated as a whole: integer polynomial sums in closed form, anything else as a C-level map/reduce pipeline
   over the counter (same float rounding as the sequential loop). Only our own code runs: the loop body is translated
   from the interpreter's AST into a tiny expression IR (numbers, the counter, + - * / % ^ and whitelisted math
   functions), never compiled or exec'd. The command then takes as long as mawk/perl/CPython need on this box
   (cost model per language, `time` user/sys booked on the session's counters). A truly endless loop, or one a real
   box would need hours for, keeps running until ^C like before. perl foreach over a range iterates lazily.
3. busybox applets print BusyBox 1.35 usage (real texts from debian:12's busybox) for --help, and reject options the
   applet does not have (`ls: unrecognized option '--version'` + usage, rc 1) instead of answering as GNU coreutils.
"""
from __future__ import annotations

import functools
import gzip
import itertools
import json
import lzma
import math
import operator
import os
import posixpath
import random
import re
import stat as _stat
import time
import traceback
from fractions import Fraction

commands: dict = {}


def _log(msg):
    try:
        from twisted.python import log
        log.msg(f"r23_exec: {msg}")
    except Exception:
        pass


def _safe(fn):
    try:
        fn()
    except Exception:
        _log(traceback.format_exc())


# ================================================================================================= loop engine
# IR: ("i",) the counter | ("c", v) a constant (literal or loop-invariant variable) | ("b", op, a, b) | ("u", fn, a)
class Bail(Exception):
    """The loop is not one we can summarise: run it the normal way."""


class Endless(Exception):
    """The loop would run forever (or for hours): behave like a hung process."""


_CHUNK = 65536
_POLY_MAXDEG = 6


class NumModel:
    """Arithmetic of one language: binary ops, unary functions, accumulator ops, counter values."""

    def __init__(self, name, binf, unf, ints, ns_base, ns_node, limit):
        self.name, self.binf, self.unf, self.ints = name, binf, unf, ints
        self.ns_base, self.ns_node, self.limit = ns_base, ns_node, limit

    def counter_values(self, start, step, n):
        r = range(start, start + n * step, step)
        return r if self.ints else map(float, r)

    def num(self, v):
        return int(v) if self.ints else float(v)

    def finish(self, v):
        return v


def _ir_has(e, kind):
    k = e[0]
    if k == kind:
        return True
    if k == "b":
        return _ir_has(e[2], kind) or _ir_has(e[3], kind)
    if k == "u":
        return _ir_has(e[2], kind)
    return False


def _ir_nodes(e):
    k = e[0]
    if k == "b":
        return 1 + _ir_nodes(e[2]) + _ir_nodes(e[3])
    if k == "u":
        return (1 if e[1] == "neg" else 2) + _ir_nodes(e[2])
    return 1


def _ir_shift(e, step):
    """e with the counter replaced by (counter + step): statements after the increment in a while body."""
    k = e[0]
    if k == "i":
        return ("b", "+", ("i",), ("c", step))
    if k == "b":
        return ("b", e[1], _ir_shift(e[2], step), _ir_shift(e[3], step))
    if k == "u":
        return ("u", e[1], _ir_shift(e[2], step))
    return e


def _ir_eval(M, e, i):
    k = e[0]
    if k == "i":
        return i
    if k == "c":
        return e[1]
    if k == "b":
        return M.binf[e[1]](_ir_eval(M, e[2], i), _ir_eval(M, e[3], i))
    return M.unf[e[1]](_ir_eval(M, e[2], i))


def _build(M, e, mk_i):
    """(True, value) for a counter-free subtree, else (False, iterator over the iterations)."""
    k = e[0]
    if k == "i":
        return False, mk_i()
    if k == "c":
        return True, e[1]
    if k == "b":
        f = M.binf[e[1]]
        ca, a = _build(M, e[2], mk_i)
        cb, b = _build(M, e[3], mk_i)
        if ca and cb:
            return True, f(a, b)
        return False, map(f, itertools.repeat(a) if ca else a, itertools.repeat(b) if cb else b)
    f = M.unf[e[1]]
    c, a = _build(M, e[2], mk_i)
    return (True, f(a)) if c else (False, map(f, a))


def _integral(v):
    if type(v) is int:
        return True
    return type(v) is float and v.is_integer() and abs(v) < 2 ** 53


def _poly(e):
    """{degree: int} if e is an integer polynomial in the counter."""
    k = e[0]
    if k == "i":
        return {1: 1}
    if k == "c":
        v = e[1]
        if not _integral(v):
            return None
        v = int(v)
        return {0: v} if v else {}
    if k == "u":
        if e[1] != "neg":
            return None
        p = _poly(e[2])
        return None if p is None else {d: -c for d, c in p.items()}
    if k == "b" and e[1] in ("+", "-", "*"):
        a, b = _poly(e[2]), _poly(e[3])
        if a is None or b is None:
            return None
        if e[1] == "*":
            out = {}
            for i, x in a.items():
                for j, y in b.items():
                    if i + j > _POLY_MAXDEG:
                        return None
                    out[i + j] = out.get(i + j, 0) + x * y
            return {d: c for d, c in out.items() if c}
        s = 1 if e[1] == "+" else -1
        out = dict(a)
        for d, c in b.items():
            out[d] = out.get(d, 0) + s * c
        return {d: c for d, c in out.items() if c}
    if k == "b" and e[1] in ("^", "**"):
        a = _poly(e[2])
        x = e[3]
        if a is None or x[0] != "c" or not _integral(x[1]) or not 0 <= int(x[1]) <= _POLY_MAXDEG:
            return None
        r = {0: 1}
        for _ in range(int(x[1])):
            out = {}
            for i, p in r.items():
                for j, q in a.items():
                    if i + j > _POLY_MAXDEG:
                        return None
                    out[i + j] = out.get(i + j, 0) + p * q
            r = {d: c for d, c in out.items() if c}
        return r
    return None


def _power_sums(n, kmax):
    S = [n]
    for k in range(1, kmax + 1):
        acc = n ** (k + 1)
        for m in range(k):
            acc -= math.comb(k + 1, m) * S[m]
        S.append(acc // (k + 1))
    return S


def _poly_sum(p, start, step, n):
    if n <= 0 or not p:
        return 0
    q = {}
    for d, c in p.items():
        for m in range(d + 1):
            q[m] = q.get(m, 0) + c * math.comb(d, m) * (step ** m) * (start ** (d - m))
    S = _power_sums(n, max(q))
    return sum(c * S[m] for m, c in q.items())


def _poly_absbound(p, start, step, n):
    M = max(abs(start), abs(start + (n - 1) * step)) if n > 0 else 0
    return n * sum(abs(c) * M ** d for d, c in p.items())


def count_iters(start, step, cmp, bound):
    """How often `for (i = start; i <cmp> bound; i += step)` runs; Endless if it never stops."""
    b = Fraction(bound) if not isinstance(bound, Fraction) else bound
    s0 = Fraction(start)
    holds = {"<": s0 < b, "<=": s0 <= b, ">": s0 > b, ">=": s0 >= b, "!=": s0 != b}[cmp]
    if not holds:
        return 0
    if step == 0:
        raise Endless()
    d = (b - s0) / step
    if cmp == "!=":
        if d.denominator == 1 and d > 0:
            return int(d)
        raise Endless()
    if (cmp in ("<", "<=")) != (step > 0):
        raise Endless()
    if cmp in ("<", ">"):
        return max(0, math.ceil(d))
    return max(0, math.floor(d) + 1)


def run_updates(M, start, step, n, updates, init, check=None, deadline=None):
    """updates: [(target, op, ir)] (op in += -= *= /= =), init: {target: value at loop entry}.
    Returns {target: final value}. Raises Bail if not computable within the limits."""
    res = {}
    for tgt, op, e in updates:
        v0 = init[tgt]
        if op == "=":
            res[tgt] = _ir_eval(M, e, start + (n - 1) * step if M.ints else float(start + (n - 1) * step))
            continue
        if op in ("+=", "-=") and _integral(v0):
            p = _poly(e)
            if p is not None:
                tot = _poly_sum(p, start, step, n)
                exact = int(v0) + tot if op == "+=" else int(v0) - tot
                if M.ints and type(v0) is int:
                    res[tgt] = M.finish(exact)
                    continue
                bound = abs(int(v0)) + _poly_absbound(p, start, step, n)
                if bound < 2 ** 53 or n * (_ir_nodes(e) + 1) > M.limit:
                    res[tgt] = float(exact)
                    continue
        if not _ir_has(e, "i") and n * 2 > M.limit:
            # constant step: big n without the pipeline
            c = _ir_eval(M, e, 0)
            if op == "+=":
                res[tgt] = M.finish(v0 + c * n)
            elif op == "-=":
                res[tgt] = M.finish(v0 - c * n)
            elif op == "*=":
                try:
                    res[tgt] = M.finish(v0 * c ** n)
                except OverflowError:
                    res[tgt] = math.inf if (v0 > 0) == (c > 0 or n % 2 == 0) else -math.inf
            else:
                raise Bail()
            continue
        if n * (_ir_nodes(e) + 1) > M.limit:
            raise Bail()
        acc = M.binf[op[0]]
        if M.ints:
            def mk_i():
                return iter(range(start, start + n * step, step))
        else:
            def mk_i():
                return map(float, range(int(start), int(start) + n * int(step), int(step)))
        const, it = _build(M, e, mk_i)
        if const:
            it = itertools.repeat(it, n)
        v = v0
        left = n
        red = functools.reduce
        isl = itertools.islice
        while left > 0:
            m = _CHUNK if left > _CHUNK else left
            v = red(acc, isl(it, m), v)
            left -= m
            if check is not None:
                check()
            if deadline is not None and time.monotonic() > deadline:
                raise Bail()
        res[tgt] = M.finish(v)
    return res


def burn(secs, host=None, cap=None):
    """spend the CPU time the real interpreter would have needed (counts as user time, like real work)"""
    if cap is not None:
        secs = min(secs, cap)
    end = time.monotonic() + secs
    while True:
        left = end - time.monotonic()
        if left <= 0:
            return
        if host is not None and (getattr(host, "interrupted", False) or getattr(host, "dead", False)):
            return
        time.sleep(min(left, 0.05))


def loop_cost(M, n, updates, extra_nodes=3):
    nodes = extra_nodes + sum(_ir_nodes(e) + 1 for _, _, e in updates)
    return n * (M.ns_base + M.ns_node * nodes) * 1e-9 * random.uniform(0.92, 1.12)


# ----------------------------------------------------------------------------------------------- awk numbers
def _awk_div(a, b):
    if b == 0:
        raise Bail()
    return a / b


def _awk_mod(a, b):
    if b == 0:
        raise Bail()
    return math.fmod(a, b)


def _awk_pow(a, b):
    try:
        r = a ** b
    except (OverflowError, ZeroDivisionError):
        raise Bail()
    if isinstance(r, complex):
        raise Bail()
    return float(r)


def _f_checked(f):
    def g(x):
        try:
            return float(f(x))
        except (ValueError, OverflowError):
            raise Bail()
    return g


AWK = NumModel("awk", {"+": operator.add, "-": operator.sub, "*": operator.mul, "/": _awk_div, "%": _awk_mod,
                       "^": _awk_pow, "atan2": math.atan2},
               {"neg": operator.neg, "sqrt": _f_checked(math.sqrt), "exp": _f_checked(math.exp),
                "log": _f_checked(math.log), "sin": math.sin, "cos": math.cos,
                "int": lambda x: float(math.trunc(x)) if math.isfinite(x) else x},
               False, 26.0, 9.0, 40_000_000)
AWK.binf["+="] = operator.add


# ================================================================================================= busybox (3)
_BB = {}


def _bb_usage():
    if not _BB:
        try:
            p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "r23_busybox.json.gz")
            with open(p, "rb") as f:
                _BB.update(json.loads(gzip.decompress(f.read()).decode()))
        except Exception:
            _log(traceback.format_exc())
            _BB["\0"] = ""
    return _BB


# applets whose arguments are expressions / commands / signals: no option checking
_BB_NOCHECK = {"find", "test", "[", "[[", "expr", "echo", "printf", "sh", "ash", "hush", "kill", "killall", "pkill",
               "nice", "renice", "xargs", "timeout", "env", "nohup", "chroot", "time", "watch", "setsid", "taskset",
               "ionice", "nsenter", "unshare", "start-stop-daemon", "su", "ip", "tc", "awk", "dc", "bc", "chrt",
               "chpst", "setuidgid", "envuidgid", "envdir", "softlimit", "linux32", "linux64", "setarch", "run-parts",
               "flock", "cttyhack", "seq", "head", "tail", "date", "od", "true", "false", "yes", "logger", "less",
               "more", "vi", "ar", "tar", "cpio", "dd", "ps", "top", "getopt", "busybox"}


def _bb_opts(usage):
    """short option letters, the ones that take an argument, and long option names from a usage text"""
    short, witharg, longs = set(), set(), set()
    first = usage.split("\n", 1)[0]
    for grp in re.findall(r"\[-([A-Za-z0-9]+)\]", first):
        short.update(grp)
    for grp in re.findall(r"\[-([A-Za-z0-9]) [A-Z][A-Z_]*\]", first):
        short.add(grp)
        witharg.add(grp)
    for m in re.finditer(r"(?m)^\s*-([A-Za-z0-9])(?:,\S*)?(\s+[A-Z][A-Z_0-9|,]*)?(?=\t|\s{2,}|$)", usage):
        short.add(m.group(1))
        if m.group(2) and m.group(2).strip() != "":
            witharg.add(m.group(1))
    for m in re.finditer(r"(?<![\w-])-([A-Za-z0-9])\b", usage):
        short.add(m.group(1))
    for m in re.finditer(r"--([a-z][a-z0-9-]*)", usage):
        longs.add(m.group(1))
    return short, witharg, longs


def _bb_check(applet, args, usage):
    """None if busybox would accept the options, else the error line."""
    if applet in _BB_NOCHECK:
        return None
    short, witharg, longs = _bb_opts(usage)
    if not short and not longs:
        return None
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        if a == "--":
            break
        if a.startswith("--"):
            name = a[2:].split("=", 1)[0]
            if name and name not in longs:
                return f"{applet}: unrecognized option '{a.split('=', 1)[0] if '=' not in a else a}'"
            continue
        if a.startswith("-") and len(a) > 1 and not re.match(r"^-\d+$", a):
            j = 1
            while j < len(a):
                c = a[j]
                if c.isdigit():
                    j += 1
                    continue
                if c not in short:
                    return f"{applet}: invalid option -- '{c}'"
                if c in witharg:
                    if j == len(a) - 1:
                        i += 1
                    break
                j += 1
    return None


def _bb_patch():
    from cowrie.commands import r12_packages as RP
    C = RP.Command_busybox
    if getattr(C, "_r23", False):
        return
    o_run = C.run

    def run(self):
        a = list(self.args)
        try:
            if a and not a[0].startswith("-"):
                applet = posixpath_basename(a[0])
                rest = a[1:]
                U = _bb_usage()
                if applet in RP.BUSYBOX_APPLETS and applet != "busybox" and applet in U:
                    head = f"{RP.BUSYBOX_VER}\n\n"
                    usage = U[applet]
                    if rest == ["--help"]:
                        self.errorWrite(head + usage)
                        self.exit_code = 0
                        return None
                    if usage.startswith("Usage:"):
                        err = _bb_check(applet, rest, usage)
                        if err:
                            self.errorWrite(err + "\n" + head + usage)
                            self.exit_code = 1
                            return None
        except Exception:
            _log(traceback.format_exc())
        return o_run(self)
    C.run = run
    C._r23 = True


def posixpath_basename(p):
    return p.rstrip("/").rsplit("/", 1)[-1] if p.rstrip("/") else p


_safe(_bb_patch)


# ================================================================================================= python fds (1)
_PIPE_DEV = 13      # pipefs 0:13, as lsof shows FIFO rows
_SOCK_DEV = 8       # sockfs 0:8


def _std_kind(host, fd):
    """('tty', path) | ('pipe', None) | ('file', path) | ('null', '/dev/null') for fd 0/1/2 of the command"""
    cmd = getattr(host, "cmd", None)
    t = None
    try:
        t = cmd.pp.targets.get(fd)
    except Exception:
        t = None
    kind = t[0] if isinstance(t, tuple) and t else None
    tty = None
    try:
        tty = host.tty() if hasattr(host, "tty") else None
    except Exception:
        tty = None
    if not tty:
        try:
            tty = cmd.protocol.terminal_name() if hasattr(cmd.protocol, "terminal_name") else None
        except Exception:
            tty = None
    tty = tty or "/dev/pts/0"
    if fd == 0:
        if kind == "file_input" and isinstance(t[1], str) and t[1] != "<<":
            return "file", t[1]
        if getattr(host, "stdin_piped", False) or kind == "file_input":
            return "pipe", None
        return ("tty", tty) if getattr(host, "has_pty", False) else ("pipe", None)
    if kind == "devnull":
        return "null", "/dev/null"
    if kind == "file":
        info = t[1] if isinstance(t[1], dict) else {}
        p = info.get("virtual")
        if isinstance(p, str):
            return "file", p
        return "pipe", None
    if kind == "capture":
        return "pipe", None
    return ("tty", tty) if getattr(host, "has_pty", False) else ("pipe", None)


def _anon_stat(host, mode, dev, key):
    now = time.time()
    s, ns = int(now), int((now % 1) * 1e9)
    ino = 20000 + int.from_bytes(__import__("hashlib").md5(f"{host.pid}:{key}".encode()).digest()[:3], "big") % 900000
    return {"mode": mode, "ino": ino, "nlink": 1, "uid": host.uid, "gid": host.gid, "size": 0, "dev": dev, "rdev": 0,
            "blocks": 0, "a": (s, ns), "m": (s, ns), "c": (s, ns)}


def _stat_dict(host, path, follow=True):
    """host stat as a dict (pyperl Host._r_stat), or an errno int"""
    try:
        ap = host._abs(path) if hasattr(host, "_abs") else path
        return host.r(host._r_stat, ap, follow)
    except Exception:
        return 2


def _fd_stat(host, kind, path, key):
    if kind in ("tty", "file", "null"):
        r = _stat_dict(host, path, True)
        if isinstance(r, dict):
            return r
        if kind == "tty":
            d = _anon_stat(host, _stat.S_IFCHR | 0o620, 23, key)
            d["gid"], d["ino"], d["rdev"] = 5, 3, (136 << 8)
            return d
        return _anon_stat(host, _stat.S_IFREG | 0o644, 2049, key)
    if kind == "sock":
        return _anon_stat(host, _stat.S_IFSOCK | 0o777, _SOCK_DEV, key)
    return _anon_stat(host, _stat.S_IFIFO | 0o600, _PIPE_DEV, key)


def _py_patch():
    from cowrie.commands import pyeval as PE
    from cowrie.commands import r15_pyperl as R15
    try:
        from cowrie.commands import r22_python as R22
    except Exception:
        R22 = None
    if getattr(PE, "_r23_fd", False):
        return
    PE._r23_fd = True
    F = PE.PyFile

    # one fd number space: os.open / os.pipe (r15 table), open() files, sockets (r22 set)
    o_new = R15._FdTab.new

    def new(self, obj):
        it = self.__dict__.get("_r23_it")
        if isinstance(obj, tuple) and obj and obj[0] == "file":
            f = obj[1]
            fd = getattr(f, "_r23_fd", None)
            if fd is not None and self.fds.get(fd) is not None and self.fds[fd][1] is f:
                self.fds[fd] = obj
                return fd
        socks = it.__dict__.get("_r22_fds", ()) if it is not None else ()
        n = 3
        while n in self.fds or n in socks:
            n += 1
        self.fds[n] = obj
        if isinstance(obj, tuple) and obj and obj[0] == "file":
            try:
                obj[1]._r23_fd = n
            except Exception:
                pass
        return n
    R15._FdTab.new = new

    o_fdtab = R15._fdtab

    def _fdtab(it):
        t = o_fdtab(it)
        t.__dict__["_r23_it"] = it
        return t
    R15._fdtab = _fdtab

    if R22 is not None and hasattr(R22, "_fd_alloc"):
        def _fd_alloc(it):
            used = it.__dict__.setdefault("_r22_fds", set())
            t = it.__dict__.get("_r15_fd")
            taken = t.fds if t is not None else {}
            fd = 3
            while fd in used or fd in taken:
                fd += 1
            used.add(fd)
            return fd
        R22._fd_alloc = _fd_alloc

    def _acc(mode):
        return 2 if "+" in mode else (1 if any(c in mode for c in "wax") else 0)

    def m_fileno(self):
        if self.closed:
            raise PE.mkexc("ValueError", "I/O operation on closed file")
        fd = self.__dict__.get("_r23_fd")
        if fd is not None:
            return fd
        it = getattr(self, "it", None)
        if it is None or not isinstance(self.name, str) and not isinstance(self.path, str):
            return self.name if isinstance(self.name, int) and not isinstance(self.name, bool) else 3
        if isinstance(self.name, int) and not isinstance(self.name, bool):
            return self.name
        return _fdtab(it).new(("file", self, _acc(self.mode)))
    F.m_fileno = m_fileno

    o_close = F.close

    def close(self):
        was = self.closed
        o_close(self)
        fd = self.__dict__.get("_r23_fd")
        if not was and fd is not None:
            t = getattr(self, "it", None)
            t = t.__dict__.get("_r15_fd") if t is not None else None
            if t is not None:
                e = t.fds.get(fd)
                if e is not None and e[0] == "file" and e[1] is self:
                    del t.fds[fd]
    F.close = close

    def mk(it):
        h = it.host

        def fstat(fd):
            if not isinstance(fd, int) or isinstance(fd, bool):
                raise PE.mkexc("TypeError", f"'{PE.tname(fd)}' object cannot be interpreted as an integer")
            t = it.__dict__.get("_r15_fd")
            e = t.fds.get(fd) if t is not None else None
            if e is None:
                if fd in it.__dict__.get("_r22_fds", ()):
                    return h._mkstat(_fd_stat(h, "sock", None, fd))
                if fd in (0, 1, 2):
                    kind, path = _std_kind(h, fd)
                    return h._mkstat(_fd_stat(h, kind, path, fd))
                raise PE.oserr(9)
            if e[0] == "file":
                f = e[1]
                if getattr(f, "closed", False):
                    raise PE.oserr(9)
                p = f.path if isinstance(f.path, str) else (f.name if isinstance(f.name, str) else None)
                d = _stat_dict(h, p, True) if p else 2
                if isinstance(d, dict):
                    d = dict(d)
                    if getattr(f, "dirty", False) or (getattr(f, "writing", False) and "a" not in f.mode
                                                      and "+" not in f.mode):
                        d["size"] = len(f.buf) if getattr(f, "dirty", False) else 0
                        d["blocks"] = -(-d["size"] // 4096) * 8
                    return h._mkstat(d)
                d = _anon_stat(h, _stat.S_IFREG | 0o644, 2049, p or fd)
                d["size"] = len(getattr(f, "buf", b"") or b"") if getattr(f, "dirty", False) else 0
                return h._mkstat(d)
            if e[0] in ("pr", "pw"):
                return h._mkstat(_fd_stat(h, "pipe", None, ("p", id(e[1]))))
            if e[0] == "std":
                kind, path = _std_kind(h, e[1])
                return h._mkstat(_fd_stat(h, kind, path, fd))
            return h._mkstat(_fd_stat(h, "pipe", None, fd))
        return fstat

    def patch_os(it, M):
        A = M.attrs
        fst = mk(it)
        A["fstat"] = PE.Builtin("fstat", fst)
        st = A.get("stat")
        if isinstance(st, PE.Builtin) and not getattr(st, "_r23", False):
            of = st.fn

            def stat_(p, *a, **k):
                if isinstance(p, int) and not isinstance(p, bool):
                    return fst(p)
                return of(p, *a, **k)
            b = PE.Builtin("stat", stat_)
            b._r23 = True
            A["stat"] = b

    o_imp = PE.Interp.import_mod

    def import_mod(self, name):
        mod = o_imp(self, name)
        if name in ("os", "posix") and isinstance(mod, PE.Module) and not mod.__dict__.get("_r23"):
            mod.__dict__["_r23"] = True
            try:
                patch_os(self, mod)
            except Exception:
                _log(traceback.format_exc())
        return mod
    PE.Interp.import_mod = import_mod


_safe(_py_patch)


# ================================================================================================= perl stat (1)
_FT_RE_OLD = r"-([edfrwxszl])\s+(?=[$'\"\w/])"
_FT_RE_NEW = r"-([edfrwxszlpSbcugktTBAMCoORWX])(?:\s+(?=[$'\"\w/])|(?=\$))"


class _ReProxy:
    """perleval's `re`, with the lexer's file-test pattern widened to every perl -X operator."""

    def __init__(self, real):
        self.__dict__.update({k: getattr(real, k) for k in dir(real) if not k.startswith("__")})
        self._real = real

    def compile(self, p, flags=0):
        if p == _FT_RE_OLD:
            p = _FT_RE_NEW
        return self._real.compile(p, flags)


def _pl_kind(host, fh):
    """(kind, path, key) for a perl FH object"""
    k = getattr(fh, "kind", None)
    if k == "stdin":
        kind, path = _std_kind(host, 0)
        return kind, path, 0
    if k == "out":
        kind, path = _std_kind(host, 1)
        return kind, path, 1
    if k == "err":
        kind, path = _std_kind(host, 2)
        return kind, path, 2
    if k == "sock" or getattr(fh, "sock", None) is not None:
        return "sock", None, id(fh)
    p = getattr(fh, "path", None)
    if isinstance(p, str) and p.startswith("/"):
        return "file", p, id(fh)
    return "pipe", None, id(fh)


def _perl_patch():
    from cowrie.commands import perleval as PL
    if getattr(PL, "_r23", False):
        return
    PL._r23 = True
    PL.re = _ReProxy(re)
    I = PL.Interp
    P = PL.Parser

    o_unary = P.unary

    def unary(self):
        r = o_unary(self)
        if isinstance(r, tuple) and len(r) == 3 and r[0] == "ftest":
            return ("call", "r23ft", ("list", [("str", r[1]), r[2]]), getattr(self.t, "line", None))
        return r
    P.unary = unary

    def target(self, node):
        """('last',) | ('fh', FH) | ('bad', errno) | ('path', str)"""
        if node is None:
            return "path", self.str(self.get("$_"))
        if node[0] in ("bareword", "fh"):
            name = node[1]
            if name == "_":
                return ("last",)
            if node[0] == "bareword" and name in self.subs:
                return "path", self.str(self.ev(node))
            fh = self.fhs.get(name)
            if fh is None:
                return "bad", 9
            return "fh", fh
        v = self.ev(node)
        if isinstance(v, PL.FH):
            return "fh", v
        if isinstance(v, PL.Sock):
            return "fh", PL.FH("SOCK", "sock")
        return "path", self.str(v)

    def get_stat(self, tgt, follow=True):
        h = self.host
        if tgt[0] == "last":
            r = self.__dict__.get("_r23_last")
            return r if r is not None else 9
        if tgt[0] == "bad":
            return tgt[1]
        if tgt[0] == "fh":
            fh = tgt[1]
            if not getattr(fh, "open", True) or getattr(fh, "kind", "") == "closed":
                return 9
            kind, path, key = _pl_kind(h, fh)
            d = _fd_stat(h, kind, path, key)
            if kind == "file" and getattr(fh, "mode", "<") in (">", "+>"):
                d = dict(d)
                d["size"] = len(getattr(fh, "out", b"") or b"")
            return d
        try:
            ap = h._abs_perl(tgt[1])
            return h.r(h._r_stat, ap, follow)
        except Exception:
            return 2

    def remember(self, r):
        self.__dict__["_r23_last"] = r if isinstance(r, dict) else None

    def stat_list(r):
        return [r["dev"], r["ino"], r["mode"], r["nlink"], r["uid"], r["gid"], r["rdev"], r["size"],
                r["a"][0], r["m"][0], r["c"][0], 4096, r["blocks"]]

    def do_stat(self, a, w, follow):
        items = a[1] if isinstance(a, tuple) and a and a[0] == "list" else ([a] if a is not None else [])
        tgt = target(self, items[0] if items else None)
        if not follow and tgt[0] == "fh":
            follow = True  # lstat on a handle = fstat
        r = get_stat(self, tgt, follow)
        if tgt[0] != "last":
            remember(self, r)
        if isinstance(r, int):
            self.scal["$!"] = r
            return [] if w else ""
        return stat_list(r) if w else 1

    def f_stat(self, a, w):
        return do_stat(self, a, w, True)

    def f_lstat(self, a, w):
        return do_stat(self, a, w, False)
    I.f_stat = f_stat
    I.f_lstat = f_lstat

    def _textish(data):
        b = bytes(data[:512]) if data else b""
        if not b:
            return True
        if b"\0" in b:
            return False
        odd = sum(1 for c in b if (c < 32 and c not in (9, 10, 12, 13, 27, 8)) or c == 127)
        try:
            b.decode("utf-8")
            return odd * 10 <= len(b)
        except UnicodeDecodeError:
            hi = sum(1 for c in b if c > 127)
            return (odd + hi) * 3 <= len(b)

    o_ftest = I.ftest

    def f_r23ft(self, a, w):
        items = a[1]
        op = items[0][1]
        node = items[1] if len(items) > 1 else None
        tgt = target(self, node)
        if tgt[0] == "path" and op in "edfrwxszl":
            r = o_ftest(self, op, tgt[1])
            try:
                ap = self.host._abs_perl(tgt[1])
                st = self.host.r(self.host._r_stat, ap, op != "l")
            except Exception:
                st = 2
            remember(self, st)
            return r
        if op == "t":
            if tgt[0] == "fh":
                kind = _pl_kind(self.host, tgt[1])[0]
                return 1 if kind == "tty" and getattr(tgt[1], "open", True) else ""
            return ""
        r = get_stat(self, tgt, op != "l")
        if tgt[0] != "last":
            remember(self, r)
        if isinstance(r, int):
            self.scal["$!"] = r
            return None
        m = r["mode"]
        h = self.host
        uid = h.uid
        if op == "e":
            return 1
        if op == "s":
            return r["size"] if r["size"] else ""
        if op == "z":
            return 1 if not r["size"] else ""
        fmt = _stat.S_IFMT(m)
        typ = {"f": _stat.S_IFREG, "d": _stat.S_IFDIR, "l": _stat.S_IFLNK, "p": _stat.S_IFIFO, "S": _stat.S_IFSOCK,
               "b": _stat.S_IFBLK, "c": _stat.S_IFCHR}
        if op in typ:
            return 1 if fmt == typ[op] else ""
        bits = {"u": _stat.S_ISUID, "g": _stat.S_ISGID, "k": _stat.S_ISVTX}
        if op in bits:
            return 1 if m & bits[op] else ""
        if op in "oO":
            return 1 if r["uid"] == uid else ""
        if op in "rwxRWX":
            want = {"r": 4, "w": 2, "x": 1}[op.lower()]
            if uid == 0:
                if want != 1:
                    return 1
                return 1 if (m & 0o111) or fmt == _stat.S_IFDIR else ""
            if r["uid"] == uid:
                sh = 6
            else:
                try:
                    groups = set(h.groups()) if hasattr(h, "groups") else {h.gid}
                except Exception:
                    groups = {h.gid}
                sh = 3 if r["gid"] in groups or r["gid"] == h.gid else 0
            return 1 if (m >> sh) & want else ""
        if op in "MAC":
            t0 = self.scal.get("$^T") or int(time.time())
            t = {"M": r["m"], "A": r["a"], "C": r["c"]}[op]
            return (float(t0) - (t[0] + t[1] / 1e9)) / 86400.0
        if op in "TB":
            if fmt == _stat.S_IFDIR:
                return ""
            data = b""
            if tgt[0] == "fh":
                fh = tgt[1]
                data = bytes(getattr(fh, "buf", b"") or b"")[getattr(fh, "pos", 0):]
            elif tgt[0] == "path":
                try:
                    data = self.host.fs_open(tgt[1], "r")[1] or b""
                except Exception:
                    data = b""
            if isinstance(data, str):
                data = data.encode("utf-8", "surrogateescape")
            if not data:
                return 1
            t = _textish(data)
            return 1 if (t if op == "T" else not t) else ""
        return ""
    I.f_r23ft = f_r23ft


_safe(_perl_patch)


# ================================================================================================= awk loops (2)
_AWK_FN = {"sqrt", "exp", "log", "sin", "cos", "int"}


def _awk_ir(e, tgts, cname, seen):
    """expression AST -> IR with ("v", name) for variables; None if not translatable"""
    k = e[0]
    if k == "num":
        return ("c", float(e[1]))
    if k == "group":
        return _awk_ir(e[1], tgts, cname, seen)
    if k == "var":
        if e[1] == cname:
            return ("i",)
        if e[1] in tgts or e[1] in ("NF", "NR", "FNR"):
            return None
        seen.add(e[1])
        return ("v", e[1])
    if k == "neg":
        a = _awk_ir(e[1], tgts, cname, seen)
        return None if a is None else ("u", "neg", a)
    if k == "pos":
        return _awk_ir(e[1], tgts, cname, seen)
    if k == "bin" and e[1] in "+-*/%^":
        a = _awk_ir(e[2], tgts, cname, seen)
        b = _awk_ir(e[3], tgts, cname, seen)
        return None if a is None or b is None else ("b", e[1], a, b)
    if k == "builtin" and e[1] in _AWK_FN and len(e[2]) == 1:
        a = _awk_ir(e[2][0], tgts, cname, seen)
        return None if a is None else ("u", e[1], a)
    if k == "builtin" and e[1] == "atan2" and len(e[2]) == 2:
        a = _awk_ir(e[2][0], tgts, cname, seen)
        b = _awk_ir(e[2][1], tgts, cname, seen)
        return None if a is None or b is None else ("b", "atan2", a, b)
    return None


def _ir_resolve(e, look):
    k = e[0]
    if k == "v":
        return ("c", look(e[1]))
    if k == "b":
        return ("b", e[1], _ir_resolve(e[2], look), _ir_resolve(e[3], look))
    if k == "u":
        return ("u", e[1], _ir_resolve(e[2], look), *e[3:])
    return e


def _awk_stmts(body):
    if body[0] == "block":
        out = []
        for x in body[1]:
            out += _awk_stmts(x) if x[0] == "block" else [x]
        return out
    return [body]


def _awk_plan(s):
    """for/while loop AST -> (cname, cmp, bound_ir, step, [(target, op, ir)]) or None"""
    if s[0] == "for":
        init, cond, inc, body = s[1], s[2], s[3], s[4]
        stmts = _awk_stmts(body)
    else:
        cond, body = s[1], s[2]
        stmts = _awk_stmts(body)
        if not stmts:
            return None
        inc = stmts[-1]
        stmts = stmts[:-1]
    if cond is None or inc is None or cond[0] != "cmp":
        return None
    if cond[1] not in ("<", "<=", ">", ">=", "!="):
        return None
    lhs, rhs = cond[2], cond[3]
    if lhs[0] == "group":
        lhs = lhs[1]
    if lhs[0] != "var":
        return None
    cname = lhs[1]
    if inc[0] != "expr":
        return None
    ie = inc[1]
    step = None
    if ie[0] in ("preinc", "postinc") and ie[2] == ("var", cname):
        step = float(ie[1])
    elif ie[0] == "assign" and ie[2] == ("var", cname) and ie[1] in ("+=", "-=") and ie[3][0] == "num":
        step = float(ie[3][1]) * (1 if ie[1] == "+=" else -1)
    if not step:
        return None
    ups = []
    tg = set()
    raw = []
    for x in stmts:
        if x[0] != "expr":
            return None
        e = x[1]
        if e[0] in ("preinc", "postinc") and e[2][0] == "var":
            raw.append((e[2][1], "+=", ("num", float(e[1]))))
        elif e[0] == "assign" and e[2][0] == "var":
            op, name, rhs_ = e[1], e[2][1], e[3]
            if op not in ("=", "+=", "-=", "*=", "/="):
                return None
            if op == "=" and rhs_[0] == "bin" and rhs_[1] in "+*" and rhs_[2] == ("var", name):
                op, rhs_ = rhs_[1] + "=", rhs_[3]
            raw.append((name, op, rhs_))
        else:
            return None
        if raw[-1][0] == cname:
            return None
        tg.add(raw[-1][0])
    if not raw or len(tg) != len(raw):
        return None  # one update per target keeps statement order irrelevant
    seen = set()
    for name, op, rhs_ in raw:
        ir = _awk_ir(rhs_, tg, cname, seen)
        if ir is None:
            return None
        ups.append((name, op, ir))
    bnd = _awk_ir(rhs, tg | {cname}, cname, seen)
    if bnd is None or _ir_has(bnd, "i"):
        return None
    return cname, cond[1], bnd, step, ups


def _awk_patch():
    from cowrie.commands import mawk as MW
    I = MW.Interp
    if getattr(I, "_r23", False):
        return
    I._r23 = True
    o_exec = I.exec
    NOPLAN = ()

    def fast(self, s):
        plans = self.__dict__.setdefault("_r23_plans", {})
        pl = plans.get(id(s))
        if pl is None:
            pl = plans[id(s)] = (_awk_plan(s) or NOPLAN, s)
        pl = pl[0]
        if not pl:
            return False
        cname, cmp_, bnd, step, ups = pl
        look = lambda nm: MW.to_num(self.lookup(nm))
        try:
            c0 = look(cname)
            if not (_integral(c0) and _integral(step)):
                return False
            b = _ir_eval(AWK, _ir_resolve(bnd, look), 0.0)
            if b != b or abs(b) == math.inf or abs(b) > 1e15:
                return False
            n = count_iters(int(c0), int(step), cmp_, b)
        except (Endless, Bail, ArithmeticError, ValueError):
            return False
        if n < 3000:
            return False
        init = {t: look(t) for t, _, _ in ups}
        res_ups = [(t, op, _ir_resolve(e, look)) for t, op, e in ups]
        t0 = time.monotonic()
        try:
            res = run_updates(AWK, int(c0), int(step), n, res_ups, init, deadline=t0 + 4.0)
        except (Bail, ArithmeticError, ValueError, OverflowError):
            return False
        burn(loop_cost(AWK, n, res_ups) - (time.monotonic() - t0), cap=1.5)  # mawk needs ~80 ns/iter
        self.deadline += time.monotonic() - t0
        for t, v in res.items():
            self.assign(("var", t), float(v))
        self.assign(("var", cname), float(c0 + n * step))
        self.tick()
        return True

    def exec_(self, s):
        k = s[0]
        if k == "for" and s[1] is not None and s[1][0] == "expr" and s[1][1][0] == "assign" \
                and s[1][1][2][0] == "var" and s[1][1][3][0] == "num":
            # run the init now, so the loop can be judged from the real counter value
            o_exec(self, s[1])
            s = ("for", None, s[2], s[3], s[4])
            self.tick()
        if (k == "for" or k == "while") and fast(self, s):
            return None
        return o_exec(self, s)
    I.exec = exec_


_safe(_awk_patch)


# ================================================================================================= perl loops (2)
def _pl_div(a, b):
    if b == 0:
        raise Bail()
    r = a / b
    if r == int(r) and abs(r) < 2 ** 53:
        r = int(r)
    return r


def _pl_mod(a, b):
    if int(b) == 0:
        raise Bail()
    return int(a) % int(b)


def _pl_pow(a, b):
    try:
        if isinstance(a, int) and isinstance(b, int) and b >= 0:
            if abs(a) > 1 and b * math.log2(abs(a)) > 1024:
                raise Bail()
            r = a ** b
        else:
            r = float(a) ** b
        if isinstance(r, complex):
            raise Bail()
    except (OverflowError, ZeroDivisionError):
        raise Bail()
    if isinstance(r, int) and abs(r) >= 2 ** 53:
        r = float(r)
    return r


def _pl_f(f):
    def g(x):
        try:
            return f(x)
        except (ValueError, OverflowError):
            raise Bail()
    return g


PERL = NumModel("perl", {"+": operator.add, "-": operator.sub, "*": operator.mul, "/": _pl_div, "%": _pl_mod,
                         "**": _pl_pow, "atan2": math.atan2},
                {"neg": operator.neg, "sqrt": _pl_f(math.sqrt), "exp": _pl_f(math.exp), "log": _pl_f(math.log),
                 "sin": math.sin, "cos": math.cos, "abs": abs,
                 "int": lambda x: math.trunc(x) if isinstance(x, float) and math.isfinite(x) else x},
                True, 30.0, 11.0, 40_000_000)
_PL_FN = {"sqrt", "exp", "log", "sin", "cos", "int", "abs"}


def _pl_ir(e, tgts, cname, seen):
    k = e[0]
    if k == "num":
        return ("c", e[1])
    if k == "var" and e[1] == "$_" and cname == "$_":
        return ("i",)
    if k == "var" and e[1].startswith("$") and e[1][1:2] not in ("#", "$", "&", "!", "@", "0", "_", ",", ";", "/", "\\"):
        if e[1] == cname:
            return ("i",)
        if e[1] in tgts:
            return None
        seen.add(e[1])
        return ("v", e[1])
    if k == "neg":
        a = _pl_ir(e[1], tgts, cname, seen)
        return None if a is None else ("u", "neg", a)
    if k == "bin" and e[1] in ("+", "-", "*", "/", "%", "**"):
        a = _pl_ir(e[2], tgts, cname, seen)
        b = _pl_ir(e[3], tgts, cname, seen)
        return None if a is None or b is None else ("b", e[1], a, b)
    if k == "call" and e[1] in _PL_FN and e[2][0] == "list" and len(e[2][1]) == 1:
        a = _pl_ir(e[2][1][0], tgts, cname, seen)
        return None if a is None else ("u", e[1], a)
    return None


def _pl_stmts(block):
    out = []
    for x in block[1]:
        if x[0] == "stmt":
            out.append(x[1])
        elif x[0] in ("postinc", "preinc", "assign"):  # statement modifier: `$n++ for 1..N`, `$s += $_ for ...`
            out.append(x)
        else:
            return None
    return out


def _pl_updates(exprs, cname):
    raw, tg = [], set()
    for e in exprs:
        if e[0] in ("postinc", "preinc") and e[2][0] == "var" and e[2][1].startswith("$"):
            raw.append((e[2][1], "+=" if e[1] == "++" else "-=", ("num", 1)))
        elif e[0] == "assign" and e[2][0] == "var" and e[2][1].startswith("$") and e[1] in ("=", "+=", "-=", "*=", "/="):
            op, name, rhs = e[1], e[2][1], e[3]
            if op == "=" and rhs[0] == "bin" and rhs[1] in ("+", "*") and rhs[2] == ("var", name):
                op, rhs = rhs[1] + "=", rhs[3]
            raw.append((name, op, rhs))
        else:
            return None
        if raw[-1][0] == cname or raw[-1][0] in tg:
            return None
        tg.add(raw[-1][0])
    if not raw:
        return None
    seen = set()
    ups = []
    for name, op, rhs in raw:
        ir = _pl_ir(rhs, tg, cname, seen)
        if ir is None:
            return None
        ups.append((name, op, ir))
    return ups, tg, seen


def _pl_plan(n):
    """('cfor'|'while'|'foreach') node -> plan or None"""
    k = n[0]
    if k == "foreach":
        var, lst, body = n[1], n[2], n[3]
        if lst[0] != "range" or not var.startswith("$"):
            return None
        ex = _pl_stmts(body)
        if ex is None:
            return None
        r = _pl_updates(ex, var)
        if r is None:
            return None
        ups, tg, seen = r
        s1, s2 = set(), set()
        lo = _pl_ir(lst[1], tg | {var}, var, s1)
        hi = _pl_ir(lst[2], tg | {var}, var, s2)
        if lo is None or hi is None or _ir_has(lo, "i") or _ir_has(hi, "i"):
            return None
        return ("foreach", var, lo, hi, ups)
    if k == "cfor":
        cond, inc, body = n[2], n[3], n[4]
        ex = _pl_stmts(body)
    else:
        cond, body = n[1], n[2]
        ex = _pl_stmts(body)
        if not ex:
            return None
        inc, ex = ex[-1], ex[:-1]
    if ex is None or cond is None or inc is None or cond[0] != "bin" or cond[1] not in ("<", "<=", ">", ">=", "!="):
        return None
    if cond[2][0] != "var" or not cond[2][1].startswith("$"):
        return None
    cname = cond[2][1]
    step = None
    if inc[0] in ("preinc", "postinc") and inc[2] == ("var", cname):
        step = 1 if inc[1] == "++" else -1
    elif inc[0] == "assign" and inc[2] == ("var", cname) and inc[1] in ("+=", "-=") and inc[3][0] == "num" \
            and isinstance(inc[3][1], int):
        step = inc[3][1] * (1 if inc[1] == "+=" else -1)
    if not step:
        return None
    r = _pl_updates(ex, cname) if ex else None
    if r is None:
        return None
    ups, tg, seen = r
    s1 = set()
    bnd = _pl_ir(cond[3], tg | {cname}, cname, s1)
    if bnd is None or _ir_has(bnd, "i"):
        return None
    return ("count", cname, cond[1], bnd, step, ups)


def _perl_patch2():
    from cowrie.commands import perleval as PL
    I = PL.Interp
    if getattr(I, "_r23_loops", False):
        return
    I._r23_loops = True
    o_exec = I.exec_stmt

    def look_of(self):
        return lambda nm: self.num(self.get(nm))

    def apply(self, M, start, step, n, ups, cname, final_counter):
        look = look_of(self)
        init = {t: look(t) for t, _, _ in ups}
        res_ups = [(t, op, _ir_resolve(e, look)) for t, op, e in ups]
        t0 = time.monotonic()
        res = run_updates(M, start, step, n, res_ups, init, deadline=t0 + 5.0)
        burn(loop_cost(M, n, res_ups) - (time.monotonic() - t0), getattr(self, "host", None), cap=20.0)
        for t, v in res.items():
            self.set(t, v)
        if final_counter is not None:
            self.set(cname, final_counter)
        self.steps += 2 * n // 1000 + 1

    def try_fast(self, st, pl):
        look = look_of(self)
        try:
            if pl[0] == "foreach":
                _, var, lo, hi, ups = pl
                a = _ir_eval(PERL, _ir_resolve(lo, look), 0)
                b = _ir_eval(PERL, _ir_resolve(hi, look), 0)
                if not (isinstance(a, int) and isinstance(b, int)) or abs(a) > 2 ** 60 or abs(b) > 2 ** 60:
                    return False
                n = b - a + 1
                if n < 3000:
                    return False
                self.lex.append({})
                try:
                    apply(self, PERL, a, 1, n, ups, var, None)
                finally:
                    self.lex.pop()
                return True
            _, cname, cmp_, bnd, step, ups = pl
            c0 = look(cname)
            b = _ir_eval(PERL, _ir_resolve(bnd, look), 0)
            if not (isinstance(c0, int) and isinstance(b, (int, float))) or b != b or abs(b) > 1e15:
                return False
            n = count_iters(c0, step, cmp_, b)
            if n < 3000:
                return False
            apply(self, PERL, c0, step, n, ups, cname, c0 + n * step)
            return True
        except (Endless, Bail, ArithmeticError, ValueError, TypeError):
            return False

    def exec_stmt(self, st):
        k = st[0]
        if k == "stmt" and st[1][0] in ("foreach", "while"):  # `EXPR for LIST` / `EXPR while COND` modifier forms
            self.line = st[2]
            r = exec_stmt(self, st[1])
            return r
        if k == "foreach" or k == "while":
            plans = self.__dict__.setdefault("_r23_plans", {})
            ent = plans.get(id(st))
            if ent is None:
                ent = plans[id(st)] = (_pl_plan(st), st)
            if ent[0] is not None and try_fast(self, st, ent[0]):
                self.tick()
                return None
        elif k == "cfor" and st[1] is not None and st[2] is not None:
            plans = self.__dict__.setdefault("_r23_plans", {})
            ent = plans.get(id(st))
            if ent is None:
                ent = plans[id(st)] = (_pl_plan(st), st)
            if ent[0] is not None:
                self.tick()
                self.lex.append({})
                try:
                    self.ev(st[1])
                    if try_fast(self, st, ent[0]):
                        return None
                    n = st
                    while n[2] is None or self.true(self.ev(n[2])):
                        self.tick()
                        try:
                            self.exec_block(n[4])
                        except PL._Next:
                            pass
                        except PL._Last:
                            break
                        if n[3] is not None:
                            self.ev(n[3])
                finally:
                    self.lex.pop()
                return None
        return o_exec(self, st)
    I.exec_stmt = exec_stmt


_safe(_perl_patch2)


# ================================================================================================= module D: stdin vs tty
# 1. `sh -c 'script'` / `bash -c` / `sudo sh -c`: the shell's own stdin (a pipe or redirect) is the stdin of the first
#    command in the script that reads it, as for a real shell (was: dropped, the reader saw an empty/terminal stdin).
# 2. compress tools checked "has a pty and nothing on stdin" = a terminal. An empty pipe (`true | gzip -c`, a tar that
#    found nothing, a sudo'd command with no output) is not a terminal: gzip/xz/bzip2/... compress it (20-byte member).
def _stdin_patch():
    from cowrie.commands import r8cmds as R8
    from cowrie.shell.honeypot import HoneyPotShell
    C = R8.Command_bash
    if getattr(C, "_r23", False):
        return
    C._r23 = True

    def hh_run(self, cmds, name, params, dash):
        shell = HoneyPotShell(self.protocol, interactive=False, pid=self.pid, ppid=self.ppid, comm=self.comm)
        shell.name = name
        shell.hh_dash = dash
        if params:
            shell.replace_positional_params(list(params))
        if getattr(self.pp, "stdin_from_pipe", False) and self.input_data is not None \
                and self.args and any(a.startswith("-") and not a.startswith("--") and "c" in a for a in self.args):
            shell.stdin = bytes(self.input_data)
        self.protocol.cmdstack.append(shell)
        shell.lineReceived(cmds)
        self.exit_code = shell.last_exit_code
    C.hh_run = hh_run

    # a pipeline's first stage reads the shell's own stdin (run_child said so, but nothing handed the buffer over)
    o_rc = HoneyPotShell.run_child

    def run_child(self, statements, *, fds, capture_buf=None, stdin=None, inherits_stdin=False):
        if inherits_stdin and stdin is None and self.stdin is not None:
            stdin, self.stdin = self.stdin, None
        return o_rc(self, statements, fds=fds, capture_buf=capture_buf, stdin=stdin, inherits_stdin=inherits_stdin)
    HoneyPotShell.run_child = run_child


_safe(_stdin_patch)


def _pipe_not_tty_patch():
    import sys
    names = {"gzip", "gunzip", "zcat", "gzcat", "bzip2", "bunzip2", "bzcat", "xz", "unxz", "xzcat", "lzma", "unlzma",
             "lzcat", "zstd", "unzstd", "zstdcat", "pigz", "unpigz", "compress", "uncompress", "lz4", "brotli"}
    seen = set()

    def fix(cls):
        if cls in seen:
            return
        seen.add(cls)
        orig = cls.__dict__.get("has_pty") or getattr(cls, "has_pty", None)
        if orig is None or getattr(cls, "_r23_pty", False):
            return

        def has_pty(self, _o=orig):
            if getattr(getattr(self, "pp", None), "stdin_from_pipe", False):
                return False
            return _o.fget(self) if isinstance(_o, property) else _o
        try:
            cls.has_pty = property(has_pty)
            cls._r23_pty = True
        except Exception:
            _log(traceback.format_exc())
    for mn, mod in list(sys.modules.items()):
        if not mn.startswith("cowrie.commands."):
            continue
        d = getattr(mod, "commands", None)
        if not isinstance(d, dict):
            continue
        for k, cls in d.items():
            if isinstance(cls, type) and k.rsplit("/", 1)[-1] in names:
                fix(cls)


_safe(_pipe_not_tty_patch)


# ================================================================================================= systemd unit files (a26)
# systemctl cat getty@ / wg-quick@wg0 (template units: print the template file), list-unit-files / is-enabled see
# every unit file on disk in /lib/systemd/system + /etc/systemd/system (templates, aliases, masked links, static).
_UNIT_SUFFIX = (".service", ".socket", ".timer", ".target", ".path", ".mount", ".slice", ".automount", ".swap", ".scope")
_PRESET_OFF = {"console-getty.service", "debug-shell.service", "systemd-nspawn@.service", "nftables.service"}
_INSTALL_KEYS = ("wantedby", "requiredby", "alias", "also", "upheldby")


def _unit_dirs():
    return ("/etc/systemd/system", "/lib/systemd/system")


def _derive_unit_files(self):
    """{name: (state, preset)} of the unit files on the fake disk"""
    from cowrie.shell import fs as F
    out = {}
    enabled_links = set()
    base = "/etc/systemd/system"
    try:
        for d in self.fs.listdir(base):
            if d.endswith((".wants", ".requires")):
                try:
                    for n in self.fs.listdir(base + "/" + d):
                        enabled_links.add(n)
                except Exception:
                    pass
    except Exception:
        pass
    for dd in reversed(_unit_dirs()):
        try:
            names = self.fs.listdir(dd)
        except Exception:
            continue
        for n in names:
            if not n.endswith(_UNIT_SUFFIX):
                continue
            p = dd + "/" + n
            try:
                nd = self.node(p, follow=False)
            except Exception:
                nd = None
            if nd is None:
                continue
            if nd[F.A_TYPE] == F.T_LINK:
                tgt = nd[F.A_TARGET] or ""
                if tgt == "/dev/null":
                    out[n] = ("masked", "enabled" if dd.startswith("/lib") else "-")
                elif posixpath.basename(tgt) != n and (dd.startswith("/lib") or tgt.startswith(("/lib/systemd", "/usr/lib/systemd"))):
                    out[n] = ("alias", "-")
                else:
                    out[n] = ("enabled" if n in enabled_links else "alias", "-")
                continue
            if nd[F.A_TYPE] == F.T_DIR:
                continue
            try:
                txt = (self.read(p) or b"").decode("utf-8", "replace")
            except Exception:
                txt = ""
            inst = False
            keys = set()
            for ln in txt.splitlines():
                s = ln.strip()
                if s.startswith("["):
                    inst = s == "[Install]"
                elif inst and "=" in s:
                    keys.add(s.split("=", 1)[0].strip().lower())
            preset = "disabled" if n in _PRESET_OFF else "enabled"
            if n in enabled_links and not keys & set(_INSTALL_KEYS):
                st = "enabled"
                preset = "enabled"
            elif not keys & set(_INSTALL_KEYS):
                st = "static"
                preset = "-"
            elif n in enabled_links or any(x.split("@")[0] == n.split("@")[0] and "@" in n and "@" in x
                                           for x in enabled_links):
                st = "enabled"
            else:
                st = "disabled"
            out[n] = (st, preset)
    return out


def _template_of(name):
    """foo@bar.service -> foo@.service (None for non-instances)"""
    if "@" not in name:
        return None
    pre, rest = name.split("@", 1)
    suf = "." + rest.rsplit(".", 1)[1] if "." in rest else ".service"
    return pre + "@" + suf


def _systemd_patch():
    from cowrie.commands import sysextra as SX
    S = SX.Command_systemctl
    if getattr(S, "_r23", False):
        return
    S._r23 = True
    o_extra = S.extra_file
    o_list = S.v_list_unit_files
    o_cat = S.v_cat

    def extra_file(self, name):
        r = o_extra(self, name)
        if r:
            return r
        n = self.norm(name)
        try:
            files = _derive_unit_files(self)
        except Exception:
            _log(traceback.format_exc())
            return None
        if n in files:
            return n, files[n][0], files[n][1]
        t = _template_of(n)
        if t and t in files:
            st = files[t]
            return n, st[0] if st[0] != "static" else "static", st[1]
        return None
    S.extra_file = extra_file

    def v_list_unit_files(self, args):
        try:
            add = _derive_unit_files(self)
            known = {u["name"] for u in self.units()}
            have = {ln.split("|")[0] for ln in SX.EXTRA_UNIT_FILES}
            added = []
            for n, (st, pr) in add.items():
                if n not in known and n not in have:
                    SX.EXTRA_UNIT_FILES.append(f"{n}|{st}|{pr}")
                    added.append(n)
        except Exception:
            _log(traceback.format_exc())
            added = []
        try:
            return o_list(self, args)
        finally:
            for n in added:  # the list is module-global: keep it as the visitor's disk is, per call
                for ln in list(SX.EXTRA_UNIT_FILES):
                    if ln.startswith(n + "|"):
                        SX.EXTRA_UNIT_FILES.remove(ln)
    S.v_list_unit_files = v_list_unit_files

    def v_cat(self, args):
        rest = []
        first = True
        for n in args:
            if self.find(n):
                rest.append(n)
                continue
            nm = self.norm(n)
            cand = [nm]
            t = _template_of(nm)
            if t:
                cand.append(t)
            done = False
            for c in cand:
                for dd in _unit_dirs():
                    p = dd + "/" + c
                    try:
                        data = self.read(p) if self.fs.exists(p) and not self.fs.isdir(p) else None
                    except Exception:
                        data = None
                    if data:
                        if rest or not first:
                            rest.append(None)  # keep ordering simple: flush below
                        done = (p, data)
                        break
                if done:
                    break
            if not done:
                rest.append(n)
                continue
            # print the earlier ones first, then this file
            if rest:
                real = [r for r in rest if r]
                if real:
                    o_cat(self, real)
                    first = False
                rest = []
            if not first:
                self.write("\n")
            first = False
            self.write(f"# {done[0]}\n")
            self.write(done[1].decode("utf-8", "replace"))
        real = [r for r in rest if r]
        if real:
            if not first:
                self.write("\n")
            o_cat(self, real)
    S.v_cat = v_cat

    o_find = S.find

    def find(self, name):
        u = o_find(self, name)
        if u is not None:
            return u
        try:
            nm = self.norm(name)
            t = _template_of(nm)
            inst = nm.split("@", 1)[1].rsplit(".", 1)[0] if t else ""
            if not t or not inst:
                return None
            cache = self.__dict__.setdefault("_r23_syn", {})
            if nm in cache:
                return cache[nm]
            for dd in _unit_dirs():
                p = dd + "/" + t
                if self.fs.exists(p) and not self.fs.isdir(p):
                    txt = (self.read(p) or b"").decode("utf-8", "replace")
                    desc, docs = nm, []
                    for ln in txt.splitlines():
                        if ln.startswith("Description="):
                            desc = ln.split("=", 1)[1]
                        elif ln.startswith("Documentation="):
                            docs += ln.split("=", 1)[1].split()
                    pre = nm.split("@", 1)[0]
                    desc = desc.replace("%I", inst).replace("%i", inst).replace("%p", pre).replace("%N", nm[:-8])
                    st = extra_file(self, t)
                    kind = nm.rsplit(".", 1)[1]
                    u = dict(name=nm, desc=desc, kind=kind, active="inactive", sub="dead", enabled=st[1] if st else "static",
                             preset=st[2] if st else "-", pid=None, cmd=None, at=8, docs=docs, path=p, load="loaded")
                    cache[nm] = u
                    return u
        except Exception:
            _log(traceback.format_exc())
        return None
    S.find = find


_safe(_systemd_patch)


# ================================================================================================= ar + dpkg-deb (a26)
# A downloaded real .deb (wget / apt download) must unpack: ar t/x/p/r on real archives and dpkg-deb -c/-x/-X/-e/-I/-f/
# --fsys-tarfile/--ctrl-tarfile (gz/xz/bz2 members; zstd members are reported as unsupported).
_AR_MAGIC = b"!<arch>\n"


def _ar_parse(raw):
    """-> [(name, mtime, uid, gid, mode, data)] or None when this is not an ar archive"""
    if not raw.startswith(_AR_MAGIC):
        return None
    out, pos, longn = [], 8, b""
    while pos + 60 <= len(raw):
        h = raw[pos:pos + 60]
        if h[58:60] != b"`\n":
            return None
        try:
            name = h[0:16].decode("latin-1").rstrip()
            mt = int(h[16:28].strip() or 0)
            uid = int(h[28:34].strip() or 0)
            gid = int(h[34:40].strip() or 0)
            mode = int(h[40:48].strip() or b"0", 8)
            size = int(h[48:58].strip())
        except ValueError:
            return None
        pos += 60
        data = raw[pos:pos + size]
        pos += size + (size & 1)
        if name == "//":
            longn = data
            continue
        if name in ("/", "/SYM64/"):
            continue
        if name.startswith("/") and name[1:].isdigit() and longn:
            o = int(name[1:])
            e = longn.find(b"\n", o)
            name = longn[o:e if e >= 0 else None].decode("latin-1")
        if name.endswith("/") and len(name) > 1:
            name = name[:-1]
        out.append((name, mt, uid, gid, mode, data))
    return out


def _ar_build(members):
    out = bytearray(_AR_MAGIC)
    for name, mt, uid, gid, mode, data in members:
        out += f"{name + '/':<16}{mt:<12}{uid:<6}{gid:<6}{mode:<8o}{len(data):<10}`\n".encode("latin-1") + data
        if len(data) & 1:
            out += b"\n"
    return bytes(out)


def _mode_str(m):
    s = ""
    for sh in (6, 3, 0):
        b = (m >> sh) & 7
        s += ("r" if b & 4 else "-") + ("w" if b & 2 else "-") + ("x" if b & 1 else "-")
    return s


def _ar_patch():
    from cowrie.commands import binstubs as BS
    from cowrie.shell import fs as F
    prev = BS.commands.get("ar") or BS.commands.get("/usr/bin/ar")
    if prev is None:  # the generic package stub (registered per /usr/bin entry at runtime)
        prev = type("Command_stub_ar", (BS.Command_stub,), {"cmd_name": "ar", "pkg": "binutils", "sbin": False})
    if getattr(prev, "_r23", False):
        return

    class Command_ar(prev):
        _r23 = True

        def version_text(self):
            return ("GNU ar (GNU Binutils for Debian) 2.40\nCopyright (C) 2023 Free Software Foundation, Inc.\n"
                    "This program is free software; you may redistribute it under the terms of\n"
                    "the GNU General Public License version 3 or (at your option) any later version.\n"
                    "This program has absolutely no warranty.\n")

        def run(self):
            a = list(self.args)
            if len(a) < 2 or a[0].startswith("--") or (a[0].startswith("-") and a[0][1:2] in ("V", "M", "h", "H")):
                return prev.run(self)
            mods = a[0].lstrip("-")
            main = [c for c in mods if c in "dmpqrstx"]
            if len(main) != 1 or any(c in mods for c in "abi"):
                return prev.run(self)
            m, v = main[0], "v" in mods
            arch, files = a[1], a[2:]
            path = self.fs.resolve_path(arch, self.cwd)
            exists = self.fs.exists(path) and not self.fs.isdir(path)
            if m in "tpx":
                if not self.fs.exists(path):
                    self.errorWrite(f"ar: {arch}: No such file or directory\n")
                    self.exit_code = 1
                    return
                mem = _ar_parse(bytes(self.fs.file_contents(path) or b"")) if exists else None
                if mem is None:
                    self.errorWrite(f"ar: {arch}: file format not recognized\n")
                    self.exit_code = 1
                    return
                sel = [x for x in mem if not files or x[0] in files]
                for w in files:
                    if not any(x[0] == w for x in mem):
                        self.errorWrite(f"ar: no entry {w} in archive\n")
                        self.exit_code = 1
                for name, mt, uid, gid, mode, data in sel:
                    if m == "t":
                        if v:
                            ts = time.strftime("%b %e %H:%M %Y", time.gmtime(mt))
                            self.write(f"{_mode_str(mode)} {uid}/{gid} {len(data):6d} {ts} {name}\n")
                        else:
                            self.write(name + "\n")
                    elif m == "p":
                        if v:
                            self.write(f"\n<{name}>\n\n")
                        self.writeBytes(data)
                    else:
                        if v:
                            self.write(f"x - {name}\n")
                        dest = self.fs.resolve_path(name, self.cwd)
                        ex = self.node(dest)
                        if ex is not None and ex[F.A_TYPE] == F.T_FILE:
                            ex[F.A_CONTENTS] = bytes(data)
                            ex[F.A_SIZE] = len(data)
                            ex[F.A_REALFILE] = None
                            continue
                        perm = (mode & 0o7777) if self.is_root else (mode & 0o7777 & ~0o022)
                        if not self.can_create(dest) or not self.put_file(dest, data, _stat.S_IFREG | perm):
                            self.errorWrite(f"ar: {name}: Permission denied\n")
                            self.exit_code = 1
                            return
                        nd = self.node(dest)
                        if nd is not None and "o" in mods:
                            nd[F.A_CTIME] = float(mt)
                return
            if m in "rq":
                mem = []
                if exists:
                    mem = _ar_parse(bytes(self.fs.file_contents(path) or b""))
                    if mem is None:
                        self.errorWrite(f"ar: {arch}: file format not recognized\n")
                        self.exit_code = 1
                        return
                elif "c" not in mods:
                    self.errorWrite(f"ar: creating {arch}\n")
                for fn in files:
                    fp = self.fs.resolve_path(fn, self.cwd)
                    if not self.fs.exists(fp) or self.fs.isdir(fp):
                        self.errorWrite(f"ar: {fn}: No such file or directory\n")
                        self.exit_code = 1
                        return
                    nd = self.node(fp)
                    data = bytes(self.fs.file_contents(fp) or b"")
                    nm = posixpath.basename(fn)
                    if v:
                        self.write(f"{'r' if m == 'r' and any(x[0] == nm for x in mem) else 'a'} - {nm}\n")
                    if m == "r":
                        mem = [x for x in mem if x[0] != nm]
                    mem.append((nm, int(nd[F.A_CTIME]) if nd else int(time.time()), self.uid, self.user.get("gid", 0),
                                (nd[F.A_MODE] & 0o7777) | 0o100000 if nd else 0o100644, data))
                blob = _ar_build(mem)
                ex = self.node(path)
                if ex is not None and ex[F.A_TYPE] == F.T_FILE:
                    ex[F.A_CONTENTS] = blob
                    ex[F.A_SIZE] = len(blob)
                    ex[F.A_CTIME] = time.time()
                    ex[F.A_REALFILE] = None
                elif not self.can_create(path) or not self.put_file(path, blob, _stat.S_IFREG | 0o644):
                    self.errorWrite(f"ar: {arch}: Permission denied\n")
                    self.exit_code = 1
                return
            return prev.run(self)
    for n in ("ar", "/usr/bin/ar"):
        commands[n] = Command_ar


_safe(_ar_patch)


def _deb_open(cmd, name):
    """-> (ctrl_tar, data_tar, ctrl_member_size, file_size, version) or an error text"""
    path = cmd.fs.resolve_path(name, cmd.cwd)
    if not cmd.fs.exists(path):
        return f"dpkg-deb: error: failed to read archive '{name}': No such file or directory\n"
    if cmd.fs.isdir(path):
        return f"dpkg-deb: error: failed to read archive '{name}': Is a directory\n"
    raw = bytes(cmd.fs.file_contents(path) or b"")
    mem = _ar_parse(raw)
    if not mem or mem[0][0] != "debian-binary":
        return f"dpkg-deb: error: '{name}' is not a Debian format archive\n"
    c = next((x for x in mem if x[0].startswith("control.tar")), None)
    d = next((x for x in mem if x[0].startswith("data.tar")), None)
    if c is None or d is None:
        return f"dpkg-deb: error: unexpected end of file in archive member header in '{name}'\n"

    def unz(nm, data):
        import bz2
        import zlib
        if nm.endswith(".gz"):
            return zlib.decompress(data, 31)
        if nm.endswith(".xz"):
            return lzma.decompress(data)
        if nm.endswith(".bz2"):
            return bz2.decompress(data)
        if nm.endswith(".zst"):
            raise NotImplementedError
        return data
    try:
        return unz(c[0], c[5]), unz(d[0], d[5]), len(c[5]), len(raw), mem[0][5].decode("latin-1").strip()
    except NotImplementedError:
        return "dpkg-deb: error: zstd: command not found\ndpkg-deb: error: <decompress> subprocess returned error exit status 2\n"
    except Exception:
        return "dpkg-deb: error: <decompress> subprocess returned error exit status 1\n"


def _dpkg_deb_patch():
    import io
    import tarfile
    from cowrie.commands import binstubs as BS
    from cowrie.commands import r12_coreutils_shell as R12
    from cowrie.shell import fs as F
    prev = BS.commands.get("dpkg-deb") or BS.commands.get("/usr/bin/dpkg-deb")
    if prev is None:
        prev = type("Command_stub_dpkg_deb", (BS.Command_stub,), {"cmd_name": "dpkg-deb", "pkg": "dpkg", "sbin": False})
    if getattr(prev, "_r23", False):
        return
    Tar = R12.Command_tar
    ACT = {"-c": "c", "--contents": "c", "-x": "x", "--extract": "x", "-X": "X", "--vextract": "X", "-I": "I",
           "--info": "I", "-f": "f", "--field": "f", "-e": "e", "--control": "e", "--fsys-tarfile": "F",
           "--ctrl-tarfile": "C"}

    class Command_dpkg_deb(Tar):
        _r23 = True
        cmd_name = "dpkg-deb"
        pkg = "dpkg"
        sbin = False

        def run(self):
            a = list(self.args)
            act = next((ACT[x] for x in a if x in ACT), None)
            pos = [x for x in a if not x.startswith("-")]
            if act is None or not pos:
                return prev.run(self)
            r = _deb_open(self, pos[0])
            if isinstance(r, str):
                self.errorWrite(r)
                self.exit_code = 2
                return
            ct, dt, csz, total, vers = r
            extra = pos[1:]
            if act == "F":
                self.writeBytes(dt)
                return
            if act == "C":
                self.writeBytes(ct)
                return
            if act == "c":
                for ti in tarfile.open(fileobj=io.BytesIO(dt)):
                    nm = ti.name if ti.name.startswith(("./", "/")) else "./" + ti.name
                    nm = "./" if nm == "." else nm
                    if ti.isdir() and not nm.endswith("/"):
                        nm += "/"
                    t = "d" if ti.isdir() else "l" if ti.issym() else "h" if ti.islnk() else "-"
                    line = (f"{t}{_mode_str(ti.mode)} {ti.uname or ti.uid}/{ti.gname or ti.gid} {ti.size:10d} "
                            f"{time.strftime('%Y-%m-%d %H:%M', time.gmtime(ti.mtime))} {nm}")
                    if ti.issym():
                        line += f" -> {ti.linkname}"
                    elif ti.islnk():
                        line += f" link to {ti.linkname}"
                    self.write(line + "\n")
                return
            if act in ("x", "X", "e"):
                if not extra:
                    self.errorWrite("dpkg-deb: error: --" + {"x": "extract", "X": "vextract", "e": "control"}[act] +
                                    " needs a target directory.\nPerhaps you should be using dpkg --install ?\n\n"
                                    "Type dpkg-deb --help for help about manipulating *.deb files;\n"
                                    "Type dpkg --help for help about installing and deinstalling packages [*];\n"
                                    "Use 'apt' or 'aptitude' for user-friendly package management;\n"
                                    "Type dpkg -Dhelp for a list of dpkg debug flag values;\n"
                                    "Type dpkg --force-help for a list of forcing options;\n"
                                    "Options marked [*] produce a lot of output - pipe it through 'less' or 'more' !\n")
                    self.exit_code = 2
                    return
                tdir = extra[0] if act != "e" else extra[0]
                tgt = self.fs.resolve_path(tdir, self.cwd)
                if act == "e":
                    tgt = posixpath.join(tgt, "DEBIAN") if False else tgt
                if not self.fs.exists(tgt):
                    if not self.can_create(tgt):
                        self.errorWrite(f"dpkg-deb: error: unable to create '{tdir}': Permission denied\n")
                        self.exit_code = 2
                        return
                    self.fs.mkdir(tgt, self.uid, self.user.get("gid", 0), 4096, _stat.S_IFDIR | 0o755, time.time())
                self.args = ["-x" + ("v" if act == "X" else ""), "-f", "-", "-C", tdir] + ([] if self.is_root else ["--no-same-owner"])
                self.input_data = ct if act == "e" else dt
                return Tar.run(self)
            ctl = {}
            try:
                tf = tarfile.open(fileobj=io.BytesIO(ct))
                for ti in tf:
                    if ti.isfile():
                        ctl[ti.name[2:] if ti.name.startswith("./") else ti.name] = (tf.extractfile(ti).read(), ti.mode)
            except Exception:
                pass
            ctrl = ctl.get("control", (b"", 0))[0].decode("utf-8", "replace")
            if act == "f":
                fields = {}
                for ln in ctrl.splitlines():
                    if ln[:1] not in (" ", "\t") and ":" in ln:
                        k, val = ln.split(":", 1)
                        fields[k.strip().lower()] = (k.strip(), val.strip())
                if not extra:
                    self.write(ctrl if ctrl.endswith("\n") else ctrl + "\n")
                    return
                for k in extra:
                    f = fields.get(k.lower())
                    if f:
                        self.write(f"{f[0]}: {f[1]}\n" if len(extra) > 1 else f"{f[1]}\n")
                return
            if extra:  # -I deb member...
                for k in extra:
                    p = ctl.get(k)
                    if p is None:
                        self.errorWrite(f"dpkg-deb: error: error reading control member '{k}': No such file or directory\n")
                        self.exit_code = 2
                        return
                    self.writeBytes(p[0])
                return
            self.write(f" new Debian package, version {vers}.\n size {total} bytes: control archive={csz} bytes.\n")
            for k in sorted(ctl, key=lambda x: (x != "control", x)):
                data, mode = ctl[k]
                txt = data.decode("utf-8", "replace")
                interp = txt.split("\n", 1)[0] if txt.startswith("#!") else ""
                self.write(f" {len(data):7d} bytes, {txt.count(chr(10)):5d} lines   {'*' if mode & 0o111 else ' '}  "
                           f"{k[:127]:<20} {interp[:127]}\n")
            for ln in ctrl.rstrip("\n").split("\n"):
                self.write(" " + ln + "\n")
    for _k in dir(BS.Command_stub):
        if not hasattr(Command_dpkg_deb, _k):
            setattr(Command_dpkg_deb, _k, getattr(BS.Command_stub, _k))
    for n in ("dpkg-deb", "/usr/bin/dpkg-deb"):
        commands[n] = Command_dpkg_deb


_safe(_dpkg_deb_patch)


def _file_ar_patch():
    from cowrie.commands import sysextra as SX
    C = SX.Command_file
    if getattr(C, "_r23_ar", False):
        return
    C._r23_ar = True
    o = C.content

    def content(self, path, data, mode):
        if data[:8] == _AR_MAGIC:
            mem = _ar_parse(bytes(data))
            if mem and mem[0][0] == "debian-binary":
                try:
                    v = mem[0][5].decode("latin-1").strip()
                    c = next(x[0] for x in mem if x[0].startswith("control.tar"))
                    d = next(x[0] for x in mem if x[0].startswith("data.tar"))
                    comp = {"gz": "gzip", "xz": "xz", "bz2": "bzip2", "zst": "zstd"}.get(d.rsplit(".", 1)[-1], "")
                    return (f"Debian binary package (format {v}), with {c}, data compression {comp}" if comp else
                            f"Debian binary package (format {v}), with {c}"), "application/vnd.debian.binary-package; charset=binary"
                except StopIteration:
                    pass
            if mem is not None:
                return "current ar archive", "application/x-archive; charset=binary"
        return o(self, path, data, mode)
    C.content = content


_safe(_file_ar_patch)


# tune2fs/dumpe2fs "Mount count": counted mounts since mke2fs = boots of a box that is rebooted for kernel updates every
# few months (wtmp/journal show ~8-9 boots since 2025-03; the old 27/24 implied a boot every three weeks).
def _mount_count_patch():
    from cowrie.commands import r14_disktools as D
    D.EXT["sda1"]["mounts"] = 9
    D.EXT["sdb1"]["mounts"] = 8


# merge 2026-12-12: mount counts are owned by r23_story (sda1 10 / sdb1 8), not applied here
