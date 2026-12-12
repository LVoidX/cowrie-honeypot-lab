"""lab realism patch, round 15 (2026-12-11): python3 / perl emulator tells (hunt-1211-a items 11 + 12).

Loaded as a command module after r14_exec. Wraps pyeval / perleval / pyperl / binstubs at import time; no shared file
is edited. Nothing here runs real code or opens a connection: fork children are the emulated program run again
from the forking top-level statement (main-frame variables copied), signals/pipes/fds are in-process tables.

python3
  * os.fork(): the child runs too (deferred until the parent waits for it or ends, so "parent" prints first, like
    Linux's parent-runs-first), with its own getpid()/getppid(); os.wait/waitpid reap it with its exit status.
  * multiprocessing.Pool (map/starmap/apply/apply_async/imap...) and Process(target=).start()/join().
  * signal handlers run on os.kill(own pid) / os.killpg; default action of a fatal signal ends the process.
  * low-level fds: os.open/read/write/close/pipe/lseek/fdopen, os.write(1, b"..") reaches the terminal.
  * ssl.OPENSSL_VERSION / _INFO / _NUMBER of the installed libssl3 (3.0.20).
  * asyncio.run / sleep / gather / create_task / wait_for / get_event_loop().run_until_complete + async def / await.
  * python3 -m platform | site | sysconfig, -m venv --help; sysconfig.get_platform() & co.
  * urllib.request.urlopen to a closed local port: "[Errno 111] Connection refused" at once.
  * time.time()/monotonic()/clock_gettime() never return the same float twice in a row.
  * os.environ has "_" (= /usr/bin/python3, as bash exports it), -VV / sys.version / platform.python_build() show
    the build date of the installed 3.11.2-6+deb12u8 (= /usr/bin/python3.11 mtime, reproducible build).

perl
  * `$]`, interpolation of "$?" "$<" "$>" "$(" "$)" "$;" "$," "$." "$/", "@a[1..2]" slices and "$#a" in strings.
  * <> / -n / -p read every line of every file in @ARGV (they read line 1, then hung on the terminal), -i in-place.
  * fork(): the child runs (same scheme as python), wait/waitpid set $?; %SIG handlers run on kill to $$.
  * opendir/readdir/closedir/rewinddir, stat/lstat, glob(), List::Util (sum sum0 max min first any all none
    reduce shuffle uniq maxstr minstr product pairs), POSIX floor/ceil/fmod/strftime/getpid/... .
  * module list = Debian's perl-base exactly (Data::Dumper, Digest::MD5, Time::HiRes... are in `perl`, which is not
    installed): "Can't locate Data/Dumper.pm in @INC"; -MFoo errors without "at -e line N".
  * perl -V:name prints the one config value.
"""
from __future__ import annotations

import ast
import posixpath
import random
import re
import time
import traceback

from cowrie.commands import pyeval as PE
from cowrie.commands import perleval as PL
from cowrie.commands import pyperl as PP

commands: dict = {}

BUILD = ("May 12 2026", "05:17:27")  # /usr/bin/python3.11 mtime on the box (3.11.2-6+deb12u8, SOURCE_DATE_EPOCH)
SYS_VERSION = f"3.11.2 (main, {BUILD[0]}, {BUILD[1]}) [GCC 12.2.0]"
OPENSSL = ("OpenSSL 3.0.20 7 Apr 2026", (3, 0, 0, 20, 0), 0x30000140)
MAX_FORKS = 24


def _safe(fn):
    try:
        fn()
    except Exception:
        traceback.print_exc()


# ============================================================================================ python: version
def _version_patch():
    PE.SYS_VERSION = SYS_VERSION
    from cowrie.commands import binstubs as BS
    old = BS.PY_BANNER
    BS.PY_BANNER = re.sub(r"\(main, [^)]*\)", f"(main, {BUILD[0]}, {BUILD[1]})", old)

    o_run = PP.Command_py.run

    def run(self):
        for x in list(self.args):
            if x == "-VV":
                self.write(f"Python 3.11.2 (main, {BUILD[0]}, {BUILD[1]}) [GCC 12.2.0]\n")
                return
            if x in ("-V", "--version", "-c", "-m", "-") or not x.startswith("-") or x.startswith(("-c", "-m")):
                break
        return o_run(self)
    PP.Command_py.run = run


_safe(_version_patch)


# ============================================================================================ python: clocks
def _clock_patch():
    o_now = PE.Interp.now

    def now(self):
        r = o_now(self)
        d = self.__dict__
        last = d.get("_r15_last")
        if last is not None and r < last + 2.4e-7:
            r = last + random.uniform(2.5e-7, 9e-7)
        d["_r15_last"] = r
        return r
    PE.Interp.now = now


_safe(_clock_patch)


# ============================================================================================ python: fork
def _st(it):
    d = it.__dict__
    s = d.get("_r15")
    if s is None:
        s = d["_r15"] = {"body": None, "i": -1, "k": 0, "child": None, "pending": [], "done": {}, "pids": {},
                         "forks": 0, "depth": 0}
    return s


def _py_main_loop(it, body, start):
    S = _st(it)
    for i in range(start, len(body)):
        S["i"], S["k"] = i, 0
        it.stmt(body[i], it.main)
        S["child"] = None


def _py_run_pending(it):
    S = _st(it)
    while S["pending"]:
        _py_run_child(it, S["pending"].pop(0))


def _py_run_child(it, ch):
    S = _st(it)
    h = it.host
    saved = (h.pid, h.ppid, dict(it.main.vars), S["i"], S["k"], S["child"], S["pending"], S["done"], S["pids"])
    it.main.vars.clear()
    it.main.vars.update(ch["vars"])
    h.pid, h.ppid = ch["pid"], ch["ppid"]
    S["child"], S["pending"], S["done"], S["pids"] = (ch["i"], ch["k"]), [], {}, dict(ch["pids"])
    S["depth"] += 1
    status = 0
    try:
        try:
            _py_main_loop(it, S["body"], ch["i"])
        finally:
            _py_run_pending(it)
    except PE.Exit as e:
        c = e.code
        if c is None:
            status = 0
        elif isinstance(c, int) and not isinstance(c, bool):
            status = c & 0xFF
        else:
            h.out("err", f"{PE.pstr(c)}\n")
            status = 1
    except PE.PyExc as e:
        inst = e.inst
        if isinstance(inst, PE.ExcInst) and inst.cls is PE.EXC.get("SystemExit"):
            a = inst.args[0] if inst.args else None
            status = (a & 0xFF) if isinstance(a, int) else (0 if a is None else 1)
        else:
            try:
                h.out("err", PP.fmt_tb(it, e, it.filename))
            except Exception:
                pass
            status = 1
    except PE.ExecReplace as e:
        try:
            status = it.run_cmd(list(e.argv), False, capture=False)[0]
        except Exception:
            status = 127
    finally:
        S["depth"] -= 1
        (h.pid, h.ppid, mv, S["i"], S["k"], S["child"], S["pending"], S["done"], S["pids"]) = saved
        it.main.vars.clear()
        it.main.vars.update(mv)
    S["done"][ch["pid"]] = status << 8


def _py_fork(it, old):
    S = _st(it)
    if S["body"] is None:  # REPL / not a top-level run: the old behaviour
        return old()
    i, k = S["i"], S["k"]
    S["k"] = k + 1
    cm = S["child"]
    if cm is not None and cm[0] == i:
        if k < cm[1]:
            return S["pids"].get((i, k), it.host.next_pid())
        if k == cm[1]:
            S["child"] = None
            return 0
    if S["forks"] >= MAX_FORKS or S["depth"] > 6:
        raise PE.oserr(11, cls="BlockingIOError")
    S["forks"] += 1
    pid = it.host.next_pid()
    S["pids"][(i, k)] = pid
    S["pending"].append({"pid": pid, "ppid": it.host.pid, "i": i, "k": k, "vars": dict(it.main.vars),
                         "pids": dict(S["pids"])})
    return pid


def _py_wait(it, pid=-1, opts=0):
    S = _st(it)
    pend = S["pending"]
    if pid in (-1, 0):
        if pend:
            ch = pend.pop(0)
            _py_run_child(it, ch)
            return ch["pid"], S["done"].pop(ch["pid"])
        if S["done"]:
            p = next(iter(S["done"]))
            return p, S["done"].pop(p)
    else:
        for ch in list(pend):
            if ch["pid"] == pid:
                pend.remove(ch)
                _py_run_child(it, ch)
                break
        if pid in S["done"]:
            return pid, S["done"].pop(pid)
    raise PE.oserr(10, cls="ChildProcessError")


def _run_patch():
    o_run = PE.Interp.run

    def run(self, src):
        if not isinstance(src, str):
            return o_run(self, src)
        tree = ast.parse(src, self.filename)
        if "async" in src or "await" in src:
            if any(isinstance(n, (ast.AsyncFunctionDef, ast.Await, ast.AsyncFor, ast.AsyncWith)) for n in ast.walk(tree)):
                tree = _AsyncX().visit(tree)
                ast.fix_missing_locations(tree)
        self.src_lines = src.splitlines()
        S = _st(self)
        S["body"] = tree.body
        try:
            _py_main_loop(self, tree.body, 0)
        except (PE.Abort, PE.Interrupt, PE.Hang):
            raise
        except BaseException:
            if S["pending"] and not self.host.dead:
                try:
                    _py_run_pending(self)
                except Exception:
                    pass
            raise
        _py_run_pending(self)
    PE.Interp.run = run


_safe(_run_patch)


# ============================================================================================ python: async
class _AsyncX(ast.NodeTransformer):
    """async def f -> @__r15_coro__ def f; await x -> __r15_await__(x); async for/with -> for/with."""

    def visit_AsyncFunctionDef(self, n):
        self.generic_visit(n)
        f = ast.FunctionDef(name=n.name, args=n.args, body=n.body,
                            decorator_list=list(n.decorator_list) + [ast.Name(id="__r15_coro__", ctx=ast.Load())],
                            returns=n.returns, type_comment=None)
        return ast.copy_location(f, n)

    def visit_Await(self, n):
        self.generic_visit(n)
        c = ast.Call(func=ast.Name(id="__r15_await__", ctx=ast.Load()), args=[n.value], keywords=[])
        return ast.copy_location(c, n)

    def visit_AsyncFor(self, n):
        self.generic_visit(n)
        return ast.copy_location(ast.For(target=n.target, iter=n.iter, body=n.body, orelse=n.orelse,
                                         type_comment=None), n)

    def visit_AsyncWith(self, n):
        self.generic_visit(n)
        return ast.copy_location(ast.With(items=n.items, body=n.body, type_comment=None), n)


class Coro:
    PYTYPE = "coroutine"

    def __init__(self, it, name, run):
        self.it, self.name, self.run_ = it, name, run
        self.done, self.result = False, None

    def __repr__(self):
        return f"<coroutine object {self.name} at {PE._addr()}>"

    def go(self):
        if self.done:
            raise PE.mkexc("RuntimeError", "cannot reuse already awaited coroutine")
        self.done = True
        self.result = self.run_()
        return self.result

    def m_close(self):
        self.done = True

    def m_send(self, v):
        r = self.go()
        raise PE.mkexc("StopIteration", r)


class Task(Coro):
    PYTYPE = "Task"
    _n = [0]

    def __init__(self, it, coro):
        Task._n[0] += 1
        super().__init__(it, f"Task-{Task._n[0] + 1}", None)
        self.coro = coro
        self.result = _await(it, coro)
        self.done = True

    def __repr__(self):
        return f"<Task finished name='{self.name}' coro=<{getattr(self.coro, 'name', 'coro')}() done> result={PE.prepr(self.result)}>"

    def go(self):
        return self.result

    def m_result(self):
        return self.result

    def m_done(self):
        return True

    def m_cancel(self):
        return False

    def m_get_name(self):
        return self.name


def _await(it, x):
    if isinstance(x, Task):
        return x.result
    if isinstance(x, Coro):
        return x.go()
    raise PE.mkexc("TypeError", f"object {PE.tname(x)} can't be used in 'await' expression")


class _Loop:
    PYTYPE = "_UnixSelectorEventLoop"

    def __init__(self, it):
        self.it = it

    def __repr__(self):
        return "<_UnixSelectorEventLoop running=False closed=False debug=False>"

    def m_run_until_complete(self, c):
        return _await(self.it, c)

    def m_close(self):
        return None

    def m_is_running(self):
        return False

    def m_is_closed(self):
        return False

    def m_create_task(self, c):
        return Task(self.it, c)

    def m_time(self):
        return self.it.now() - self.it.host.boot


def _asyncio(it, M):
    A, B = M.attrs, PE.Builtin

    def run(main, *, debug=None):
        if not isinstance(main, Coro):
            raise PE.mkexc("ValueError", f"a coroutine was expected, got {PE.prepr(main)}")
        return _await(it, main)

    def sleep(delay, result=None):
        def go():
            d = float(delay)
            if d > 0:
                it.sleep(d)
            return result
        return Coro(it, "sleep", go)

    def gather(*aws, return_exceptions=False):
        return Coro(it, "gather", lambda: [_await(it, a) for a in aws])

    def wait_for(aw, timeout=None):
        return Coro(it, "wait_for", lambda: _await(it, aw))

    A["run"] = B("run", run)
    A["sleep"] = B("sleep", sleep)
    A["gather"] = B("gather", gather)
    A["wait_for"] = B("wait_for", wait_for)
    A["create_task"] = B("create_task", lambda c, **k: Task(it, c))
    A["ensure_future"] = B("ensure_future", lambda c, **k: c if isinstance(c, Task) else Task(it, c))
    loop = _Loop(it)
    A["get_event_loop"] = B("get_event_loop", lambda: loop)
    A["new_event_loop"] = B("new_event_loop", lambda: _Loop(it))
    A["get_running_loop"] = B("get_running_loop", lambda: loop)
    A["set_event_loop"] = B("set_event_loop", lambda l: None)
    A["iscoroutine"] = B("iscoroutine", lambda o: isinstance(o, Coro) and not isinstance(o, Task))


def _async_builtins(it):
    def coro(f):
        name = getattr(f, "name", "coro")

        def call(*a, **k):
            return Coro(it, name, lambda: it.call(f, list(a), dict(k)))
        b = PE.Builtin(name, call)
        return b
    it.builtins["__r15_coro__"] = PE.Builtin("__r15_coro__", coro)
    it.builtins["__r15_await__"] = PE.Builtin("__r15_await__", lambda x: _await(it, x))


# ============================================================================================ python: fds
class _Pipe:
    def __init__(self):
        self.buf = bytearray()
        self.wopen = True
        self.ropen = True


class _FdTab:
    def __init__(self):
        self.fds = {}

    def new(self, obj):
        n = 3
        while n in self.fds:
            n += 1
        self.fds[n] = obj
        return n


def _fdtab(it):
    t = it.__dict__.get("_r15_fd")
    if t is None:
        t = it.__dict__["_r15_fd"] = _FdTab()
    return t


def _need_bytes(v, fn):
    if isinstance(v, (bytes, bytearray, memoryview)):
        return bytes(v)
    raise PE.mkexc("TypeError", f"a bytes-like object is required, not '{PE.tname(v)}'")


def _os_patch_mod(it, M):
    A, B, h = M.attrs, PE.Builtin, it.host
    T = _fdtab(it)

    def o_open(path, flags, mode=0o777, *, dir_fd=None):
        acc = flags & 3
        if flags & 1024:
            m = "ab" if acc else "rb"
        elif flags & 64 and acc:
            m = "wb" if flags & 512 else ("r+b" if h.exists(PE._fsp(path)) else "wb")
        elif acc == 0:
            m = "rb"
        else:
            m = "r+b" if acc == 2 else ("wb" if flags & 512 else "r+b")
        if flags & 128 and flags & 64 and h.exists(PE._fsp(path)):
            raise PE.oserr(17, PE._fsp(path), cls="FileExistsError")
        f = it.builtins["open"].fn(path, m)
        return T.new(("file", f, acc))
    A["open"] = B("open", o_open)

    def o_pipe():
        p = _Pipe()
        r = T.new(("pr", p))
        w = T.new(("pw", p))
        return (r, w)
    A["pipe"] = B("pipe", o_pipe)
    A["pipe2"] = B("pipe2", lambda flags=0: o_pipe())

    def get(fd):
        if not isinstance(fd, int) or isinstance(fd, bool):
            raise PE.mkexc("TypeError", f"'{PE.tname(fd)}' object cannot be interpreted as an integer")
        if fd in (0, 1, 2) and fd not in T.fds:
            return ("std", fd)
        e = T.fds.get(fd)
        if e is None:
            raise PE.oserr(9)
        return e

    def o_write(fd, data):
        e = get(fd)
        b = _need_bytes(data, "write")
        if e[0] == "std":
            if fd == 0:
                raise PE.oserr(9) if not h.has_pty else None
            h.out("out" if fd == 1 else "err", b.decode("utf-8", "replace"))
            return len(b)
        if e[0] == "pw":
            p = e[1]
            if not p.ropen:
                raise PE.oserr(32, cls="BrokenPipeError")
            if len(p.buf) + len(b) > 65536:
                it.hang()
            p.buf += b
            return len(b)
        if e[0] == "pr":
            raise PE.oserr(9)
        if e[0] == "file":
            if e[2] == 0:
                raise PE.oserr(9)
            e[1].m_write(b)
            return len(b)
        raise PE.oserr(9)
    A["write"] = B("write", o_write)

    def o_read(fd, n):
        if not isinstance(n, int):
            raise PE.mkexc("TypeError", f"'{PE.tname(n)}' object cannot be interpreted as an integer")
        if n < 0:
            raise PE.oserr(22)
        e = get(fd)
        if e[0] == "std":
            if fd != 0:
                raise PE.oserr(9) if not h.has_pty else PE.oserr(9)
            ln = it.stdin.m_readline() if hasattr(it.stdin, "m_readline") else ""
            return (ln or "").encode()[:n]
        if e[0] == "pr":
            p = e[1]
            if not p.buf:
                if p.wopen:
                    it.hang()
                return b""
            out = bytes(p.buf[:n])
            del p.buf[:n]
            return out
        if e[0] == "pw":
            raise PE.oserr(9)
        if e[0] == "file":
            if e[2] == 1:
                raise PE.oserr(9)
            r = e[1].m_read(n)
            return r if isinstance(r, bytes) else str(r).encode()
        raise PE.oserr(9)
    A["read"] = B("read", o_read)

    def o_close(fd):
        if fd in (0, 1, 2) and fd not in T.fds:
            return None
        e = T.fds.pop(fd, None) if isinstance(fd, int) else None
        if e is None:
            raise PE.oserr(9)
        if e[0] == "pw":
            e[1].wopen = False
        elif e[0] == "pr":
            e[1].ropen = False
        elif e[0] == "file":
            try:
                e[1].m_close()
            except Exception:
                pass
        return None
    A["close"] = B("close", o_close)

    def o_lseek(fd, pos, how):
        e = get(fd)
        if e[0] != "file":
            raise PE.oserr(29)
        return e[1].m_seek(pos, how)
    A["lseek"] = B("lseek", o_lseek)

    def o_fdopen(fd, mode="r", *a, **k):
        e = get(fd)
        if e[0] == "file":
            return e[1]
        if e[0] == "std":
            return it.stdout if fd == 1 else (it.stderr if fd == 2 else it.stdin)
        if e[0] == "pr":
            p = e[1]
            data = bytes(p.buf)
            del p.buf[:]
            return PE.PyFile(it, fd, mode, data, None)
        return PE.PyFile(it, fd, mode if "w" in mode else "w", b"", None)
    A["fdopen"] = B("fdopen", o_fdopen)

    # fork / wait / kill
    old_fork = A.get("fork")
    of = old_fork.fn if isinstance(old_fork, PE.Builtin) else (lambda: h.next_pid())
    A["fork"] = B("fork", lambda: _py_fork(it, of))

    def o_wait():
        return _py_wait(it, -1, 0)
    A["wait"] = B("wait", o_wait)

    def o_waitpid(pid, options):
        if not isinstance(pid, int):
            raise PE.mkexc("TypeError", f"'{PE.tname(pid)}' object cannot be interpreted as an integer")
        try:
            return _py_wait(it, pid, options)
        except PE.PyExc:
            if options & 1 and _st(it)["pending"]:
                return (0, 0)
            raise
    A["waitpid"] = B("waitpid", o_waitpid)
    A["WIFEXITED"] = B("WIFEXITED", lambda s: (s & 0x7f) == 0)
    A["WEXITSTATUS"] = B("WEXITSTATUS", lambda s: (s >> 8) & 0xff)
    A["WIFSIGNALED"] = B("WIFSIGNALED", lambda s: ((s & 0x7f) + 1) >> 1 > 0 and (s & 0x7f) != 0x7f and (s & 0x7f) != 0)
    A["WTERMSIG"] = B("WTERMSIG", lambda s: s & 0x7f)
    A["waitstatus_to_exitcode"] = B("waitstatus_to_exitcode", lambda s: (s >> 8) & 0xff if (s & 0x7f) == 0 else -(s & 0x7f))

    old_kill = A.get("kill")
    ok = old_kill.fn if isinstance(old_kill, PE.Builtin) else (lambda pid, sig: h.kill(pid, sig))

    def o_kill(pid, sig):
        if isinstance(pid, int) and isinstance(sig, int) and pid in (h.pid, 0) and int(sig) != 0:
            return _py_self_signal(it, int(sig))
        return ok(pid, sig)
    A["kill"] = B("kill", o_kill)
    A["killpg"] = B("killpg", lambda pg, sig: _py_self_signal(it, int(sig)) if pg in (0, h.pid) and int(sig) else ok(pg, sig))

    # "_" as bash exports it to the program it runs
    env = A.get("environ")
    if isinstance(env, dict) and "_" not in env:
        env["_"] = "/usr/bin/python3"


_FATAL_IGNORED = (17, 18, 23, 28)  # SIGCHLD SIGCONT SIGURG SIGWINCH: default = ignore


def _py_self_signal(it, sig):
    sm = it.import_mod("signal")
    g = sm.attrs.get("getsignal")
    hd = g.fn(sig) if isinstance(g, PE.Builtin) else None
    if isinstance(hd, (PE.Func, PE.Builtin, PE.BoundMeth, PE.Inst)):
        it.call(hd, [_signum(sm, sig), None], {})
        return None
    if hd is not None and int(hd) == 1:
        return None
    if sig in _FATAL_IGNORED or sig == 19 or sig == 20:
        return None
    if sig == 2:
        raise PE.mkexc("KeyboardInterrupt")
    _death_note(it.host, sig)
    raise PE.Exit(128 + sig)


def _death_note(h, sig):
    """bash reports a foreground job killed by a signal ("Terminated", "Killed", ...), not for SIGINT/SIGPIPE."""
    if getattr(h, "has_pty", False) and sig not in (2, 13):
        try:
            h.out("err", PE.SIGDESC.get(sig, f"Unknown signal {sig}") + "\n")
        except Exception:
            pass


def _signum(sm, sig):
    for v in sm.attrs.values():
        if isinstance(v, PE.EnumInt) and getattr(v, "ename", "") == "Signals" and int(v) == sig:
            return v
    return sig


# ============================================================================================ python: multiprocessing
class _Pool:
    PYTYPE = "Pool"

    def __init__(self, it, n):
        self.it, self.n = it, n
        self.state = "RUN"

    def __repr__(self):
        return f"<multiprocessing.pool.Pool state={self.state} pool_size={self.n}>"

    def _chk(self):
        if self.state != "RUN":
            raise PE.mkexc("ValueError", "Pool not running")

    def m_map(self, f, xs, chunksize=None):
        self._chk()
        return [self.it.call(f, [x], {}) for x in self.it.iterate(xs)]

    def m_imap(self, f, xs, chunksize=1):
        return iter(self.m_map(f, xs))

    m_imap_unordered = m_imap

    def m_starmap(self, f, xs, chunksize=None):
        self._chk()
        return [self.it.call(f, list(self.it.iterate(x)), {}) for x in self.it.iterate(xs)]

    def m_apply(self, f, args=(), kwds=None):
        self._chk()
        return self.it.call(f, list(args), dict(kwds or {}))

    def m_apply_async(self, f, args=(), kwds=None, callback=None, error_callback=None):
        r = self.m_apply(f, args, kwds)
        if callback is not None:
            self.it.call(callback, [r], {})
        return _Async(r)

    def m_map_async(self, f, xs, chunksize=None, callback=None, error_callback=None):
        r = self.m_map(f, xs)
        if callback is not None:
            self.it.call(callback, [r], {})
        return _Async(r)

    def m_close(self):
        self.state = "CLOSE"

    def m_terminate(self):
        self.state = "TERMINATE"

    def m_join(self):
        if self.state == "RUN":
            raise PE.mkexc("ValueError", "Pool is still running")

    def m___enter__(self):
        return self

    def m___exit__(self, *a):
        self.state = "TERMINATE"


class _Async:
    PYTYPE = "ApplyResult"

    def __init__(self, v):
        self.v = v

    def __repr__(self):
        return f"<multiprocessing.pool.ApplyResult object at {PE._addr()}>"

    def m_get(self, timeout=None):
        return self.v

    def m_wait(self, timeout=None):
        return None

    def m_ready(self):
        return True

    def m_successful(self):
        return True


class _MProc:
    PYTYPE = "Process"
    _n = [0]

    def __init__(self, it, target=None, args=(), kwargs=None, name=None, daemon=None):
        _MProc._n[0] += 1
        self.it, self.target, self.args, self.kwargs = it, target, tuple(args), dict(kwargs or {})
        self.a_name = name or f"Process-{_MProc._n[0]}"
        self.a_daemon = bool(daemon)
        self.a_pid = None
        self.a_exitcode = None
        self.a_ident = None

    def __repr__(self):
        st = "initial" if self.a_pid is None else f"stopped exitcode={self.a_exitcode}" if self.a_exitcode else "stopped"
        return f"<Process name='{self.a_name}' {'pid=' + str(self.a_pid) + ' ' if self.a_pid else ''}parent={self.it.host.pid} {st}>"

    def m_start(self):
        it, h = self.it, self.it.host
        if self.a_pid is not None:
            raise PE.mkexc("AssertionError", "cannot start a process twice")
        self.a_pid = self.a_ident = h.next_pid()
        code = 0
        old = (h.pid, h.ppid)
        h.pid, h.ppid = self.a_pid, old[0]
        try:
            if self.target is not None:
                it.call(self.target, list(self.args), dict(self.kwargs))
        except PE.Exit as e:
            code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
        except PE.PyExc as e:
            try:
                h.out("err", f"Process {self.a_name}:\n" + PP.fmt_tb(it, e, it.filename))
            except Exception:
                pass
            code = 1
        finally:
            h.pid, h.ppid = old
        self.a_exitcode = code

    def m_join(self, timeout=None):
        return None

    def m_is_alive(self):
        return False

    def m_terminate(self):
        return None

    def m_kill(self):
        return None

    def m_close(self):
        return None


def _mp(it, M):
    A, B = M.attrs, PE.Builtin
    A["Pool"] = PE.TypeObj("Pool", None, lambda processes=None, *a, **k: _Pool(it, processes or 2), "multiprocessing.pool")
    A["Process"] = PE.TypeObj("Process", None, lambda group=None, target=None, name=None, args=(), kwargs=None, *, daemon=None:
                              _MProc(it, target, args, kwargs, name, daemon), "multiprocessing.context")


# ============================================================================================ python: modules
def _ssl(it, M):
    M.attrs["OPENSSL_VERSION"] = OPENSSL[0]
    M.attrs["OPENSSL_VERSION_INFO"] = OPENSSL[1]
    M.attrs["OPENSSL_VERSION_NUMBER"] = OPENSSL[2]
    M.attrs.setdefault("HAS_TLSv1_3", True)


SYSCONFIG_PATHS = {"stdlib": "/usr/lib/python3.11", "platstdlib": "/usr/lib/python3.11",
                   "purelib": "/usr/local/lib/python3.11/dist-packages", "platlib": "/usr/local/lib/python3.11/dist-packages",
                   "include": "/usr/include/python3.11", "platinclude": "/usr/include/python3.11",
                   "scripts": "/usr/local/bin", "data": "/usr/local"}
SYSCONFIG_VARS = {"SOABI": "cpython-311-x86_64-linux-gnu", "EXT_SUFFIX": ".cpython-311-x86_64-linux-gnu.so",
                  "MULTIARCH": "x86_64-linux-gnu", "prefix": "/usr", "exec_prefix": "/usr", "VERSION": "3.11",
                  "LIBDIR": "/usr/lib/x86_64-linux-gnu", "CC": "x86_64-linux-gnu-gcc", "HOST_GNU_TYPE": "x86_64-pc-linux-gnu",
                  "py_version": "3.11.2", "py_version_short": "3.11", "py_version_nodot": "311", "BINDIR": "/usr/bin",
                  "INCLUDEPY": "/usr/include/python3.11", "LDLIBRARY": "libpython3.11.so", "Py_ENABLE_SHARED": 1,
                  "SIZEOF_VOID_P": 8, "Py_DEBUG": 0, "WITH_DOC_STRINGS": 1, "MACHDEP": "linux", "abiflags": "",
                  "LIBPL": "/usr/lib/python3.11/config-3.11-x86_64-linux-gnu", "SO": None}


def _sysconfig(it, M):
    A, B = M.attrs, PE.Builtin
    A["get_platform"] = B("get_platform", lambda: "linux-x86_64")
    A["get_python_version"] = B("get_python_version", lambda: "3.11")
    A["get_default_scheme"] = B("get_default_scheme", lambda: "posix_local")
    A["get_preferred_scheme"] = B("get_preferred_scheme", lambda key: "posix_prefix" if key != "user" else "posix_user")
    A["get_scheme_names"] = B("get_scheme_names", lambda: ("deb_system", "nt", "nt_user", "osx_framework_user",
                                                         "posix_home", "posix_local", "posix_prefix", "posix_user"))
    A["get_paths"] = B("get_paths", lambda scheme=None, vars=None, expand=True: dict(SYSCONFIG_PATHS))
    A["get_path"] = B("get_path", lambda name, scheme=None, vars=None, expand=True: SYSCONFIG_PATHS.get(name)
                      if name in SYSCONFIG_PATHS else (_ for _ in ()).throw(PE.mkexc("KeyError", name)))
    A["get_path_names"] = B("get_path_names", lambda: tuple(SYSCONFIG_PATHS))
    A["get_config_var"] = B("get_config_var", lambda name: SYSCONFIG_VARS.get(name))
    A["get_config_vars"] = B("get_config_vars", lambda *a: [SYSCONFIG_VARS.get(x) for x in a] if a else dict(SYSCONFIG_VARS))
    A["is_python_build"] = B("is_python_build", lambda check_home=False: False)


def _platform(it, M):
    M.attrs["python_build"] = PE.Builtin("python_build", lambda: ("main", f"{BUILD[0]} {BUILD[1]}"))


def _urllib_request(it, M):
    old = M.attrs.get("urlopen")
    if not isinstance(old, PE.Builtin):
        return
    of = old.fn
    h = it.host

    def urlopen(url, *a, **k):
        u = url if isinstance(url, str) else getattr(url, "url", "")
        m = re.match(r"^([a-zA-Z]+)://(\[[^\]]*\]|[^/:?#]*)(?::(\d+))?", str(u))
        if m:
            scheme, host, port = m.group(1).lower(), m.group(2), m.group(3)
            port = int(port) if port else (443 if scheme == "https" else 80)
            try:
                from cowrie.commands import r12_network as N
                ip = h.r(lambda: N.local_addr(host, h.cmd.protocol))
                if ip is not None and not N.is_open(ip, port):
                    raise PE.PyExc(PE.ExcInst(PE.URLERROR, ("<urlopen error [Errno 111] Connection refused>",)))
            except PE.PyExc:
                raise
            except Exception:
                traceback.print_exc()
        return of(url, *a, **k)
    M.attrs["urlopen"] = PE.Builtin("urlopen", urlopen)


_MODS = {"os": _os_patch_mod, "posix": _os_patch_mod, "ssl": _ssl, "asyncio": _asyncio, "multiprocessing": _mp,
         "sysconfig": _sysconfig, "platform": _platform, "urllib.request": _urllib_request}


def _import_patch():
    o_imp = PE.Interp.import_mod

    def import_mod(self, name):
        mod = o_imp(self, name)
        fx = _MODS.get(name)
        if fx is not None and isinstance(mod, PE.Module) and not mod.__dict__.get("_r15"):
            mod.__dict__["_r15"] = True
            try:
                fx(self, mod)
            except Exception:
                traceback.print_exc()
        if "__r15_await__" not in self.builtins:
            _async_builtins(self)
        return mod
    PE.Interp.import_mod = import_mod

    o_mm = PE.make_module

    def make_module(it, name, *a, **k):
        mod = o_mm(it, name, *a, **k)
        if name == "urllib.request" and isinstance(mod, PE.Module) and not mod.__dict__.get("_r15"):
            mod.__dict__["_r15"] = True
            try:
                _urllib_request(it, mod)
            except Exception:
                traceback.print_exc()
        return mod
    PE.make_module = make_module

    o_init = PE.Interp.__init__

    def init(self, *a, **k):
        o_init(self, *a, **k)
        try:
            _async_builtins(self)
        except Exception:
            pass
    PE.Interp.__init__ = init


_safe(_import_patch)


# ============================================================================================ python -m
VENV_HELP = """usage: venv [-h] [--system-site-packages] [--symlinks | --copies] [--clear]
            [--upgrade] [--without-pip] [--prompt PROMPT] [--upgrade-deps]
            ENV_DIR [ENV_DIR ...]

Creates virtual Python environments in one or more target directories.

positional arguments:
  ENV_DIR               A directory to create the environment in.

options:
  -h, --help            show this help message and exit
  --system-site-packages
                        Give the virtual environment access to the system
                        site-packages dir.
  --symlinks            Try to use symlinks rather than copies, when symlinks
                        are not the default for the platform.
  --copies              Try to use copies rather than symlinks, even when
                        symlinks are the default for the platform.
  --clear               Delete the contents of the environment directory if it
                        already exists, before environment creation.
  --upgrade             Upgrade the environment directory to use this version
                        of Python, assuming Python has been upgraded in-place.
  --without-pip         Skips installing or upgrading pip in the virtual
                        environment (pip is bootstrapped by default)
  --prompt PROMPT       Provides an alternative prompt prefix for this
                        environment.
  --upgrade-deps        Upgrade core dependencies: pip setuptools to the
                        latest version in PyPI

Once an environment has been created, you may wish to activate it, e.g. by
sourcing an activate script in its bin directory.
"""


def _runmod_patch():
    from cowrie.commands import binstubs as BS
    o_rm = BS.Command_python3.run_module

    def run_module(self, mod, rest):
        rest = list(rest)
        if mod == "platform":
            rel = "6.1.0-46-amd64"
            try:
                rel = self.kernel()[0]
            except Exception:
                pass
            self.write(f"Linux-{rel}-x86_64-with-glibc2.36\n")
            return
        if mod == "site":
            home = self.environ.get("HOME") or ("/root" if self.is_root else f"/home/{self.username}")
            ub, us = f"{home}/.local", f"{home}/.local/lib/python3.11/site-packages"
            if "--user-base" in rest or "--user-site" in rest:
                if "--user-base" in rest:
                    self.write(ub + "\n")
                if "--user-site" in rest:
                    self.write(us + "\n")
                return
            ex = lambda p: "exists" if self.fs.exists(p) else "doesn't exist"  # noqa: E731
            paths = [self.cwd, "/usr/lib/python311.zip", "/usr/lib/python3.11", "/usr/lib/python3.11/lib-dynload",
                     "/usr/local/lib/python3.11/dist-packages", "/usr/lib/python3/dist-packages"]
            self.write("sys.path = [\n" + "".join(f"    {p!r},\n" for p in paths) + "]\n"
                       f"USER_BASE: {ub!r} ({ex(ub)})\nUSER_SITE: {us!r} ({ex(us)})\nENABLE_USER_SITE: True\n")
            return
        if mod == "venv" and (not rest or any(x in ("-h", "--help") for x in rest)):
            if not rest:
                self.errorWrite(VENV_HELP.split("\n\n")[0] + f"\nvenv: error: the following arguments are required: ENV_DIR\n")
                self.exit_code = 2
                return
            self.write(VENV_HELP)
            return
        if mod == "sysconfig":
            self.write(f'Platform: "linux-x86_64"\nPython version: "3.11"\nCurrent installation scheme: "posix_local"\n\nPaths: \n'
                       + "".join(f'\t{k} = "{v}"\n' for k, v in SYSCONFIG_PATHS.items()) + "\nVariables: \n"
                       + "".join(f'\t{k} = "{v}"\n' if isinstance(v, str) else f"\t{k} = {v}\n"
                                 for k, v in sorted(SYSCONFIG_VARS.items()) if v is not None))
            return
        return o_rm(self, mod, rest)
    BS.Command_python3.run_module = run_module


_safe(_runmod_patch)


# ================================================================================================= perl
PERL_BASE_REAL = set("""AutoLoader Carp Carp::Heavy Config Cwd DynaLoader Errno Exporter Exporter::Heavy Fcntl
File::Basename File::Glob File::Path File::Spec File::Spec::Unix File::Temp FileHandle Getopt::Long Hash::Util IO IO::File
IO::Handle IO::Pipe IO::Seekable IO::Select IO::Socket IO::Socket::INET IO::Socket::IP IO::Socket::UNIX IPC::Open2
IPC::Open3 List::Util POSIX Scalar::Util SelectSaver Socket Symbol Text::ParseWords Text::Tabs Text::Wrap Tie::Hash
XSLoader attributes base builtin bytes constant feature fields integer lib locale overload overloading parent re strict
utf8 vars warnings warnings::register""".split())


def _perl_base():
    PP.PERL_BASE.clear()
    PP.PERL_BASE.update(PERL_BASE_REAL)


_safe(_perl_base)


def _perl_lexer():
    """`$]` is the version variable, not `$` + `]`."""
    o_run = PL.Lexer.run

    def run(self):
        s = self.s
        if "$]" in s:
            # tokenise `$]` as one var by swapping it for a private name the lexer accepts, then renaming the token
            s2 = re.sub(r"\$\](?!\s*\[)", "$__R15VER__", s)
            if s2 != s:
                self.s = s2
                toks = o_run(self)
                for t in toks:
                    if t.k == "var" and t.v == "$__R15VER__":
                        t.v = "$]"
                    elif t.k in ("dq", "sq", "bt") and isinstance(t.v, str) and "$__R15VER__" in t.v:
                        t.v = t.v.replace("$__R15VER__", "$]")
                    elif t.k in ("match", "subst") and isinstance(t.v, tuple):
                        t.v = tuple(x.replace("$__R15VER__", "$]") if isinstance(x, str) else x for x in t.v)
                return toks
        return o_run(self)
    PL.Lexer.run = run


_safe(_perl_lexer)


def _perl_interp():
    o_interp = PL.Parser.interp

    def interp(self, body, line, regex=False):
        if regex or not any(c in body for c in "$@"):
            return o_interp(self, body, line, regex)
        # split off the specials/slices the old code doesn't know, interpolate the rest with it
        pat = re.compile(r"(?<!\\)(\$[?<>();,./](?![\w{])|\$#\{?\w+\}?|@\w+\[[^\]\[]*\])")
        if not pat.search(body):
            return o_interp(self, body, line, regex)
        parts = []
        pos = 0
        for m in pat.finditer(body):
            # an odd number of backslashes before it = escaped
            j, bs = m.start() - 1, 0
            while j >= 0 and body[j] == "\\":
                bs += 1
                j -= 1
            if bs % 2:
                continue
            if m.start() > pos:
                parts.append(o_interp(self, body[pos:m.start()], line, regex))
            tok = m.group(1)
            if tok.startswith("$#"):
                nm = tok[2:].strip("{}")
                parts.append(("var", "$#" + nm))
            elif tok.startswith("@"):
                nm, ix = tok[1:].split("[", 1)
                try:
                    node = PL.Parser(ix[:-1], self.fname).expr_only()
                    parts.append(("join_if_array", ("aslice", "@" + nm, node)))
                except Exception:
                    parts.append(("str", tok))
            else:
                parts.append(("var", tok))
            pos = m.end()
        if pos < len(body):
            parts.append(o_interp(self, body[pos:], line, regex))
        flat = []
        for p in parts:
            if p[0] == "concat":
                flat.extend(p[1])
            else:
                flat.append(p)
        return ("concat", flat) if len(flat) != 1 else flat[0]
    PL.Parser.interp = interp



_safe(_perl_interp)


# ---------------------------------------------------------------------------------------------- perl: <> / -i
def _perl_argv():
    o_rl = PL.Interp.readline

    def readline(self, name, want):
        if name in ("", "ARGV"):
            fh = self.fhs.get("ARGV")
            if fh is not None and isinstance(fh, PL.FH) and fh.kind == "file":
                return self.fh_read(fh, want)
        return o_rl(self, name, want)
    PL.Interp.readline = readline

    o_launch = PP.Command_perl.launch

    def launch(self, src, fname, opts, argv):
        if self.__dict__.get("_r15_inplace") is None or not (opts["n"] or opts["p"]) or not argv:
            return o_launch(self, src, fname, opts, argv)
        return _perl_inplace(self, o_launch, src, fname, opts, argv)
    PP.Command_perl.launch = launch

    o_run = PP.Command_perl.run

    def run(self):
        # remember -i[ext] (the stock option parser skips it)
        a = list(self.args)
        inplace = None
        while a:
            x = a.pop(0)
            if x == "--" or not x.startswith("-") or x == "-":
                break
            body = x[1:]
            if body.startswith("-"):
                break
            m = re.match(r"^-V:(\w+)$", x)
            if m:
                self.write(_perl_config(m.group(1)))
                return
            i = 0
            stop = False
            while i < len(body):
                c = body[i]
                if c in "eEMmIFx":
                    if c in "eEMmI" and i + 1 == len(body) and a:
                        a.pop(0)
                    stop = True
                    break
                if c == "i":
                    inplace = body[i + 1:]
                    stop = True
                    break
                if c in "l0":
                    mm = re.match(r"[0-7]*|x[0-9a-fA-F]*", body[i + 1:])
                    i += 1 + len(mm.group(0))
                    continue
                i += 1
            if stop:
                continue
        self.__dict__["_r15_inplace"] = inplace
        return o_run(self)
    PP.Command_perl.run = run


def _perl_config(name):
    V = {"version": "5.36.0", "archname": "x86_64-linux-gnu-thread-multi", "osname": "linux", "osvers": "4.19.0",
         "cc": "x86_64-linux-gnu-gcc", "useithreads": "define", "usethreads": "define", "use64bitint": "define",
         "prefix": "/usr", "privlib": "/usr/share/perl/5.36", "archlib": "/usr/lib/x86_64-linux-gnu/perl/5.36",
         "sitelib": "/usr/local/share/perl/5.36.0", "sitearch": "/usr/local/lib/x86_64-linux-gnu/perl/5.36.0",
         "vendorlib": "/usr/share/perl5", "vendorarch": "/usr/lib/x86_64-linux-gnu/perl5/5.36", "ivsize": "8",
         "byteorder": "12345678", "perlpath": "/usr/bin/perl", "myhostname": "localhost", "api_versionstring": "5.36.0",
         "PERL_VERSION": "36", "PERL_REVISION": "5", "PERL_SUBVERSION": "0", "so": "so", "dlext": "so",
         "intsize": "4", "longsize": "8", "ptrsize": "8", "nvsize": "8", "d_fork": "define", "sh": "/bin/sh",
         "startperl": "#!/usr/bin/perl", "libpth": "/usr/local/lib /usr/lib/x86_64-linux-gnu /lib/x86_64-linux-gnu /lib64 /usr/lib"}
    v = V.get(name)
    return f"{name}='{v}';\n" if v is not None else f"{name}='UNKNOWN';\n"


def _perl_inplace(self, o_launch, src, fname, opts, argv):
    """-i: the -n/-p loop reads each file in turn and its STDOUT goes back into that file (read on the worker)."""
    self.__dict__["_r15_files"] = list(argv)
    return o_launch(self, src, fname, dict(opts), [])


def _perl_inplace_job():
    """Hook Interp creation for -i: the -n/-p loop reads the captured files, print goes back into them."""
    o_init = PL.Interp.__init__

    def init(self, host, fname="-e", argv=None):
        o_init(self, host, fname, argv)
        cmd = getattr(host, "cmd", None)
        files = cmd.__dict__.get("_r15_files") if cmd is not None else None
        if files:
            cmd.__dict__["_r15_files"] = None
            self.__dict__["_r15_inplace"] = {"files": list(files), "cur": None, "ext": cmd.__dict__.get("_r15_inplace") or ""}
        self.scal.setdefault("$?", 0)
    PL.Interp.__init__ = init

    o_rl = PL.Interp.readline

    def readline(self, name, want):
        if name not in ("", "ARGV"):
            return o_rl(self, name, want)
        ip = self.__dict__.get("_r15_inplace")
        if ip is None:
            av = self.arr.get("@ARGV")
            if name != "" or not av or self.fhs.get("ARGV") is not None:
                return o_rl(self, name, want)
            # <> over files: one file after the other, $ARGV = current file name, missing files warned when reached
            ip = self.__dict__["_r15_inplace"] = {"files": [self.str(x) for x in av], "cur": None, "ext": "", "edit": False}
            self.arr["@ARGV"] = []
        while True:
            cur = ip["cur"]
            if cur is not None:
                fh = cur["in"]
                r = self.fh_read(fh, want)
                if want:
                    _inplace_finish(self, ip)
                    if r:
                        return r + (readline(self, name, want) or [])
                    continue
                if r is not None:
                    ip["n"] = ip.get("n", 0) + 1
                    return r
                _inplace_finish(self, ip)
                continue
            if not ip["files"]:
                if not ip.get("edit", True):
                    self.__dict__["_r15_inplace"] = None
                return [] if want else None
            f = ip["files"].pop(0)
            try:
                ap, data = self.host.fs_open(f, "r")
            except Exception as e:
                en = getattr(e, "errno", 2)
                ln = ip.get("n", 0)
                at = f", <> line {ln}." if ln else "."
                self.host.out("err", f"Can't open {f}: {PL.ERRSTR.get(en, 'No such file or directory')}{at}\n")
                continue
            out = PL.FH("ARGVOUT", "file", b"", ap, ">")
            ip["cur"] = {"in": PL.FH("ARGV", "file", data), "out": out, "ap": ap, "orig": data}
            self.scal["$ARGV"] = f
            if not ip.get("edit", True):
                continue
            self.fhs["ARGVOUT"] = out
            self.__dict__["_r15_stdout"] = self.fhs["STDOUT"]
            self.fhs["STDOUT"] = out
    PL.Interp.readline = readline

    o_flush = PL.Interp.flush_files

    def flush_files(self):
        ip = self.__dict__.get("_r15_inplace")
        if ip is not None and ip["cur"] is not None:
            _inplace_finish(self, ip)
        return o_flush(self)
    PL.Interp.flush_files = flush_files


def _inplace_finish(self, ip):
    cur = ip["cur"]
    ip["cur"] = None
    if cur is None or not ip.get("edit", True):
        return
    so = self.__dict__.pop("_r15_stdout", None)
    if so is not None:
        self.fhs["STDOUT"] = so
    try:
        if ip["ext"]:
            ext = ip["ext"]
            bak = ext.replace("*", posixpath.basename(cur["ap"])) if "*" in ext else cur["ap"] + ext
            if "/" not in bak:
                bak = posixpath.join(posixpath.dirname(cur["ap"]), bak)
            self.host.write_file(bak, cur["orig"])
        self.host.write_file(cur["ap"], bytes(cur["out"].out))
    except Exception as e:
        self.warn(f"Can't do inplace edit on {cur['ap']}: {PL.ERRSTR.get(getattr(e, 'errno', 13), 'Permission denied')}.\n")


_safe(_perl_argv)
_safe(_perl_inplace_job)


# ---------------------------------------------------------------------------------------------- perl: -M errors
def _perl_use():
    o_use = PL.Interp.do_use

    def do_use(self, st, compile_only=False):
        try:
            return o_use(self, st, compile_only)
        except PL.PerlDie as e:
            line = st[4] if len(st) > 4 else 0
            if line == 0 or (isinstance(line, int) and line < 1):
                e.msg = re.sub(r" at \S+ line \d+\.\n", ".\n", e.msg)
            raise
    PL.Interp.do_use = do_use

    o_launch = PP.Command_perl.launch

    def launch(self, src, fname, opts, argv):
        m = opts.get("M") or []
        if m:
            # -M lines are compiled at "line 0": no "at -e line N." in their errors
            pre = "".join(m)
            opts = dict(opts, M=[])
            src = "#line 0\n" + pre + "\n#line 1\n" + src if False else src
            self.__dict__["_r15_M"] = [x for x in m]
            bad = _perl_missing_M(self, m)
            if bad is not None:
                self.errorWrite(bad)
                self.exit(2)
                return
            src = pre + src
        return o_launch(self, src, fname, opts, argv)
    PP.Command_perl.launch = launch


def _perl_missing_M(self, m):
    h = PP.Host(self, "pl")
    for x in m:
        mm = re.match(r"(?:use|no) ([\w:]+)", x)
        if not mm:
            continue
        mod = mm.group(1)
        if mod in ("strict", "warnings", "utf8", "feature", "lib", "vars", "constant", "integer", "bytes", "overload",
                   "parent", "base", "fields", "locale", "open", "sort", "subs", "re", "builtin"):
            continue
        if mod in PP.PERL_BASE:
            continue
        try:
            ok = h._r_perlmod(mod.replace("::", "/") + ".pm")
        except Exception:
            ok = False
        if not ok:
            path = mod.replace("::", "/") + ".pm"
            return (f"Can't locate {path} in @INC (you may need to install the {mod} module) (@INC contains: {PL.INC}).\n"
                    "BEGIN failed--compilation aborted.\n")
    return None


_safe(_perl_use)


# ---------------------------------------------------------------------------------------------- perl: functions
def _pl_has(it, mod):
    return (mod.replace("::", "/") + ".pm") in it.hsh.get("%INC", {})


def _pl_list(it, a):
    return it.args_of(a)


def _perl_funcs():
    I = PL.Interp
    # directory handles
    def f_opendir(self, a, w):
        items = a[1] if a[0] == "list" else [a]
        if len(items) < 2:
            self.die("Not enough arguments for opendir")
        tgt = items[0]
        path = self.str(self.ev(items[1]))
        h = self.host
        try:
            names = h.listdir(path)
        except Exception as e:
            self.scal["$!"] = getattr(e, "errno", None) or 2
            return 0
        dh = {"names": [".", ".."] + list(names), "pos": 0, "path": path}
        dhs = self.__dict__.setdefault("_r15_dh", {})
        if tgt[0] == "bareword" or tgt[0] == "fh":
            dhs[tgt[1]] = dh
        elif tgt[0] == "my":
            v = tgt[1]
            name = v[1] if v[0] == "var" else None
            self.ev(tgt)
            if name:
                self.lex[-1][name] = ("r15dir", id(dh))
                dhs[id(dh)] = dh
        elif tgt[0] == "var":
            name = tgt[1]
            for sc in reversed(self.lex):
                if name in sc:
                    sc[name] = ("r15dir", id(dh))
                    break
            else:
                self.scal[name] = ("r15dir", id(dh))
            dhs[id(dh)] = dh
        return 1

    def _dh(self, node):
        dhs = self.__dict__.get("_r15_dh", {})
        if node[0] in ("bareword", "fh"):
            return dhs.get(node[1])
        v = self.ev(node)
        if isinstance(v, tuple) and v and v[0] == "r15dir":
            return dhs.get(v[1])
        return None

    def f_readdir(self, a, w):
        items = a[1] if a[0] == "list" else [a]
        dh = _dh(self, items[0]) if items else None
        if dh is None:
            return [] if w else None
        if w:
            r = dh["names"][dh["pos"]:]
            dh["pos"] = len(dh["names"])
            return r
        if dh["pos"] >= len(dh["names"]):
            return None
        dh["pos"] += 1
        return dh["names"][dh["pos"] - 1]

    def f_closedir(self, a, w):
        items = a[1] if a[0] == "list" else [a]
        return 1 if items and _dh(self, items[0]) is not None else ""

    def f_rewinddir(self, a, w):
        items = a[1] if a[0] == "list" else [a]
        dh = _dh(self, items[0]) if items else None
        if dh:
            dh["pos"] = 0
        return 1

    def _stat(self, a, w, follow):
        v = self.args_of(a)
        path = self.str(v[0]) if v else self.str(self.get("$_"))
        h = self.host
        try:
            ap = h._abs_perl(path)
            r = h.r(h._r_stat, ap, follow)
        except Exception:
            r = 2
        if isinstance(r, int):
            self.scal["$!"] = r
            return [] if w else ""
        if not w:
            return 1
        return [r["dev"], r["ino"], r["mode"], r["nlink"], r["uid"], r["gid"], r["rdev"], r["size"],
                r["a"][0], r["m"][0], r["c"][0], 4096, r["blocks"]]

    def f_stat(self, a, w):
        return _stat(self, a, w, True)

    def f_lstat(self, a, w):
        return _stat(self, a, w, False)

    def f_glob(self, a, w):
        v = self.args_of(a)
        pats = self.str(v[0]).split() if v else []
        out = []
        for p in pats:
            for q in _braces(p):
                if any(c in q for c in "*?["):
                    out.extend(_pl_glob(self.host, q))
                else:
                    if q.startswith("~"):
                        q = self.host.home + q[1:]
                    out.append(q)
        if w:
            return out
        return out[0] if out else None

    for nm, fn in (("opendir", f_opendir), ("readdir", f_readdir), ("closedir", f_closedir), ("rewinddir", f_rewinddir),
                   ("stat", f_stat), ("lstat", f_lstat), ("glob", f_glob)):
        setattr(I, "f_" + nm, fn)
        PL.LIST_RETURNING.add(nm) if nm in ("readdir", "stat", "lstat", "glob") else None
        PL.BUILTIN_LISTOPS.add(nm) if nm in ("opendir", "readdir", "closedir", "rewinddir") else None
    PL.NAMED_UNARY.update({"stat", "lstat"}) if hasattr(PL, "NAMED_UNARY") else None

    # List::Util
    def lu(name, fn, block=False):
        def f(self, a, w, _fn=fn, _n=name):
            if not _pl_has(self, "List::Util") and not getattr(self, "_r15_qual", False):
                self.die(f"Undefined subroutine &main::{_n} called")
            return _fn(self, self.args_of(a), w)
        setattr(I, "f_" + name, f)

        def fq(self, a, w, _fn=fn):
            return _fn(self, self.args_of(a), w)
        setattr(I, "f_List__Util__" + name, fq)

    def nums(self, v):
        return [self.num(x) for x in v]
    lu("sum", lambda s, v, w: (sum(nums(s, v)) if v else None))
    lu("sum0", lambda s, v, w: sum(nums(s, v)) if v else 0)
    lu("product", lambda s, v, w: __import__("math").prod(nums(s, v)) if v else 1)
    lu("max", lambda s, v, w: (max(nums(s, v)) if v else None))
    lu("min", lambda s, v, w: (min(nums(s, v)) if v else None))
    lu("maxstr", lambda s, v, w: (max(s.str(x) for x in v) if v else None))
    lu("minstr", lambda s, v, w: (min(s.str(x) for x in v) if v else None))
    lu("shuffle", lambda s, v, w: random.sample(list(v), len(v)))

    def uniq(s, v, w):
        seen, out = set(), []
        for x in v:
            k = s.str(x) if x is not None else None
            if k not in seen:
                seen.add(k)
                out.append(x)
        return out if w else len(out)
    lu("uniq", uniq)
    lu("uniqnum", uniq)
    lu("pairs", lambda s, v, w: [[v[i], v[i + 1] if i + 1 < len(v) else None] for i in range(0, len(v), 2)])
    for nm in ("sum", "sum0", "product", "max", "min", "maxstr", "minstr"):
        PL.LIST_RETURNING.discard(nm)
    for nm in ("shuffle", "uniq", "uniqnum", "pairs"):
        PL.LIST_RETURNING.add(nm)

    # POSIX
    import math

    def px(name, fn, lst=False):
        def f(self, a, w, _fn=fn):
            return _fn(self, self.args_of(a), w)
        setattr(I, "f_POSIX__" + name, f)
        if not hasattr(I, "f_" + name):
            def g(self, a, w, _fn=fn, _n=name):
                if not _pl_has(self, "POSIX"):
                    self.die(f"Undefined subroutine &main::{_n} called")
                return _fn(self, self.args_of(a), w)
            setattr(I, "f_" + name, g)
    px("floor", lambda s, v, w: _pnum(math.floor(s.num(v[0]) if v else 0)))
    px("ceil", lambda s, v, w: _pnum(math.ceil(s.num(v[0]) if v else 0)))
    px("fmod", lambda s, v, w: math.fmod(s.num(v[0]), s.num(v[1])))
    px("pow", lambda s, v, w: _pnum(s.num(v[0]) ** s.num(v[1])))
    px("getpid", lambda s, v, w: s.host.pid)
    px("getppid", lambda s, v, w: s.host.ppid)
    px("getuid", lambda s, v, w: s.host.uid)
    px("geteuid", lambda s, v, w: s.host.uid)
    px("getcwd", lambda s, v, w: s.host.cwd)
    px("isatty", lambda s, v, w: 1 if s.host.has_pty else 0)
    px("setsid", lambda s, v, w: s.host.pid)
    px("_exit", lambda s, v, w: (_ for _ in ()).throw(PL.PerlExit(int(s.num(v[0])) if v else 0)))
    px("INT_MAX", lambda s, v, w: 2147483647)
    px("DBL_MAX", lambda s, v, w: 1.79769313486232e+308)

    def strftime(s, v, w):
        if not v:
            s.die("Usage: POSIX::strftime(fmt, sec, min, hour, mday, mon, year, wday = -1, yday = -1, isdst = -1)")
        fmt = s.str(v[0])
        f = [int(s.num(x)) for x in v[1:7]] + [0] * (6 - len(v[1:7]))
        import datetime
        try:
            d = datetime.datetime(f[5] + 1900, f[4] + 1, max(f[3], 1), f[2], f[1], min(f[0], 59))
            fmt2 = fmt.replace("%Z", time.strftime("%Z", time.localtime())).replace("%z", time.strftime("%z", time.localtime()))
            return d.strftime(fmt2)
        except Exception:
            return fmt
    px("strftime", strftime)
    px("mktime", lambda s, v, w: int(time.mktime((int(s.num(v[5])) + 1900, int(s.num(v[4])) + 1, int(s.num(v[3])),
                                                     int(s.num(v[2])), int(s.num(v[1])), int(s.num(v[0])), 0, 0, -1)))
       if len(v) >= 6 else None)


def _pnum(x):
    return int(x) if isinstance(x, float) and x.is_integer() and abs(x) < 2 ** 53 else x


def _braces(p):
    m = re.search(r"\{([^{}]*)\}", p)
    if not m or "," not in m.group(1):
        return [p]
    out = []
    for alt in m.group(1).split(","):
        out.extend(_braces(p[:m.start()] + alt + p[m.end():]))
    return out


def _pl_glob(h, pat):
    import fnmatch
    if pat.startswith("~"):
        pat = h.home + pat[1:]
    absolute = pat.startswith("/")
    parts = [x for x in pat.split("/") if x]
    cur = ["/" if absolute else ""]
    for comp in parts:
        nxt = []
        for base in cur:
            if not any(c in comp for c in "*?["):
                cand = (base.rstrip("/") + "/" + comp) if base else comp
                try:
                    if h.exists(cand, follow=False):
                        nxt.append(cand)
                except Exception:
                    pass
                continue
            try:
                names = h.listdir(base or ".")
            except Exception:
                continue
            for nm in sorted(names):
                if nm.startswith(".") and not comp.startswith("."):
                    continue
                if fnmatch.fnmatchcase(nm, comp):
                    nxt.append((base.rstrip("/") + "/" + nm) if base else nm)
        cur = nxt
        if len(cur) > 5000:
            break
    return cur


_safe(_perl_funcs)


# ---------------------------------------------------------------------------------------------- perl: block funcs
BLOCK_FUNCS = {"first", "any", "all", "none", "notall", "reduce", "sum", "max", "min"}


def _perl_blocks():
    o_word = PL.Parser.word

    def word(self):
        t = self.t
        if t.k == "word" and t.v in ("first", "any", "all", "none", "notall", "reduce") and \
                self.peek().k == "op" and self.peek().v == "{":
            line = t.line
            self.p += 1
            b = self.block()
            if self.is_op(","):
                self.p += 1
            a = ("list", []) if self.ends_list() else self.list_args()
            return ("mapgrep", "r15_" + t.v, b, a, line)
        return o_word(self)
    PL.Parser.word = word

    o_mg = PL.Interp.mapgrep

    def mapgrep(self, n, want):
        kind = n[1]
        if not (isinstance(kind, str) and kind.startswith("r15_")):
            return o_mg(self, n, want)
        _, kind, blk, a, line = n
        kind = kind[4:]
        if not _pl_has(self, "List::Util"):
            self.line = line or self.line
            self.die(f"Undefined subroutine &main::{kind} called")
        items = self.args_of(a)
        saved = self.get("$_")
        try:
            if kind == "reduce":
                if not items:
                    return None
                acc = items[0]
                for x in items[1:]:
                    self.tick()
                    self.scal["$a"], self.scal["$b"] = acc, x
                    acc = self.exec_block(blk)
                return acc
            for x in items:
                self.tick()
                self.scal["$_"] = x
                r = self.true(self.exec_block(blk))
                if kind == "first" and r:
                    return x
                if kind == "any" and r:
                    return 1
                if kind == "all" and not r:
                    return ""
                if kind == "none" and r:
                    return ""
                if kind == "notall" and not r:
                    return 1
            return {"first": None, "any": "", "all": 1, "none": 1, "notall": ""}[kind]
        finally:
            self.scal["$_"] = saved
    PL.Interp.mapgrep = mapgrep


_safe(_perl_blocks)


# ---------------------------------------------------------------------------------------------- perl: fork / %SIG
def _pst(it):
    d = it.__dict__
    s = d.get("_r15p")
    if s is None:
        s = d["_r15p"] = {"tree": None, "i": -1, "k": 0, "child": None, "pending": [], "done": {}, "pids": {},
                          "forks": 0, "depth": 0}
    return s


def _pl_snapshot(it):
    return {"lex": [dict(x) for x in it.lex], "scal": dict(it.scal), "arr": {k: list(v) for k, v in it.arr.items()},
            "hsh": {k: (dict(v) if isinstance(v, dict) else v) for k, v in it.hsh.items()}}


def _pl_restore(it, snap):
    it.lex = [dict(x) for x in snap["lex"]]
    it.scal = dict(snap["scal"])
    it.arr = {k: list(v) for k, v in snap["arr"].items()}
    it.hsh = {k: (dict(v) if isinstance(v, dict) else v) for k, v in snap["hsh"].items()}


def _pl_main_loop(it, stmts, start):
    S = _pst(it)
    last = None
    for i in range(start, len(stmts)):
        S["i"], S["k"] = i, 0
        last = it.exec_stmt(stmts[i])
        S["child"] = None
    return last


def _pl_run_pending(it):
    S = _pst(it)
    while S["pending"]:
        _pl_run_child(it, S["pending"].pop(0))


def _pl_run_child(it, ch):
    S = _pst(it)
    h = it.host
    saved_state = _pl_snapshot(it)
    saved = (h.pid, h.ppid, S["i"], S["k"], S["child"], S["pending"], S["done"], S["pids"])
    _pl_restore(it, ch["snap"])
    h.pid, h.ppid = ch["pid"], ch["ppid"]
    it.scal["$$"] = ch["pid"]
    S["child"], S["pending"], S["done"], S["pids"] = (ch["i"], ch["k"]), [], {}, dict(ch["pids"])
    S["depth"] += 1
    status = 0
    try:
        try:
            _pl_main_loop(it, S["tree"][1], ch["i"])
        finally:
            _pl_run_pending(it)
            it.flush_files()
    except PL.PerlExit as e:
        status = e.code & 0xFF
    except PL.PerlDie as e:
        h.out("err", e.msg)
        status = (e.code if isinstance(e.code, int) and e.code != 255 else 255) & 0xFF
    except PL.PerlExec as e:
        try:
            import shlex
            status = it.host_run(shlex.join(e.argv), False)[0]
        except Exception:
            status = 127
    except (PL._Next, PL._Last, PL._Ret):
        status = 0
    finally:
        S["depth"] -= 1
        (h.pid, h.ppid, S["i"], S["k"], S["child"], S["pending"], S["done"], S["pids"]) = saved
        _pl_restore(it, saved_state)
    S["done"][ch["pid"]] = status << 8


def _perl_fork():
    o_cc = PL.Interp.check_compile

    def check_compile(self, tree):
        S = _pst(self)
        if S["tree"] is None:
            S["tree"] = tree
        return o_cc(self, tree)
    PL.Interp.check_compile = check_compile

    o_eb = PL.Interp.exec_block

    def exec_block(self, blk, new_scope=True):
        S = self.__dict__.get("_r15p")
        if S is not None and blk is S["tree"] and not new_scope and S["depth"] == 0 and not S.get("running"):
            S["running"] = True
            try:
                try:
                    return _pl_main_loop(self, blk[1], 0)
                except PL.PerlExit:
                    _pl_run_pending_safe(self)
                    raise
                except PL.PerlDie:
                    _pl_run_pending_safe(self)
                    raise
            finally:
                S["running"] = False
                _pl_run_pending_safe(self)
        return o_eb(self, blk, new_scope)
    PL.Interp.exec_block = exec_block

    def f_fork(self, a, w):
        S = _pst(self)
        if S["tree"] is None:
            return self.host.next_pid()
        i, k = S["i"], S["k"]
        S["k"] = k + 1
        cm = S["child"]
        if cm is not None and cm[0] == i:
            if k < cm[1]:
                return S["pids"].get((i, k), self.host.next_pid())
            if k == cm[1]:
                S["child"] = None
                return 0
        if S["forks"] >= MAX_FORKS or S["depth"] > 6:
            self.scal["$!"] = 11
            return None
        S["forks"] += 1
        pid = self.host.next_pid()
        S["pids"][(i, k)] = pid
        S["pending"].append({"pid": pid, "ppid": self.host.pid, "i": i, "k": k, "snap": _pl_snapshot(self),
                             "pids": dict(S["pids"])})
        return pid
    PL.Interp.f_fork = f_fork

    def _wait(self, pid):
        S = _pst(self)
        if pid in (-1, 0):
            if S["pending"]:
                ch = S["pending"].pop(0)
                _pl_run_child(self, ch)
                pid = ch["pid"]
            elif S["done"]:
                pid = next(iter(S["done"]))
            else:
                self.scal["$?"] = -1
                return -1
        else:
            for ch in list(S["pending"]):
                if ch["pid"] == pid:
                    S["pending"].remove(ch)
                    _pl_run_child(self, ch)
                    break
            if pid not in S["done"]:
                self.scal["$?"] = -1
                self.scal["$!"] = 10
                return -1
        self.scal["$?"] = S["done"].pop(pid)
        return pid

    def f_wait(self, a, w):
        return _wait(self, -1)

    def f_waitpid(self, a, w):
        v = self.args_of(a)
        pid = int(self.num(v[0])) if v else -1
        return _wait(self, pid)
    PL.Interp.f_wait = f_wait
    PL.Interp.f_waitpid = f_waitpid

    o_kill = PL.Interp.f_kill

    def f_kill(self, a, w):
        v = self.args_of(a)
        if len(v) >= 2:
            sig = v[0]
            sname = self.str(sig).upper().lstrip("-")
            if sname.startswith("SIG"):
                sname = sname[3:]
            num = _SIGNUM.get(sname)
            if num is None:
                try:
                    num = int(self.num(sig))
                except Exception:
                    num = None
            pids = [int(self.num(p)) for p in v[1:]]
            if num and any(p == self.host.pid for p in pids):
                n = 0
                for p in pids:
                    if p == self.host.pid:
                        _pl_self_signal(self, num)
                        n += 1
                    else:
                        try:
                            self.host.kill(p, 0)
                            n += 1
                        except Exception as e:
                            self.scal["$!"] = getattr(e, "errno", None) or 1
                return n
        return o_kill(self, a, w)
    PL.Interp.f_kill = f_kill


def _pl_run_pending_safe(it):
    try:
        if not it.host.dead:
            _pl_run_pending(it)
    except Exception:
        pass


_SIGNUM = {"HUP": 1, "INT": 2, "QUIT": 3, "ILL": 4, "TRAP": 5, "ABRT": 6, "BUS": 7, "FPE": 8, "KILL": 9, "USR1": 10,
           "SEGV": 11, "USR2": 12, "PIPE": 13, "ALRM": 14, "TERM": 15, "STKFLT": 16, "CHLD": 17, "CONT": 18,
           "STOP": 19, "TSTP": 20, "TTIN": 21, "TTOU": 22, "URG": 23, "XCPU": 24, "XFSZ": 25, "VTALRM": 26,
           "PROF": 27, "WINCH": 28, "IO": 29, "PWR": 30, "SYS": 31, "ZERO": 0}
_SIGNAME = {v: k for k, v in _SIGNUM.items()}


def _pl_self_signal(it, num):
    name = _SIGNAME.get(num, str(num))
    hd = it.hsh.get("%SIG", {}).get(name)
    if hd is None:
        hd = it.hsh.get("%SIG", {}).get("SIG" + name)
    if isinstance(hd, tuple) and hd and hd[0] == "code":
        it.call_code(hd, [name], False)
        return
    if isinstance(hd, str) and hd and hd not in ("DEFAULT",):
        if hd == "IGNORE":
            return
        if hd in it.subs:
            it.call_code(it.subs[hd], [name], False)
            return
    if num in (17, 18, 23, 28, 19, 20, 0):
        return
    _death_note(it.host, num)
    raise PL.PerlExit(128 + num)


_safe(_perl_fork)
