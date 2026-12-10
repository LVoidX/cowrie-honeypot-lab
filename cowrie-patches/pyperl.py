# lab realism patch 2026-12-10 (round 8): python3 / perl backed by the SAFE evaluators pyeval.py and perleval.py.
# Attacker code is parsed and interpreted by those modules (never by a real interpreter, never by host eval/exec)
# in a worker thread; every side effect is marshalled back onto the reactor through `Host` and touches only the
# honeypot's fake filesystem / shell. Bare `python` (Debian 12 has no python-is-python3) is removed.
from __future__ import annotations

import ast
import codeop
import hashlib
import posixpath
import queue
import random
import re
import stat as _stat
import threading
import time
import traceback
import warnings

from twisted.internet import defer, reactor

from cowrie.commands import pyeval as PE
from cowrie.commands import perleval as PL
from cowrie.commands.binstubs import B, Command_python3, PY_NOT_INSTALLED
from cowrie.shell import fs as F

commands: dict = {}

PE.MAX_STEPS = 200_000_000  # round 10: loops are fast now; PE.MAX_CPU (20 s of worker CPU) is the real bound,
# past it a pure-python loop "hangs" (waits for ^C) instead of burning CPU
MAX_WORKERS = 24
OUT_CAP = 2 << 20
_workers = threading.BoundedSemaphore(MAX_WORKERS)

PERL_BASE = set("""AnyDBM_File AutoLoader B Benchmark Carp Carp::Heavy Class::Struct Config Cwd DB DirHandle Dumpvalue
Errno Exporter Exporter::Heavy Fcntl File::Basename File::Compare File::Copy File::Find File::Glob File::Path File::Spec
File::Spec::Unix File::Temp File::stat FileHandle Getopt::Long Getopt::Std Hash::Util I18N::Langinfo IO IO::File
IO::Handle IO::Pipe IO::Poll IO::Seekable IO::Select IO::Socket IO::Socket::INET IO::Socket::UNIX IPC::Open2 IPC::Open3
List::Util Scalar::Util POSIX SelectSaver SelectSaver Socket Symbol Sys::Hostname Text::ParseWords Text::Tabs Text::Wrap
Tie::Hash Time::Local XSLoader attributes base bytes constant feature fields integer lib locale overload overloading
parent re sort strict utf8 vars warnings warnings::register DynaLoader Data::Dumper Digest::MD5 MIME::Base64 Storable
Time::HiRes Term::ANSIColor Unicode::Normalize""".split())



def _hh_rdev(path, node):
    """round 11: st_rdev of a device node (makedev of the same numbers ls -l / stat %t:%T show), else 0."""
    try:
        from cowrie.commands.devices import rdev_num
        return rdev_num(path, node)
    except Exception:
        return 0

class HostOSError(Exception):
    def __init__(self, errno, path=None):
        super().__init__(errno)
        self.errno, self.path = errno, path


# =============================================================================================== host bridge
class Host:
    """What the evaluators may do to the world. Methods run on the worker thread; anything that touches cowrie
    state is executed on the reactor via self.r()."""

    def __init__(self, cmd, lang):
        self.cmd = cmd
        self.lang = lang
        self.interrupted = False
        self.dead = False
        self.wake = threading.Event()
        self.lines = queue.Queue()
        self.waiting_input = False
        self.out_bytes = 0
        self.open_files = []
        # snapshot of the process state (taken on the reactor)
        self.has_pty = cmd.has_pty
        self.stdin_piped = cmd.input_data is not None
        self.piped = None
        if cmd.input_data is not None:
            self.piped = bytes(cmd.input_data).decode("utf-8", "surrogateescape").splitlines()
        self.is_root = cmd.is_root
        self.pid = cmd.pid
        self.ppid = getattr(cmd, "ppid", None) or max(cmd.pid - 1, 2)
        self.uid = cmd.uid
        self.gid = int(cmd.user.get("gid", self.uid))
        self.username = cmd.username
        try:
            self.login = cmd.login_name()
        except Exception:
            self.login = self.username
        self.cwd = cmd.cwd
        self.home = cmd.environ.get("HOME") or cmd.user.get("home") or ("/root" if self.is_root else f"/home/{self.username}")
        self.hostname = cmd.protocol.hostname
        self.kernel = cmd.kernel()
        try:
            self.boot = cmd.boot
        except Exception:
            self.boot = time.time() - 86400
        self._env = dict(cmd.environ)
        try:  # round 10b: the shell's limits (= ulimit / prlimit / /proc/self/limits), in ulimit units
            from cowrie.commands import r8cmds as _R8
            _l = _R8.session_limits(cmd)
            self.limits = {"S": dict(_l["S"]), "H": dict(_l["H"])}
        except Exception:
            self.limits = None
        self._pidc = 0
        self._mods = {}
        self.mkerr = (lambda e, p=None: PE.oserr(e, p)) if lang == "py" else (lambda e, p=None: HostOSError(e, p))

    # ---- thread plumbing
    def r(self, fn, *a, interruptible=False, **k):
        """Run fn on the reactor and wait for its result (Deferreds are awaited)."""
        box = {}
        ev = threading.Event()

        def run():
            d = defer.maybeDeferred(fn, *a, **k)

            def ok(v):
                box["v"] = v
                ev.set()

            def bad(f):
                box["e"] = f.value
                ev.set()
            d.addCallbacks(ok, bad)
        t0 = time.time()
        reactor.callFromThread(run)
        try:
            while not ev.wait(0.25):
                if self.dead:
                    raise self.abort()
                if interruptible and self.interrupted:
                    self.interrupted = False
                    raise PE.Interrupt()
        finally:  # round 11: waiting (stdin, subprocesses, sockets) is real time on the script's clocks; a quick fs hop is not
            self.hh_waited += max(0.0, time.time() - t0 - 0.002)
        if "e" in box:
            raise box["e"]
        return box.get("v")

    def abort(self):
        return PE.Abort() if self.lang == "py" else PL.Abort()

    hh_waited = 0.0

    def sleep(self, s):
        end = time.time() + max(float(s), 0.0)
        t0 = time.time()
        try:
            self._sleep_until(end)
        finally:
            self.hh_waited += time.time() - t0

    def _sleep_until(self, end):
        while True:
            if self.dead:
                raise self.abort()
            if self.interrupted:
                self.interrupted = False
                raise PE.Interrupt()
            left = end - time.time()
            if left <= 0:
                return
            self.wake.wait(min(left, 0.5))
            self.wake.clear()

    def out(self, kind, s):
        b = s if isinstance(s, (bytes, bytearray)) else str(s).encode("utf-8", "surrogateescape")
        if not b:
            return
        if self.out_bytes > OUT_CAP:
            self.sleep(10 ** 8)  # a flood: behave like a slow terminal until ^C
        self.out_bytes += len(b)
        cmd = self.cmd
        if kind == "out":
            reactor.callFromThread(cmd.writeBytes, bytes(b))
        else:
            reactor.callFromThread(cmd.errorWrite, bytes(b).decode("utf-8", "replace"))

    def read_line(self, echo=True):
        if self.piped is not None:
            return self.piped.pop(0) if self.piped else None
        if not self.has_pty:
            return None
        self.waiting_input = True
        try:
            while True:
                if self.dead:
                    raise self.abort()
                if self.interrupted:
                    self.interrupted = False
                    raise PE.Interrupt()
                try:
                    v = self.lines.get(timeout=0.25)
                except queue.Empty:
                    continue
                return v  # None = ^D
        finally:
            self.waiting_input = False

    # ---- identity / env
    def environ(self):
        return dict(self._env)

    def next_pid(self):
        self._pidc += 1
        return self.pid + self._pidc * 2 + 1

    def groups(self):
        return self.r(self._r_groups)

    def _r_groups(self):
        out = [self.gid]
        for f in self.cmd.group_rows():
            if self.username in f[3].split(",") and int(f[2]) not in out:
                out.append(int(f[2]))
        return out

    def passwd(self):
        return self.r(self.cmd.passwd_rows)

    def group(self):
        return self.r(self.cmd.group_rows)

    def os_release(self):
        txt = self.r(self.cmd.text, "/etc/os-release")
        d = {}
        for ln in txt.splitlines():
            if "=" in ln:
                k, v = ln.split("=", 1)
                d[k] = v.strip('"')
        return d

    def mac_int(self):
        return int(self.cmd.mac().replace(":", ""), 16)

    def loadavg(self):
        txt = self.r(self.cmd.text, "/proc/loadavg")
        try:
            return tuple(float(x) for x in txt.split()[:3])
        except Exception:
            return (0.08, 0.03, 0.01)

    def term_size(self):
        try:
            rows, cols = self.cmd.protocol.user.windowSize[:2]
            return (int(cols) or 80, int(rows) or 24)
        except Exception:
            return (80, 24)

    def disk_usage(self, p):
        """shutil.disk_usage: the same statfs as df / stat -f (dfmount)."""
        v = self.statvfs(p)
        return {"total": v["blocks"] * v["bsize"], "used": (v["blocks"] - v["bfree"]) * v["bsize"],
                "free": v["bavail"] * v["bsize"]}

    def statvfs(self, p):
        ap = self._abs(p)
        r = self.r(self._r_statvfs, ap)
        if isinstance(r, int):
            raise self.mkerr(r, p)
        return r

    def _r_statvfs(self, ap):
        e = self._r_reach(ap)
        if e:
            return e
        try:
            if self.cmd.protocol.fs.getfile(ap, follow_symlinks=True) is None:
                return 2
        except Exception:
            return 2
        from cowrie.commands.dfmount import statfs
        u = self.cmd.user if isinstance(getattr(self.cmd, "user", None), dict) else {}
        return statfs(ap, u, self.cmd.host)

    def tty(self):
        try:
            from cowrie.shell import procdyn as _pd
            return _pd.tty_path(self.cmd.protocol) or "/dev/pts/0"
        except Exception:
            return "/dev/pts/0"

    # ---- processes
    def which(self, c):
        return self.r(self._r_which, c)

    def _r_which(self, c):
        fs = self.cmd.fs
        if "/" in c:
            p = fs.resolve_path(c, self.cwd)
            return c if fs.exists(p) and not fs.isdir(p) else None
        for d in self._env.get("PATH", "/usr/local/bin:/usr/bin:/bin").split(":"):
            if d and fs.exists(f"{d}/{c}") and not fs.isdir(f"{d}/{c}"):
                return f"{d}/{c}"
        cls = self.cmd.protocol.getCommand(c, self._env.get("PATH", "/usr/bin:/bin").split(":"), self.cwd)
        return f"/usr/bin/{c}" if cls is not None else None

    def run_shell(self, line, capture):
        return self.r(self._r_run_shell, line, capture, interruptible=True)

    def _r_run_shell(self, line, capture):
        cmd = self.cmd
        sh = cmd.shell
        try:
            st = sh._resolve_eof(sh.bashparser.parse(line), line, 1)
            fds, buf = sh._capture_fds()
            d = sh.run_child(st, fds=fds, capture_buf=buf)
        except Exception:
            cmd._log.error("pyperl run_shell: {e}", e=traceback.format_exc())
            return (127, b"")

        def done(child):
            data = bytes(buf)
            if not capture and data:
                cmd.writeBytes(data)
            return (int(getattr(child, "last_exit_code", 0) or 0) & 0xFF, data)
        return d.addCallback(done)

    def kill(self, pid, sig):
        return self.r(self._r_kill, int(pid), int(sig))

    def _r_kill(self, pid, sig):
        if pid == self.pid:
            return None
        try:
            from cowrie.commands.fmtcmds import _build_procs
            procs, _ = _build_procs(self.cmd, self.lang)
        except Exception:
            procs = []
        table = {int(p["pid"]): p for p in procs}
        p = table.get(abs(pid))
        if p is None:
            raise self.mkerr(3) if self.lang != "py" else PE.oserr(3, cls="ProcessLookupError")
        if not self.is_root and int(p.get("uid", 0)) != self.uid:
            raise self.mkerr(1)
        return None

    def priv_op(self, name, *a):
        if not self.is_root:
            raise self.mkerr(1)
        return None

    # ---- names / network
    def resolve(self, name):
        name = str(name).strip()
        if not name:
            return None
        try:
            import ipaddress
            return str(ipaddress.ip_address(name))
        except ValueError:
            pass
        if re.fullmatch(r"\d+", name):
            try:
                import ipaddress
                return str(ipaddress.ip_address(int(name)))
            except ValueError:
                return None
        try:
            from cowrie.commands.netfw import _local_ip
            loc = _local_ip(name)
        except Exception:
            loc = "127.0.0.1" if name in ("localhost", self.hostname) else None
        if loc:
            return loc
        if not re.fullmatch(r"(?=.{1,253}$)([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\.?", name):
            return None
        try:
            return self.r(lambda: reactor.resolve(name, timeout=(2, 3)), interruptible=True)
        except PE.Interrupt:
            raise
        except BaseException as e:
            if isinstance(e, (PE.Abort, PL.Abort)):
                raise
            return None

    def is_local(self, ip):
        return ip.startswith("127.") or ip in ("0.0.0.0", "::1", "::", self._own_ip())

    def _own_ip(self):
        try:
            return self.cmd.ipaddr()
        except Exception:
            return "10.0.3.15"

    # ---- modules
    def module_exists(self, name):
        top = name.split(".")[0]
        if top in self._mods:
            return self._mods[top]
        if top in PY_NOT_INSTALLED:
            ok = False
        elif top in PE.BUILTIN_MODULES or top in PE.FROZEN or top in ("os", "sys", "builtins"):
            ok = True
        else:
            ok = self.r(self._r_pymod, top) is not None
        self._mods[top] = ok
        return ok

    def _r_pymod(self, top):
        fs = self.cmd.protocol.fs
        for p in (f"/usr/lib/python3.11/{top}.py", f"/usr/lib/python3.11/{top}/__init__.py", f"/usr/lib/python3.11/{top}",
                  f"/usr/lib/python3.11/lib-dynload/{top}.cpython-311-x86_64-linux-gnu.so",
                  f"/usr/lib/python3/dist-packages/{top}.py", f"/usr/lib/python3/dist-packages/{top}/__init__.py",
                  f"/usr/lib/python3/dist-packages/{top}"):
            if fs.exists(p):
                return p
        return None

    def module_origin(self, name):
        top = name.split(".")[0]
        if top in PE.BUILTIN_MODULES or top in PE.FROZEN:
            return None
        p = self.r(self._r_pymod, top)
        if p and fs_isdir_guess(p):
            return p + "/__init__.py"
        return p

    def perl_module_exists(self, mod):
        if mod in PERL_BASE:
            return True
        rel = mod.replace("::", "/") + ".pm"
        return self.r(self._r_perlmod, rel)

    def _r_perlmod(self, rel):
        fs = self.cmd.protocol.fs
        for d in PL.INC.split():
            if fs.exists(f"{d}/{rel}"):
                return True
        return False

    # ---- filesystem (python side: errors are PyExc via mkerr)
    def _abs(self, p):
        if isinstance(p, bytes):
            p = p.decode("utf-8", "surrogateescape")
        if not isinstance(p, str):
            raise PE.mkexc("TypeError", f"expected str, bytes or os.PathLike object, not {PE.tname(p)}")
        if p == "":
            raise self.mkerr(2, p)
        return self.cmd.protocol.fs.resolve_path(p, self.cwd)

    def _r_reach(self, ap):
        """errno for reaching ap (0 = ok)."""
        rfs = self.cmd.protocol.fs
        afs = self.cmd.fs
        if hasattr(afs, "perm") and not afs.perm(ap, ""):
            return 13
        if not rfs.exists(ap) and not rfs.lexists(ap):
            par = posixpath.dirname(ap)
            if par != ap and rfs.exists(par) and not rfs.isdir(par):
                return 20
            return 2
        return 0

    def _perm(self, ap, want):
        afs = self.cmd.fs
        return self.is_root or not hasattr(afs, "perm") or afs.perm(ap, want)

    def exists(self, p, follow=True):
        return self.r(self._r_exists, self._abs(p), follow)

    def _r_exists(self, ap, follow):
        if self._r_reach(ap):
            return False
        rfs = self.cmd.protocol.fs
        return rfs.exists(ap) if follow else rfs.lexists(ap)

    def isfile(self, p):
        ap = self._abs(p)
        return self.r(lambda: not self._r_reach(ap) and self.cmd.protocol.fs.isfile(ap))

    def isdir(self, p):
        ap = self._abs(p)
        return self.r(lambda: not self._r_reach(ap) and self.cmd.protocol.fs.isdir(ap))

    def islink(self, p):
        ap = self._abs(p)
        return self.r(lambda: not self._r_reach(ap) and self.cmd.protocol.fs.islink(ap))

    def stat(self, p, follow=True):
        if isinstance(p, int):
            t = time.time()
            ts = (int(t), int((t % 1) * 1e9))
            return self._mkstat({"mode": 0o20620, "ino": 3, "nlink": 1, "uid": self.uid, "gid": 5, "size": 0,
                                 "dev": 0x18, "rdev": 0x8800, "blocks": 0, "a": ts, "m": ts, "c": ts})
        ap = self._abs(p)
        r = self.r(self._r_stat, ap, follow)
        if isinstance(r, int):
            raise self.mkerr(r, p)
        return self._mkstat(r)

    def _r_stat(self, ap, follow):
        e = self._r_reach(ap)
        if e:
            return e
        try:
            n = self.cmd.protocol.fs.getfile(ap, follow_symlinks=follow)
        except Exception:
            n = None
        if n is None:
            return 2
        mode = n[F.A_MODE]
        if not _stat.S_IFMT(mode):
            mode |= {F.T_DIR: _stat.S_IFDIR, F.T_LINK: _stat.S_IFLNK}.get(n[F.A_TYPE], _stat.S_IFREG)
        rfs = self.cmd.protocol.fs
        try:  # round 9: the same inode / device / links / size / times as ls, stat and find
            from cowrie.commands import fsview
            cp = fsview.canon(rfs, ap, follow)
            ma, mi = fsview.dev(cp, getattr(self.cmd, "user", None) if isinstance(getattr(self.cmd, "user", None), dict) else {})
            T = fsview.times(rfs, cp, n)
            return {"mode": mode, "ino": fsview.ino(rfs, ap, follow), "nlink": fsview.nlink(n), "uid": n[F.A_UID],
                    "gid": n[F.A_GID], "size": fsview.size(n), "dev": ((ma & 0xfff) << 8) | (mi & 0xff),
                    "rdev": _hh_rdev(cp, n), "blocks": fsview.blocks(n), "a": T["a"], "m": T["m"], "c": T["c"]}
        except Exception:
            t = float(n[F.A_CTIME] or time.time())
            ts = (int(t), 0)
            return {"mode": mode, "ino": int(hashlib.md5(ap.encode()).hexdigest()[:6], 16) + 1000,
                    "nlink": 2 if n[F.A_TYPE] == F.T_DIR else 1, "uid": n[F.A_UID], "gid": n[F.A_GID],
                    "size": n[F.A_SIZE] or 0, "dev": 0x801, "rdev": 0, "blocks": -(-(n[F.A_SIZE] or 0) // 4096) * 8,
                    "a": ts, "m": ts, "c": ts}

    # (round 11: st_rdev = makedev(major, minor) of a device node, from devices.rdev, like ls/stat)

    def _mkstat(self, d):
        """A CPython 3.11 os.stat_result: 10 tuple items (int times), float/ns times + blocks as attributes."""
        f = ("st_mode", "st_ino", "st_dev", "st_nlink", "st_uid", "st_gid", "st_size", "st_atime", "st_mtime", "st_ctime")
        a, m, c = d["a"], d["m"], d["c"]
        extra = {"st_atime": a[0] + a[1] / 1e9, "st_mtime": m[0] + m[1] / 1e9, "st_ctime": c[0] + c[1] / 1e9,
                 "st_atime_ns": a[0] * 10 ** 9 + a[1], "st_mtime_ns": m[0] * 10 ** 9 + m[1],
                 "st_ctime_ns": c[0] * 10 ** 9 + c[1], "st_blocks": d["blocks"], "st_blksize": 4096,
                 "st_rdev": d["rdev"]}
        return PE.StructSeq("os.stat_result", f, (d["mode"], d["ino"], d["dev"], d["nlink"], d["uid"], d["gid"],
                                                  d["size"], a[0], m[0], c[0]), extra)

    def access(self, p, m):
        ap = self._abs(p)

        def go():
            if self._r_reach(ap):
                return False
            if m == 0:
                return True
            for bit, w in ((4, "r"), (2, "w"), (1, "x")):
                if m & bit and not self._perm(ap, w):
                    return False
                if bit == 1 and m & 1 and self.is_root:
                    n = self.cmd.protocol.fs.getfile(ap)
                    if n is not None and n[F.A_TYPE] != F.T_DIR and not n[F.A_MODE] & 0o111:
                        return False
            return True
        return self.r(go)

    def listdir(self, p="."):
        ap = self._abs(p)
        r = self.r(self._r_listdir, ap)
        if isinstance(r, int):
            raise self.mkerr(r, p)
        return r

    def _r_listdir(self, ap):
        e = self._r_reach(ap)
        if e:
            return e
        rfs = self.cmd.protocol.fs
        if not rfs.isdir(ap):
            return 20
        if not self._perm(ap, "r"):
            return 13
        try:
            return [x for x in rfs.listdir(ap) if x not in (".", "..")]
        except Exception:
            return 13

    def listdir_typed(self, p="."):
        """listdir + per-entry (is_dir, is_link) in one reactor hop (os.walk/scandir on big trees)."""
        ap = self._abs(p)
        r = self.r(self._r_listdir_typed, ap)
        if isinstance(r, int):
            raise self.mkerr(r, p)
        return r

    def _r_listdir_typed(self, ap):
        if getattr(self.cmd.protocol, "fs", None) is None:  # session went away mid-walk
            return 5
        names = self._r_listdir(ap)
        if isinstance(names, int):
            return names
        rfs = self.cmd.protocol.fs
        out = []
        for nm in names:
            full = posixpath.join(ap, nm)
            try:
                out.append((nm, bool(rfs.isdir(full)), bool(rfs.islink(full))))
            except Exception:
                out.append((nm, False, False))
        return out

    def walk(self, top):
        out = []
        todo = [top]
        while todo and len(out) < 2000:
            d = todo.pop(0)
            try:
                names = self.listdir(d)
            except PE.PyExc:
                continue
            dirs, files = [], []
            for nm in names:
                (dirs if self.isdir(posixpath.join(d, nm)) and not self.islink(posixpath.join(d, nm)) else files).append(nm)
            out.append((d, dirs, files))
            todo[0:0] = [posixpath.join(d, x) for x in dirs]
        return out

    def glob(self, pat):
        import fnmatch
        if not pat:
            return []
        absolute = pat.startswith("/")
        parts = [x for x in pat.split("/") if x]
        cur = ["/" if absolute else ""]
        for i, comp in enumerate(parts):
            nxt = []
            for base in cur:
                if not any(c in comp for c in "*?["):
                    cand = (base.rstrip("/") + "/" + comp) if base else comp
                    if self.exists(cand, follow=False):
                        nxt.append(cand)
                    continue
                try:
                    names = self.listdir(base or ".")
                except PE.PyExc:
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

    def realpath(self, p):
        return self.r(lambda: self.cmd.real(p if p.startswith("/") else posixpath.join(self.cwd, p), "m") or p)

    def readlink(self, p):
        ap = self._abs(p)

        def go():
            e = self._r_reach(ap)
            if e:
                return e
            n = self.cmd.protocol.fs.getfile(ap, follow_symlinks=False)
            if n is None or n[F.A_TYPE] != F.T_LINK:
                return 22
            return n[F.A_TARGET] or ""
        r = self.r(go)
        if isinstance(r, int):
            raise self.mkerr(r, p)
        return r

    def chdir(self, p):
        ap = self._abs(p)

        def go():
            e = self._r_reach(ap)
            if e:
                return e
            if not self.cmd.protocol.fs.isdir(ap):
                return 20
            if not self._perm(ap, "x"):
                return 13
            return 0
        e = self.r(go)
        if e:
            raise self.mkerr(e, p)
        self.cwd = ap

    def _mutate(self, fn, p, *a):
        r = self.r(fn, *a)
        if isinstance(r, int) and r:
            raise self.mkerr(r, p)
        return None

    def remove(self, p):
        return self._mutate(self._r_remove, p, self._abs(p))

    def _r_remove(self, ap):
        e = self._r_reach(ap)
        if e:
            return e
        rfs = self.cmd.protocol.fs
        if rfs.isdir(ap) and not rfs.islink(ap):
            return 21 if self.lang == "py" else 21
        if not self._perm(ap, "d"):
            return 13
        try:
            rfs.remove(ap)
        except Exception:
            return 1
        return 0

    def rmdir(self, p):
        return self._mutate(self._r_rmdir, p, self._abs(p))

    def _r_rmdir(self, ap):
        e = self._r_reach(ap)
        if e:
            return e
        rfs = self.cmd.protocol.fs
        if not rfs.isdir(ap):
            return 20
        if [x for x in rfs.listdir(ap) if x not in (".", "..")]:
            return 39
        if not self._perm(ap, "d"):
            return 13
        try:
            rfs.rmdir(ap)
        except Exception:
            return 1
        return 0

    def mkdir(self, p):
        return self._mutate(self._r_mkdir, p, self._abs(p))

    def _r_mkdir(self, ap):
        rfs = self.cmd.protocol.fs
        if rfs.exists(ap) or rfs.lexists(ap):
            return 17
        par = posixpath.dirname(ap)
        e = self._r_reach(par)
        if e:
            return e
        if not rfs.isdir(par):
            return 20
        if not self._perm(ap, "c"):
            return 13
        rfs.mkdir(ap, self.uid, self.gid, 4096, _stat.S_IFDIR | 0o755)
        return 0

    def makedirs(self, p, exist_ok=False):
        ap = self._abs(p)
        parts = [x for x in ap.split("/") if x]
        for i in range(1, len(parts) + 1):
            sub = "/" + "/".join(parts[:i])
            if self.isdir(sub):
                if i == len(parts) and not exist_ok:
                    raise self.mkerr(17, p)
                continue
            self.mkdir(sub if i < len(parts) else p)

    def rename(self, a, b):
        aa, bb = self._abs(a), self._abs(b)

        def go():
            e = self._r_reach(aa)
            if e:
                return e
            if not self._perm(aa, "d"):
                return 13
            par = posixpath.dirname(bb)
            e = self._r_reach(par)
            if e:
                return e
            if not self._perm(bb, "c"):
                return 13
            rfs = self.cmd.protocol.fs
            if rfs.exists(bb) and not rfs.isdir(bb):
                rfs.remove(bb)
            rfs.rename(aa, bb)
            return 0
        return self._mutate(go, a)

    def chmod(self, p, m):
        ap = self._abs(p)

        def go():
            e = self._r_reach(ap)
            if e:
                return e
            rfs = self.cmd.protocol.fs
            n = rfs.getfile(ap)
            if n is None:
                return 2
            if not self.is_root and n[F.A_UID] != self.uid:
                return 1
            if hasattr(rfs, "_ensure_private_fs"):
                rfs._ensure_private_fs()
                n = rfs.getfile(ap)
            n[F.A_MODE] = (n[F.A_MODE] & ~0o7777) | (int(m) & 0o7777)
            return 0
        return self._mutate(go, p)

    def copy(self, a, b):
        data = self.read_file(a)
        if self.isdir(b):
            b = posixpath.join(b, posixpath.basename(a))
        self.write_file(self._abs(b), data, create_check=b)
        return b

    def rmtree(self, p):
        for d, dirs, files in reversed(self.walk(p)):
            for f in files:
                self.remove(posixpath.join(d, f))
            self.rmdir(d)

    def read_file(self, p):
        ap = self._abs(p)
        r = self.r(self._r_read, ap)
        if isinstance(r, int):
            raise self.mkerr(r, p)
        return r

    def _r_read(self, ap):
        e = self._r_reach(ap)
        if e:
            return e
        rfs = self.cmd.protocol.fs
        if rfs.isdir(ap):
            return 21
        if not self._perm(ap, "r"):
            return 13
        try:
            return bytes(rfs.file_contents(ap) or b"")
        except Exception:
            return 2

    def _r_open_w(self, ap, mode):
        """errno to open ap for writing, or (0, existing data)."""
        rfs = self.cmd.protocol.fs
        if ap in ("/dev/null", "/dev/full", "/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/zero"):
            return (0, b"")
        if rfs.exists(ap):
            if rfs.isdir(ap):
                return 21
            if "x" in mode:
                return 17
            e = self._r_reach(ap)
            if e:
                return e
            if not self._perm(ap, "w"):
                return 13
            old = b""
            if "a" in mode or "+" in mode and "w" not in mode:
                try:
                    old = bytes(rfs.file_contents(ap) or b"")
                except Exception:
                    old = b""
            return (0, old)
        par = posixpath.dirname(ap)
        e = self._r_reach(par)
        if e:
            return e
        if not rfs.isdir(par):
            return 20
        if not self._perm(ap, "c"):
            return 13
        if "r" in mode and "+" in mode:
            return 2
        return (0, None)

    def open(self, it, path, mode):
        ap = self._abs(path)
        if not any(c in mode for c in "wax+"):
            data = self.read_file(path)
            f = PE.PyFile(it, path, mode, data, None)
        else:
            r = self.r(self._r_open_w, ap, mode)
            if isinstance(r, int):
                raise self.mkerr(r, path)
            old = r[1]
            if old is None or "w" in mode:
                self.write_file(ap, b"" if "w" in mode or old is None else old)
            f = PE.PyFile(it, path, mode, old or b"", ap)
            if "a" not in mode:
                f.pos = 0
        self.open_files.append(f)
        return f

    def write_file(self, ap, data, create_check=None):
        if ap == "/dev/full":
            raise self.mkerr(28)
        if ap in ("/dev/stdout", "/dev/tty"):
            self.out("out", bytes(data))
            return
        if ap == "/dev/stderr":
            self.out("err", bytes(data))
            return
        if ap in ("/dev/null", "/dev/zero"):
            return
        if create_check is not None:
            r = self.r(self._r_open_w, ap, "w")
            if isinstance(r, int):
                raise self.mkerr(r, create_check)
        r = self.r(self._r_write, ap, bytes(data))
        if r:
            raise self.mkerr(r)

    def _r_write(self, ap, data):
        rfs = self.cmd.protocol.fs
        now = time.time()
        n = rfs.getfile(ap) if rfs.exists(ap) else None
        if n is not None and n[F.A_TYPE] != F.T_DIR:
            if hasattr(rfs, "_ensure_private_fs"):
                rfs._ensure_private_fs()
                n = rfs.getfile(ap)
            n[F.A_CONTENTS] = data
            n[F.A_SIZE] = len(data)
            n[F.A_CTIME] = now
            try:
                n[F.A_REALFILE] = None
            except Exception:
                pass
            try:
                rfs.update_size(ap, len(data))
            except Exception:
                pass
            return 0
        if not self.cmd.put_file(ap, data, 0o100644):
            return 13
        return 0

    def close_all(self):
        for f in self.open_files:
            try:
                f.close()
            except Exception:
                pass
        self.open_files = []

    # ---- perl-side helpers
    def fs_open(self, path, mode):
        ap = self._abs_perl(path)
        if mode == "r":
            r = self.r(self._r_read, ap)
            if isinstance(r, int):
                raise HostOSError(r, path)
            return ap, r
        r = self.r(self._r_open_w, ap, "a" if mode == "a" else ("r+" if mode == "r+" else "w"))
        if isinstance(r, int):
            raise HostOSError(r, path)
        old = r[1] or b""
        if mode == "w" or r[1] is None:
            self.write_file(ap, b"" if mode == "w" else old)
        return ap, (b"" if mode == "w" else old)

    def _abs_perl(self, p):
        if not p:
            raise HostOSError(2, p)
        return self.cmd.protocol.fs.resolve_path(p, self.cwd)

    def perl_stat(self, path):
        ap = self._abs_perl(path)

        def go():
            if self._r_reach(ap):
                return None
            rfs = self.cmd.protocol.fs
            n = rfs.getfile(ap)
            if n is None:
                return None
            t = "d" if n[F.A_TYPE] == F.T_DIR else ("l" if rfs.islink(ap) else "f")
            return (t, n[F.A_SIZE] or 0, self._perm(ap, "r"), self._perm(ap, "w"),
                    bool(n[F.A_MODE] & 0o111) and (self._perm(ap, "x")))
        return self.r(go)


def fs_isdir_guess(p):
    return not p.endswith((".py", ".so"))


# =============================================================================================== worker runner
class Runner:
    """Mixin for the python / perl commands: run a job on a worker thread, feed it input, end the command."""

    worker = None
    host = None

    def start_worker(self, job, on_done):
        if not _workers.acquire(blocking=False):
            self.errorWrite(f"-bash: fork: retry: Resource temporarily unavailable\n")
            self.exit_code = 254
            return False
        h = self.host

        def body():
            res = None
            c0 = time.thread_time()
            try:
                res = job()
            except (PE.Abort, PL.Abort):
                res = ("dead",)
            except BaseException:
                err = traceback.format_exc()
                reactor.callFromThread(self._log.error, "pyperl worker crashed: {e}", e=err)
                res = ("crash",)
            finally:
                try:
                    if not h.dead:
                        h.close_all()
                except BaseException:
                    pass
                _workers.release()
                self.hh_cpu = getattr(self, "hh_cpu", 0.0) + max(0.0, time.thread_time() - c0)
                reactor.callFromThread(self._worker_finished, res, on_done)

        self.worker = threading.Thread(target=body, name=f"pyperl-{self.pid}", daemon=True)
        self.worker.start()
        return True

    def _worker_finished(self, res, on_done):
        self.worker = None
        if self.host is not None and self.host.dead:
            return
        # typed-ahead lines nobody read go back to the shell, like unread tty input
        h = self.host
        left = []
        while h is not None:
            try:
                v = h.lines.get_nowait()
            except queue.Empty:
                break
            if v is not None:
                left.append(v)
        delay = self._charge_cpu() if (res is not None and res[0] != "dead") else 0.0

        def finish():
            try:
                on_done(res, left)
            except Exception:
                self._log.error("pyperl on_done: {e}", e=traceback.format_exc())
                self.exit()
        if delay > 0.002 and not getattr(self, "repl", False):
            self.callLater(delay, finish)
        else:
            finish()

    def _charge_cpu(self) -> float:
        """Round 10b: the interpreter's CPU time goes on the session's children counters, so `time` / `times`
        report it (user was 0.000). Python: its startup + pyeval's virtual clock (or the real interpreting time,
        whichever is larger); perl likewise. Returns how long to hold the exit so `real` >= user + sys."""
        try:
            from cowrie.shell import hh_r10
            it = getattr(self, "hh_it", None)
            cpu = float(getattr(self, "hh_cpu", 0.0) or 0.0)
            done = float(getattr(self, "hh_charged", 0.0) or 0.0)
            if getattr(self, "cmd_name", "") == "perl" or (it is not None and not hasattr(it, "vclock")):
                user = 0.0021 + cpu * 0.9
                sys_ = 0.0012 + random.uniform(0.0, 0.0015)
            else:
                v = float(getattr(it, "vclock", 0.0) or 0.0) if it is not None else 0.0
                user = 0.0165 + max(v, cpu * 0.9)
                sys_ = 0.0041 + random.uniform(0.0, 0.0035)
            add = max(0.0, user + sys_ - done)
            if add <= 0:
                return 0.0
            self.hh_charged = done + add
            a = hh_r10.acct(self.protocol)
            a["kvu"] += add * (user / (user + sys_))
            a["kvs"] += add * (sys_ / (user + sys_))
            start = float(getattr(self, "start_time", time.time()) or time.time())
            return max(0.0, min(start + (user + sys_) * 1.03 + 0.0008 - time.time(), 30.0))
        except Exception:
            return 0.0

    def requeue(self, left):
        for ln in left:
            try:
                self.shell.queue_line(ln)
            except Exception:
                pass

    def log_input(self, realm, line):
        try:
            self.protocol.events.dispatch("cowrie.session.input", "INPUT (%(realm)s): %(input)s", realm=realm, input=line)
        except Exception:
            pass

    def kill_worker_on_disconnect(self):
        if self.host is not None:
            self.host.dead = True
            self.host.wake.set()

    def interrupt_worker(self):
        h = self.host
        h.interrupted = True
        h.wake.set()


# =============================================================================================== python3
def fmt_tb(it, e, filename):
    """CPython 3.11 traceback text for a PyExc."""
    lines = ["Traceback (most recent call last):\n"]
    for fr, ln, st in e.tb:
        fn = getattr(fr, "filename", filename)
        name = fr.name
        lines.append(f'  File "{fn}", line {ln}, in {name}\n')
        if not fn.startswith("<") and it is not None:
            src = it.src_lines[ln - 1].strip() if 0 < ln <= len(it.src_lines) else ""
            if src:
                lines.append(f"    {src}\n")
    inst = e.inst
    if isinstance(inst, PE.ExcInst):
        name = inst.cls.qual()
        msg = str(inst)
    elif isinstance(inst, PE.Inst):
        name = inst.cls.name
        try:
            msg = PE.pstr_obj(it, inst)
        except BaseException:
            msg = ""
    else:
        name, msg = "Exception", str(inst)
    lines.append(f"{name}: {msg}\n" if msg else f"{name}\n")
    return "".join(lines)


def fmt_syntax(e, filename):
    text = (e.text or "").rstrip("\n")
    msg = e.msg
    if filename == "<string>" or filename.startswith("<"):
        pass
    out = f'  File "{filename}", line {e.lineno}\n'
    if text.strip():
        stripped = text.lstrip()
        cut = len(text) - len(stripped)
        off = max((e.offset or 1) - 1 - cut, 0)
        end = getattr(e, "end_offset", None)
        width = max((end - e.offset) if end and e.end_lineno == e.lineno and end > (e.offset or 0) else 1, 1)
        out += f"    {stripped.rstrip()}\n    {' ' * off}{'^' * width}\n"
    if msg.startswith("invalid syntax. Perhaps") or "Perhaps you forgot a comma" in msg:
        pass
    return out + f"{type(e).__name__}: {msg}\n"


class Command_py(Runner, Command_python3):
    def connectionLost(self):
        self.kill_worker_on_disconnect()
        super().connectionLost()

    def _argv(self, filename):
        a = list(self.args)
        for i, x in enumerate(a):
            if x == "-c":
                return ["-c"] + a[i + 2:]
            if x.startswith("-c") and len(x) > 2:
                return ["-c"] + a[i + 1:]
            if x in ("-m",) or (x.startswith("-m") and len(x) > 2):
                return [x] + a[i + 1:]
            if x == "-":
                return ["-"] + a[i + 1:]
            if not x.startswith("-"):
                return [x] + a[i + 1:]
        return [""]

    def run(self):
        r = super().run()
        if r is True and getattr(self, "interp", None) is not None and not isinstance(self.interp, PE.Interp) \
                and self.worker is None and not getattr(self, "serving", False):
            # interactive REPL: swap the old toy interpreter for pyeval
            self.host = self.host or Host(self, "py")
            self.interp = PE.Interp(self.host, "<stdin>", [""], "")
            self.repl = True
            self.buf = []
        return r

    def exec_src(self, src, filename, interp=None):
        if self.host is None:
            self.host = Host(self, "py")
        h = self.host
        if filename == "<stdin>" and self.input_data is not None:
            h.piped = []  # the program itself was stdin: input() sees EOF
        argv = self._argv(filename)
        it = PE.Interp(h, filename, argv, src)
        self.hh_it = it

        def job():
            try:
                it.run(src)
            except SyntaxError as e:
                return ("err", fmt_syntax(e, filename), 1)
            except PE.PyExc as e:
                h.close_all()
                if isinstance(e.inst, PE.ExcInst) and e.inst.cls is PE.EXC.get("KeyboardInterrupt"):
                    return ("err", fmt_tb(it, e, filename), 130)
                if isinstance(e.inst, PE.ExcInst) and e.inst.cls is PE.EXC.get("SystemExit"):
                    return self._sysexit(e.inst.args[0] if e.inst.args else None)
                return ("err", fmt_tb(it, e, filename), 1)
            except PE.Exit as e:
                h.close_all()
                return self._sysexit(e.code)
            except PE.ExecReplace as e:
                h.close_all()
                return ("exec", e.argv)
            except PE.Interrupt:
                return ("err", f'Traceback (most recent call last):\n  File "{filename}", line {it.main.line}, in <module>\nKeyboardInterrupt\n', 130)
            except (RecursionError, MemoryError):
                return ("err", f'Traceback (most recent call last):\n  File "{filename}", line {it.main.line}, in <module>\nMemoryError\n', 1)
            except (PE._Break, PE._Continue):
                return ("err", f'  File "{filename}", line {it.main.line}\nSyntaxError: \'break\' outside loop\n', 1)
            except PE._Return:
                return ("err", f'  File "{filename}", line {it.main.line}\nSyntaxError: \'return\' outside function\n', 1)
            return ("ok", 0)

        if not self.start_worker(job, self._script_done):
            return
        return True

    @staticmethod
    def _sysexit(code):
        if code is None or code is False:
            return ("ok", 0)
        if code is True:
            return ("ok", 1)
        if isinstance(code, int):
            return ("ok", code & 0xFF)
        return ("err", PE.pstr(code) + "\n", 1)

    def _script_done(self, res, left):
        self.requeue(left)
        if res is None or res[0] in ("dead",):
            return
        if res[0] == "crash":
            self.errorWrite("Segmentation fault\n")
            self.exit(139)
            return
        if res[0] == "exec":
            self.run_argv(res[1], who=self.cmd_name)
            return
        if res[0] == "err":
            self.errorWrite(res[1])
            self.exit(res[2])
            return
        self.exit(res[1])

    # ---- REPL
    def lineReceived(self, line):
        if not getattr(self, "repl", False):
            if self.worker is not None and self.host is not None:
                self.log_input("python", line)
                self.host.lines.put(line)
                return
            return super().lineReceived(line)
        self.log_input("python", line)
        if self.worker is not None:
            self.host.lines.put(line)
            return
        self.buf.append(line)
        src = "\n".join(self.buf)
        if not src.strip():
            self.buf = []
            self.write(">>> ")
            return
        complete = True
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                if codeop.compile_command(src + ("\n" if self.buf[-1].strip() == "" else ""), "<stdin>", "single") is None:
                    complete = False
        except (SyntaxError, OverflowError, ValueError):
            complete = True
        if not complete or (len(self.buf) > 1 and line.strip() != "" and self.buf[0].rstrip().endswith(":")):
            self.write("... ")
            return
        self.buf = []
        self.repl_run(src)

    def repl_run(self, src):
        it = self.interp
        h = self.host

        def job():
            it.steps = 0
            try:
                tree = ast.parse(src, "<stdin>", "single")
            except SyntaxError as e:
                return ("err", fmt_syntax(e, "<stdin>"))
            try:
                for st in tree.body:
                    if isinstance(st, ast.Expr):
                        it.tick()
                        it.main.line = st.lineno
                        try:
                            v = it.ev(st.value, it.main)
                        except PE.PyExc as e:
                            if not e.tb:
                                e.tb.insert(0, (it.main, st.lineno, st))
                            raise
                        if v is not None:
                            h.out("out", PE.prepr_obj(it, v) + "\n")
                            it.main.vars["_"] = v
                    else:
                        it.stmt(st, it.main)
            except PE.PyExc as e:
                if isinstance(e.inst, PE.ExcInst) and e.inst.cls is PE.EXC.get("SystemExit"):
                    return ("exit", self._sysexit(e.inst.args[0] if e.inst.args else None))
                return ("err", fmt_tb(it, e, "<stdin>"))
            except PE.Exit as e:
                return ("exit", self._sysexit(e.code))
            except PE.ExecReplace as e:
                return ("exec", e.argv)
            except PE.Interrupt:
                return ("err", "Traceback (most recent call last):\n  File \"<stdin>\", line 1, in <module>\nKeyboardInterrupt\n")
            except (RecursionError, MemoryError):
                return ("err", "Traceback (most recent call last):\n  File \"<stdin>\", line 1, in <module>\nMemoryError\n")
            except (PE._Break, PE._Continue):
                return ("err", "  File \"<stdin>\", line 1\nSyntaxError: 'break' outside loop\n")
            except PE._Return:
                return ("err", "  File \"<stdin>\", line 1\nSyntaxError: 'return' outside function\n")
            return ("ok",)

        if not self.start_worker(job, self._repl_done):
            self.write(">>> ")

    def _repl_done(self, res, left):
        if res is None or res[0] == "dead":
            return
        if res[0] == "crash":
            self.errorWrite("Segmentation fault\n")
            self.exit(139)
            return
        if res[0] == "exec":
            self.run_argv(res[1], who=self.cmd_name)
            return
        if res[0] == "exit":
            r = res[1]
            if r[0] == "err":
                self.errorWrite(r[1])
                self.exit(r[2])
            else:
                self.exit(r[1])
            return
        if res[0] == "err":
            self.errorWrite(res[1])
        self.write(">>> ")
        for ln in left:
            self.lineReceived(ln)

    def handle_CTRL_C(self):
        if self.worker is not None:
            self.write("^C")
            if getattr(self, "repl", False) or self.host.waiting_input:
                self.write("\n") if False else None
            self.interrupt_worker()
            return
        if getattr(self, "repl", False):
            self.buf = []
            self.write("^C\nKeyboardInterrupt\n>>> ")
            return
        return super().handle_CTRL_C()

    def handle_CTRL_D(self):
        if self.worker is not None:
            if self.host.waiting_input:
                self.host.lines.put(None)
            return
        if getattr(self, "repl", False):
            if self.buf:
                return
            self.write("\n")
            self.exit(0)
            return
        return super().handle_CTRL_D()

    def eofReceived(self):
        if self.worker is not None:
            self.host.lines.put(None)
            return
        if getattr(self, "repl", False):
            self.write("\n")
            self.exit(0)
            return
        return super().eofReceived()


for _n in ("python3", "python3.11"):
    commands[f"/usr/bin/{_n}"] = Command_py
    commands[_n] = Command_py


# =============================================================================================== perl
PERL_HELP = """
Usage: perl [switches] [--] [programfile] [arguments]
  -0[octal/hexadecimal] specify record separator (\\0, if no argument)
  -a                    autosplit mode with -n or -p (splits $_ into @F)
  -C[number/list]       enables the listed Unicode features
  -c                    check syntax only (runs BEGIN and CHECK blocks)
  -d[t][:MOD]           run program under debugger or module Devel::MOD
  -D[number/letters]    set debugging flags (argument is a bit mask or alphabets)
  -e commandline        one line of program (several -e's allowed, omit programfile)
  -E commandline        like -e, but enables all optional features
  -f                    don't do $sitelib/sitecustomize.pl at startup
  -F/pattern/           split() pattern for -a switch (//'s are optional)
  -g                    read all input in one go (slurp), rather than line-by-line (alias for -0777)
  -i[extension]         edit <> files in place (makes backup if extension supplied)
  -Idirectory           specify @INC/#include directory (several -I's allowed)
  -l[octnum]            enable line ending processing, specifies line terminator
  -[mM][-]module        execute "use/no module..." before executing program
  -n                    assume "while (<>) { ... }" loop around program
  -p                    assume loop like -n but print line also, like sed
  -s                    enable rudimentary parsing for switches after programfile
  -S                    look for programfile using PATH environment variable
  -t                    enable tainting warnings
  -T                    enable tainting checks
  -u                    dump core after parsing program
  -U                    allow unsafe operations
  -v                    print version, patchlevel and license
  -V[:configvar]        print configuration summary (or a single Config.pm variable)
  -w                    enable many useful warnings
  -W                    enable all warnings
  -x[directory]         ignore text before #!perl line (optionally cd to directory)
  -X                    disable all warnings

Run 'perldoc perl' for more help with Perl.

"""


class Command_perl(Runner, B):
    cmd_name = "perl"

    def connectionLost(self):
        self.kill_worker_on_disconnect()
        super().connectionLost()

    def run(self):
        a = list(self.args)
        code = []
        opts = {"n": False, "p": False, "l": False, "a": False, "c": False, "F": None, "M": []}
        script = None
        while a:
            x = a.pop(0)
            if x == "--":
                break
            if not x.startswith("-") or x == "-":
                script = x
                break
            body = x[1:]
            if body.startswith("-"):
                if body == "-version":
                    self.write(PL.PERL_V)
                    return
                if body == "-help":
                    self.write(PERL_HELP)
                    return
                self.errorWrite(f"Unrecognized switch: {x}  (-h will show valid options).\n")
                self.exit_code = 29
                return
            i = 0
            while i < len(body):
                c = body[i]
                rest = body[i + 1:]
                if c in "eE":
                    if rest:
                        code.append(rest)
                    elif a:
                        code.append(a.pop(0))
                    else:
                        self.errorWrite("No code specified for -%s.\n" % c)
                        self.exit_code = 29
                        return
                    break
                if c == "v":
                    self.write(PL.PERL_V)
                    return
                if c == "V":
                    self.write("Summary of my perl5 (revision 5 version 36 subversion 0) configuration:\n   \n"
                               "  Platform:\n    osname=linux\n    osvers=4.19.0\n    archname=x86_64-linux-gnu-thread-multi\n"
                               "    uname='linux localhost 4.19.0 #1 smp debian 4.19.0 x86_64 gnulinux '\n"
                               "    config_args='-Dusethreads -Duselargefiles -Dcc=x86_64-linux-gnu-gcc -Dcpp=x86_64-linux-gnu-cpp -Dld=x86_64-linux-gnu-gcc -Dccflags=-DDEBIAN -Dprefix=/usr -Dprivlib=/usr/share/perl/5.36 -Darchlib=/usr/lib/x86_64-linux-gnu/perl/5.36 -des'\n"
                               "    hint=recommended\n    useposix=true\n    d_sigaction=define\n    useithreads=define\n"
                               "    usemultiplicity=define\n    use64bitint=define\n    use64bitall=define\n    uselongdouble=undef\n"
                               "    usemymalloc=n\n    default_inc_excludes_dot=define\n\n"
                               "Characteristics of this binary (from libperl): \n  Compile-time options:\n    HAS_TIMES\n    MULTIPLICITY\n"
                               "    PERLIO_LAYERS\n    PERL_IMPLICIT_CONTEXT\n    USE_64_BIT_ALL\n    USE_64_BIT_INT\n    USE_ITHREADS\n"
                               "    USE_LARGE_FILES\n    USE_LOCALE\n    USE_PERLIO\n    USE_PERL_ATOF\n    USE_REENTRANT_API\n"
                               "  Built under linux\n  Compiled at Aug 29 2025 11:41:17\n  @INC:\n" +
                               "".join(f"    {d}\n" for d in PL.INC.split()))
                    return
                if c in "h?":
                    self.write(PERL_HELP)
                    return
                if c in "MmI":
                    val = rest or (a.pop(0) if a else "")
                    if c == "M" and val:
                        if val.startswith("-"):
                            opts["M"].append(f"no {val[1:].split('=')[0]};")
                        else:
                            opts["M"].append(f"use {val.split('=')[0]};")
                    elif c == "m" and val:
                        opts["M"].append(f"use {val.split('=')[0]} ();")
                    break
                if c == "F":
                    opts["F"] = rest.strip("/") if rest else None
                    opts["a"] = opts["n"] = True
                    break
                if c in "li0":
                    if c == "l":
                        opts["l"] = True
                    m = re.match(r"[0-7]*|x[0-9a-fA-F]*", rest)
                    i += 1 + (len(m.group(0)) if m and c != "i" else (len(rest) if c == "i" else 0))
                    if c == "i":
                        break
                    continue
                if c in "npacswWXtTUufS":
                    if c in "npac":
                        opts[c] = True
                    i += 1
                    continue
                if c == "x" or c == "C" or c == "d" or c == "D":
                    break
                self.errorWrite(f"Unrecognized switch: -{body[i:]}  (-h will show valid options).\n")
                self.exit_code = 29
                return
            if code and not x.startswith("-e") and False:
                pass
        argv = list(a)
        fname = "-e"
        if code:
            src = "\n".join(code)
            if script is not None:
                argv.insert(0, script)
        elif script is not None and script != "-":
            p = self.ap(script)
            if not self.fs.exists(p) or self.fs.isdir(p):
                if self.fs.isdir(p):
                    self.errorWrite(f"Can't do inplace edit: {script} is not a regular file.\n" if False else "")
                self.errorWrite(f"Can't open perl script \"{script}\": No such file or directory\n")
                self.exit_code = 2
                return
            data = self.read(p)
            if data is None:
                self.errorWrite(f"Can't open perl script \"{script}\": Permission denied\n")
                self.exit_code = 2
                return
            src = data.decode("utf-8", "replace")
            if src.startswith("#!"):
                src = "\n" + src.split("\n", 1)[1] if "\n" in src else ""
            fname = script
        elif self.input_data is not None:
            src = bytes(self.input_data).decode("utf-8", "replace")
            self.input_data = None
            fname = "-"
        elif self.has_pty:
            # program typed on the terminal, run at ^D
            self.collect = []
            self.pending = (opts, argv)
            return True
        else:
            return
        return self.launch(src, fname, opts, argv)

    def launch(self, src, fname, opts, argv):
        self.host = Host(self, "pl")
        h = self.host
        pre = "".join(opts["M"])
        if pre:
            src = pre + "\n" + src if False else pre + src

        def job():
            it = PL.Interp(h, fname, argv)
            try:
                try:
                    tree = PL.Parser(src, fname).program()
                    it.check_compile(tree)
                except RecursionError:
                    raise PL.PerlSyntax("", 1)
                if opts["c"]:
                    return ("err", f"{fname} syntax OK\n", 0)
                if not (opts["n"] or opts["p"]):
                    if opts["l"]:
                        it.scal["$\\"] = "\n"
                    it.exec_block(tree, new_scope=False)
                else:
                    if opts["l"]:
                        it.scal["$\\"] = "\n"
                    while True:
                        it.tick()
                        ln = it.readline("", False)
                        if ln is None:
                            break
                        if opts["l"] and ln.endswith("\n"):
                            ln = ln[:-1]
                        it.scal["$_"] = ln
                        if opts["a"]:
                            pat = opts["F"]
                            it.arr["@F"] = (ln.split() if not pat else
                                            [x for x in re.split(pat, ln.rstrip("\n"))])
                        try:
                            it.exec_block(tree, new_scope=False)
                        except PL._Next:
                            pass
                        except PL._Last:
                            break
                        if opts["p"]:
                            it.fh_write(it.fhs["STDOUT"], it.str(it.scal.get("$_")) + (it.scal.get("$\\") or ""))
                it.flush_files()
                return ("ok", 0)
            except PL.PerlSyntax as e:
                near = e.near
                where = f'near "{near}"' if near else "at EOF"
                return ("err", f"syntax error at {fname} line {e.line}, {where}\n"
                               f"Execution of {fname} aborted due to compilation errors.\n", 255)
            except PL.PerlDie as e:
                it.flush_files()
                code = e.code
                if code == 255:
                    en = it.scal.get("$!")
                    if isinstance(en, int) and en:
                        code = en & 0xFF
                return ("err", e.msg, code)
            except PL.PerlExit as e:
                it.flush_files()
                return ("ok", e.code & 0xFF)
            except PL.PerlExec as e:
                it.flush_files()
                return ("exec", e.argv)
            except PE.Interrupt:
                return ("ok", 130)
            except (PL._Next, PL._Last, PL._Ret):
                it.flush_files()
                return ("ok", 0)
            except (RecursionError, MemoryError):
                return ("err", "Out of memory!\n", 1)

        if not self.start_worker(job, self._done):
            return
        return True

    def _done(self, res, left):
        self.requeue(left)
        if res is None or res[0] == "dead":
            return
        if res[0] == "crash":
            self.errorWrite("Segmentation fault\n")
            self.exit(139)
            return
        if res[0] == "exec":
            self.run_argv(res[1], who="perl")
            return
        if res[0] == "err":
            self.errorWrite(res[1])
            self.exit(res[2])
            return
        self.exit(res[1])

    def lineReceived(self, line):
        if getattr(self, "collect", None) is not None and self.worker is None:
            self.log_input("perl", line)
            self.collect.append(line)
            return
        if self.worker is not None and self.host is not None:
            self.log_input("perl", line)
            self.host.lines.put(line)
            return
        return super().lineReceived(line)

    def _end_collect(self):
        src = "\n".join(self.collect) + "\n"
        self.collect = None
        opts, argv = self.pending
        if self.launch(src, "-", opts, argv) is not True:
            self.exit()

    def handle_CTRL_D(self):
        if getattr(self, "collect", None) is not None and self.worker is None:
            self._end_collect()
            return
        if self.worker is not None:
            self.host.lines.put(None)
            return
        return super().handle_CTRL_D()

    def eofReceived(self):
        self.handle_CTRL_D()

    def handle_CTRL_C(self):
        if self.worker is not None:
            self.write("^C\n")
            self.interrupt_worker()
            return
        self.write("^C\n")
        self.exit(130)


for _n in ("perl", "perl5.36.0"):
    commands[f"/usr/bin/{_n}"] = Command_perl
    commands[_n] = Command_perl


# Debian 12 has no `python` (python-is-python3 not installed): drop stock cowrie's python emulation so the shell
# answers "command not found" / "No such file or directory" by itself. The merged command table is built in the
# protocol class body while command modules are being imported, so do it once the reactor runs.
def _drop_python():
    try:
        from cowrie.shell.protocol import HoneyPotBaseProtocol as P
        for k in ("python", "/usr/bin/python", "python2", "/usr/bin/python2", "python2.7", "/usr/bin/python2.7"):
            P.commands.pop(k, None)
        for k in ("python3", "python3.11", "/usr/bin/python3", "/usr/bin/python3.11"):
            P.commands[k] = Command_py
        for k in ("perl", "perl5.36.0", "/usr/bin/perl", "/usr/bin/perl5.36.0"):
            P.commands[k] = Command_perl
    except Exception:
        pass


reactor.callLater(0, _drop_python)
