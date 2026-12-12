# lab realism patch 2026-12-11 (round 14, "crash" hunt): five ways to kill or wedge a session, fixed.
# Installed as src/cowrie/commands/r14_crash.py (apply.sh, before "netfw"); monkeypatches only.
#  1. mv/cp of a directory into itself: `mkdir d; mv d d/sub` unlinked d, then link_entry into the vanished d raised
#     FileNotFound -> traceback, session dead. Now coreutils' "cannot move 'd' to a subdirectory of itself, 'd/sub'"
#     (and "are the same file" / "Device or resource busy"), cp -r's "cannot copy a directory, 'd', into itself";
#     fs.rename refuses into-self / missing-parent renames before unlinking anything (SFTP, python os.rename).
#  2. python3 UDP socket: connect() on SOCK_DGRAM ran the TCP "SYN dropped by the firewall" wait (130 s, looked like
#     a hung REPL) -- the classic "what's my IP" one-liner. UDP connect only routes: instant, getsockname() = eth0 IP.
#     hostname -I now prints the same eth0 address `ip a` shows (it had a hard-coded 10.0.3.81).
#  3. python3 -m http.server: argparse emulation (--help, -b/-d/-p/--cgi, bad port, unrecognized args), bind address
#     in the banner, real 3.11.2 tracebacks (Errno 13 / 99 / gaierror).
#  4. trap: handlers are stored (trap -p / trap lists them, `trap - SIG` resets, `trap '' SIG` ignores), kill -SIG $$
#     runs the handler instead of ending the session, EXIT traps run on `exit`, at the end of a script / bash -c /
#     subshell, on ^D logout and before a fatal-signal death; untrapped kill -INT $$ drops the rest of the line
#     (interactive) / kill -TERM|-INT $$ ends a non-interactive shell (bash -c 'kill $$' = 143).
#  5. timeout: -s KILL -> 137 (+ "Killed"), --preserve-status -> 128+sig, -k, -v messages, getopt-style errors,
#     invalid signal -> 125, --help.
from __future__ import annotations

import errno
import getopt
import posixpath
import random
import re

commands: dict = {}


# =========================================================================================== 1. mv / cp into itself
from cowrie.commands import fs as _fscmd  # noqa: E402
from cowrie.shell import fs as _fsmod  # noqa: E402

_o_mv_call = _fscmd.Command_mv.call
_o_cp_call = _fscmd.Command_cp.call


def _flat_opts(optlist):
    out = []
    for o, v in optlist:
        out.append(o + v if v else o)
    return out


def _self_move_problem(cmd, verb, src, sp, dp, shown):
    """coreutils' complaint for moving/copying `src` (resolved sp) to dp (shown as `shown`), or None."""
    base = posixpath.basename(src.rstrip("/"))
    if verb == "mv" and (sp == "/" or base in (".", "..")):
        return f"mv: cannot move '{src}' to '{shown}': Device or resource busy\n"
    if dp == sp:
        return f"{verb}: '{src}' and '{shown}' are the same file\n"
    if dp.startswith(sp.rstrip("/") + "/"):
        if verb == "mv":
            return f"mv: cannot move '{src}' to a subdirectory of itself, '{shown}'\n"
        return "into"
    return None


def _mv_call(self):
    try:
        optlist, args = getopt.gnu_getopt(self.args, "-bfiStTuv")
        if len(args) < 2 or not args[-1]:
            return _o_mv_call(self)
        sources, dest = args[:-1], args[-1]
        dres = self.fs.resolve_path(dest, self.cwd)
        isdir = self.fs.isdir(dres)
        if (len(sources) > 1 and not isdir) or (not isdir and not self.fs.exists(posixpath.dirname(dres))):
            return _o_mv_call(self)
        keep, errs = [], []
        for src in sources:
            sp = self.fs.resolve_path(src, self.cwd)
            if not src or not self.fs.exists(sp):
                keep.append(src)
                continue
            if isdir:
                dp = posixpath.join(dres, posixpath.basename(sp) or posixpath.basename(src.rstrip("/")))
                shown = posixpath.join(dest, posixpath.basename(src.rstrip("/")) or src)
            else:
                dp, shown = dres, dest
            msg = _self_move_problem(self, "mv", src, sp, dp, shown)
            if msg:
                errs.append(msg)
            else:
                keep.append(src)
    except Exception:
        return _o_mv_call(self)
    if not errs:
        return _o_mv_call(self)
    for m in errs:
        self.errorWrite(m)
    if keep:
        saved = self.args
        self.args = _flat_opts(optlist) + keep + [dest]
        try:
            _o_mv_call(self)
        finally:
            self.args = saved
    self.exit_code = 1


def _cp_call(self):
    into = []
    try:
        optlist, args = getopt.gnu_getopt(self.args, "-abdfiHlLPpRrsStTuvx")
        recursive = any(o in ("-r", "-a", "-R") for o, _v in optlist)
        if len(args) < 2 or not args[-1]:
            return _o_cp_call(self)
        sources, dest = args[:-1], args[-1]
        dres = self.fs.resolve_path(dest, self.cwd)
        isdir = self.fs.isdir(dres)
        if (len(sources) > 1 and not isdir) or (not isdir and not self.fs.exists(posixpath.dirname(dres))):
            return _o_cp_call(self)
        keep, errs = [], []
        for src in sources:
            sp = self.fs.resolve_path(src, self.cwd)
            if not src or not self.fs.exists(sp) or (self.fs.isdir(sp) and not recursive):
                keep.append(src)
                continue
            if isdir:
                dp = posixpath.join(dres, posixpath.basename(sp) or posixpath.basename(src.rstrip("/")))
                shown = posixpath.join(dest, posixpath.basename(src.rstrip("/")) or src)
            else:
                dp, shown = dres, dest
            msg = _self_move_problem(self, "cp", src, sp, dp, shown)
            if msg == "into":
                # GNU cp creates the target and copies what the directory held before, then complains
                into.append(f"cp: cannot copy a directory, '{src}', into itself, '{shown}'\n")
                keep.append(src)
            elif msg:
                errs.append(msg)
            else:
                keep.append(src)
    except Exception:
        return _o_cp_call(self)
    if not errs and not into:
        return _o_cp_call(self)
    for m in errs:
        self.errorWrite(m)
    if keep:
        saved = self.args
        self.args = _flat_opts(optlist) + keep + [dest]
        try:
            _o_cp_call(self)
        finally:
            self.args = saved
    for m in into:
        self.errorWrite(m)
    self.exit_code = 1


_fscmd.Command_mv.call = _mv_call
_fscmd.Command_cp.call = _cp_call

_o_rename = _fsmod.HoneyPotFilesystem.rename


def _rename(self, oldpath, newpath):
    """rename(2) semantics checked before anything is unlinked: a lost entry or a traceback is worse than EINVAL."""
    o = posixpath.normpath(oldpath)
    n = posixpath.normpath(newpath)
    if n == o:
        if not self.exists(o) and not self.islink(o):
            raise OSError(errno.ENOENT, "No such file or directory")
        return None
    if n.startswith(o.rstrip("/") + "/") or o == "/":
        raise OSError(errno.EINVAL, "Invalid argument")
    if not self.isdir(posixpath.dirname(n) or "/"):
        raise OSError(errno.ENOENT, "No such file or directory")
    return _o_rename(self, oldpath, newpath)


_fsmod.HoneyPotFilesystem.rename = _rename

try:  # python3 os.rename('d', 'd/sub') -> OSError Errno 22 instead of a dead worker
    from cowrie.commands import pyperl as _pp

    _o_host_rename = _pp.Host.rename

    def _host_rename(self, a, b):
        try:
            aa, bb = posixpath.normpath(self._abs(a)), posixpath.normpath(self._abs(b))
            bad = bb.startswith(aa.rstrip("/") + "/") or aa == "/"
        except Exception:
            bad = False
        if bad:
            e = self.mkerr(22, a)
            try:  # python: OSError: [Errno 22] Invalid argument: 'd' -> 'd/sub'
                e.inst.attrs["filename2"] = b
                e.inst.args = tuple(e.inst.args) + (None, b)
            except Exception:
                pass
            raise e
        return _o_host_rename(self, a, b)

    _pp.Host.rename = _host_rename

    from cowrie.commands import pyeval as _pe0
    _o_exc_str = _pe0.ExcInst.__str__

    def _exc_str(self):
        s = _o_exc_str(self)
        f2 = self.attrs.get("filename2")
        if f2 is not None and self.attrs.get("filename") is not None and "strerror" in self.attrs:
            s += f" -> {f2!r}"
        return s

    _pe0.ExcInst.__str__ = _exc_str
except Exception:
    pass


# =========================================================================================== 2. python UDP sockets
try:
    from cowrie.commands import pyeval as _pe

    _o_sock_connect = _pe.PySocket._connect

    def _sock_connect(self, addr):
        if (int(self.type or 0) & 0xF) != 2:  # SOCK_DGRAM: connect() only picks the route, nothing is sent
            r = _o_sock_connect(self, addr)
            if r == 0 and self.connected and not getattr(self, "hh_laddr", None):
                ip = self.connected[0]
                self.hh_laddr = (ip if ip.startswith("127.") else self.it.host._own_ip(), random.randint(32768, 60999))
            return r
        host, port = self._addr(addr)
        ip = self.it.host.resolve(host)
        if ip is None:
            raise _pe.PyExc(_pe.ExcInst(_pe.GAIERROR, (-2, "Name or service not known"), errno=-2,
                                        strerror="Name or service not known"))
        self.connected = (ip, port)
        if not getattr(self, "hh_laddr", None) or self.bound is None:
            own = "127.0.0.1" if ip.startswith("127.") else self.it.host._own_ip()
            bport = self.bound[1] if self.bound and self.bound[1] else random.randint(32768, 60999)
            self.hh_laddr = (own, bport)
        return 0

    def _sock_getsockname(self):
        if self.closed:
            raise _pe.oserr(9)
        la = getattr(self, "hh_laddr", None)
        if la:
            return la
        return self.bound or ("0.0.0.0", 0)

    def _sock_sendto(self, data, *a):
        if self.closed:
            raise _pe.oserr(9)
        if not getattr(self, "hh_laddr", None):
            self.hh_laddr = (self.it.host._own_ip(), random.randint(32768, 60999))
        return len(data)

    def _sock_send(self, data, *a):
        if (int(self.type or 0) & 0xF) == 2 and self.connected:
            return len(data)
        return _o_sock_send(self, data)

    def _sock_recvfrom(self, n, *a):
        self.it.sleep(10 ** 7)  # nothing ever answers through the egress firewall: blocks until ^C

    _o_sock_send = _pe.PySocket.m_send
    _pe.PySocket._connect = _sock_connect
    _pe.PySocket.m_getsockname = _sock_getsockname
    _pe.PySocket.m_send = _sock_send
    _pe.PySocket.m_sendall = _sock_send
    if not hasattr(_pe.PySocket, "m_sendto"):
        _pe.PySocket.m_sendto = _sock_sendto
    if not hasattr(_pe.PySocket, "m_recvfrom"):
        _pe.PySocket.m_recvfrom = _sock_recvfrom
except Exception:
    pass

try:  # hostname -I = the eth0 address `ip a` / ifconfig show (kippoIP), not a constant
    from cowrie.commands import fileident as _fi

    _o_hostname_call = _fi.Command_hostname.call if hasattr(_fi.Command_hostname, "call") else None
    _o_hostname_start = _fi.Command_hostname.start

    def _with_eth0(fn):
        def wrapped(self, *a, **k):
            ip = getattr(self.protocol, "kippoIP", None)
            if ip and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", str(ip)) and not str(ip).startswith("127."):
                _fi.ETH0_ADDR = str(ip)
            return fn(self, *a, **k)
        return wrapped

    if "call" in _fi.Command_hostname.__dict__:
        _fi.Command_hostname.call = _with_eth0(_fi.Command_hostname.call)
    elif "run" in _fi.Command_hostname.__dict__:
        _fi.Command_hostname.run = _with_eth0(_fi.Command_hostname.run)
    else:
        _fi.Command_hostname.start = _with_eth0(_o_hostname_start)
except Exception:
    pass


# =========================================================================================== 3. python3 -m http.server
HTTP_USAGE = "usage: server.py [-h] [--cgi] [-b ADDRESS] [-d DIRECTORY] [-p VERSION] [port]\n"
HTTP_HELP = HTTP_USAGE + """
positional arguments:
  port                  bind to this port (default: 8000)

options:
  -h, --help            show this help message and exit
  --cgi                 run as CGI server
  -b ADDRESS, --bind ADDRESS
                        bind to this address (default: all interfaces)
  -d DIRECTORY, --directory DIRECTORY
                        serve this directory (default: current directory)
  -p VERSION, --protocol VERSION
                        conform to this HTTP version (default: HTTP/1.0)
"""
_TB_HEAD = ('Traceback (most recent call last):\n  File "<frozen runpy>", line 198, in _run_module_as_main\n'
            '  File "<frozen runpy>", line 88, in _run_code\n'
            '  File "/usr/lib/python3.11/http/server.py", line 1309, in <module>\n    test(\n')
_TB_BIND = (_TB_HEAD + '  File "/usr/lib/python3.11/http/server.py", line 1256, in test\n'
            '    with ServerClass(addr, HandlerClass) as httpd:\n         ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^\n'
            '  File "/usr/lib/python3.11/socketserver.py", line 456, in __init__\n    self.server_bind()\n'
            '  File "/usr/lib/python3.11/http/server.py", line 1303, in server_bind\n    return super().server_bind()\n'
            '           ^^^^^^^^^^^^^^^^^^^^^\n'
            '  File "/usr/lib/python3.11/http/server.py", line 136, in server_bind\n'
            '    socketserver.TCPServer.server_bind(self)\n'
            '  File "/usr/lib/python3.11/socketserver.py", line 472, in server_bind\n'
            '    self.socket.bind(self.server_address)\n')
_TB_GAI = (_TB_HEAD + '  File "/usr/lib/python3.11/http/server.py", line 1254, in test\n'
           '    ServerClass.address_family, addr = _get_best_family(bind, port)\n'
           '                                       ^^^^^^^^^^^^^^^^^^^^^^^^^^^^\n'
           '  File "/usr/lib/python3.11/http/server.py", line 1237, in _get_best_family\n'
           '    infos = socket.getaddrinfo(\n            ^^^^^^^^^^^^^^^^^^^\n'
           '  File "/usr/lib/python3.11/socket.py", line 962, in getaddrinfo\n'
           '    for res in _socket.getaddrinfo(host, port, family, type, proto, flags):\n'
           '               ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^\n')
_HTTP_LONG = {"--help": "h", "--cgi": "c", "--bind": "b", "--directory": "d", "--protocol": "p"}
_HTTP_NAME = {"b": "-b/--bind", "d": "-d/--directory", "p": "-p/--protocol"}


def _http_server(self, rest):
    """argparse for http.server's test() CLI -> True when serving (waits for ^C), None when done."""
    def fail(msg):
        self.errorWrite(HTTP_USAGE + f"server.py: error: {msg}\n")
        self.exit_code = 2

    opts = {}
    port = None
    extras = []
    a = list(rest)
    i = 0
    only_pos = False
    while i < len(a):
        x = a[i]
        i += 1
        if not only_pos and x == "--":
            only_pos = True
            continue
        if not only_pos and x.startswith("--") and len(x) > 2:
            name, eq, val = x.partition("=")
            hits = [k for k in _HTTP_LONG if k.startswith(name)]
            if len(hits) != 1:
                if len(hits) > 1:
                    fail(f"ambiguous option: {name} could match {', '.join(hits)}")
                    return None
                extras.append(x)
                continue
            k = _HTTP_LONG[hits[0]]
        elif not only_pos and x.startswith("-") and len(x) > 1 and not re.fullmatch(r"-\d+(\.\d+)?", x):
            k = x[1]
            if k not in "hcbdp":
                extras.append(x)
                continue
            eq, val = ("=", x[2:]) if len(x) > 2 else ("", "")
        else:
            if port is None:
                try:
                    port = int(x)
                except ValueError:
                    fail(f"argument port: invalid int value: '{x}'")
                    return None
            else:
                extras.append(x)
            continue
        if k == "h":
            self.write(HTTP_HELP)
            self.exit_code = 0
            return None
        if k == "c":
            opts["cgi"] = True
            continue
        if not eq:
            if i >= len(a) or (a[i].startswith("-") and len(a[i]) > 1 and not re.fullmatch(r"-\d+", a[i])):
                fail(f"argument {_HTTP_NAME[k]}: expected one argument")
                return None
            val = a[i]
            i += 1
        opts[k] = val
    if extras:
        fail("unrecognized arguments: " + " ".join(extras))
        return None
    if port is None:
        port = 8000
    if port < 0 or port > 0xFFFF and port & 0xFFFF == 0:
        self.errorWrite(_TB_GAI + "socket.gaierror: [Errno -8] Servname not supported for ai_socktype\n")
        self.exit_code = 1
        return None
    port &= 0xFFFF
    if port == 0:
        port = random.randint(32768, 60999)
    bind = opts.get("b")
    if bind in (None, ""):
        shown = "0.0.0.0"
    else:
        shown = None
        try:
            import ipaddress
            ip = ipaddress.ip_address(bind.strip("[]"))
            own = str(getattr(self.protocol, "kippoIP", "") or "")
            if ip.is_unspecified or ip.is_loopback or str(ip) == own:
                shown = str(ip)
            else:
                self.errorWrite(_TB_BIND + "OSError: [Errno 99] Cannot assign requested address\n")
                self.exit_code = 1
                return None
        except ValueError:
            try:
                from cowrie.commands.netfw import _local_ip
                shown = _local_ip(bind)
            except Exception:
                shown = "127.0.0.1" if bind == "localhost" else None
            if shown is None:
                self.errorWrite(_TB_GAI + "socket.gaierror: [Errno -2] Name or service not known\n")
                self.exit_code = 1
                return None
    if port < 1024 and not self.is_root:
        self.errorWrite(_TB_BIND + "PermissionError: [Errno 13] Permission denied\n")
        self.exit_code = 1
        return None
    if port in (22,) or (port == 25 and shown.startswith("127.")):
        self.errorWrite(_TB_BIND + "OSError: [Errno 98] Address already in use\n")
        self.exit_code = 1
        return None
    url = f"[{shown}]" if ":" in shown else shown
    self.write(f"Serving HTTP on {shown} port {port} (http://{url}:{port}/) ...\n")
    self.serving = True
    return True


try:
    from cowrie.commands import binstubs as _bs

    _o_run_module = _bs.Command_python3.run_module

    def _run_module(self, mod, rest):
        if mod == "http.server":
            try:
                return _http_server(self, list(rest))
            except Exception:
                pass
        return _o_run_module(self, mod, rest)

    _bs.Command_python3.run_module = _run_module
except Exception:
    pass


# =========================================================================================== 4. trap / kill $$
from cowrie.commands import killfix as _kf  # noqa: E402

_SPECIAL = ("EXIT", "DEBUG", "ERR", "RETURN")
_SPECIAL_ORDER = {"EXIT": -1, "DEBUG": 1000, "ERR": 1001, "RETURN": 1002}


def trap_name(spec: str):
    """bash's decode_signal (case-insensitive, optional SIG prefix, numbers 0-64) -> table key or None."""
    s = str(spec).strip().upper()
    if not s:
        return None
    if s.isdigit():
        n = int(s)
        if n == 0:
            return "EXIT"
        return _kf.SIGS.get(n)
    if s.startswith("SIG"):
        s = s[3:]
    if s in _SPECIAL:
        return s
    n = _kf.BYNAME.get(s)
    return _kf.SIGS.get(n) if n is not None else None


def _sq(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"


def _shells(proto):
    return [s for s in getattr(proto, "cmdstack", []) if hasattr(s, "queue_line")]


def own_traps(sh, create=False):
    d = sh.__dict__.get("hh_traps")
    if d is None and create:
        d = sh.__dict__["hh_traps"] = {}
    return d if d is not None else {}


def visible_traps(sh):
    """trap -p in a (...) / $(...) child lists the parent's traps until it sets its own (bash 5.2)."""
    try:
        stack = _shells(sh.protocol)
        i = stack.index(sh)
    except Exception:
        return own_traps(sh)
    while True:
        s = stack[i]
        if "hh_traps" in s.__dict__:
            return s.__dict__["hh_traps"]
        if getattr(s, "done", None) is None or i == 0:
            return {}
        i -= 1


def splice_handler(sh, text, status=None, keep_status=True, then=None):
    """Queue `text` at the front of `sh`'s queue (runs before the rest of the line), with $? = status during it and
    the previous $? restored afterwards (a trap handler does not change $?). `then`: text queued right after."""
    from cowrie.commands.shellbits import splice_source
    from cowrie.shell.honeypot import _Continuation
    saved = {}
    before = len(sh.cmdpending)
    if then:
        splice_source(sh, then)
    splice_source(sh, text)
    n = len(sh.cmdpending) - before
    if then:
        n_then = len(sh.cmdpending) - before  # handler + then were both spliced at the front
    else:
        n_then = n

    def pre():
        saved["rc"] = sh.last_exit_code
        if status is not None:
            sh.last_exit_code = status
        sh._advance()

    def post():
        if "rc" in saved:
            sh.last_exit_code = saved["rc"]
        sh._advance()

    items = sh.cmdpending[:n_then]
    if keep_status and not then:
        items = items + [_Continuation(post, on_discard=lambda: None)]
    sh.cmdpending[:n_then] = [_Continuation(pre, on_discard=lambda: None)] + items


def _usage(self):
    self.errorWrite("trap: usage: trap [-lp] [[arg] signal_spec ...]\n")
    self.exit(2)


_o_trap_start = None


def _trap_start(self):
    try:
        return _trap_main(self)
    except Exception:
        if not self.exited:
            self.exit(0)


def _trap_main(self):
    args = list(self.args)
    sh = self.shell
    pre = sh.error_prefix() if hasattr(sh, "error_prefix") else "-bash: "
    listing = False
    while args and args[0].startswith("-") and args[0] != "-":
        a = args.pop(0)
        if a == "--":
            break
        if set(a[1:]) <= set("lp") and "l" in a:
            return _o_trap_start(self)
        if a == "-p":
            listing = True
            continue
        self.errorWrite(f"{pre}trap: {a[:2]}: invalid option\n")
        return _usage(self)
    if listing or not args:
        table = visible_traps(sh)
        rc = 0
        if not args:
            names = sorted(table, key=lambda k: _SPECIAL_ORDER.get(k, _kf.BYNAME.get(k, 999)))
        else:
            names = []
            for s in args:
                n = trap_name(s)
                if n is None:
                    self.errorWrite(f"{pre}trap: {s}: invalid signal specification\n")
                    rc = 1
                    continue
                if n in table:
                    names.append(n)
        for n in names:
            shown = n if n in _SPECIAL else "SIG" + n
            self.write(f"trap -- {_sq(table[n])} {shown}\n")
        self.exit(rc)
        return
    if len(args) == 1:
        if trap_name(args[0]) is None:
            return _usage(self)
        action, sigs = "-", args
    elif args[0].isdigit() and trap_name(args[0]) is not None:
        action, sigs = "-", args  # `trap 0 2`: a leading signal number means reset them all
    else:
        action, sigs = args[0], args[1:]
    own = own_traps(sh, create=True)
    rc = 0
    for s in sigs:
        n = trap_name(s)
        if n is None:
            self.errorWrite(f"{pre}trap: {s}: invalid signal specification\n")
            rc = 1
            continue
        if action == "-":
            own.pop(n, None)
        else:
            own[n] = action
    self.exit(rc)


try:
    from cowrie.commands import base as _base

    if hasattr(_base, "Command_trap"):
        _o_trap_start = _base.Command_trap.start
        _base.Command_trap.start = _trap_start
except Exception:
    pass

# ---- kill -SIG <own shell>
_o_kill_run = _kf.Command_kill.run
_o_kill_die = _kf.Command_kill._die


def _kill_parse(args):
    """(signal, index of the first operand) as Command_kill.run reads them, or None (listing / help / usage)."""
    if not args or args[0] in ("-l", "-L", "--list", "--table", "-V", "--version", "-h", "--help") \
            or args[0].startswith("--list="):
        return None
    sig, i = 15, 0
    if args[0] in ("-s", "-n", "--signal"):
        if len(args) < 3:
            return None
        sig = _kf.sig_num(args[1])
        i = 2
    elif args[0].startswith("-") and len(args[0]) > 1 and args[0] != "--" and len(args) > 1:
        sig = _kf.sig_num(args[0][1:])
        i = 1
    if sig is None:
        return None
    if i < len(args) and args[i] == "--":
        i += 1
    if i >= len(args):
        return None
    return sig, i


def _kill_run(self):
    try:
        p = _kill_parse(list(self.args))
    except Exception:
        p = None
    if p is None:
        return _o_kill_run(self)
    sig, i0 = p
    if sig in (0, 9, 19):  # can't be caught / no-op: the old logic is right
        return _o_kill_run(self)
    shells = {}
    for s in _shells(self.protocol):
        shells.setdefault(int(getattr(s, "pid", -1) or -1), s)
    name = _kf.SIGS.get(sig)
    ops = list(self.args[i0:])
    keep, acts = [], []
    for a in ops:
        try:
            pid = int(a)
        except ValueError:
            keep.append(a)
            continue
        sh = shells.get(pid) if pid > 0 else None
        if sh is None:
            keep.append(a)
            continue
        tr = own_traps(sh)
        if name in tr:
            if tr[name]:
                acts.append(("trap", sh, tr[name]))
            continue  # caught or ignored ('')
        if sig == 3:  # bash always ignores SIGQUIT
            continue
        if sig == 2 and sh.interactive:
            acts.append(("intr", sh, None))
            continue
        if sig in (2, 15) and not sh.interactive and sh is self.shell:
            acts.append(("die", sh, 128 + sig))
            continue
        keep.append(a)
    if not acts and len(keep) == len(ops):
        return _o_kill_run(self)
    r = None
    if keep:
        saved = self.args
        self.args = list(saved[:i0]) + keep
        try:
            r = _o_kill_run(self)
        finally:
            self.args = saved
    for kind, sh, x in acts:
        try:
            if kind == "trap":
                splice_handler(sh, x)
            elif kind == "intr":
                from cowrie.shell import hh_r9 as _hh9
                self.write("\n")
                _hh9.abort_line(sh)
            elif kind == "die" and r is not True:
                self._die(x)
                r = True
        except Exception:
            pass
    return r


def _kill_die(self, code):
    """A fatal signal to our own shell: its EXIT trap runs first (not for SIGKILL). A non-interactive shell (bash -c,
    a script) dies with status 128+sig, and the interactive shell that waits for it reports the signal
    ("Terminated", "User defined signal 1", ...) as bash does for a foreground job."""
    try:
        sh = self.shell
        tr = own_traps(sh)
        act = tr.get("EXIT") if code != 137 else None
        stack = self.protocol.cmdstack
        if sh in stack and (act is not None or not sh.interactive):
            if act is not None:
                del tr["EXIT"]
            sh.__dict__["hh_no_exit_notice"] = True
            parent_tty = any(getattr(s, "interactive", False) for s in _shells(self.protocol)[:-1] if s is not sh)
            note = ""
            if not sh.interactive and parent_tty and code - 128 != 2:
                from cowrie.shell import hh_shell as _HH
                note = _HH._SIGNAMES.get(code - 128, "")
            elif not sh.interactive and parent_tty:
                # a foreground child killed by SIGINT: the interactive shell acts as if ^C was pressed
                note = ""
                par = [s for s in _shells(self.protocol) if getattr(s, "interactive", False) and s is not sh]
                if par:
                    from cowrie.shell import hh_r9 as _hh9
                    _hh9.abort_line(par[-1])
                    sh.__dict__["hh_exit_note"] = "\n"
            splice_handler(sh, act or ":", status=code, keep_status=False, then=f"exit {code}")
            if note:
                _note_on_exit(sh, note + "\n")
            self.callLater(0, self.exit)
            return
    except Exception:
        pass
    return _o_kill_die(self, code)


def _note_on_exit(sh, text):
    """Write `text` to the terminal once `sh` has left the cmdstack (the parent's job report)."""
    sh.__dict__["hh_exit_note"] = text


_o_exit_shell = None


_kf.Command_kill.run = _kill_run
_kf.Command_kill._die = _kill_die

# ---- EXIT traps: `exit`, end of a script / bash -c / subshell, ^D
from cowrie.commands import bash as _bashcmd  # noqa: E402
from cowrie.shell import honeypot as _hp  # noqa: E402

_o_exit_call = _bashcmd.Command_exit.call


def _exit_call(self):
    try:
        shell = self.protocol.cmdstack[-2]
        tr = own_traps(shell)
        act = tr.get("EXIT")
    except Exception:
        act = None
    if act is None:
        return _o_exit_call(self)
    del tr["EXIT"]
    if type(self) is not _bashcmd.Command_exit and not shell.is_login_shell:
        return _o_exit_call(self)  # logout in a non-login shell: the error path
    self.errorWrite(shell.exit_notice())
    code = getattr(shell, "last_exit_code", 0)
    if self.args:
        try:
            code = int(self.args[0]) & 0xFF
        except ValueError:
            self.errorWrite(f"{self.shell.error_prefix()}exit: {self.args[0]}: numeric argument required\n")
            code = 2
    shell.__dict__["hh_no_exit_notice"] = True
    self.exit_code = code
    if act:
        splice_handler(shell, act, status=code, keep_status=False, then=f"exit {code}")
    else:
        splice_handler(shell, ":", status=code, keep_status=False, then=f"exit {code}")


_bashcmd.Command_exit.call = _exit_call

_o_exit_notice = _hp.HoneyPotShell.exit_notice


def _exit_notice(self):
    if self.__dict__.pop("hh_no_exit_notice", False):
        return ""
    return _o_exit_notice(self)


_hp.HoneyPotShell.exit_notice = _exit_notice

_o_exit_shell = _hp.HoneyPotShell.exit_shell


def _exit_shell(self, code):
    note = self.__dict__.pop("hh_exit_note", None)
    r = _o_exit_shell(self, code)
    if note:
        try:
            self.protocol.terminal.write(note.encode())
        except Exception:
            pass
    return r


_hp.HoneyPotShell.exit_shell = _exit_shell

_o_finish = _hp.HoneyPotShell._finish


def _finish(self):
    try:
        tr = self.__dict__.get("hh_traps")
        if tr and "EXIT" in tr and not self.interactive and \
                (not self.reads_stdin or (self.stdin_eof and not self._pending)):
            act = tr.pop("EXIT")
            if act:
                splice_handler(self, act)
                self._advance()
                return
    except Exception:
        pass
    return _o_finish(self)


_hp.HoneyPotShell._finish = _finish

_o_eof = _hp.HoneyPotShell.eofReceived


def _eof(self):
    try:
        tr = self.__dict__.get("hh_traps")
        if tr and tr.get("EXIT") and not self._pending and self.interactive:
            act = tr.pop("EXIT")
            self.stdin_eof = True
            if notice := self.exit_notice():
                self._write_shell_error(notice.encode())
            self.__dict__["hh_no_exit_notice"] = True
            code = self.last_exit_code
            splice_handler(self, act, status=code, keep_status=False, then=f"exit {code}")
            self._advance()
            return
    except Exception:
        pass
    return _o_eof(self)


_hp.HoneyPotShell.eofReceived = _eof


# =========================================================================================== 5. timeout(1)
TIMEOUT_HELP = """Usage: timeout [OPTION] DURATION COMMAND [ARG]...
  or:  timeout [OPTION]
Start COMMAND, and kill it if still running after DURATION.

Mandatory arguments to long options are mandatory for short options too.
      --preserve-status
                 exit with the same status as COMMAND, even when the
                   command times out
      --foreground
                 when not running timeout directly from a shell prompt,
                   allow COMMAND to read from the TTY and get TTY signals;
                   in this mode, children of COMMAND will not be timed out
  -k, --kill-after=DURATION
                 also send a KILL signal if COMMAND is still running
                   this long after the initial signal was sent
  -s, --signal=SIGNAL
                 specify the signal to be sent on timeout;
                   SIGNAL may be a name like 'HUP' or a number;
                   see 'kill -l' for a list of signals
  -v, --verbose  diagnose to stderr any signal sent upon timeout
      --help        display this help and exit
      --version     output version information and exit

DURATION is a floating point number with an optional suffix:
's' for seconds (the default), 'm' for minutes, 'h' for hours or 'd' for days.
A duration of 0 disables the associated timeout.

Upon timeout, send the TERM signal to COMMAND, if no other SIGNAL specified.
The TERM signal kills any process that does not block or catch that signal.
It may be necessary to use the KILL signal, since this signal can't be caught.

EXIT status:
  124  if COMMAND times out, and --preserve-status is not specified
  125  if the timeout command itself fails
  126  if COMMAND is found but cannot be invoked
  127  if COMMAND cannot be found
  137  if COMMAND (or timeout itself) is sent the KILL (9) signal (128+9)
  -    the exit status of COMMAND otherwise

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Report any translation bugs to <https://translationproject.org/team/>
Full documentation <https://www.gnu.org/software/coreutils/timeout>
or available locally via: info '(coreutils) timeout invocation'
"""
_T_LONG = {"--preserve-status": "P", "--foreground": "F", "--kill-after": "k", "--signal": "s", "--verbose": "v",
           "--help": "H", "--version": "V"}
_IGNORED_BY_DEFAULT = (0, 17, 18, 19, 20, 21, 22, 23, 28)  # sleep & co. survive these


def _duration(s):
    m = re.fullmatch(r"\s*(\d+\.?\d*|\.\d+)([smhd]?)", s or "")
    if not m:
        return None
    return float(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def _timeout_sig(spec):
    s = str(spec).strip()
    if s.isdigit():
        n = int(s)
        return n if (n == 0 or n in _kf.SIGS) else None
    return _kf.sig_num(s)


def _timeout_run(self):
    a = list(self.args)
    sig, kill_after, preserve, verbose = 15, 0.0, False, False

    def bad(msg):
        self.errorWrite(f"timeout: {msg}\nTry 'timeout --help' for more information.\n")
        self.exit(125)
        return True

    while a and a[0].startswith("-") and a[0] != "-":
        x = a.pop(0)
        if x == "--":
            break
        if x.startswith("--"):
            name, eq, val = x.partition("=")
            hits = [k for k in _T_LONG if k.startswith(name)]
            if len(hits) != 1:
                if len(hits) > 1:
                    return bad(f"option '{name}' is ambiguous; possibilities:" + "".join(f" '{h}'" for h in hits))
                return bad(f"unrecognized option '{x}'")
            k = _T_LONG[hits[0]]
            if k in "ks":
                if not eq:
                    if not a:
                        return bad(f"option '{hits[0]}' requires an argument")
                    val = a.pop(0)
            elif eq:
                return bad(f"option '{hits[0]}' doesn't allow an argument")
            opts = [(k, val)]
        else:
            opts = []
            j = 1
            while j < len(x):
                c = x[j]
                if c in "ks":
                    val = x[j + 1:]
                    if not val:
                        if not a:
                            return bad(f"option requires an argument -- '{c}'")
                        val = a.pop(0)
                    opts.append((c, val))
                    break
                if c == "v":
                    opts.append(("v", ""))
                    j += 1
                    continue
                return bad(f"invalid option -- '{c}'")
        for k, val in opts:
            if k == "s":
                n = _timeout_sig(val)
                if n is None:
                    return bad(f"'{val}': invalid signal")
                sig = n
            elif k == "k":
                d = _duration(val)
                if d is None:
                    return bad(f"invalid time interval '{val}'")
                kill_after = d
            elif k == "P":
                preserve = True
            elif k == "v":
                verbose = True
            elif k == "H":
                self.write(TIMEOUT_HELP)
                self.exit(0)
                return True
            elif k == "V":
                self.write("timeout (GNU coreutils) 9.1\nCopyright (C) 2022 Free Software Foundation, Inc.\n"
                           "License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n"
                           "This is free software: you are free to change and redistribute it.\n"
                           "There is NO WARRANTY, to the extent permitted by law.\n\nWritten by Padraig Brady.\n")
                self.exit(0)
                return True
    if len(a) < 2:
        return bad("missing operand" if not a else f"missing operand after '{a[0]}'")
    secs = _duration(a[0])
    if secs is None:
        return bad(f"invalid time interval '{a[0]}'")
    cmd, cargs = a[1], a[2:]
    # what happens at the deadline
    ign = None
    if sig in _IGNORED_BY_DEFAULT:
        if not kill_after:
            ign = (secs, 0 if preserve else 124)  # the command shrugs the signal off and runs to its end -> 124
            secs = 0.0
            plan = None
        else:
            secs, plan = secs + kill_after, ("KILL", 137, [sig, 9])
    else:
        rc = 137 if sig == 9 else (128 + sig if preserve else 124)
        plan = ("KILL" if sig == 9 else _kf.SIGS.get(sig, str(sig)), rc, [sig])

    def notices():
        out = ""
        if verbose:
            for s in plan[2]:
                out += f"timeout: sending signal {_kf.SIGS.get(s, s) if s else 0} to command '{cmd}'\n"
        return out

    def killed_note(top):
        try:
            if plan[1] == 137 and getattr(top, "interactive", False):
                return "Killed\n"
        except Exception:
            pass
        return ""

    if cmd == "sleep" and cargs and secs and plan is not None:
        sm = re.fullmatch(r"(\d+\.?\d*|\.\d+)([smhd]?)", cargs[0])
        if sm:
            sl = float(sm.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[sm.group(2)]
            if sl > secs:
                def fire():
                    msg = notices()
                    try:
                        top = self.protocol.cmdstack[self.protocol.cmdstack.index(self) - 1]
                    except Exception:
                        top = None
                    msg += killed_note(top)
                    if msg:
                        self.errorWrite(msg)
                    self.exit(plan[1])
                self.callLater(secs, fire)
                return True
    if ign is not None and cmd == "sleep" and cargs and ign[0]:
        sm = re.fullmatch(r"(\d+\.?\d*|\.\d+)([smhd]?)", cargs[0])
        if sm:
            sl = float(sm.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[sm.group(2)]
            if sl > ign[0]:
                if verbose:
                    self.callLater(ign[0], self.errorWrite, f"timeout: sending signal {_kf.SIGS.get(sig, sig) if sig else 0} "
                                                            f"to command '{cmd}'\n")
                self.callLater(sl, self.exit, ign[1])
                return True
    cls = self.protocol.getCommand(cmd, self.environ.get("PATH", "/usr/bin:/bin").split(":"), self.cwd)
    if cls is None:
        self.errorWrite(f"timeout: failed to run command '{cmd}': No such file or directory\n")
        self.exit(127)
        return True
    if plan is None:
        self.exec_command(self.pp, cls, *cargs)
        return True
    _deadline(self, secs, cmd, cls, cargs, plan[1], notices, killed_note)
    return True


def _deadline(cmd, secs, name, cls, cargs, rc, notices, killed_note):
    """hh_r11.run_with_deadline with the right exit status (124 / 137 / 128+sig) and timeout's own messages."""
    from cowrie.shell import hh_r11 as _r11
    try:
        cmd.pp.argv0 = name
    except Exception:
        pass
    stack = cmd.protocol.cmdstack
    try:
        base = stack[stack.index(cmd) - 1] if stack.index(cmd) > 0 else None
    except ValueError:
        base = None
    cmd.exec_command(cmd.pp, cls, *cargs)
    if base is None or base not in stack or secs <= 0:
        return
    i = stack.index(base)
    if len(stack) <= i + 1:
        return
    first = stack[i + 1]
    from twisted.internet import reactor

    def fire():
        if first not in stack:
            return
        try:
            if getattr(cmd.protocol, "terminal", None) is None or getattr(cmd.protocol.terminal, "transport", 1) is None:
                for x in list(stack):
                    _r11._kill(x)
                return
        except Exception:
            return
        try:
            msg = notices()
            if msg:
                cmd.protocol.terminal.write(msg.encode())
        except Exception:
            pass
        j = stack.index(first)
        for x in reversed(stack[j:]):
            _r11._kill(x)
            try:
                stack.remove(x)
            except ValueError:
                pass
        if stack:
            top = stack[-1]
            try:
                note = killed_note(top)
                if note:
                    cmd.protocol.terminal.write(note.encode())
            except Exception:
                pass
            top.last_exit_code = rc
            try:
                top.resume()
            except Exception:
                pass
    try:
        first._r11_tdl = reactor.callLater(secs, fire)
    except Exception:
        pass


try:
    from cowrie.commands import sysextra as _sx

    _sx.Command_timeout.run = _timeout_run
except Exception:
    pass
