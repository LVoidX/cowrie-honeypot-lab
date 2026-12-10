"""lab realism patch: shell r11 (round 11, 2026-12-10).

Runtime helpers (installed as src/cowrie/shell/hh_r11.py) and, run as a script from /home/cowrie/cowrie, the
idempotent edits that hook them into bashparse.py / parser.py / pipe.py / honeypot.py / hh_r9.py / read.py.

* redirections bash accepts that the grammar rejected: `<>` (read-write), `<&N` / `<&-`, `>|`, named fds
  `{var}>file` / `{var}<file` / `{var}>&-` (fd >= 10 stored in $var), and `cmd1 |& cmd2` (= 2>&1 |)
* an input redirection on an fd other than 0 (`exec 3<f`) no longer replaces the shell's stdin; `read -u N`
* /dev/tcp/HOST/PORT and /dev/udp/HOST/PORT as bash does them: DNS failure, "Connection refused" on a closed local
  port, the SYN timeout (~127 s, ^C-able, killed by `timeout`) behind the egress firewall, UDP always "connects".
  Nothing ever leaves the honeypot: a "successful" connect is /dev/null.
* timeout(1) as a real deadline for any command (helper `run_with_deadline`, used by sysextra's Command_timeout)
"""
from __future__ import annotations

import ipaddress
import random
import re
import time

_NAMED = re.compile(r"^\{([_a-zA-Z][_a-zA-Z0-9]*)\}(.*)$")
_NEWOP = re.compile(r"^(\d*)(<>|<&|>\|)(.*)$")
_DNS_NAME = re.compile(r"(?=.{1,253}\.?$)([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\.?")
SERVICES = {"http": 80, "https": 443, "ssh": 22, "domain": 53, "ftp": 21, "smtp": 25, "telnet": 23, "rsync": 873,
            "ntp": 123, "imap": 143, "pop3": 110, "mysql": 3306, "postgresql": 5432, "www": 80, "dns": None}
LISTEN_TCP = {22, 873}          # sshd, rsyncd (see ss / netstat)
LISTEN_LO_TCP = {25}            # exim on loopback only
METADATA = "169.254.169.254"
EGRESS_TCP = {80, 443}          # the only outbound TCP the security list allows
SYN_TIMEOUT = (127.0, 131.5)    # tcp_syn_retries=6


# ====================================================================================== redirection tokens
def _free_fd(sh, ops) -> int:
    used = set(getattr(sh, "fds", None) or {})
    used |= {o.get("fd") for o in ops}
    fd = 10
    while fd in used:
        fd += 1
    return fd


def redirs(sh, tokens):
    """parse_redirections() with the operators the stock parser does not know. Tokens are split into runs the
    stock parser handles and the new operators, so the order of all redirections is kept."""
    from cowrie.shell.parser import Field
    parse = sh.parser.parse_redirections
    cleaned, ops, seg = [], [], []

    def flush():
        if seg:
            c, o = parse(list(seg))
            cleaned.extend(c)
            ops.extend(o)
            seg.clear()

    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if not isinstance(tok, str) or isinstance(tok, Field):
            seg.append(tok)
            i += 1
            continue
        nxt = tokens[i + 1] if i + 1 < n else None
        m = _NAMED.match(tok)
        if m and m.group(2)[:1] in ("<", ">"):
            var, rest = m.group(1), m.group(2)
            target = nxt
            if rest in (">&", "<&") and target == "-":
                v = str(sh.environ.get(var, ""))
                if v.isdigit():
                    flush()
                    ops.append({"type": "close", "fd": int(v)})
                    i += 2
                    continue
                seg.extend([tok, nxt])
                i += 2
                continue
            flush()
            fd = _free_fd(sh, ops)
            sh.environ[var] = str(fd)
            tok = f"{fd}{rest}"
            mm = _NEWOP.match(tok)
            if not mm:
                seg.append(tok)
                i += 1
                continue
        mm = _NEWOP.match(tok)
        if mm:
            fdt, op, inline = mm.groups()
            target = inline or nxt
            if target is None:
                seg.append(tok)
                i += 1
                continue
            flush()
            used = 1 if inline else 2
            if op == ">|":
                ops.append({"type": "file", "fd": int(fdt) if fdt else 1, "target": target, "append": False})
            elif op == "<>":
                ops.append({"type": "rw", "fd": int(fdt) if fdt else 0, "target": target})
            else:  # <&
                fd = int(fdt) if fdt else 0
                t = str(target)
                if t == "-":
                    ops.append({"type": "close", "fd": fd})
                elif t.isdigit():
                    ops.append({"type": "dupin", "fd": fd, "target": int(t)})
                else:
                    ops.append({"type": "ambig", "fd": fd, "target": t})
            i += used
            continue
        seg.append(tok)
        i += 1
    flush()
    return cleaned, ops


def pipe_op(pp, op):
    """pipe.py _setup_redirections for the new op types: False = failed (error written), a str path / bytes =
    the command's stdin, None = nothing for stdin."""
    from cowrie.shell import pipe as P
    t = op["type"]
    fd = op["fd"]
    if t == "ambig":
        pp._emit_redirection_error(f"{pp.error_prefix}{op['target']}: ambiguous redirect\n")
        return False
    if t == "dupin":
        src = pp.targets.get(op["target"])
        if src is None:
            pp._emit_redirection_error(f"{pp.error_prefix}{op['target']}: Bad file descriptor\n")
            return False
        pp.targets[fd] = src
        if fd != 0:
            return None
        kind, val = src[0], src[1]
        if kind == P.FD_FILE_INPUT and isinstance(val, str) and val != "<<":
            return pp.protocol.fs.resolve_path(val, pp.cwd)
        if kind == P.FD_FILE and isinstance(val, dict) and val.get("virtual"):
            return val["virtual"]
        if kind == P.FD_DEVNULL:
            return b""
        return None
    if t == "rw":
        target = op["target"]
        path = pp.protocol.fs.resolve_path(target, pp.cwd)
        exists = pp.protocol.fs.exists(path)
        if exists and pp.protocol.fs.isdir(path):
            pp._emit_redirection_error(f"{pp.error_prefix}{target}: Is a directory\n")
            return False
        if path == "/dev/null":
            pp.targets[fd] = (P.FD_DEVNULL, None) if fd else (P.FD_FILE_INPUT, target)
            return b"" if fd == 0 else None
        if exists and not pp.protocol.fs.perm_check(path, pp.user, "r"):
            pp._emit_redirection_error(f"{pp.error_prefix}{target}: Permission denied\n")
            return False
        info = pp._prepare_output_file(target, True)  # creates it if missing, never truncates
        if info is None:
            return False
        if fd == 0:
            pp.targets[0] = (P.FD_FILE_INPUT, target)
            return path
        pp.targets[fd] = (P.FD_DEVNULL, None) if info.get("devnull") else (P.FD_FILE, info)
        return None
    return None


# ====================================================================================== read -u
def read_u(cmd, optlist) -> bool:
    fdarg = None
    for o, a in optlist:
        if o == "-u":
            fdarg = a
    if fdarg is None:
        return False
    sh = cmd.shell
    if not re.fullmatch(r"\d+", fdarg or ""):
        cmd.errorWrite(f"{sh.error_prefix()}read: {fdarg}: invalid file descriptor specification\n")
        cmd.fail(1)
        return True
    fd = int(fdarg)
    if fd == 0:
        return False
    targets = getattr(cmd.pp, "targets", None) or {}
    ent = targets.get(fd)
    if ent is None:
        cmd.errorWrite(f"{sh.error_prefix()}read: {fd}: invalid file descriptor: Bad file descriptor\n")
        cmd.fail(1)
        return True
    from cowrie.shell import pipe as P
    data = b""
    path = None
    if ent[0] == P.FD_FILE_INPUT and isinstance(ent[1], str) and ent[1] != "<<":
        path = cmd.protocol.fs.resolve_path(ent[1], cmd.cwd)
    elif ent[0] == P.FD_FILE and isinstance(ent[1], dict) and ent[1].get("virtual"):
        path = ent[1]["virtual"]
    elif ent[0] in (P.FD_DEVNULL,):
        path = None
    else:  # the terminal / a pipe: read the live line like fd 0
        return False
    reg = cmd.protocol.__dict__.setdefault("_r11_fdpos", {})
    key = id(ent)
    pos = reg.get(key, (ent, 0))[1]
    if path is not None:
        try:
            data = bytes(cmd.protocol.fs.file_contents(path) or b"")[pos:]
        except Exception:
            data = b""
    cmd.shared_input = False
    from cowrie.shell import hh_r9 as _hh9
    cmd.chars = []
    if not data:
        cmd.finish(1)
        return True
    line, complete, rest = _hh9.read_take(cmd, data)
    reg[key] = (ent, pos + len(data) - len(rest))
    while len(reg) > 64:
        reg.pop(next(iter(reg)))
    cmd.chars = line
    cmd.finish(0 if complete else 1)
    return True


# ====================================================================================== /dev/tcp, /dev/udp
def _netops(ops):
    out = []
    for k, op in enumerate(ops):
        if op.get("type") in ("file", "stdin", "rw"):
            t = str(op.get("target", ""))
            if t.startswith(("/dev/tcp/", "/dev/udp/")):
                out.append(k)
    return out


def _bare_prefix(sh) -> str:
    """sys_error()'s prolog: the shell name, no line number ("bash: connect: ...")."""
    p = sh.error_prefix()
    return re.sub(r"line \d+: $", "", p)


def _decide(sh, proto, ip, port):
    """'ok' | 'refused' | 'timeout' for a connect to ip:port."""
    if proto == "udp":
        return "ok"
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "timeout"
    own = None
    try:
        own = getattr(sh.protocol, "kippoIP", None) or "10.0.3.15"
    except Exception:
        own = "10.0.3.15"
    if a.is_loopback or str(a) in (own, "0.0.0.0", "::"):
        if port in LISTEN_TCP or (port in LISTEN_LO_TCP and a.is_loopback):
            return "ok"
        return "refused"
    if str(a) == METADATA and port == 80:
        return "ok"
    if a.version == 6:
        return "unreach"
    if port in EGRESS_TCP and a.is_global:  # the provider's egress rules pass 80/443 (curl/wget work too)
        return "ok"
    return "timeout"


def net_redirect(sh, ops, orig_tokens) -> bool:
    """Called by _run_expanded after the redirections are parsed. Returns True when it took over the statement
    (an error, or a wait for DNS / the SYN timeout); False to let the command run (possibly with a /dev/tcp
    target swapped for /dev/null after a "successful" connect)."""
    idx = _netops(ops)
    if not idx:
        return False
    done = sh.__dict__.pop("_r11_netok", None) or {}
    for k in idx:
        op = ops[k]
        path = str(op["target"])
        parts = path.split("/")
        # /dev/tcp/HOST/PORT -> ['', 'dev', 'tcp', HOST, PORT]
        if len(parts) != 5 or not parts[3] or not parts[4]:
            continue  # bash opens it as a plain path: "No such file or directory" from the normal code
        if path in done:
            op["target"] = "/dev/null"
            continue
        proto, host, port_s = parts[2], parts[3], parts[4]
        before = ops[:k]
        pfx = sh.error_prefix()
        bare = _bare_prefix(sh)

        def fail(msg, before=before):
            sh.last_exit_code = 1
            try:
                sh._write_shell_error(msg.encode(), before)
            except Exception:
                pass
            sh._advance()

        if port_s.isdigit():
            port = int(port_s)
            if port > 65535:
                fail(f"{pfx}{path}: Invalid argument\n")
                return True
        elif port_s in SERVICES and SERVICES[port_s]:
            port = SERVICES[port_s]
        else:
            fail(f"{bare}{port_s}: Servname not supported for ai_socktype\n{pfx}{path}: Invalid argument\n")
            return True

        ip = None
        try:
            ip = str(ipaddress.ip_address(host))
        except ValueError:
            try:
                from cowrie.commands.netfw import _local_ip
                ip = _local_ip(host)
            except Exception:
                ip = "127.0.0.1" if host == "localhost" else None
        if ip is None and not _DNS_NAME.fullmatch(host):
            fail(f"{bare}{host}: Name or service not known\n{pfx}{path}: Invalid argument\n")
            return True

        def settle(ip, path=path, proto=proto, port=port, fail=fail, hold=None):
            r = _decide(sh, proto, ip, port)
            if r == "ok":
                if hold is not None:
                    hold.leave()
                ok = dict(done)
                ok[path] = True
                sh._r11_netok = ok
                sh._run_expanded(list(orig_tokens))
                return
            if r == "refused":
                if hold is not None:
                    hold.leave()
                fail(f"{bare}connect: Connection refused\n{pfx}{path}: Connection refused\n")
                return
            if r == "unreach":
                if hold is not None:
                    hold.leave()
                fail(f"{bare}connect: Network is unreachable\n{pfx}{path}: Network is unreachable\n")
                return
            # dropped by the egress firewall: SYN retries until the kernel gives up
            h = hold or _hold(sh)

            def timed_out():
                if _gone(sh):
                    return
                h.leave()
                fail(f"{bare}connect: Connection timed out\n{pfx}{path}: Connection timed out\n")
            h.schedule(random.uniform(*SYN_TIMEOUT) - (time.monotonic() - h.t0), timed_out)

        if ip is not None:
            settle(ip)
            return True
        # a DNS name: resolve (the resolver answers; only the connect is dropped)
        h = _hold(sh)
        from twisted.internet import reactor

        def ok(addr, settle=settle, h=h):
            if h.exited or _gone(sh):
                return
            settle(addr, hold=h)

        def bad(_f, h=h, fail=fail, host=host, path=path):
            if h.exited or _gone(sh):
                return
            h.leave()
            fail(f"{bare}{host}: Name or service not known\n{pfx}{path}: Invalid argument\n")
        try:
            d = reactor.resolve(host, timeout=(2, 3))
            d.addCallbacks(ok, bad)
        except Exception:
            bad(None)
        return True
    return False


def _gone(sh) -> bool:
    """The client hung up while we waited (a late timer must not touch the torn-down terminal)."""
    try:
        t = getattr(sh.protocol, "terminal", None)
        return t is None or getattr(t, "transport", 1) is None
    except Exception:
        return True


def _hold(sh):
    from cowrie.shell import hh_r10 as _r10
    h = _r10.Hold(sh, None)
    h.t0 = time.monotonic()
    sh.protocol.cmdstack.append(h)
    return h


# ====================================================================================== timeout(1)
def _kill(x) -> None:
    x.exited = True
    for name in ("kill_worker_on_disconnect", "_cancel_delayed_calls", "cancel"):
        f = getattr(x, name, None)
        if callable(f):
            try:
                f()
            except Exception:
                pass
    t = getattr(x, "_r11_dl", None)
    if t is not None:
        try:
            if t.active():
                t.cancel()
        except Exception:
            pass


def run_with_deadline(cmd, secs: float, name: str, cls, cargs) -> None:
    """exec the command in timeout's place; when it is still running after `secs`, kill it and everything it
    started (child shells, holds, workers) and hand 124 to the shell that ran timeout."""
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
        return  # finished already
    first = stack[i + 1]
    from twisted.internet import reactor

    def fire():
        if first not in stack:
            return
        try:  # session gone (client hung up while the command ran): nothing to resume
            if getattr(cmd.protocol, "terminal", None) is None or getattr(cmd.protocol.terminal, "transport", 1) is None:
                for x in list(stack):
                    _kill(x)
                return
        except Exception:
            return
        j = stack.index(first)
        for x in reversed(stack[j:]):
            _kill(x)
            try:
                stack.remove(x)
            except ValueError:
                pass
        if stack:
            top = stack[-1]
            top.last_exit_code = 124
            try:
                top.resume()
            except Exception:  # torn-down session: never let a late timer print a traceback
                pass
    try:
        first._r11_tdl = reactor.callLater(secs, fire)
    except Exception:
        pass


# ====================================================================================== patch script
if __name__ == "__main__":
    import hashlib
    import pathlib
    import sys

    MARK = "# lab realism patch: shell r11"
    VER = hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest()[:10]
    failed = False

    def patch(path, edits):
        global failed
        p = pathlib.Path(path)
        s = p.read_text()
        bak = p.with_name(p.name + ".orig-r11")
        stamp = f"{MARK} v={VER}"
        if stamp in s:
            print(f"{path}: already patched (r11)")
            return
        if MARK in s:
            s = bak.read_text()
        else:
            bak.write_text(s)
        for old, new, count in edits:
            n = s.count(old)
            if n != count:
                print(f"{path}: anchor found {n}x (want {count}): {old[:80]!r}")
                failed = True
                return
            s = s.replace(old, new)
        s += f"\n{stamp}\n"
        p.write_text(s)
        print(f"{path}: patched (r11)")

    R = "from cowrie.shell import hh_r11 as _r11  # r11"

    patch("src/cowrie/shell/bashparse.py", [
        ("PIPE: /\\|(?!\\|)/\n", "PIPE: /\\|&|\\|(?![|&])/\n", 1),
        ("IO_REDIR: /\\d+(?:>>|>&|>|<<<|<<-|<<(?![<-])|<(?!<))/\n",
         "IO_REDIR: /(?:\\d+|\\{[_a-zA-Z][_a-zA-Z0-9]*\\})(?:>>|>&|>\\||>|<<<|<<-|<<(?![<-])|<>|<&|<(?![<>&]))/\n", 1),
        ("REDIR: />>|>&|&>>|&>|>(?![>&(])|<<<|<<-|<<(?![<-])|<(?![<(])/\n",
         "REDIR: />>|>&|>\\||&>>|&>|>(?![>&(|])|<<<|<<-|<<(?![<-])|<>|<&|<(?![<(>&])/\n", 1),
        ("LITERAL: /(?!#|\\[\\[[ \\t](?=[^\\n]*\\]\\])|\\d+[<>]|",
         "LITERAL: /(?!#|\\[\\[[ \\t](?=[^\\n]*\\]\\])|\\d+[<>]|\\{[_a-zA-Z][_a-zA-Z0-9]*\\}[<>]|", 1),
        ("""            cursor.next()  # "|"
            while self._token_type(cursor.peek()) == "NEWLINE":
""", """            _pt = cursor.next()  # "|"
            if str(getattr(_pt, "value", "")) == "|&":  # lab realism patch: shell r11: |& = 2>&1 |
                _st = stages[-1]
                if isinstance(_st, Command):
                    _st.items.append("2>&1")
                elif isinstance(_st, REDIRECTABLE):
                    if _st.redirections is None:
                        _st.redirections = Command(items=["2>&1"], line=line)
                    else:
                        _st.redirections.items.append("2>&1")
            while self._token_type(cursor.peek()) == "NEWLINE":
""", 1),
    ])

    patch("src/cowrie/shell/pipe.py", [
        ("""                pending_stdin = path
                # Stdin is handled by loading input_data""",
         """                if fd == 0:  # lab realism patch: shell r11: `exec 3<f` is not stdin
                    pending_stdin = path
                # Stdin is handled by loading input_data""", 1),
        ("""            elif op["type"] == "dup":
                fd = op["fd"]
                self.targets[fd] = self.targets[op["target"]]
""", """            elif op["type"] in ("rw", "dupin", "ambig"):  # lab realism patch: shell r11
                from cowrie.shell import hh_r11 as _r11
                _r = _r11.pipe_op(self, op)
                if _r is False:
                    break
                if _r is not None:
                    pending_stdin = _r

            elif op["type"] == "dup":
                fd = op["fd"]
                self.targets[fd] = self.targets[op["target"]]
""", 1),
    ])

    patch("src/cowrie/shell/honeypot.py", [
        ("""        pp = None

        # Probably no reason to be this comprehensive for just PATH...
""", """        pp = None
        _r11_orig = list(cmdAndArgs)  # lab realism patch: shell r11

        # Probably no reason to be this comprehensive for just PATH...
""", 1),
        ("""        args, ops = self.parser.parse_redirections(cmd_tokens)
""", """        """ + R + """
        args, ops = _r11.redirs(self, cmd_tokens)
        if _r11.net_redirect(self, ops, _r11_orig):
            return
""", 1),
        ("""            _, ops = self.parser.parse_redirections(tokens)
            self._run_with_redirections(ops, lambda: self._run_compound(command))
""", """            """ + R + """
            _, ops = _r11.redirs(self, tokens)
            self._run_with_redirections(ops, lambda: self._run_compound(command))
""", 1),
    ])

    patch("src/cowrie/shell/hh_r9.py", [
        ("""        _, ops = sh.parser.parse_redirections(tokens)
        sh._run_with_redirections(ops, run)
""", """        """ + R + """
        _, ops = _r11.redirs(sh, tokens)
        sh._run_with_redirections(ops, run)
""", 1),
    ])

    patch("src/cowrie/commands/read.py", [
        ("""        if _hh9.read_opts(self, optlist):
            return
""", """        if _hh9.read_opts(self, optlist):
            return
        """ + R + """
        if _r11.read_u(self, optlist):
            return
""", 1),
    ])
    sys.exit(1 if failed else 0)
