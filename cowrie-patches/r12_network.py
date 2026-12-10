# lab realism patch, round 12 (2026-12-10): NETWORK + TIMING (sweep-10 #75-78, #82-83, #85-86).
# Installed as src/cowrie/commands/r12_network.py (a command module, loaded after r8cmds/binstubs/devices, before
# netfw). Everything here wraps or overrides other modules at import time; no shared file is edited.
#
#  #75 curl/wget to localhost, 127.x, ::1, the host name and the own address: no "Could not resolve host". Closed
#      ports are refused; sshd (22) and rsyncd (873) answer with their greeting, so curl says "Received HTTP/0.9
#      when not allowed" and wget saves the HTTP/0.9 body, like on the real box. Nothing ever leaves the VM.
#  #76 rsync to the local daemon: the module list from /etc/rsyncd.conf, "@ERROR: Unknown module", and the
#      hosts allow/deny refusal for a real module (exit 5), as rsync 3.2.7's clientserver.c does them.
#  #77 /dev/tcp: nothing listens on 127.0.0.1:25 (exim4 is masked, ss shows no :25), and a connect to sshd/rsyncd
#      delivers their greeting to `head <&3`.
#  #78 ping statistics "time" = first to last probe sent (0 ms for one packet), as iputils prints it.
#  #82 a per-session virtual clock for date / $EPOCHREALTIME / $EPOCHSECONDS: the emulator's own Python time
#      (hh_r10 raw CPU) is taken out and the C-bash cost model (fork+exec, builtins) put in, so
#      `s=$(date +%s%N); true; e=$(date +%s%N)` reads ~1-2 ms instead of 10-50 ms. The lag behind the wall clock
#      is capped (CAP) and is paid back while the shell sits at its prompt.
#  #83 dd from /dev/zero: Broadwell-VM copy speed plus the first touch of dd's buffer (10 MiB in ~2-3 ms).
#  #85 the session drop was the session CPU limit (journal 2026-12-10 21:04:31 "Session CPU limit reached"):
#      `ls -la /var/log/borg` / `tail /var/log/borg/*` rebuilt all three borg logs on every lookup (~10 s CPU on
#      live per command). borg_log() results are now reused for a few seconds.
#  #86 `wait` in an interactive shell prints "[1]+  Done ..." for the jobs it reaped (bash's wait_for() ->
#      notify_and_cleanup()), instead of swallowing the notice.
from __future__ import annotations

import ipaddress
import posixpath
import random
import re
import time as _time

from cowrie.shell.command import HoneyPotCommand

commands = {}

SSH_GREETING = b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10\r\n"
RSYNC_GREETING = b"@RSYNCD: 31.0 sha512 sha256 sha1 md5 md4\n"
# what a client that speaks HTTP gets back before the server hangs up
HTTP_REPLY = {22: SSH_GREETING + b"Invalid SSH identification string.\r\n",
              873: RSYNC_GREETING + b"@ERROR: protocol startup error\n"}
OPEN_TCP = (22, 873)  # = sysextra.SOCKETS (sshd, rsync --daemon on 0.0.0.0 and [::])
LOCAL_NAMES = {"localhost": "127.0.0.1", "localhost.localdomain": "127.0.0.1", "ip6-localhost": "::1",
               "ip6-loopback": "::1"}


def _cur_proto():
    try:
        from cowrie.shell import hh_r10 as R10
        if R10._stack:
            return R10._stack[-1][1]
    except Exception:
        pass
    return None


def _hostname(proto=None) -> str:
    h = getattr(proto, "hostname", None)
    if h:
        return str(h)
    try:
        from cowrie.core.config import CowrieConfig
        return CowrieConfig.get("honeypot", "hostname", fallback="bkp-node-04")
    except Exception:
        return "bkp-node-04"


def _own_ip(proto=None) -> str:
    return str(getattr(proto, "kippoIP", None) or "10.0.3.158")


def local_addr(host: str, proto=None):
    """IP of `host` when it is this box (loopback, own name, own address), else None."""
    h = (host or "").strip("[]").lower().rstrip(".")
    if h in LOCAL_NAMES:
        return LOCAL_NAMES[h]
    hn = _hostname(proto).lower()
    if h in (hn, hn + ".localdomain"):
        return "127.0.1.1"
    try:
        a = ipaddress.ip_address(h)
    except ValueError:
        return None
    if a.is_loopback or str(a) in ("0.0.0.0", "::", _own_ip(proto)):
        return str(a)
    return None


def is_open(ip: str, port: int) -> bool:
    return port in OPEN_TCP


# ============================================================================== #82 virtual session clock
CAP = 3.0       # seconds the session clock may lag the wall clock at most
PAYBACK = 0.5   # share of the idle time at the prompt used to pay the lag back
FLOOR = -0.02  # may run this far AHEAD of the wall clock when the emulator is faster than the C-bash model


# hh_r10 charges thread CPU; on the throttled live VM (1/8 OCPU, steal) a busy reactor turn takes several times its CPU
# in wall time. STEAL = wall/CPU of the shell-work turns (EWMA), applied to the raw time taken out of the clock.
STEAL = [1.0]
_busy = [0.0, 0.0]


def _install_steal():
    try:
        from cowrie.shell import hh_r10 as R10
    except Exception:
        return
    if getattr(R10, "_r12_steal", False):
        return
    _push, _pop = R10.push, R10.pop

    def push(kind, proto, _push=_push):
        if not R10._stack:
            _busy[0], _busy[1] = _time.perf_counter(), _time.thread_time()
        return _push(kind, proto)

    def pop(_pop=_pop):
        r = _pop()
        if not R10._stack and _busy[0]:
            w, c = _time.perf_counter() - _busy[0], _time.thread_time() - _busy[1]
            _busy[0] = 0.0
            if c > 0.003 and w > 0 and w < 2.0:
                STEAL[0] = min(4.0, max(1.0, 0.95 * STEAL[0] + 0.05 * min(6.0, w / c)))
        return r
    R10.push, R10.pop = push, pop
    R10._r12_steal = True


_install_steal()


def _clk(proto) -> dict | None:
    if proto is None:
        return None
    st = proto.__dict__.get("r12_clk")
    if st is None:
        st = proto.__dict__["r12_clk"] = {"raw": None, "model": 0.0, "D": 0.0, "last": 0, "prompt": None, "lm": 0.0}
    return st


def _lag(proto) -> float:
    """Seconds the session clock is behind the wall clock right now (updates the bookkeeping)."""
    st = _clk(proto)
    if st is None:
        return 0.0
    try:
        from cowrie.shell import hh_r10 as R10
        t = R10.totals(proto)
        a = R10.acct(proto)
        raw = float(t[4])
        # paced fast loops (vu/vs, kvu/kvs) really waited their virtual time: not part of the cost to add back
        model = float(t[0] + t[1] + t[2] + t[3]) - (a["vu"] + a["vs"] + a["kvu"] + a["kvs"])
    except Exception:
        return st["D"]
    if st["raw"] is not None:
        st["D"] = min(CAP, max(FLOOR, st["D"] + (raw - st["raw"]) * STEAL[0] - (model - st["model"])))
    st["raw"], st["model"] = raw, model
    return st["D"]


def vtime_ns(proto=None) -> int:
    proto = proto if proto is not None else _cur_proto()
    real = _time.time_ns()
    st = _clk(proto)
    if st is None:
        return real
    v = real - int(_lag(proto) * 1e9)
    if st["last"]:
        # never less than the modelled cost since the previous read (fork+exec of date etc.)
        lo = st["last"] + int(max(0.0, st["model"] - st["lm"]) * 1e9) + random.randint(900, 2500)
        if v < lo:
            st["D"] = max(FLOOR, st["D"] - (lo - v) / 1e9)
            v = lo
    st["last"], st["lm"] = v, st["model"]
    return v


def vtime(proto=None) -> float:
    return vtime_ns(proto) / 1e9


class _VTimeModule:
    """`time` for modules whose clock reads should be session-virtual (date)."""

    def __getattr__(self, name):
        return getattr(_time, name)

    def time(self):
        return vtime()

    def time_ns(self):
        return vtime_ns()

    def gmtime(self, secs=None):
        return _time.gmtime(vtime() if secs is None else secs)

    def localtime(self, secs=None):
        return _time.localtime(vtime() if secs is None else secs)

    def strftime(self, fmt, t=None):
        return _time.strftime(fmt, _time.localtime(vtime()) if t is None else t)

    def ctime(self, secs=None):
        return _time.ctime(vtime() if secs is None else secs)


def _install_clock():
    try:
        from cowrie.commands import textfix as TF
        if not isinstance(getattr(TF, "time", None), _VTimeModule):
            TF.time = _VTimeModule()
    except Exception:
        pass
    try:
        from cowrie.shell import honeypot as HP
        orig = HP._hh_dynamic_var
        if not getattr(orig, "_r12", False):
            def _dyn(shell, name, _orig=orig):
                if name in ("EPOCHREALTIME", "EPOCHSECONDS"):
                    try:
                        ns = vtime_ns(shell.protocol)
                        if name == "EPOCHSECONDS":
                            return str(ns // 1_000_000_000)
                        return f"{ns // 1_000_000_000}.{(ns % 1_000_000_000) // 1000:06d}"
                    except Exception:
                        pass
                return _orig(shell, name)
            _dyn._r12 = True
            HP._hh_dynamic_var = _dyn
        Sh = HP.HoneyPotShell
        if not getattr(Sh, "_r12_clock", False):
            _sp, _lr = Sh.showPrompt, Sh.lineReceived

            def showPrompt(self, _sp=_sp):
                try:
                    st = self.protocol.__dict__.get("r12_clk")
                    if st is not None and self.protocol.cmdstack and self.protocol.cmdstack[0] is self:
                        st["prompt"] = _time.time()
                except Exception:
                    pass
                return _sp(self)

            def lineReceived(self, line, _lr=_lr):
                try:
                    st = self.protocol.__dict__.get("r12_clk")
                    if st is not None and st.get("prompt") is not None and st["D"] > 0:
                        idle = max(0.0, _time.time() - st["prompt"])
                        st["D"] = max(0.0, st["D"] - idle * PAYBACK)
                        st["prompt"] = None
                except Exception:
                    pass
                return _lr(self, line)
            Sh.showPrompt, Sh.lineReceived = showPrompt, lineReceived
            Sh._r12_clock = True
    except Exception:
        pass


_install_clock()


# ============================================================================== #75 curl / wget to this box
def _url_parts(url: str):
    m = re.match(r"^(?:([A-Za-z][A-Za-z0-9+.-]*)://)?(?:[^@/]*@)?(\[[^\]]*\]|[^/:?#]*)(?::(\d*))?([^?#]*)(\?[^#]*)?", url)
    if not m:
        return None
    scheme = (m.group(1) or "http").lower()
    host = m.group(2)
    port = int(m.group(3)) if m.group(3) else (443 if scheme == "https" else 80)
    return scheme, host, port, m.group(4) or "/", m.group(5) or ""


class _Local(tuple):
    """r8cmds._imds_url() result for a URL on this box: unpacks like (scheme, port, path, query)."""
    host = ""
    ip = ""


try:
    from cowrie.commands import r8cmds as R8
except Exception:  # pragma: no cover
    R8 = None

if R8 is not None and not getattr(R8, "_r12_net", False):
    _orig_imds_url = R8._imds_url

    def _imds_url(url: str):
        r = _orig_imds_url(url)
        if r is not None:
            return r
        p = _url_parts(url)
        if p is None or p[0] not in ("http", "https"):
            return None
        ip = local_addr(p[1], _cur_proto())
        if ip is None:
            return None
        t = _Local((p[0], p[2], p[3], p[4]))
        t.host = p[1].strip("[]")
        t.ip = ip
        return t
    R8._imds_url = _imds_url

    # ---------------------------------------------------------------- curl
    _orig_curl_imds = R8.Command_curl._imds

    def _curl_imds(self, url, info):
        if not isinstance(info, _Local):
            return _orig_curl_imds(self, url, info)
        scheme, port, path, query = info
        host, ip = info.host, info.ip
        self.url = url.encode("utf-8", "replace")
        self.currentlength = 0
        self.host, self.port = host, port
        fl = self.hh_flags
        verbose = "v" in fl
        say = (lambda s: HoneyPotCommand.errorWrite(self, s)) if verbose else (lambda s: None)
        shown = f"[{host}]" if ":" in host else host
        # curl resolves "localhost" itself: 127.0.0.1 and ::1 (both tried, v4 first)
        tries = ["127.0.0.1", "::1"] if host.lower() in ("localhost", "localhost.localdomain") else [ip]
        ms = random.randint(0, 1)
        if not is_open(ip, port):
            for a in tries:
                say(f"*   Trying {('[' + a + ']') if ':' in a else a}:{port}...\n"
                    f"* connect to {a} port {port} failed: Connection refused\n")
            say(f"* Failed to connect to {host} port {port} after {ms} ms: Couldn't connect to server\n"
                "* Closing connection 0\n")
            self.errorWrite(f"curl: (7) Failed to connect to {host} port {port} after {ms} ms: Couldn't connect to server\n")
            self.exit(7)
            return None
        a = tries[0]
        say(f"*   Trying {('[' + a + ']') if ':' in a else a}:{port}...\n"
            f"* Connected to {host} ({a}) port {port} (#0)\n")
        if scheme == "https":
            say("* ALPN: offers h2,http/1.1\n} [5 bytes data]\n* TLSv1.3 (OUT), TLS handshake, Client hello (1):\n"
                "} [512 bytes data]\n* error:0A00010B:SSL routines::wrong version number\n* Closing connection 0\n")
            self.errorWrite("curl: (35) error:0A00010B:SSL routines::wrong version number\n")
            self.exit(35)
            return None
        head = "I" in fl
        ua = next((h.split(":", 1)[1].strip() for h in self.hh_hdrs if h.lower().startswith("user-agent:")),
                  "curl/7.88.1")
        hp = shown if port == 80 else f"{shown}:{port}"
        say(f"> {'HEAD' if head else 'GET'} {path}{query} HTTP/1.1\n> Host: {hp}\n> User-Agent: {ua}\n> Accept: */*\n"
            + "".join(f"> {h}\n" for h in self.hh_hdrs if not h.lower().startswith(("user-agent:", "host:")))
            + "> \n* Received HTTP/0.9 when not allowed\n* Closing connection 0\n")
        self.errorWrite("curl: (1) Received HTTP/0.9 when not allowed\n")
        self.exit(1)
        return None
    R8.Command_curl._imds = _curl_imds

    # ---------------------------------------------------------------- wget
    _orig_wget_imds = R8.Command_wget._imds

    def _wget_imds(self, keep, urls):
        url = urls[0]
        info = R8._imds_url(url)
        if not isinstance(info, _Local):
            return _orig_wget_imds(self, keep, urls)
        scheme, port, path, query = info
        host, ip = info.host, info.ip
        o = dict(quiet="-q" in keep, out=None, pfx=None)
        i = 0
        while i < len(keep):
            if keep[i] in ("-O", "-P") and i + 1 < len(keep):
                o["out" if keep[i] == "-O" else "pfx"] = keep[i + 1]
                i += 2
                continue
            i += 1
        full = url if "://" in url else "http://" + url
        if full.split("://", 1)[1].find("/") < 0:
            full += "/"
        self.hh_quiet = o["quiet"]
        say = (lambda s: None) if o["quiet"] else (lambda s: HoneyPotCommand.errorWrite(self, s))
        stamp = lambda: _time.strftime("%Y-%m-%d %H:%M:%S", _time.localtime())  # noqa: E731
        say(f"--{stamp()}--  {full}\n")
        named = not re.fullmatch(r"[\d.]+|\[?[0-9a-fA-F:]+\]?", host)
        if named:
            say(f"Resolving {host} ({host})... {ip}\n")
            where = f"{host} ({host})|{ip}|:{port}"
        else:
            where = f"{ip}:{port}" if ":" not in ip else f"[{ip}]:{port}"
        if not is_open(ip, port):
            say(f"Connecting to {where}... failed: Connection refused.\n")
            HoneyPotCommand.exit(self, 4)
            return None
        say(f"Connecting to {where}... connected.\n")
        if scheme == "https":
            say("Unable to establish SSL connection.\n")
            HoneyPotCommand.exit(self, 4)
            return None
        body = HTTP_REPLY.get(port, b"")
        say("HTTP request sent, awaiting response... 200 No headers, assuming HTTP/0.9\nLength: unspecified\n")
        dest = o["out"]
        if dest is None:
            name = path.split("/")[-1] or "index.html"
            dest = name if not o["pfx"] else posixpath.join(o["pfx"], name)
            base, k = dest, 0
            while self.fs.exists(self.fs.resolve_path(dest, self.cwd)):
                k += 1
                dest = f"{base}.{k}"
        say(f"Saving to: ‘{'STDOUT' if dest == '-' else dest}’\n\n")
        if dest == "-":
            self.writeBytes(body)
        else:
            err = R8._imds_save(self, dest, body)
            if err:
                HoneyPotCommand.errorWrite(self, f"{dest}: {err}\n")
                HoneyPotCommand.exit(self, 3)
                return None
        n = len(body)
        bar = posixpath.basename(dest) if dest != "-" else "-"
        bar = (bar[:15] + "...") if len(bar) > 18 else bar
        say(f"{bar:<19}     [ <=>                ] {n:>7}  --.-KB/s    in 0s      \n\n")
        rate = f"{random.uniform(1.5, 9.9):.2f} MB/s"
        if dest == "-":
            say(f"{stamp()} ({rate}) - written to stdout [{n}]\n\n")
        else:
            say(f"{stamp()} ({rate}) - ‘{dest}’ saved [{n}]\n\n")
        HoneyPotCommand.exit(self, 0)
        return None
    R8.Command_wget._imds = _wget_imds
    R8._r12_net = True


# ============================================================================== #76 rsync to the local daemon
def _rsyncd_modules(fs) -> list:
    """[(name, params)] of /etc/rsyncd.conf; the global section's params are every module's defaults."""
    try:
        text = fs.file_contents("/etc/rsyncd.conf").decode("utf-8", "replace")
    except Exception:
        return []
    glob, mods, cur = {}, [], None
    for line in text.splitlines():
        s = line.strip()
        if not s or s[0] in "#;":
            continue
        m = re.match(r"^\[(.+)\]$", s)
        if m:
            cur = (m.group(1).strip(), dict(glob))
            mods.append(cur)
            continue
        k, eq, v = s.partition("=")
        if not eq:
            continue
        k = " ".join(k.lower().split())
        (cur[1] if cur else glob)[k] = v.strip()
        if cur is None:
            for _n, p in mods:
                p.setdefault(k, v.strip())
    return mods


def _host_ok(params, ip: str) -> bool:
    def match(pats):
        for p in pats.replace(",", " ").split():
            if p == "*" or p == ip:
                return True
            try:
                if ipaddress.ip_address(ip) in ipaddress.ip_network(p, strict=False):
                    return True
            except ValueError:
                pass
        return False
    allow, deny = params.get("hosts allow"), params.get("hosts deny")
    if allow and match(allow):
        return True
    if deny and match(deny):
        return False
    return not allow


def _daemon_target(spec: str):
    """'host::mod/path' / 'rsync://host[:port]/mod/path' -> (host, port|None, module)."""
    m = re.match(r"^rsync://(?:[^@/]+@)?(\[[^\]]+\]|[^/:]+)(?::(\d+))?/?([^/]*)", spec)
    if m:
        return m.group(1).strip("[]"), int(m.group(2)) if m.group(2) else None, m.group(3)
    m = re.match(r"^(?:[^@/:]+@)?(\[[^\]]+\]|[^/:]+)::([^/]*)", spec)
    if m:
        return m.group(1).strip("[]"), None, m.group(2)
    return None


try:
    from cowrie.commands import binstubs as BS
except Exception:  # pragma: no cover
    BS = None

if BS is not None:
    class Command_rsync(BS.Command_rsync):
        def run(self):
            a = list(self.args)
            if "--version" in a or "-V" in a or "--help" in a or "-h" in a or "--daemon" in a:
                return super().run()
            ops, port_opt, i = [], None, 0
            while i < len(a):
                x = a[i]
                if x == "--port" and i + 1 < len(a):
                    port_opt = a[i + 1]
                    i += 2
                    continue
                if x.startswith("--port="):
                    port_opt = x[7:]
                elif x in ("-e", "--rsh", "--exclude", "--include", "--password-file", "-T", "--temp-dir", "--chmod",
                           "--bwlimit", "--timeout", "--log-file", "--files-from", "--exclude-from", "-f", "--filter"):
                    i += 2
                    continue
                elif not x.startswith("-"):
                    ops.append(x)
                i += 1
            tgt = next(((k, _daemon_target(x)) for k, x in enumerate(ops) if _daemon_target(x)), None)
            if not tgt:
                return super().run()
            k, (host, port, module) = tgt
            ip = local_addr(host, self.protocol)
            if ip is None:
                return super().run()
            side = "sender" if k == len(ops) - 1 and len(ops) > 1 else "Receiver"
            try:
                port = port or (int(port_opt) if port_opt else 873)
            except ValueError:
                port = 873
            if not is_open(ip, port) or port != 873:
                shown = f"[{ip}]" if ":" in ip else ip
                self.errorWrite(f"rsync: [{side}] failed to connect to {host} ({shown}): Connection refused (111)\n"
                                f"rsync error: error in socket IO (code 10) at clientserver.c(139) [{side}=3.2.7]\n")
                self.exit_code = 10
                return
            mods = _rsyncd_modules(self.fs)
            if not module:  # "#list": every listable module, then @RSYNCD: EXIT -> exit 0
                for name, p in mods:
                    if p.get("list", "yes").lower() not in ("no", "false", "0"):
                        self.write(f"{name:<15}\t{p.get('comment', '')}\n")
                return
            mod = next((p for n, p in mods if n == module), None)
            peer = "localhost" if ip in ("127.0.0.1", "::1") else (_hostname(self.protocol) if ip == "127.0.1.1" else "UNKNOWN")
            if mod is None:
                msg = f"@ERROR: Unknown module '{module}'"
            elif not _host_ok(mod, ip):
                msg = f"@ERROR: access denied to {module} from {peer} ({ip})"
            else:  # never reached with the shipped config (hosts allow = www01 only)
                msg = f"@ERROR: auth failed on module {module}"
            self.errorWrite(f"{msg}\nrsync error: error starting client-server protocol (code 5) at main.c(1808) [{side}=3.2.7]\n")
            self.exit_code = 5

    commands["rsync"] = Command_rsync
    commands["/usr/bin/rsync"] = Command_rsync


# ============================================================================== #77 /dev/tcp
try:
    from cowrie.shell import hh_r11 as R11
except Exception:  # pragma: no cover
    R11 = None

if R11 is not None and not getattr(R11, "_r12_net", False):
    R11.LISTEN_LO_TCP = set()  # exim4.service is masked: nothing on 127.0.0.1:25
    _orig_net_redirect = R11.net_redirect
    _orig_pipe_op = R11.pipe_op

    def net_redirect(sh, ops, orig_tokens):
        before = {k: str(op.get("target", "")) for k, op in enumerate(ops)
                  if op.get("type") in ("file", "stdin", "rw") and str(op.get("target", "")).startswith("/dev/tcp/")}
        r = _orig_net_redirect(sh, ops, orig_tokens)
        if r is False:
            for k, path in before.items():
                op = ops[k]
                if op.get("target") != "/dev/null" or op.get("type") != "rw":
                    continue
                parts = path.split("/")
                if len(parts) != 5:
                    continue
                port_s = parts[4]
                port = int(port_s) if port_s.isdigit() else R11.SERVICES.get(port_s)
                ip = local_addr(parts[3], getattr(sh, "protocol", None))
                if ip is not None and port == 22:
                    op["r12_banner"] = SSH_GREETING
                elif ip is not None and port == 873:
                    op["r12_banner"] = RSYNC_GREETING
        return r

    def pipe_op(pp, op):
        from cowrie.shell import pipe as P
        t, fd = op.get("type"), op.get("fd")
        if t == "dupin":
            src = pp.targets.get(op.get("target"))
            if src and src[0] == P.FD_DEVNULL and isinstance(src[1], bytes) and src[1]:
                pp.targets[fd] = src
                return src[1] if fd == 0 else None
            return _orig_pipe_op(pp, op)
        r = _orig_pipe_op(pp, op)
        b = op.get("r12_banner")
        if t == "rw" and b and r is not False:
            if fd:
                pp.targets[fd] = (P.FD_DEVNULL, b)
            else:
                return b
        return r

    R11.net_redirect, R11.pipe_op = net_redirect, pipe_op
    R11._r12_net = True


# ============================================================================== #78 ping statistics time
try:
    from cowrie.commands import netfw as NF
except Exception:  # pragma: no cover
    NF = None

if NF is not None and not getattr(NF.Command_ping, "_r12", False):
    _orig_finish = NF.Command_ping._finish

    def _finish(self):
        if self.exited:
            return
        # iputils: the span between the first and the last probe sent; 0 ms for a single probe
        n = max(0, self.sent - 1)
        ms = int(n * self.interval * 1000 + sum(random.uniform(0.05, 1.6) for _ in range(min(n, 50))) * (n / max(1, min(n, 50))))
        got = self.sent if self.local else 0
        loss = 0 if self.local else 100
        self.write(f"\n--- {self.host} ping statistics ---\n")
        self.write(f"{self.sent} packets transmitted, {got} received, {loss}% packet loss, time {ms}ms\n")
        if self.local and got:
            a = self.rtts or [random.uniform(*self.rtt)]
            avg = sum(a) / len(a)
            mdev = (sum((x - avg) ** 2 for x in a) / len(a)) ** 0.5
            self.write(f"rtt min/avg/max/mdev = {min(a):.3f}/{avg:.3f}/{max(a):.3f}/{mdev:.3f} ms\n")
        self.exit(0 if self.local else 1)
    NF.Command_ping._finish = _finish
    NF.Command_ping._r12 = True


# ============================================================================== #83 dd from /dev/zero
try:
    from cowrie.commands import devices as DV
except Exception:  # pragma: no cover
    DV = None

if DV is not None and not getattr(DV, "_r12_dd", False):
    _orig_dd_cost = DV.dd_cost

    def dd_cost(cmd, total, nrec_in, nrec_out):
        secs, user, sys_ = _orig_dd_cost(cmd, total, nrec_in, nrec_out)
        extra = 0.0
        if getattr(cmd, "src_kind", "file") == "zero" and total:
            # clear_user() on a 2.4 GHz Broadwell KVM guest: ~5.5 GB/s, not the 10.5 GB/s of a modern host
            extra += total / 5.5e9 - total / 1.05e10
        bs = max(int(getattr(cmd, "ibs", 512) or 512), int(getattr(cmd, "obs", 512) or 512))
        if total:
            extra += min(bs, total) / 4096 * random.uniform(0.9e-6, 1.4e-6)  # first touch of the buffer pages
        extra *= random.uniform(0.95, 1.08)
        return secs + extra, user, sys_ + extra * random.uniform(0.9, 0.97)
    DV.dd_cost = dd_cost
    DV._r12_dd = True


# ============================================================================== #85 borg logs: reuse for a few seconds
try:
    from cowrie.commands import sysextra as SX
except Exception:  # pragma: no cover
    SX = None

if SX is not None and not getattr(SX, "_r12_borg", False):
    _orig_borg_log = SX.borg_log
    _BL_CACHE: dict = {}
    BL_TTL = 8.0

    def borg_log(proto, name, now=None):
        now = _time.time() if now is None else now
        try:
            host, b0 = SX._host_boot(proto)
        except Exception:
            return _orig_borg_log(proto, name, now)
        key = (host, int(b0), name)
        hit = _BL_CACHE.get(key)
        if hit is not None and 0 <= now - hit[0] <= BL_TTL:
            return hit[1], hit[2]
        data, mt = _orig_borg_log(proto, name, now)
        if len(_BL_CACHE) > 24:
            _BL_CACHE.clear()
        _BL_CACHE[key] = (now, data, mt)
        return data, mt
    SX.borg_log = borg_log
    SX._r12_borg = True


# ============================================================================== #86 `wait` shows the Done notice
if R8 is not None:
    from cowrie.shell import hh_shell as HH

    class Command_wait(R8.Command_wait):
        def start(self) -> None:
            jobs = HH.jobs_of(self.shell)
            args = [a for a in self.args if a not in ("-n", "-f", "--")]
            targets = []
            for a in args:
                if a.startswith("%"):
                    j = R8._find_job(jobs, a)
                    if j is None:
                        self.err(f"wait: {a}: no such job", 127)
                        self.exit()
                        return
                    targets.append(j)
                elif a.isdigit():
                    j = next((x for x in jobs if str(x["pid"]) == a), None)
                    if j is None:
                        self.err(f"wait: pid {a} is not a child of this shell", 127)
                        self.exit()
                        return
                    targets.append(j)
                else:
                    self.err(f"wait: `{a}': not a pid or valid job spec", 1)
                    self.exit()
                    return
            if not args:
                targets = list(jobs)
            self.hh_targets = targets

            def fin():
                self.exit_code = targets[-1]["status"] if (args and targets) else 0
                notice = ""
                try:
                    o = HH.owner(self.shell)
                    if o is self.shell and getattr(o, "interactive", False):
                        now = _time.time()
                        marks = HH.job_marks(jobs)
                        for j in targets:
                            st = HH.job_state(j, now)
                            if j in jobs and st != "Running" and not st.startswith("Stopped"):
                                notice += HH.job_line(j, marks.get(j["n"], " "), st)
                except Exception:
                    notice = ""
                for j in targets:  # reaped by wait: no second notice at the prompt
                    if j in jobs:
                        jobs.remove(j)
                if notice:
                    self.errorWrite(notice)
                self.exit()

            def poll():
                now = _time.time()
                left = [0.5 if j["end"] is None else j["end"] - now for j in targets
                        if j["end"] is None or j["end"] > now]
                if not left:
                    fin()
                    return
                self.callLater(max(0.05, min(min(left), 0.5)), poll)
            poll()

    commands["wait"] = Command_wait
