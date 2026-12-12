"""lab realism patch r13: egress that matches the provider's security list everywhere.

The VCN security list lets this box out on TCP 80/443 only (apt, curl and wget to web servers really work).
Everything else is DROPPED: a real connect() sends SYN retries until the kernel gives up (~127-131 s) or the
tool's own timeout fires. ssh, bash /dev/tcp and nc to private addresses already behaved like that (hh_r11);
before r13, curl/wget to http://host:8080 fell through to the stock code (silent / "refused") and
`nc 8.8.8.8 53` said "Connection refused" - three different answers for the same firewall.

Wording checked against Debian 12 (curl 7.88.1, GNU Wget 1.21.3, netcat-openbsd 1.219):
  curl              curl: (7) Failed to connect to H port P after 129412 ms: Couldn't connect to server
  curl -m 4         curl: (28) Connection timed out after 4000 milliseconds
  curl --conn.. 3   curl: (28) Failed to connect to H port P after 3000 ms: Timeout was reached
  wget              Connecting to H:P... failed: Connection timed out.  / Retrying. / Giving up.  (rc 4)
  nc -w3            nc: connect to H port P (tcp) timed out: Operation now in progress
  nc                nc: connect to H port P (tcp) failed: Connection timed out
Install as src/cowrie/commands/r13_egress.py, after r12_packages/r12_network in command_modules."""
from __future__ import annotations

import ipaddress
import random
import re
import time
from urllib.parse import urlsplit

from cowrie.shell.command import HoneyPotCommand

commands: dict = {}

EGRESS_TCP = {80, 443}
SYN_TIMEOUT = (127.0, 131.5)  # net.ipv4.tcp_syn_retries = 6
DEFAULT_PORT = {"http": 80, "https": 443, "ftp": 21, "ftps": 990, "gopher": 70, "dict": 2628, "ldap": 389,
                "ldaps": 636, "imap": 143, "imaps": 993, "pop3": 110, "pop3s": 995, "smtp": 25, "smtps": 465,
                "telnet": 23, "rtsp": 554, "scp": 22, "sftp": 22, "smb": 445, "smbs": 445, "mqtt": 1883, "tftp": 69}


def _own_ips(cmd) -> set:
    own = {"0.0.0.0", "10.0.3.81"}
    try:
        k = getattr(cmd.protocol, "kippoIP", None)
        if k:
            own.add(str(k))
    except Exception:
        pass
    return own


def dropped(cmd, host: str, port: int) -> bool | None:
    """True = the security list drops a TCP connect to host:port (SYN timeout); False = it goes out;
    None = local / metadata / not ours to decide (leave it to the existing code)."""
    h = host.strip("[]").lower()
    if h in ("localhost", "localhost.localdomain", "ip6-localhost", "bkp-node-04"):
        return None
    try:
        a = ipaddress.ip_address(h)
    except ValueError:
        a = None
    if a is not None:
        if a.is_loopback or str(a) in _own_ips(cmd) or str(a) == "169.254.169.254":
            return None
        if a.version == 6:
            return None  # no IPv6 route: the existing code says "Network is unreachable"
        if not a.is_global:
            return True  # nothing answers inside the subnet / RFC1918 elsewhere
    return port not in EGRESS_TCP


def _syn_wait(limit: float | None) -> tuple[float, bool]:
    """(seconds until the connect gives up, True when the tool's own limit was hit first)."""
    k = random.uniform(*SYN_TIMEOUT)
    if limit is not None and 0 < limit < k:
        return limit, True
    return k, False


def _num(s) -> float | None:
    try:
        v = float(s)
        return v if v > 0 else None
    except (TypeError, ValueError):
        return None


def _resolve(cmd, host, ok, bad):
    """IP literal -> ok(ip) now; a name -> the real resolver (DNS works on this box, only connects are dropped)."""
    h = host.strip("[]")
    try:
        ipaddress.ip_address(h)
        ok(h)
        return
    except ValueError:
        pass
    try:
        from twisted.internet import reactor
        d = reactor.resolve(h, timeout=(2, 3))
        d.addCallbacks(lambda ip: None if cmd.exited else ok(ip), lambda _f: None if cmd.exited else bad())
    except Exception:
        bad()


# ============================================================================================== curl
_CURL_ARG_SHORT = set("oHdXAuemxwbcTFKrCEyYzUQtPh")  # -h is help, handled before we look
_CURL_ARG_LONG = {"--output", "--header", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii",
                  "--request", "--user-agent", "--user", "--referer", "--max-time", "--proxy", "--write-out", "--cookie",
                  "--cookie-jar", "--upload-file", "--form", "--form-string", "--config", "--range", "--continue-at",
                  "--cert", "--cacert", "--key", "--connect-timeout", "--retry", "--retry-delay", "--retry-max-time",
                  "--resolve", "--interface", "--output-dir", "--proxy-user", "--limit-rate", "--max-filesize",
                  "--dns-servers", "--local-port", "--ciphers", "--keepalive-time", "--json", "--oauth2-bearer",
                  "--time-cond", "--speed-limit", "--speed-time", "--trace", "--trace-ascii", "--stderr", "--url",
                  "--connect-to", "--expect100-timeout", "--happy-eyeballs-timeout-ms", "--max-redirs", "--socks5",
                  "--socks5-hostname", "--socks4", "--socks4a", "--preproxy", "--noproxy", "--etag-save",
                  "--etag-compare", "--hostpubmd5", "--pubkey", "--quote", "--mail-from", "--mail-rcpt"}


def _curl_scan(args):
    """-> dict(url, silent, show, verbose, max_time, conn_timeout, proxy) or None when we should not touch it."""
    o = dict(url=None, silent=False, show=False, verbose=False, max_time=None, conn_timeout=None, proxy=False)
    a = list(args)
    i = 0
    while i < len(a):
        t = a[i]
        if t == "--":
            if i + 1 < len(a) and o["url"] is None:
                o["url"] = a[i + 1]
            break
        if t.startswith("--"):
            name, eq, val = t.partition("=")
            if name in ("--help", "--version", "--manual"):
                return None
            if name in _CURL_ARG_LONG:
                if not eq:
                    i += 1
                    val = a[i] if i < len(a) else ""
                if name == "--max-time":
                    o["max_time"] = _num(val)
                elif name == "--connect-timeout":
                    o["conn_timeout"] = _num(val)
                elif name in ("--proxy", "--socks5", "--socks5-hostname", "--socks4", "--socks4a", "--preproxy",
                              "--connect-to", "--resolve", "--config"):
                    o["proxy"] = True
                elif name == "--url" and o["url"] is None:
                    o["url"] = val
            elif name == "--silent":
                o["silent"] = True
            elif name == "--show-error":
                o["show"] = True
            elif name == "--verbose":
                o["verbose"] = True
            i += 1
            continue
        if t.startswith("-") and len(t) > 1:
            j = 1
            while j < len(t):
                ch = t[j]
                if ch in "Vh":
                    return None
                if ch == "s":
                    o["silent"] = True
                elif ch == "S":
                    o["show"] = True
                elif ch == "v":
                    o["verbose"] = True
                if ch in _CURL_ARG_SHORT:
                    val = t[j + 1:]
                    if not val:
                        i += 1
                        val = a[i] if i < len(a) else ""
                    if ch == "m":
                        o["max_time"] = _num(val)
                    elif ch in "xK":
                        o["proxy"] = True
                    break
                j += 1
            i += 1
            continue
        if o["url"] is None:
            o["url"] = t
        i += 1
    if o["url"] is None or o["proxy"]:
        return None
    return o


def _url_hostport(url: str):
    full = url if "://" in url else "http://" + url
    try:
        u = urlsplit(full)
        scheme = (u.scheme or "http").lower()
        host = u.hostname or ""
        port = u.port or DEFAULT_PORT.get(scheme)
    except ValueError:
        return None
    if not host or not port:
        return None
    return scheme, host, port, full


def _curl_drop(self) -> bool:
    """True when this curl invocation is a dropped connect (we took it over)."""
    o = _curl_scan(self.args)
    if o is None:
        return False
    hp = _url_hostport(o["url"])
    if hp is None:
        return False
    scheme, host, port, _full = hp
    if dropped(self, host, port) is not True:
        return False
    quiet = o["silent"] and not o["show"]
    err = (lambda s: None) if quiet else (lambda s: HoneyPotCommand.errorWrite(self, s))
    vsay = (lambda s: HoneyPotCommand.errorWrite(self, s)) if o["verbose"] else (lambda s: None)
    shown = host.strip("[]")
    t0 = time.monotonic()

    def connect(ip):
        mt, ct = o["max_time"], o["conn_timeout"]
        limit = min([x for x in (mt, ct) if x] or [0]) or None
        wait, by_tool = _syn_wait(limit)
        wait = max(0.05, wait - (time.monotonic() - t0))
        vsay(f"*   Trying {ip}:{port}...\n")

        def done():
            if self.exited:
                return
            ms = int((time.monotonic() - t0) * 1000)
            if by_tool and mt and (not ct or mt <= ct):
                vsay(f"* Connection timed out after {ms} milliseconds\n* Closing connection 0\n")
                err(f"curl: (28) Connection timed out after {ms} milliseconds\n")
                self.exit(28)
            elif by_tool:
                vsay(f"* ipv4 connect timeout after {ms}ms, move on!\n"
                     f"* Failed to connect to {shown} port {port} after {ms} ms: Timeout was reached\n* Closing connection 0\n")
                err(f"curl: (28) Failed to connect to {shown} port {port} after {ms} ms: Timeout was reached\n")
                self.exit(28)
            else:
                vsay(f"* connect to {ip} port {port} failed: Connection timed out\n"
                     f"* Failed to connect to {shown} port {port} after {ms} ms: Couldn't connect to server\n* Closing connection 0\n")
                err(f"curl: (7) Failed to connect to {shown} port {port} after {ms} ms: Couldn't connect to server\n")
                self.exit(7)
        self.callLater(wait, done)

    def bad():
        if self.exited:
            return
        err(f"curl: (6) Could not resolve host: {shown}\n")
        self.exit(6)

    _resolve(self, host, connect, bad)
    return True


# ============================================================================================== wget
_WGET_ARG_SHORT = set("oOaPtTwUBeiDIXlAREQYuH")  # value-taking short options (GNU Wget 1.21)


def _wget_scan(args):
    o = dict(urls=[], quiet=False, tries=20, timeout=None, waitretry=10.0, proxy=False)
    a = list(args)
    i = 0
    while i < len(a):
        t = a[i]
        if t.startswith("--"):
            name, eq, val = t.partition("=")
            if name in ("--help", "--version"):
                return None
            takes = name in ("--output-document", "--output-file", "--append-output", "--directory-prefix", "--tries",
                             "--timeout", "--connect-timeout", "--dns-timeout", "--read-timeout", "--wait", "--waitretry",
                             "--user-agent", "--header", "--post-data", "--post-file", "--method", "--body-data",
                             "--user", "--password", "--http-user", "--http-password", "--referer", "--input-file",
                             "--execute", "--level", "--accept", "--reject", "--limit-rate", "--quota", "--bind-address",
                             "--ca-certificate", "--certificate", "--private-key", "--load-cookies", "--save-cookies")
            if takes and not eq:
                i += 1
                val = a[i] if i < len(a) else ""
            if name in ("--quiet",):
                o["quiet"] = True
            elif name == "--tries":
                try:
                    o["tries"] = int(val)
                except ValueError:
                    return None
            elif name in ("--timeout", "--connect-timeout"):
                o["timeout"] = _num(val)
            elif name == "--waitretry":
                o["waitretry"] = _num(val) or 0.0
            elif name in ("--input-file", "--execute", "--bind-address") or name.startswith("--proxy") and name != "--proxy-user":
                o["proxy"] = True
            i += 1
            continue
        if t.startswith("-") and len(t) > 1:
            j = 1
            while j < len(t):
                ch = t[j]
                if ch in "hV":
                    return None
                if ch == "q":
                    o["quiet"] = True
                if ch in _WGET_ARG_SHORT:
                    val = t[j + 1:]
                    if not val:
                        i += 1
                        val = a[i] if i < len(a) else ""
                    if ch == "t":
                        try:
                            o["tries"] = int(val)
                        except ValueError:
                            return None
                    elif ch == "T":
                        o["timeout"] = _num(val)
                    elif ch in "ie":
                        o["proxy"] = True
                    break
                j += 1
            i += 1
            continue
        o["urls"].append(t)
        i += 1
    if len(o["urls"]) != 1 or o["proxy"]:
        return None
    return o


def _wget_drop(self) -> bool:
    o = _wget_scan(self.args)
    if o is None:
        return False
    hp = _url_hostport(o["urls"][0])
    if hp is None:
        return False
    scheme, host, port, full = hp
    if scheme not in ("http", "https", "ftp") or dropped(self, host, port) is not True:
        return False
    if "://" in full and full.split("://", 1)[1].find("/") < 0:
        full += "/"
    say = (lambda s: None) if o["quiet"] else (lambda s: HoneyPotCommand.errorWrite(self, s))
    stamp = lambda: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())  # noqa: E731
    h = host.strip("[]")
    is_ip = True
    try:
        ipaddress.ip_address(h)
    except ValueError:
        is_ip = False
    tries = o["tries"] if o["tries"] > 0 else 10 ** 6
    state = {"n": 1}

    def attempt(ip, first):
        if self.exited:
            return
        n = state["n"]
        say(f"--{stamp()}--  {full}\n" if n == 1 else f"--{stamp()}--  (try:{n:>2})  {full}\n")
        if first and not is_ip:
            say(f"Resolving {h} ({h})... {ip}\n")
        target = f"{h}:{port}" if is_ip else f"{h} ({h})|{ip}|:{port}"
        say(f"Connecting to {target}... ")
        wait, _ = _syn_wait(o["timeout"])

        def failed():
            if self.exited:
                return
            say("failed: Connection timed out.\n")
            if state["n"] >= tries:
                say("Giving up.\n\n")
                self.exit(4)
                return
            say("Retrying.\n\n")
            pause = min(float(state["n"]), o["waitretry"]) if o["waitretry"] else 0.0
            state["n"] += 1
            self.callLater(max(0.0, pause), attempt, ip, False)
        self.callLater(wait, failed)

    def bad():
        if self.exited:
            return
        say(f"--{stamp()}--  {full}\nResolving {h} ({h})... failed: Name or service not known.\n"
            f"wget: unable to resolve host address '{h}'\n")
        self.exit(4)

    _resolve(self, host, lambda ip: attempt(ip, True), bad)
    return True


# ============================================================================================== install
def _install():
    try:
        from cowrie.commands import r8cmds as R8
    except Exception:  # pragma: no cover
        return
    if getattr(R8, "_r13_egress", False):
        return
    R8._r13_egress = True

    curl_start = R8.Command_curl.start

    def curl_start_r13(self):
        try:
            if _curl_drop(self):
                return None
        except Exception:
            pass
        return curl_start(self)
    R8.Command_curl.start = curl_start_r13

    wget_start = R8.Command_wget.start

    def wget_start_r13(self):
        try:
            if _wget_drop(self):
                return None
        except Exception:
            pass
        return wget_start(self)
    R8.Command_wget.start = wget_start_r13


_install()
