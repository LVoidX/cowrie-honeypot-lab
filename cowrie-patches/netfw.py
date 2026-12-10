# lab realism patch 2026-12-09: network commands that match the honeypot's REAL firewall.
# The VM may only send TCP 80/443 (+ the Oracle resolver on 169.254.169.254), so a real Debian 12 box here would:
#   ping  -> resolve the name, send, get NOTHING back (ICMP dropped) -> 100% packet loss, exit 1
#   ssh   -> SYN to port 22 dropped -> "Connection timed out" after ~2 min (or -o ConnectTimeout=N), exit 255
# Stock Cowrie faked replies for ping and a whole fake login (with a 2009 "2.6.26-2-686" banner) for ssh.
# nc / wget / curl / ftpget / tftp already make real connections, so the firewall answers for them.
# Installed as src/cowrie/commands/netfw.py, listed LAST in command_modules so it overrides ping.py / ssh.py.
from __future__ import annotations

import getopt
import ipaddress
import random
import time

from twisted.internet import reactor

from cowrie.core.config import CowrieConfig
from cowrie.shell.command import HoneyPotCommand

commands = {}

SSH_VERSION = "OpenSSH_9.2p1 Debian-2+deb12u10, OpenSSL 3.0.20 7 Apr 2026"  # = dpkg openssh-client / libssl3
SYN_TIMEOUT = 131  # Linux default: tcp_syn_retries=6 -> ~127-131 s


def _self_names() -> set[str]:
    h = CowrieConfig.get("honeypot", "hostname", fallback="svr04")
    return {"localhost", "localhost.localdomain", h, h + ".localdomain", "ip6-localhost"}


def _local_ip(host: str) -> str | None:
    """Addresses that answer even behind the firewall: loopback and the box's own name."""
    if host in _self_names():
        return "127.0.1.1" if host not in ("localhost", "localhost.localdomain") else "127.0.0.1"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    return str(ip) if ip.is_loopback else None


class Command_ping(HoneyPotCommand):
    """iputils ping on a host whose outbound ICMP is dropped."""

    def start(self) -> None:
        self.count = 0  # 0 = until ^C
        self.interval = 1.0
        self.linger = 10.0
        self.deadline = 0.0
        self.quiet = False
        try:
            opts, args = getopt.gnu_getopt(self.args, "46c:i:w:W:qnvs:t:I:")
        except getopt.GetoptError as err:
            self.errorWrite(f"ping: invalid option -- '{err.opt}'\n")
            self._usage()
            self.exit(2)
            return
        for o, a in opts:
            try:
                if o == "-c":
                    self.count = int(a)
                    if self.count <= 0:
                        self.errorWrite(f"ping: invalid argument: '{a}': out of range: 1 <= value <= 9223372036854775807\n")
                        self.exit(1)
                        return
                elif o == "-i":
                    self.interval = max(0.2, float(a))
                elif o == "-w":
                    self.deadline = float(a)
                elif o == "-W":
                    self.linger = float(a)
                elif o == "-q":
                    self.quiet = True
            except ValueError:
                self.errorWrite(f"ping: invalid argument: '{a}'\n")
                self.exit(1)
                return
        if not args:
            self._usage()
            self.exit(2)
            return
        if "-6" in [o for o, _ in opts]:
            self.errorWrite(f"ping: connect: Network is unreachable\n")
            self.exit(2)
            return
        self.host = args[-1].strip()
        self.sent = 0
        self.t0 = time.time()
        self.timer = None
        self.rtt = (0.02, 0.06)
        self.rtts: list = []
        local = _local_ip(self.host)
        if local:
            self.ip, self.local = local, True
            self._begin()
            return
        self.local = False
        gw = (getattr(self.protocol, "kippoIP", None) or "10.0.3.15").rsplit(".", 1)[0] + ".1"
        if self.host == gw:  # the VCN's virtual router answers ICMP from its own subnet (round 8)
            self.ip, self.local, self.rtt = gw, True, (0.2, 0.5)
            self._begin()
            return
        try:
            ipaddress.ip_address(self.host)
            self.ip = self.host
            self._begin()
            return
        except ValueError:
            pass
        d = reactor.resolve(self.host, timeout=(2, 3))
        d.addCallbacks(self._resolved, self._unresolved)

    def _usage(self) -> None:
        self.errorWrite("\nUsage\n  ping [options] <destination>\n\nOptions:\n"
                        "  <destination>      dns name or ip address\n"
                        "  -c <count>         stop after <count> replies\n"
                        "  -i <interval>      seconds between sending each packet\n"
                        "  -q                 quiet output\n"
                        "  -w <deadline>      reply wait <deadline> in seconds\n"
                        "  -W <timeout>       time to wait for response\n\n"
                        "For more details see ping(8).\n")

    def _resolved(self, ip: str) -> None:
        if self.exited:
            return
        self.ip = ip
        if _local_ip(ip):
            self.local = True
        self._begin()

    def _unresolved(self, _failure) -> None:
        if not self.exited:
            self.errorWrite(f"ping: {self.host}: Name or service not known\n")
            self.exit(2)

    def _begin(self) -> None:
        shown = self.host if self.host != self.ip else self.ip
        self.write(f"PING {shown} ({self.ip}) 56(84) bytes of data.\n")
        self._tick()

    def _tick(self) -> None:
        if self.exited:
            return
        elapsed = time.time() - self.t0
        if self.deadline and elapsed >= self.deadline:
            return self._finish()
        if self.count and self.sent >= self.count:
            return self._finish()
        self.sent += 1
        if self.local:
            ms = random.uniform(*self.rtt)
            self.rtts.append(ms)
        if self.local and not self.quiet:
            name = "localhost" if self.ip == "127.0.0.1" else self.host
            src = self.ip if name == self.ip else f"{name} ({self.ip})"
            self.write(f"64 bytes from {src}: icmp_seq={self.sent} ttl=64 time={ms:.3f} ms\n")
        if self.count and self.sent >= self.count:
            # last probe sent: a lost reply is waited for (-W, default 10 s); a local one comes back at once
            wait = 0.0 if self.local else self.linger
            if self.deadline:
                wait = min(wait, max(0.0, self.deadline - elapsed))
            self.timer = self.callLater(wait, self._finish)
        else:
            self.timer = self.callLater(self.interval, self._tick)

    def _finish(self) -> None:
        if self.exited:
            return
        # iputils "time" = span between the first and the last probe sent (the reply wait after it is not counted)
        ms = int(max(0, self.sent - 1) * self.interval * 1000) + random.randint(1, 60)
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

    def handle_CTRL_C(self) -> None:
        self.write("^C")
        if self.timer is not None and self.timer.active():
            self.timer.cancel()
        self._finish()


commands["ping"] = Command_ping
commands["/bin/ping"] = Command_ping
commands["/usr/bin/ping"] = Command_ping


class Command_ssh(HoneyPotCommand):
    """OpenSSH client on a host whose outbound port 22 (and everything but 80/443) is dropped."""

    def start(self) -> None:
        self.timer = None
        try:
            opts, args = getopt.getopt(self.args, "46AaCfGgKkMNnqsTtVvXxYyB:b:c:D:E:e:F:I:i:J:L:l:m:O:o:P:p:Q:R:S:W:w:")
        except getopt.GetoptError as err:
            self.errorWrite(f"ssh: illegal option -- {err.opt}\n")
            self._usage()
            self.exit(255)
            return
        port, user, timeout = 22, None, SYN_TIMEOUT
        for o, a in opts:
            if o == "-V":
                self.errorWrite(SSH_VERSION + "\n")
                self.exit(0)
                return
            if o == "-p":
                try:
                    port = int(a)
                except ValueError:
                    self.errorWrite(f"Bad port '{a}'\n")
                    self.exit(255)
                    return
            elif o == "-l":
                user = a
            elif o == "-o" and a.lower().replace(" ", "").startswith("connecttimeout="):
                try:
                    timeout = min(SYN_TIMEOUT, max(1, int(a.split("=", 1)[1])))
                except ValueError:
                    pass
        if not args:
            self._usage()
            self.exit(255)
            return
        dest = args[0]
        if "@" in dest:
            user, dest = dest.rsplit("@", 1)
        self.host, self.port, self.user = dest, port, user
        if _local_ip(dest):
            # ssh to itself: sshd answers, but no keys/known password for us -> prompt, then deny (like a real box)
            self.errorWrite(f"The authenticity of host '{dest} ({_local_ip(dest)})' can't be established.\n"
                            "ED25519 key fingerprint is SHA256:Qm4bX0tq0yFz7Cw3s8m3T5v1H6k8pN2rJd9LwYxE1aU.\n"
                            "This key is not known by any other names.\n"
                            "Are you sure you want to continue connecting (yes/no/[fingerprint])? ")
            self.stage = "yesno"
            return
        self.timeout = timeout
        try:
            ipaddress.ip_address(dest)
            self._connect()
        except ValueError:
            d = reactor.resolve(dest, timeout=(2, 3))
            d.addCallbacks(lambda _ip: self._connect(), self._unresolved)

    def _usage(self) -> None:
        for line in ("usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface] [-b bind_address]",
                     "           [-c cipher_spec] [-D [bind_address:]port] [-E log_file]",
                     "           [-e escape_char] [-F configfile] [-I pkcs11] [-i identity_file]",
                     "           [-J destination] [-L address] [-l login_name] [-m mac_spec]",
                     "           [-O ctl_cmd] [-o option] [-P tag] [-p port] [-Q query_option]",
                     "           [-R address] [-S ctl_path] [-W host:port] [-w local_tun[:remote_tun]]",
                     "           destination [command [argument ...]]"):
            self.errorWrite(line + "\n")

    def _unresolved(self, _failure) -> None:
        if not self.exited:
            self.errorWrite(f"ssh: Could not resolve hostname {self.host}: Name or service not known\n")
            self.exit(255)

    def _connect(self) -> None:
        if self.exited:
            return
        self.stage = "connecting"
        self.timer = self.callLater(self.timeout, self._timedout)

    def _timedout(self) -> None:
        if not self.exited:
            self.errorWrite(f"ssh: connect to host {self.host} port {self.port}: Connection timed out\n")
            self.exit(255)

    def lineReceived(self, line: str) -> None:
        stage = getattr(self, "stage", "")
        if stage == "yesno":
            ans = line.strip().lower()
            if ans == "yes":
                self.errorWrite(f"Warning: Permanently added '{self.host}' (ED25519) to the list of known hosts.\n")
                self.tries = 0
                self._askpw()
            elif ans == "no":
                self.errorWrite("Host key verification failed.\n")
                self.exit(255)
            else:
                self.errorWrite("Please type 'yes', 'no' or the fingerprint: ")
        elif stage == "password":
            self.tries += 1
            if self.tries >= 3:
                self.protocol.password_input = False
                u = self.user or self.protocol.user.username
                self.errorWrite(f"{u}@{self.host}: Permission denied (publickey,password).\n")
                self.exit(255)
            else:
                self.callLater(2, self._denied)

    def _askpw(self) -> None:
        self.stage = "password"
        self.protocol.password_input = True
        u = self.user or self.protocol.user.username
        self.errorWrite(f"{u}@{self.host}'s password: ")

    def _denied(self) -> None:
        if not self.exited:
            self.errorWrite("Permission denied, please try again.\n")
            self._askpw()

    def handle_CTRL_C(self) -> None:
        if self.timer is not None and self.timer.active():
            self.timer.cancel()
        self.protocol.password_input = False
        self.write("^C\n")
        self.exit(130)


commands["ssh"] = Command_ssh
commands["/usr/bin/ssh"] = Command_ssh
