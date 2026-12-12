"""lab realism patch r16 (hunt-1211-b items 1, 2, 9, 13, 15): su authenticates, chown/chgrp obey the kernel,
bash's test/[ errors, PATH really decides, and a batch of usage/error texts.

1. su: stock Cowrie's su accepted ANY password (a classic honeypot check: `su -` + junk -> root). Now the password is
   checked like pam_unix would: the account's /etc/shadow field (locked "!"/"*" accounts such as borg and the system
   users always fail) and the same userdb rules sshd uses (so a password that logs root in over SSH also works for
   `su -`, anything else fails). Wrong password: ~2.5-3.2 s delay, "su: Authentication failure", rc 1, plus the
   journal lines Debian's su writes (pam_unix(su[-l]:auth) + "FAILED SU (to root) mark on pts/0"). Success logs
   "(to root) mark on pts/0" + "session opened". Root (sudo su -, sudo -i -> su) needs no password, as before.
   Ctrl-C at the prompt -> rc 130, Ctrl-D/empty -> failure. `echo pw | su -` reads the password from the pipe.
   Every attempt is an event "cowrie.su.password" (username, target, password, success). Unknown user/bad option -> rc 1.
2. chown/chgrp were Command_nop (rc 0, nothing changed). Now coreutils 9.1 semantics on the fake fs: non-root may only
   chgrp its own files to a group it is in (or chown to itself); everything else "changing ownership of 'X':
   Operation not permitted" rc 1. Root really changes uid/gid (ls -l shows it). -R (post-order like fts), -h, -v/-c/-f,
   --reference, --from, invalid user/group, missing operand, --help/--version.
9. test / [: bash 5.2's test.c parser (posixtest + expr/or/and/term) with its exact messages and the shell prefix
   ("-bash: test: a: integer expression expected"); /usr/bin/test and /usr/bin/[ give coreutils' messages instead.
   Per-user -r/-w/-x, -O/-G, -nt/-ot/-ef, -v, -t, -b/-c/-p/-S, legal_number() integers.
13/15. PATH=/nonexistent ls -> "-bash: ls: command not found" (127): a bare command that lives in a bin directory
   must be reachable through $PATH (bash builtins excepted); `(unset PATH; ls)` -> "ls: No such file or directory".
   ping (no destination / bad option), curl (no URL), ssh usage (9.2p1 text), dpkg unknown option / no action,
   crontab -u as non-root, mktemp template echo + quotes, xargs/journalctl option errors, ss bad option (full usage,
   rc 255), kill builtin usage (no shell prefix), ps usage blank line, file usage (5.44), base64 bad option.
Installed as src/cowrie/commands/r16_authshell.py, in command_modules after r15_binfiles (before netfw)."""
from __future__ import annotations

import getopt
import posixpath
import random
import re
import time
import traceback

from cowrie.shell import fs as F
from cowrie.shell.command import HoneyPotCommand

commands: dict = {}

_TEXTS: dict = {  # GENERATED-TEXTS (captured on Debian 12: coreutils 9.1, iproute2 6.1, openssh 9.2p1, file 5.44, iputils 20221126)
    'chown_help': 'Usage: chown [OPTION]... [OWNER][:[GROUP]] FILE...\n  or:  chown [OPTION]... --reference=RFILE FILE...\nChange the owner and/or group of each FILE to OWNER and/or GROUP.\nWith --reference, change the owner and group of each FILE to those of RFILE.\n\n  -c, --changes          like verbose but report only when a change is made\n  -f, --silent, --quiet  suppress most error messages\n  -v, --verbose          output a diagnostic for every file processed\n      --dereference      affect the referent of each symbolic link (this is\n                         the default), rather than the symbolic link itself\n  -h, --no-dereference   affect symbolic links instead of any referenced file\n                         (useful only on systems that can change the\n                         ownership of a symlink)\n      --from=CURRENT_OWNER:CURRENT_GROUP\n                         change the owner and/or group of each file only if\n                         its current owner and/or group match those specified\n                         here.  Either may be omitted, in which case a match\n                         is not required for the omitted attribute\n      --no-preserve-root  do not treat \'/\' specially (the default)\n      --preserve-root    fail to operate recursively on \'/\'\n      --reference=RFILE  use RFILE\'s owner and group rather than\n                         specifying OWNER:GROUP values\n  -R, --recursive        operate on files and directories recursively\n\nThe following options modify how a hierarchy is traversed when the -R\noption is also specified.  If more than one is specified, only the final\none takes effect.\n\n  -H                     if a command line argument is a symbolic link\n                         to a directory, traverse it\n  -L                     traverse every symbolic link to a directory\n                         encountered\n  -P                     do not traverse any symbolic links (default)\n\n      --help        display this help and exit\n      --version     output version information and exit\n\nOwner is unchanged if missing.  Group is unchanged if missing, but changed\nto login group if implied by a \':\' following a symbolic OWNER.\nOWNER and GROUP may be numeric as well as symbolic.\n\nExamples:\n  chown root /u        Change the owner of /u to "root".\n  chown root:staff /u  Likewise, but also change its group to "staff".\n  chown -hR root /u    Change the owner of /u and subfiles to "root".\n\nGNU coreutils online help: <https://www.gnu.org/software/coreutils/>\nReport any translation bugs to <https://translationproject.org/team/>\nFull documentation <https://www.gnu.org/software/coreutils/chown>\nor available locally via: info \'(coreutils) chown invocation\'\n',
    'chown_ver': 'chown (GNU coreutils) 9.1\nCopyright (C) 2022 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\nThis is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n\nWritten by David MacKenzie and Jim Meyering.\n',
    'chgrp_help': 'Usage: chgrp [OPTION]... GROUP FILE...\n  or:  chgrp [OPTION]... --reference=RFILE FILE...\nChange the group of each FILE to GROUP.\nWith --reference, change the group of each FILE to that of RFILE.\n\n  -c, --changes          like verbose but report only when a change is made\n  -f, --silent, --quiet  suppress most error messages\n  -v, --verbose          output a diagnostic for every file processed\n      --dereference      affect the referent of each symbolic link (this is\n                         the default), rather than the symbolic link itself\n  -h, --no-dereference   affect symbolic links instead of any referenced file\n                         (useful only on systems that can change the\n                         ownership of a symlink)\n      --no-preserve-root  do not treat \'/\' specially (the default)\n      --preserve-root    fail to operate recursively on \'/\'\n      --reference=RFILE  use RFILE\'s group rather than specifying a\n                         GROUP value\n  -R, --recursive        operate on files and directories recursively\n\nThe following options modify how a hierarchy is traversed when the -R\noption is also specified.  If more than one is specified, only the final\none takes effect.\n\n  -H                     if a command line argument is a symbolic link\n                         to a directory, traverse it\n  -L                     traverse every symbolic link to a directory\n                         encountered\n  -P                     do not traverse any symbolic links (default)\n\n      --help        display this help and exit\n      --version     output version information and exit\n\nExamples:\n  chgrp staff /u      Change the group of /u to "staff".\n  chgrp -hR staff /u  Change the group of /u and subfiles to "staff".\n\nGNU coreutils online help: <https://www.gnu.org/software/coreutils/>\nReport any translation bugs to <https://translationproject.org/team/>\nFull documentation <https://www.gnu.org/software/coreutils/chgrp>\nor available locally via: info \'(coreutils) chgrp invocation\'\n',
    'chgrp_ver': 'chgrp (GNU coreutils) 9.1\nCopyright (C) 2022 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\nThis is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n\nWritten by David MacKenzie and Jim Meyering.\n',
    'lb_help': "Usage: test EXPRESSION\n  or:  test\n  or:  [ EXPRESSION ]\n  or:  [ ]\n  or:  [ OPTION\nExit with the status determined by EXPRESSION.\n\n      --help        display this help and exit\n      --version     output version information and exit\n\nAn omitted EXPRESSION defaults to false.  Otherwise,\nEXPRESSION is true or false and sets exit status.  It is one of:\n\n  ( EXPRESSION )               EXPRESSION is true\n  ! EXPRESSION                 EXPRESSION is false\n  EXPRESSION1 -a EXPRESSION2   both EXPRESSION1 and EXPRESSION2 are true\n  EXPRESSION1 -o EXPRESSION2   either EXPRESSION1 or EXPRESSION2 is true\n\n  -n STRING            the length of STRING is nonzero\n  STRING               equivalent to -n STRING\n  -z STRING            the length of STRING is zero\n  STRING1 = STRING2    the strings are equal\n  STRING1 != STRING2   the strings are not equal\n\n  INTEGER1 -eq INTEGER2   INTEGER1 is equal to INTEGER2\n  INTEGER1 -ge INTEGER2   INTEGER1 is greater than or equal to INTEGER2\n  INTEGER1 -gt INTEGER2   INTEGER1 is greater than INTEGER2\n  INTEGER1 -le INTEGER2   INTEGER1 is less than or equal to INTEGER2\n  INTEGER1 -lt INTEGER2   INTEGER1 is less than INTEGER2\n  INTEGER1 -ne INTEGER2   INTEGER1 is not equal to INTEGER2\n\n  FILE1 -ef FILE2   FILE1 and FILE2 have the same device and inode numbers\n  FILE1 -nt FILE2   FILE1 is newer (modification date) than FILE2\n  FILE1 -ot FILE2   FILE1 is older than FILE2\n\n  -b FILE     FILE exists and is block special\n  -c FILE     FILE exists and is character special\n  -d FILE     FILE exists and is a directory\n  -e FILE     FILE exists\n  -f FILE     FILE exists and is a regular file\n  -g FILE     FILE exists and is set-group-ID\n  -G FILE     FILE exists and is owned by the effective group ID\n  -h FILE     FILE exists and is a symbolic link (same as -L)\n  -k FILE     FILE exists and has its sticky bit set\n  -L FILE     FILE exists and is a symbolic link (same as -h)\n  -N FILE     FILE exists and has been modified since it was last read\n  -O FILE     FILE exists and is owned by the effective user ID\n  -p FILE     FILE exists and is a named pipe\n  -r FILE     FILE exists and the user has read access\n  -s FILE     FILE exists and has a size greater than zero\n  -S FILE     FILE exists and is a socket\n  -t FD       file descriptor FD is opened on a terminal\n  -u FILE     FILE exists and its set-user-ID bit is set\n  -w FILE     FILE exists and the user has write access\n  -x FILE     FILE exists and the user has execute (or search) access\n\nExcept for -h and -L, all FILE-related tests dereference symbolic links.\nBeware that parentheses need to be escaped (e.g., by backslashes) for shells.\nINTEGER may also be -l STRING, which evaluates to the length of STRING.\n\nNOTE: Binary -a and -o are inherently ambiguous.  Use 'test EXPR1 && test\nEXPR2' or 'test EXPR1 || test EXPR2' instead.\n\nNOTE: [ honors the --help and --version options, but test does not.\ntest treats each of those as it treats any other nonempty STRING.\n\nNOTE: your shell may have its own version of test and/or [, which usually supersedes\nthe version described here.  Please refer to your shell's documentation\nfor details about the options it supports.\n\nGNU coreutils online help: <https://www.gnu.org/software/coreutils/>\nReport any translation bugs to <https://translationproject.org/team/>\nFull documentation <https://www.gnu.org/software/coreutils/test>\nor available locally via: info '(coreutils) test invocation'\n",
    'lb_ver': '[ (GNU coreutils) 9.1\nCopyright (C) 2022 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\nThis is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n\nWritten by Kevin Braunsdorf and Matthew Bradburn.\n',
    'ss_help': "Usage: ss [ OPTIONS ]\n       ss [ OPTIONS ] [ FILTER ]\n   -h, --help          this message\n   -V, --version       output version information\n   -n, --numeric       don't resolve service names\n   -r, --resolve       resolve host names\n   -a, --all           display all sockets\n   -l, --listening     display listening sockets\n   -o, --options       show timer information\n   -e, --extended      show detailed socket information\n   -m, --memory        show socket memory usage\n   -p, --processes     show process using socket\n   -T, --threads       show thread using socket\n   -i, --info          show internal TCP information\n       --tipcinfo      show internal tipc socket information\n   -s, --summary       show socket usage summary\n       --tos           show tos and priority information\n       --cgroup        show cgroup information\n   -b, --bpf           show bpf filter socket information\n   -E, --events        continually display sockets as they are destroyed\n   -Z, --context       display task SELinux security contexts\n   -z, --contexts      display task and socket SELinux security contexts\n   -N, --net           switch to the specified network namespace name\n\n   -4, --ipv4          display only IP version 4 sockets\n   -6, --ipv6          display only IP version 6 sockets\n   -0, --packet        display PACKET sockets\n   -t, --tcp           display only TCP sockets\n   -M, --mptcp         display only MPTCP sockets\n   -S, --sctp          display only SCTP sockets\n   -u, --udp           display only UDP sockets\n   -d, --dccp          display only DCCP sockets\n   -w, --raw           display only RAW sockets\n   -x, --unix          display only Unix domain sockets\n       --tipc          display only TIPC sockets\n       --vsock         display only vsock sockets\n       --xdp           display only XDP sockets\n   -f, --family=FAMILY display sockets of type FAMILY\n       FAMILY := {inet|inet6|link|unix|netlink|vsock|tipc|xdp|help}\n\n   -K, --kill          forcibly close sockets, display what was closed\n   -H, --no-header     Suppress header line\n   -O, --oneline       socket's data printed on a single line\n       --inet-sockopt  show various inet socket options\n\n   -A, --query=QUERY, --socket=QUERY\n       QUERY := {all|inet|tcp|mptcp|udp|raw|unix|unix_dgram|unix_stream|unix_seqpacket|packet|packet_raw|packet_dgram|netlink|dccp|sctp|vsock_stream|vsock_dgram|tipc|xdp}[,QUERY]\n\n   -D, --diag=FILE     Dump raw information about TCP sockets to FILE\n   -F, --filter=FILE   read filter information from FILE\n       FILTER := [ state STATE-FILTER ] [ EXPRESSION ]\n       STATE-FILTER := {all|connected|synchronized|bucket|big|TCP-STATES}\n         TCP-STATES := {established|syn-sent|syn-recv|fin-wait-{1,2}|time-wait|closed|close-wait|last-ack|listening|closing}\n          connected := {established|syn-sent|syn-recv|fin-wait-{1,2}|time-wait|close-wait|last-ack|closing}\n       synchronized := {established|syn-recv|fin-wait-{1,2}|time-wait|close-wait|last-ack|closing}\n             bucket := {syn-recv|time-wait}\n                big := {established|syn-sent|fin-wait-{1,2}|closed|close-wait|last-ack|listening|closing}\n",
    'ssh_usage': 'usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface]\n           [-b bind_address] [-c cipher_spec] [-D [bind_address:]port]\n           [-E log_file] [-e escape_char] [-F configfile] [-I pkcs11]\n           [-i identity_file] [-J [user@]host[:port]] [-L address]\n           [-l login_name] [-m mac_spec] [-O ctl_cmd] [-o option] [-p port]\n           [-Q query_option] [-R address] [-S ctl_path] [-W host:port]\n           [-w local_tun[:remote_tun]] destination [command [argument ...]]\n',
    'file_usage': 'Usage: file [-bcCdEhikLlNnprsSvzZ0] [--apple] [--extension] [--mime-encoding]\n            [--mime-type] [-e <testname>] [-F <separator>]  [-f <namefile>]\n            [-m <magicfiles>] [-P <parameter=value>] [--exclude-quiet]\n            <file> ...\n       file -C [-m <magicfiles>]\n       file [--help]\n',
    'ping_usage': '\nUsage\n  ping [options] <destination>\n\nOptions:\n  <destination>      dns name or ip address\n  -a                 use audible ping\n  -A                 use adaptive ping\n  -B                 sticky source address\n  -c <count>         stop after <count> replies\n  -C                 call connect() syscall on socket creation\n  -D                 print timestamps\n  -d                 use SO_DEBUG socket option\n  -e <identifier>    define identifier for ping session, default is random for\n                     SOCK_RAW and kernel defined for SOCK_DGRAM\n                     Imply using SOCK_RAW (for IPv4 only for identifier 0)\n  -f                 flood ping\n  -h                 print help and exit\n  -I <interface>     either interface name or address\n  -i <interval>      seconds between sending each packet\n  -L                 suppress loopback of multicast packets\n  -l <preload>       send <preload> number of packages while waiting replies\n  -m <mark>          tag the packets going out\n  -M <pmtud opt>     define mtu discovery, can be one of <do|dont|want>\n  -n                 no dns name resolution\n  -O                 report outstanding replies\n  -p <pattern>       contents of padding byte\n  -q                 quiet output\n  -Q <tclass>        use quality of service <tclass> bits\n  -s <size>          use <size> as number of data bytes to be sent\n  -S <size>          use <size> as SO_SNDBUF socket option value\n  -t <ttl>           define time to live\n  -U                 print user-to-user latency\n  -v                 verbose output\n  -V                 print version and exit\n  -w <deadline>      reply wait <deadline> in seconds\n  -W <timeout>       time to wait for response\n\nIPv4 options:\n  -4                 use IPv4\n  -b                 allow pinging broadcast\n  -R                 record route\n  -T <timestamp>     define timestamp, can be one of <tsonly|tsandaddr|tsprespec>\n\nIPv6 options:\n  -6                 use IPv6\n  -F <flowlabel>     define flow label, default is random\n  -N <nodeinfo opt>  use icmp6 node info query, try <help> as argument\n\nFor more details see ping(8).\n',
}


def _log(msg):
    try:
        from twisted.python import log as _tlog
        _tlog.msg(f"r16_authshell: {msg}")
    except Exception:
        pass


def _safe(fn):
    try:
        fn()
    except Exception:
        _log(f"{fn.__name__} failed: {traceback.format_exc()}")


def _prefix(cmd) -> str:
    sh = getattr(cmd, "shell", None)
    try:
        return sh.error_prefix()  # type: ignore[union-attr]
    except Exception:
        return "-bash: "


def _q(s: str) -> str:
    """coreutils quote() in a UTF-8 locale."""
    return "‘" + s + "’"


def _qaf(s: str) -> str:
    """coreutils quoteaf (shell-escape style): plain names in '...'."""
    try:
        from cowrie.commands.r12_coreutils_shell import quoteaf
        return quoteaf(s)
    except Exception:
        return "'" + s.replace("'", "'\\''") + "'"


def _etc(cmd, name: str) -> list:
    try:
        raw = cmd.protocol.fs.file_contents("/etc/" + name).decode("utf-8", "replace")
    except Exception:
        return []
    return [ln.split(":") for ln in raw.splitlines() if ln and not ln.startswith("#")]


def _tty(cmd) -> str:
    try:
        from cowrie.shell import procdyn as _pd
        return _pd.tty_of(cmd.protocol)
    except Exception:
        return "pts/0"


def _journal(cmd, ident: str, rows) -> None:
    try:
        from cowrie.commands import sysextra as _sx
        unit = f"session-{_sx.session_number(cmd.protocol)}.scope"
        _sx.journal_add(cmd.protocol, [(t, ident, int(cmd.pid), m, unit, p) for t, m, p in rows])
    except Exception:
        pass


def _logname(cmd) -> str:
    try:
        return str(cmd.protocol.user.username)
    except Exception:
        return str(cmd.user.get("username", "root"))


# =================================================================================================== 1. su
from cowrie.commands import su as _SU  # noqa: E402


class _SuOptErr(Exception):
    pass


class Command_su(_SU.Command_su):
    FAIL_DELAY = (2.4, 3.2)
    PASSWD_TIMEOUT = 60

    def start(self) -> None:
        self.awaiting = False
        self._target = "root"
        try:
            self._start()
        except _SuOptErr as e:
            self.errorWrite(f"su: {e}\nTry 'su --help' for more information.\n")
            self.exit(1)
        except Exception:
            _log("su crashed: " + traceback.format_exc())
            self.exit(1)

    def _parse(self):
        login = preserve = False
        command = None
        args = list(self.args)
        i = 0
        nonopt: list = []
        longs = {"--login": "l", "--preserve-environment": "m", "--command": "c", "--session-command": "C",
                 "--fast": "f", "--shell": "s", "--group": "g", "--supp-group": "G", "--pty": "P",
                 "--whitelist-environment": "w", "--help": "h", "--version": "V"}
        takes = set("csgGwC")
        while i < len(args):
            a = args[i]
            if a == "--":
                nonopt.extend(args[i + 1:])
                break
            if a == "-" or not a.startswith("-"):
                nonopt.append(a)  # GNU getopt permutes: options after the user name are still su's
                i += 1
                continue
            if a.startswith("--"):
                name, eq, val = a.partition("=")
                hits = [k for k in longs if k.startswith(name)]
                if name in longs:
                    hits = [name]
                if len(hits) != 1:
                    raise _SuOptErr(f"unrecognized option '{a}'" if not hits else f"option '{a}' is ambiguous")
                o = longs[hits[0]]
                if o in takes and not eq:
                    i += 1
                    if i >= len(args):
                        raise _SuOptErr(f"option '{hits[0]}' requires an argument")
                    val = args[i]
                pairs = [(o, val)]
            else:
                pairs = []
                j = 1
                while j < len(a):
                    ch = a[j]
                    if ch not in "cCfgGlmpPswhV":
                        raise _SuOptErr(f"invalid option -- '{ch}'")
                    if ch in takes:
                        val = a[j + 1:]
                        if not val:
                            i += 1
                            if i >= len(args):
                                raise _SuOptErr(f"option requires an argument -- '{ch}'")
                            val = args[i]
                        pairs.append((ch, val))
                        break
                    pairs.append((ch, ""))
                    j += 1
            for o, v in pairs:
                if o == "l":
                    login = True
                elif o in ("m", "p"):
                    preserve = True
                elif o in ("c", "C"):
                    command = v
                elif o == "h":
                    return "help"
                elif o == "V":
                    return "version"
                elif o in ("g", "G") and int(self.user.get("uid", 1)) != 0:
                    raise _SuOptErr("only root can specify alternative groups")
            i += 1
        rest = nonopt
        if rest[:1] == ["-"]:
            login = True
            rest = rest[1:]
        target = rest.pop(0) if rest else "root"
        return target, login, preserve, command

    def _start(self) -> None:
        r = self._parse()
        if r == "help":
            self.write(_SU.SU_HELP)
            self.exit(0)
            return
        if r == "version":
            self.write("su from util-linux 2.38.1\n")
            self.exit(0)
            return
        target, login, preserve, command = r
        self._target = target
        try:
            pwentry = _SU.pwd.Passwd().getpwnam(target)
        except KeyError:
            self.errorWrite(f"su: user {target} does not exist or the user entry does not contain all the required fields\n")
            self.exit(1)
            return
        self._su_state = {"pwentry": pwentry, "login_shell": login, "preserve_env": preserve, "command": command}
        self._login = login
        if int(self.user.get("uid", 1)) == 0:
            self._success(log_event=False)
            return
        piped = getattr(self, "input_data", None)
        if piped is not None:
            self.errorWrite("Password: ")
            line = piped.decode("utf-8", "replace").split("\n", 1)[0] if isinstance(piped, bytes) else str(piped).split("\n", 1)[0]
            self._check(line.rstrip("\r"))
            return
        self._tty_write("Password: ")
        self.protocol.password_input = True
        self.awaiting = True
        try:
            self._pwt = self.callLater(self.PASSWD_TIMEOUT, self._timeout)
        except Exception:
            self._pwt = None

    # ------------------------------------------------------------------ terminal helpers
    def _tty_write(self, text: str) -> None:
        term = getattr(self.protocol, "terminal", None)
        if term is not None and getattr(term, "has_pty", True):
            try:
                term.write(text.encode("utf8"))
                return
            except Exception:
                pass
        self.errorWrite(text)

    def _stop_wait(self) -> bool:
        if not self.awaiting:
            return False
        self.awaiting = False
        t = getattr(self, "_pwt", None)
        if t is not None:
            try:
                if t.active():
                    t.cancel()
            except Exception:
                pass
        return True

    def exit(self, *a, **k):
        try:
            self.protocol.password_input = False
        except Exception:
            pass
        return super().exit(*a, **k)

    def lineReceived(self, line: str) -> None:
        if not self._stop_wait():
            return
        self.protocol.password_input = False  # the protocol already echoed the Enter as a newline
        self._check(line.rstrip("\r\n"))

    def handle_CTRL_C(self) -> None:
        if self._stop_wait():
            self.protocol.password_input = False
            self._tty_write("\n")
            self.exit(130)
            return
        try:
            super().handle_CTRL_C()
        except Exception:
            self.exit(130)

    def handle_CTRL_D(self) -> None:
        if self._stop_wait():
            self.protocol.password_input = False
            self._tty_write("\n")
            self._check("")
            return
        try:
            super().handle_CTRL_D()
        except Exception:
            pass

    def eofReceived(self) -> None:
        if self._stop_wait():
            try:
                self.protocol.password_input = False
            except Exception:
                pass
            if getattr(getattr(self.protocol, "terminal", None), "has_pty", True):
                self._tty_write("\n")
            self._check("")

    def _timeout(self) -> None:
        # util-linux su has no timeout of its own; the visitor's idle timeout ends the session long before.
        if self.awaiting and not self.exited:
            self._stop_wait()
            self._tty_write("\n")
            self._check("")

    # ------------------------------------------------------------------ authentication
    def _password_ok(self, pw: str) -> bool:
        name = self._target
        field = None
        for f in _etc(self, "shadow"):
            if f[0] == name and len(f) > 1:
                field = f[1]
                break
        if field is None:
            return False
        if field == "":
            return pw == ""
        if field[:1] in ("!", "*") or field == "x":
            return False
        if not pw:
            return False
        try:
            from cowrie.core.auth import UserDB
            db = UserDB()
            nb = name.encode("utf8")
            if not any(db.match_rule(login, nb) for (login, _pw) in db.userdb):
                return False
            return bool(db.checklogin(nb, pw.encode("utf8")))
        except Exception:
            return False

    def _event(self, pw: str, ok: bool) -> None:
        try:
            self.protocol.events.dispatch(
                "cowrie.su.password", "su password attempt by %(username)s for %(target)s: %(password)s (%(success)s)",
                username=self.user.get("username"), target=self._target, password=pw, success=ok)
        except Exception:
            pass

    def _svc(self) -> str:
        return "su-l" if getattr(self, "_login", False) else "su"

    def _check(self, pw: str) -> None:
        ok = self._password_ok(pw)
        self._event(pw, ok)
        if ok:
            self._success()
            return
        me, uid, tty = self.user.get("username", "mark"), self.user.get("uid", 1000), _tty(self)
        now = time.time()
        _journal(self, "su", [
            (now, f"pam_unix({self._svc()}:auth): authentication failure; logname={_logname(self)} uid={uid} euid=0 "
                  f"tty=/dev/{tty} ruser={me} rhost=  user={self._target}", 5)])
        lo, hi = self.FAIL_DELAY
        try:
            self.protocol.password_input = True  # no echo while pam_unix "waits"
        except Exception:
            pass

        def after() -> None:
            if self.exited:
                return
            _journal(self, "su", [(time.time(), f"FAILED SU (to {self._target}) {me} on {tty}", 5)])
            self.errorWrite("su: Authentication failure\n")
            self.exit(1)

        try:
            self.callLater(random.uniform(lo, hi), after)
        except Exception:
            after()

    def _success(self, log_event: bool = True) -> None:
        try:
            self.protocol.password_input = False
        except Exception:
            pass
        pw = self._su_state["pwentry"]
        me, uid, tty = self.user.get("username", "mark"), self.user.get("uid", 1000), _tty(self)
        now = time.time()
        _journal(self, "su", [
            (now, f"(to {self._target}) {me} on {tty}", 5),
            (now, f"pam_unix({self._svc()}:session): session opened for user {self._target}(uid={pw['pw_uid']}) "
                  f"by {_logname(self)}(uid={uid})", 6)])
        self.switch_user()


commands["su"] = Command_su
commands["/bin/su"] = Command_su
commands["/usr/bin/su"] = Command_su


# =================================================================================================== 2. chown / chgrp
from cowrie.commands import sysextra as _SX  # noqa: E402


class _Chown(_SX.Base):
    cmd_name = "chown"
    is_chgrp = False

    def _ids(self):
        users = {f[0]: (int(f[2]), int(f[3])) for f in _etc(self, "passwd") if len(f) > 3 and f[2].isdigit() and f[3].isdigit()}
        groups = {f[0]: int(f[2]) for f in _etc(self, "group") if len(f) > 2 and f[2].isdigit()}
        return users, groups

    def _name_u(self, uid: int) -> str:
        for n, (u, _g) in self._users.items():
            if u == uid:
                return n
        return str(uid)

    def _name_g(self, gid: int) -> str:
        for n, g in self._groups.items():
            if g == gid:
                return n
        return str(gid)

    def _my_gids(self) -> set:
        gids = {int(self.user.get("gid", -1))}
        me = self.username
        for f in _etc(self, "group"):
            if len(f) > 3 and me in f[3].split(",") and f[2].isdigit():
                gids.add(int(f[2]))
        return gids

    def _user(self, s: str):
        if s in self._users:
            return self._users[s][0]
        if s.isdigit():
            return int(s)
        return None

    def _group(self, s: str):
        if s in self._groups:
            return self._groups[s]
        if s.isdigit():
            return int(s)
        return None

    def _spec(self, spec: str):
        """-> (uid, gid) with -1 = unchanged, or None after printing the error."""
        n = self.cmd_name
        if self.is_chgrp:
            if spec == "":
                return -1, -1
            g = self._group(spec)
            if g is None:
                self.errorWrite(f"{n}: invalid group: {_q(spec)}\n")
                return None
            return -1, g
        if ":" in spec:
            u, _, g = spec.partition(":")
        elif "." in spec and spec.split(".", 1)[0] in self._users:
            self.errorWrite(f"{n}: warning: '.' should be ':': {_q(spec)}\n")
            u, _, g = spec.partition(".")
        else:
            u, g = spec, None
        uid = gid = -1
        if u:
            uid = self._user(u)
            if uid is None:
                self.errorWrite(f"{n}: invalid user: {_q(spec)}\n")
                return None
        if g:
            gid = self._group(g)
            if gid is None:
                self.errorWrite(f"{n}: invalid group: {_q(spec)}\n")
                return None
        elif g == "" and u:  # "user:" = the user's login group
            gid = self._users[u][1] if u in self._users else -1
        return uid, gid

    def run(self):
        n = self.cmd_name
        self._users, self._groups = self._ids()
        longs = ["changes", "silent", "quiet", "verbose", "dereference", "no-dereference", "recursive", "reference=",
                 "from=", "preserve-root", "no-preserve-root", "help", "version"]
        o = self.parse("cfvhRHLP", longs)
        if o is None:
            return
        opts, rest = o
        f = {}
        for k, v in opts:
            f[k] = v
        if "--help" in f:
            self.write(_TEXTS.get(n + "_help", ""))
            return
        if "--version" in f:
            self.write(_TEXTS.get(n + "_ver", ""))
            return
        self.verbose = "-v" in f or "--verbose" in f
        self.changes = "-c" in f or "--changes" in f
        self.silent = "-f" in f or "--silent" in f or "--quiet" in f
        self.recursive = "-R" in f or "--recursive" in f
        self.nodef = "-h" in f or "--no-dereference" in f
        ref = f.get("--reference")
        if ref is None and not rest:
            self.errorWrite(f"{n}: missing operand\nTry '{n} --help' for more information.\n")
            self.exit_code = 1
            return
        if ref is None and len(rest) < 2:
            self.errorWrite(f"{n}: missing operand after {_q(rest[0])}\nTry '{n} --help' for more information.\n")
            self.exit_code = 1
            return
        if ref is not None:
            if not rest:
                self.errorWrite(f"{n}: missing operand\nTry '{n} --help' for more information.\n")
                self.exit_code = 1
                return
            rp = self.fs.resolve_path(ref, self.cwd)
            node = self.fs.getfile(rp)
            if node is None:
                self.errorWrite(f"{n}: failed to get attributes of {_q(ref)}: No such file or directory\n")
                self.exit_code = 1
                return
            uid, gid = (-1 if self.is_chgrp else node[F.A_UID]), node[F.A_GID]
            files = rest
        else:
            sp = self._spec(rest[0])
            if sp is None:
                self.exit_code = 1
                return
            uid, gid = sp
            files = rest[1:]
        self.from_ = None
        if "--from" in f:
            fu, _, fg = f["--from"].partition(":")
            self.from_ = (self._user(fu) if fu else None, self._group(fg) if fg else None)
        self.mygids = self._my_gids()
        for name in files:
            self._one(name, uid, gid, top=True)

    def _desc(self, uid: int, gid: int, want_u: bool) -> str:
        if want_u and self._spec_g and not self.is_chgrp:
            return f"{self._name_u(uid)}:{self._name_g(gid)}"
        if want_u and not self.is_chgrp:
            return self._name_u(uid)
        return self._name_g(gid)

    def _one(self, name: str, uid: int, gid: int, top: bool = False) -> None:
        n = self.cmd_name
        path = self.fs.resolve_path(name, self.cwd)
        if not self.fs.perm(path, ""):
            if not self.silent:
                self.errorWrite(f"{n}: cannot access {_qaf(name)}: Permission denied\n")
            self.exit_code = 1
            return
        follow = not self.nodef and (top or not self.recursive)
        node = self.fs.getfile(path, follow_symlinks=follow)
        if node is None:
            if not self.silent:
                self.errorWrite(f"{n}: cannot access {_qaf(name)}: No such file or directory\n")
            self.exit_code = 1
            return
        is_dir = node[F.A_TYPE] == F.T_DIR
        if self.recursive and is_dir and not (node[F.A_TYPE] == F.T_LINK):
            if self.uid != 0 and not (self.fs.perm(path, "r") and self.fs.perm(path, "x")):
                if not self.silent:
                    self.errorWrite(f"{n}: cannot read directory {_qaf(name)}: Permission denied\n")
                self.exit_code = 1
            else:
                try:
                    entries = list(self.fs.get_path(path, follow_symlinks=True))
                except Exception:
                    entries = []
                for e in entries:
                    en = e[F.A_NAME]
                    if en in (".", ".."):
                        continue
                    self._one(posixpath.join(name, en), uid, gid)
        ou, og = node[F.A_UID], node[F.A_GID]
        if self.from_ is not None:
            fu, fg = self.from_
            if (fu is not None and fu != ou) or (fg is not None and fg != og):
                return
        nu = ou if uid == -1 else uid
        ng = og if gid == -1 else gid
        want_u = uid != -1 and not self.is_chgrp
        self._spec_g = gid != -1
        what = "ownership" if want_u else "group"
        if uid == -1 and gid == -1:
            if self.verbose:
                self.write(f"{what} of {_qaf(name)} retained as {self._desc(ou, og, want_u)}\n")
            return
        ok = True
        if self.uid != 0:
            owner = ou == self.uid
            if uid != -1 and not (owner and uid == ou):
                ok = False
            if gid != -1 and not (owner and (gid == og or gid in self.mygids)):
                ok = False
        if not ok:
            if not self.silent:
                self.errorWrite(f"{n}: changing {what} of {_qaf(name)}: Operation not permitted\n")
                if self.verbose:
                    self.write(f"failed to change {what} of {_qaf(name)} from {self._desc(ou, og, want_u)} to "
                               f"{self._desc(nu, ng, want_u)}\n")
            self.exit_code = 1
            return
        changed = (nu, ng) != (ou, og)
        if changed:
            try:
                fs = self.protocol.fs
                if follow:
                    fs.chown(path, uid, gid)
                else:
                    ens = getattr(fs, "_ensure_private_fs", None)
                    if ens:
                        ens()
                    nd = fs.getfile(path, follow_symlinks=False)
                    if nd is not None:
                        if uid != -1:
                            nd[F.A_UID] = uid
                        if gid != -1:
                            nd[F.A_GID] = gid
            except Exception:
                _log("chown apply failed: " + traceback.format_exc())
        if changed and (self.verbose or self.changes):
            self.write(f"changed {what} of {_qaf(name)} from {self._desc(ou, og, want_u)} to {self._desc(nu, ng, want_u)}\n")
        elif not changed and self.verbose:
            self.write(f"{what} of {_qaf(name)} retained as {self._desc(ou, og, want_u)}\n")


class Command_chown(_Chown):
    cmd_name = "chown"


class Command_chgrp(_Chown):
    cmd_name = "chgrp"
    is_chgrp = True


for _n, _c in (("chown", Command_chown), ("chgrp", Command_chgrp)):
    commands[_n] = _c
    commands[f"/bin/{_n}"] = _c
    commands[f"/usr/bin/{_n}"] = _c


# =================================================================================================== 9. test / [
class _TestSyntax(Exception):
    pass


_BINOPS = ("=", "==", "!=", "<", ">", "-nt", "-ot", "-ef", "-eq", "-ne", "-lt", "-le", "-gt", "-ge")
_UNOPS_BASH = set("abcdefghknoprstuvwxzGLOSNR")
_UNOPS_CU = set("rwxOGefdsScbpLhtugknzN")
_SHOPTS_ON = {"braceexpand", "emacs", "hashall", "histexpand", "history", "interactive-comments", "monitor"}


class Command_test(HoneyPotCommand):
    bracket = False

    def call(self) -> None:
        argv0 = getattr(getattr(self, "pp", None), "argv0", None) or ("[" if self.bracket else "test")
        self.cu = "/" in argv0  # /usr/bin/test, /usr/bin/[ = coreutils
        self.name = argv0 if self.cu else ("[" if self.bracket else "test")
        try:
            self.exit_code = 0 if self._main(list(self.args)) else 1
        except _TestSyntax as e:
            if self.cu:
                self.errorWrite(f"{self.name}: {e}\n")
            else:
                self.errorWrite(f"{_prefix(self)}{self.name}: {e}\n")
            self.exit_code = 2
        except Exception:
            _log("test crashed: " + traceback.format_exc())
            self.exit_code = 2

    # --------------------------------------------------------------- driver (bash test_command)
    def _main(self, args: list) -> bool:
        if self.bracket:
            if self.cu and len(args) == 1 and args[0] in ("--help", "--version"):
                self.write(_TEXTS.get("lb_help" if args[0] == "--help" else "lb_ver", ""))
                return True
            if not args or args[-1] != "]":
                raise _TestSyntax("missing ‘]’" if self.cu else "missing `]'")
            args = args[:-1]
        self.argv = ["test"] + args
        self.argc = len(self.argv)
        self.pos = 1
        if self.pos >= self.argc:
            return False
        value = self._posixtest()
        if self.pos != self.argc:
            if self.cu:
                raise _TestSyntax(f"extra argument {_q(self.argv[self.pos])}")
            if self.pos < self.argc and self.argv[self.pos][:1] == "-":
                raise _TestSyntax(f"syntax error: `{self.argv[self.pos]}' unexpected")
            raise _TestSyntax("too many arguments")
        return value

    def _err_unary(self, w):
        return _TestSyntax(f"{_q(w)}: unary operator expected" if self.cu else f"{w}: unary operator expected")

    def _err_binary(self, w):
        return _TestSyntax(f"{_q(w)}: binary operator expected" if self.cu else f"{w}: binary operator expected")

    def _beyond(self):
        if self.cu:
            return _TestSyntax(f"missing argument after {_q(self.argv[self.argc - 1])}")
        return _TestSyntax("argument expected")

    def _advance(self, f: bool) -> None:
        self.pos += 1
        if f and self.pos >= self.argc:
            raise self._beyond()

    def _is_unop(self, w: str) -> bool:
        return len(w) == 2 and w[0] == "-" and w[1] in (_UNOPS_CU if self.cu else _UNOPS_BASH)

    @staticmethod
    def _is_binop(w: str) -> bool:
        return w in _BINOPS

    def _one(self, s: str) -> bool:
        return s != ""

    def _posixtest(self) -> bool:
        a, n = self.argv, self.argc - 1
        if n == 1:
            self.pos = self.argc
            return self._one(a[1])
        if n == 2:
            v = self._two()
            self.pos = self.argc
            return v
        if n == 3:
            return self._three()
        if n == 4:
            if a[self.pos] == "!":
                self._advance(True)
                return not self._three()
            if a[self.pos] == "(" and a[self.argc - 1] == ")":
                self._advance(True)
                v = self._two()
                self.pos = self.argc
                return v
        return self._expr()

    def _two(self) -> bool:
        a, p = self.argv, self.pos
        if a[p] == "!":
            return a[p + 1] == ""
        if len(a[p]) == 2 and a[p][0] == "-":
            if self._is_unop(a[p]):
                return self._unary()
            raise self._err_unary(a[p])
        if self.cu:
            raise self._beyond()
        raise self._err_unary(a[p])

    def _three(self) -> bool:
        a, p = self.argv, self.pos
        if self._is_binop(a[p + 1]):
            v = self._binary()
            self.pos = self.argc
            return v
        if a[p + 1] in ("-a", "-o"):
            if a[p + 1] == "-a":
                v = self._one(a[p]) and self._one(a[p + 2])
            else:
                v = self._one(a[p]) or self._one(a[p + 2])
            self.pos = self.argc
            return v
        if a[p] == "!":
            self._advance(True)
            v = not self._two()
            self.pos = self.argc
            return v
        if a[p] == "(" and a[p + 2] == ")":
            v = self._one(a[p + 1])
            self.pos = self.argc
            return v
        raise self._err_binary(a[p + 1])

    def _expr(self) -> bool:
        if self.pos >= self.argc:
            raise self._beyond()
        return self._or()

    def _or(self) -> bool:
        v = self._and()
        if self.pos < self.argc and self.argv[self.pos] == "-o":
            self._advance(False)
            v2 = self._or()
            return v or v2
        return v

    def _and(self) -> bool:
        v = self._term()
        if self.pos < self.argc and self.argv[self.pos] == "-a":
            self._advance(False)
            v2 = self._and()
            return v and v2
        return v

    def _term(self) -> bool:
        a = self.argv
        if self.pos >= self.argc:
            raise self._beyond()
        if a[self.pos] == "!":
            neg = 0
            while self.pos < self.argc and a[self.pos] == "!":
                self._advance(True)
                neg = 1 - neg
            return (not self._term()) if neg else self._term()
        if a[self.pos] == "(":
            self._advance(True)
            v = self._expr()
            if self.pos >= self.argc:
                raise _TestSyntax(f"{_q(')')} expected" if self.cu else "`)' expected")
            if a[self.pos] != ")":
                raise _TestSyntax(f"{_q(')')} expected, found {_q(a[self.pos])}" if self.cu
                                  else f"`)' expected, found {a[self.pos]}")
            self._advance(False)
            return v
        if self.pos + 3 <= self.argc and self._is_binop(a[self.pos + 1]):
            return self._binary()
        if self.pos + 2 <= self.argc and self._is_unop(a[self.pos]):
            return self._unary()
        v = a[self.pos] != ""
        self._advance(False)
        return v

    # --------------------------------------------------------------- operators
    def _unary(self) -> bool:
        a = self.argv
        op = a[self.pos]
        if op == "-t":
            self._advance(False)
            if self.pos < self.argc:
                if self._num(a[self.pos], strict=False) is not None:
                    self._advance(False)
                    return self._utest(op, a[self.pos - 1])
                return False
            return self._utest(op, "1")
        self._advance(True)
        self._advance(False)
        return self._utest(op, a[self.pos - 1])

    def _binary(self) -> bool:
        a = self.argv
        w = a[self.pos + 1]
        v = self._btest(w, a[self.pos], a[self.pos + 2])
        self.pos += 3
        return v

    def _num(self, s: str, strict: bool = True):
        m = re.fullmatch(r"[ \t\n]*([+-]?[0-9]+)[ \t\n]*", s)
        if not m:
            return None
        v = int(m.group(1))
        if not self.cu and not (-(1 << 63) <= v < (1 << 63)):
            return None
        return v

    def _int(self, s: str) -> int:
        v = self._num(s)
        if v is None:
            raise _TestSyntax(f"invalid integer {_q(s)}" if self.cu else f"{s}: integer expression expected")
        return v

    def _btest(self, op: str, l: str, r: str) -> bool:
        if op in ("=", "=="):
            return l == r
        if op == "!=":
            return l != r
        if op == "<":
            return l.encode("utf8", "surrogateescape") < r.encode("utf8", "surrogateescape")
        if op == ">":
            return l.encode("utf8", "surrogateescape") > r.encode("utf8", "surrogateescape")
        if op in ("-nt", "-ot", "-ef"):
            a, b = self._node(l), self._node(r)
            if op == "-ef":
                return a is not None and b is not None and a is b
            ma = a[F.A_CTIME] if a is not None else None
            mb = b[F.A_CTIME] if b is not None else None
            if op == "-nt":
                return ma is not None and (mb is None or ma > mb)
            return mb is not None and (ma is None or ma < mb)
        x, y = self._int(l), self._int(r)
        return {"-eq": x == y, "-ne": x != y, "-lt": x < y, "-le": x <= y, "-gt": x > y, "-ge": x >= y}[op]

    def _node(self, name: str, follow: bool = True):
        if not name:
            return None
        try:
            p = self.fs.resolve_path(name, self.cwd)
            return self.fs.getfile(p, follow_symlinks=follow)
        except Exception:
            return None

    def _utest(self, op: str, arg: str) -> bool:
        c = op[1]
        if c == "z":
            return arg == ""
        if c == "n":
            return arg != ""
        if c == "t":
            try:
                fd = int(arg.strip())
            except ValueError:
                return False
            if fd not in (0, 1, 2) or not getattr(getattr(self.protocol, "terminal", None), "has_pty", True):
                return False
            if fd == 0:
                return getattr(self, "input_data", None) is None
            return fd == 2 or self._stdout_tty()
        if c == "v":
            env = getattr(self, "environ", {}) or {}
            return arg in env
        if c == "R":
            return False
        if c == "o":
            return arg in _SHOPTS_ON
        node = self._node(arg, follow=c not in "hL")
        if node is None:
            return False
        t, mode = node[F.A_TYPE], node[F.A_MODE] or 0
        if c in "ae":
            return True
        if c == "f":
            return t == F.T_FILE
        if c == "d":
            return t == F.T_DIR
        if c in "hL":
            return t == F.T_LINK
        if c == "b":
            return t == F.T_BLK or (mode & 0o170000) == 0o060000
        if c == "c":
            return t == F.T_CHR or (mode & 0o170000) == 0o020000
        if c == "p":
            return t == F.T_FIFO or (mode & 0o170000) == 0o010000
        if c == "S":
            return t == F.T_SOCK or (mode & 0o170000) == 0o140000
        if c == "s":
            return (node[F.A_SIZE] or 0) > 0
        if c == "u":
            return bool(mode & 0o4000)
        if c == "g":
            return bool(mode & 0o2000)
        if c == "k":
            return bool(mode & 0o1000)
        if c == "O":
            return node[F.A_UID] == self.user.get("uid")
        if c == "G":
            return node[F.A_GID] == self.user.get("gid")
        if c == "N":
            return False
        uid = int(self.user.get("uid", 0))
        if c in "rw":
            if uid == 0:
                return True
            p = self.fs.resolve_path(arg, self.cwd)
            return bool(self.fs.perm(p, c))
        if c == "x":
            if uid == 0:
                return t == F.T_DIR or bool(mode & 0o111)
            p = self.fs.resolve_path(arg, self.cwd)
            return bool(self.fs.perm(p, "x"))
        return False

    def _stdout_tty(self) -> bool:
        try:
            from cowrie.commands.binstubs import stdout_tty
            return bool(stdout_tty(self))
        except Exception:
            return True


class Command_lbracket(Command_test):
    bracket = True


commands["test"] = Command_test
commands["/usr/bin/test"] = Command_test
commands["["] = Command_lbracket
commands["/usr/bin/["] = Command_lbracket


# =================================================================================================== 13/15. PATH lookup
_BASH_BUILTINS = set(". : [ alias bg bind break builtin caller cd command compgen complete compopt continue declare dirs "
                     "disown echo enable eval exec exit export false fc fg getopts hash help history jobs kill let local "
                     "logout mapfile popd printf pushd pwd read readarray readonly return set shift shopt source suspend "
                     "test times trap true type typeset ulimit umask unalias unset wait".split())
_BIN = ("/usr/bin", "/bin", "/usr/local/bin", "/usr/games", "/usr/local/games")


def _install_path():
    from cowrie.shell import protocol as P

    cls = getattr(P, "HoneyPotBaseProtocol", None)
    if cls is None or getattr(cls.getCommand, "_hh_r16path", False):
        return
    orig = cls.getCommand

    def getCommand(self, cmd, paths, cwd):
        try:
            if cmd and "/" not in cmd and cmd in self.commands and cmd not in _BASH_BUILTINS:
                if any(f"{b}/{cmd}" in self.commands or self.fs.exists(f"{b}/{cmd}") for b in ("/usr/bin", "/bin")):
                    ok = False
                    for x in paths or []:
                        if not x:
                            continue
                        try:
                            d = self.fs.resolve_path(x, cwd).rstrip("/") or "/"
                        except Exception:
                            d = x
                        if d in _BIN[:2] or self.fs.exists(f"{d}/{cmd}") or f"{d}/{cmd}" in self.commands:
                            ok = True
                            break
                        if d in _BIN and f"{d}/{cmd}" in self.commands:
                            ok = True
                            break
                    if not ok:
                        return None
        except Exception:
            pass
        return orig(self, cmd, paths, cwd)

    getCommand._hh_r16path = True
    cls.getCommand = getCommand

    from cowrie.shell import honeypot as H

    sh = getattr(H, "HoneyPotShell", None)
    if sh is not None and hasattr(sh, "command_not_found_message") and \
            not getattr(sh.command_not_found_message, "_hh_r16", False):
        o_cnf = sh.command_not_found_message

        def command_not_found_message(self, cmd):
            try:
                env = getattr(self, "environ", None) or {}
                if "/" not in cmd and "PATH" not in env and cmd:
                    return f"{self.error_prefix()}{cmd}: No such file or directory\n"
            except Exception:
                pass
            return o_cnf(self, cmd)

        command_not_found_message._hh_r16 = True
        sh.command_not_found_message = command_not_found_message


try:
    from cowrie.shell import protocol as _P

    if getattr(_P, "HoneyPotBaseProtocol", None) is None:
        raise ImportError
    _install_path()
except Exception:
    try:
        from twisted.internet import reactor

        reactor.callWhenRunning(_install_path)
    except Exception:
        pass


# =================================================================================================== 15. texts
def _err_filter(cls, fn):
    """Rewrite what cls writes to stderr (str chunks); fn(self, text) -> text ('' drops it)."""
    if getattr(cls, "_hh_r16_filter", None) is cls:
        return
    o = cls.errorWrite

    def errorWrite(self, data, *a, **k):
        if isinstance(data, str):
            try:
                data = fn(self, data)
            except Exception:
                pass
            if not data:
                return None
        return o(self, data, *a, **k)

    cls.errorWrite = errorWrite
    cls._hh_r16_filter = cls


def _ping():
    from cowrie.commands import netfw as N

    cls = N.Command_ping

    def _usage(self):
        if getattr(self, "_hh_badopt", False):
            self.errorWrite(_TEXTS.get("ping_usage", ""))
        else:
            self._hh_noarg = True
            self.errorWrite("ping: usage error: Destination address required\n")

    o_err = cls.errorWrite

    def errorWrite(self, data, *a, **k):
        m = re.match(r"ping: invalid option -- '(.)'", data) if isinstance(data, str) else None
        if m:
            self._hh_badopt = True
            if m.group(1) in "ciwWstIlmMpQSeFNT":  # a known option letter = its argument was missing
                data = f"ping: option requires an argument -- '{m.group(1)}'\n"
        return o_err(self, data, *a, **k)

    o_exit = cls.exit

    def exit(self, *a, **k):
        if getattr(self, "_hh_noarg", False) and a and a[0] == 2:
            a = (1,) + tuple(a[1:])
        return o_exit(self, *a, **k)

    cls._usage = _usage
    cls.errorWrite = errorWrite
    cls.exit = exit


def _ssh():
    from cowrie.commands import netfw as N

    def _usage(self):
        self.errorWrite(_TEXTS["ssh_usage"])

    N.Command_ssh._usage = _usage


def _curl():
    from cowrie.commands import r8cmds as R

    _err_filter(R.Command_curl, lambda self, t: t.replace("curl: no URL specified!\n", ""))


def _dpkg():
    cls = _SX.Command_dpkg
    tail = ("\nType dpkg --help for help about installing and deinstalling packages [*];\n"
            "Use 'apt' or 'aptitude' for user-friendly package management;\n"
            "Type dpkg -Dhelp for a list of dpkg debug flag values;\n"
            "Type dpkg --force-help for a list of forcing options;\n"
            "Type dpkg-deb --help for help about manipulating *.deb files;\n\n"
            "Options marked [*] produce a lot of output - pipe it through 'less' or 'more' !\n")

    def parse(self, shorts, longs=(), status=1, args=None):
        try:
            return getopt.gnu_getopt(self.args if args is None else args, shorts, list(longs))
        except getopt.GetoptError as e:
            opt = ("--" if e.opt and len(e.opt) > 1 else "-") + (e.opt or "")
            if "requires argument" in e.msg:
                self.errorWrite(f"dpkg: error: {opt} needs a value\n" if opt.startswith("--")
                                else f"dpkg: error: -{e.opt} needs a value\n")
            else:
                self.errorWrite(f"dpkg: error: unknown option {opt}\n{tail}")
            self.exit_code = 2
            return None

    o_err = cls.errorWrite

    def errorWrite(self, data, *a, **k):
        if isinstance(data, str) and data.startswith("Type dpkg --help for help about installing") and not self.args:
            data = "dpkg: error: need an action option\n\n" + data
            self.exit_code = 2
        return o_err(self, data, *a, **k)

    cls.parse = parse
    cls.errorWrite = errorWrite


def _crontab():
    from cowrie.commands import crontab as C

    cls = C.Command_crontab
    if getattr(cls, "_hh_r16", False):
        return
    o_start = cls.start

    def start(self):
        try:
            if int(self.user.get("uid", 0)) != 0:
                a = list(self.args)
                for i, x in enumerate(a):
                    u = None
                    if x == "-u" and i + 1 < len(a):
                        u = a[i + 1]
                    elif x.startswith("-u") and len(x) > 2:
                        u = x[2:]
                    if u is not None:
                        self.errorWrite("must be privileged to use -u\n")
                        self.exit_code = 1
                        self.exit()
                        return
        except Exception:
            pass
        return o_start(self)

    cls.start = start
    cls._hh_r16 = True


def _mktemp():
    cls = _SX.Command_mktemp

    def fix(self, t):
        m = re.match(r"mktemp: failed to create (directory|file) via template '(.*)': (.*)\n$", t, re.S)
        if m:
            p = m.group(2)
            ops = [x for x in self.args if not x.startswith("-")]
            tpl = ops[0] if ops else "tmp.XXXXXXXXXX"
            suffix = ""
            for i, x in enumerate(self.args):
                if x.startswith("--suffix="):
                    suffix = x.split("=", 1)[1]
            xr = len(tpl) - len(tpl.rstrip("X"))
            if xr and len(p) >= xr + len(suffix):
                end = len(p) - len(suffix)
                p = p[:end - xr] + "X" * xr + p[end:]
            return f"mktemp: failed to create {m.group(1)} via template {_q(p)}: {m.group(3)}\n"
        t = re.sub(r"(template,? )'([^']*)'", lambda mm: mm.group(1) + _q(mm.group(2)), t)
        return t

    _err_filter(cls, fix)


def _xargs():
    from cowrie.commands import r12_coreutils_shell as X

    X.XARGS_USAGE = "Try 'xargs --help' for more information.\n"


def _journalctl():
    _err_filter(_SX.Command_journalctl, lambda self, t: t.replace("Try 'journalctl --help' for more information.\n", ""))


def _ss():
    cls = _SX.Command_ss

    def fix(self, t):
        if t == "Try 'ss --help' for more information.\n":
            self._hh_usage = True
            return _TEXTS["ss_help"]
        return t

    _err_filter(cls, fix)
    o_exit = cls.exit

    def exit(self, *a, **k):
        if getattr(self, "_hh_usage", False):
            self.exit_code = 255
            if a:
                a = (255,) + tuple(a[1:])
        return o_exit(self, *a, **k)

    cls.exit = exit


def _kill():
    from cowrie.commands import killfix as K

    cls = K.Command_kill
    o_usage = cls.usage

    def usage(self):
        if getattr(self, "builtin", False):
            self.errorWrite("kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]\n")
            self.exit_code = 2
            return None
        return o_usage(self)

    cls.usage = usage


def _ps():
    from cowrie.commands import fmtcmds as M

    cls = M.Command_ps
    o_bad = cls._bad

    def _bad(self, msg, *a, **k):
        if isinstance(msg, str) and msg.startswith("error: ") and "\nUsage:" in msg and "\n\nUsage:" not in msg:
            msg = msg.replace("\nUsage:", "\n\nUsage:", 1)
        return o_bad(self, msg, *a, **k)

    cls._bad = _bad


def _file():
    old = "Usage: file [-bcCdEhikLlNnprsSvzZ0] [--apple] [--extension] [--mime-encoding]\n            [--mime-type] [-e testname]"

    def fix(self, t):
        if t.startswith(old):
            return _TEXTS["file_usage"]
        return t

    _err_filter(_SX.Command_file, fix)


def _base64():
    from cowrie.commands import base64 as B

    cls = B.Command_base64
    if getattr(cls, "_hh_r16", False):
        return
    o_start = cls.start

    def start(self):
        try:
            getopt.gnu_getopt(list(self.args), "diw:", ["decode", "ignore-garbage", "wrap=", "help", "version"])
        except getopt.GetoptError as e:
            if "not recognized" in e.msg:
                msg = f"unrecognized option '--{e.opt}'" if len(e.opt) > 1 else f"invalid option -- '{e.opt}'"
            elif "requires argument" in e.msg:
                msg = f"option '--{e.opt}' requires an argument" if len(e.opt) > 1 else f"option requires an argument -- '{e.opt}'"
            else:
                msg = e.msg
            self.errorWrite(f"base64: {msg}\nTry 'base64 --help' for more information.\n")
            self.exit_code = 1
            self.exit()
            return None
        return o_start(self)

    cls.start = start
    cls._hh_r16 = True


def _ls_context():
    """ls -Z without SELinux: a "?" context column (short: before the name, long: after the group)."""
    from cowrie.commands import fmtcmds as M

    cls = M.Command_ls
    if getattr(cls, "_hh_r16", False):
        return
    o_apply, o_name, o_long = cls._apply, cls._name_of, cls._emit_long

    def _apply(self, tok, val):
        if tok == "context":
            self.hh_context = True
        return o_apply(self, tok, val)

    def _name_of(self, e, pad):
        txt, vis = o_name(self, e, pad)
        if getattr(self, "hh_context", False) and self.fmt != "long":
            return "? " + txt, vis + 2
        return txt, vis

    def _emit_long(self, ents, cells):
        if not getattr(self, "hh_context", False):
            return o_long(self, ents, cells)
        rows = []
        for e in ents:
            r = []
            if self.inode:
                r.append((str(e.ino), "R"))
            if self.size:
                r.append((self._blocks_str(e), "R"))
            r.append((self._perms(e), "L"))
            r.append((str(e.nlink), "R"))
            if not self.noowner:
                r.append((str(e.uid) if self.numeric else M._uid_name(e.uid), "L"))
            if not self.nogroup:
                r.append((str(e.gid) if self.numeric else M._gid_name(e.gid), "L"))
            r.append(("?", "L"))
            r.append((self._size_str(e), "R"))
            r.append((self._time_str(e), "L"))
            rows.append(r)
        widths = [max(len(r[k][0]) for r in rows) for k in range(len(rows[0]))]
        for r, c in zip(rows, cells):
            parts = [t.rjust(widths[k]) if a == "R" else t.ljust(widths[k]) for k, (t, a) in enumerate(r)]
            self.write(" ".join(parts) + " " + c[0] + "\n")

    cls._apply, cls._name_of, cls._emit_long = _apply, _name_of, _emit_long
    cls._hh_r16 = True


for _fn in (_ping, _ssh, _curl, _dpkg, _crontab, _mktemp, _xargs, _journalctl, _ss, _kill, _ps, _file, _base64, _ls_context):
    _safe(_fn)
