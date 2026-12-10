# lab realism patch 2026-12-10: "binstubs" - every /usr/bin + /usr/sbin executable of the fake Debian 12 fs
# that no other command module emulates. Without it they printed "cannot execute binary file: Exec format error".
#  1. real implementations of the tools bots and admins commonly run (procps, coreutils, util-linux, systemd 252,
#     kmod, openssh-client, rsync, borg 1.2.4, python3.11, vim/less/htop shims, apt-cache/apt-mark, ...)
#  2. a generic fallback (Command_stub) for everything else: --version from the fake dpkg status, root-only
#     /usr/sbin tools refuse non-root with the family's real message, usage on no args, silent exit 0 with args.
# /usr/sbin tools are registered by full path only, so a non-root PATH (no sbin) still says "command not found".
# Installed as src/cowrie/commands/binstubs.py; listed in command_modules just BEFORE "netfw" (netfw stays last).
# Reuses sysextra.Base (option parsing, fs helpers), fmtcmds._build_procs (process table), netfw ping/ssh.
from __future__ import annotations

import ast
import base64
import binascii
import codecs
import getopt
import hashlib
import ipaddress
import math
import fnmatch
import os
import posixpath
import random
import re
import stat as _stat
import time
import zlib

from twisted.internet import reactor

from cowrie.core.config import CowrieConfig
from cowrie.shell import fs as F
from cowrie.commands.sysextra import Base, MOUNTS, DISKS, pad_table
from cowrie.commands import sysextra as _SX

commands: dict = {}

# round 9: the running kernel = cowrie.cfg [shell] (sysextra holds the fallback and the previous boots' kernel)
KVER = CowrieConfig.get("shell", "kernel_version", fallback=_SX.KERNEL_FALLBACK[0])
KBUILD = CowrieConfig.get("shell", "kernel_build_string", fallback=_SX.KERNEL_FALLBACK[1])
SYSTEMD_VER = ("systemd 252 (252.39-1~deb12u2)\n+PAM +AUDIT +SELINUX +APPARMOR +IMA +SMACK +SECCOMP +GCRYPT -GNUTLS "
               "+OPENSSL +ACL +BLKID +CURL +ELFUTILS +FIDO2 +IDN2 -IDN +IPTC +KMOD +LIBCRYPTSETUP +LIBFDISK +PCRE2 "
               "-PWQUALITY +P11KIT +QRENCODE +TPM2 +BZIP2 +LZ4 +XZ +ZLIB +ZSTD -BPF_FRAMEWORK -XKBCOMMON +UTMP "
               "+SYSVINIT default-hierarchy=unified\n")
SYN_TIMEOUT = 131

# binary -> Debian package (from bookworm Contents-amd64/all); versions come from the fake /var/lib/dpkg/status
PKG_BINS = {
    "adduser": "addgroup@s delgroup@s deluser@s",
    "apt": "apt-cache apt-cdrom apt-config apt-key apt-mark",
    "base-passwd": "update-passwd@s",
    "bash": "bashbug clear_console rbash",
    "bash-completion": "dh_bash-completion",
    "borgbackup": "borg borgbackup borgfs",
    "bsdutils": "logger renice script scriptlive scriptreplay wall",
    "coreutils": "arch b2sum base32 basenc chcon chroot@s cksum csplit dircolors expr factor fmt hostid install join "
                 "link ln logname md5sum.textutils mkfifo mknod nice numfmt paste pathchk pinky pr printenv ptx runcon "
                 "shred shuf stdbuf sum sync truncate tsort unexpand unlink",
    "cron": "cron@s",
    "debconf": "debconf debconf-apt-progress debconf-communicate debconf-copydb debconf-escape "
               "debconf-set-selections debconf-show dpkg-preconfigure@s dpkg-reconfigure@s",
    "debianutils": "add-shell@s installkernel@s ischroot remove-shell@s run-parts savelog tempfile update-shells@s "
                   "which.debianutils which",
    "diffutils": "diff3 sdiff",
    "dpkg": "dpkg-deb dpkg-divert dpkg-fsys-usrunmess@s dpkg-maintscript-helper dpkg-realpath dpkg-split "
            "dpkg-statoverride dpkg-trigger start-stop-daemon@s update-alternatives",
    "e2fsprogs": "badblocks@s debugfs@s dumpe2fs@s e2freefrag@s e2fsck@s e2image@s e2label@s e2mmpstatus@s e2scrub@s "
                 "e2scrub_all@s e2undo@s e4crypt@s e4defrag@s filefrag@s fsck.ext2@s fsck.ext3@s fsck.ext4@s lsattr "
                 "mke2fs@s mkfs.ext2@s mkfs.ext3@s mkfs.ext4@s mklost+found@s resize2fs@s tune2fs@s",
    "gpgv": "gpgv",
    "gzip": "gzexe uncompress zcmp zdiff zegrep zfgrep zforce zgrep zless zmore znew",
    "hostname": "dnsdomainname domainname nisdomainname ypdomainname",
    "htop": "htop",
    "init-system-helpers": "deb-systemd-helper deb-systemd-invoke invoke-rc.d@s update-rc.d@s",
    "iproute2": "arpd@s bridge@s ctstat dcb@s devlink@s genl@s lnstat nstat rdma routel rtacct@s rtmon@s rtstat "
                "tc@s tipc@s vdpa@s",
    "iputils-ping": "ping4 ping6",
    "kmod": "depmod@s insmod@s kmod lsmod lsmod@s modinfo@s modprobe@s rmmod@s",
    "less": "less lessecho lessfile lesskey lesspipe pager",
    "libc-bin": "getconf iconv iconvconfig@s ld.so ldconfig@s ldd locale localedef pldd tzselect zdump zic@s",
    "libpam-modules-bin": "faillock@s mkhomedir_helper@s pam_namespace_helper@s pam_timestamp_check@s "
                          "pwhistory_helper@s unix_chkpwd@s unix_update@s",
    "libpam-runtime": "pam-auth-update@s pam_getenv@s",
    "login": "faillog login newgrp nologin@s sg",
    "logrotate": "logrotate@s",
    "logsave": "logsave@s",
    "mawk": "mawk nawk",
    "mount": "losetup@s swapoff@s swapon@s umount",
    "ncurses-bin": "captoinfo infocmp infotocap tabs tic toe tput tset",
    "openssh-client": "sftp slogin ssh-add ssh-agent ssh-argv0 ssh-copy-id ssh-keygen ssh-keyscan",
    "openssh-server": "sshd@s",
    "passwd": "chage chfn chgpasswd@s chsh cpgr@s cppw@s expiry gpasswd groupadd@s groupdel@s groupmems@s "
              "groupmod@s grpck@s grpconv@s grpunconv@s newusers@s pwck@s pwconv@s pwunconv@s shadowconfig@s "
              "userdel@s usermod@s vigr@s vipw@s",
    "perl-base": "perl5.36.0",
    "procps": "pgrep pidwait pmap pwdx skill slabtop snice tload pkill",
    "python3": "pdb3 pydoc3 pygettext3",
    "python3-minimal": "py3clean py3compile py3versions python3",
    "python3.11": "pdb3.11 pydoc3.11 pygettext3.11",
    "python3.11-minimal": "python3.11",
    "qemu-guest-agent": "qemu-ga@s",
    "rsync": "rrsync rsync rsync-ssl",
    "sensible-utils": "select-editor sensible-browser sensible-editor sensible-pager",
    "sudo": "cvtsudoers sudo_logsrvd@s sudo_sendlog@s sudoedit sudoreplay visudo@s",
    "systemd": "kernel-install localectl networkctl systemd systemd-analyze systemd-ask-password systemd-cat "
               "systemd-cgls systemd-cgtop systemd-creds systemd-cryptenroll systemd-delta systemd-escape "
               "systemd-firstboot systemd-id128 systemd-inhibit systemd-machine-id-setup systemd-mount systemd-notify "
               "systemd-path systemd-repart systemd-run systemd-socket-activate systemd-stdio-bridge systemd-sysext "
               "systemd-sysusers systemd-tmpfiles systemd-tty-ask-password-agent systemd-umount busctl loginctl",
    "sysvinit-utils": "fstab-decode@s killall5@s pidof",
    "tar": "rmt-tar@s tarcat@s rmt@s",
    "tmux": "tmux",
    "ucf": "lcf ucf ucfq ucfr",
    "udev": "systemd-hwdb udevadm",
    "unattended-upgrades": "unattended-upgrade unattended-upgrades",
    "util-linux": "addpart agetty@s blkdiscard@s blkzone@s blockdev@s chcpu@s chmem@s choom chrt ctrlaltdel@s "
                  "delpart dmesg fallocate findfs@s flock fsck.cramfs@s fsck.minix@s fsck@s fsfreeze@s fstrim@s "
                  "getopt getty@s hardlink i386 ionice ipcmk ipcrm ipcs isosize@s ldattach@s linux32 linux64 lsipc "
                  "lslocks lslogins lsmem lsns mcookie mesg mkfs.bfs@s mkfs.cramfs@s mkfs.minix@s mkfs@s mkswap@s "
                  "more mountpoint namei nsenter partx pivot_root@s prlimit readprofile@s rename.ul resizepart "
                  "rtcwake@s runuser@s setarch setpriv setsid setterm sulogin@s swaplabel@s switch_root@s taskset "
                  "uclampset unshare utmpdump wdctl whereis wipefs@s x86_64 zramctl@s",
    "util-linux-extra": "fincore hwclock@s lsfd lsirq",
    "vim": "vim.basic vi vim view ex rview rvim vimdiff editor",
    "vim-common": "helpztags",
    "vim-runtime": "vimtutor",
    "init-system-helpers-policy": "policy-rc.d@s",
}
PKG_OF: dict = {}
for _pk, _names in PKG_BINS.items():
    for _n in _names.split():
        PKG_OF[_n.replace("@s", "")] = _pk

_STATUS_CACHE: dict = {}


def pkg_version(cmd, pkg: str) -> str:
    """Version of a package from the fake /var/lib/dpkg/status (parsed once per process)."""
    if not _STATUS_CACHE:
        try:
            txt = bytes(cmd.protocol.fs.file_contents("/var/lib/dpkg/status") or b"").decode("utf-8", "replace")
        except Exception:
            txt = ""
        for blk in re.split(r"\n\n+", txt):
            m = re.search(r"^Package: (\S+)", blk, re.M)
            v = re.search(r"^Version: (\S+)", blk, re.M)
            if m and v:
                _STATUS_CACHE[m.group(1)] = v.group(1)
        _STATUS_CACHE.setdefault("__parsed__", "1")
    return _STATUS_CACHE.get(pkg, "")


def upstream(ver: str) -> str:
    v = ver.split(":", 1)[-1]
    return re.sub(r"-[^-]*$", "", v) if "-" in v else v


def q(s: str) -> str:
    """coreutils quote() in a UTF-8 locale."""
    return "‘" + s + "’"


def stdout_tty(cmd) -> bool:
    term = getattr(cmd.protocol, "terminal", None)
    if not getattr(term, "has_pty", True):
        return False
    targets = getattr(cmd.pp, "targets", None)
    if isinstance(targets, dict):
        t = targets.get(1)
        return bool(t) and t[0] == "terminal"
    return True


def term_size(cmd):
    try:
        rows, cols = int(cmd.protocol.user.windowSize[0]), int(cmd.protocol.user.windowSize[1])
    except Exception:
        rows, cols = 24, 80
    return max(rows, 5), max(cols, 20)


class B(Base):
    """Base with a few more helpers. cmd_name is the name the tool was run as."""

    def __init__(self, protocol, *args):
        super().__init__(protocol, *args)
        argv0 = getattr(self.pp, "argv0", None) or ""
        if not type(self).cmd_name:
            self.cmd_name = posixpath.basename(argv0) or "sh"

    def login_name(self) -> str:
        try:
            return str(self.protocol.user.username)
        except Exception:
            return self.username

    @property
    def login_start(self) -> float:
        return float(getattr(self.protocol, "logintime", time.time()))

    def can_create(self, path: str) -> bool:
        return self.is_root or self.fs.perm(path, "c")

    def can_write(self, path: str) -> bool:
        return self.is_root or self.fs.perm(path, "w")

    def run_argv(self, argv, who=None, nf_code=127, nf_msg=None) -> bool:
        """exec(2) argv[0] in this command's place (wrappers like nice/setsid). Returns True (keep_open)."""
        who = who or self.cmd_name
        name = argv[0]
        cls = self.protocol.getCommand(name, self.environ.get("PATH", "/usr/bin:/bin").split(":"), self.cwd)
        if cls is None:
            self.errorWrite((nf_msg or "{who}: failed to execute {name}: No such file or directory\n")
                            .format(who=who, name=name))
            self.exit(nf_code)
            return True
        try:
            self.pp.argv0 = name
        except Exception:
            pass
        self.exec_command(self.pp, cls, *argv[1:])
        return True

    def procs(self, comm: str = ""):
        try:
            from cowrie.commands.fmtcmds import _build_procs
            procs, me = _build_procs(self, " ".join([self.cmd_name] + list(self.args)))
            me["comm"] = (comm or self.cmd_name)[:15]
            return procs, me
        except Exception:
            return [], {"pid": self.pid}

    def usage_err(self, text: str, code: int = 1):
        self.errorWrite(text if text.endswith("\n") else text + "\n")
        self.exit_code = code


def reg(cls, *names, sbin=False, bare=True):
    for n in names:
        d = "/usr/sbin" if sbin else "/usr/bin"
        commands[f"{d}/{n}"] = cls
        if bare and not sbin:
            commands[n] = cls


# =============================================================================================== procps
PROCPS_VER = "from procps-ng 4.0.2\n"


class Command_pgrep(B):
    """pgrep / pkill / pidwait (procps-ng 4.0.2)."""

    def run(self):
        name = self.cmd_name
        kill = name == "pkill"
        sig = None
        args = list(self.args)
        if kill and args and re.match(r"^-([A-Z]+[0-9]*|[0-9]+)$", args[0]) and args[0] not in ("-f", "-x", "-n", "-o"):
            sig = args.pop(0)[1:]
        shorts = "afilnovxcwLed:u:U:P:g:G:s:t:F:O:r:" if not kill else "fnoxeicHu:U:P:g:G:s:t:F:O:q:r:"
        try:
            opts, rest = getopt.gnu_getopt(args, shorts,
                                           ["full", "list-name", "list-full", "count", "newest", "oldest", "exact",
                                            "inverse", "ignore-case", "delimiter=", "euid=", "uid=", "parent=",
                                            "signal=", "help", "version", "terminal=", "session=", "echo", "pidfile=",
                                            "lightweight", "ns=", "nslist=", "older=", "runstates=", "env=", "cgroup=",
                                            "require-handler", "group=", "pgroup=", "logpidfile", "queue="])
        except getopt.GetoptError as e:
            if e.opt and len(e.opt) > 1:
                self.errorWrite(f"{name}: unrecognized option '--{e.opt}'\n")
            else:
                self.errorWrite(f"{name}: invalid option -- '{e.opt}'\n")
            self.errorWrite(self._usage_short())
            self.exit_code = 2
            return
        o = {}
        for k, v in opts:
            o[k] = v
        if "--version" in o or "-V" in o:
            self.write(f"{name} {PROCPS_VER}")
            return
        if "--help" in o:
            self.write(self._help())
            return
        if "--signal" in o:
            sig = o["--signal"]
        if len(rest) > 1:
            self.errorWrite(f"{name}: only one pattern can be provided\n" + self._usage_short())
            self.exit_code = 2
            return
        crit = rest or any(k in o for k in ("-u", "-U", "-P", "-g", "-G", "-s", "-t", "--euid", "--uid", "--parent"))
        if not crit:
            self.errorWrite(f"{name}: no matching criteria specified\n" + self._usage_short())
            self.exit_code = 2
            return
        pat = rest[0] if rest else ""
        flags = re.I if ("-i" in o or "--ignore-case" in o) else 0
        try:
            rx = re.compile(pat, flags)
        except re.error:
            self.errorWrite(f"{name}: Invalid content of \\{{\\}}\n" if "{" in pat else f"{name}: Unmatched ( or \\(\n")
            self.exit_code = 2
            return
        full = "-f" in o or "--full" in o
        exact = "-x" in o or "--exact" in o
        procs, me = self.procs()
        users = set()
        for key in ("-u", "--euid", "-U", "--uid"):
            if key in o:
                for u in o[key].split(","):
                    users.add(u)
        ppids = set(o.get("-P", o.get("--parent", "")).split(",")) - {""}
        hits = []
        for p in procs:
            if p["pid"] == me["pid"]:
                continue
            subj = p["args"] if full else p["comm"]
            if pat:
                m = rx.fullmatch(subj) if exact else rx.search(subj)
                if not m:
                    if not ("-v" in o or "--inverse" in o):
                        continue
                elif "-v" in o or "--inverse" in o:
                    continue
            if users and str(p["user"]) not in users and str(p["uid"]) not in users:
                continue
            if ppids and str(p["ppid"]) not in ppids:
                continue
            hits.append(p)
        if "-n" in o or "--newest" in o:
            hits = sorted(hits, key=lambda p: (p["start"], p["pid"]))[-1:]
        elif "-o" in o or "--oldest" in o:
            hits = sorted(hits, key=lambda p: (p["start"], p["pid"]))[:1]
        if not hits:
            self.exit_code = 1
            return
        if kill:
            ok = 0
            for p in hits:
                if not self.is_root and p["uid"] != self.uid:
                    self.errorWrite(f"pkill: killing pid {p['pid']} failed: Operation not permitted\n")
                else:
                    ok += 1
                    try:  # round 10b: one of this session's emulated background jobs really goes away
                        from cowrie.commands import killfix as _KF
                        from cowrie.shell import hh_shell as _HH
                        _HH.kill_pid(self.protocol, int(p["pid"]), (_KF.sig_num(str(sig)) or 15) if sig else 15)
                    except Exception:
                        pass
                    if "-e" in o or "--echo" in o:
                        self.write(f"{p['comm']} killed (pid {p['pid']})\n")
            if "-c" in o or "--count" in o:
                self.write(f"{len(hits)}\n")
            self.exit_code = 0 if ok else 3
            return
        if "-c" in o or "--count" in o:
            self.write(f"{len(hits)}\n")
            return
        if name == "pidwait":
            if "-e" in o or "--echo" in o:
                for p in hits:
                    self.write(f"waiting for {p['comm']} (pid {p['pid']})\n")
            return True  # waits until Ctrl-C
        delim = o.get("-d", o.get("--delimiter", "\n"))
        out = []
        for p in hits:
            if "-a" in o or "--list-full" in o:
                out.append(f"{p['pid']} {p['args']}")
            elif "-l" in o or "--list-name" in o:
                out.append(f"{p['pid']} {p['comm']}")
            else:
                out.append(str(p["pid"]))
        self.write(delim.join(out) + "\n")

    def _usage_short(self):
        return f"\nUsage:\n {self.cmd_name} [options] <pattern>\n\nFor more details see pgrep(1).\n"

    def _help(self):
        kill = self.cmd_name == "pkill"
        return (f"\nUsage:\n {self.cmd_name} [options] <pattern>\n\nOptions:\n"
                + (" -<sig>, --signal <sig>    signal to send (either number or name)\n"
                   " -H, --require-handler     match only if signal handler is present\n"
                   " -q, --queue <value>       integer value to be sent with the signal\n"
                   " -e, --echo                display what is killed\n" if kill else
                   " -d, --delimiter <string>  specify output delimiter\n"
                   " -l, --list-name           list PID and process name\n"
                   " -a, --list-full           list PID and full command line\n"
                   " -v, --inverse             negates the matching\n"
                   " -w, --lightweight         list all TID\n")
                + " -c, --count               count of matching processes\n"
                  " -f, --full                use full process name to match\n"
                  " -g, --pgroup <PGID,...>   match listed process group IDs\n"
                  " -G, --group <GID,...>     match real group IDs\n"
                  " -i, --ignore-case         match case insensitively\n"
                  " -n, --newest              select most recently started\n"
                  " -o, --oldest              select least recently started\n"
                  " -O, --older <seconds>     select where older than seconds\n"
                  " -P, --parent <PPID,...>   match only child processes of the given parent\n"
                  " -s, --session <SID,...>   match session IDs\n"
                  " -t, --terminal <tty,...>  match by controlling terminal\n"
                  " -u, --euid <ID,...>       match by effective IDs\n"
                  " -U, --uid <ID,...>        match by real IDs\n"
                  " -x, --exact               match exactly with the command name\n"
                  " -F, --pidfile <file>      read PIDs from file\n"
                  " -L, --logpidfile          fail if PID file is not locked\n"
                  " -r, --runstates <state>   match runstates [D,S,Z,...]\n"
                  " --ns <PID>                match the processes that belong to the same\n"
                  "                           namespace as <pid>\n"
                  " --nslist <ns,...>         list which namespaces will be considered for\n"
                  "                           the --ns option.\n"
                  "                           Available namespaces: ipc, mnt, net, pid, user, uts\n\n"
                  " -h, --help     display this help and exit\n"
                  " -V, --version  output version information and exit\n\nFor more details see pgrep(1).\n")

    def handle_CTRL_C(self):
        self.write("^C\n")
        self.exit(130)


reg(Command_pgrep, "pgrep", "pkill", "pidwait")


class Command_pidof(B):
    """sysvinit-utils 3.06 pidof."""

    def run(self):
        single = omit_self = quiet = False
        omit = set()
        names = []
        sep = " "
        args = list(self.args)
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-s",):
                single = True
            elif a == "-q":
                quiet = True
            elif a in ("-c", "-n", "-x", "-z", "-w"):
                pass
            elif a == "-o" and i + 1 < len(args):
                i += 1
                omit |= set(args[i].split(","))
            elif a.startswith("-o"):
                omit |= set(a[2:].split(","))
            elif a == "-d" and i + 1 < len(args):
                i += 1
                sep = args[i]
            elif a in ("-V", "--version"):
                self.write("pidof version 3.06\n")
                return
            elif a.startswith("-") and len(a) > 1:
                self.errorWrite(f"pidof: invalid options on command line!\n\n")
                self.exit_code = 1
                return
            else:
                names.append(a)
            i += 1
        procs, me = self.procs()
        pids = []
        for n in names:
            base = posixpath.basename(n)
            for p in sorted(procs, key=lambda x: -x["pid"]):
                if p["pid"] == me["pid"] or p["args"].startswith("["):
                    continue
                a0 = p["args"].split(" ")[0]
                if a0.endswith(":"):
                    a0 = a0[:-1]
                if base in (posixpath.basename(a0), p["comm"]) or n == a0 or posixpath.basename(a0.lstrip("-")) == base:
                    if str(p["pid"]) in omit or ("%PPID" in omit and p["pid"] == self.ppid):
                        continue
                    if p["pid"] not in pids:
                        pids.append(p["pid"])
                    if single:
                        break
        if not pids:
            self.exit_code = 1
            return
        if not quiet:
            self.write(sep.join(str(x) for x in pids) + "\n")


reg(Command_pidof, "pidof")


class Command_skill(B):
    def run(self):
        if not self.args:
            self.errorWrite(f"\nUsage:\n {self.cmd_name} [signal] [options] <expression>\n\n"
                            "For more details see skill(1).\n")
            self.exit_code = 2
            return
        if self.args[0] in ("-V", "--version"):
            self.write(f"{self.cmd_name} {PROCPS_VER}")
            return
        if self.args[0] in ("-l", "-L"):
            self.write("HUP INT QUIT ILL TRAP ABRT BUS FPE KILL USR1 SEGV USR2 PIPE ALRM TERM STKFLT\n"
                       "CHLD CONT STOP TSTP TTIN TTOU URG XCPU XFSZ VTALRM PROF WINCH POLL PWR SYS\n")
            return


reg(Command_skill, "skill", "snice")


class Command_pmap(B):
    def run(self):
        pids = [a for a in self.args if not a.startswith("-")]
        if any(a in ("-V", "--version") for a in self.args):
            self.write(f"pmap {PROCPS_VER}")
            return
        if not pids:
            self.errorWrite("\nUsage:\n pmap [options] PID [PID ...]\n\nOptions:\n"
                            " -x, --extended              show details\n"
                            " -X                          show even more details\n"
                            " -q, --quiet                 do not display header and footer\n\n"
                            " -h, --help     display this help and exit\n"
                            " -V, --version  output version information and exit\n\nFor more details see pmap(1).\n")
            self.exit_code = 1
            return
        procs, me = self.procs()
        bypid = {p["pid"]: p for p in procs}
        for s in pids:
            if not s.isdigit() or int(s) not in bypid:
                self.exit_code = 42
                continue
            p = bypid[int(s)]
            self.write(f"{p['pid']}:   {p['args']}\n")
            if p["args"].startswith("[") or (not self.is_root and p["uid"] != self.uid):
                self.exit_code = 42 if not p["args"].startswith("[") else self.exit_code
                if p["args"].startswith("["):
                    self.write(" total                0K\n")
                continue
            exe = p["args"].split(" ")[0].lstrip("-")
            exe = {"bash": "/usr/bin/bash", "sshd:": "/usr/sbin/sshd"}.get(exe, exe)
            r = random.Random(p["pid"])
            base = 0x55d000000000 + r.randrange(0, 0xfff) * 0x1000000
            lib = 0x7f0000000000 + r.randrange(0, 0xfffff) * 0x100000
            rows = [(base, 180, "r---- ", posixpath.basename(exe)), (base + 0x2d000, 892, "r-x-- ", posixpath.basename(exe)),
                    (base + 0x10c000, 232, "r---- ", posixpath.basename(exe)), (base + 0x146000, 16, "r---- ", posixpath.basename(exe)),
                    (base + 0x14a000, 36, "rw--- ", posixpath.basename(exe)), (base + 0x153000, 40, "rw--- ", "  [ anon ]"),
                    (base + 0x1aa3000, 1320, "rw--- ", "  [ anon ]"), (lib, 2960, "r---- ", "locale-archive"),
                    (lib + 0x2f0000, 160, "r---- ", "libc.so.6"), (lib + 0x318000, 1376, "r-x-- ", "libc.so.6"),
                    (lib + 0x470000, 340, "r---- ", "libc.so.6"), (lib + 0x4c5000, 16, "r---- ", "libc.so.6"),
                    (lib + 0x4c9000, 8, "rw--- ", "libc.so.6"), (lib + 0x4cb000, 52, "rw--- ", "  [ anon ]"),
                    (lib + 0x50a000, 4, "r---- ", "ld-linux-x86-64.so.2"), (lib + 0x50b000, 152, "r-x-- ", "ld-linux-x86-64.so.2"),
                    (lib + 0x531000, 40, "r---- ", "ld-linux-x86-64.so.2"), (lib + 0x53b000, 8, "r---- ", "ld-linux-x86-64.so.2"),
                    (lib + 0x53d000, 8, "rw--- ", "ld-linux-x86-64.so.2"), (0x7ffc00000000 + r.randrange(0, 0xffff) * 0x10000, 132, "rw--- ", "  [ stack ]"),
                    (0x7ffd00000000 + r.randrange(0, 0xffff) * 0x10000, 16, "r---- ", "  [ anon ]"),
                    (0x7ffd00004000 + r.randrange(0, 0xffff) * 0x10000, 8, "r-x-- ", "  [ anon ]")]
            for a, k, perm, nm in rows:
                self.write(f"{a:016x} {k:6d}K {perm}{nm}\n")
            self.write(f" total {sum(k for _, k, _, _ in rows):16d}K\n")


reg(Command_pmap, "pmap")


class Command_pwdx(B):
    def run(self):
        if not self.args:
            self.errorWrite("\nUsage:\n pwdx [options] pid...\n\nOptions:\n -h, --help     display this help and exit\n"
                            " -V, --version  output version information and exit\n\nFor more details see pwdx(1).\n")
            self.exit_code = 1
            return
        if self.args[0] in ("-V", "--version"):
            self.write(f"pwdx {PROCPS_VER}")
            return
        procs, me = self.procs()
        bypid = {p["pid"]: p for p in procs}
        for s in self.args:
            if not s.isdigit():
                self.errorWrite(f"pwdx: invalid process id: {s}\n")
                self.exit_code = 1
                continue
            p = bypid.get(int(s))
            if p is None:
                self.errorWrite(f"{s}: No such process\n")
                self.exit_code = 1
            elif not self.is_root and p["uid"] != self.uid:
                self.errorWrite(f"{s}: Permission denied\n")
                self.exit_code = 1
            else:
                cwd = self.cwd if p["uid"] == self.uid and p["comm"] in ("bash", "pwdx") else "/"
                if p["comm"] == "systemd" and p["uid"]:
                    cwd = "/home/" + str(p["user"])
                self.write(f"{s}: {cwd}\n")


reg(Command_pwdx, "pwdx")


class Command_slabtop(B):
    def run(self):
        if any(a in ("-V", "--version") for a in self.args):
            self.write(f"slabtop {PROCPS_VER}")
            return
        if not self.is_root:
            self.errorWrite("fopen /proc/slabinfo: Permission denied\n")
            self.exit_code = 1
            return
        rows = [("123648", "118204", "95%", "0.10K", "3168", "39", "12672K", "buffer_head"),
                ("92736", "91122", "98%", "0.19K", "4416", "21", "17664K", "dentry"),
                ("41860", "40915", "97%", "0.57K", "1495", "28", "23920K", "radix_tree_node"),
                ("38784", "37290", "96%", "0.06K", "606", "64", "2424K", "anon_vma_chain"),
                ("33354", "32790", "98%", "1.06K", "1112", "30", "35584K", "ext4_inode_cache"),
                ("21504", "20877", "97%", "0.03K", "168", "128", "672K", "kmalloc-32"),
                ("17136", "16418", "95%", "0.09K", "408", "42", "1632K", "kmalloc-96"),
                ("12726", "12403", "97%", "0.19K", "606", "21", "2424K", "kmalloc-192"),
                ("11968", "11712", "97%", "0.12K", "374", "32", "1496K", "kernfs_node_cache"),
                ("9888", "9311", "94%", "0.25K", "309", "32", "2472K", "kmalloc-256")]
        self.write(" Active / Total Objects (% used)    : 571203 / 590348 (96.8%)\n"
                   " Active / Total Slabs (% used)      : 17906 / 17906 (100.0%)\n"
                   " Active / Total Caches (% used)     : 107 / 151 (70.9%)\n"
                   " Active / Total Size (% used)       : 139478.62K / 146893.95K (95.0%)\n"
                   " Minimum / Average / Maximum Object : 0.01K / 0.25K / 16.00K\n\n"
                   "  OBJS ACTIVE  USE OBJ SIZE  SLABS OBJ/SLAB CACHE SIZE NAME                   \n")
        for r in rows:
            self.write(f"{r[0]:>6} {r[1]:>6} {r[2]:>4} {r[3]:>8} {r[4]:>6} {r[5]:>8} {r[6]:>10} {r[7]}\n")


reg(Command_slabtop, "slabtop")


class Command_tload(B):
    def run(self):
        if any(a in ("-V", "--version") for a in self.args):
            self.write(f"tload {PROCPS_VER}")
            return
        rows, cols = term_size(self)
        self.write("\x1b[H\x1b[2J" + " 0.00, 0.02, 0.00\n")
        self._t = self.callLater(5, self._tick)
        return True

    def _tick(self):
        if not self.exited:
            self.write("*\n")
            self._t = self.callLater(5, self._tick)

    def lineReceived(self, line):
        pass

    def handle_CTRL_C(self):
        self.write("\n")
        self.exit(130)


reg(Command_tload, "tload")


# =============================================================================================== small coreutils
class Command_printenv(B):
    cmd_name = "printenv"

    def run(self):
        null = False
        names = []
        for a in self.args:
            if a in ("-0", "--null"):
                null = True
            elif a == "--version":
                self.write("printenv (GNU coreutils) 9.1\nCopyright (C) 2022 Free Software Foundation, Inc.\n"
                           "License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n"
                           "This is free software: you are free to change and redistribute it.\n"
                           "There is NO WARRANTY, to the extent permitted by law.\n\nWritten by David MacKenzie and Richard Mlynarik.\n")
                return
            elif a == "--help":
                self.write("Usage: printenv [OPTION]... [VARIABLE]...\nPrint the values of the specified environment VARIABLE(s).\n"
                           "If no VARIABLE is specified, print name and value pairs for them all.\n\n"
                           "  -0, --null     end each output line with NUL, not newline\n"
                           "      --help        display this help and exit\n"
                           "      --version     output version information and exit\n")
                return
            elif a.startswith("-") and a != "-":
                self.errorWrite(f"printenv: invalid option -- '{a[1:2]}'\nTry 'printenv --help' for more information.\n")
                self.exit_code = 2
                return
            else:
                names.append(a)
        env = self.environ
        exported = getattr(self, "exported", None)
        keys = [k for k in env if (not exported or k in exported)]
        end = "\0" if null else "\n"
        if not names:
            for k in keys:
                self.write(f"{k}={env[k]}{end}")
            return
        miss = 0
        for n in names:
            if n in keys and "=" not in n:
                self.write(f"{env[n]}{end}")
            else:
                miss = 1
        self.exit_code = miss


reg(Command_printenv, "printenv")


class Command_logname(B):
    cmd_name = "logname"

    def run(self):
        if self.args:
            if self.args[0] == "--version":
                self.write("logname (GNU coreutils) 9.1\n")
                return
            self.errorWrite(f"logname: extra operand {q(self.args[0])}\nTry 'logname --help' for more information.\n")
            self.exit_code = 1
            return
        self.write(self.login_name() + "\n")


reg(Command_logname, "logname")


class ExprError(Exception):
    pass


class Command_expr(B):
    """GNU expr (coreutils 9.1)."""
    cmd_name = "expr"

    def run(self):
        a = list(self.args)
        if a and a[0] == "--":
            a = a[1:]
        elif a and a[0] == "--version":
            self.write("expr (GNU coreutils) 9.1\n")
            return
        elif a and a[0] == "--help":
            self.write("Usage: expr EXPRESSION\n  or:  expr OPTION\n")
            return
        if not a:
            self.errorWrite("expr: missing operand\nTry 'expr --help' for more information.\n")
            self.exit_code = 2
            return
        self.t, self.i = a, 0
        try:
            v = self._or()
            if self.i < len(self.t):
                raise ExprError(f"syntax error: unexpected argument {q(self.t[self.i])}")
        except ExprError as e:
            self.errorWrite(f"expr: {e}\n")
            self.exit_code = 2
            return
        self.write(f"{v}\n")
        self.exit_code = 1 if (v == "" or (self._isint(v) and int(v) == 0)) else 0

    @staticmethod
    def _isint(v):
        return isinstance(v, int) or bool(re.fullmatch(r"-?[0-9]+", str(v)))

    def _null(self, v):
        return v == "" or (self._isint(v) and int(v) == 0)

    def _peek(self):
        return self.t[self.i] if self.i < len(self.t) else None

    def _next(self, after=None):
        if self.i >= len(self.t):
            if after is None:
                raise ExprError("syntax error: missing argument after " + q(self.t[self.i - 1]))
            raise ExprError("syntax error: missing argument after " + q(after))
        v = self.t[self.i]
        self.i += 1
        return v

    def _num(self, v):
        if not self._isint(v):
            raise ExprError("non-integer argument")
        return int(v)

    def _or(self):
        l = self._and()
        while self._peek() == "|":
            self.i += 1
            r = self._and()
            l = r if self._null(l) else l
            if self._null(l):
                l = 0
        return l

    def _and(self):
        l = self._cmp()
        while self._peek() == "&":
            self.i += 1
            r = self._cmp()
            l = 0 if (self._null(l) or self._null(r)) else l
        return l

    def _cmp(self):
        l = self._add()
        while self._peek() in ("<", "<=", "=", "==", "!=", ">=", ">"):
            op = self._next()
            r = self._add()
            if self._isint(l) and self._isint(r):
                x, y = int(l), int(r)
            else:
                x, y = str(l), str(r)
            l = int({"<": x < y, "<=": x <= y, "=": x == y, "==": x == y, "!=": x != y, ">=": x >= y, ">": x > y}[op])
        return l

    def _add(self):
        l = self._mul()
        while self._peek() in ("+", "-"):
            op = self._next()
            r = self._mul()
            x, y = self._num(l), self._num(r)
            l = x + y if op == "+" else x - y
        return l

    def _mul(self):
        l = self._match()
        while self._peek() in ("*", "/", "%"):
            op = self._next()
            r = self._match()
            x, y = self._num(l), self._num(r)
            if op != "*" and y == 0:
                raise ExprError("division by zero")
            if op == "*":
                l = x * y
            elif op == "/":
                l = abs(x) // abs(y) * (1 if (x >= 0) == (y >= 0) else -1)
            else:
                l = abs(x) % abs(y) * (1 if x >= 0 else -1)
        return l

    def _match(self):
        l = self._prim()
        while self._peek() == ":":
            self.i += 1
            r = self._prim()
            l = self._re(str(l), str(r))
        return l

    @staticmethod
    def _bre(p):
        out = []
        i = 0
        while i < len(p):
            c = p[i]
            if c == "\\" and i + 1 < len(p):
                n = p[i + 1]
                out.append({"(": "(", ")": ")", "{": "{", "}": "}", "|": "|", "+": "+", "?": "?"}.get(n, "\\" + n))
                i += 2
                continue
            out.append({"(": r"\(", ")": r"\)", "{": r"\{", "}": r"\}", "|": r"\|", "+": r"\+", "?": r"\?"}.get(c, c))
            i += 1
        return "".join(out)

    def _re(self, s, p):
        try:
            m = re.match(self._bre(p), s)
        except re.error:
            raise ExprError("Unmatched ( or \\(")
        if re.search(r"\\\(", p):
            return (m.group(1) or "") if m else ""
        return len(m.group(0)) if m else 0

    def _prim(self):
        tok = self._next()
        if tok == "(":
            v = self._or()
            if self._peek() != ")":
                if self._peek() is None:
                    raise ExprError("syntax error: expecting ')' after " + q(self.t[self.i - 1]))
                raise ExprError("syntax error: expecting ')' instead of " + q(self._peek()))
            self.i += 1
            return v
        if tok == ")":
            raise ExprError("syntax error: unexpected ')'")
        if tok == "+":
            return self._next(tok)
        if tok == "length":
            return len(self._next(tok))
        if tok == "match":
            s = self._next(tok)
            return self._re(s, self._next(s))
        if tok == "index":
            s, chars = self._next(tok), None
            chars = self._next(s)
            for n, c in enumerate(s, 1):
                if c in chars:
                    return n
            return 0
        if tok == "substr":
            s = self._next(tok)
            p = self._next(s)
            ln = self._next(p)
            if not (self._isint(p) and self._isint(ln)) or int(p) < 1 or int(ln) < 1:
                return ""
            return s[int(p) - 1:int(p) - 1 + int(ln)]
        if tok in ("|", "&", "<", "<=", "=", "==", "!=", ">=", ">", "-", "*", "/", "%", ":") and self.i >= len(self.t):
            raise ExprError("syntax error: missing argument after " + q(tok)) if self.i > 1 else ExprError("syntax error: unexpected argument " + q(tok))
        return int(tok) if re.fullmatch(r"-?[0-9]+", tok) else tok


reg(Command_expr, "expr")


# =============================================================================================== file creating tools
def _mklink(cmd, target: str, path: str, symbolic: bool) -> str | None:
    """Create a link node; returns an error suffix or None."""
    d = posixpath.dirname(path) or "/"
    if not cmd.fs.exists(d) or not cmd.fs.isdir(d):
        return "No such file or directory"
    if not cmd.can_create(path):
        return "Permission denied"
    now = time.time()
    if symbolic:
        node = [posixpath.basename(path), F.T_LINK, cmd.uid, cmd.user.get("gid", 0), len(target),
                _stat.S_IFLNK | 0o777, now, [], target, None]
    else:
        src = cmd.node(target, follow=False)
        if src is None:
            return "No such file or directory"
        node = list(src)
        node[F.A_NAME] = posixpath.basename(path)
    cmd.fs.link_entry(node, d)
    return None


class Command_ln(B):
    cmd_name = "ln"

    def run(self):
        p = self.parse("sfnvTriLPbS:t:", ["symbolic", "force", "no-dereference", "verbose", "no-target-directory",
                                           "relative", "interactive", "logical", "physical", "backup", "suffix=",
                                           "target-directory=", "help", "version"])
        if p is None:
            return
        opts, ops = p
        o = {k for k, _ in opts}
        if "--version" in o:
            self.write("ln (GNU coreutils) 9.1\n")
            return
        if "--help" in o:
            self.write("Usage: ln [OPTION]... [-T] TARGET LINK_NAME\n  or:  ln [OPTION]... TARGET\n"
                       "  or:  ln [OPTION]... TARGET... DIRECTORY\n  or:  ln [OPTION]... -t DIRECTORY TARGET...\n")
            return
        sym = bool(o & {"-s", "--symbolic"})
        force = bool(o & {"-f", "--force"})
        verbose = bool(o & {"-v", "--verbose"})
        tdir = next((v for k, v in opts if k in ("-t", "--target-directory")), None)
        if not ops:
            self.errorWrite("ln: missing file operand\nTry 'ln --help' for more information.\n")
            self.exit_code = 1
            return
        pairs = []
        if tdir is not None:
            pairs = [(t, posixpath.join(tdir, posixpath.basename(t.rstrip("/")))) for t in ops]
        elif len(ops) == 1:
            pairs = [(ops[0], posixpath.basename(ops[0].rstrip("/")) or ops[0])]
        elif len(ops) == 2 and not (self.fs.isdir(self.ap(ops[1])) and not (o & {"-T", "--no-target-directory"})
                                    and not (o & {"-n", "--no-dereference"} and self.fs.islink(self.ap(ops[1])))):
            pairs = [(ops[0], ops[1])]
        else:
            d = ops[-1]
            if not self.fs.isdir(self.ap(d)):
                self.errorWrite(f"ln: target {q(d)} is not a directory\n")
                self.exit_code = 1
                return
            pairs = [(t, posixpath.join(d, posixpath.basename(t.rstrip("/")))) for t in ops[:-1]]
        for tgt, ln in pairs:
            lp = self.ap(ln)
            if not sym:
                tp = self.ap(tgt)
                if not self.fs.exists(tp):
                    self.errorWrite(f"ln: failed to access {q(tgt)}: No such file or directory\n")
                    self.exit_code = 1
                    continue
                if self.fs.isdir(tp):
                    self.errorWrite(f"ln: {tgt}: hard link not allowed for directory\n")
                    self.exit_code = 1
                    continue
            if self.fs.lexists(lp):
                if not force:
                    kind = "symbolic link" if sym else "hard link"
                    self.errorWrite(f"ln: failed to create {kind} {q(ln)}: File exists\n")
                    self.exit_code = 1
                    continue
                if self.fs.isdir(lp) and not self.fs.islink(lp):
                    self.errorWrite(f"ln: {q(ln)}: cannot overwrite directory\n")
                    self.exit_code = 1
                    continue
                if not (self.is_root or self.fs.perm(lp, "d")):
                    self.errorWrite(f"ln: cannot remove {q(ln)}: Permission denied\n")
                    self.exit_code = 1
                    continue
                self.fs.remove(lp)
            err = _mklink(self, tgt if sym else self.ap(tgt), lp, sym)
            if err:
                kind = "symbolic link" if sym else "hard link"
                self.errorWrite(f"ln: failed to create {kind} {q(ln)}: {err}\n")
                self.exit_code = 1
                continue
            if verbose:
                self.write(f"{q(ln)} -> {q(tgt)}\n" if sym else f"{q(ln)} => {q(tgt)}\n")


reg(Command_ln, "ln")


class Command_link(B):
    def run(self):
        a = self.args
        if a and a[0] == "--version":
            self.write(f"{self.cmd_name} (GNU coreutils) 9.1\n")
            return
        want = 2 if self.cmd_name == "link" else 1
        if len(a) < want:
            self.errorWrite(f"{self.cmd_name}: missing operand" + (f" after {q(a[0])}" if a else "") +
                            f"\nTry '{self.cmd_name} --help' for more information.\n")
            self.exit_code = 1
            return
        if len(a) > want:
            self.errorWrite(f"{self.cmd_name}: extra operand {q(a[want])}\nTry '{self.cmd_name} --help' for more information.\n")
            self.exit_code = 1
            return
        if want == 2:
            src, dst = self.ap(a[0]), self.ap(a[1])
            if not self.fs.exists(src):
                self.errorWrite(f"link: cannot create link {q(a[1])} to {q(a[0])}: No such file or directory\n")
                self.exit_code = 1
            elif self.fs.lexists(dst):
                self.errorWrite(f"link: cannot create link {q(a[1])} to {q(a[0])}: File exists\n")
                self.exit_code = 1
            elif self.fs.isdir(src):
                self.errorWrite(f"link: cannot create link {q(a[1])} to {q(a[0])}: Operation not permitted\n")
                self.exit_code = 1
            else:
                err = _mklink(self, src, dst, False)
                if err:
                    self.errorWrite(f"link: cannot create link {q(a[1])} to {q(a[0])}: {err}\n")
                    self.exit_code = 1
            return
        p = self.ap(a[0])
        if not self.fs.lexists(p):
            self.errorWrite(f"unlink: cannot unlink {q(a[0])}: No such file or directory\n")
            self.exit_code = 1
        elif self.fs.isdir(p) and not self.fs.islink(p):
            self.errorWrite(f"unlink: cannot unlink {q(a[0])}: Is a directory\n")
            self.exit_code = 1
        elif not (self.is_root or self.fs.perm(p, "d")):
            self.errorWrite(f"unlink: cannot unlink {q(a[0])}: Permission denied\n")
            self.exit_code = 1
        else:
            self.fs.remove(p)


reg(Command_link, "link", "unlink")


class Command_mkfifo(B):
    """mkfifo and mknod (coreutils 9.1)."""

    def run(self):
        name = self.cmd_name
        p = self.parse("m:Z", ["mode=", "context=", "help", "version"])
        if p is None:
            return
        opts, ops = p
        if any(k == "--version" for k, _ in opts):
            self.write(f"{name} (GNU coreutils) 9.1\n")
            return
        mode = 0o666
        for k, v in opts:
            if k in ("-m", "--mode"):
                try:
                    mode = int(v, 8)
                except ValueError:
                    self.errorWrite(f"{name}: invalid mode\n")
                    self.exit_code = 1
                    return
        if not any(k in ("-m", "--mode") for k, _ in opts):
            mode &= ~0o022
        if not ops:
            self.errorWrite(f"{name}: missing operand\nTry '{name} --help' for more information.\n")
            self.exit_code = 1
            return
        if name == "mknod":
            if len(ops) < 2:
                self.errorWrite(f"mknod: missing operand after {q(ops[0])}\nSpecial files require major and minor device numbers.\n"
                                "Try 'mknod --help' for more information.\n")
                self.exit_code = 1
                return
            kind = ops[1]
            if kind not in ("b", "c", "u", "p"):
                self.errorWrite(f"mknod: invalid device type {q(kind)}\nTry 'mknod --help' for more information.\n")
                self.exit_code = 1
                return
            if kind == "p":
                if len(ops) > 2:
                    self.errorWrite(f"mknod: extra operand {q(ops[2])}\nFifos do not have major and minor device numbers.\n"
                                    "Try 'mknod --help' for more information.\n")
                    self.exit_code = 1
                    return
                ops, ftype, smode = [ops[0]], F.T_FIFO, _stat.S_IFIFO
            else:
                if len(ops) < 4:
                    self.errorWrite(f"mknod: missing operand after {q(ops[-1])}\nSpecial files require major and minor device numbers.\n"
                                    "Try 'mknod --help' for more information.\n")
                    self.exit_code = 1
                    return
                if not self.is_root:
                    self.errorWrite(f"mknod: {ops[0]}: Operation not permitted\n")
                    self.exit_code = 1
                    return
                ops = [ops[0]]
                ftype, smode = (F.T_BLK, _stat.S_IFBLK) if kind == "b" else (F.T_CHR, _stat.S_IFCHR)
        else:
            ftype, smode = F.T_FIFO, _stat.S_IFIFO
        for n in ops:
            path = self.ap(n)
            if self.fs.lexists(path):
                self.errorWrite(f"{name}: cannot create fifo {q(n)}: File exists\n" if name == "mkfifo" else f"{name}: {n}: File exists\n")
                self.exit_code = 1
                continue
            d = posixpath.dirname(path)
            if not self.fs.isdir(d):
                self.errorWrite(f"{name}: cannot create fifo {q(n)}: No such file or directory\n" if name == "mkfifo" else f"{name}: {n}: No such file or directory\n")
                self.exit_code = 1
                continue
            if not self.can_create(path):
                self.errorWrite(f"{name}: cannot create fifo {q(n)}: Permission denied\n" if name == "mkfifo" else f"{name}: {n}: Permission denied\n")
                self.exit_code = 1
                continue
            self.fs.link_entry([posixpath.basename(path), ftype, self.uid, self.user.get("gid", 0), 0, smode | mode,
                                time.time(), [], None, None], d)


reg(Command_mkfifo, "mkfifo", "mknod")


def parse_size(s: str):
    m = re.fullmatch(r"([+\-<>/%]?)(\d+)([KMGTPEZY](?:iB|B)?|[kKbBwc]?)", s)
    if not m:
        return None
    n = int(m.group(2))
    suf = m.group(3)
    if suf:
        if suf in ("c",):
            mul = 1
        elif suf == "w":
            mul = 2
        elif suf == "b":
            mul = 512
        else:
            base = 1000 if suf.endswith("B") and not suf.endswith("iB") else 1024
            mul = base ** ("KMGTPEZY".index(suf[0].upper()) + 1)
        n *= mul
    return m.group(1), n


class Command_truncate(B):
    cmd_name = "truncate"

    def run(self):
        p = self.parse("cos:r:", ["no-create", "io-blocks", "size=", "reference=", "help", "version"])
        if p is None:
            return
        opts, ops = p
        o = dict(opts)
        if "--version" in o:
            self.write("truncate (GNU coreutils) 9.1\n")
            return
        size = o.get("-s", o.get("--size"))
        ref = o.get("-r", o.get("--reference"))
        if size is None and ref is None:
            self.errorWrite("truncate: you must specify either '--size' or '--reference'\nTry 'truncate --help' for more information.\n")
            self.exit_code = 1
            return
        if not ops:
            self.errorWrite("truncate: missing file operand\nTry 'truncate --help' for more information.\n")
            self.exit_code = 1
            return
        op, n = "", 0
        if ref is not None:
            rn = self.node(self.ap(ref))
            if rn is None:
                self.errorWrite(f"truncate: cannot stat {q(ref)}: No such file or directory\n")
                self.exit_code = 1
                return
            n = int(rn[F.A_SIZE] or 0)
        if size is not None:
            ps = parse_size(size)
            if ps is None:
                self.errorWrite(f"truncate: Invalid number: {q(size)}\n")
                self.exit_code = 1
                return
            op, n = ps
        for f in ops:
            path = self.ap(f)
            if not self.fs.exists(path):
                if "-c" in o or "--no-create" in o:
                    continue
                if not self.fs.isdir(posixpath.dirname(path)):
                    self.errorWrite(f"truncate: cannot open {q(f)} for writing: No such file or directory\n")
                    self.exit_code = 1
                    continue
                if not self.can_create(path):
                    self.errorWrite(f"truncate: cannot open {q(f)} for writing: Permission denied\n")
                    self.exit_code = 1
                    continue
                self.put_file(path, b"", 0o100644)
            if self.fs.isdir(path):
                self.errorWrite(f"truncate: cannot open {q(f)} for writing: Is a directory\n")
                self.exit_code = 1
                continue
            if not self.can_write(path):
                self.errorWrite(f"truncate: cannot open {q(f)} for writing: Permission denied\n")
                self.exit_code = 1
                continue
            nd = self.node(path)
            cur = int(nd[F.A_SIZE] or 0)
            new = {"": n, "+": cur + n, "-": max(0, cur - n), "<": min(cur, n), ">": max(cur, n),
                   "/": (cur // n * n if n else cur), "%": (-(-cur // n) * n if n else cur)}[op]
            data = self.read(path) or b""
            data = data[:new] + b"\0" * max(0, new - len(data)) if new <= 64 * 1024 * 1024 else data
            if new <= 64 * 1024 * 1024:
                nd[F.A_CONTENTS] = data
                nd[F.A_REALFILE] = None
            nd[F.A_SIZE] = new
            nd[F.A_CTIME] = time.time()


reg(Command_truncate, "truncate")


class Command_sync(B):
    cmd_name = "sync"

    def run(self):
        for a in self.args:
            if a == "--version":
                self.write("sync (GNU coreutils) 9.1\n")
                return
            if a.startswith("-") and a not in ("-d", "-f", "--data", "--file-system"):
                self.errorWrite(f"sync: unrecognized option '{a}'\nTry 'sync --help' for more information.\n")
                self.exit_code = 1
                return
            if not a.startswith("-") and not self.fs.exists(self.ap(a)):
                self.errorWrite(f"sync: error opening {q(a)}: No such file or directory\n")
                self.exit_code = 1


reg(Command_sync, "sync")


class Command_install(B):
    cmd_name = "install"

    def run(self):
        p = self.parse("bcCdDgm:o:psS:t:TvZ", ["directory", "mode=", "owner=", "group=", "verbose", "target-directory=",
                                               "no-target-directory", "strip", "compare", "preserve-timestamps",
                                               "help", "version", "backup", "suffix="])
        if p is None:
            return
        opts, ops = p
        o = dict(opts)
        if "--version" in o:
            self.write("install (GNU coreutils) 9.1\n")
            return
        mode = 0o755
        m = o.get("-m", o.get("--mode"))
        if m:
            try:
                mode = int(m, 8)
            except ValueError:
                self.errorWrite(f"install: invalid mode {q(m)}\n")
                self.exit_code = 1
                return
        own = o.get("-o", o.get("--owner"))
        grp = o.get("-g", o.get("--group"))
        if (own or grp) and not self.is_root:
            pass  # reported per file below, after the copy (like chown failing)
        verbose = "-v" in o or "--verbose" in o
        if "-d" in o or "--directory" in o:
            if not ops:
                self.errorWrite("install: missing file operand\nTry 'install --help' for more information.\n")
                self.exit_code = 1
                return
            for d in ops:
                cur = "/" if d.startswith("/") else self.cwd
                for part in [x for x in d.split("/") if x]:
                    cur = posixpath.join(cur, part)
                    if self.fs.exists(cur):
                        continue
                    if not self.can_create(cur):
                        self.errorWrite(f"install: cannot create directory {q(d)}: Permission denied\n")
                        self.exit_code = 1
                        break
                    self.fs.mkdir(cur, self.uid, self.user.get("gid", 0), 4096, _stat.S_IFDIR | (mode if m else 0o755))
                    if verbose:
                        self.write(f"install: creating directory {q(cur)}\n")
            return
        tdir = o.get("-t", o.get("--target-directory"))
        if not ops or (len(ops) < 2 and tdir is None):
            self.errorWrite("install: missing file operand\n" if not ops else
                            f"install: missing destination file operand after {q(ops[0])}\n")
            self.errorWrite("Try 'install --help' for more information.\n")
            self.exit_code = 1
            return
        if tdir is None:
            dst = ops[-1]
            srcs = ops[:-1]
        else:
            dst, srcs = tdir, ops
        dst_is_dir = self.fs.isdir(self.ap(dst))
        if len(srcs) > 1 and not dst_is_dir:
            self.errorWrite(f"install: target {q(dst)} is not a directory\n")
            self.exit_code = 1
            return
        for s in srcs:
            sp = self.ap(s)
            if not self.fs.exists(sp):
                self.errorWrite(f"install: cannot stat {q(s)}: No such file or directory\n")
                self.exit_code = 1
                continue
            if self.fs.isdir(sp):
                self.errorWrite(f"install: omitting directory {q(s)}\n")
                self.exit_code = 1
                continue
            target = posixpath.join(dst, posixpath.basename(s)) if dst_is_dir else dst
            tp = self.ap(target)
            if not self.can_create(tp) or (self.fs.exists(tp) and not self.can_write(tp)):
                self.errorWrite(f"install: cannot create regular file {q(target)}: Permission denied\n")
                self.exit_code = 1
                continue
            data = self.read(sp) or b""
            self.put_file(tp, data, _stat.S_IFREG | mode)
            if own or grp:
                if not self.is_root:
                    self.errorWrite(f"install: cannot change ownership of {q(target)}: Operation not permitted\n")
                    self.exit_code = 1
                else:
                    nd = self.node(tp)
                    for row in self.passwd_rows():
                        if own and row[0] == own:
                            nd[F.A_UID] = int(row[2])
                    for row in self.group_rows():
                        if grp and row[0] == grp:
                            nd[F.A_GID] = int(row[2])
            if verbose:
                self.write(f"{q(s)} -> {q(target)}\n")


reg(Command_install, "install")


# =============================================================================================== exec wrappers
class Command_nice(B):
    cmd_name = "nice"

    def run(self):
        a = list(self.args)
        adj = None
        if a and a[0] == "--version":
            self.write("nice (GNU coreutils) 9.1\n")
            return
        while a and a[0].startswith("-") and a[0] != "-":
            x = a.pop(0)
            if x == "--":
                break
            if x in ("-n", "--adjustment") and a:
                adj = a.pop(0)
            elif x.startswith("--adjustment="):
                adj = x.split("=", 1)[1]
            elif x.startswith("-n"):
                adj = x[2:]
            elif re.fullmatch(r"--?\d+", x):
                adj = x[1:]
            else:
                self.errorWrite(f"nice: invalid option -- '{x[1:2]}'\nTry 'nice --help' for more information.\n")
                self.exit(125)
                return True
        if adj is not None and not re.fullmatch(r"[+-]?\d+", adj):
            self.errorWrite(f"nice: invalid adjustment {q(adj)}\n")
            self.exit(125)
            return True
        if not a:
            if adj is not None:
                self.errorWrite("nice: a command must be given with an adjustment\nTry 'nice --help' for more information.\n")
                self.exit(125)
                return True
            self.write("0\n")
            return
        if adj is not None and int(adj) < 0 and not self.is_root:
            self.errorWrite("nice: cannot set niceness: Permission denied\n")
        return self.run_argv(a, nf_msg="nice: " + q(a[0]) + ": No such file or directory\n")


reg(Command_nice, "nice")


class Command_renice(B):
    cmd_name = "renice"

    def run(self):
        a = list(self.args)
        if not a:
            self.errorWrite("renice: not enough arguments\nTry 'renice --help' for more information.\n")
            self.exit_code = 1
            return
        if a[0] in ("-V", "--version"):
            self.write("renice from util-linux 2.38.1\n")
            return
        prio = None
        which = "process ID"
        if a[0] in ("-n", "--priority"):
            a.pop(0)
            prio = a.pop(0) if a else None
        elif re.fullmatch(r"[+-]?\d+", a[0]):
            prio = a.pop(0)
        if prio is None or not re.fullmatch(r"[+-]?\d+", prio):
            self.errorWrite(f"renice: invalid priority '{prio}'\nTry 'renice --help' for more information.\n")
            self.exit_code = 1
            return
        procs, me = self.procs()
        bypid = {p["pid"]: p for p in procs}
        for x in a:
            if x in ("-p", "--pid"):
                which = "process ID"
                continue
            if x in ("-g", "--pgrp"):
                which = "process group ID"
                continue
            if x in ("-u", "--user"):
                which = "user ID"
                continue
            if which == "user ID":
                ids = [p for p in procs if str(p["user"]) == x or str(p["uid"]) == x]
                if not ids:
                    self.errorWrite(f"renice: unknown user {x}\n")
                    self.exit_code = 1
                    continue
                uid = ids[0]["uid"]
                if not self.is_root and (uid != self.uid or int(prio) < 0):
                    self.errorWrite(f"renice: failed to set priority for {uid} (user ID): Permission denied\n")
                    self.exit_code = 1
                else:
                    self.write(f"{uid} (user ID) old priority 0, new priority {int(prio)}\n")
                continue
            if not x.isdigit():
                self.errorWrite(f"renice: bad {which} value: {x}\n")
                self.exit_code = 1
                continue
            p = bypid.get(int(x))
            if p is None:
                self.errorWrite(f"renice: failed to get priority for {x} ({which}): No such process\n")
                self.exit_code = 1
                continue
            if not self.is_root and (p["uid"] != self.uid or int(prio) < p["ni"]):
                err = "Operation not permitted" if p["uid"] != self.uid else "Permission denied"
                self.errorWrite(f"renice: failed to set priority for {x} ({which}): {err}\n")
                self.exit_code = 1
                continue
            self.write(f"{x} ({which}) old priority {p['ni']}, new priority {max(-20, min(19, int(prio)))}\n")


reg(Command_renice, "renice")


class Command_ionice(B):
    cmd_name = "ionice"

    def run(self):
        a = list(self.args)
        cls = None
        pids = []
        while a and a[0].startswith("-"):
            x = a.pop(0)
            if x in ("-V", "--version"):
                self.write("ionice from util-linux 2.38.1\n")
                return
            if x in ("-c", "--class", "-n", "--classdata", "-p", "--pid", "-P", "--pgid", "-u", "--uid") and a:
                v = a.pop(0)
                if x in ("-c", "--class"):
                    cls = v
                elif x in ("-p", "--pid"):
                    pids.append(v)
                    pids += [y for y in a if y.isdigit()]
                    a = [y for y in a if not y.isdigit()]
            elif re.fullmatch(r"-c\d", x):
                cls = x[2:]
            elif re.fullmatch(r"-n\d", x) or x in ("-t", "--ignore"):
                pass
            elif x == "--":
                break
            else:
                self.errorWrite(f"ionice: invalid option -- '{x[1:2]}'\nTry 'ionice --help' for more information.\n")
                self.exit_code = 1
                return
        if cls is not None and cls not in ("0", "1", "2", "3", "none", "realtime", "best-effort", "idle"):
            self.errorWrite(f"ionice: unknown scheduling class: '{cls}'\n")
            self.exit_code = 1
            return
        if a:
            if cls in ("1", "realtime") and not self.is_root:
                self.errorWrite("ionice: ioprio_set failed: Operation not permitted\n")
                self.exit_code = 1
                return
            return self.run_argv(a)
        if cls is not None and not pids:
            return
        if not pids:
            self.write("none: prio 4\n")
            return
        procs, me = self.procs()
        known = {str(p["pid"]) for p in procs}
        for x in pids:
            if x not in known:
                self.errorWrite("ionice: ioprio_get failed: No such process\n")
                self.exit_code = 1
                continue
            if cls is None:
                self.write(f"{x}: none: prio 4\n" if len(pids) > 1 else "none: prio 4\n")


reg(Command_ionice, "ionice")


class Command_setsid(B):
    """Wrappers that run their command: setsid stdbuf flock chrt taskset setpriv runuser systemd-cat systemd-inhibit."""

    VALUED = {"stdbuf": ("-i", "-o", "-e"), "flock": ("-w", "--timeout", "-E", "--conflict-exit-code"),
              "setpriv": ("--reuid", "--regid", "--groups", "--inh-caps", "--ambient-caps", "--bounding-set",
                          "--securebits", "--pdeathsig", "--selinux-label", "--apparmor-profile"),
              "runuser": ("-u", "-g", "-G", "-s", "-w", "--user", "--group", "--shell"),
              "systemd-cat": ("-t", "--identifier", "-p", "--priority", "--stderr-priority"),
              "systemd-inhibit": ()}

    def run(self):
        name = self.cmd_name
        a = list(self.args)
        valued = self.VALUED.get(name, ())
        if a and a[0] in ("-V", "--version"):
            self.write({"stdbuf": "stdbuf (GNU coreutils) 9.1\n", "systemd-cat": SYSTEMD_VER,
                        "systemd-inhibit": SYSTEMD_VER}.get(name, f"{name} from util-linux 2.38.1\n"))
            return
        if name == "runuser" and "-c" in a:
            if not self.is_root:
                self.errorWrite("runuser: may not be used by non-root users\n")
                self.exit_code = 1
                return
            i = a.index("-c")
            if i + 1 < len(a):
                return self.run_argv(["sh", "-c", a[i + 1]])
        if name == "flock":
            for flag in ("-c", "--command"):
                if flag in a and a.index(flag) + 1 < len(a):
                    i = a.index(flag)
                    cmdtext = a[i + 1]
                    a = a[:i] + a[i + 2:]
                    a = [x for x in a if not x.startswith("-")][:1] + ["sh", "-c", cmdtext]
                    break
        while a and a[0].startswith("-") and a[0] != "-":
            x = a.pop(0)
            if x == "--":
                break
            if name == "stdbuf" and re.fullmatch(r"-[ioe].+", x):
                continue
            if any(x.startswith(v + "=") for v in valued if v.startswith("--")):
                continue
            if x in valued and a:
                a.pop(0)
        if name == "taskset":
            if not a:
                self.errorWrite("taskset: bad usage\nTry 'taskset --help' for more information.\n")
                self.exit_code = 1
                return
            if len(a) == 1 or (a[-1].isdigit() and "-p" in self.args):
                self.write(f"pid {a[-1]}'s current affinity mask: 3\n")
                return
            a = a[1:]
        if name == "chrt":
            if not a:
                self.errorWrite("chrt: bad usage\nTry 'chrt --help' for more information.\n")
                self.exit_code = 1
                return
            if "-p" in self.args and a[-1].isdigit() and len(a) == 1:
                self.write(f"pid {a[0]}'s current scheduling policy: SCHED_OTHER\npid {a[0]}'s current scheduling priority: 0\n")
                return
            if a[0].isdigit():
                if int(a[0]) > 0 and not self.is_root:
                    self.errorWrite("chrt: failed to set pid 0's policy: Operation not permitted\n")
                    self.exit_code = 1
                    return
                a = a[1:]
        if name == "flock":
            if not a:
                self.errorWrite("flock: not enough arguments\nTry 'flock --help' for more information.\n")
                self.exit_code = 64
                return
            lock = a.pop(0)
            if not a:
                if not lock.isdigit():
                    self.errorWrite(f"flock: bad file descriptor: '{lock}'\n")
                    self.exit_code = 64
                return
            lp = self.ap(lock)
            if not self.fs.exists(lp):
                if not self.can_create(lp):
                    self.errorWrite(f"flock: cannot open lock file {lock}: Permission denied\n")
                    self.exit_code = 66
                    return
                self.put_file(lp, b"", 0o100644)
        if name == "runuser":
            if not self.is_root:
                self.errorWrite("runuser: may not be used by non-root users\n")
                self.exit_code = 1
                return
            a = a[1:] if a else a
            if not a:
                return
        if not a:
            if name == "stdbuf":
                self.errorWrite("stdbuf: missing operand\nTry 'stdbuf --help' for more information.\n")
                self.exit_code = 125
                return
            if name == "systemd-cat":
                return
            if name == "systemd-inhibit":
                self.write("No inhibitors.\n")
                return
            if name == "setpriv":
                self.errorWrite("setpriv: No program specified\nTry 'setpriv --help' for more information.\n")
            else:
                self.errorWrite(f"{name}: no command specified\nTry '{name} --help' for more information.\n")
            self.exit_code = 1
            return
        if name == "stdbuf":
            return self.run_argv(a, nf_msg="stdbuf: failed to run command " + q(a[0]) + ": No such file or directory\n")
        return self.run_argv(a)


reg(Command_setsid, "setsid", "stdbuf", "flock", "chrt", "taskset", "setpriv", "systemd-cat", "systemd-inhibit")
reg(Command_setsid, "runuser", sbin=True)


class Command_setarch(B):
    ARCHS = ["uname26", "linux32", "linux64", "i386", "i486", "i586", "i686", "athlon", "x86_64"]

    def run(self):
        name = self.cmd_name
        a = list(self.args)
        if a and a[0] in ("-V", "--version"):
            self.write(f"{name} from util-linux 2.38.1\n")
            return
        if name == "setarch":
            if not a:
                self.errorWrite("setarch: Not enough arguments\nTry 'setarch --help' for more information.\n")
                self.exit_code = 1
                return
            if a[0] == "--list":
                self.write("\n".join(self.ARCHS) + "\n")
                return
            arch = a.pop(0)
            if arch not in self.ARCHS:
                self.errorWrite(f"setarch: {arch}: Unrecognized architecture\n")
                self.exit_code = 1
                return
        while a and a[0].startswith("-"):
            a.pop(0)
        if not a:
            return
        return self.run_argv(a, who=name)


reg(Command_setarch, "setarch", "x86_64", "i386", "linux32", "linux64")


# =============================================================================================== system info
GETCONF = {
    "ARG_MAX": "2097152", "CHILD_MAX": "15466", "CLK_TCK": "100", "NGROUPS_MAX": "65536", "OPEN_MAX": "1024",
    "STREAM_MAX": "16", "TZNAME_MAX": "", "_POSIX_VERSION": "200809", "PAGESIZE": "4096", "PAGE_SIZE": "4096",
    "LONG_BIT": "64", "WORD_BIT": "32", "INT_MAX": "2147483647", "INT_MIN": "-2147483648", "UINT_MAX": "4294967295",
    "LONG_MAX": "9223372036854775807", "LONG_MIN": "-9223372036854775808", "ULONG_MAX": "18446744073709551615",
    "CHAR_BIT": "8", "CHAR_MAX": "127", "CHAR_MIN": "-128", "SSIZE_MAX": "32767", "LINE_MAX": "2048",
    "RE_DUP_MAX": "32767", "BC_BASE_MAX": "99", "BC_DIM_MAX": "2048", "BC_SCALE_MAX": "99", "BC_STRING_MAX": "1000",
    "COLL_WEIGHTS_MAX": "255", "EXPR_NEST_MAX": "32", "HOST_NAME_MAX": "64", "LOGIN_NAME_MAX": "256", "TTY_NAME_MAX": "32",
    "SYMLOOP_MAX": "", "IOV_MAX": "1024", "_NPROCESSORS_CONF": "2", "_NPROCESSORS_ONLN": "2", "_PHYS_PAGES": "1013686",
    "_AVPHYS_PAGES": "541528", "_POSIX2_VERSION": "200809", "POSIX2_VERSION": "200809",
    "GNU_LIBC_VERSION": "glibc 2.36", "GNU_LIBPTHREAD_VERSION": "NPTL 2.36", "PATH": "/bin:/usr/bin",
    "CS_PATH": "/bin:/usr/bin", "LEVEL1_ICACHE_SIZE": "65536", "LEVEL1_ICACHE_LINESIZE": "64",
    "LEVEL1_DCACHE_SIZE": "32768", "LEVEL1_DCACHE_ASSOC": "8", "LEVEL1_DCACHE_LINESIZE": "64",
    "LEVEL2_CACHE_SIZE": "524288", "LEVEL2_CACHE_ASSOC": "8", "LEVEL2_CACHE_LINESIZE": "64",
    "LEVEL3_CACHE_SIZE": "16777216", "LEVEL3_CACHE_ASSOC": "16", "LEVEL3_CACHE_LINESIZE": "64",
    "NZERO": "20", "MB_LEN_MAX": "16", "SHRT_MAX": "32767", "SHRT_MIN": "-32768",
}
GETCONF_PATH = {"NAME_MAX": "255", "PATH_MAX": "4096", "LINK_MAX": "65000", "PIPE_BUF": "4096", "FILESIZEBITS": "64",
                "MAX_CANON": "255", "MAX_INPUT": "255", "_POSIX_CHOWN_RESTRICTED": "1", "_POSIX_NO_TRUNC": "1",
                "_POSIX_VDISABLE": "", "POSIX_ALLOC_SIZE_MIN": "4096", "POSIX_REC_XFER_ALIGN": "4096",
                "SYMLINK_MAX": "", "2_SYMLINKS": "1"}


class Command_getconf(B):
    cmd_name = "getconf"

    def run(self):
        a = list(self.args)
        if a and a[0] == "-v" and len(a) > 1:
            a = a[2:]
        if a and a[0] in ("-a", "--all"):
            for k, v in list(GETCONF.items()) + list(GETCONF_PATH.items()):
                self.write(f"{k:<35}{v}\n")
            return
        if a and a[0] in ("-V", "--version"):
            self.write("getconf (Debian GLIBC 2.36-9+deb12u14) 2.36\n")
            return
        if not a or a[0] in ("-h", "--help"):
            (self.write if a else self.errorWrite)("Usage: getconf [-v SPEC] VAR\n  or:  getconf [-v SPEC] PATH_VAR PATH\n")
            self.exit_code = 0 if a else 1
            return
        var = a[0]
        if var in GETCONF_PATH:
            if len(a) < 2:
                self.errorWrite(f"getconf: Unrecognized variable `{var}'\n")
                self.exit_code = 1
                return
            self.write((GETCONF_PATH[var] or "undefined") + "\n")
            return
        if len(a) > 1:
            self.errorWrite("Usage: getconf [-v SPEC] VAR\n  or:  getconf [-v SPEC] PATH_VAR PATH\n")
            self.exit_code = 1
            return
        if var in GETCONF:
            self.write((GETCONF[var] or "undefined") + "\n")
        else:
            self.errorWrite(f"getconf: Unrecognized variable `{var}'\n")
            self.exit_code = 1


reg(Command_getconf, "getconf")


class Command_arch(B):
    def run(self):
        name = self.cmd_name
        if self.args and self.args[0] == "--version":
            self.write(f"{name} (GNU coreutils) 9.1\n")
            return
        if self.args:
            self.errorWrite(f"{name}: extra operand {q(self.args[0])}\nTry '{name} --help' for more information.\n")
            self.exit_code = 1
            return
        self.write("x86_64\n" if name == "arch" else "007f0101\n")


reg(Command_arch, "arch", "hostid")


class Command_whereis(B):
    BIN = ["/usr/bin", "/usr/sbin", "/usr/lib/x86_64-linux-gnu", "/usr/lib", "/usr/lib64", "/etc", "/usr/libexec",
           "/usr/local/bin", "/usr/local/sbin", "/usr/local/etc", "/usr/local/lib", "/usr/games", "/usr/share",
           "/usr/include", "/usr/src"]

    def run(self):
        a = [x for x in self.args if not x.startswith("-")]
        if any(x in ("-V", "--version") for x in self.args):
            self.write("whereis from util-linux 2.38.1\n")
            return
        if not a:
            self.errorWrite("whereis: not enough arguments\nTry 'whereis --help' for more information.\n")
            self.exit_code = 1
            return
        only_b = "-b" in self.args
        only_m = "-m" in self.args
        for name in a:
            base = posixpath.basename(name)
            found = []
            if not only_m:
                for d in self.BIN:
                    p = f"{d}/{base}"
                    if self.fs.lexists(p) and p not in found:
                        found.append(p)
                    if d == "/etc" and self.fs.exists(p + ".conf"):
                        found.append(p + ".conf")
            if not only_b:
                for sec in ("1", "8", "5", "3", "7"):
                    p = f"/usr/share/man/man{sec}/{base}.{sec}.gz"
                    if self.fs.exists(p):
                        found.append(p)
                if not any("/man/" in f for f in found) and any(f.startswith(("/usr/bin/", "/usr/sbin/")) for f in found):
                    sec = "8" if any(f.startswith("/usr/sbin/") for f in found) else "1"
                    found.append(f"/usr/share/man/man{sec}/{base}.{sec}.gz")
            self.write(f"{base}:" + "".join(" " + f for f in found) + "\n")


reg(Command_whereis, "whereis")


class Command_which(B):
    """debianutils 5.7 which (a shell script)."""

    def run(self):
        a = list(self.args)
        allm = False
        while a and a[0].startswith("-"):
            x = a.pop(0)
            if x == "-a":
                allm = True
            elif x == "--":
                break
            elif x == "-s":
                pass
            else:
                self.write(f"Illegal option {x}\nUsage: /usr/bin/which [-as] args\n")
                self.exit_code = 2
                return
        if not a:
            self.exit_code = 1
            return
        fails = 0
        gid = self.user.get("gid", 0)
        for n in a:
            hit = False
            if "/" in n:
                p = self.ap(n)
                if self.fs.isfile(p) and self.fs.is_executable(p, self.uid, gid):
                    self.write(n + "\n")
                    hit = True
            else:
                for d in self.environ.get("PATH", "").split(":"):
                    d = d or "."
                    p = posixpath.join(self.ap(d), n)
                    if self.fs.exists(p) and not self.fs.isdir(p) and self.fs.is_executable(p, self.uid, gid):
                        self.write(posixpath.join(d, n) + "\n")
                        hit = True
                        if not allm:
                            break
            if not hit:
                fails += 1
        self.exit_code = 1 if fails else 0


reg(Command_which, "which", "which.debianutils")


LDD_LIBS = {
    "ls": ["libselinux.so.1", "libc.so.6", "libpcre2-8.so.0"],
    "bash": ["libtinfo.so.6", "libc.so.6"], "dash": ["libc.so.6"],
    "ssh": ["libselinux.so.1", "libgssapi_krb5.so.2", "libcrypto.so.3", "libz.so.1", "libc.so.6", "libpcre2-8.so.0",
            "libkrb5.so.3", "libk5crypto.so.3", "libcom_err.so.2", "libkrb5support.so.0", "libkeyutils.so.1", "libresolv.so.2"],
    "sshd": ["libcrypt.so.1", "libwrap.so.0", "libaudit.so.1", "libpam.so.0", "libsystemd.so.0", "libselinux.so.1",
             "libgssapi_krb5.so.2", "libkrb5.so.3", "libcom_err.so.2", "libcrypto.so.3", "libz.so.1", "libc.so.6"],
    "python3.11": ["libm.so.6", "libz.so.1", "libexpat.so.1", "libc.so.6"],
    "rsync": ["libacl.so.1", "libz.so.1", "libpopt.so.0", "liblz4.so.1", "libzstd.so.1", "libxxhash.so.0",
              "libcrypto.so.3", "libc.so.6"],
    "sudo": ["libaudit.so.1", "libselinux.so.1", "libc.so.6", "libcap-ng.so.0", "libpcre2-8.so.0"],
    "systemctl": ["libsystemd-shared-252.so", "libc.so.6", "libacl.so.1", "libblkid.so.1", "libcap.so.2",
                  "libcrypt.so.1", "libgcrypt.so.20", "libip4tc.so.2", "libkmod.so.2", "liblz4.so.1", "libmount.so.1",
                  "libcrypto.so.3", "libpam.so.0", "libseccomp.so.2", "libselinux.so.1", "libzstd.so.1",
                  "liblzma.so.5", "libgpg-error.so.0", "libpcre2-8.so.0", "libz.so.1", "libaudit.so.1", "libcap-ng.so.0"],
}


class Command_ldd(B):
    cmd_name = "ldd"

    def run(self):
        a = [x for x in self.args if not x.startswith("-")]
        if "--version" in self.args:
            self.write("ldd (Debian GLIBC 2.36-9+deb12u14) 2.36\nCopyright (C) 2022 Free Software Foundation, Inc.\n"
                       "This is free software; see the source for copying conditions.  There is NO\n"
                       "warranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.\n"
                       "Written by Roland McGrath and Ulrich Drepper.\n")
            return
        if not a:
            self.errorWrite("ldd: missing file arguments\nTry `ldd --help' for more information.\n")
            self.exit_code = 1
            return
        for f in a:
            p = self.ap(f)
            if len(a) > 1:
                self.write(f"{f}:\n")
            if not self.fs.exists(p):
                self.errorWrite(f"ldd: {f}: No such file or directory\n")
                self.exit_code = 1
                continue
            if self.fs.isdir(p):
                self.errorWrite(f"ldd: {f}: not regular file\n")
                self.exit_code = 1
                continue
            real = self.real(p, "e") or p
            data = (self.read(real) or b"")[:4]
            nd = self.node(real)
            looks_elf = data == b"\x7fELF" or (not data and nd is not None and nd[F.A_MODE] & 0o111
                                                and real.startswith(("/usr/bin/", "/usr/sbin/", "/usr/lib")))
            if not looks_elf:
                self.write("\tnot a dynamic executable\n")
                self.exit_code = 1
                continue
            libs = LDD_LIBS.get(posixpath.basename(real), ["libc.so.6"])
            r = random.Random()
            self.write(f"\tlinux-vdso.so.1 (0x00007ff{r.randrange(0x10000, 0xfffff) << 12:09x})\n")
            for lib in libs:
                self.write(f"\t{lib} => /lib/x86_64-linux-gnu/{lib} (0x00007f{r.randrange(0x1000000, 0xfffffff) << 12:010x})\n")
            self.write(f"\t/lib64/ld-linux-x86-64.so.2 (0x00007f{r.randrange(0x1000000, 0xfffffff) << 12:010x})\n")


reg(Command_ldd, "ldd")


class Command_getopt(B):
    """util-linux 2.38.1 getopt(1)."""
    cmd_name = "getopt"

    @staticmethod
    def _sq(s):
        return "'" + s.replace("'", "'\\''") + "'"

    def run(self):
        a = list(self.args)
        if not a:
            self.errorWrite("getopt: missing optstring argument\nTry 'getopt --help' for more information.\n")
            self.exit_code = 2
            return
        shorts, longs, name, quiet, unquoted = None, [], "getopt", False, False
        if not a[0].startswith("-"):
            shorts = a.pop(0)
            unquoted = True
        else:
            try:
                opts, rest = getopt.getopt(a, "ab:hl:n:o:qQs:TuV",
                                           ["alternative", "help", "longoptions=", "name=", "options=", "quiet",
                                            "quiet-output", "shell=", "test", "unquoted", "version"])
            except getopt.GetoptError as e:
                self.errorWrite(f"getopt: {e.msg}\nTry 'getopt --help' for more information.\n")
                self.exit_code = 2
                return
            for k, v in opts:
                if k in ("-o", "--options"):
                    shorts = v
                elif k in ("-l", "--longoptions"):
                    longs += [x for x in re.split(r"[,\s]+", v) if x]
                elif k in ("-n", "--name"):
                    name = v
                elif k in ("-q", "--quiet"):
                    quiet = True
                elif k in ("-u", "--unquoted"):
                    unquoted = True
                elif k in ("-T", "--test"):
                    self.exit_code = 4
                    return
                elif k in ("-V", "--version"):
                    self.write("getopt from util-linux 2.38.1\n")
                    return
                elif k in ("-h", "--help"):
                    self.write("\nUsage:\n getopt <optstring> <parameters>\n getopt [options] [--] <optstring> <parameters>\n"
                               " getopt [options] -o|--options <optstring> [options] [--] <parameters>\n")
                    return
            a = rest
            if shorts is None:
                if not a:
                    self.errorWrite("getopt: missing optstring argument\nTry 'getopt --help' for more information.\n")
                    self.exit_code = 2
                    return
                shorts = a.pop(0)
        sh = shorts.lstrip("+-")
        pyshort = sh.replace("::", ":")
        pylong = [l.rstrip(":") + ("=" if l.endswith(":") else "") for l in longs]
        err = 0
        rest = list(a)
        result = []
        for _ in range(50):
            try:
                o, rest = (getopt.getopt if shorts.startswith("+") else getopt.gnu_getopt)(rest, pyshort, pylong)
                result += o
                break
            except getopt.GetoptError as e:
                err = 1
                op = e.opt or ""
                if not quiet:
                    if len(op) > 1:
                        self.errorWrite(f"{name}: option '--{op}' requires an argument\n" if "requires" in e.msg
                                        else f"{name}: unrecognized option '--{op}'\n")
                    else:
                        self.errorWrite(f"{name}: option requires an argument -- '{op}'\n" if "requires" in e.msg
                                        else f"{name}: invalid option -- '{op}'\n")
                idx = None
                for i, x in enumerate(rest):
                    if (len(op) > 1 and x.split("=")[0] == "--" + op) or (len(op) == 1 and x.startswith("-") and not x.startswith("--") and op in x[1:]):
                        idx = i
                        break
                if idx is None:
                    break
                rest = rest[:idx] + rest[idx + 1:]
        qf = (lambda s: s) if unquoted else self._sq
        out = []
        for k, v in result:
            out.append(k)
            takes = (k.startswith("--") and any(l.rstrip(":") == k[2:] and l.endswith(":") for l in longs)) or \
                    (not k.startswith("--") and (k[1] + ":") in sh)
            if takes:
                out.append(qf(v))
        out.append("--")
        out += [qf(x) for x in rest]
        self.write(" " + " ".join(out) + "\n")
        self.exit_code = 1 if err else 0


reg(Command_getopt, "getopt")


# =============================================================================================== text tools (coreutils 9.1)
def _factorize(n: int):
    out = []
    for p in (2, 3, 5):
        while n % p == 0:
            out.append(p)
            n //= p
    f, step = 7, [4, 2, 4, 2, 4, 6, 2, 6]
    i = 0
    while f * f <= n and f < 2_000_000:
        while n % f == 0:
            out.append(f)
            n //= f
        f += step[i % 8]
        i += 1
    if n > 1:
        stack = [n]
        while stack:
            m = stack.pop()
            if m == 1:
                continue
            if _is_prime(m):
                out.append(m)
                continue
            d = _rho(m)
            stack += [d, m // d]
    return sorted(out)


def _is_prime(n: int) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _rho(n: int) -> int:
    if n % 2 == 0:
        return 2
    c = 1
    while True:
        x = y = 2
        d = 1
        while d == 1:
            x = (x * x + c) % n
            y = (y * y + c) % n
            y = (y * y + c) % n
            d = math.gcd(abs(x - y), n)
        if d != n:
            return d
        c += 1


class Command_factor(B):
    cmd_name = "factor"
    consumes_stdin = True

    def run(self):
        a = list(self.args)
        if a and a[0] == "--version":
            self.write("factor (GNU coreutils) 9.1\n")
            return
        if a and a[0] == "--help":
            self.write("Usage: factor [OPTION] [NUMBER]...\nPrint the prime factors of each specified integer NUMBER.  If none\n"
                       "are specified on the command line, read them from standard input.\n")
            return
        if a and a[0] in ("-h", "--exponents"):
            a = a[1:]
        nums = a or (self.input_data or b"").decode("utf-8", "replace").split()
        for s in nums:
            t = s.lstrip("+")
            if not t.isdigit() or len(t) > 60:
                self.errorWrite(f"factor: {q(s)} is not a valid positive integer\n")
                self.exit_code = 1
                continue
            n = int(t)
            fs_ = _factorize(n) if n > 1 else []
            self.write(f"{n}:" + "".join(f" {x}" for x in fs_) + "\n")


reg(Command_factor, "factor")


class Command_shuf(B):
    cmd_name = "shuf"
    consumes_stdin = True

    def run(self):
        p = self.parse("ein:o:rz", ["echo", "input-range=", "head-count=", "output=", "random-source=", "repeat",
                                    "zero-terminated", "help", "version"])
        if p is None:
            return
        opts, ops = p
        o = dict(opts)
        if "--version" in o:
            self.write("shuf (GNU coreutils) 9.1\n")
            return
        sep = "\0" if ("-z" in o or "--zero-terminated" in o) else "\n"
        rng = o.get("-i", o.get("--input-range"))
        if "-e" in o or "--echo" in o:
            items = list(ops)
        elif rng is not None:
            m = re.fullmatch(r"(\d+)-(\d+)", rng)
            if not m or int(m.group(1)) > int(m.group(2)) + 1:
                self.errorWrite(f"shuf: invalid input range: {q(rng)}\n")
                self.exit_code = 1
                return
            lo, hi = int(m.group(1)), int(m.group(2))
            if hi - lo > 1_000_000:
                items = None
            else:
                items = [str(x) for x in range(lo, hi + 1)]
        else:
            if len(ops) > 1:
                self.errorWrite(f"shuf: extra operand {q(ops[1])}\nTry 'shuf --help' for more information.\n")
                self.exit_code = 1
                return
            got = self.inputs(ops[:1])
            if got and got[0][1] is None:
                return
            data = (got[0][1] if got else b"").decode("utf-8", "replace")
            items = data.split(sep)
            if items and items[-1] == "":
                items.pop()
        n = o.get("-n", o.get("--head-count"))
        if n is not None and not n.isdigit():
            self.errorWrite(f"shuf: invalid line count: {q(n)}\n")
            self.exit_code = 1
            return
        repeat = "-r" in o or "--repeat" in o
        if items is None:
            lo, hi = map(int, rng.split("-"))
            cnt = int(n) if n is not None else 1000
            out = [str(random.randint(lo, hi)) for _ in range(min(cnt, 100000))]
        elif repeat:
            if not items:
                self.errorWrite("shuf: no lines to repeat\n")
                self.exit_code = 1
                return
            out = [random.choice(items) for _ in range(min(int(n) if n is not None else 100000, 100000))]
        else:
            out = items[:]
            random.shuffle(out)
            if n is not None:
                out = out[:int(n)]
        if out:
            self.write(sep.join(out) + sep)


reg(Command_shuf, "shuf")


class Command_paste(B):
    cmd_name = "paste"
    consumes_stdin = True

    def run(self):
        p = self.parse("d:sz", ["delimiters=", "serial", "zero-terminated", "help", "version"])
        if p is None:
            return
        opts, ops = p
        o = dict(opts)
        if "--version" in o:
            self.write("paste (GNU coreutils) 9.1\n")
            return
        delims = o.get("-d", o.get("--delimiters", "\t"))
        delims = delims.replace("\\t", "\t").replace("\\n", "\n").replace("\\0", "\0").replace("\\\\", "\\")
        if delims == "":
            delims = "\0"
        cols = []
        for name, data in self.inputs(ops or ["-"]):
            if data is None:
                return
            lines = data.decode("utf-8", "replace").split("\n")
            if lines and lines[-1] == "":
                lines.pop()
            cols.append(lines)
        dl = [d if d != "\0" else "" for d in delims]
        out = []
        if "-s" in o or "--serial" in o:
            for lines in cols:
                s = ""
                for i, ln in enumerate(lines):
                    s += (dl[(i - 1) % len(dl)] if i else "") + ln
                out.append(s)
        else:
            for r in range(max((len(c) for c in cols), default=0)):
                s = ""
                for i, c in enumerate(cols):
                    s += (dl[(i - 1) % len(dl)] if i else "") + (c[r] if r < len(c) else "")
                out.append(s)
        if out:
            self.write("\n".join(out) + "\n")


reg(Command_paste, "paste")


class Command_join(B):
    cmd_name = "join"
    consumes_stdin = True

    def run(self):
        p = self.parse("a:e:i1:2:j:o:t:v:z", ["ignore-case", "check-order", "nocheck-order", "header",
                                              "zero-terminated", "help", "version"])
        if p is None:
            return
        opts, ops = p
        o = {}
        unp = set()
        for k, v in opts:
            if k in ("-a", "-v"):
                unp.add(v)
            o[k] = v
        if "--version" in o:
            self.write("join (GNU coreutils) 9.1\n")
            return
        if len(ops) < 2:
            self.errorWrite(("join: missing operand\n" if not ops else f"join: missing operand after {q(ops[0])}\n") +
                            "Try 'join --help' for more information.\n")
            self.exit_code = 1
            return
        if len(ops) > 2:
            self.errorWrite(f"join: extra operand {q(ops[2])}\nTry 'join --help' for more information.\n")
            self.exit_code = 1
            return
        f1 = int(o.get("-1", o.get("-j", "1"))) - 1
        f2 = int(o.get("-2", o.get("-j", "1"))) - 1
        t = o.get("-t")
        ic = "-i" in o or "--ignore-case" in o
        files = []
        for name, data in self.inputs(ops):
            if data is None:
                return
            files.append([ln for ln in data.decode("utf-8", "replace").split("\n") if ln != ""])

        def split(ln):
            return ln.split(t) if t else ln.split()

        def key(fields, i):
            k = fields[i] if i < len(fields) else ""
            return k.lower() if ic else k
        sep = t if t else " "
        rows2 = [split(x) for x in files[1]]
        used2 = set()
        out = []
        for ln in files[0]:
            a = split(ln)
            k = key(a, f1)
            hit = False
            for j, b in enumerate(rows2):
                if key(b, f2) == k:
                    hit = True
                    used2.add(j)
                    if "-v" not in o:
                        rest_a = [x for i, x in enumerate(a) if i != f1]
                        rest_b = [x for i, x in enumerate(b) if i != f2]
                        out.append(sep.join([a[f1] if f1 < len(a) else ""] + rest_a + rest_b))
            if not hit and "1" in unp:
                out.append(sep.join(a))
        if "2" in unp:
            for j, b in enumerate(rows2):
                if j not in used2:
                    out.append(sep.join(b))
        if out:
            self.write("\n".join(out) + "\n")


reg(Command_join, "join")


class Command_fmt(B):
    cmd_name = "fmt"
    consumes_stdin = True

    def run(self):
        a = [("-w" + x[1:]) if re.fullmatch(r"-\d+", x) else x for x in self.args]
        p = self.parse("cstuw:g:p:", ["crown-margin", "tagged-paragraph", "split-only", "uniform-spacing", "width=",
                                      "goal=", "prefix=", "help", "version"], args=a)
        if p is None:
            return
        opts, ops = p
        o = dict(opts)
        if "--version" in o:
            self.write("fmt (GNU coreutils) 9.1\n")
            return
        w = o.get("-w", o.get("--width", "75"))
        if not w.isdigit():
            self.errorWrite(f"fmt: invalid width: {q(w)}\n")
            self.exit_code = 1
            return
        width = int(w)
        goal = width * 93 // 100
        for name, data in self.inputs(ops):
            if data is None:
                continue
            paras = re.split(r"\n\s*\n", data.decode("utf-8", "replace").rstrip("\n"))
            outp = []
            for para in paras:
                ind = re.match(r"[ \t]*", para).group(0)
                words = para.split()
                lines, cur = [], ind
                for wd in words:
                    if cur.strip() and len(cur) + 1 + len(wd) > goal:
                        lines.append(cur)
                        cur = ind + wd
                    else:
                        cur = (cur + " " + wd) if cur.strip() else ind + wd
                if cur.strip():
                    lines.append(cur)
                outp.append("\n".join(lines))
            self.write("\n\n".join(outp) + "\n")


reg(Command_fmt, "fmt")


class Command_tsort(B):
    cmd_name = "tsort"
    consumes_stdin = True

    def run(self):
        if self.args and self.args[0] == "--version":
            self.write("tsort (GNU coreutils) 9.1\n")
            return
        got = self.inputs(self.args[:1])
        if not got or got[0][1] is None:
            return
        name = got[0][0]
        toks = got[0][1].decode("utf-8", "replace").split()
        if len(toks) % 2:
            self.errorWrite(f"tsort: {name}: input contains an odd number of tokens\n")
            self.exit_code = 1
            return
        nodes, succ, indeg = [], {}, {}
        for i in range(0, len(toks), 2):
            x, y = toks[i], toks[i + 1]
            for n in (x, y):
                if n not in indeg:
                    nodes.append(n)
                    indeg[n] = 0
                    succ[n] = []
            if x != y:
                succ[x].append(y)
                indeg[y] += 1
        out = []
        ready = [n for n in nodes if indeg[n] == 0]
        while len(out) < len(nodes):
            while ready:
                n = ready.pop(0)
                out.append(n)
                for s in succ[n]:
                    indeg[s] -= 1
                    if indeg[s] == 0:
                        ready.append(s)
            if len(out) < len(nodes):
                left = [n for n in nodes if indeg[n] > 0]
                self.errorWrite(f"tsort: {name}: input contains a loop:\n")
                for n in left:
                    self.errorWrite(f"tsort: {n}\n")
                self.exit_code = 1
                indeg[left[0]] = 0
                ready.append(left[0])
                for n in left:
                    if n != left[0]:
                        pass
        self.write("".join(x + "\n" for x in out))


reg(Command_tsort, "tsort")


_CRC_TABLE = []
for _i in range(256):
    _c = _i << 24
    for _ in range(8):
        _c = ((_c << 1) ^ 0x04C11DB7) if _c & 0x80000000 else (_c << 1)
    _CRC_TABLE.append(_c & 0xFFFFFFFF)


def posix_cksum(data: bytes) -> int:
    crc = 0
    for b in data:
        crc = ((crc << 8) & 0xFFFFFFFF) ^ _CRC_TABLE[(crc >> 24) ^ b]
    n = len(data)
    while n:
        crc = ((crc << 8) & 0xFFFFFFFF) ^ _CRC_TABLE[(crc >> 24) ^ (n & 0xFF)]
        n >>= 8
    return (~crc) & 0xFFFFFFFF


def bsd_sum(data: bytes):
    s = 0
    for b in data:
        s = (s >> 1) + ((s & 1) << 15)
        s = (s + b) & 0xFFFF
    return s, (len(data) + 1023) // 1024


def sysv_sum(data: bytes):
    s = sum(data)
    r = (s & 0xFFFF) + ((s & 0xFFFFFFFF) >> 16)
    return (r & 0xFFFF) + (r >> 16), (len(data) + 511) // 512


class Command_cksum(B):
    """cksum (with -a), sum, b2sum."""
    consumes_stdin = True

    def run(self):
        name = self.cmd_name
        p = self.parse("a:l:rsbctwz", ["algorithm=", "length=", "sysv", "binary", "check", "tag", "untagged", "text",
                                       "warn", "strict", "quiet", "status", "zero", "base64", "raw", "debug",
                                       "ignore-missing", "help", "version"])
        if p is None:
            return
        opts, ops = p
        o = dict(opts)
        if "--version" in o:
            self.write(f"{name} (GNU coreutils) 9.1\n")
            return
        algo = {"cksum": "crc", "sum": "bsd", "b2sum": "blake2b"}[name]
        if name == "cksum":
            algo = o.get("-a", o.get("--algorithm", "crc"))
            if algo not in ("sysv", "bsd", "crc", "md5", "sha1", "sha224", "sha256", "sha384", "sha512", "blake2b", "sm3"):
                self.errorWrite(f"cksum: invalid argument {q(algo)} for '--algorithm'\nValid arguments are:\n"
                                "  - 'sysv'\n  - 'bsd'\n  - 'crc'\n  - 'md5'\n  - 'sha1'\n  - 'sha224'\n  - 'sha256'\n"
                                "  - 'sha384'\n  - 'sha512'\n  - 'blake2b'\n  - 'sm3'\nTry 'cksum --help' for more information.\n")
                self.exit_code = 1
                return
        elif name == "sum" and ("-s" in o or "--sysv" in o):
            algo = "sysv"
        if "-c" in o or "--check" in o:
            for n, data in self.inputs(ops):
                if data is None:
                    continue
                for ln in data.decode("utf-8", "replace").splitlines():
                    m = re.match(r"^([0-9a-f]+) [ *](.+)$", ln)
                    if not m:
                        continue
                    fp = self.ap(m.group(2))
                    fd = self.read(fp)
                    if fd is None:
                        self.errorWrite(f"{name}: {m.group(2)}: No such file or directory\n")
                        self.write(f"{m.group(2)}: FAILED open or read\n")
                        self.exit_code = 1
                        continue
                    ok = hashlib.blake2b(fd).hexdigest() == m.group(1)
                    self.write(f"{m.group(2)}: {'OK' if ok else 'FAILED'}\n")
                    if not ok:
                        self.exit_code = 1
            return
        bits = o.get("-l", o.get("--length"))
        multi = len(ops) > 1
        for n, data in self.inputs(ops):
            if data is None:
                continue
            if algo == "crc":
                self.write(f"{posix_cksum(data)} {len(data)}" + (f" {n}" if n != "-" else "") + "\n")
            elif algo == "bsd":
                s, blk = bsd_sum(data)
                self.write(f"{s:05d} {blk:5d}" + (f" {n}" if (n != "-" and (multi or name == "cksum" or ops)) else "") + "\n")
            elif algo == "sysv":
                s, blk = sysv_sum(data)
                self.write(f"{s} {blk}" + (f" {n}" if n != "-" else "") + "\n")
            else:
                if algo == "blake2b":
                    size = int(bits) // 8 if bits and bits.isdigit() and int(bits) % 8 == 0 and 8 <= int(bits) <= 512 else 64
                    h = hashlib.blake2b(data, digest_size=size).hexdigest()
                    tagname = "BLAKE2b" + (f"-{size * 8}" if size != 64 else "")
                else:
                    h = hashlib.new(algo, data).hexdigest() if algo != "sm3" else hashlib.sha256(data).hexdigest()
                    tagname = algo.upper()
                if name == "cksum" and "--untagged" not in o:
                    self.write(f"{tagname} ({n}) = {h}\n")
                else:
                    self.write(f"{h}  {n}\n")


reg(Command_cksum, "cksum", "sum", "b2sum")


B32HEX = "0123456789ABCDEFGHIJKLMNOPQRSTUV"


class Command_basenc(B):
    """base32 and basenc (coreutils 9.1)."""
    consumes_stdin = True
    ENCODINGS = ("base64", "base64url", "base32", "base32hex", "base16", "base2msbf", "base2lsbf", "z85")

    def run(self):
        name = self.cmd_name
        p = self.parse("diw:", ["decode", "ignore-garbage", "wrap=", "help", "version"] + list(self.ENCODINGS))
        if p is None:
            return
        opts, ops = p
        o = dict(opts)
        if "--version" in o:
            self.write(f"{name} (GNU coreutils) 9.1\n")
            return
        enc = "base32"
        if name == "basenc":
            sel = [k[2:] for k, _ in opts if k[2:] in self.ENCODINGS]
            if not sel:
                self.errorWrite("basenc: missing encoding type\nTry 'basenc --help' for more information.\n")
                self.exit_code = 1
                return
            enc = sel[-1]
        if len(ops) > 1:
            self.errorWrite(f"{name}: extra operand {q(ops[1])}\nTry '{name} --help' for more information.\n")
            self.exit_code = 1
            return
        w = o.get("-w", o.get("--wrap", "76"))
        if not w.isdigit():
            self.errorWrite(f"{name}: invalid wrap size: {q(w)}\n")
            self.exit_code = 1
            return
        wrap = int(w)
        got = self.inputs(ops)
        if not got or got[0][1] is None:
            return
        data = got[0][1]
        if "-d" in o or "--decode" in o:
            txt = re.sub(rb"\s", b"", data)
            try:
                if enc == "base32":
                    res = base64.b32decode(txt)
                elif enc == "base32hex":
                    res = base64.b32decode(txt.translate(bytes.maketrans(B32HEX.encode(), b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")))
                elif enc == "base64":
                    res = base64.b64decode(txt, validate=True)
                elif enc == "base64url":
                    res = base64.urlsafe_b64decode(txt)
                elif enc == "base16":
                    res = base64.b16decode(txt)
                elif enc in ("base2msbf", "base2lsbf"):
                    bits = txt.decode()
                    if len(bits) % 8 or set(bits) - {"0", "1"}:
                        raise ValueError
                    res = bytes(int(bits[i:i + 8] if enc == "base2msbf" else bits[i:i + 8][::-1], 2) for i in range(0, len(bits), 8))
                else:
                    res = base64.z85decode(txt) if hasattr(base64, "z85decode") else base64.b85decode(txt)
            except Exception:
                self.errorWrite(f"{name}: invalid input\n")
                self.exit_code = 1
                return
            self.writeBytes(res)
            return
        if enc == "base32":
            s = base64.b32encode(data).decode()
        elif enc == "base32hex":
            s = base64.b32encode(data).decode().translate(str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", B32HEX))
        elif enc == "base64":
            s = base64.b64encode(data).decode()
        elif enc == "base64url":
            s = base64.urlsafe_b64encode(data).decode()
        elif enc == "base16":
            s = base64.b16encode(data).decode()
        elif enc == "base2msbf":
            s = "".join(f"{b:08b}" for b in data)
        elif enc == "base2lsbf":
            s = "".join(f"{b:08b}"[::-1] for b in data)
        else:
            if len(data) % 4:
                self.errorWrite(f"basenc: invalid input (length must be multiple of 4 characters)\n")
                self.exit_code = 1
                return
            s = (base64.z85encode(data) if hasattr(base64, "z85encode") else base64.b85encode(data)).decode()
        if wrap:
            s = "\n".join(s[i:i + wrap] for i in range(0, len(s), wrap))
        self.write(s + ("\n" if s or wrap else ""))


reg(Command_basenc, "base32", "basenc")


class Command_numfmt(B):
    cmd_name = "numfmt"
    consumes_stdin = True
    SUF = "KMGTPEZY"

    def run(self):
        p = self.parse("d:z", ["from=", "from-unit=", "to=", "to-unit=", "padding=", "suffix=", "round=", "field=",
                               "header", "header=", "invalid=", "format=", "grouping", "delimiter=", "debug",
                               "zero-terminated", "help", "version"])
        if p is None:
            return
        opts, ops = p
        o = dict(opts)
        if "--version" in o:
            self.write("numfmt (GNU coreutils) 9.1\n")
            return
        frm, to = o.get("--from", "none"), o.get("--to", "none")
        for v, opt in ((frm, "--from"), (to, "--to")):
            if v not in ("none", "si", "iec", "iec-i", "auto"):
                self.errorWrite(f"numfmt: invalid argument {q(v)} for '{opt}'\nValid arguments are:\n  - 'none'\n  - 'auto'\n"
                                "  - 'si'\n  - 'iec'\n  - 'iec-i'\nTry 'numfmt --help' for more information.\n")
                self.exit_code = 1
                return
        suffix = o.get("--suffix", "")
        pad = o.get("--padding")
        nums = ops or [x for x in (self.input_data or b"").decode("utf-8", "replace").split("\n") if x != ""]
        for s in nums:
            t = s.strip()
            if suffix and t.endswith(suffix):
                t = t[:-len(suffix)]
            m = re.fullmatch(r"([-+]?\d+(?:\.\d+)?)([KMGTPEZYk]?)(i?)", t)
            if not m or (m.group(2) and frm == "none"):
                if m and m.group(2):
                    self.errorWrite(f"numfmt: rejecting suffix in input: {q(t)} (consider using --from)\n")
                else:
                    self.errorWrite(f"numfmt: invalid number: {q(t)}\n")
                self.exit_code = 2
                return
            val = float(m.group(1))
            if m.group(2):
                base = 1024 if (frm in ("iec", "iec-i") or (frm == "auto" and m.group(3))) else 1000
                val *= base ** (self.SUF.index(m.group(2).upper()) + 1)
            if to == "none":
                outs = str(int(val)) if val == int(val) else f"{val}"
                outs = str(int(math.ceil(val))) if frm != "none" else outs
            else:
                base = 1000 if to == "si" else 1024
                i = 0
                v = val
                while abs(v) >= base and i < len(self.SUF):
                    v /= base
                    i += 1
                if i == 0:
                    outs = str(int(v)) if v == int(v) else f"{v:.0f}"
                else:
                    v = math.ceil(v * 10) / 10 if abs(v) < 10 else math.ceil(v)
                    outs = (f"{v:.1f}" if abs(v) < 10 else f"{int(v)}") + self.SUF[i - 1] + ("i" if to == "iec-i" else "")
                    if to == "si":
                        outs = outs.replace("K", "k")
            outs += suffix
            if pad and re.fullmatch(r"-?\d+", pad):
                n = int(pad)
                outs = outs.ljust(-n) if n < 0 else outs.rjust(n)
            self.write(outs + "\n")


reg(Command_numfmt, "numfmt")


# =============================================================================================== kernel modules (kmod 30)
# name, size, used-by count, users, path under kernel/, description
MODULES = [
    ("tls", 135168, 0, "", "net/tls", "Transport Layer Security Support"),
    ("binfmt_misc", 28672, 1, "", "fs", "Support for running non-native binaries"),
    ("nls_ascii", 16384, 1, "", "fs/nls", ""),
    ("nls_cp437", 20480, 1, "", "fs/nls", ""),
    ("vfat", 24576, 1, "", "fs/fat", "VFAT filesystem support"),
    ("fat", 94208, 1, "vfat", "fs/fat", ""),
    ("kvm_intel", 380928, 0, "", "arch/x86/kvm", ""),
    ("kvm", 1146880, 1, "kvm_intel", "arch/x86/kvm", ""),
    ("irqbypass", 16384, 1, "kvm", "virt/lib", "IRQ bypass manager utility module"),
    ("ghash_clmulni_intel", 16384, 0, "", "arch/x86/crypto", "GHASH hash function, accelerated by PCLMULQDQ-NI"),
    ("sha512_ssse3", 49152, 0, "", "arch/x86/crypto", "SHA512 Secure Hash Algorithm, Supplemental SSE3 accelerated"),
    ("sha512_generic", 16384, 1, "sha512_ssse3", "crypto", "SHA-512 and SHA-384 Secure Hash Algorithms"),
    ("aesni_intel", 393216, 0, "", "arch/x86/crypto", "Rijndael (AES) Cipher Algorithm, Intel AES-NI instructions optimized"),
    ("crypto_simd", 16384, 1, "aesni_intel", "crypto", ""),
    ("cryptd", 28672, 2, "crypto_simd,ghash_clmulni_intel", "crypto", "Software async crypto daemon"),
    ("virtio_balloon", 28672, 0, "", "drivers/virtio", "Virtio balloon driver"),
    ("pcspkr", 16384, 0, "", "drivers/input/misc", "PC Speaker beeper driver"),
    ("joydev", 28672, 0, "", "drivers/input", "Joystick device interfaces"),
    ("evdev", 28672, 2, "", "drivers/input", "Input driver event char devices"),
    ("serio_raw", 20480, 0, "", "drivers/input/serio", "Raw serio driver"),
    ("button", 24576, 0, "", "drivers/acpi", "ACPI Button Driver"),
    ("sg", 40960, 0, "", "drivers/scsi", "SCSI generic (sg) driver"),
    ("qemu_fw_cfg", 20480, 0, "", "drivers/firmware", "QEMU fw_cfg sysfs support"),
    ("fuse", 176128, 1, "", "fs/fuse", "Filesystem in Userspace"),
    ("loop", 32768, 0, "", "drivers/block", ""),
    ("efi_pstore", 16384, 0, "", "drivers/firmware/efi", "EFI variable backend for pstore"),
    ("dm_mod", 184320, 0, "", "drivers/md", "device-mapper driver"),
    ("configfs", 57344, 1, "", "fs/configfs", ""),
    ("efivarfs", 24576, 1, "", "fs/efivarfs", "EFI Variable Filesystem"),
    ("ip_tables", 36864, 0, "", "net/ipv4/netfilter", "IPv4 packet filter"),
    ("x_tables", 57344, 1, "ip_tables", "net/netfilter", "{ip,ip6,arp,eb}_tables backend module"),
    ("autofs4", 53248, 2, "", "fs/autofs", ""),
    ("ext4", 1032192, 2, "", "fs/ext4", "Fourth Extended Filesystem"),
    ("crc16", 16384, 1, "ext4", "lib", "CRC16 calculations"),
    ("mbcache", 16384, 1, "ext4", "fs", "Meta block cache (for extended attributes)"),
    ("jbd2", 196608, 1, "ext4", "fs/jbd2", ""),
    ("crc32c_generic", 16384, 0, "", "crypto", "CRC32c (Castagnoli) calculations wrapper for lib/crc32c"),
    ("sd_mod", 69632, 3, "", "drivers/scsi", "SCSI disk (sd) driver"),
    ("t10_pi", 16384, 1, "sd_mod", "block", "T10 Protection Information module"),
    ("crc64_rocksoft", 20480, 1, "t10_pi", "lib", "Rocksoft model CRC64 calculation (library API)"),
    ("crc64", 20480, 1, "crc64_rocksoft", "lib", "CRC64 calculations"),
    ("crc_t10dif", 20480, 1, "t10_pi", "lib", "T10 DIF CRC calculation (library API)"),
    ("crct10dif_generic", 16384, 0, "", "crypto", "T10 DIF CRC calculation common code"),
    ("virtio_net", 69632, 0, "", "drivers/net", "Virtio network driver"),
    ("net_failover", 24576, 1, "virtio_net", "drivers/net", "Failover driver for Paravirtual drivers"),
    ("failover", 16384, 1, "net_failover", "net/core", "Generic failover infrastructure/interface"),
    ("virtio_scsi", 28672, 2, "", "drivers/scsi", "Virtio SCSI HBA driver"),
    ("scsi_mod", 286720, 3, "sd_mod,virtio_scsi,sg", "drivers/scsi", "SCSI core"),
    ("scsi_common", 16384, 3, "scsi_mod,sd_mod,sg", "drivers/scsi", "SCSI core"),
    ("crct10dif_pclmul", 16384, 1, "", "arch/x86/crypto", "T10 DIF CRC calculation accelerated with PCLMULQDQ."),
    ("crct10dif_common", 16384, 3, "crct10dif_generic,crc_t10dif,crct10dif_pclmul", "crypto", ""),
    ("crc32_pclmul", 16384, 0, "", "arch/x86/crypto", ""),
    ("crc32c_intel", 24576, 5, "", "arch/x86/crypto", "CRC32c (Castagnoli) optimization using Intel Hardware."),
    ("psmouse", 192512, 0, "", "drivers/input/mouse", "PS/2 mouse driver"),
    ("virtio_pci", 24576, 0, "", "drivers/virtio", "virtio-pci"),
    ("virtio_pci_legacy_dev", 16384, 1, "virtio_pci", "drivers/virtio", "Legacy Virtio PCI Device"),
    ("virtio_pci_modern_dev", 20480, 1, "virtio_pci", "drivers/virtio", "Modern Virtio PCI Device"),
    ("virtio", 20480, 4, "virtio_net,virtio_balloon,virtio_scsi,virtio_pci", "drivers/virtio", ""),
    ("virtio_ring", 45056, 4, "virtio_net,virtio_balloon,virtio_scsi,virtio_pci", "drivers/virtio", ""),
    ("i2c_piix4", 32768, 0, "", "drivers/i2c/busses", "I2C adapter driver for the PIIX4 SMBus"),
]
MOD_BY = {m[0]: m for m in MODULES}
EXTRA_MODS = {"nf_tables": "net/netfilter", "br_netfilter": "net/bridge", "overlay": "fs/overlayfs", "wireguard": "drivers/net/wireguard",
              "nbd": "drivers/block", "xfs": "fs/xfs", "btrfs": "fs/btrfs", "veth": "drivers/net", "tun": "drivers/net",
              "bridge": "net/bridge", "8021q": "net/8021q", "bonding": "drivers/net/bonding", "nfs": "fs/nfs",
              "zram": "drivers/block/zram", "squashfs": "fs/squashfs", "msr": "arch/x86/kernel", "cpuid": "arch/x86/kernel",
              "iptable_nat": "net/ipv4/netfilter", "nf_conntrack": "net/netfilter", "nf_nat": "net/netfilter",
              "ip6_tables": "net/ipv6/netfilter", "dummy": "drivers/net", "vxlan": "drivers/net", "usb_storage": "drivers/usb/storage"}


def lsmod_text() -> str:
    out = ["Module                  Size  Used by"]
    for n, size, cnt, users, _p, _d in MODULES:
        out.append(f"{n:<19} {size:>8}  {cnt}" + (f" {users}" if users else ""))
    return "\n".join(out) + "\n"


def _mod_path(name: str):
    n = name.replace("-", "_")
    if n in MOD_BY:
        return f"/lib/modules/{KVER}/kernel/{MOD_BY[n][4]}/{n}.ko"
    if n in EXTRA_MODS:
        return f"/lib/modules/{KVER}/kernel/{EXTRA_MODS[n]}/{n}.ko"
    return None


class Command_kmod(B):
    """kmod 30: kmod lsmod modinfo modprobe insmod rmmod depmod."""

    def run(self):
        name = self.cmd_name
        a = list(self.args)
        if any(x in ("-V", "--version") for x in a):
            self.write("kmod version 30\n+ZSTD +XZ -ZLIB +LIBCRYPTO -EXPERIMENTAL\n")
            return
        if name == "kmod":
            if not a:
                self.errorWrite("missing command\nkmod - Manage kernel modules: list, load, unload, etc\nUsage:\n"
                                "\tkmod [options] command [command_options]\n\nOptions:\n\t-V, --version     show version\n"
                                "\t-h, --help        show this help\n\nCommands:\n  help         Show help message\n"
                                "  list         list currently loaded modules\n  static-nodes outputs the static-node information "
                                "installed with the currently running kernel\n\nkmod also handles gracefully if called from "
                                "following symlinks:\n  lsmod        compat lsmod command\n  rmmod        compat rmmod command\n"
                                "  insmod       compat insmod command\n  modinfo      compat modinfo command\n"
                                "  modprobe     compat modprobe command\n  depmod       compat depmod command\n")
                self.exit_code = 1
                return
            if a[0] == "list":
                self.write(lsmod_text())
                return
            if a[0] == "static-nodes":
                self.write("Module: fuse\n\tDevice node: /dev/fuse\n\t\tType: character device\n\t\tMajor: 10\n\t\tMinor: 229\n"
                           "Module: loop\n\tDevice node: /dev/loop-control\n\t\tType: character device\n\t\tMajor: 10\n\t\tMinor: 237\n")
                return
            self.errorWrite(f"kmod: ERROR: unknown command '{a[0]}'\n")
            self.exit_code = 1
            return
        if name == "lsmod":
            self.write(lsmod_text())
            return
        mods = [x for x in a if not x.startswith("-")]
        if name == "modinfo":
            if not mods:
                self.errorWrite("modinfo: ERROR: missing module or filename.\n")
                self.exit_code = 1
                return
            field = None
            for i, x in enumerate(a):
                if x in ("-F", "--field") and i + 1 < len(a):
                    field = a[i + 1]
                    if a[i + 1] in mods:
                        mods.remove(a[i + 1])
            for m in mods:
                p = _mod_path(posixpath.basename(m).replace(".ko", ""))
                if p is None:
                    self.errorWrite(f"modinfo: ERROR: Module {m} not found.\n")
                    self.exit_code = 1
                    continue
                n = posixpath.basename(p)[:-3]
                info = MOD_BY.get(n)
                deps = ",".join(x[0] for x in MODULES if n in x[3].split(",")) if info else ""
                rows = [("filename", p)]
                if info and info[5]:
                    rows.append(("description", info[5]))
                rows += [("license", "GPL"), ("depends", deps), ("retpoline", "Y"), ("intree", "Y"), ("name", n),
                         ("vermagic", f"{KVER} SMP preempt mod_unload modversions "),
                         ("sig_id", "PKCS#7"), ("signer", "Debian Secure Boot CA"),
                         ("sig_key", "32:A0:28:7F:84:1A:03:6F:A3:93:C1:E0:65:C4:3A:E6:B2:42:26:43"),
                         ("sig_hashalgo", "sha256")]
                for k, v in rows:
                    if field is None:
                        self.write(f"{k + ':':<16}{v}\n")
                    elif field == k:
                        self.write(v + "\n")
            return
        if name == "depmod":
            if not self.is_root:
                self.errorWrite(f"depmod: ERROR: could not open directory /lib/modules/{KVER}/updates: Permission denied\n"
                                if False else "")
                self.errorWrite(f"depmod: ERROR: openat(/lib/modules/{KVER}, modules.dep.10251.1234567890.tmp): Permission denied\n")
                self.exit_code = 1
            return
        if not mods:
            if name == "modprobe":
                self.errorWrite("modprobe: ERROR: missing parameters. See -h.\n")
            elif name == "insmod":
                self.errorWrite("insmod: ERROR: missing filename.\n")
            else:
                self.errorWrite("rmmod: ERROR: missing module name.\n")
            self.exit_code = 1
            return
        remove = name == "rmmod" or "-r" in a or "--remove" in a
        targets = mods if name != "modprobe" or remove or "-a" in a else mods[:1]
        for m in targets:
            n = posixpath.basename(m).replace(".ko", "").replace("-", "_")
            if name == "insmod" and not self.fs.exists(self.ap(m)):
                self.errorWrite(f"insmod: ERROR: could not load module {m}: No such file or directory\n")
                self.exit_code = 1
                continue
            if remove:
                if n not in MOD_BY:
                    self.errorWrite(f"rmmod: ERROR: Module {n} is not currently loaded\n" if name == "rmmod" else "")
                    self.exit_code = 1 if name == "rmmod" else 0
                    continue
                if not self.is_root:
                    self.errorWrite(f"rmmod: ERROR: ../libkmod/libkmod-module.c:799 kmod_module_remove_module() could not remove '{n}': Operation not permitted\n"
                                    f"rmmod: ERROR: could not remove module {n}: Operation not permitted\n" if name == "rmmod" else
                                    f"modprobe: ERROR: ../libkmod/libkmod-module.c:799 kmod_module_remove_module() could not remove '{n}': Operation not permitted\n")
                    self.exit_code = 1
                    continue
                users = MOD_BY[n][3]
                if MOD_BY[n][2]:
                    self.errorWrite((f"rmmod: ERROR: Module {n} is in use" + (f" by: {users.replace(',', ' ')}" if users else "") + "\n")
                                    if name == "rmmod" else f"modprobe: FATAL: Module {n} is in use.\n")
                    self.exit_code = 1
                continue
            if name == "modprobe" and _mod_path(n) is None:
                self.errorWrite(f"modprobe: FATAL: Module {m} not found in directory /lib/modules/{KVER}\n")
                self.exit_code = 1
                continue
            if n in MOD_BY:
                if name == "insmod":
                    self.errorWrite(f"insmod: ERROR: could not insert module {m}: File exists\n")
                    self.exit_code = 1
                continue
            if not self.is_root:
                self.errorWrite(f"{name}: ERROR: could not insert '{n}': Operation not permitted\n" if name == "modprobe" else
                                f"insmod: ERROR: could not insert module {m}: Operation not permitted\n")
                self.exit_code = 1


reg(Command_kmod, "kmod", "lsmod")
reg(Command_kmod, "lsmod", "modinfo", "modprobe", "insmod", "rmmod", "depmod", sbin=True)


class Command_dmesg(B):
    """util-linux dmesg: kernel.dmesg_restrict=1 on Debian 12, so only root reads the ring buffer."""
    cmd_name = "dmesg"

    def run(self):
        a = self.args
        if any(x in ("-V", "--version") for x in a):
            self.write("dmesg from util-linux 2.38.1\n")
            return
        if any(x in ("-c", "-C", "--clear", "--read-clear", "-n", "--console-level", "-D", "-E") for x in a) and not self.is_root:
            self.errorWrite("dmesg: klogctl failed: Operation not permitted\n")
            self.exit_code = 1
            return
        if not self.is_root:
            self.errorWrite("dmesg: read kernel buffer failed: Operation not permitted\n")
            self.exit_code = 1
            return
        # round 9: the ring buffer of THIS boot from sysextra.KERNEL_LOG (= journalctl -k), running kernel from cowrie.cfg
        try:
            b = self.boot
            rootuuid = Base.FS_UUIDS["sda1"]
            notime = any(x in ("-t", "--notime") for x in a)
            ctime = any(x in ("-T", "--ctime") for x in a)
            out = []
            for dt, msg in sorted(_SX.KERNEL_LOG, key=lambda x: x[0]):
                m = msg.format(krel=KVER, kver=KBUILD, rootuuid=rootuuid, audit=f"{b + dt - 0.02:.3f}")
                if notime:
                    out.append(m)
                elif ctime:
                    out.append(time.strftime("[%a %b %e %H:%M:%S %Y] ", time.gmtime(b + dt)) + m)
                else:
                    out.append(f"[{dt:12.6f}] {m}")
            self.write("\n".join(out) + "\n")
            return
        except Exception:
            pass
        txt = b""
        base = CowrieConfig.get("honeypot", "txtcmds_path", fallback="")
        for p in (f"{base}/../dmesg.txt", f"{base}/bin/dmesg", f"{base}/usr/bin/dmesg", "share/cowrie/txtcmds/bin/dmesg"):
            try:
                with open(p, "rb") as f:
                    txt = f.read()
                break
            except OSError:
                continue
        self.writeBytes(txt)


reg(Command_dmesg, "dmesg")


class Command_mountpoint(B):
    cmd_name = "mountpoint"

    def run(self):
        a = list(self.args)
        if any(x in ("-V", "--version") for x in a):
            self.write("mountpoint from util-linux 2.38.1\n")
            return
        quiet = "-q" in a or "--quiet" in a
        dev = "-d" in a or "--fs-devno" in a
        xdev = "-x" in a or "--devno" in a
        ops = [x for x in a if not x.startswith("-")]
        if len(ops) != 1:
            self.errorWrite("mountpoint: bad usage\nTry 'mountpoint --help' for more information.\n")
            self.exit_code = 1
            return
        p = self.ap(ops[0])
        if not self.fs.exists(p):
            if not quiet:
                self.errorWrite(f"mountpoint: {ops[0]}: No such file or directory\n")
            self.exit_code = 32
            return
        if xdev:
            for d in DISKS:
                for part in [d] + d["parts"]:
                    if p == "/dev/" + part["name"]:
                        self.write(f"{d['maj']}:{part.get('min', 0)}\n")
                        return
            self.errorWrite(f"mountpoint: {ops[0]}: not a block device\n")
            self.exit_code = 1
            return
        real = self.real(p, "e") or p
        mnts = {m[0]: m for m in MOUNTS}
        if real in mnts:
            if dev:
                src = mnts[real][1]
                devno = "0:" + str(20 + list(mnts).index(real))
                for d in DISKS:
                    for part in d["parts"]:
                        if src == "/dev/" + part["name"]:
                            devno = f"{d['maj']}:{part['min']}"
                self.write(devno + "\n")
            elif not quiet:
                self.write(f"{ops[0]} is a mountpoint\n")
        else:
            if not quiet:
                self.write(f"{ops[0]} is not a mountpoint\n")
            self.exit_code = 32


reg(Command_mountpoint, "mountpoint")


# =============================================================================================== systemd 252 tools
def _sd_version(cmd) -> bool:
    if any(x == "--version" for x in cmd.args):
        cmd.write(SYSTEMD_VER)
        return True
    return False


def _verb(cmd, default):
    ops = [x for x in cmd.args if not x.startswith("-")]
    return (ops[0] if ops else default), ops[1:]


class Command_loginctl(B):
    cmd_name = "loginctl"

    def run(self):
        if _sd_version(self):
            return
        verb, rest = _verb(self, "list-sessions")
        sid = self.session_id()
        login = self.login_name()
        luid = 0 if login == "root" else next((int(r[2]) for r in self.passwd_rows() if r[0] == login), 1000)
        tty = self.my_tty() if self.has_pty else ""
        leg = "--no-legend" in self.args
        if verb in ("list-sessions", "sessions"):
            if not leg:
                self.write("SESSION  UID USER SEAT TTY  \n")
            self.write(f"{sid:>7} {luid:>4} {login:<4}      {tty:<5}\n")
            if not leg:
                self.write("\n1 sessions listed.\n")
        elif verb in ("list-users", "users"):
            if not leg:
                self.write(" UID USER\n")
            self.write(f"{luid:>4} {login}\n")
            if not leg:
                self.write("\n1 users listed.\n")
        elif verb in ("list-seats", "seats"):
            if not leg:
                self.write("SEAT \nseat0\n\n1 seats listed.\n")
            else:
                self.write("seat0\n")
        elif verb in ("session-status", "show-session", "user-status", "show-user", "seat-status", "show-seat"):
            target = rest[0] if rest else None
            if verb.endswith("session") or verb == "session-status":
                if target and target not in (str(sid), "self", "auto"):
                    self.errorWrite(f"Failed to get session path: No session '{target}' known\n" if verb == "show-session"
                                    else f"Could not get properties: No session '{target}' known\n")
                    self.exit_code = 1
                    return
                lt = time.strftime("%a %Y-%m-%d %H:%M:%S UTC", time.gmtime(self.login_start - 60))
                if verb == "show-session":
                    self.write(f"Id={sid}\nUser={luid}\nName={login}\nTimestamp={lt}\nTimestampMonotonic=0\nVTNr=0\n"
                               f"TTY={tty}\nRemote=yes\nRemoteHost={getattr(self.protocol, 'clientIP', '')}\nService=sshd\n"
                               f"Scope=session-{sid}.scope\nLeader={getattr(self.protocol, 'login_pid', 1000) - 6}\nAudit={sid}\n"
                               "Type=tty\nClass=user\nActive=yes\nState=active\nIdleHint=no\nIdleSinceHint=0\n"
                               "IdleSinceHintMonotonic=0\nLockedHint=no\n")
                else:
                    self.write(f"{sid} - {login} ({luid})\n           Since: {lt}\n          Leader: "
                               f"{getattr(self.protocol, 'login_pid', 1000) - 6} (sshd)\n             TTY: {tty}\n"
                               f"          Remote: {getattr(self.protocol, 'clientIP', '')}\n         Service: sshd; type tty; class user\n"
                               f"           State: active\n            Unit: session-{sid}.scope\n")
            elif verb in ("user-status", "show-user"):
                if verb == "show-user":
                    self.write(f"UID={luid}\nGID={luid}\nName={login}\nRuntimePath=/run/user/{luid}\nService=user@{luid}.service\n"
                               f"Slice=user-{luid}.slice\nDisplay={sid}\nState=active\nSessions={sid}\nIdleHint=no\nLinger=no\n")
                else:
                    self.write(f"{login} ({luid})\n           Since: {time.strftime('%a %Y-%m-%d %H:%M:%S UTC', time.gmtime(self.login_start - 60))}\n"
                               f"           State: active\n        Sessions: *{sid}\n          Linger: no\n            Unit: user-{luid}.slice\n")
            else:
                self.write("seat0\n         Devices:\n                  ├─/sys/devices/LNXSYSTM:00/LNXPWRBN:00/input/input0\n"
                           "                  └─/sys/devices/pci0000:00/0000:00:02.0/drm/card0\n" if verb == "seat-status"
                           else "Id=seat0\nCanTTY=yes\nCanGraphical=no\nSessions=\nIdleHint=yes\nIdleSinceHint=0\nIdleSinceHintMonotonic=0\n")
        elif verb in ("terminate-session", "kill-session", "terminate-user", "kill-user", "enable-linger", "disable-linger",
                      "lock-session", "unlock-session", "lock-sessions", "unlock-sessions", "activate", "attach", "flush-devices",
                      "terminate-seat"):
            if not self.is_root:
                self.errorWrite("Interactive authentication required.\n" if verb not in ("enable-linger", "disable-linger")
                                else "Could not enable linger: Interactive authentication required.\n")
                self.exit_code = 1
        elif verb == "help" or "--help" in self.args or "-h" in self.args:
            self.write("loginctl [OPTIONS...] COMMAND ...\n\nSend control commands to or query the login manager.\n\n"
                       "Session Commands:\n  list-sessions            List sessions\n  session-status [ID...]   Show session status\n"
                       "  show-session [ID...]     Show properties of sessions or the manager\n  activate [ID]            Activate a session\n"
                       "  lock-session [ID...]     Screen lock one or more sessions\n  terminate-session ID...  Terminate one or more sessions\n"
                       "  kill-session ID...       Send signal to processes of a session\n\nUser Commands:\n"
                       "  list-users               List users\n  user-status [USER...]    Show user status\n"
                       "  show-user [USER...]      Show properties of users or the manager\n  enable-linger [USER...]  Enable linger state of one or more users\n"
                       "  disable-linger [USER...] Disable linger state of one or more users\n  terminate-user USER...   Terminate all sessions of one or more users\n"
                       "\nSeat Commands:\n  list-seats               List seats\n  seat-status [NAME...]    Show seat status\n")
        else:
            self.errorWrite(f"Unknown command verb {verb}.\n")
            self.exit_code = 1


reg(Command_loginctl, "loginctl")


class Command_localectl(B):
    cmd_name = "localectl"

    def run(self):
        if _sd_version(self):
            return
        verb, rest = _verb(self, "status")
        if verb == "status":
            self.write("System Locale: LANG=C.UTF-8\n    VC Keymap: (unset)\n   X11 Layout: (unset)\n")
        elif verb == "list-locales":
            self.write("C.UTF-8\n")
        elif verb in ("list-keymaps", "list-x11-keymap-layouts", "list-x11-keymap-models", "list-x11-keymap-variants",
                      "list-x11-keymap-options"):
            self.errorWrite("Failed to read list of keymaps: No such file or directory\n" if verb == "list-keymaps"
                            else "Failed to open keyboard mapping list. No such file or directory\n")
            self.exit_code = 1
        elif verb in ("set-locale", "set-keymap", "set-x11-keymap"):
            if not self.is_root:
                self.errorWrite("Failed to issue method call: Interactive authentication required.\n")
                self.exit_code = 1
        else:
            self.errorWrite(f"Unknown command verb {verb}.\n")
            self.exit_code = 1


reg(Command_localectl, "localectl")

CLOUD_VCN = "vcn03170937"  # = persona.py round 10 (resolv.conf, /etc/cloud/cloud.cfg.d/90-oci.cfg, cloud-init.log)
CLOUD_DOM = f"sub03170937.{CLOUD_VCN}.oraclevcn.com"


class Command_cloud_init(B):
    """cloud-init 22.4.2 (Debian genericcloud image, Oracle datasource): status/--version/-h; the rest needs root."""
    cmd_name = "cloud-init"

    def run(self):
        a = list(self.args)
        if not a or a[0] in ("-h", "--help"):
            self.write("usage: /usr/bin/cloud-init [-h] [--version] [--file FILES] [--debug] [--force]\n"
                       "                           {init,modules,single,query,dhclient-hook,features,analyze,devel,"
                       "collect-logs,clean,status,schema} ...\n")
            if not a:
                self.errorWrite("/usr/bin/cloud-init: error: the following arguments are required: subcommand\n")
                self.exit_code = 2
            return
        if a[0] in ("-v", "--version"):
            self.write("/usr/bin/cloud-init 22.4.2\n")
            return
        if a[0] == "status":
            b0 = float(self.protocol.boot_time()) if hasattr(self.protocol, "boot_time") else time.time() - self.protocol.uptime()
            if "--long" in a or "-l" in a:
                self.write("status: done\nboot_status_code: enabled-by-generator\n"
                           f"last_update: {time.strftime('%a, %d %b %Y %H:%M:%S +0000', time.gmtime(b0 + 15))}\n"
                           "detail:\nDataSourceOracle\n")
            else:
                self.write("status: done\n")
            return
        if a[0] == "query" and not self.is_root:
            self.errorWrite("Unable to read instance data; PermissionError: [Errno 13] Permission denied: "
                            "'/run/cloud-init/instance-data-sensitive.json'\n")
            self.exit_code = 1
            return
        if a[0] in ("features",):
            self.write("NETWORK_CONFIG_V1_SCOPED_IPV6\n")
            return
        if a[0] in ("init", "modules", "single", "clean", "collect-logs") and not self.is_root:
            self.errorWrite("Traceback (most recent call last):\n  File \"/usr/bin/cloud-init\", line 33, in <module>\n"
                            "    sys.exit(load_entry_point('cloud-init==22.4.2', 'console_scripts', 'cloud-init')())\n"
                            "PermissionError: [Errno 13] Permission denied: '/var/lib/cloud/data/status.json'\n")
            self.exit_code = 1
            return
        if a[0] not in ("query", "analyze", "devel", "schema", "dhclient-hook", "init", "modules", "single", "clean",
                        "collect-logs"):
            self.errorWrite(f"usage: /usr/bin/cloud-init [-h] [--version] [--file FILES] [--debug] [--force]\n"
                            f"/usr/bin/cloud-init: error: argument subcommand: invalid choice: '{a[0]}'\n")
            self.exit_code = 2
            return
        self.exit_code = 0


class Command_cloud_id(B):
    cmd_name = "cloud-id"

    def run(self):
        if "-l" in self.args or "--long" in self.args:
            self.write("oracle\tOracle\n")
        elif "-j" in self.args or "--json" in self.args:
            self.write('{\n "cloud_id": "oracle",\n "cloud_name": "oracle",\n "platform": "oracle",\n'
                       ' "region": "eu-amsterdam-1",\n "subplatform": "metadata (http://169.254.169.254/opc/v2/)"\n}\n')
        else:
            self.write("oracle\n")


reg(Command_cloud_init, "cloud-init")
reg(Command_cloud_id, "cloud-id")


class Command_networkctl(B):
    cmd_name = "networkctl"

    def run(self):
        if _sd_version(self):
            return
        verb, rest = _verb(self, "list")
        if verb == "list":
            self.write("IDX LINK TYPE     OPERATIONAL SETUP     \n  1 lo   loopback carrier     unmanaged\n"
                       "  2 eth0 ether    routable    configured\n\n2 links listed.\n")
        elif verb == "status":
            b = [int(x, 16) for x in self.mac().split(":")]
            ll = str(ipaddress.IPv6Address(bytes([0xfe, 0x80] + [0] * 6 + [b[0] ^ 2, b[1], b[2], 0xff, 0xfe, b[3], b[4], b[5]])))
            self.write("●        State: routable                         \n  Online state: online                           \n"
                       f"       Address: {self.ipaddr()} on eth0\n                {ll} on eth0\n"
                       f"       Gateway: {self.gateway()} on eth0\n           DNS: 169.254.169.254\n"
                       f"Search Domains: {CLOUD_DOM} {CLOUD_VCN}.oraclevcn.com\n")
        elif verb == "lldp":
            self.write("LINK CHASSIS ID SYSTEM NAME CAPS PORT ID PORT DESCRIPTION\n\n0 neighbors listed.\n")
        elif verb in ("reload", "reconfigure", "up", "down", "renew", "forcerenew", "delete"):
            if not self.is_root:
                self.errorWrite("Failed to reload network settings: Access denied\n" if verb == "reload"
                                else "Interactive authentication required.\n")
                self.exit_code = 1
        else:
            self.errorWrite(f"Unknown command verb {verb}.\n")
            self.exit_code = 1


reg(Command_networkctl, "networkctl")


class Command_systemd_analyze(B):
    cmd_name = "systemd-analyze"
    BLAME = [("8.104s", "cloud-init.service"), ("3.211s", "srv-backup.mount"), ("2.874s", "systemd-networkd-wait-online.service"),
             ("1.904s", "apt-daily-upgrade.service"), ("1.121s", "e2scrub_reap.service"), ("703ms", "systemd-fsck@dev-sdb1.service"),
             ("611ms", "ssh.service"), ("498ms", "systemd-journald.service"), ("402ms", "dev-sda1.device"),
             ("377ms", "systemd-udev-trigger.service"), ("301ms", "qemu-guest-agent.service"), ("284ms", "systemd-networkd.service"),
             ("246ms", "systemd-logind.service"), ("201ms", "systemd-timesyncd.service"), ("187ms", "rsync.service"),
             ("152ms", "systemd-tmpfiles-setup.service"), ("133ms", "systemd-udevd.service"), ("110ms", "keyboard-setup.service"),
             ("96ms", "systemd-journal-flush.service"), ("84ms", "boot-efi.mount"), ("73ms", "systemd-remount-fs.service"),
             ("61ms", "systemd-sysctl.service"), ("57ms", "systemd-random-seed.service"), ("44ms", "user@1000.service"),
             ("38ms", "systemd-user-sessions.service"), ("29ms", "dbus.service"), ("21ms", "cron.service")]

    def run(self):
        if _sd_version(self):
            return
        verb, rest = _verb(self, "time")
        if verb == "time":
            self.write("Startup finished in 3.947s (kernel) + 14.502s (userspace) = 18.449s \n"
                       "multi-user.target reached after 14.460s in userspace.\n")
        elif verb == "blame":
            for t, u in self.BLAME:
                self.write(f"{t:>7} {u}\n")
        elif verb == "critical-chain":
            self.write("The time when unit became active or started is printed after the \"@\" character.\n"
                       "The time the unit took to start is printed after the \"+\" character.\n\n"
                       "multi-user.target @14.460s\n└─ssh.service @13.841s +611ms\n"
                       "  └─network.target @13.823s\n    └─systemd-networkd.service @2.201s +284ms\n"
                       "      └─systemd-udevd.service @1.911s +133ms\n        └─systemd-tmpfiles-setup-dev.service @1.802s +97ms\n"
                       "          └─kmod-static-nodes.service @1.604s +40ms\n            └─systemd-journald.socket @1.541s\n"
                       "              └─-.mount @1.502s\n                └─-.slice @1.502s\n")
        elif verb in ("security",):
            self.write("UNIT                                 EXPOSURE PREDICATE HAPPY\ncron.service                              9.6 UNSAFE    \U0001F628\n"
                       "dbus.service                              9.6 UNSAFE    \U0001F628\nqemu-guest-agent.service                  9.6 UNSAFE    \U0001F628\n"
                       "rsync.service                             9.2 UNSAFE    \U0001F628\nssh.service                               9.6 UNSAFE    \U0001F628\n"
                       "systemd-journald.service                  4.4 OK        \U0001F642\nsystemd-logind.service                    2.8 OK        \U0001F642\n"
                       "systemd-networkd.service                  2.6 OK        \U0001F642\nsystemd-timesyncd.service                 2.1 OK        \U0001F642\n"
                       "systemd-udevd.service                     6.9 MEDIUM    \U0001F610\nuser@1000.service                         9.4 UNSAFE    \U0001F628\n")
        elif verb in ("calendar", "timespan", "timestamp"):
            if not rest:
                self.errorWrite(f"Too few arguments.\n")
                self.exit_code = 1
                return
            self.write(f"  Original form: {rest[0]}\n")
        elif verb in ("plot", "dot", "dump", "verify", "cat-config", "unit-paths", "syscall-filter", "condition",
                      "log-level", "log-target", "service-watchdogs", "exit-status", "capability", "filesystems", "inspect-elf"):
            if verb == "unit-paths":
                self.write("/etc/systemd/system.control\n/run/systemd/system.control\n/run/systemd/transient\n"
                           "/run/systemd/generator.early\n/etc/systemd/system\n/etc/systemd/system.attached\n"
                           "/run/systemd/system\n/run/systemd/system.attached\n/run/systemd/generator\n/usr/local/lib/systemd/system\n"
                           "/lib/systemd/system\n/usr/lib/systemd/system\n/run/systemd/generator.late\n")
            elif verb == "log-level":
                self.write("info\n")
            elif verb == "log-target":
                self.write("journal-or-kmsg\n")
        else:
            self.errorWrite(f"Unknown command verb {verb}.\n")
            self.exit_code = 1


reg(Command_systemd_analyze, "systemd-analyze")


class Command_busctl(B):
    cmd_name = "busctl"

    def run(self):
        if _sd_version(self):
            return
        verb, rest = _verb(self, "list")
        if verb == "list":
            rows = [("NAME", "PID", "PROCESS", "USER", "CONNECTION", "UNIT", "SESSION", "DESCRIPTION"),
                    (":1.0", "1", "systemd", "root", ":1.0", "init.scope", "-", "-"),
                    (":1.1", "371", "systemd-network", "systemd-network", ":1.1", "systemd-networkd.service", "-", "-"),
                    (":1.2", "455", "systemd-logind", "root", ":1.2", "systemd-logind.service", "-", "-"),
                    (":1.3", "466", "qemu-ga", "root", ":1.3", "qemu-guest-agent.service", "-", "-"),
                    (f":1.{40 + self.session_id()}", str(self.pid), "busctl", self.username, f":1.{40 + self.session_id()}",
                     f"session-{self.session_id()}.scope", str(self.session_id()), "-"),
                    ("org.freedesktop.DBus", "1", "systemd", "root", "-", "init.scope", "-", "-"),
                    ("org.freedesktop.login1", "455", "systemd-logind", "root", ":1.2", "systemd-logind.service", "-", "-"),
                    ("org.freedesktop.network1", "371", "systemd-network", "systemd-network", ":1.1", "systemd-networkd.service", "-", "-"),
                    ("org.freedesktop.systemd1", "1", "systemd", "root", ":1.0", "init.scope", "-", "-")]
            for ln in pad_table([list(r) for r in rows], "lrllllll"):
                self.write(ln.rstrip() + "\n")
        elif verb in ("status", "tree", "introspect", "monitor", "capture", "call", "get-property", "set-property", "emit", "wait"):
            if verb == "tree":
                svc = rest[0] if rest else "org.freedesktop.login1"
                self.write(f"└─/org\n  └─/org/freedesktop\n    ├─/org/freedesktop/LogControl1\n"
                           f"    └─/org/freedesktop/{svc.split('.')[-1]}\n")
            elif verb in ("monitor", "capture"):
                if not self.is_root:
                    self.errorWrite("Failed to call BecomeMonitor method: Access denied\n")
                    self.exit_code = 1
                    return
                self.write("Monitoring bus message stream.\n")
                return True
            elif not rest:
                self.errorWrite("Too few parameters.\n" if verb != "status" else "")
                self.exit_code = 1 if verb != "status" else 0
                if verb == "status":
                    self.write(f"PID={self.pid}\nPPID={self.ppid}\nTTY={self.my_tty()}\nUID={self.uid}\nEUID={self.uid}\n")
        else:
            self.errorWrite(f"Unknown command verb '{verb}'.\n")
            self.exit_code = 1

    def handle_CTRL_C(self):
        self.write("^C\n")
        self.exit(130)


reg(Command_busctl, "busctl")


class Command_udevadm(B):
    cmd_name = "udevadm"

    def run(self):
        a = self.args
        if a and a[0] in ("--version", "-V", "version"):
            self.write("252\n")
            return
        verb, rest = _verb(self, "")
        if not verb:
            self.errorWrite("udevadm: missing or unknown command\n")
            self.exit_code = 1
            return
        if verb == "info":
            dev = next((x for x in rest), None)
            for i, x in enumerate(a):
                if x in ("-n", "--name", "-p", "--path") and i + 1 < len(a):
                    dev = a[i + 1]
                elif x.startswith(("--name=", "--path=")):
                    dev = x.split("=", 1)[1]
            if not dev:
                self.errorWrite("Bad request: A device name or path is required\n")
                self.exit_code = 1
                return
            name = dev.replace("/dev/", "").replace("/sys/block/", "")
            for d in DISKS:
                for part in [d] + d["parts"]:
                    if name == part["name"] or dev.endswith("/" + part["name"]):
                        ispart = part is not d
                        path = f"/devices/pci0000:00/0000:00:04.0/virtio1/host0/target0:0:{0 if d['name'] == 'sda' else 1}:0/0:0:{0 if d['name'] == 'sda' else 1}:1/block/{d['name']}" + (f"/{part['name']}" if ispart else "")
                        self.write(f"P: {path}\nM: {part['name']}\nU: block\nT: {'partition' if ispart else 'disk'}\n"
                                   f"D: b {d['maj']}:{part.get('min', 0)}\nN: {part['name']}\nL: 0\n"
                                   f"S: disk/by-path/pci-0000:00:04.0-scsi-0:0:{0 if d['name'] == 'sda' else 1}:1" + (f"-part{part['name'][3:]}" if ispart else "") + "\n"
                                   f"E: DEVPATH={path}\nE: SUBSYSTEM=block\nE: DEVNAME=/dev/{part['name']}\n"
                                   f"E: DEVTYPE={'partition' if ispart else 'disk'}\nE: MAJOR={d['maj']}\nE: MINOR={part.get('min', 0)}\n"
                                   f"E: ID_VENDOR=QEMU\nE: ID_MODEL=QEMU_HARDDISK\nE: ID_BUS=scsi\n"
                                   + (f"E: ID_FS_TYPE={part.get('fstype', '')}\nE: ID_FS_USAGE=filesystem\n" if part.get("fstype") else "")
                                   + "E: TAGS=:systemd:\nE: CURRENT_TAGS=:systemd:\n\n")
                        return
            self.errorWrite(f"Unknown device \"{dev}\": No such device\n")
            self.exit_code = 4
        elif verb in ("trigger", "control", "settle", "test", "test-builtin", "monitor", "hwdb", "lock", "verify", "wait"):
            if verb in ("trigger", "control", "hwdb") and not self.is_root and "--dry-run" not in a:
                if verb == "trigger":
                    pass
                else:
                    self.errorWrite("This command expects to be run as root.\n" if verb == "control" else "Failed to write database /etc/udev/hwdb.bin: Permission denied\n")
                    self.exit_code = 1
            if verb == "monitor":
                self.write("monitor will print the received events for:\nUDEV - the event which udev sends out after rule processing\n"
                           "KERNEL - the kernel uevent\n\n")
                return True
        else:
            self.errorWrite(f"udevadm: missing or unknown command\n")
            self.exit_code = 1

    def handle_CTRL_C(self):
        self.write("^C\n")
        self.exit(130)


reg(Command_udevadm, "udevadm")


class Command_systemd_cgls(B):
    cmd_name = "systemd-cgls"
    SVC = {"systemd-journald": "systemd-journald.service", "systemd-udevd": "systemd-udevd.service",
           "systemd-networkd": "systemd-networkd.service", "systemd-timesyncd": "systemd-timesyncd.service",
           "systemd-logind": "systemd-logind.service", "dbus-daemon": "dbus.service", "cron": "cron.service",
           "qemu-ga": "qemu-guest-agent.service", "rsync": "rsync.service", "agetty": None, "unattended-upgr": "unattended-upgrades.service"}

    def run(self):
        if _sd_version(self):
            return
        procs, me = self.procs()
        V, T, L, S = "│", "├─", "└─", "  "
        groups: dict = {}
        sess, usersvc = [], []
        login = self.login_name()
        for p in procs:
            if p["args"].startswith("[") or p["pid"] == 1:
                continue
            a0 = posixpath.basename(p["args"].split(" ")[0])
            if p["args"].startswith("sshd: /usr/sbin/sshd"):
                groups.setdefault("ssh.service", []).append(p)
            elif p["args"].startswith("sshd:") or p["comm"] in ("bash",) or p["pid"] == me["pid"]:
                sess.append(p)
            elif p["args"] in ("/lib/systemd/systemd --user", "(sd-pam)"):
                usersvc.append(p)
            elif "agetty" in p["args"]:
                groups.setdefault("system-getty.slice/getty@tty1.service" if "linux" in p["args"] else
                                  "system-serial\\x2dgetty.slice/serial-getty@ttyS0.service", []).append(p)
            else:
                unit = self.SVC.get(a0) or self.SVC.get(p["comm"]) or f"{p['comm']}.service"
                groups.setdefault(unit, []).append(p)
        lines = ["Control group /:", "-.slice"]
        luid = sess[0]["uid"] if sess else self.uid
        lines.append(f"{T}user.slice")
        lines.append(f"{V} {L}user-{luid}.slice")
        lines.append(f"{V}   {T}user@{luid}.service …")
        lines.append(f"{V}   {V} {L}init.scope")
        for i, p in enumerate(usersvc):
            lines.append(f"{V}   {V}   {L if i == len(usersvc) - 1 else T}{p['pid']} {p['args']}")
        lines.append(f"{V}   {L}session-{self.session_id()}.scope")
        for i, p in enumerate(sess):
            lines.append(f"{V}     {L if i == len(sess) - 1 else T}{p['pid']} {p['args'] if p['pid'] != me['pid'] else 'systemd-cgls'}")
        lines.append(f"{T}init.scope")
        lines.append(f"{V} {L}1 /sbin/init")
        lines.append(f"{L}system.slice")
        units = sorted(groups)
        for ui, u in enumerate(units):
            last = ui == len(units) - 1
            lines.append(f"  {L if last else T}{u}")
            for i, p in enumerate(groups[u]):
                lines.append(f"  {' ' if last else V} {L if i == len(groups[u]) - 1 else T}{p['pid']} {p['args']}")
        self.write("\n".join(lines) + "\n")


reg(Command_systemd_cgls, "systemd-cgls")


class Command_systemd_misc(B):
    """systemd-cgtop systemd-delta systemd-path systemd-id128 systemd-escape systemd-run systemd-tmpfiles ..."""

    def run(self):
        name = self.cmd_name
        if _sd_version(self):
            return
        a = list(self.args)
        ops = [x for x in a if not x.startswith("-")]
        if name == "systemd-cgtop":
            self.write("Control Group                            Tasks   %CPU   Memory  Input/s Output/s\n"
                       "/                                          116    1.2   612.4M        -        -\n"
                       "system.slice                                14    0.3   201.8M        -        -\n"
                       "user.slice                                   6    0.1    18.3M        -        -\n"
                       "system.slice/cron.service                    1      -     2.1M        -        -\n"
                       "system.slice/dbus.service                    1      -     2.8M        -        -\n"
                       "system.slice/qemu-guest-agent.service        1      -     1.9M        -        -\n"
                       "system.slice/rsync.service                   1      -     1.4M        -        -\n"
                       "system.slice/ssh.service                     1      -     6.2M        -        -\n"
                       "system.slice/systemd-journald.service        1      -    48.7M        -        -\n"
                       "system.slice/systemd-logind.service          1      -     3.1M        -        -\n"
                       "system.slice/systemd-networkd.service        1      -     3.6M        -        -\n"
                       "system.slice/systemd-timesyncd.service       2      -     2.2M        -        -\n"
                       "system.slice/systemd-udevd.service           1      -     5.6M        -        -\n")
        elif name == "systemd-delta":
            self.write("[EXTENDED]   /lib/systemd/system/rc-local.service → /lib/systemd/system/rc-local.service.d/debian.conf\n"
                       "[EXTENDED]   /lib/systemd/system/user@.service → /lib/systemd/system/user@.service.d/timeout.conf\n\n"
                       "2 overridden configuration files found.\n")
        elif name == "systemd-path":
            home = self.environ.get("HOME", "/root")
            rows = [("temporary", "/tmp"), ("temporary-large", "/var/tmp"), ("system-binaries", "/usr/bin"),
                    ("system-include", "/usr/include"), ("system-library-private", "/usr/lib"),
                    ("system-library-arch", "/usr/lib/x86_64-linux-gnu"), ("system-shared", "/usr/share"),
                    ("system-configuration-factory", "/usr/share/factory/etc"), ("system-state-factory", "/usr/share/factory/var"),
                    ("system-configuration", "/etc"), ("system-runtime", "/run"), ("system-runtime-logs", "/run/log"),
                    ("system-state-private", "/var/lib"), ("system-state-logs", "/var/log"), ("system-state-cache", "/var/cache"),
                    ("system-state-spool", "/var/spool"), ("user-binaries", f"{home}/.local/bin"),
                    ("user-library-private", f"{home}/.local/lib"), ("user-library-arch", f"{home}/.local/lib/x86_64-linux-gnu"),
                    ("user-shared", f"{home}/.local/share"), ("user-configuration", f"{home}/.config"),
                    ("user-runtime", f"/run/user/{self.uid}"), ("user-state-cache", f"{home}/.cache"), ("user", home),
                    ("search-binaries", self.environ.get("PATH", "")), ("search-binaries-default", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")]
            if ops:
                d = dict(rows)
                for o in ops:
                    if o in d:
                        self.write(d[o] + "\n")
                    else:
                        self.errorWrite(f"Failed to query {o}: No such device or address\n")
                        self.exit_code = 1
                return
            for k, v in rows:
                self.write(f"{k}: {v}\n")
        elif name == "systemd-id128":
            verb = ops[0] if ops else ""
            if verb == "new":
                self.write(os.urandom(16).hex() + "\n")
            elif verb == "machine-id":
                self.write(self.machine_id() + "\n")
            elif verb == "boot-id":
                self.write(self.boot_id() + "\n")
            elif verb == "invocation-id":
                self.errorWrite("Failed to get invocation-id: No data available\n")
                self.exit_code = 1
            elif verb == "show":
                self.write("NAME                 ID\n")
            else:
                self.errorWrite("Unknown command verb %s.\n" % verb if verb else "Too few arguments.\n")
                self.exit_code = 1
        elif name == "systemd-escape":
            if not ops:
                self.errorWrite("Not enough arguments.\n")
                self.exit_code = 1
                return
            out = []
            for s in ops:
                if "-u" in a or "--unescape" in a:
                    r = re.sub(r"\\x([0-9a-f]{2})", lambda m: chr(int(m.group(1), 16)), s.replace("-", "/"))
                    out.append(("/" + r) if "-p" in a or "--path" in a else r)
                    continue
                if "-p" in a or "--path" in a:
                    s = re.sub(r"/+", "/", s).strip("/") or "-"
                    if s == "-":
                        out.append("-")
                        continue
                res = ""
                for i, ch in enumerate(s):
                    if ch == "/":
                        res += "-"
                    elif ch.isalnum() or ch in ":_" or (ch == "." and i > 0):
                        res += ch
                    else:
                        res += "".join(f"\\x{b:02x}" for b in ch.encode())
                suf = next((x.split("=", 1)[1] for x in a if x.startswith("--suffix=")), None)
                tpl = next((x.split("=", 1)[1] for x in a if x.startswith("--template=")), None)
                if tpl:
                    res = tpl.replace("@.", f"@{res}.")
                elif suf:
                    res += "." + suf
                out.append(res)
            self.write(" ".join(out) + "\n")
        elif name == "systemd-run":
            if not ops:
                self.errorWrite("Command line to execute required.\n")
                self.exit_code = 1
                return
            if not self.is_root and "--user" not in a:
                self.errorWrite("Failed to start transient service unit: Interactive authentication required.\n")
                self.exit_code = 1
                return
            unit = f"run-u{random.randint(40, 400)}.service"
            self.errorWrite(f"Running as unit: {unit}\n")
        elif name in ("systemd-tmpfiles", "systemd-sysusers", "systemd-machine-id-setup", "systemd-firstboot",
                      "systemd-hwdb", "kernel-install", "systemd-sysext", "systemd-repart", "systemd-creds",
                      "systemd-cryptenroll", "systemd-mount", "systemd-umount", "systemd-notify", "systemd-socket-activate",
                      "systemd-stdio-bridge", "systemd-ask-password", "systemd-tty-ask-password-agent", "systemd"):
            if name == "systemd-tmpfiles" and not any(x in a for x in ("--create", "--clean", "--remove", "--cat-config")):
                self.errorWrite("You need to specify at least one of --clean, --create or --remove.\n")
                self.exit_code = 1
            elif name == "systemd-notify":
                self.errorWrite("No status data could be sent: $NOTIFY_SOCKET was not set\n")
                self.exit_code = 1
            elif name == "systemd-creds" and (not ops or ops[0] == "list"):
                self.errorWrite("No credentials passed. (i.e. $CREDENTIALS_DIRECTORY not set.)\n")
            elif name == "systemd":
                self.errorWrite("Trying to run as user instance, but $XDG_RUNTIME_DIR is not set.\n" if not self.environ.get("XDG_RUNTIME_DIR")
                                else "Trying to run as user instance, but the system has not been booted with systemd.\n")
                self.exit_code = 1
            elif name == "systemd-ask-password":
                self.write("\U0001F510 Password: " if not ops else f"\U0001F510 {ops[0]} ")
                self.protocol.password_input = True
                return True
            elif name == "kernel-install" and ops and ops[0] == "inspect":
                self.write(f"MachineID: {self.machine_id()}\nKernel Image Directory: /usr/lib/kernel\nLayout: other\n")
            elif not self.is_root and name in ("systemd-tmpfiles", "systemd-sysusers", "systemd-machine-id-setup",
                                                 "systemd-firstboot", "systemd-hwdb", "systemd-sysext", "systemd-repart",
                                                 "systemd-mount", "systemd-umount", "kernel-install", "systemd-cryptenroll"):
                self.errorWrite({"systemd-tmpfiles": "Failed to open directory 'cache': Permission denied\n",
                                 "systemd-sysusers": "Failed to take /etc/passwd lock: Permission denied\n",
                                 "systemd-machine-id-setup": "Failed to open /etc/machine-id: Permission denied\n",
                                 "systemd-firstboot": "Failed to lock /etc/passwd: Permission denied\n",
                                 "systemd-hwdb": "Failed to write database /etc/udev/hwdb.bin: Permission denied\n",
                                 "systemd-mount": "Failed to start transient mount unit: Interactive authentication required.\n",
                                 "systemd-umount": "Failed to stop mount unit: Interactive authentication required.\n",
                                 }.get(name, "Need to be root.\n"))
                self.exit_code = 1

    def lineReceived(self, line):
        self.protocol.password_input = False
        self.write("\n")
        self.write(line + "\n")
        self.exit()

    def handle_CTRL_C(self):
        self.protocol.password_input = False
        self.write("\n")
        self.exit(1)


reg(Command_systemd_misc, "systemd-cgtop", "systemd-delta", "systemd-path", "systemd-id128", "systemd-escape", "systemd-run",
    "systemd-tmpfiles", "systemd-sysusers", "systemd-machine-id-setup", "systemd-firstboot", "systemd-hwdb", "kernel-install",
    "systemd-sysext", "systemd-repart", "systemd-creds", "systemd-cryptenroll", "systemd-mount", "systemd-umount",
    "systemd-notify", "systemd-socket-activate", "systemd-stdio-bridge", "systemd-ask-password",
    "systemd-tty-ask-password-agent", "systemd")


# =============================================================================================== util-linux listings
class Command_lsns(B):
    cmd_name = "lsns"

    def run(self):
        if any(x in ("-V", "--version") for x in self.args):
            self.write("lsns from util-linux 2.38.1\n")
            return
        procs, me = self.procs()
        mine = [p for p in procs if not p["args"].startswith("[") and (self.is_root or p["uid"] == self.uid)]
        if not mine:
            return
        first = min(mine, key=lambda p: p["pid"])
        rows = [["NS", "TYPE", "NPROCS", "PID", "USER", "COMMAND"]]
        for i, t in enumerate(("time", "cgroup", "pid", "user", "uts", "ipc", "net", "mnt")):
            rows.append([str(4026531834 + i), t, str(len(mine)), str(first["pid"]), str(first["user"]), first["args"]])
        if self.is_root:
            extra = [(4026531862, "mnt", 1, 44, "kdevtmpfs"), (4026532140, "mnt", 1, 371, "/lib/systemd/systemd-networkd"),
                     (4026532141, "mnt", 1, 289, "/lib/systemd/systemd-udevd"), (4026532142, "uts", 1, 289, "/lib/systemd/systemd-udevd"),
                     (4026532143, "mnt", 1, 402, "/lib/systemd/systemd-timesyncd"), (4026532144, "uts", 1, 402, "/lib/systemd/systemd-timesyncd"),
                     (4026532201, "mnt", 1, 455, "/lib/systemd/systemd-logind"), (4026532202, "uts", 1, 455, "/lib/systemd/systemd-logind")]
            for ns, t, n, pid, c in extra:
                rows.append([str(ns), t, str(n), str(pid), "root" if "network" not in c and "timesync" not in c else
                             ("systemd-network" if "network" in c else "systemd-timesync"), c])
        for ln in pad_table(rows, "rlrrll", trim_last=True):
            self.write(ln + "\n")


reg(Command_lsns, "lsns")


class Command_lslogins(B):
    cmd_name = "lslogins"

    def run(self):
        if any(x in ("-V", "--version") for x in self.args):
            self.write("lslogins from util-linux 2.38.1\n")
            return
        ops = [x for x in self.args if not x.startswith("-")]
        procs, me = self.procs()
        pw = self.passwd_rows()
        if ops:
            row = next((r for r in pw if r[0] == ops[0] or r[2] == ops[0]), None)
            if row is None:
                self.errorWrite(f"lslogins: cannot found '{ops[0]}'\n")
                self.exit_code = 1
                return
            grp = next((g[0] for g in self.group_rows() if g[2] == row[3]), row[3])
            sup = ",".join(g[0] for g in self.group_rows() if row[0] in g[3].split(","))
            self.write(f"Username:                           {row[0]}\nUID:                                {row[2]}\n"
                       f"Gecos field:                        {row[4]}\nHome directory:                     {row[5]}\n"
                       f"Shell:                              {row[6]}\nNo login:                           {'yes' if 'nologin' in row[6] or row[6].endswith('false') else 'no'}\n"
                       f"Primary group:                      {grp}\nGID:                                {row[3]}\n"
                       + (f"Supplementary groups:               {sup}\n" if sup else "")
                       + f"Running processes:                  {sum(1 for p in procs if str(p['uid']) == row[2])}\n")
            return
        rows = [["UID", "USER", "PROC", "PWD-LOCK", "PWD-DENY", "LAST-LOGIN", "GECOS"]]
        sys_only = "-s" in self.args or "--system-accs" in self.args
        usr_only = "-u" in self.args or "--user-accs" in self.args
        for r in sorted(pw, key=lambda r: int(r[2]) if r[2].isdigit() else 0):
            uid = int(r[2]) if r[2].isdigit() else 0
            if sys_only and (uid >= 1000 or uid == 0) and uid != 65534 and uid != 0:
                continue
            if usr_only and not (uid >= 1000 and uid != 65534):
                continue
            n = sum(1 for p in procs if p["uid"] == uid)
            lock = deny = ""
            if self.is_root:
                lock, deny = "0", "0" if uid in (0, 1000, 1001) else "1"
            last = ""
            if r[0] == self.login_name():
                last = time.strftime("%H:%M", time.gmtime(self.login_start - 30))
            rows.append([str(uid), r[0], str(n), lock, deny, last, r[4].split(",")[0]])
        for ln in pad_table(rows, "rlrrrrl", trim_last=True):
            self.write(ln + "\n")


reg(Command_lslogins, "lslogins")


class Command_ipcs(B):
    """ipcs / lsipc / ipcmk / ipcrm (util-linux 2.38.1)."""

    def run(self):
        name = self.cmd_name
        if any(x in ("-V", "--version") for x in self.args):
            self.write(f"{name} from util-linux 2.38.1\n")
            return
        if name == "ipcs":
            a = self.args
            if "-l" in a or "--limits" in a:
                self.write("\n------ Messages Limits --------\nmax queues system wide = 32000\nmax size of message (bytes) = 8192\n"
                           "default max size of queue (bytes) = 16384\n\n------ Shared Memory Limits --------\n"
                           "max number of segments = 4096\nmax seg size (kbytes) = 18014398509465599\n"
                           "max total shared memory (kbytes) = 18014398509481980\nmin seg size (bytes) = 1\n\n"
                           "------ Semaphore Limits --------\nmax number of arrays = 32000\nmax semaphores per array = 32000\n"
                           "max semaphores system wide = 1024000000\nmax ops per semop call = 500\nsemaphore max value = 32767\n\n")
                return
            sel = [x for x in a if x in ("-q", "-m", "-s")]
            if not sel or "-q" in sel:
                self.write("\n------ Message Queues --------\nkey        msqid      owner      perms      used-bytes   messages    \n\n")
            if not sel or "-m" in sel:
                self.write("------ Shared Memory Segments --------\nkey        shmid      owner      perms      bytes      nattch     status      \n\n")
            if not sel or "-s" in sel:
                self.write("------ Semaphore Arrays --------\nkey        semid      owner      perms      nsems     \n\n")
        elif name == "lsipc":
            rows = [["RESOURCE", "DESCRIPTION", "LIMIT", "USED", "USE%"],
                    ["MSGMNI", "Number of message queues", "32000", "0", "0.00%"],
                    ["MSGMAX", "Max size of message (bytes)", "8192", "-", "-"],
                    ["MSGMNB", "Default max size of queue (bytes)", "16384", "-", "-"],
                    ["SHMMNI", "Shared memory segments", "4096", "0", "0.00%"],
                    ["SHMALL", "Shared memory pages", "18446744073692774399", "0", "0.00%"],
                    ["SHMMAX", "Max size of shared memory segment (bytes)", "18446744073692774399", "-", "-"],
                    ["SHMMIN", "Min size of shared memory segment (bytes)", "1", "-", "-"],
                    ["SEMMNI", "Number of semaphore identifiers", "32000", "0", "0.00%"],
                    ["SEMMNS", "Total number of semaphores", "1024000000", "0", "0.00%"],
                    ["SEMMSL", "Max semaphores per semaphore set.", "32000", "-", "-"],
                    ["SEMOPM", "Max number of operations per semop(2)", "500", "-", "-"],
                    ["SEMVMX", "Semaphore max value", "32767", "-", "-"]]
            for ln in pad_table(rows, "llrrr"):
                self.write(ln + "\n")
        elif name == "ipcmk":
            a = self.args
            if not a:
                self.errorWrite("ipcmk: bad usage\nTry 'ipcmk --help' for more information.\n")
                self.exit_code = 1
                return
            n = random.randint(0, 40)
            if "-M" in a or "--shmem" in a:
                self.write(f"Shared memory id: {n}\n")
            if "-Q" in a or "--queue" in a:
                self.write(f"Message queue id: {n}\n")
            if "-S" in a or "--semaphore" in a:
                self.write(f"Semaphore id: {n}\n")
        else:  # ipcrm
            a = self.args
            if not a:
                self.errorWrite("ipcrm: bad usage\nTry 'ipcrm --help' for more information.\n")
                self.exit_code = 1
                return
            for i, x in enumerate(a):
                if x in ("-m", "-q", "-s", "-M", "-Q", "-S") and i + 1 < len(a):
                    kind = {"m": "shmid", "q": "msqid", "s": "semid", "M": "shmkey", "Q": "msgkey", "S": "semkey"}[x[1]]
                    self.errorWrite(f"ipcrm: invalid id ({a[i + 1]})\n" if kind.endswith("id") else f"ipcrm: invalid key ({a[i + 1]})\n")
                    self.exit_code = 1


reg(Command_ipcs, "ipcs", "lsipc", "ipcmk", "ipcrm")


class Command_pinky(B):
    cmd_name = "pinky"

    def run(self):
        if self.args and self.args[0] == "--version":
            self.write("pinky (GNU coreutils) 9.1\n")
            return
        login = self.login_name()
        gecos = next((r[4].split(",")[0] for r in self.passwd_rows() if r[0] == login), login) or login
        ops = [x for x in self.args if not x.startswith("-")]
        if "-l" in self.args:
            if not ops:
                self.errorWrite("pinky: no username specified; at least one must be specified when using -l\n"
                                "Try 'pinky --help' for more information.\n")
                self.exit_code = 1
                return
            for u in ops:
                r = next((r for r in self.passwd_rows() if r[0] == u), None)
                if r:
                    self.write(f"Login name: {u:<28}In real life:  {r[4].split(',')[0]}\nDirectory: {r[5]:<29}Shell:  {r[6]}\n\n")
            return
        if ops and login not in ops:
            self.write("Login    Name                 TTY      Idle   When             Where\n")
            return
        when = time.strftime("%Y-%m-%d %H:%M", time.gmtime(self.login_start - 30))
        ip = str(getattr(self.protocol, "clientIP", ""))
        self.write("Login    Name                 TTY      Idle   When             Where\n")
        self.write(f"{login:<8} {gecos[:19]:<19}  {self.my_tty():<15} {when} {ip}\n")


reg(Command_pinky, "pinky")


class Command_mesg(B):
    cmd_name = "mesg"

    def run(self):
        a = self.args
        if a and a[0] in ("-V", "--version"):
            self.write("mesg from util-linux 2.38.1\n")
            return
        if not self.has_pty:
            self.errorWrite("mesg: ttyname failed: Inappropriate ioctl for device\n")
            self.exit_code = 2
            return
        st = self.shell.__dict__.setdefault("hh_mesg", "y")
        ops = [x for x in a if not x.startswith("-")]
        if not ops:
            self.write(f"is {st}\n")
            self.exit_code = 0 if st == "y" else 1
            return
        if ops[0] in ("y", "n"):
            self.shell.__dict__["hh_mesg"] = ops[0]
            self.exit_code = 0 if ops[0] == "y" else 1
            return
        self.errorWrite(f"mesg: invalid argument: '{ops[0]}'\nTry 'mesg --help' for more information.\n")
        self.exit_code = 2


reg(Command_mesg, "mesg")


class Command_wall(B):
    cmd_name = "wall"
    consumes_stdin = True

    def run(self):
        a = list(self.args)
        if a and a[0] in ("-V", "--version"):
            self.write("wall from util-linux 2.38.1\n")
            return
        nobanner = False
        while a and a[0].startswith("-"):
            x = a.pop(0)
            if x in ("-n", "--nobanner"):
                nobanner = True
            elif x in ("-t", "--timeout", "-g", "--group") and a:
                a.pop(0)
        if a and len(a) == 1 and self.fs.isfile(self.ap(a[0])):
            msg = self.text(self.ap(a[0]))
        elif a:
            msg = " ".join(a) + "\n"
        else:
            msg = (self.input_data or b"").decode("utf-8", "replace")
        if not msg.endswith("\n"):
            msg += "\n"
        if self.shell.__dict__.get("hh_mesg", "y") == "n" and not self.is_root:
            return
        out = "\r\n"
        if not nobanner:
            out += (f"Broadcast message from {self.username}@{self.host} ({self.my_tty()}) "
                    f"({time.strftime('%a %b %e %H:%M:%S %Y', time.gmtime())}):\r\n\r\n")
        out += msg.replace("\n", "\r\n") + "\r\n"
        try:
            self.protocol.terminal.write(out.encode())
        except Exception:
            self.write(out)


reg(Command_wall, "wall")


class Command_script(B):
    cmd_name = "script"

    def run(self):
        a = list(self.args)
        if a and a[0] in ("-V", "--version"):
            self.write("script from util-linux 2.38.1\n")
            return
        quiet = False
        cmdtext = None
        rest = []
        i = 0
        while i < len(a):
            x = a[i]
            if x in ("-c", "--command") and i + 1 < len(a):
                cmdtext = a[i + 1]
                i += 2
                continue
            if x.startswith("--command="):
                cmdtext = x.split("=", 1)[1]
            elif x in ("-q", "--quiet"):
                quiet = True
            elif re.fullmatch(r"-[aefqkE]*c", x) and i + 1 < len(a):
                quiet = quiet or "q" in x
                cmdtext = a[i + 1]
                i += 2
                continue
            elif re.fullmatch(r"-[aefqk]+", x):
                quiet = quiet or "q" in x
            elif x in ("-t", "-T", "--log-timing", "-I", "-O", "-B", "--log-in", "--log-out", "--log-io", "-m", "-o", "-E"):
                i += 2
                continue
            elif not x.startswith("-"):
                rest.append(x)
            i += 1
        log = rest[0] if rest else "typescript"
        lp = self.ap(log)
        if log != "/dev/null":
            if not self.can_create(lp) or (self.fs.exists(lp) and not self.can_write(lp)):
                self.errorWrite(f"script: cannot open {log}: Permission denied\n")
                self.exit_code = 1
                return
            rows, cols = term_size(self)
            self.put_file(lp, (f"Script started on {time.strftime('%Y-%m-%d %H:%M:%S+00:00', time.gmtime())} "
                               f"[TERM=\"{self.environ.get('TERM', 'xterm')}\" TTY=\"/dev/{self.my_tty()}\" COLUMNS=\"{cols}\" LINES=\"{rows}\"]\n").encode())
        if not quiet:
            self.write(f"Script started, output log file is '{log}'.\n")
        if cmdtext:
            return self.run_argv(["sh", "-c", cmdtext])
        if not quiet:
            self.write(f"Script done, output log file is '{log}'.\n")


reg(Command_script, "script")


class Command_locale(B):
    cmd_name = "locale"
    CATS = ["LC_CTYPE", "LC_NUMERIC", "LC_TIME", "LC_COLLATE", "LC_MONETARY", "LC_MESSAGES", "LC_PAPER", "LC_NAME",
            "LC_ADDRESS", "LC_TELEPHONE", "LC_MEASUREMENT", "LC_IDENTIFICATION"]

    def run(self):
        a = self.args
        if "-a" in a or "--all-locales" in a:
            self.write("C\nC.utf8\nPOSIX\n")
            return
        if "-m" in a or "--charmaps" in a:
            self.write("ANSI_X3.110-1983\nANSI_X3.4-1968\nARMSCII-8\nASMO_449\nBIG5\nBIG5-HKSCS\nCP1251\nCP1255\nCP1256\n"
                       "EUC-JP\nEUC-KR\nGB18030\nGBK\nISO-8859-1\nISO-8859-15\nKOI8-R\nKOI8-U\nUTF-8\n")
            return
        if "--version" in a or "-V" in a:
            self.write("locale (Debian GLIBC 2.36-9+deb12u14) 2.36\n")
            return
        ops = [x for x in a if not x.startswith("-")]
        if ops:
            for o in ops:
                if o == "charmap":
                    self.write("UTF-8\n")
                elif o in self.CATS or o == "LC_ALL":
                    self.write(f"{o}\n" if "-k" not in a else "")
                elif o == "decimal_point":
                    self.write(".\n")
                elif o == "thousands_sep":
                    self.write("\n")
                elif o == "codeset":
                    self.write("UTF-8\n")
                else:
                    self.write("\n")
            return
        env = self.environ
        lang = env.get("LANG", "")
        lc_all = env.get("LC_ALL", "")
        self.write(f"LANG={lang}\nLANGUAGE={env.get('LANGUAGE', '')}\n")
        for c in self.CATS:
            v = env.get(c)
            if v and not lc_all:
                self.write(f"{c}={v}\n")
            else:
                self.write(f"{c}=\"{lc_all or lang or 'POSIX'}\"\n")
        self.write(f"LC_ALL={lc_all}\n")


reg(Command_locale, "locale")


class Command_iconv(B):
    cmd_name = "iconv"
    consumes_stdin = True
    LIST = ("437, 500, 500V1, 850, 851, 852, 855, 856, 857, 858, 860, 861, 862, 863, 864, 865, 866, 866NAV, 869, 874, 904, "
            "1026, 1046, 1047, 8859_1, 8859_2, 8859_3, 8859_4, 8859_5, 8859_6, 8859_7, 8859_8, 8859_9, 10646-1:1993, "
            "10646-1:1993/UCS4, ANSI_X3.4-1968, ANSI_X3.4-1986, ANSI_X3.4, ANSI_X3.110-1983, ANSI_X3.110, ARABIC, "
            "ARABIC7, ARMSCII-8, ARMSCII8, ASCII, ASMO-708, ASMO_449, BALTIC, BIG-5, BIG-FIVE, BIG5-HKSCS, BIG5, "
            "BIG5HKSCS, BIGFIVE, CP037, CP1250, CP1251, CP1252, CP1253, CP1254, CP1255, CP1256, CP1257, CP1258, CP437, "
            "CP850, CP852, CP866, CP932, CP936, CP949, CP950, EUC-CN, EUC-JP, EUC-KR, EUC-TW, GB18030, GB2312, GBK, "
            "IBM037, IBM437, IBM850, ISO-8859-1, ISO-8859-2, ISO-8859-5, ISO-8859-7, ISO-8859-9, ISO-8859-15, "
            "ISO_8859-1, KOI8-R, KOI8-U, LATIN1, LATIN2, MACINTOSH, SHIFT_JIS, SJIS, UCS-2, UCS-2BE, UCS-2LE, UCS-4, "
            "UCS-4BE, UCS-4LE, UNICODE, US-ASCII, UTF-7, UTF-8, UTF-16, UTF-16BE, UTF-16LE, UTF-32, UTF-32BE, "
            "UTF-32LE, WCHAR_T, WINDOWS-1250, WINDOWS-1251, WINDOWS-1252")

    def run(self):
        a = list(self.args)
        if "-l" in a or "--list" in a:
            self.write("The following list contains all the coded character sets known.  This does\nnot necessarily mean "
                       "that all combinations of these names can be used for\nthe FROM and TO command line parameters.  "
                       "One coded character set can be\nlisted with several different names (aliases).\n\n  ")
            words = self.LIST.split(" ")
            line, out = "", []
            for w in words:
                if len(line) + len(w) + 1 > 76:
                    out.append(line)
                    line = ""
                line += ("" if not line else " ") + w
            out.append(line)
            self.write("\n  ".join(out) + "\n")
            return
        if "--version" in a or "-V" in a:
            self.write("iconv (Debian GLIBC 2.36-9+deb12u14) 2.36\n")
            return
        frm, to, files = "UTF-8", "UTF-8", []
        i = 0
        while i < len(a):
            x = a[i]
            if x in ("-f", "-t") and i + 1 < len(a):
                if x == "-f":
                    frm = a[i + 1]
                else:
                    to = a[i + 1]
                i += 2
                continue
            if x.startswith("--from-code="):
                frm = x.split("=", 1)[1]
            elif x.startswith("--to-code="):
                to = x.split("=", 1)[1]
            elif x.startswith("-f") and len(x) > 2:
                frm = x[2:]
            elif x.startswith("-t") and len(x) > 2:
                to = x[2:]
            elif not x.startswith("-") or x == "-":
                files.append(x)
            i += 1
        tcode = to.split("//")[0]
        try:
            codecs.lookup(frm)
        except LookupError:
            self.errorWrite(f"iconv: conversion from `{frm}' is not supported\nTry `iconv --help' or `iconv --usage' for more information.\n")
            self.exit_code = 1
            return
        try:
            codecs.lookup(tcode)
        except LookupError:
            self.errorWrite(f"iconv: conversion to `{tcode}' is not supported\nTry `iconv --help' or `iconv --usage' for more information.\n")
            self.exit_code = 1
            return
        for n, data in self.inputs(files):
            if data is None:
                continue
            try:
                txt = data.decode(frm)
            except UnicodeDecodeError as e:
                self.errorWrite(f"iconv: illegal input sequence at position {e.start}\n")
                self.exit_code = 1
                continue
            errors = "ignore" if "//IGNORE" in to.upper() else ("replace" if "//TRANSLIT" in to.upper() else "strict")
            try:
                self.writeBytes(txt.encode(tcode, errors))
            except UnicodeEncodeError as e:
                self.writeBytes(txt[:e.start].encode(tcode))
                self.errorWrite(f"iconv: cannot convert\n" if False else f"iconv: illegal input sequence at position {e.start}\n")
                self.exit_code = 1


reg(Command_iconv, "iconv")


class Command_tput(B):
    cmd_name = "tput"
    CAPS = {"sgr0": "\x1b(B\x1b[m", "bold": "\x1b[1m", "dim": "\x1b[2m", "smul": "\x1b[4m", "rmul": "\x1b[24m",
            "rev": "\x1b[7m", "blink": "\x1b[5m", "smso": "\x1b[7m", "rmso": "\x1b[27m", "sitm": "\x1b[3m", "ritm": "\x1b[23m",
            "clear": "\x1b[H\x1b[2J\x1b[3J", "el": "\x1b[K", "el1": "\x1b[1K", "ed": "\x1b[J", "civis": "\x1b[?25l",
            "cnorm": "\x1b[?12l\x1b[?25h", "cvvis": "\x1b[?12;25h", "smcup": "\x1b[?1049h\x1b[22;0;0t",
            "rmcup": "\x1b[?1049l\x1b[23;0;0t", "home": "\x1b[H", "sc": "\x1b7", "rc": "\x1b8", "bel": "\x07",
            "cr": "\r", "ind": "\n", "cub1": "\b", "cuf1": "\x1b[C", "cuu1": "\x1b[A", "cud1": "\n", "smkx": "\x1b[?1h\x1b=",
            "rmkx": "\x1b[?1l\x1b>", "hpa": None, "op": "\x1b[39;49m", "invis": "\x1b[8m", "flash": "\x1b[?5h$<100/>\x1b[?5l",
            "it": "8", "xenl": "", "am": ""}

    def run(self):
        a = list(self.args)
        term = self.environ.get("TERM", "")
        if a and a[0] == "-V":
            self.write("ncurses 6.4.20221231\n")
            return
        while a and a[0].startswith("-T"):
            x = a.pop(0)
            term = x[2:] if len(x) > 2 else (a.pop(0) if a else "")
        if a and a[0] in ("-x", "-S"):
            a.pop(0)
        if not a:
            self.errorWrite("Usage: tput [-V] [-S] [-T term] capname\n")
            self.exit_code = 2
            return
        if not term:
            self.errorWrite("tput: No value for $TERM and no -T specified\n")
            self.exit_code = 2
            return
        if term not in ("xterm", "xterm-256color", "xterm-color", "screen", "screen-256color", "tmux", "tmux-256color",
                        "linux", "vt100", "vt220", "ansi", "dumb", "rxvt", "rxvt-unicode", "rxvt-unicode-256color", "putty",
                        "putty-256color", "xterm-kitty", "alacritty", "st-256color", "konsole", "gnome", "gnome-256color"):
            self.errorWrite(f"tput: unknown terminal \"{term}\"\n")
            self.exit_code = 3
            return
        cap, args = a[0], a[1:]
        rows, cols = term_size(self)
        if cap in ("cols", "columns"):
            self.write(f"{self.environ.get('COLUMNS') or cols}\n")
        elif cap == "lines":
            self.write(f"{self.environ.get('LINES') or rows}\n")
        elif cap == "colors":
            self.write("256\n" if "256" in term else ("-1\n" if term == "dumb" else "8\n"))
        elif cap in ("longname",):
            self.write({"xterm": "xterm terminal emulator (X Window System)", "xterm-256color": "xterm with 256 colors"}.get(term, term))
        elif cap in ("init", "reset"):
            self.write("\x1b[!p\x1b[?3;4l\x1b[4l\x1b>" if cap == "reset" else "")
        elif cap in ("setaf", "setab", "setf", "setb"):
            n = int(args[0]) if args and args[0].isdigit() else 0
            base = 30 if cap in ("setaf", "setf") else 40
            if n < 8:
                self.write(f"\x1b[{base + n}m")
            elif n < 16:
                self.write(f"\x1b[{base + 60 + n - 8}m")
            else:
                self.write(f"\x1b[{base + 8};5;{n}m")
        elif cap == "cup":
            r = int(args[0]) if args and args[0].isdigit() else 0
            c = int(args[1]) if len(args) > 1 and args[1].isdigit() else 0
            self.write(f"\x1b[{r + 1};{c + 1}H")
        elif cap in ("cuu", "cud", "cuf", "cub", "hpa", "vpa", "ech", "dch", "il", "dl"):
            n = args[0] if args else "1"
            self.write({"cuu": f"\x1b[{n}A", "cud": f"\x1b[{n}B", "cuf": f"\x1b[{n}C", "cub": f"\x1b[{n}D",
                        "hpa": f"\x1b[{int(n) + 1}G", "vpa": f"\x1b[{int(n) + 1}d", "ech": f"\x1b[{n}X", "dch": f"\x1b[{n}P",
                        "il": f"\x1b[{n}L", "dl": f"\x1b[{n}M"}[cap])
        elif cap in ("am", "xenl", "bce", "km", "mir", "msgr", "npc"):
            self.exit_code = 0
        elif cap in ("hc", "os", "gn", "hz"):
            self.exit_code = 1
        elif cap in self.CAPS and self.CAPS[cap] is not None:
            self.write(self.CAPS[cap])
        else:
            self.errorWrite(f"tput: unknown terminfo capability '{cap}'\n")
            self.exit_code = 4


reg(Command_tput, "tput")


class Command_termmisc(B):
    """clear_console, tabs, tset/reset-lite, setterm."""

    def run(self):
        name = self.cmd_name
        if name == "clear_console":
            self.errorWrite("clear_console: Couldn't get a file descriptor referring to the console\n" if False else
                            "couldn't get a file descriptor referring to the console\n")
            self.exit_code = 1
        elif name == "tabs":
            if any(x == "-V" for x in self.args):
                self.write("ncurses 6.4.20221231\n")
                return
            rows, cols = term_size(self)
            n = 8
            for x in self.args:
                if re.fullmatch(r"-\d+", x):
                    n = int(x[1:])
            self.write("\r\x1b[3g" + "".join(" " * n + "\x1bH" for _ in range(cols // n)) + "\r")
        elif name == "setterm":
            if any(x in ("-V", "--version") for x in self.args):
                self.write("setterm from util-linux 2.38.1\n")
                return
            if not self.args:
                self.errorWrite("setterm: bad usage\nTry 'setterm --help' for more information.\n")
                self.exit_code = 1
                return
            for x in self.args:
                if x in ("--clear", "-clear"):
                    self.write("\x1b[H\x1b[2J\x1b[3J")
                elif x in ("--cursor", "-cursor"):
                    pass
                elif x in ("--reset", "-reset"):
                    self.write("\x1bc")
        elif name in ("tset", "reset"):
            if any(x == "-V" for x in self.args):
                self.write("ncurses 6.4.20221231\n")
                return
            self.write("\x1bc\x1b[!p\x1b[?3;4l\x1b[4l\x1b>")
            if "-q" in self.args:
                self.write(self.environ.get("TERM", "xterm") + "\n")


reg(Command_termmisc, "clear_console", "tabs", "setterm", "tset")


LS_COLORS = ("rs=0:di=01;34:ln=01;36:mh=00:pi=40;33:so=01;35:do=01;35:bd=40;33;01:cd=40;33;01:or=40;31;01:mi=00:"
             "su=37;41:sg=30;43:ca=00:tw=30;42:ow=34;42:st=37;44:ex=01;32:*.tar=01;31:*.tgz=01;31:*.arc=01;31:"
             "*.arj=01;31:*.taz=01;31:*.lha=01;31:*.lz4=01;31:*.lzh=01;31:*.lzma=01;31:*.tlz=01;31:*.txz=01;31:"
             "*.tzo=01;31:*.t7z=01;31:*.zip=01;31:*.z=01;31:*.dz=01;31:*.gz=01;31:*.lrz=01;31:*.lz=01;31:*.lzo=01;31:"
             "*.xz=01;31:*.zst=01;31:*.tzst=01;31:*.bz2=01;31:*.bz=01;31:*.tbz=01;31:*.tbz2=01;31:*.tz=01;31:"
             "*.deb=01;31:*.rpm=01;31:*.jar=01;31:*.war=01;31:*.ear=01;31:*.sar=01;31:*.rar=01;31:*.alz=01;31:"
             "*.ace=01;31:*.zoo=01;31:*.cpio=01;31:*.7z=01;31:*.rz=01;31:*.cab=01;31:*.wim=01;31:*.swm=01;31:"
             "*.dwm=01;31:*.esd=01;31:*.avif=01;35:*.jpg=01;35:*.jpeg=01;35:*.mjpg=01;35:*.mjpeg=01;35:*.gif=01;35:"
             "*.bmp=01;35:*.pbm=01;35:*.pgm=01;35:*.ppm=01;35:*.tga=01;35:*.xbm=01;35:*.xpm=01;35:*.tif=01;35:"
             "*.tiff=01;35:*.png=01;35:*.svg=01;35:*.svgz=01;35:*.mng=01;35:*.pcx=01;35:*.mov=01;35:*.mpg=01;35:"
             "*.mpeg=01;35:*.m2v=01;35:*.mkv=01;35:*.webm=01;35:*.webp=01;35:*.ogm=01;35:*.mp4=01;35:*.m4v=01;35:"
             "*.mp4v=01;35:*.vob=01;35:*.qt=01;35:*.nuv=01;35:*.wmv=01;35:*.asf=01;35:*.rm=01;35:*.rmvb=01;35:"
             "*.flc=01;35:*.avi=01;35:*.fli=01;35:*.flv=01;35:*.gl=01;35:*.dl=01;35:*.xcf=01;35:*.xwd=01;35:"
             "*.yuv=01;35:*.cgm=01;35:*.emf=01;35:*.ogv=01;35:*.ogx=01;35:*.aac=00;36:*.au=00;36:*.flac=00;36:"
             "*.m4a=00;36:*.mid=00;36:*.midi=00;36:*.mka=00;36:*.mp3=00;36:*.mpc=00;36:*.ogg=00;36:*.ra=00;36:"
             "*.wav=00;36:*.oga=00;36:*.opus=00;36:*.spx=00;36:*.xspf=00;36:*~=00;90:*#=00;90:*.bak=00;90:"
             "*.old=00;90:*.orig=00;90:*.part=00;90:*.rej=00;90:*.swp=00;90:*.tmp=00;90:*.dpkg-dist=00;90:"
             "*.dpkg-old=00;90:*.ucf-dist=00;90:*.ucf-new=00;90:*.ucf-old=00;90:*.rpmnew=00;90:*.rpmorig=00;90:"
             "*.rpmsave=00;90:")


class Command_dircolors(B):
    cmd_name = "dircolors"

    def run(self):
        a = self.args
        if "--version" in a:
            self.write("dircolors (GNU coreutils) 9.1\n")
            return
        if "-p" in a or "--print-database" in a:
            self.write("# Configuration file for dircolors, a utility to help you set the\n"
                       "# LS_COLORS environment variable used by GNU ls with the --color option.\n"
                       "# Copyright (C) 1996-2022 Free Software Foundation, Inc.\n"
                       "# Copying and distribution of this file, with or without modification,\n"
                       "# are permitted provided the copyright notice and this notice are preserved.\n\n"
                       "#\n# The keywords COLOR, OPTIONS, and EIGHTBIT (honored by the\n# slackware version of dircolors) are recognized but ignored.\n\n"
                       "# Global config options can be specified before TERM or COLORTERM entries\n\n"
                       "# Below are TERM or COLORTERM entries, which can be glob patterns, which\n# restrict following config to systems with matching environment variables.\n"
                       "COLORTERM ?*\nTERM Eterm\nTERM ansi\nTERM *color*\nTERM con[0-9]*x[0-9]*\nTERM cons25\nTERM console\n"
                       "TERM cygwin\nTERM *direct*\nTERM dtterm\nTERM gnome\nTERM hurd\nTERM jfbterm\nTERM konsole\nTERM kterm\n"
                       "TERM linux\nTERM linux-c\nTERM mlterm\nTERM putty\nTERM rxvt*\nTERM screen*\nTERM st\nTERM terminator\n"
                       "TERM tmux*\nTERM vt100\nTERM xterm*\n\n")
            for item in LS_COLORS.rstrip(":").split(":"):
                k, v = item.split("=")
                key = {"rs": "RESET", "di": "DIR", "ln": "LINK", "mh": "MULTIHARDLINK", "pi": "FIFO", "so": "SOCK",
                       "do": "DOOR", "bd": "BLK", "cd": "CHR", "or": "ORPHAN", "mi": "MISSING", "su": "SETUID",
                       "sg": "SETGID", "ca": "CAPABILITY", "tw": "STICKY_OTHER_WRITABLE", "ow": "OTHER_WRITABLE",
                       "st": "STICKY", "ex": "EXEC"}.get(k, k[1:] if k.startswith("*") else k)
                self.write(f"{key} {v}\n")
            return
        if "-c" in a or "--c-shell" in a or "--csh" in a:
            self.write(f"setenv LS_COLORS '{LS_COLORS}'\n")
            return
        ops = [x for x in a if not x.startswith("-")]
        if ops and not self.fs.exists(self.ap(ops[0])):
            self.errorWrite(f"dircolors: {ops[0]}: No such file or directory\n")
            self.exit_code = 1
            return
        self.write(f"LS_COLORS='{LS_COLORS}';\nexport LS_COLORS\n")


reg(Command_dircolors, "dircolors")


# =============================================================================================== python3 (3.11.2)
PY_VER = "3.11.2"
PY_BANNER = (f"Python {PY_VER} (main, Mar 13 2023, 12:18:29) [GCC 12.2.0] on linux\n"
             "Type \"help\", \"copyright\", \"credits\" or \"license\" for more information.\n")
PY_MODULES = {"os", "sys", "re", "json", "time", "socket", "subprocess", "base64", "pty", "random", "math", "hashlib",
              "platform", "getpass", "pwd", "grp", "shutil", "pathlib", "urllib", "urllib.request", "urllib.parse", "http",
              "http.client", "http.server", "string", "struct", "binascii", "codecs", "itertools", "collections",
              "datetime", "threading", "signal", "select", "fcntl", "termios", "tty", "zlib", "uuid", "ssl", "io",
              "tempfile", "glob", "stat", "errno", "ctypes", "argparse", "logging", "functools", "operator", "textwrap",
              "ipaddress", "secrets", "hmac", "csv", "gzip", "tarfile", "zipfile", "sqlite3", "crypt", "spwd", "asyncio",
              "multiprocessing", "queue", "traceback", "inspect", "types", "copy", "pprint", "decimal", "fractions",
              "statistics", "array", "mmap", "resource", "pickle", "shlex", "html", "xml", "email", "smtplib", "ftplib",
              "telnetlib", "ftplib", "this", "__future__", "builtins", "warnings", "contextlib", "dataclasses", "enum",
              "typing", "abc", "atexit", "locale", "calendar", "heapq", "bisect", "weakref", "gc", "dis", "venv", "pip",
              "ensurepip", "apt", "apt_pkg", "debconf", "six", "yaml", "dbus", "gi", "chardet", "certifi", "idna",
              "requests", "urllib3", "distro", "netifaces", "jinja2", "markupsafe", "pkg_resources", "setuptools"}
PY_NOT_INSTALLED = {"requests", "urllib3", "yaml", "dbus", "gi", "chardet", "certifi", "idna", "netifaces", "jinja2",
                    "markupsafe", "pip", "six", "distro", "setuptools", "pkg_resources", "paramiko", "scapy", "numpy",
                    "pandas", "flask", "django", "impacket", "pwn", "pwntools", "Crypto", "cryptography", "nmap",
                    "selenium", "bs4", "psutil", "colorama", "boto3", "docker"}


class PyErr(Exception):
    def __init__(self, kind, msg, delay=0.0):
        super().__init__(msg)
        self.kind, self.msg, self.delay = kind, msg, delay


class PyExec(Exception):
    """A statement replaced the process (pty.spawn, os.execv, os.system as the last act)."""

    def __init__(self, argv):
        super().__init__()
        self.argv = argv


class PyExit(Exception):
    def __init__(self, code):
        super().__init__()
        self.code = code


class FakeMod:
    def __init__(self, name):
        self.__name = name

    def __repr__(self):
        return f"<module '{self.__name}' (built-in)>" if self.__name in ("sys", "builtins") else \
            f"<module '{self.__name}' from '/usr/lib/python3.11/{self.__name.replace('.', '/')}.py'>"


class FakeSock:
    def __repr__(self):
        return "<socket.socket fd=3, family=2, type=1, proto=0, laddr=('0.0.0.0', 0)>"


class PyInterp:
    MAX_STEPS = 20000

    def __init__(self, cmd, filename="<string>"):
        self.cmd = cmd
        self.vars = {"__name__": "__main__"}
        self.out = []
        self.filename = filename
        self.steps = 0
        self.line = 1

    # --- statements
    def run(self, src: str):
        tree = ast.parse(src, self.filename)
        self.block(tree.body)

    def block(self, body):
        for st in body:
            self.stmt(st)

    def tick(self):
        self.steps += 1
        if self.steps > self.MAX_STEPS:
            raise PyErr("KeyboardInterrupt", "")

    def stmt(self, st):
        self.tick()
        self.line = getattr(st, "lineno", self.line)
        if isinstance(st, ast.Expr):
            self.ev(st.value)
        elif isinstance(st, (ast.Import, ast.ImportFrom)):
            names = [st.module] if isinstance(st, ast.ImportFrom) else [a.name for a in st.names]
            for n in names:
                top = (n or "").split(".")[0]
                if (n not in PY_MODULES and top not in PY_MODULES) or top in PY_NOT_INSTALLED:
                    raise PyErr("ModuleNotFoundError", f"No module named '{n}'")
            if isinstance(st, ast.Import):
                for a in st.names:
                    nm = a.asname or a.name.split(".")[0]
                    self.vars[nm] = FakeMod(a.name if a.asname else a.name.split(".")[0])
            else:
                for a in st.names:
                    if a.name == "*":
                        continue
                    self.vars[a.asname or a.name] = ("attr", st.module, a.name)
        elif isinstance(st, ast.Assign):
            v = self.ev(st.value)
            for t in st.targets:
                self.assign(t, v)
        elif isinstance(st, ast.AugAssign):
            cur = self.ev(st.target if not isinstance(st.target, ast.Name) else ast.Name(st.target.id, ast.Load()))
            self.assign(st.target, self.binop(st.op, cur, self.ev(st.value)))
        elif isinstance(st, ast.AnnAssign):
            if st.value is not None:
                self.assign(st.target, self.ev(st.value))
        elif isinstance(st, ast.If):
            self.block(st.body if self.ev(st.test) else st.orelse)
        elif isinstance(st, ast.For):
            it = self.ev(st.iter)
            try:
                seq = list(it)[:5000]
            except TypeError:
                raise PyErr("TypeError", f"'{type(it).__name__}' object is not iterable")
            for x in seq:
                self.assign(st.target, x)
                try:
                    self.block(st.body)
                except _Break:
                    break
                except _Continue:
                    continue
            else:
                self.block(st.orelse)
        elif isinstance(st, ast.While):
            while self.ev(st.test):
                self.tick()
                try:
                    self.block(st.body)
                except _Break:
                    break
                except _Continue:
                    continue
        elif isinstance(st, ast.Break):
            raise _Break()
        elif isinstance(st, ast.Continue):
            raise _Continue()
        elif isinstance(st, ast.Pass):
            pass
        elif isinstance(st, ast.Try):
            try:
                self.block(st.body)
            except PyErr as e:
                if not st.handlers:
                    raise
                h = st.handlers[0]
                if h.name:
                    self.vars[h.name] = e.msg
                self.block(h.body)
            else:
                self.block(st.orelse)
            finally:
                self.block(st.finalbody)
        elif isinstance(st, ast.With):
            for item in st.items:
                v = self.ev(item.context_expr)
                if item.optional_vars is not None:
                    self.assign(item.optional_vars, v)
            self.block(st.body)
        elif isinstance(st, (ast.FunctionDef, ast.ClassDef, ast.AsyncFunctionDef)):
            self.vars[st.name] = ("def", st)
        elif isinstance(st, ast.Return):
            raise _Return(self.ev(st.value) if st.value else None)
        elif isinstance(st, ast.Delete):
            for t in st.targets:
                if isinstance(t, ast.Name):
                    self.vars.pop(t.id, None)
        elif isinstance(st, ast.Raise):
            if st.exc is None:
                raise PyErr("RuntimeError", "No active exception to reraise")
            e = st.exc
            name = e.func.id if isinstance(e, ast.Call) and isinstance(e.func, ast.Name) else \
                (e.id if isinstance(e, ast.Name) else "Exception")
            msg = str(self.ev(e.args[0])) if isinstance(e, ast.Call) and e.args else ""
            raise PyErr(name, msg)
        elif isinstance(st, ast.Global) or isinstance(st, ast.Nonlocal):
            pass
        else:
            pass  # unsupported statements are skipped

    def assign(self, t, v):
        if isinstance(t, ast.Name):
            self.vars[t.id] = v
        elif isinstance(t, (ast.Tuple, ast.List)):
            vals = list(v)
            if len(vals) != len(t.elts):
                raise PyErr("ValueError", f"too many values to unpack (expected {len(t.elts)})" if len(vals) > len(t.elts)
                            else f"not enough values to unpack (expected {len(t.elts)}, got {len(vals)})")
            for a, b in zip(t.elts, vals):
                self.assign(a, b)
        elif isinstance(t, ast.Subscript):
            obj = self.ev(t.value)
            try:
                obj[self.ev(t.slice)] = v
            except Exception as e:
                raise PyErr(type(e).__name__, str(e))

    # --- expressions
    def binop(self, op, a, b):
        try:
            if isinstance(op, ast.Pow) and isinstance(b, int) and isinstance(a, int) and abs(b) > 4096 and abs(a) > 1:
                raise PyErr("KeyboardInterrupt", "")
            if isinstance(op, ast.Mult) and ((isinstance(a, (str, list, bytes)) and isinstance(b, int) and b > 100000) or
                                             (isinstance(b, (str, list, bytes)) and isinstance(a, int) and a > 100000)):
                raise PyErr("MemoryError", "")
            if isinstance(op, ast.LShift) and isinstance(b, int) and b > 8192:
                raise PyErr("KeyboardInterrupt", "")
            return {ast.Add: lambda: a + b, ast.Sub: lambda: a - b, ast.Mult: lambda: a * b, ast.Div: lambda: a / b,
                    ast.FloorDiv: lambda: a // b, ast.Mod: lambda: a % b, ast.Pow: lambda: a ** b,
                    ast.LShift: lambda: a << b, ast.RShift: lambda: a >> b, ast.BitOr: lambda: a | b,
                    ast.BitAnd: lambda: a & b, ast.BitXor: lambda: a ^ b}[type(op)]()
        except PyErr:
            raise
        except ZeroDivisionError as e:
            raise PyErr("ZeroDivisionError", str(e))
        except Exception as e:
            raise PyErr(type(e).__name__, str(e))

    def ev(self, n):
        self.tick()
        if isinstance(n, ast.Constant):
            return n.value
        if isinstance(n, ast.Name):
            if n.id in self.vars:
                return self.vars[n.id]
            if n.id in SAFE_BUILTINS:
                return ("builtin", n.id)
            if n.id in ("True", "False", "None"):
                return {"True": True, "False": False, "None": None}[n.id]
            raise PyErr("NameError", f"name '{n.id}' is not defined")
        if isinstance(n, ast.BinOp):
            return self.binop(n.op, self.ev(n.left), self.ev(n.right))
        if isinstance(n, ast.UnaryOp):
            v = self.ev(n.operand)
            try:
                return {ast.USub: lambda: -v, ast.UAdd: lambda: +v, ast.Not: lambda: not v, ast.Invert: lambda: ~v}[type(n.op)]()
            except Exception as e:
                raise PyErr("TypeError", str(e))
        if isinstance(n, ast.BoolOp):
            if isinstance(n.op, ast.And):
                v = True
                for x in n.values:
                    v = self.ev(x)
                    if not v:
                        return v
                return v
            v = False
            for x in n.values:
                v = self.ev(x)
                if v:
                    return v
            return v
        if isinstance(n, ast.Compare):
            left = self.ev(n.left)
            for op, c in zip(n.ops, n.comparators):
                right = self.ev(c)
                try:
                    ok = {ast.Eq: lambda: left == right, ast.NotEq: lambda: left != right, ast.Lt: lambda: left < right,
                          ast.LtE: lambda: left <= right, ast.Gt: lambda: left > right, ast.GtE: lambda: left >= right,
                          ast.In: lambda: left in right, ast.NotIn: lambda: left not in right,
                          ast.Is: lambda: left is right, ast.IsNot: lambda: left is not right}[type(op)]()
                except Exception as e:
                    raise PyErr("TypeError", str(e))
                if not ok:
                    return False
                left = right
            return True
        if isinstance(n, ast.IfExp):
            return self.ev(n.body) if self.ev(n.test) else self.ev(n.orelse)
        if isinstance(n, ast.List):
            return [self.ev(x) for x in n.elts]
        if isinstance(n, ast.Tuple):
            return tuple(self.ev(x) for x in n.elts)
        if isinstance(n, ast.Set):
            return {self.ev(x) for x in n.elts}
        if isinstance(n, ast.Dict):
            return {self.ev(k): self.ev(v) for k, v in zip(n.keys, n.values) if k is not None}
        if isinstance(n, ast.JoinedStr):
            s = ""
            for v in n.values:
                if isinstance(v, ast.Constant):
                    s += str(v.value)
                else:
                    x = self.ev(v.value)
                    if v.conversion == ord("r"):
                        x = repr(x)
                    spec = self.ev(v.format_spec) if v.format_spec else ""
                    try:
                        s += format(x, spec)
                    except Exception as e:
                        raise PyErr("ValueError", str(e))
            return s
        if isinstance(n, ast.Subscript):
            obj = self.ev(n.value)
            try:
                return obj[self.ev(n.slice)]
            except KeyError as e:
                raise PyErr("KeyError", repr(e.args[0]) if e.args else "")
            except Exception as e:
                raise PyErr(type(e).__name__, str(e))
        if isinstance(n, ast.Slice):
            return slice(self.ev(n.lower) if n.lower else None, self.ev(n.upper) if n.upper else None,
                         self.ev(n.step) if n.step else None)
        if isinstance(n, (ast.ListComp, ast.GeneratorExp, ast.SetComp)):
            res = []
            self._comp(n.generators, 0, lambda: res.append(self.ev(n.elt)))
            return set(res) if isinstance(n, ast.SetComp) else res
        if isinstance(n, ast.DictComp):
            res = {}
            self._comp(n.generators, 0, lambda: res.__setitem__(self.ev(n.key), self.ev(n.value)))
            return res
        if isinstance(n, ast.Attribute):
            base = self.ev(n.value)
            if isinstance(base, FakeMod):
                return ("attr", base._FakeMod__name, n.attr)
            if isinstance(base, FakeSock):
                return ("sock", base, n.attr)
            if isinstance(base, tuple) and base and base[0] == "attr":
                return ("attr", f"{base[1]}.{base[2]}", n.attr)
            if isinstance(base, (str, bytes, list, dict, int, float, tuple, set)) and not n.attr.startswith("_"):
                if hasattr(base, n.attr):
                    return ("meth", base, n.attr)
            raise PyErr("AttributeError", f"'{type(base).__name__}' object has no attribute '{n.attr}'")
        if isinstance(n, ast.Call):
            f = self.ev(n.func)
            args = []
            for a in n.args:
                if isinstance(a, ast.Starred):
                    args += list(self.ev(a.value))
                else:
                    args.append(self.ev(a))
            kw = {k.arg: self.ev(k.value) for k in n.keywords if k.arg}
            return self.call(f, args, kw)
        if isinstance(n, ast.Lambda):
            return ("lambda", n)
        if isinstance(n, ast.NamedExpr):
            v = self.ev(n.value)
            self.assign(n.target, v)
            return v
        raise PyErr("SystemError", "")

    def _comp(self, gens, i, emit):
        if i == len(gens):
            emit()
            return
        g = gens[i]
        for x in list(self.ev(g.iter))[:5000]:
            self.assign(g.target, x)
            if all(self.ev(c) for c in g.ifs):
                self._comp(gens, i + 1, emit)

    def call(self, f, args, kw):
        if isinstance(f, tuple) and f:
            kind = f[0]
            if kind == "builtin":
                return self.builtin(f[1], args, kw)
            if kind == "meth":
                obj, name = f[1], f[2]
                if name in ("format",) and isinstance(obj, str):
                    try:
                        return obj.format(*args, **kw)
                    except Exception as e:
                        raise PyErr(type(e).__name__, str(e))
                try:
                    r = getattr(obj, name)(*args, **kw)
                    if isinstance(r, (str, bytes)) and len(r) > 1_000_000:
                        raise PyErr("MemoryError", "")
                    return r
                except PyErr:
                    raise
                except Exception as e:
                    raise PyErr(type(e).__name__, str(e))
            if kind == "attr":
                return self.modcall(f"{f[1]}.{f[2]}", args, kw)
            if kind == "sock":
                return self.sockcall(f[2], args)
            if kind == "def":
                node = f[1]
                if isinstance(node, ast.ClassDef):
                    return FakeMod(node.name)
                saved = dict(self.vars)
                for p, v in zip(node.args.args, args):
                    self.vars[p.arg] = v
                defaults = node.args.defaults
                for p, d in zip(node.args.args[len(node.args.args) - len(defaults):], defaults):
                    if p.arg not in self.vars or p.arg not in [x.arg for x in node.args.args[:len(args)]]:
                        self.vars.setdefault(p.arg, self.ev(d))
                self.vars.update(kw)
                try:
                    self.block(node.body)
                    r = None
                except _Return as rv:
                    r = rv.value
                finally:
                    keep = {k: v for k, v in self.vars.items() if k in saved}
                    self.vars = {**saved, **keep}
                return r
            if kind == "lambda":
                node = f[1]
                saved = dict(self.vars)
                for p, v in zip(node.args.args, args):
                    self.vars[p.arg] = v
                try:
                    return self.ev(node.body)
                finally:
                    self.vars = saved
        raise PyErr("TypeError", f"'{type(f).__name__}' object is not callable")

    def builtin(self, name, args, kw):
        if name == "print":
            sep = kw.get("sep", " ")
            end = kw.get("end", "\n")
            if kw.get("file") is not None and isinstance(kw.get("file"), tuple) and kw["file"][2:] == ("stderr",):
                self.out.append(("err", (sep or "").join(self.pstr(a) for a in args) + (end if end is not None else "\n")))
                return None
            self.out.append(("out", (sep if sep is not None else " ").join(self.pstr(a) for a in args) +
                             (end if end is not None else "\n")))
            return None
        if name == "exit" or name == "quit":
            raise PyExit(args[0] if args else 0)
        if name == "input":
            if args:
                self.out.append(("out", str(args[0])))
            raise PyErr("EOFError", "EOF when reading a line")
        if name == "open":
            path = str(args[0]) if args else ""
            mode = str(args[1]) if len(args) > 1 else kw.get("mode", "r")
            p = self.cmd.ap(path)
            if "w" in mode or "a" in mode:
                if not self.cmd.can_create(p):
                    raise PyErr("PermissionError", f"[Errno 13] Permission denied: '{path}'")
                return FakeMod("file")
            if not self.cmd.fs.exists(p):
                raise PyErr("FileNotFoundError", f"[Errno 2] No such file or directory: '{path}'")
            data = self.cmd.read(p)
            if data is None:
                raise PyErr("PermissionError", f"[Errno 13] Permission denied: '{path}'")
            return _PyFile(data.decode("utf-8", "replace"))
        if name == "__import__":
            return FakeMod(str(args[0]))
        fn = SAFE_BUILTINS[name]
        try:
            r = fn(*args, **kw)
            if isinstance(r, (range,)) and len(r) > 1_000_000:
                return range(r.start, r.start + 5001)
            return r
        except PyErr:
            raise
        except Exception as e:
            raise PyErr(type(e).__name__, str(e))

    def pstr(self, a):
        if isinstance(a, _PyFile):
            return "<_io.TextIOWrapper name='file' mode='r' encoding='UTF-8'>"
        if isinstance(a, tuple) and a and a[0] in ("builtin",):
            return f"<built-in function {a[1]}>"
        if isinstance(a, tuple) and a and a[0] == "attr":
            return f"<built-in function {a[2]}>"
        if isinstance(a, tuple) and a and a[0] == "def":
            return f"<function {a[1].name} at 0x7f{random.randint(0x1000000, 0xfffffff):x}0>"
        return str(a)

    def modcall(self, name, args, kw):
        cmd = self.cmd
        if name in ("pty.spawn", "os.execv", "os.execl", "os.execvp", "os.execlp", "os.execve"):
            argv = args[0] if name == "pty.spawn" else (args[1] if len(args) > 1 and isinstance(args[1], (list, tuple)) else args[1:])
            argv = [argv] if isinstance(argv, str) else list(argv or [])
            raise PyExec([str(x) for x in argv] or ["sh"])
        if name in ("os.system", "subprocess.call", "subprocess.run", "subprocess.Popen", "subprocess.check_output",
                    "subprocess.getoutput", "os.popen", "subprocess.check_call", "subprocess.getstatusoutput"):
            c = args[0] if args else ""
            argv = ["sh", "-c", c] if isinstance(c, str) else [str(x) for x in c]
            raise PyExec(argv)
        if name == "sys.exit":
            raise PyExit(args[0] if args else 0)
        if name == "os.getcwd":
            return cmd.cwd
        if name in ("os.getuid", "os.geteuid"):
            return cmd.uid
        if name in ("os.getgid", "os.getegid"):
            return cmd.user.get("gid", cmd.uid)
        if name == "os.getpid":
            return cmd.pid
        if name == "os.getlogin":
            return cmd.login_name()
        if name in ("getpass.getuser",):
            return cmd.username
        if name == "os.uname":
            return ("Linux", cmd.host, KVER, KBUILD, "x86_64")
        if name in ("socket.gethostname", "platform.node"):
            return cmd.host
        if name == "platform.system":
            return "Linux"
        if name == "platform.release":
            return KVER
        if name == "platform.machine":
            return "x86_64"
        if name == "platform.python_version":
            return PY_VER
        if name == "os.listdir":
            p = cmd.ap(str(args[0]) if args else ".")
            if not cmd.fs.isdir(p):
                raise PyErr("FileNotFoundError", f"[Errno 2] No such file or directory: '{args[0] if args else '.'}'")
            try:
                return [x[0] for x in cmd.fs.get_path(p)]
            except Exception:
                raise PyErr("PermissionError", f"[Errno 13] Permission denied: '{args[0] if args else '.'}'")
        if name in ("os.environ.get", "os.getenv"):
            return cmd.environ.get(str(args[0]), args[1] if len(args) > 1 else None) if args else None
        if name in ("os.path.exists", "os.path.isfile", "os.path.isdir"):
            p = cmd.ap(str(args[0]))
            return {"os.path.exists": cmd.fs.exists, "os.path.isfile": cmd.fs.isfile, "os.path.isdir": cmd.fs.isdir}[name](p)
        if name in ("base64.b64encode", "base64.b64decode", "base64.b32encode", "base64.b16encode", "binascii.hexlify",
                    "binascii.unhexlify", "zlib.compress", "zlib.decompress", "base64.urlsafe_b64decode", "base64.urlsafe_b64encode"):
            mod, fn = name.split(".")
            try:
                a0 = args[0].encode() if isinstance(args[0], str) and not name.endswith("decode") else args[0]
                return getattr({"base64": base64, "binascii": binascii, "zlib": zlib}[mod], fn)(a0)
            except Exception as e:
                raise PyErr("binascii.Error" if mod != "zlib" else "zlib.error", str(e))
        if name.startswith("hashlib."):
            algo = name.split(".")[1]
            try:
                h = hashlib.new(algo, args[0] if args else b"")
            except Exception:
                raise PyErr("AttributeError", f"module 'hashlib' has no attribute '{algo}'")
            return _PyHash(h)
        if name == "socket.socket":
            return FakeSock()
        if name in ("socket.create_connection",):
            raise PyErr("TimeoutError", "[Errno 110] Connection timed out", delay=SYN_TIMEOUT)
        if name in ("urllib.request.urlopen", "requests.get"):
            raise PyErr("urllib.error.URLError", "<urlopen error [Errno 110] Connection timed out>", delay=SYN_TIMEOUT)
        if name == "time.sleep":
            return None
        if name == "time.time":
            return time.time()
        if name in ("random.randint",):
            return random.randint(*args)
        if name in ("random.choice",):
            return random.choice(args[0])
        if name in ("random.random",):
            return random.random()
        if name in ("json.dumps",):
            import json
            try:
                return json.dumps(*args, **{k: v for k, v in kw.items() if k in ("indent", "sort_keys", "separators")})
            except Exception as e:
                raise PyErr("TypeError", str(e))
        if name in ("json.loads",):
            import json
            try:
                return json.loads(args[0])
            except Exception as e:
                raise PyErr("json.decoder.JSONDecodeError", str(e))
        if name.startswith("math."):
            fn = getattr(math, name.split(".")[1], None)
            if fn is None:
                raise PyErr("AttributeError", f"module 'math' has no attribute '{name.split('.')[1]}'")
            try:
                return fn(*args) if callable(fn) else fn
            except Exception as e:
                raise PyErr(type(e).__name__, str(e))
        if name.startswith("sys.stdout.write"):
            self.out.append(("out", str(args[0]) if args else ""))
            return len(str(args[0])) if args else 0
        if name.startswith("sys.stderr.write"):
            self.out.append(("err", str(args[0]) if args else ""))
            return 0
        if name in ("os.chdir",):
            return None
        if name in ("os.setuid", "os.setgid", "os.seteuid", "os.setresuid", "os.setreuid", "os.chroot"):
            if not cmd.is_root:
                raise PyErr("PermissionError", "[Errno 1] Operation not permitted")
            return None
        if name in ("os.dup2", "os.fork", "os.setsid", "os.umask", "os.close", "socket.setdefaulttimeout", "signal.signal",
                    "os.remove", "os.unlink", "os.mkdir", "os.makedirs", "os.chmod", "os.kill", "atexit.register"):
            return 0 if name == "os.fork" else None
        return None

    def sockcall(self, meth, args):
        if meth in ("connect", "connect_ex"):
            addr = args[0] if args else ("", 0)
            host = str(addr[0]) if isinstance(addr, (tuple, list)) and addr else ""
            port = addr[1] if isinstance(addr, (tuple, list)) and len(addr) > 1 else 0
            if host in ("127.0.0.1", "localhost", "0.0.0.0", "::1") and port in (22,):
                return 0
            if host in ("127.0.0.1", "localhost", "0.0.0.0", "::1"):
                raise PyErr("ConnectionRefusedError", "[Errno 111] Connection refused")
            if port in (80, 443) and not host.startswith(("10.", "192.168.", "172.16.")):
                return 0
            if meth == "connect_ex":
                return 110
            raise PyErr("TimeoutError", "[Errno 110] Connection timed out", delay=SYN_TIMEOUT)
        if meth in ("bind",):
            port = args[0][1] if args and isinstance(args[0], (tuple, list)) and len(args[0]) > 1 else 0
            if isinstance(port, int) and 0 < port < 1024 and not self.cmd.is_root:
                raise PyErr("PermissionError", "[Errno 13] Permission denied")
            return None
        if meth in ("accept", "recv", "recvfrom"):
            raise PyErr("KeyboardInterrupt", "")
        if meth in ("fileno",):
            return 3
        return None


class _Break(Exception):
    pass


class _Continue(Exception):
    pass


class _Return(Exception):
    def __init__(self, value):
        super().__init__()
        self.value = value


class _PyFile:
    def __init__(self, text):
        self.text = text

    def read(self, *a):
        return self.text

    def readlines(self):
        return self.text.splitlines(True)

    def readline(self):
        return self.text.splitlines(True)[0] if self.text else ""

    def close(self):
        return None

    def write(self, s):
        return len(s)

    def __iter__(self):
        return iter(self.text.splitlines(True))


class _PyHash:
    def __init__(self, h):
        self.h = h

    def hexdigest(self):
        return self.h.hexdigest()

    def digest(self):
        return self.h.digest()

    def update(self, d):
        self.h.update(d)


SAFE_BUILTINS = {
    "print": None, "exit": None, "quit": None, "input": None, "open": None, "__import__": None,
    "len": len, "str": str, "int": int, "float": float, "bool": bool, "range": range, "sum": sum, "min": min, "max": max,
    "abs": abs, "round": round, "sorted": sorted, "list": list, "tuple": tuple, "dict": dict, "set": set, "hex": hex,
    "oct": oct, "bin": bin, "chr": chr, "ord": ord, "repr": repr, "enumerate": lambda *a: list(enumerate(*a)),
    "zip": lambda *a: list(zip(*a)), "reversed": lambda a: list(reversed(a)), "any": any, "all": all, "pow": pow,
    "divmod": divmod, "bytes": bytes, "bytearray": bytearray, "format": format, "type": lambda x: f"<class '{type(x).__name__}'>",
    "isinstance": lambda a, b: False, "map": lambda f, *a: list(map(f, *a)) if callable(f) else [],
    "filter": lambda f, a: [x for x in a if x] if f is None else list(a), "id": lambda x: 140000000000000 + random.randint(0, 99999) * 16,
    "hash": hash, "callable": callable, "ascii": ascii, "help": lambda *a: None, "dir": lambda *a: [], "vars": lambda *a: {},
    "globals": lambda: {}, "locals": lambda: {}, "iter": iter, "next": next, "slice": slice, "frozenset": frozenset,
    "complex": complex, "object": object, "Exception": Exception, "ValueError": ValueError, "KeyError": KeyError,
}


class Command_python3(B):
    """python3 / python3.11 (Debian 12). Simple scripts are evaluated by a tiny safe interpreter."""

    def run(self):
        a = list(self.args)
        name = self.cmd_name
        code = None
        module = None
        script = None
        inter = False
        rest = []
        while a:
            x = a.pop(0)
            if x in ("-V", "--version"):
                self.write(f"Python {PY_VER}\n")
                return
            if x == "-VV":
                self.write(f"Python {PY_VER} (main, Mar 13 2023, 12:18:29) [GCC 12.2.0]\n")
                return
            if x in ("-h", "--help", "-?"):
                self.write(f"usage: /usr/bin/{name} [option] ... [-c cmd | -m mod | file | -] [arg] ...\n"
                           "Options (and corresponding environment variables):\n-b     : issue warnings about str(bytes_instance), "
                           "str(bytearray_instance)\n         and comparing bytes/bytearray with str. (-bb: issue errors)\n"
                           "-B     : don't write .pyc files on import; also PYTHONDONTWRITEBYTECODE=x\n"
                           "-c cmd : program passed in as string (terminates option list)\n"
                           "-i     : inspect interactively after running script; forces a prompt even\n"
                           "         if stdin does not appear to be a terminal; also PYTHONINSPECT=x\n"
                           "-m mod : run library module as a script (terminates option list)\n"
                           "-V     : print the Python version number and exit (also --version)\n"
                           "         when given twice, print more information about the build\n"
                           "file   : program read from script file\n-      : program read from stdin (default; interactive mode if a tty)\n"
                           "arg ...: arguments passed to program in sys.argv[1:]\n")
                return
            if x == "-c" or (x.startswith("-c") and len(x) > 2):
                code = x[2:] if len(x) > 2 else (a.pop(0) if a else None)
                if code is None:
                    self.errorWrite(f"Argument expected for the -c option\nusage: /usr/bin/{name} [option] ... [-c cmd | -m mod | file | -] [arg] ...\n"
                                    f"Try `python -h' for more information.\n")
                    self.exit_code = 2
                    return
                rest = a
                break
            if x == "-m" or (x.startswith("-m") and len(x) > 2):
                module = x[2:] if len(x) > 2 else (a.pop(0) if a else None)
                if module is None:
                    self.errorWrite(f"Argument expected for the -m option\nusage: /usr/bin/{name} [option] ... [-c cmd | -m mod | file | -] [arg] ...\n"
                                    f"Try `python -h' for more information.\n")
                    self.exit_code = 2
                    return
                rest = a
                break
            if x == "-i":
                inter = True
                continue
            if x in ("-W", "-X", "-Q") and a:
                a.pop(0)
                continue
            if x.startswith("-") and x != "-" and len(x) > 1 and not x.startswith("--"):
                bad = [ch for ch in x[1:] if ch not in "bBdEhiIOPqRsStuvVx3"]
                if bad:
                    self.errorWrite(f"Unknown option: -{bad[0]}\nusage: /usr/bin/{name} [option] ... [-c cmd | -m mod | file | -] [arg] ...\n"
                                    "Try `python -h' for more information.\n")
                    self.exit_code = 2
                    return
                continue
            if x.startswith("--"):
                self.errorWrite(f"unknown option {x}\nusage: /usr/bin/{name} [option] ... [-c cmd | -m mod | file | -] [arg] ...\n"
                                "Try `python -h' for more information.\n")
                self.exit_code = 2
                return
            script = x
            rest = a
            break
        if module:
            return self.run_module(module, rest)
        if code is not None:
            return self.exec_src(code, "<string>")
        if script and script != "-":
            p = self.ap(script)
            if not self.fs.exists(p) or self.fs.isdir(p):
                if self.fs.isdir(p):
                    self.errorWrite(f"/usr/bin/{name}: can't find '__main__' module in '{script}'\n")
                    self.exit_code = 1
                    return
                self.errorWrite(f"/usr/bin/{name}: can't open file '{p}': [Errno 2] No such file or directory\n")
                self.exit_code = 2
                return
            data = self.read(p)
            if data is None:
                self.errorWrite(f"/usr/bin/{name}: can't open file '{p}': [Errno 13] Permission denied\n")
                self.exit_code = 2
                return
            return self.exec_src(data.decode("utf-8", "replace"), script)
        if self.input_data is not None:
            return self.exec_src(self.input_data.decode("utf-8", "replace"), "<stdin>")
        if not self.has_pty and not inter:
            return
        # interactive REPL
        self.interp = PyInterp(self, "<stdin>")
        self.buf = []
        self.write(PY_BANNER + ">>> ")
        return True

    def run_module(self, mod, rest):
        if mod == "http.server" or mod == "SimpleHTTPServer":
            if mod == "SimpleHTTPServer":
                self.errorWrite(f"/usr/bin/{self.cmd_name}: No module named SimpleHTTPServer\n")
                self.exit_code = 1
                return
            port = next((x for x in rest if x.isdigit()), "8000")
            if int(port) < 1024 and not self.is_root:
                self.errorWrite("Traceback (most recent call last):\n  File \"<frozen runpy>\", line 198, in _run_module_as_main\n"
                                "  File \"<frozen runpy>\", line 88, in _run_code\n"
                                "  File \"/usr/lib/python3.11/http/server.py\", line 1307, in <module>\n    test(\n"
                                "  File \"/usr/lib/python3.11/socketserver.py\", line 456, in server_bind\n"
                                "    self.socket.bind(self.server_address)\nPermissionError: [Errno 13] Permission denied\n")
                self.exit_code = 1
                return
            self.write(f"Serving HTTP on 0.0.0.0 port {port} (http://0.0.0.0:{port}/) ...\n")
            self.serving = True
            return True
        if mod == "json.tool":
            import json
            got = self.inputs(rest[:1])
            if not got or got[0][1] is None:
                return
            try:
                obj = json.loads(got[0][1].decode("utf-8", "replace"))
            except Exception as e:
                self.errorWrite(f"{e}\n")
                self.exit_code = 1
                return
            self.write(json.dumps(obj, indent=4) + "\n")
            return
        if mod == "pip":
            self.errorWrite(f"/usr/bin/{self.cmd_name}: No module named pip\n")
            self.exit_code = 1
            return
        if mod == "venv":
            self.errorWrite("The virtual environment was not created successfully because ensurepip is not\navailable.  On Debian/Ubuntu "
                            "systems, you need to install the python3-venv\npackage using the following command.\n\n"
                            "    apt install python3.11-venv\n\nYou may need to use sudo with that command.  After installing the python3-venv\n"
                            "package, recreate your virtual environment.\n\n")
            self.exit_code = 1
            return
        if mod == "pty":
            return self.run_argv(["sh"])
        top = mod.split(".")[0]
        if top in PY_NOT_INSTALLED or top not in PY_MODULES:
            self.errorWrite(f"/usr/bin/{self.cmd_name}: No module named {mod}\n")
            self.exit_code = 1
            return
        if mod in ("this",):
            self.write("The Zen of Python, by Tim Peters\n\nBeautiful is better than ugly.\nExplicit is better than implicit.\n"
                       "Simple is better than complex.\n")
            return
        self.errorWrite(f"/usr/bin/{self.cmd_name}: No module named {mod}.__main__; '{mod}' is a package and cannot be directly executed\n"
                        if mod in ("os", "json", "http", "urllib", "xml", "email") else "")

    def exec_src(self, src, filename, interp=None):
        it = interp or PyInterp(self, filename)
        try:
            it.run(src)
        except SyntaxError as e:
            self.flush(it)
            line = (e.text or "").rstrip("\n")
            off = max((e.offset or 1), 1)
            strip = len(line) - len(line.lstrip())
            self.errorWrite(f"  File \"{filename}\", line {e.lineno}\n    {line.strip()}\n    {' ' * max(off - 1 - strip, 0)}^\n"
                            f"{type(e).__name__}: {e.msg}\n")
            self.exit_code = 1
            return
        except PyExit as e:
            self.flush(it)
            c = e.code
            if isinstance(c, int):
                self.exit_code = c & 0xFF
            elif c is None:
                self.exit_code = 0
            else:
                self.errorWrite(f"{c}\n")
                self.exit_code = 1
            return
        except PyExec as e:
            self.flush(it)
            return self.run_argv(e.argv, who=self.cmd_name)
        except PyErr as e:
            self.flush(it)
            if e.kind == "KeyboardInterrupt":
                self.pending = (filename, it.line, e)
                self.hang = True
                return True
            if e.delay:
                self.pending = (filename, it.line, e)
                self.callLater(min(e.delay, 135), self._late_err)
                return True
            self.tb(filename, it.line, e)
            return
        except (RecursionError, MemoryError):
            self.flush(it)
            self.errorWrite("Traceback (most recent call last):\n  File \"%s\", line %d, in <module>\nMemoryError\n" % (filename, it.line))
            self.exit_code = 1
            return
        except (_Break, _Continue, _Return):
            self.flush(it)
            self.errorWrite(f"  File \"{filename}\", line {it.line}\nSyntaxError: 'break' outside loop\n")
            self.exit_code = 1
            return
        self.flush(it)

    def flush(self, it):
        for kind, s in it.out:
            if kind == "out":
                self.write(s)
            else:
                self.errorWrite(s)
        it.out = []

    def tb(self, filename, line, e):
        src_line = ""
        self.errorWrite("Traceback (most recent call last):\n"
                        f"  File \"{filename}\", line {line}, in <module>\n" + src_line +
                        (f"{e.kind}: {e.msg}\n" if e.msg else f"{e.kind}\n"))
        self.exit_code = 1

    def _late_err(self):
        fn, line, e = self.pending
        self.tb(fn, line, e)
        self.exit()

    def lineReceived(self, line):
        if not hasattr(self, "interp"):
            return
        if self.buf or line.rstrip().endswith(":"):
            if line.strip() == "" and self.buf:
                src = "\n".join(self.buf)
                self.buf = []
                self.repl_eval(src)
                return
            self.buf.append(line)
            self.write("... ")
            return
        if line.strip() == "":
            self.write(">>> ")
            return
        self.repl_eval(line)

    def repl_eval(self, src):
        it = self.interp
        try:
            tree = ast.parse(src, "<stdin>", mode="single")
            if len(tree.body) == 1 and isinstance(tree.body[0], ast.Expr):
                v = it.ev(tree.body[0].value)
                self.flush(it)
                if v is not None:
                    self.write((repr(v) if not isinstance(v, (FakeMod, FakeSock, tuple)) else it.pstr(v) if not isinstance(v, (FakeMod, FakeSock)) else repr(v)) + "\n")
                self.write(">>> ")
                return
        except SyntaxError:
            pass
        except PyExit:
            self.exit()
            return
        except PyExec as e:
            self.flush(it)
            self.run_argv(e.argv)
            return
        except PyErr as e:
            self.flush(it)
            self.errorWrite(f"Traceback (most recent call last):\n  File \"<stdin>\", line 1, in <module>\n{e.kind}: {e.msg}\n")
            self.write(">>> ")
            return
        except Exception:
            self.flush(it)
            self.write(">>> ")
            return
        before = self.exit_code
        r = self.exec_src(src, "<stdin>", it)
        if getattr(self, "hang", False) or r is True and getattr(self, "pending", None):
            return
        if r is True:  # exec'd something
            return
        self.exit_code = before
        self.write(">>> ")

    def eofReceived(self):
        if hasattr(self, "interp"):
            self.write("\n")
        self.exit()

    def handle_CTRL_D(self):
        self.eofReceived()

    def handle_CTRL_C(self):
        if getattr(self, "serving", False):
            self.write("^C\nKeyboard interrupt received, exiting.\n")
            self.exit(0)
            return
        if getattr(self, "hang", False) or getattr(self, "pending", None):
            fn, line, e = getattr(self, "pending", ("<string>", 1, None))
            self.write("^C")
            self.errorWrite(f"Traceback (most recent call last):\n  File \"{fn}\", line {line}, in <module>\nKeyboardInterrupt\n")
            self.exit(130)
            return
        if hasattr(self, "interp"):
            self.buf = []
            self.write("^C\nKeyboardInterrupt\n>>> ")
            return
        self.write("^C")
        self.exit(130)


reg(Command_python3, "python3", "python3.11")
try:
    from cowrie.commands.perl import Command_perl as _Perl
    reg(_Perl, "perl5.36.0")
except Exception:
    pass


# =============================================================================================== remote copy / ssh tools
SSH_BANNER = "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10"
LOCAL_NAMES = ("localhost", "127.0.0.1", "::1", "0.0.0.0", "ip6-localhost")


def remote_host(spec: str):
    """'user@host:path' / 'host:path' / 'ssh://..' / 'rsync://..' -> (kind, user, host) or None for local paths."""
    m = re.match(r"^rsync://(?:([^@/]+)@)?([^/:]+)", spec)
    if m:
        return ("daemon", m.group(1), m.group(2))
    m = re.match(r"^ssh://(?:([^@/]+)@)?([^/:]+)", spec)
    if m:
        return ("ssh", m.group(1), m.group(2))
    m = re.match(r"^(?:([^@/:]+)@)?(\[[^\]]+\]|[^/:]+)::", spec)
    if m:
        return ("daemon", m.group(1), m.group(2).strip("[]"))
    m = re.match(r"^(?:([^@/:]+)@)?(\[[^\]]+\]|[^/:]+):", spec)
    if m:
        return ("ssh", m.group(1), m.group(2).strip("[]"))
    return None


def is_local_host(cmd, host: str) -> bool:
    return host in LOCAL_NAMES or host == cmd.host or host.startswith("127.")


class PassPrompt:
    """Mixin: ask for an ssh password up to 3 times, then fail."""

    def ask_pw(self, prompt, on_fail):
        self._pw_prompt, self._pw_fail, self._pw_n = prompt, on_fail, 0
        self.write(prompt)
        self.protocol.password_input = True

    def lineReceived(self, line):
        if not getattr(self, "_pw_prompt", None):
            return
        self._pw_n += 1
        self.write("\n")
        if self._pw_n < 3:
            self.callLater(2.2, self._pw_again)
        else:
            self.protocol.password_input = False
            self.callLater(2.2, self._pw_done)

    def _pw_again(self):
        self.write("Permission denied, please try again.\n" + self._pw_prompt)

    def _pw_done(self):
        self._pw_prompt = None
        self._pw_fail()

    def handle_CTRL_C(self):
        self.protocol.password_input = False
        self.write("^C\n")
        self.exit(255 if self.cmd_name in ("sftp", "scp") else 130)


RSYNC_VERSION = """rsync  version 3.2.7  protocol version 31
Copyright (C) 1996-2022 by Andrew Tridgell, Wayne Davison, and others.
Web site: https://rsync.samba.org/
Capabilities:
    64-bit files, 64-bit inums, 64-bit timestamps, 64-bit long ints,
    socketpairs, symlinks, symtimes, hardlinks, hardlink-specials,
    hardlink-symlinks, IPv6, atimes, batchfiles, inplace, append, ACLs,
    xattrs, optional secluded-args, iconv, prealloc, stop-at, no crtimes
Optimizations:
    SIMD-roll, no asm-roll, openssl-crypto, no asm-MD5
Checksum list:
    xxh128 xxh3 xxh64 (xxhash) md5 md4 sha1 none
Compress list:
    zstd lz4 zlibx zlib none
Daemon auth list:
    sha512 sha256 sha1 md5 md4

rsync comes with ABSOLUTELY NO WARRANTY.  This is free software, and you
are welcome to redistribute it under certain conditions.  See the GNU
General Public Licence for details.
"""


class Command_rsync(PassPrompt, B):
    cmd_name = "rsync"

    def run(self):
        a = list(self.args)
        if "--version" in a or "-V" in a:
            self.write(RSYNC_VERSION)
            return
        if "--help" in a or "-h" in a and len(a) == 1:
            self.write(RSYNC_VERSION.split("rsync comes")[0] + "rsync is a file transfer program capable of efficient remote update\n"
                       "via a fast differencing algorithm.\n\nUsage: rsync [OPTION]... SRC [SRC]... DEST\n"
                       "  or   rsync [OPTION]... SRC [SRC]... [USER@]HOST:DEST\n  or   rsync [OPTION]... SRC [SRC]... [USER@]HOST::DEST\n"
                       "  or   rsync [OPTION]... SRC [SRC]... rsync://[USER@]HOST[:PORT]/DEST\n  or   rsync [OPTION]... [USER@]HOST:SRC [DEST]\n"
                       "  or   rsync [OPTION]... [USER@]HOST::SRC [DEST]\n  or   rsync [OPTION]... rsync://[USER@]HOST[:PORT]/SRC [DEST]\n")
            return
        ops, verbose = [], False
        i = 0
        while i < len(a):
            x = a[i]
            if x in ("-e", "--rsh", "--exclude", "--include", "--port", "--password-file", "-T", "--temp-dir", "--chmod",
                     "--bwlimit", "--timeout", "--log-file", "--files-from", "--exclude-from", "-f", "--filter"):
                i += 2
                continue
            if x.startswith("-"):
                if x == "--verbose" or (not x.startswith("--") and "v" in x):
                    verbose = True
                if x == "--progress" or x == "--stats" or x == "--info=progress2":
                    verbose = True
            else:
                ops.append(x)
            i += 1
        if not ops:
            self.write(RSYNC_VERSION.split("rsync comes")[0] + "rsync is a file transfer program capable of efficient remote update\n"
                       "via a fast differencing algorithm.\n\nUsage: rsync [OPTION]... SRC [SRC]... DEST\n"
                       "  or   rsync [OPTION]... SRC [SRC]... [USER@]HOST:DEST\n  or   rsync [OPTION]... SRC [SRC]... [USER@]HOST::DEST\n"
                       "  or   rsync [OPTION]... SRC [SRC]... rsync://[USER@]HOST[:PORT]/DEST\n  or   rsync [OPTION]... [USER@]HOST:SRC [DEST]\n"
                       "  or   rsync [OPTION]... [USER@]HOST::SRC [DEST]\n  or   rsync [OPTION]... rsync://[USER@]HOST[:PORT]/SRC [DEST]\n"
                       "The ':' usages connect via remote shell, while '::' & 'rsync://' usages connect\n"
                       "to an rsync daemon, and require SRC or DEST to start with a module name.\n\n"
                       "Options\n--verbose, -v            increase verbosity\n--archive, -a            archive mode is -rlptgoD (no -A,-X,-U,-N,-H)\n"
                       "--recursive, -r          recurse into directories\n--compress, -z           compress file data during the transfer\n"
                       "--progress               show progress during transfer\n--delete                 delete extraneous files from dest dirs\n"
                       "--exclude=PATTERN        exclude files matching PATTERN\n-e, --rsh=COMMAND        specify the remote shell to use\n\n"
                       "Use \"rsync --daemon --help\" to see the daemon-mode command-line options.\n"
                       "Please see the rsync(1) and rsyncd.conf(5) manpages for full documentation.\n"
                       "See https://rsync.samba.org/ for updates, bug reports, and answers\n")
            self.errorWrite("rsync error: syntax or usage error (code 1) at main.c(1795) [client=3.2.7]\n")
            self.exit_code = 1
            return
        remote = next((remote_host(x) for x in ops if remote_host(x)), None)
        side = "sender" if remote and remote_host(ops[-1]) else "Receiver"
        if remote:
            kind, user, host = remote
            if kind == "daemon":
                if is_local_host(self, host):
                    self.errorWrite(f"rsync: [{side}] failed to connect to {host} (127.0.0.1): Connection refused (111)\n"
                                    f"rsync error: error in socket IO (code 10) at clientserver.c(139) [{side}=3.2.7]\n")
                    self.exit_code = 10
                    return
                self._err = (f"rsync: [{side}] failed to connect to {host} ({host}): Connection timed out (110)\n"
                             f"rsync error: error in socket IO (code 10) at clientserver.c(139) [{side}=3.2.7]\n", 10)
                self.callLater(SYN_TIMEOUT, self._fail)
                return True
            if is_local_host(self, host):
                u = user or self.username
                self.ask_pw(f"{u}@{host}'s password: ", lambda: self._fail_with(
                    f"{u}@{host}: Permission denied (publickey,password).\r\n"
                    f"rsync: connection unexpectedly closed (0 bytes received so far) [{side}]\n"
                    f"rsync error: unexplained error (code 255) at io.c(231) [{side}=3.2.7]\n", 255))
                return True
            self._err = (f"ssh: connect to host {host} port 22: Connection timed out\r\n"
                         f"rsync: connection unexpectedly closed (0 bytes received so far) [{side}]\n"
                         f"rsync error: unexplained error (code 255) at io.c(231) [{side}=3.2.7]\n", 255)
            self.callLater(SYN_TIMEOUT, self._fail)
            return True
        if len(ops) == 1:
            p = self.ap(ops[0])
            if not self.fs.exists(p):
                self.errorWrite(f"rsync: [sender] change_dir \"{p}\" failed: No such file or directory (2)\n"
                                "rsync error: some files/attrs were not transferred (see previous errors) (code 23) at main.c(1338) [sender=3.2.7]\n")
                self.exit_code = 23
                return
            node = self.fs.getfile(p)
            if node:
                self.write(f"{_stat.filemode(node[F.A_MODE])} {node[F.A_SIZE]:>14,} "
                           f"{time.strftime('%Y/%m/%d %H:%M:%S', time.gmtime(node[F.A_CTIME]))} {posixpath.basename(p) or '.'}\n")
            return
        srcs, dst = ops[:-1], ops[-1]
        missing = [s for s in srcs if not self.fs.exists(self.ap(s))]
        if verbose:
            self.write("sending incremental file list\n")
        for s in missing:
            self.errorWrite(f"rsync: [sender] link_stat \"{self.ap(s)}\" failed: No such file or directory (2)\n")
        good = [s for s in srcs if s not in missing]
        if verbose:
            tot = 0
            for s in good:
                n = self.fs.getfile(self.ap(s))
                tot += n[F.A_SIZE] if n else 0
                self.write(posixpath.basename(s.rstrip("/")) + ("/" if self.fs.isdir(self.ap(s)) else "") + "\n")
            sent = tot + 120 + 40 * len(good)
            self.write(f"\nsent {sent:,} bytes  received {35 + 19 * len(good):,} bytes  {sent * 2:,}.00 bytes/sec\n"
                       f"total size is {tot:,}  speedup is {max(tot, 1) / max(sent, 1):.2f}\n")
        if missing:
            self.errorWrite("rsync error: some files/attrs were not transferred (see previous errors) (code 23) at main.c(1338) [sender=3.2.7]\n")
        if good:
            self.exit_code = 23 if missing else 0
            code = self.exit_code
            r = self.run_argv(["cp", "-r"] + good + [dst])
            if code:
                self.exit_code = code
            return r
        self.exit_code = 23

    def _fail(self):
        self._fail_with(*self._err)

    def _fail_with(self, msg, code):
        self.errorWrite(msg)
        self.exit(code)


reg(Command_rsync, "rsync")


class Command_sftp(PassPrompt, B):
    cmd_name = "sftp"

    def run(self):
        a = list(self.args)
        if "-V" in a:
            self.errorWrite("OpenSSH_9.2p1 Debian-2+deb12u10, OpenSSL 3.0.20 7 Apr 2026\n")
            return
        ops = []
        i = 0
        while i < len(a):
            x = a[i]
            if x in ("-P", "-i", "-o", "-F", "-b", "-B", "-c", "-D", "-J", "-l", "-R", "-S", "-X"):
                i += 2
                continue
            if not x.startswith("-"):
                ops.append(x)
            i += 1
        if not ops:
            self.errorWrite("usage: sftp [-46AaCfNpqrv] [-B buffer_size] [-b batchfile] [-c cipher]\n"
                            "          [-D sftp_server_command] [-F ssh_config] [-i identity_file]\n"
                            "          [-J destination] [-l limit] [-o ssh_option] [-P port]\n"
                            "          [-R num_requests] [-S program] [-s subsystem | sftp_server]\n"
                            "          [-X sftp_option] destination\n")
            self.exit_code = 1
            return
        dest = ops[0]
        if dest.startswith("sftp://"):
            dest = dest[7:].split("/")[0]
        user, _, host = dest.rpartition("@")
        host = host.split(":")[0].strip("[]")
        if is_local_host(self, host):
            u = user or self.username
            self.ask_pw(f"{u}@{host}'s password: ", lambda: self._bye(f"{u}@{host}: Permission denied (publickey,password).\r\nConnection closed\n"))
            return True
        self.callLater(SYN_TIMEOUT, self._bye, f"ssh: connect to host {host} port 22: Connection timed out\r\nConnection closed\n")
        return True

    def _bye(self, msg):
        self.errorWrite(msg)
        self.exit(255)


reg(Command_sftp, "sftp")


def _ssh_blob_bits(ktype: str, blob: bytes) -> int:
    if ktype == "ssh-rsa":
        try:
            off = 0
            parts = []
            while off < len(blob) and len(parts) < 3:
                ln = int.from_bytes(blob[off:off + 4], "big")
                parts.append(blob[off + 4:off + 4 + ln])
                off += 4 + ln
            return int.from_bytes(parts[2], "big").bit_length()
        except Exception:
            return 3072
    if "nistp384" in ktype:
        return 384
    if "nistp521" in ktype:
        return 521
    return 256


def _ktype_label(ktype: str) -> str:
    return {"ssh-rsa": "RSA", "ssh-ed25519": "ED25519", "ssh-dss": "DSA"}.get(ktype, "ECDSA" if "ecdsa" in ktype else ktype.upper())


def randomart(digest: bytes, label: str, bits: int, hashname="SHA256") -> str:
    w, h = 17, 9
    field = [[0] * w for _ in range(h)]
    x, y = w // 2, h // 2
    sx, sy = x, y
    for byte in digest:
        for _ in range(4):
            dx = 1 if byte & 1 else -1
            dy = 1 if byte & 2 else -1
            x = min(max(x + dx, 0), w - 1)
            y = min(max(y + dy, 0), h - 1)
            field[y][x] = min(field[y][x] + 1, 14)
            byte >>= 2
    chars = " .o+=*BOX@%&#/^"
    top = f"[{label} {bits}]"
    title = "+" + ("-" * ((w - len(top)) // 2) + top).ljust(w, "-") + "+"
    rows = [title]
    for r in range(h):
        line = ""
        for c in range(w):
            if (c, r) == (sx, sy):
                line += "S"
            elif (c, r) == (x, y):
                line += "E"
            else:
                line += chars[field[r][c]]
        rows.append("|" + line + "|")
    bot = f"[{hashname}]"
    rows.append("+" + ("-" * ((w - len(bot)) // 2) + bot).ljust(w, "-") + "+")
    return "\n".join(rows) + "\n"


def fp_sha256(blob: bytes) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def fp_md5(blob: bytes) -> str:
    return "MD5:" + ":".join(f"{b:02x}" for b in hashlib.md5(blob).digest())


def _mk_blob(ktype: str, bits: int) -> bytes:
    def s(b):
        return len(b).to_bytes(4, "big") + b
    if ktype == "rsa":
        n = int.from_bytes(os.urandom(bits // 8), "big") | (1 << (bits - 1)) | 1
        nb = n.to_bytes(bits // 8, "big")
        return s(b"ssh-rsa") + s(b"\x01\x00\x01") + s(b"\x00" + nb)
    if ktype == "ecdsa":
        return s(b"ecdsa-sha2-nistp256") + s(b"nistp256") + s(b"\x04" + os.urandom(64))
    return s(b"ssh-ed25519") + s(os.urandom(32))


class Command_ssh_keygen(B):
    cmd_name = "ssh-keygen"

    def run(self):
        a = list(self.args)
        try:
            opts, ops = getopt.getopt(a, "ABHLNQUXceDgklpqvyFRI:C:E:G:J:K:M:N:O:P:S:T:V:W:Y:Z:a:b:f:h:m:n:r:s:t:w:z:")
        except getopt.GetoptError as e:
            self.errorWrite(f"ssh-keygen: illegal option -- {e.opt}\n" + self.USAGE)
            self.exit_code = 1
            return
        o = {}
        for k, v in opts:
            o.setdefault(k, v)
            if k == "-v":
                o["-v"] = "1"
        self.o = o
        home = self.environ.get("HOME", "/root" if self.is_root else f"/home/{self.username}")
        self.home = home
        if "-l" in o or "-B" in o:
            return self.fingerprint(o.get("-f"), o.get("-E", "sha256"), "-v" in o)
        if "-y" in o:
            f = o.get("-f")
            if not f:
                self.write(f"Enter file in which the key is ({home}/.ssh/id_rsa): ")
                self.state = "yfile"
                return True
            return self.print_pub(f)
        if "-R" in o or "-F" in o:
            host = o.get("-R", o.get("-F"))
            kh = self.ap(o.get("-f", f"{home}/.ssh/known_hosts"))
            data = self.read(kh)
            if data is None:
                self.errorWrite(f"{kh}: No such file or directory\n" if not self.fs.exists(kh) else f"{kh}: Permission denied\n")
                self.exit_code = 255
                return
            lines = data.decode("utf-8", "replace").splitlines()
            hits = [(i + 1, ln) for i, ln in enumerate(lines) if ln.split(" ")[0] and host in ln.split(" ")[0].split(",")]
            if "-F" in o:
                for n, ln in hits:
                    self.write(f"# Host {host} found: line {n} \n{ln}\n")
                self.exit_code = 0 if hits else 1
                return
            if not hits:
                self.write(f"Host {host} not found in {kh}\n")
                return
            if not self.can_write(kh):
                self.errorWrite(f"mkstemp: Permission denied\n")
                self.exit_code = 255
                return
            for n, _ in hits:
                self.write(f"# Host {host} found: line {n}\n")
            keep = [ln for i, ln in enumerate(lines) if (i + 1) not in [h[0] for h in hits]]
            self.put_file(kh + ".old", data, 0o100600)
            self.put_file(kh, ("\n".join(keep) + "\n").encode(), 0o100600)
            self.write(f"{kh} updated.\nOriginal contents retained as {kh}.old\n")
            return
        if "-A" in o:
            if not self.is_root:
                self.errorWrite("ssh-keygen: generating new host keys: RSA Saving key \"/etc/ssh/ssh_host_rsa_key.XXXXXXXXXX\" failed: Permission denied\n"
                                if False else "")
            return
        if "-c" in o or "-p" in o:
            f = self.ap(o.get("-f", f"{home}/.ssh/id_rsa"))
            if not self.fs.exists(f):
                self.errorWrite(f"{f}: No such file or directory\n" if "-f" in o else f"{f}: No such file or directory\n")
                self.exit_code = 255
                return
            if self.read(f) is None:
                self.errorWrite(f"Load key \"{f}\": Permission denied\n")
                self.exit_code = 255
                return
            self.write("Enter old passphrase: ")
            self.protocol.password_input = True
            self.state = "oldpass"
            self.keyfile = f
            return True
        # key generation
        t = o.get("-t", "rsa").lower()
        if t not in ("rsa", "ed25519", "ecdsa", "dsa", "ecdsa-sk", "ed25519-sk"):
            self.errorWrite("unknown key type " + t + "\n")
            self.exit_code = 255
            return
        if t == "dsa":
            self.errorWrite("unknown key type dsa\n")
            self.exit_code = 255
            return
        if t.endswith("-sk"):
            self.write(f"Generating public/private {t} key pair.\nYou may need to touch your authenticator to authorize key generation.\n")
            self.errorWrite("Key enrollment failed: device not found\n")
            self.exit_code = 255
            return
        bits = int(o["-b"]) if o.get("-b", "").isdigit() else (3072 if t == "rsa" else 256)
        if t == "rsa" and (bits < 1024 or bits > 16384):
            self.errorWrite(f"Invalid RSA key length: {'minimum is 1024' if bits < 1024 else 'maximum is 16384'}\n")
            self.exit_code = 255
            return
        self.t, self.bits = t, (bits if t == "rsa" else (bits if t == "ecdsa" else 256))
        self.comment = o.get("-C", f"{self.username}@{self.host}")
        self.quiet = "-q" in o
        if not self.quiet:
            self.write(f"Generating public/private {t} key pair.\n")
        if "-f" in o:
            return self.got_file(o["-f"])
        self.write(f"Enter file in which to save the key ({home}/.ssh/id_{t}): ")
        self.state = "file"
        return True

    USAGE = ("usage: ssh-keygen [-q] [-a rounds] [-b bits] [-C comment] [-f output_keyfile]\n"
             "                  [-m format] [-N new_passphrase] [-O option]\n"
             "                  [-t dsa | ecdsa | ecdsa-sk | ed25519 | ed25519-sk | rsa]\n"
             "                  [-w provider] [-Z cipher]\n"
             "       ssh-keygen -p [-a rounds] [-f keyfile] [-m format] [-N new_passphrase]\n"
             "                   [-P old_passphrase] [-Z cipher]\n"
             "       ssh-keygen -i [-f input_keyfile] [-m key_format]\n"
             "       ssh-keygen -e [-f input_keyfile] [-m key_format]\n"
             "       ssh-keygen -y [-f input_keyfile]\n"
             "       ssh-keygen -c [-a rounds] [-C comment] [-f keyfile] [-P passphrase]\n"
             "       ssh-keygen -l [-v] [-E fingerprint_hash] [-f input_keyfile]\n"
             "       ssh-keygen -B [-f input_keyfile]\n"
             "       ssh-keygen -D pkcs11\n"
             "       ssh-keygen -F hostname [-lv] [-f known_hosts_file]\n"
             "       ssh-keygen -H [-f known_hosts_file]\n"
             "       ssh-keygen -K [-a rounds] [-w provider]\n"
             "       ssh-keygen -R hostname [-f known_hosts_file]\n"
             "       ssh-keygen -r hostname [-g] [-f input_keyfile]\n"
             "       ssh-keygen -M generate [-O option] output_file\n"
             "       ssh-keygen -M screen [-f input_file] [-O option] output_file\n"
             "       ssh-keygen -I certificate_identity -s ca_key [-hU] [-D pkcs11_provider]\n"
             "                  [-n principals] [-O option] [-V validity_interval]\n"
             "                  [-z serial_number] file ...\n"
             "       ssh-keygen -L [-f input_keyfile]\n"
             "       ssh-keygen -A [-a rounds] [-f prefix_path]\n"
             "       ssh-keygen -k -f krl_file [-u] [-s ca_public] [-z version_number]\n"
             "                  file ...\n"
             "       ssh-keygen -Q [-l] -f krl_file [file ...]\n"
             "       ssh-keygen -Y find-principals -s signature_file -f allowed_signers_file\n"
             "       ssh-keygen -Y match-principals -I signer_identity -f allowed_signers_file\n"
             "       ssh-keygen -Y check-novalidate -n namespace -s signature_file\n"
             "       ssh-keygen -Y sign -f key_file -n namespace file [-O option] ...\n"
             "       ssh-keygen -Y verify -f allowed_signers_file -I signer_identity\n"
             "                  -n namespace -s signature_file [-r krl_file] [-O option]\n")

    def _pub_lines(self, path):
        p = self.ap(path)
        cands = [p] if p.endswith(".pub") or not self.fs.exists(p + ".pub") else [p + ".pub", p]
        for c in cands:
            if not self.fs.exists(c):
                continue
            data = self.read(c)
            if data is None:
                return None, f"Load key \"{c}\": Permission denied\n" if not c.endswith(".pub") else f"{path}: Permission denied\n"
            out = []
            for ln in data.decode("utf-8", "replace").splitlines():
                parts = ln.strip().split()
                if not parts or ln.startswith("#"):
                    continue
                for j, w in enumerate(parts):
                    if w.startswith(("ssh-", "ecdsa-", "sk-")) and j + 1 < len(parts):
                        try:
                            blob = base64.b64decode(parts[j + 1])
                        except Exception:
                            break
                        comment = " ".join(parts[j + 2:]) if j + 2 < len(parts) else ""
                        host = parts[0] if j > 0 and not parts[0].startswith(("command=", "restrict", "from=", "no-")) else ""
                        out.append((w, blob, comment or host or "no comment"))
                        break
            if out:
                return out, None
            if c.endswith(".pub") or "PRIVATE KEY" in data.decode("utf-8", "replace"):
                if "PRIVATE KEY" in data.decode("utf-8", "replace"):
                    return None, f"{path} is not a public key file.\n"
            return None, f"{path} is not a public key file.\n"
        return None, f"{path}: No such file or directory\n"

    def fingerprint(self, f, hashname, verbose):
        if not f:
            self.write(f"Enter file in which the key is ({self.home}/.ssh/id_rsa): ")
            self.state = "lfile"
            return True
        keys, err = self._pub_lines(f)
        if err:
            self.errorWrite(err)
            self.exit_code = 255
            return
        for ktype, blob, comment in keys:
            bits = _ssh_blob_bits(ktype, blob)
            fp = fp_md5(blob) if hashname.lower() == "md5" else fp_sha256(blob)
            self.write(f"{bits} {fp} {comment} ({_ktype_label(ktype)})\n")
            if verbose:
                d = hashlib.md5(blob).digest() if hashname.lower() == "md5" else hashlib.sha256(blob).digest()
                self.write(randomart(d, _ktype_label(ktype), bits, "MD5" if hashname.lower() == "md5" else "SHA256"))

    def print_pub(self, f):
        p = self.ap(f)
        if not self.fs.exists(p):
            self.errorWrite(f"{f}: No such file or directory\n")
            self.exit_code = 255
            return
        if self.read(p) is None:
            self.errorWrite(f"Load key \"{f}\": Permission denied\n")
            self.exit_code = 255
            return
        keys, err = self._pub_lines(p + ".pub" if self.fs.exists(p + ".pub") else p)
        if err or not keys:
            self.errorWrite(f"Load key \"{f}\": invalid format\n")
            self.exit_code = 255
            return
        ktype, blob, comment = keys[0]
        self.write(f"{ktype} {base64.b64encode(blob).decode()} {comment}\n")

    def got_file(self, f):
        f = f or f"{self.home}/.ssh/id_{self.t}"
        self.path = self.ap(f)
        d = posixpath.dirname(self.path)
        if not self.fs.exists(d):
            parent = posixpath.dirname(d)
            if self.fs.isdir(parent) and self.can_create(d) and d.endswith("/.ssh"):
                self.fs.mkdir(d, self.uid, self.user.get("gid", self.uid), 4096, 0o40700)
                self.write(f"Created directory '{d}'.\n")
            else:
                self.errorWrite(f"Saving key \"{self.path}\" failed: No such file or directory\n")
                self.exit(255)
                return True
        if self.fs.exists(self.path):
            self.write(f"{self.path} already exists.\nOverwrite (y/n)? ")
            self.state = "overwrite"
            return True
        return self.after_overwrite()

    def after_overwrite(self):
        if "-N" in self.o:
            self.passphrase = self.o["-N"]
            return self.save()
        self.write("Enter passphrase (empty for no passphrase): ")
        self.protocol.password_input = True
        self.state = "pass1"
        return True

    def save(self):
        if not self.can_create(self.path) or (self.fs.exists(self.path) and not self.can_write(self.path)):
            self.errorWrite(f"Saving key \"{self.path}\" failed: Permission denied\n")
            self.exit(255)
            return True
        blob = _mk_blob(self.t, self.bits)
        ktype = {"rsa": "ssh-rsa", "ecdsa": "ecdsa-sha2-nistp256"}.get(self.t, "ssh-ed25519")
        priv_len = {"rsa": 2590, "ecdsa": 505}.get(self.t, 411)
        body = base64.b64encode(b"openssh-key-v1\x00" + os.urandom(priv_len)).decode()
        priv = "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(body[i:i + 70] for i in range(0, len(body), 70)) + \
               "\n-----END OPENSSH PRIVATE KEY-----\n"
        self.put_file(self.path, priv.encode(), 0o100600)
        self.put_file(self.path + ".pub", f"{ktype} {base64.b64encode(blob).decode()} {self.comment}\n".encode(), 0o100644)
        if not self.quiet:
            label = {"rsa": "RSA", "ecdsa": "ECDSA"}.get(self.t, "ED25519")
            self.write(f"Your identification has been saved in {self.path}\nYour public key has been saved in {self.path}.pub\n"
                       f"The key fingerprint is:\n{fp_sha256(blob)} {self.comment}\nThe key's randomart image is:\n"
                       + randomart(hashlib.sha256(blob).digest(), label, self.bits))
        self.exit(0)
        return True

    def lineReceived(self, line):
        st = getattr(self, "state", None)
        if st in ("file", "lfile", "yfile"):
            f = line.strip() or (f"{self.home}/.ssh/id_{self.t}" if st == "file" else f"{self.home}/.ssh/id_rsa")
            self.state = None
            if st == "file":
                self.got_file(f)
                return
            if st == "lfile":
                self.fingerprint(f, self.o.get("-E", "sha256"), "-v" in self.o)
            else:
                self.print_pub(f)
            self.exit()
        elif st == "overwrite":
            self.state = None
            if line.strip().lower().startswith("y"):
                self.after_overwrite()
            else:
                self.exit(1)
        elif st == "pass1":
            self.passphrase = line
            self.write("\nEnter same passphrase again: ")
            self.state = "pass2"
        elif st == "pass2":
            self.protocol.password_input = False
            self.write("\n")
            self.state = None
            if line != self.passphrase:
                self.write("Passphrases do not match.  Try again.\n")
                self.write("Enter passphrase (empty for no passphrase): ")
                self.protocol.password_input = True
                self.state = "pass1"
                return
            self.save()
        elif st == "oldpass":
            self.protocol.password_input = False
            self.write("\n")
            self.state = None
            self.errorWrite(f"Failed to load key {self.keyfile}: incorrect passphrase supplied to decrypt private key\n")
            self.exit(255)

    def handle_CTRL_C(self):
        self.protocol.password_input = False
        self.write("^C\n")
        self.exit(130)


reg(Command_ssh_keygen, "ssh-keygen")


class Command_ssh_keyscan(B):
    cmd_name = "ssh-keyscan"

    def run(self):
        a = list(self.args)
        types = None
        hosts, port, timeout, hashed = [], 22, 5, False
        i = 0
        while i < len(a):
            x = a[i]
            if x in ("-t", "-p", "-T", "-f", "-O") and i + 1 < len(a):
                if x == "-t":
                    types = a[i + 1].split(",")
                elif x == "-p":
                    port = int(a[i + 1]) if a[i + 1].isdigit() else 22
                elif x == "-T":
                    timeout = int(a[i + 1]) if a[i + 1].isdigit() else 5
                i += 2
                continue
            if x == "-H":
                hashed = True
            elif not x.startswith("-"):
                hosts += x.split(",")
            i += 1
        if not hosts:
            self.errorWrite("usage: ssh-keyscan [-46cDHv] [-f file] [-O option] [-p port] [-T timeout]\n"
                            "                   [-t type] [host | addrlist namelist]\n")
            self.exit_code = 1
            return
        remote = []
        for h in hosts:
            if is_local_host(self, h):
                if port != 22:
                    continue
                for t in ("rsa", "ecdsa", "ed25519"):
                    kt = {"rsa": "ssh-rsa", "ecdsa": "ecdsa-sha2-nistp256", "ed25519": "ssh-ed25519"}[t]
                    if types and t not in types and kt not in types:
                        continue
                    data = self.fs.file_contents(f"/etc/ssh/ssh_host_{t}_key.pub") if self.fs.exists(f"/etc/ssh/ssh_host_{t}_key.pub") else b""
                    parts = data.decode("utf-8", "replace").split()
                    if len(parts) >= 2:
                        self.errorWrite(f"# {h}:{port} {SSH_BANNER}\n")
                        name = h if not hashed else "|1|" + base64.b64encode(os.urandom(20)).decode() + "|" + base64.b64encode(os.urandom(20)).decode()
                        self.write(f"{name} {parts[0]} {parts[1]}\n")
            else:
                remote.append(h)
        if remote:
            self.callLater(timeout, self.exit, 1 if len(remote) == len(hosts) else 0)
            return True


reg(Command_ssh_keyscan, "ssh-keyscan")


class Command_ssh_agent(B):
    cmd_name = "ssh-agent"

    def run(self):
        a = list(self.args)
        if "-k" in a:
            pid = self.environ.get("SSH_AGENT_PID")
            if not pid:
                self.errorWrite("SSH_AGENT_PID not set, cannot kill agent\n")
                self.exit_code = 1
                return
            self.write("unset SSH_AUTH_SOCK;\nunset SSH_AGENT_PID;\necho Agent pid %s killed;\n" % pid)
            return
        pid = self.pid + 1
        sock = f"/tmp/ssh-{''.join(random.choice('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789') for _ in range(12))}/agent.{self.pid}"
        ops = [x for x in a if not x.startswith("-")]
        try:
            d = posixpath.dirname(sock)
            self.fs.mkdir(d, self.uid, self.user.get("gid", self.uid), 4096, 0o40700)
            self.fs.mkfile(sock, self.uid, self.user.get("gid", self.uid), 0, 0o140600)
        except Exception:
            pass
        if ops:
            self.environ["SSH_AUTH_SOCK"] = sock
            self.environ["SSH_AGENT_PID"] = str(pid)
            return self.run_argv(ops)
        if "-c" in a or (self.environ.get("SHELL", "").endswith("csh") and "-s" not in a):
            self.write(f"setenv SSH_AUTH_SOCK {sock};\nsetenv SSH_AGENT_PID {pid};\necho Agent pid {pid};\n")
        else:
            self.write(f"SSH_AUTH_SOCK={sock}; export SSH_AUTH_SOCK;\nSSH_AGENT_PID={pid}; export SSH_AGENT_PID;\necho Agent pid {pid};\n")


reg(Command_ssh_agent, "ssh-agent")


class Command_ssh_add(B):
    cmd_name = "ssh-add"

    def run(self):
        a = list(self.args)
        if not self.environ.get("SSH_AUTH_SOCK"):
            self.errorWrite("Could not open a connection to your authentication agent.\n")
            self.exit_code = 2
            return
        if "-l" in a or "-L" in a:
            self.write("The agent has no identities.\n")
            self.exit_code = 1
            return
        if "-D" in a:
            self.errorWrite("All identities removed.\n")
            return
        files = [x for x in a if not x.startswith("-")]
        home = self.environ.get("HOME", "/root")
        if not files:
            files = [f for f in (f"{home}/.ssh/id_rsa", f"{home}/.ssh/id_ecdsa", f"{home}/.ssh/id_ed25519") if self.fs.exists(f)]
            if not files:
                self.exit_code = 1
                return
        for f in files:
            p = self.ap(f)
            if not self.fs.exists(p):
                self.errorWrite(f"{f}: No such file or directory\n")
                self.exit_code = 1
                continue
            data = self.read(p)
            if data is None:
                self.errorWrite(f"{f}: Permission denied\n")
                self.exit_code = 1
                continue
            if b"PRIVATE KEY" not in data:
                self.errorWrite(f"Error loading key \"{f}\": invalid format\n")
                self.exit_code = 1
                continue
            pub = self.read(p + ".pub") or b""
            comment = " ".join(pub.decode("utf-8", "replace").split()[2:]) or f
            self.errorWrite(f"Identity added: {f} ({comment})\n")


reg(Command_ssh_add, "ssh-add")
try:
    from cowrie.commands.netfw import Command_ssh as _NSsh, Command_ping as _NPing
    reg(_NSsh, "slogin")
    reg(_NPing, "ping4", "ping6")
except Exception:
    pass


# =============================================================================================== borg 1.2.4
BORG_ROOT = "/srv/backup/borg/repos"
BORG_CLIENTS = ("sql01", "www01", "nas01", "smtp01")
BORG_ACCEPT_ANY_PASSPHRASE = False  # False = realistic: this server never had the clients' passphrases


def borg_archives(client: str, now: float):
    r = random.Random("borgarch" + client)
    hh, mm = {"sql01": (1, 0), "www01": (1, 30), "nas01": (2, 0), "smtp01": (2, 30)}.get(client, (1, 15))
    days = []
    today = int(now // 86400)
    for d in range(today, today - 220, -1):
        t = d * 86400 + hh * 3600 + mm * 60 + random.Random(f"{client}{d}").randint(3, 59)
        if t <= now:
            days.append(t)
    keep, seen_w, seen_m = [], set(), set()
    for t in days[:7]:
        keep.append(t)
    for t in days[7:]:
        g = time.gmtime(t)
        wk = time.strftime("%G-%V", g)
        if len(seen_w) < 4 and wk not in seen_w and wk not in {time.strftime("%G-%V", time.gmtime(x)) for x in keep}:
            seen_w.add(wk)
            keep.append(t)
    for t in days[7:]:
        g = time.gmtime(t)
        mo = time.strftime("%Y-%m", g)
        if len(seen_m) < 6 and mo not in seen_m and mo not in {time.strftime("%Y-%m", time.gmtime(x)) for x in keep}:
            seen_m.add(mo)
            keep.append(t)
    out = []
    for t in sorted(set(keep)):
        name = f"{client}-{time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(t))}"
        out.append((name, t, hashlib.sha256(("arch" + name).encode()).hexdigest()))
    return out


class Command_borg(B):
    cmd_name = "borg"
    CMDS = ("benchmark", "break-lock", "check", "compact", "config", "create", "debug", "delete", "diff", "export-tar",
            "extract", "help", "import-tar", "info", "init", "key", "list", "mount", "prune", "recreate", "rename", "serve",
            "umount", "upgrade", "with-lock")

    def run(self):
        a = list(self.args)
        if self.cmd_name == "borgfs":
            a = ["mount"] + a
        if not a:
            self.write(self.usage())
            self.exit_code = 2 if False else 0
            return
        if a[0] in ("-V", "--version"):
            self.write("borg 1.2.4\n" if self.cmd_name != "borgfs" else "borgfs 1.2.4\n")
            return
        if a[0] in ("-h", "--help"):
            self.write(self.usage())
            return
        gl = []
        while a and a[0].startswith("-"):
            gl.append(a.pop(0))
        if not a:
            self.write(self.usage())
            return
        sub, rest = a[0], a[1:]
        if sub not in self.CMDS:
            self.errorWrite(self.usage().split("\n\n")[0] + f"\nborg: error: argument <command>: invalid choice: '{sub}' (choose from "
                            + ", ".join(f"'{c}'" for c in self.CMDS) + ")\n")
            self.exit_code = 2
            return
        self.sub = sub
        if sub == "help":
            self.write(self.usage())
            return
        if sub == "serve":
            return True
        if sub in ("umount",):
            if not rest:
                self.errorWrite("usage: borg umount [-h] [--critical] [--error] [--warning] [--info] [--debug]\n"
                                "                   [--debug-topic TOPIC] [-p] [--iec] [--log-json]\n"
                                "                   [--lock-wait SECONDS] [--bypass-lock] [--show-version]\n"
                                "                   [--show-rc] [--umask M] [--remote-path PATH]\n"
                                "                   [--remote-ratelimit RATE] [--upload-ratelimit RATE]\n"
                                "                   [--remote-buffer UPLOAD_BUFFER] [--upload-buffer UPLOAD_BUFFER]\n"
                                "                   [--consider-part-files] [--debug-profile FILE] [--rsh RSH]\n"
                                "                   MOUNTPOINT\nborg umount: error: the following arguments are required: MOUNTPOINT\n")
                self.exit_code = 2
            else:
                self.errorWrite(f"fusermount: entry for {self.ap(rest[0])} not found in /etc/mtab\n")
                self.exit_code = 1
            return
        locs = [x for x in rest if not x.startswith("-")]
        loc = locs[0] if locs else self.environ.get("BORG_REPO", "")
        if sub in ("create", "recreate", "diff", "rename") and locs:
            loc = locs[0]
        if sub == "benchmark":
            loc = locs[1] if len(locs) > 1 else ""
        if not loc:
            self.errorWrite("Error: Need to specify a repository location. Use BORG_REPO or the REPOSITORY argument.\n" if False else
                            f"usage: borg {sub} [-h] ... REPOSITORY\nborg {sub}: error: the following arguments are required: REPOSITORY\n")
            self.exit_code = 2
            return
        repo, _, arch = loc.partition("::")
        self.argv_full = ["/usr/bin/borg"] + list(self.args)
        rh = remote_host(repo) if not repo.startswith("/") else None
        if rh:
            kind, user, host = rh
            self._remote_host = host
            if is_local_host(self, host):
                self.errorWrite(f"Remote: {user or self.username}@{host}: Permission denied (publickey,password).\r\n"
                                "Connection closed by remote host. Is borg working on the server?\n")
                self.exit_code = 2
                return
            self.callLater(SYN_TIMEOUT, self._remote_fail)
            return True
        rp = self.ap(repo).rstrip("/") or "/"
        self.repo, self.arch, self.rest = rp, arch, rest
        if sub == "init":
            if self.fs.exists(rp) and self.fs.exists(rp + "/config"):
                self.errorWrite(f"A repository already exists at {rp}.\n")
                self.exit_code = 2
                return
            if "-e" not in rest and not any(x.startswith("--encryption") for x in rest):
                self.errorWrite("usage: borg init [-h] ... -e MODE [REPOSITORY]\nborg init: error: the following arguments are required: -e/--encryption\n")
                self.exit_code = 2
                return
        # os.stat(repo): parents 0750 borg:borg, repos 0700 borg
        if not self.is_root and self.username != "borg" and rp.startswith("/srv/backup/borg/"):
            self.traceback_perm(rp)
            return
        if sub == "init":
            parent = posixpath.dirname(rp)
            if not self.fs.isdir(parent):
                self.errorWrite(f"The parent path of the repo directory [{parent}] does not exist.\n")
                self.exit_code = 2
                return
            if not self.can_create(rp):
                self.traceback_perm(rp)
                return
            self.write("Enter new passphrase: ")
            self.protocol.password_input = True
            self.state = "init1"
            return True
        if not self.fs.exists(rp):
            self.errorWrite(f"Repository {rp} does not exist.\n")
            self.exit_code = 2
            return
        if not self.fs.isdir(rp) or not self.fs.exists(rp + "/config"):
            if self.fs.isdir(rp) and not self.can_create(rp + "/lock.exclusive"):
                self.errorWrite(f"Failed to create/acquire the lock {rp}/lock.exclusive ([Errno 13] Permission denied: '{rp}/lock.exclusive').\n")
                self.exit_code = 2
                return
            self.errorWrite(f"{rp} is not a valid repository. Check repo config.\n")
            self.exit_code = 2
            return
        if sub == "check" and ("--repository-only" in rest):
            if "--info" in rest or "-v" in rest or "--verbose" in rest:
                self.errorWrite("Starting repository check\n")
                self.later = True
                self.callLater(4.0, self._check_done)
                return True
            self.callLater(4.0, self.exit, 0)
            return True
        if sub in ("compact", "break-lock", "with-lock", "config"):
            if sub == "config" and len(locs) > 1:
                key = locs[1]
                vals = {"append_only": "1", "storage_quota": "0", "additional_free_space": "0", "segments_per_dir": "1000",
                        "max_segment_size": "524288000"}
                if key in vals:
                    self.write(vals[key] + "\n")
                elif key == "id":
                    txt = self.text(rp + "/config")
                    m = re.search(r"id = ([0-9a-f]+)", txt)
                    self.write((m.group(1) if m else "") + "\n")
                else:
                    self.errorWrite(f"No option '{key}' in section 'repository'\n")
                    self.exit_code = 1
            return
        if self.environ.get("BORG_PASSPHRASE") is not None or self.environ.get("BORG_PASSCOMMAND"):
            if not BORG_ACCEPT_ANY_PASSPHRASE or not self.environ.get("BORG_PASSPHRASE"):
                self.errorWrite("passphrase supplied in BORG_PASSPHRASE, by BORG_PASSCOMMAND or via BORG_PASSPHRASE_FD is incorrect.\n")
                self.exit_code = 52
                return
            return self.unlocked()
        self.tries = 0
        self.write(f"Enter passphrase for key {rp}: ")
        self.protocol.password_input = True
        self.state = "pass"
        return True

    def usage(self):
        return ("usage: borg [-V] [-h] [--critical] [--error] [--warning] [--info] [--debug]\n"
                "            [--debug-topic TOPIC] [-p] [--iec] [--log-json] [--lock-wait SECONDS]\n"
                "            [--bypass-lock] [--show-version] [--show-rc] [--umask M]\n"
                "            [--remote-path PATH] [--remote-ratelimit RATE]\n"
                "            [--upload-ratelimit RATE] [--remote-buffer UPLOAD_BUFFER]\n"
                "            [--upload-buffer UPLOAD_BUFFER] [--consider-part-files]\n"
                "            [--debug-profile FILE] [--rsh RSH]\n"
                "            <command> ...\n\n"
                "Borg - Deduplicated Backups\n\n"
                "optional arguments:\n  -V, --version         show version number and exit\n\n"
                "required arguments:\n  <command>\n    serve               start repository server process\n"
                "    init                initialize empty repository\n    check               verify repository\n"
                "    key                 manage repository key\n    change-passphrase   change repository passphrase\n"
                "    create              create backup\n    extract             extract archive contents\n"
                "    export-tar          create tarball from archive\n    diff                find differences in archive contents\n"
                "    rename              rename archive\n    delete              delete archive\n"
                "    list                list archive or repository contents\n    mount               mount repository\n"
                "    umount              umount repository\n    info                show repository or archive information\n"
                "    break-lock          break repository and cache locks\n    prune               prune archives\n"
                "    compact             compact segment files / free space in repo\n    upgrade             upgrade repository format\n"
                "    recreate            Re-create archives\n    import-tar          Create a backup archive from a tarball\n"
                "    with-lock           run user command with lock held\n    config              get and set configuration values\n"
                "    benchmark           benchmark command\n    help                Extra help\n")

    def traceback_perm(self, rp):
        self.errorWrite("Local Exception\nTraceback (most recent call last):\n"
                        "  File \"/usr/lib/python3/dist-packages/borg/archiver.py\", line 5213, in main\n"
                        "    exit_code = archiver.run(args)\n                ^^^^^^^^^^^^^^^^^^\n"
                        "  File \"/usr/lib/python3/dist-packages/borg/archiver.py\", line 5144, in run\n"
                        "    return set_ec(func(args))\n                  ^^^^^^^^^^\n"
                        "  File \"/usr/lib/python3/dist-packages/borg/archiver.py\", line 168, in wrapper\n"
                        "    with repository:\n"
                        "  File \"/usr/lib/python3/dist-packages/borg/repository.py\", line 200, in __enter__\n"
                        "    self.open(self.path, bool(self.exclusive), lock_wait=self.lock_wait, lock=self.do_lock)\n"
                        "  File \"/usr/lib/python3/dist-packages/borg/repository.py\", line 427, in open\n"
                        "    st = os.stat(path)\n         ^^^^^^^^^^^^^\n"
                        f"PermissionError: [Errno 13] Permission denied: '{rp}'\n\n"
                        f"Platform: Linux {self.host} {KVER} {KBUILD} x86_64\n"
                        "Linux: Unknown Linux  \n"
                        "Borg: 1.2.4  Python: CPython 3.11.2 msgpack: 1.0.3 fuse: llfuse 1.4.1 [pyfuse3,llfuse]\n"
                        f"PID: {self.pid}  CWD: {self.cwd}\nsys.argv: {self.argv_full!r}\nSSH_ORIGINAL_COMMAND: None\n\n")
        self.exit_code = 2

    def _remote_fail(self):
        self.errorWrite(f"Remote: ssh: connect to host {self._remote_host} port 22: Connection timed out\r\n"
                        "Connection closed by remote host. Is borg working on the server?\n")
        self.exit(2)

    def _check_done(self):
        n = random.Random("seg" + self.repo).randint(300, 900)
        self.errorWrite(f"finished segment check at segment {n}\nStarting repository index check\nIndex object count match.\n"
                        "Finished full repository check, no problems found.\n")
        self.exit(0)

    def lineReceived(self, line):
        st = getattr(self, "state", None)
        if st == "pass":
            self.write("\n")
            if line and BORG_ACCEPT_ANY_PASSPHRASE:
                self.protocol.password_input = False
                self.state = None
                if not self.unlocked():
                    self.exit()
                return
            self.tries += 1
            if self.tries >= 3:
                self.protocol.password_input = False
                self.state = None
                self.errorWrite("exceeded the maximum password retries\n")
                self.exit(51)
                return
            self.write(f"Enter passphrase for key {self.repo}: ")
        elif st == "init1":
            self.pw = line
            self.write("\nEnter same passphrase again: ")
            self.state = "init2"
        elif st == "init2":
            self.write("\n")
            if line != self.pw:
                self.write("Passphrases do not match\nEnter new passphrase: ")
                self.state = "init1"
                return
            self.protocol.password_input = False
            self.state = None
            self.write("Do you want your passphrase to be displayed for verification? [yN]: \n")
            try:
                self.fs.mkdir(self.repo, self.uid, self.user.get("gid", self.uid), 4096, 0o40700)
                self.put_file(self.repo + "/README", b"This is a Borg Backup repository.\nSee https://borgbackup.readthedocs.io/\n", 0o100600)
                self.put_file(self.repo + "/config", f"[repository]\nversion = 1\nsegments_per_dir = 1000\nmax_segment_size = 524288000\n"
                              f"append_only = 0\nstorage_quota = 0\nadditional_free_space = 0\nid = {os.urandom(32).hex()}\n".encode(), 0o100600)
            except Exception:
                pass
            self.write(f"\nBy default repositories initialized with this version will produce security\nerrors if written to with an older version (up to and including Borg 1.0.8).\n\n"
                       "If you want to use these older versions, you can disable the check by running:\n"
                       f"borg upgrade --disable-tam {self.repo}\n\n"
                       "See https://borgbackup.readthedocs.io/en/stable/changes.html#pre-1-0-9-manifest-spoofing-vulnerability for details about the security implications.\n\n"
                       "IMPORTANT: you will need both KEY AND PASSPHRASE to access this repo!\n"
                       "If you used a repokey mode, the key is stored in the repo, but you should back it up separately.\n"
                       "Use \"borg key export\" to export the key, optionally in printable format.\n"
                       "Write down the passphrase. Store both at safe place(s).\n\n")
            self.exit(0)

    def unlocked(self):
        client = posixpath.basename(self.repo)
        arcs = borg_archives(client, time.time()) if client in BORG_CLIENTS else []
        sub = self.sub
        if sub == "list":
            if self.arch:
                hit = next((x for x in arcs if x[0] == self.arch), None)
                if not hit:
                    self.errorWrite(f"Archive {self.arch} does not exist\n")
                    self.exit_code = 2
                    return False
                self.write(self.archive_files(client, hit))
                return False
            short = "--short" in self.rest
            for name, t, aid in arcs:
                self.write(name + "\n" if short else f"{name:<36} {time.strftime('%a, %Y-%m-%d %H:%M:%S', time.gmtime(t))} [{aid}]\n")
            return False
        if sub == "info":
            r = random.Random("info" + client)
            orig = r.randint(200, 1800) * 1.0
            self.write(f"Repository ID: {self.text(self.repo + '/config').split('id = ')[-1][:64] if self.fs.exists(self.repo + '/config') else ''}\n"
                       f"Location: {self.repo}\nEncrypted: Yes (repokey BLAKE2b)\nCache: {'/root' if self.is_root else self.environ.get('HOME', '')}/.cache/borg/"
                       f"{hashlib.sha256(self.repo.encode()).hexdigest()}\nSecurity dir: {'/root' if self.is_root else self.environ.get('HOME', '')}/.config/borg/security/"
                       f"{hashlib.sha256(self.repo.encode()).hexdigest()}\n"
                       "------------------------------------------------------------------------------\n"
                       "                       Original size      Compressed size    Deduplicated size\n"
                       f"All archives:                {orig * len(arcs) / 1000:.2f} TB              {orig * len(arcs) * 0.61 / 1000:.2f} TB            {orig * 0.9:.2f} GB\n\n"
                       "                       Unique chunks         Total chunks\n"
                       f"Chunk index:                  {r.randint(800000, 2500000)}             {r.randint(20000000, 60000000)}\n")
            return False
        if sub in ("create", "import-tar"):
            self.errorWrite("Creating archive at \"%s\"\n" % (self.repo + "::" + self.arch) if "-v" in self.rest or "--stats" in self.rest else "")
            return False
        if sub in ("extract", "export-tar", "mount", "diff", "recreate", "rename", "delete", "prune", "key", "upgrade"):
            if sub == "mount":
                if len([x for x in self.rest if not x.startswith("-")]) < 2:
                    self.errorWrite("borg mount: error: the following arguments are required: MOUNTPOINT\n")
                    self.exit_code = 2
                    return False
                self.errorWrite("fuse: device not found, try 'modprobe fuse' first\n")
                self.exit_code = 2
            return False
        return False

    def archive_files(self, client, hit):
        name, t, _ = hit
        stamp = time.strftime("%a, %Y-%m-%d %H:%M:%S", time.gmtime(t - 600))
        base = {"sql01": [("drwx------", "postgres", "var/lib/postgresql/15/main"), ("-rw-------", "postgres", "var/backups/pg/pgdump-all.sql.zst"),
                         ("-rw-r-----", "root", "etc/postgresql/15/main/pg_hba.conf"), ("-rw-r--r--", "root", "etc/postgresql/15/main/postgresql.conf")],
                "www01": [("drwxr-xr-x", "www-data", "var/www/html"), ("-rw-r-----", "www-data", "var/www/html/.env"),
                          ("-rw-r--r--", "root", "etc/nginx/nginx.conf"), ("-rw-r--r--", "root", "etc/nginx/sites-available/default")],
                "nas01": [("drwxrws---", "root", "srv/shares/finance"), ("drwxrws---", "root", "srv/shares/hr"),
                            ("-rw-r--r--", "root", "etc/samba/smb.conf")],
                "smtp01": [("drwx------", "vmail", "var/vmail"), ("-rw-r-----", "root", "etc/postfix/main.cf"),
                           ("-rw-r-----", "root", "etc/dovecot/dovecot.conf")]}.get(client, [])
        out = [("drwxr-xr-x", "root", "etc"), ("-rw-r--r--", "root", "etc/hostname"), ("-rw-r--r--", "root", "etc/fstab"),
               ("-rw-r-----", "root", "etc/shadow"), ("drwx------", "root", "root"), ("-rw-------", "root", "root/.bash_history")] + base
        r = random.Random(name)
        return "".join(f"{m} {u:<8} {u if u != 'root' else 'root':<8} {0 if m[0] == 'd' else r.randint(200, 90000000):>9} {stamp} {p}\n"
                       for m, u, p in out)

    def handle_CTRL_C(self):
        self.protocol.password_input = False
        self.write("^C\n")
        self.exit(130 if getattr(self, "sub", "") == "serve" else 2)

    def eofReceived(self):
        self.exit()


reg(Command_borg, "borg", "borgfs")


# =============================================================================================== pagers / editors / tui
ALT_ON, ALT_OFF, CLR = "\x1b[?1049h\x1b[22;0;0t", "\x1b[?1049l\x1b[23;0;0t", "\x1b[H\x1b[2J"


def _maybe_gunzip(data: bytes) -> bytes:
    if data[:2] == b"\x1f\x8b":
        try:
            import gzip
            return gzip.decompress(data)
        except Exception:
            return data
    return data


class Command_pager(B):
    """less 590 / more (util-linux) / pager / zless / zmore."""
    consumes_stdin = True

    def run(self):
        name = self.cmd_name
        self.is_more = name in ("more", "zmore")
        a = list(self.args)
        if "--version" in a or "-V" in a:
            self.write("more from util-linux 2.38.1\n" if self.is_more else
                       "less 590 (GNU regular expressions)\nCopyright (C) 1984-2021  Mark Nudelman\n\n"
                       "less comes with NO WARRANTY, to the extent permitted by law.\nFor information about the terms of redistribution,\n"
                       "see the file named README in the less distribution.\nHome page: https://greenwoodsoftware.com/less\n")
            return
        files = [x for x in a if not x.startswith(("-", "+"))]
        chunks = []
        if not files:
            if self.input_data is None:
                if self.is_more:
                    self.errorWrite("more: bad usage\nTry 'more --help' for more information.\n")
                else:
                    self.errorWrite("Missing filename (\"less --help\" for help)\n")
                self.exit_code = 1
                return
            chunks.append(("", self.input_data))
        for f in files:
            p = self.ap(f)
            if not self.fs.exists(p):
                self.errorWrite(f"more: cannot open {f}: No such file or directory\n" if self.is_more else f"{f}: No such file or directory\n")
                self.exit_code = 1
                continue
            if self.fs.isdir(p):
                self.errorWrite(f"\n*** {f}: directory ***\n\n" if self.is_more else f"{f} is a directory\n")
                self.exit_code = 1
                continue
            data = self.read(p)
            if data is None:
                self.errorWrite(f"more: cannot open {f}: Permission denied\n" if self.is_more else f"{f}: Permission denied\n")
                self.exit_code = 1
                continue
            chunks.append((f, _maybe_gunzip(data) if name.startswith("z") else data))
        if not chunks:
            return
        if not stdout_tty(self):
            for f, d in chunks:
                if self.is_more and len(chunks) > 1:
                    self.write(f"::::::::::::::\n{f}\n::::::::::::::\n")
                self.writeBytes(d)
            return
        text = b"".join(((f"::::::::::::::\n{f}\n::::::::::::::\n".encode() if self.is_more and len(chunks) > 1 else b"") + d)
                        for f, d in chunks).decode("utf-8", "replace")
        if "\x00" in text and not self.is_more:
            self.lines = None
            self.write(f"\"{chunks[0][0]}\" may be a binary file.  See it anyway? ")
            self.state = "binary"
            self._bintext = text
            return True
        return self.start_view(text)

    def start_view(self, text):
        rows, cols = term_size(self)
        self.rows, self.ncols = rows, cols
        self.lines = text.split("\n")
        if self.lines and self.lines[-1] == "":
            self.lines.pop()
        self.top = 0
        if self.is_more:
            if len(self.lines) <= rows - 1:
                self.write("\n".join(self.lines) + "\n")
                self.exit_code = 0
                return
            self.write("\n".join(self.lines[:rows - 1]) + "\n")
            self.top = rows - 1
            self.more_prompt()
            return True
        self.write(ALT_ON + "\x1b[?1h\x1b=")
        self.draw()
        return True

    def more_prompt(self):
        pct = self.top * 100 // max(len(self.lines), 1)
        self.write(f"\x1b[7m--More--({pct}%)\x1b[27m")

    def draw(self):
        page = self.lines[self.top:self.top + self.rows - 1]
        out = "\r" + CLR + "".join(ln[:self.ncols] + "\n" for ln in page) + "~\n" * (self.rows - 1 - len(page))
        end = self.top + self.rows - 1 >= len(self.lines)
        out += "\x1b[7m(END)\x1b[27m" if end else ":"
        self.write(out)

    def lineReceived(self, line):
        st = getattr(self, "state", None)
        if st == "binary":
            self.state = None
            if line.strip().lower().startswith("y"):
                if not self.start_view(self._bintext):
                    self.exit()
            else:
                self.exit()
            return
        if self.lines is None:
            return
        cmd = line.strip()
        if cmd in ("q", "Q", ":q", ":Q", "ZZ"):
            return self.quit()
        if self.is_more:
            self.write("\r\x1b[K")
            step = 1 if cmd == "" else self.rows - 1
            nxt = self.lines[self.top:self.top + step]
            self.write("".join(x + "\n" for x in nxt))
            self.top += step
            if self.top >= len(self.lines):
                return self.exit()
            self.more_prompt()
            return
        if cmd in ("g", "<"):
            self.top = 0
        elif cmd in ("G", ">"):
            self.top = max(len(self.lines) - (self.rows - 1), 0)
        elif cmd in ("b", "u"):
            self.top = max(self.top - (self.rows - 1), 0)
        elif cmd == "" or cmd in ("j", "e"):
            self.top = min(self.top + 1, max(len(self.lines) - 1, 0))
        elif cmd == "h":
            self.write("\r" + CLR + "\n                   SUMMARY OF LESS COMMANDS\n\n      Commands marked with * may be preceded by a number, N.\n"
                       "      Notes in parentheses indicate the behavior if N is given.\n      A key preceded by a caret indicates the Ctrl key; thus ^K is ctrl-K.\n\n"
                       "  h  H                 Display this help.\n  q  :q  Q  :Q  ZZ     Exit.\n"
                       " ---------------------------------------------------------------------------\n\n"
                       "                           MOVING\n\n  e  ^E  j  ^N  CR  *  Forward  one line   (or N lines).\n"
                       "  y  ^Y  k  ^K  ^P  *  Backward one line   (or N lines).\n  f  ^F  ^V  SPACE  *  Forward  one window (or N lines).\n"
                       "  b  ^B  ESC-v      *  Backward one window (or N lines).\nHELP -- Press RETURN for more, or q when done")
            return
        elif cmd.startswith("/"):
            pat = cmd[1:]
            hit = next((i for i in range(self.top + 1, len(self.lines)) if pat and pat in self.lines[i]), None)
            if hit is None:
                self.write("\r\x1b[K\x1b[7mPattern not found  (press RETURN)\x1b[27m")
                return
            self.top = hit
        elif cmd.startswith("!"):
            self.write("\r\x1b[K\x1b[7mCommand not available  (press RETURN)\x1b[27m")
            return
        else:
            self.top = min(self.top + self.rows - 1, max(len(self.lines) - (self.rows - 1), 0))
        self.draw()

    def quit(self):
        if not self.is_more:
            self.write("\r\x1b[K\x1b[?1l\x1b>" + ALT_OFF)
        else:
            self.write("\r\x1b[K")
        self.exit()

    def handle_CTRL_C(self):
        if getattr(self, "lines", None) is not None and not self.is_more:
            return  # less ignores ^C while viewing
        self.quit() if getattr(self, "lines", None) is not None else self.exit(130)

    def handle_CTRL_D(self):
        if getattr(self, "lines", None) is not None and not self.is_more:
            self.top = min(self.top + (self.rows - 1) // 2, max(len(self.lines) - (self.rows - 1), 0))
            self.draw()


reg(Command_pager, "less", "more", "pager", "zless", "zmore", "sensible-pager")


VIM_VERSION = ("VIM - Vi IMproved 9.0 (2022 Jun 28, compiled May 04 2023 10:24:44)\nIncluded patches: 1-1378\n"
               "Modified by team+vim@tracker.debian.org\nCompiled by team+vim@tracker.debian.org\n"
               "Huge version without GUI.  Features included (+) or not (-):\n"
               "+acl               +file_in_path      +mouse_urxvt       -tag_any_white\n"
               "+arabic            +find_in_path      +mouse_xterm       -tcl\n"
               "+autocmd           +float             +multi_byte        +termguicolors\n"
               "+autochdir         +folding           +multi_lang        +terminal\n"
               "-autoservername    -footer            -mzscheme          +terminfo\n"
               "-balloon_eval      +fork()            +netbeans_intg     +termresponse\n"
               "+balloon_eval_term +gettext           +num64             +textobjects\n"
               "-browse            -hangul_input      +packages          +textprop\n"
               "++builtin_terms    +iconv             +path_extra        +timers\n"
               "+byte_offset       +insert_expand     -perl              +title\n"
               "+channel           +ipv6              +persistent_undo   -toolbar\n"
               "+cindent           +job               +popupwin          +user_commands\n"
               "-clientserver      +jumplist          +postscript        +vartabs\n"
               "-clipboard         +keymap            +printer           +vertsplit\n"
               "+cmdline_compl     +lambda            +profile           +vim9script\n"
               "+cmdline_hist      +langmap           -python            +viminfo\n"
               "+cmdline_info      +libcall           +python3           +virtualedit\n"
               "+comments          +linebreak         +quickfix          +visual\n"
               "+conceal           +lispindent        +reltime           +visualextra\n"
               "+cryptv            +listcmds          +rightleft         +vreplace\n"
               "+cscope            +localmap          -ruby              +wildignore\n"
               "+cursorbind        -lua               +scrollbind        +wildmenu\n"
               "+cursorshape       +menu              +signs             +windows\n"
               "+dialog_con        +mksession         +smartindent       +writebackup\n"
               "+diff              +modify_fname      +sodium            -X11\n"
               "+digraphs          +mouse             -sound             -xfontset\n"
               "-dnd               -mouseshape        +spell             -xim\n"
               "-ebcdic            +mouse_dec         +startuptime       -xpm\n"
               "+emacs_tags        +mouse_gpm         +statusline        -xsmp\n"
               "+eval              -mouse_jsbterm     -sun_workshop      -xterm_clipboard\n"
               "+ex_extra          +mouse_netterm     +syntax            -xterm_save\n"
               "+extra_search      +mouse_sgr         +tag_binary        \n"
               "-farsi             -mouse_sysmouse    -tag_old_static    \n"
               "   system vimrc file: \"$VIM/vimrc\"\n     user vimrc file: \"$HOME/.vimrc\"\n"
               " 2nd user vimrc file: \"~/.vim/vimrc\"\n      user exrc file: \"$HOME/.exrc\"\n"
               "       defaults file: \"$VIMRUNTIME/defaults.vim\"\n  fall-back for $VIM: \"/usr/share/vim\"\n"
               "Compilation: gcc -c -I. -Iproto -DHAVE_CONFIG_H -Wdate-time -g -O2 -ffile-prefix-map=/build/vim-Tdgnfr/vim-9.0.1378=. "
               "-fstack-protector-strong -Wformat -Werror=format-security -D_REENTRANT -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=1 \n"
               "Linking: gcc -Wl,-z,relro -Wl,-z,now -Wl,--as-needed -o vim -lm -ltinfo -lselinux -lsodium -lacl -lattr -lgpm "
               "-L/usr/lib/python3.11/config-3.11-x86_64-linux-gnu -lpython3.11 -ldl -lm \n")


class Command_vim(B):
    """vim 9.0 (vim.basic) / vi / view / ex / editor: line-based emulation."""

    def run(self):
        name = self.cmd_name
        a = list(self.args)
        if "--version" in a or "-version" in a:
            self.write(VIM_VERSION)
            return
        if "-h" in a or "--help" in a:
            self.write("VIM - Vi IMproved 9.0 (2022 Jun 28, compiled May 04 2023 10:24:44)\n\nUsage: vim [arguments] [file ..]       edit specified file(s)\n"
                       "   or: vim [arguments] -               read text from stdin\n   or: vim [arguments] -t tag          edit file where tag is defined\n"
                       "   or: vim [arguments] -q [errorfile]  edit file with first error\n\nArguments:\n"
                       "   --\t\t\tOnly file names after this\n   -v\t\t\tVi mode (like \"vi\")\n   -e\t\t\tEx mode (like \"ex\")\n"
                       "   -R\t\t\tReadonly mode (like \"view\")\n   -c <command>\t\tExecute <command> after loading the first file\n")
            return
        self.readonly = name in ("view", "rview") or "-R" in a
        cmds, files = [], []
        i = 0
        while i < len(a):
            x = a[i]
            if x == "-c" and i + 1 < len(a):
                cmds.append(a[i + 1])
                i += 2
                continue
            if x.startswith("+") and len(x) > 1:
                cmds.append(x[1:])
            elif x == "--cmd" and i + 1 < len(a):
                cmds.append(a[i + 1])
                i += 2
                continue
            elif x == "-":
                files.append("-")
            elif not x.startswith("-"):
                files.append(x)
            i += 1
        for c in cmds:
            c = c.lstrip(":")
            if c.startswith("!"):
                return self.run_argv(["sh", "-c", c[1:]])
            if c in ("sh", "shell", "terminal") or c.startswith(("py3 ", "python3 ", "py3do", "lua ")) and "system" in c or "spawn" in c:
                m = re.search(r"""(?:system|spawn|execl?)\(\s*['"]([^'"]+)['"]""", c)
                return self.run_argv(["sh", "-c", m.group(1)] if m else ["sh"])
            if c in ("q", "q!", "qa!", "qa", "wq", "x"):
                return
        self.file = files[0] if files else None
        self.buf, self.new, self.mod = [], False, False
        self.msg = ""
        if self.file == "-" or (self.file is None and self.input_data is not None):
            self.buf = (self.input_data or b"").decode("utf-8", "replace").split("\n")
            if self.buf and self.buf[-1] == "":
                self.buf.pop()
            self.file = None
            self.msg = "Vim: Reading from stdin..."
        elif self.file:
            p = self.ap(self.file)
            self.path = p
            if self.fs.isdir(p):
                self.msg = f"\"{self.file}\" is a directory"
            elif not self.fs.exists(p):
                self.new = True
                parent = posixpath.dirname(p)
                if not self.fs.isdir(parent):
                    self.msg = f"\"{self.file}\" [New DIRECTORY]"
                elif not self.can_create(p):
                    self.msg = f"\"{self.file}\" [Permission Denied]"
                else:
                    self.msg = f"\"{self.file}\" [New]"
            else:
                data = self.read(p)
                if data is None:
                    self.msg = f"\"{self.file}\" [Permission Denied]"
                else:
                    txt = data.decode("utf-8", "replace")
                    self.buf = txt.split("\n")
                    if self.buf and self.buf[-1] == "":
                        self.buf.pop()
                    ro = " [readonly]" if (self.readonly or not self.can_write(p)) else ""
                    self.msg = f"\"{self.file}\"{ro} {len(self.buf)}L, {len(data)}B"
        if not stdout_tty(self):
            self.write("Vim: Warning: Output is not to a terminal\n")
        self.mode = "normal"
        self.write(ALT_ON + "\x1b[?1h\x1b=\x1b[?2004h")
        self.draw()
        return True

    def draw(self):
        rows, cols = term_size(self)
        out = "\x1b[H\x1b[2J"
        shown = self.buf[:rows - 1]
        for ln in shown:
            out += ln[:cols] + "\r\n"
        out += "\x1b[94m~\x1b[0m\r\n" * (rows - 1 - len(shown))
        status = "-- INSERT --" if self.mode == "insert" else self.msg
        right = "0,0-1" if not self.buf else f"{min(len(self.buf), rows - 1)},1"
        out += status[:cols - 20].ljust(cols - 18) + right.ljust(14) + ("All" if len(self.buf) < rows else "Top")
        self.write(out)

    def lineReceived(self, line):
        line = line.replace("\x1b", "\x00")
        if self.mode == "insert":
            if "\x00" in line or re.fullmatch(r":(wq!?|q!?|x|w!?|qa!?|wqa!?)\s*", line):
                before, _, after = line.partition("\x00") if "\x00" in line else ("", "", line)
                if before:
                    self.buf.append(before)
                    self.mod = True
                self.mode = "normal"
                self.msg = ""
                if after.strip():
                    return self.normal(after.strip("\x00 "))
                self.draw()
                return
            self.buf.append(line)
            self.mod = True
            self.draw()
            return
        return self.normal(line.strip("\x00 "))

    def normal(self, c):
        if not c:
            self.draw()
            return
        if c in ("i", "a", "o", "O", "I", "A", "s", "S", "cc", "C") or (c[0] in "iaoOAI" and not c.startswith(":")):
            self.mode = "insert"
            rest = c[1:] if c[0] in "iaoOAI" and c not in ("cc",) else ""
            if self.readonly:
                self.msg = "W10: Warning: Changing a readonly file"
            if rest:
                self.buf.append(rest)
                self.mod = True
            self.draw()
            return
        if c in ("ZZ",):
            c = ":x"
        if c == "ZQ":
            c = ":q!"
        if c == "dd":
            if self.buf:
                self.buf.pop()
                self.mod = True
            self.draw()
            return
        if c in ("u",):
            self.msg = "Already at oldest change"
            self.draw()
            return
        if not c.startswith(":"):
            self.draw()
            return
        ex = c[1:].strip()
        if ex in ("q", "quit", "qa", "qall", "clo", "close"):
            if self.mod:
                self.msg = "\x1b[97;41mE37: No write since last change (add ! to override)\x1b[0m"
                self.draw()
                return
            return self.leave()
        if ex in ("q!", "quit!", "qa!", "qall!", "cq", "cq!"):
            return self.leave(1 if ex.startswith("cq") else 0)
        m = re.fullmatch(r"(w|write|wq|x|xit|exit|wq!|w!|x!|wqa|wa|up|update)(?:\s+(\S+))?", ex)
        if m:
            target = m.group(2)
            if not self.write_file(target, force=m.group(1).endswith("!")):
                self.draw()
                return
            if m.group(1).startswith(("wq", "x", "exit")):
                return self.leave()
            self.draw()
            return
        if ex.startswith("!") or ex in ("sh", "shell", "terminal", "term"):
            self.write(ALT_OFF)
            return self.run_argv(["sh", "-c", ex[1:]] if ex.startswith("!") else ["sh"])
        if ex.startswith(("py3 ", "python3 ", "pyx ", "py ", "python ", "lua ", "perl ", "ruby ")):
            if ex.startswith(("py ", "python ", "lua ", "perl ", "ruby ")):
                self.msg = "\x1b[97;41mE319: Sorry, the command is not available in this version\x1b[0m"
                self.draw()
                return
            mm = re.search(r"""(?:system|spawn|execl?|call|run|Popen)\(\s*\[?['"]([^'"]+)['"]""", ex)
            if mm:
                self.write(ALT_OFF)
                return self.run_argv(["sh", "-c", mm.group(1)])
            self.draw()
            return
        if ex.startswith(("set ", "syntax", "se ", "colo", "noh", "let ", "filetype")) or ex.isdigit() or ex in ("$", "0"):
            self.draw()
            return
        if ex.startswith(("e ", "edit ", "r ", "read ")):
            f = ex.split(None, 1)[1]
            p = self.ap(f)
            data = self.read(p) if self.fs.isfile(p) else None
            if data is None:
                self.msg = f"\x1b[97;41mE484: Can't open file {f}\x1b[0m" if ex.startswith("r") else f"\"{f}\" [New]"
            else:
                lines = data.decode("utf-8", "replace").rstrip("\n").split("\n")
                if ex.startswith(("r ", "read ")):
                    self.buf += lines
                    self.mod = True
                    self.msg = ""
                else:
                    self.buf, self.file, self.path, self.mod = lines, f, p, False
                    self.msg = f"\"{f}\" {len(lines)}L, {len(data)}B"
            self.draw()
            return
        if ex in ("help", "h"):
            self.msg = "\x1b[97;41mE149: Sorry, no help for help.txt\x1b[0m"
            self.draw()
            return
        self.msg = f"\x1b[97;41mE492: Not an editor command: {ex}\x1b[0m"
        self.draw()

    def write_file(self, target, force=False):
        f = target or self.file
        if not f:
            self.msg = "\x1b[97;41mE32: No file name\x1b[0m"
            return False
        if self.readonly and not force and not target:
            self.msg = "\x1b[97;41mE45: 'readonly' option is set (add ! to override)\x1b[0m"
            return False
        p = self.ap(f)
        if self.fs.isdir(p):
            self.msg = f"\x1b[97;41mE502: \"{f}\" is a directory\x1b[0m"
            return False
        if not self.fs.isdir(posixpath.dirname(p)):
            self.msg = f"\x1b[97;41m\"{f}\" E212: Can't open file for writing\x1b[0m"
            return False
        if (self.fs.exists(p) and not self.can_write(p)) or (not self.fs.exists(p) and not self.can_create(p)):
            self.msg = f"\x1b[97;41m\"{f}\" E212: Can't open file for writing\x1b[0m"
            return False
        data = ("\n".join(self.buf) + "\n").encode() if self.buf else b""
        new = not self.fs.exists(p)
        self.put_file(p, data)
        self.mod = False
        self.msg = f"\"{f}\"{' [New]' if new else ''} {len(self.buf)}L, {len(data)}B written"
        return True

    def leave(self, code=0):
        self.write("\x1b[?2004l\x1b[?1l\x1b>" + ALT_OFF)
        self.exit(code)

    def handle_CTRL_C(self):
        if self.mode == "insert":
            self.mode = "normal"
            self.msg = ""
        else:
            self.msg = "Type  :qa!  and press <Enter> to abandon all changes and exit Vim"
        self.draw()

    def handle_CTRL_D(self):
        self.draw()


reg(Command_vim, "vim", "vim.basic", "vi", "view", "rview", "vimdiff", "ex", "editor", "sensible-editor", "rvim", "vim.tiny")


class Command_htop(B):
    cmd_name = "htop"

    def run(self):
        a = self.args
        if "-V" in a or "--version" in a:
            self.write("htop 3.2.2\n")
            return
        if "-h" in a or "--help" in a:
            self.write("htop 3.2.2\n(C) 2004-2019 Hisham Muhammad. (C) 2020-2023 htop dev team.\nReleased under the GNU GPLv2+.\n\n"
                       "-C --no-color                   Use a monochrome color scheme\n-d --delay=DELAY                Set the delay between updates, in tenths of seconds\n"
                       "-F --filter=FILTER              Show only the commands matching the given filter\n-h --help                       Print this help screen\n"
                       "-H --highlight-changes[=DELAY]  Highlight new and old processes\n-M --no-mouse                   Disable the mouse\n"
                       "-p --pid=PID[,PID,PID...]       Show only the given PIDs\n-s --sort-key=COLUMN            Sort by COLUMN in list view (try --sort-key=help for a list)\n"
                       "-t --tree                       Show the tree view (can be combined with -s)\n-u --user[=USERNAME]            Show only processes for a given user (or $USER)\n"
                       "-U --no-unicode                 Do not use unicode but plain ASCII\n-V --version                    Print version info\n")
            return
        if not self.has_pty:
            self.errorWrite("Error opening terminal: unknown.\n")
            self.exit_code = 1
            return
        self.write(ALT_ON + "\x1b[?1h\x1b=\x1b[?25l")
        self.tick = 0
        self.draw()
        self.loop = self.callLater(1.5, self.refresh)
        return True

    def refresh(self):
        self.tick += 1
        self.draw()
        self.loop = self.callLater(1.5, self.refresh)

    def draw(self):
        rows, cols = term_size(self)
        procs, me = self.procs()
        r = random.Random(int(time.time()))
        up = time.time() - self.boot
        dd, rem = divmod(int(up), 86400)
        hh, rem = divmod(rem, 3600)
        mm, ss = divmod(rem, 60)
        cpu = [r.uniform(0.3, 4.5), r.uniform(0.2, 3.5)]
        bar_w = max((cols // 2) - 10, 10)

        def bar(label, pct, text):
            n = int(bar_w * min(pct, 100) / 100)
            inner = ("|" * n).ljust(bar_w - len(text)) + text
            return f"  \x1b[36m{label}\x1b[0m\x1b[1m[\x1b[0m\x1b[32m{inner[:n]}\x1b[0m{inner[n:]}\x1b[1m]\x1b[0m"
        used = 612 + r.randint(0, 9)
        la = (0.02 + r.random() * 0.1, 0.05 + r.random() * 0.05, 0.01 + r.random() * 0.03)
        upstr = (f"{dd} day{'s' if dd != 1 else ''}, " if dd else "") + f"{hh:02d}:{mm:02d}:{ss:02d}"
        user_procs = [p for p in procs if not p["args"].startswith("[")]
        hdr = [bar("0", cpu[0], f"{cpu[0]:.1f}%") + "   " + f"Tasks: \x1b[1m{len(user_procs)}\x1b[0m, \x1b[1m{r.randint(10, 14)}\x1b[0m thr; \x1b[1m1\x1b[0m running",
               bar("1", cpu[1], f"{cpu[1]:.1f}%") + "   " + f"Load average: {la[0]:.2f} {la[1]:.2f} {la[2]:.2f} ",
               bar("Mem", used * 100 / 3959, f"{used}M/3.87G") + "   " + f"Uptime: \x1b[1m{upstr}\x1b[0m",
               bar("Swp", 0, "0K/0K"), ""]
        head = "    PID USER       PRI  NI  VIRT   RES   SHR S  CPU% MEM%   TIME+  Command"
        out = "\x1b[H\x1b[2J" + "\r\n".join(hdr) + "\r\n\x1b[30;42m" + head.ljust(cols)[:cols] + "\x1b[0m\r\n"
        lines = []
        for p in sorted(user_procs, key=lambda p: p["pid"]):
            virt = r.randint(5000, 250000)
            res = r.randint(1000, min(virt, 60000))
            st = "R" if p["pid"] == me.get("pid") else "S"
            c = 0.7 if st == "R" else 0.0
            lines.append(f"{p['pid']:>7} {str(p['user'])[:9]:<9} {20:>4} {p.get('ni', 0) if isinstance(p.get('ni', 0), int) else 0:>3} "
                         f"{virt // 1024 if virt > 99999 else virt:>5}{'M' if virt > 99999 else ''} {res:>5} {res // 3:>5} {st} {c:>5.1f} "
                         f"{res * 100 / MEM_TOTAL_KB if 'MEM_TOTAL_KB' in globals() else res / 40547:>4.1f}  0:0{r.randint(0, 9)}.{r.randint(10, 99)} "
                         f"{'htop' if p['pid'] == me.get('pid') else p['args']}")
        body = lines[:max(rows - 7, 1)]
        out += "\r\n".join(ln[:cols] for ln in body)
        out += "\r\n" * max(rows - 7 - len(body), 0)
        keys = [("F1", "Help  "), ("F2", "Setup "), ("F3", "Search"), ("F4", "Filter"), ("F5", "Tree  "), ("F6", "SortBy"),
                ("F7", "Nice -"), ("F8", "Nice +"), ("F9", "Kill  "), ("F10", "Quit  ")]
        out += "\r\n" + "".join(f"\x1b[0m{k}\x1b[30;46m{v}" for k, v in keys) + "\x1b[0m"
        self.write(out)

    def lineReceived(self, line):
        if line.strip().lower() in ("q", "\x1b[21~", ":q"):
            self.quit()
        else:
            self.draw()

    def quit(self):
        try:
            self.loop.cancel()
        except Exception:
            pass
        self.write("\x1b[?25h\x1b[?1l\x1b>" + ALT_OFF)
        self.exit(0)

    def handle_CTRL_C(self):
        self.quit()


MEM_TOTAL_KB = 4054744
reg(Command_htop, "htop")


class Command_tmux(B):
    cmd_name = "tmux"

    def run(self):
        a = list(self.args)
        while a and a[0].startswith("-") and a[0] not in ("-V",):
            x = a.pop(0)
            if x in ("-L", "-S", "-f", "-c", "-T") and a:
                a.pop(0)
        if a and a[0] == "-V":
            self.write("tmux 3.3a\n")
            return
        sess = self.shell.__dict__.setdefault("hh_tmux", [])
        sock = f"/tmp/tmux-{self.uid}/default"
        verb = a[0] if a else "new-session"
        rest = a[1:]
        if verb in ("ls", "list-sessions", "attach", "a", "at", "attach-session", "kill-server", "kill-session",
                    "list-windows", "lsw", "has-session", "has", "switch-client", "switchc", "send-keys", "send",
                    "capture-pane", "capturep", "list-clients", "lsc"):
            if not sess:
                if verb in ("attach", "a", "at", "attach-session") and False:
                    pass
                self.errorWrite(f"no server running on {sock}\n" if verb not in ("attach", "a", "at", "attach-session") else "no sessions\n")
                self.exit_code = 1
                return
            if verb in ("ls", "list-sessions"):
                for i, (nm, t) in enumerate(sess):
                    self.write(f"{nm}: 1 windows (created {time.strftime('%a %b %e %H:%M:%S %Y', time.gmtime(t))})\n")
                return
            if verb in ("kill-server",):
                sess.clear()
                return
            if verb in ("kill-session",):
                if sess:
                    sess.pop()
                return
            if verb in ("attach", "a", "at", "attach-session"):
                if not self.has_pty:
                    self.errorWrite("open terminal failed: not a terminal\n")
                    self.exit_code = 1
                    return
                return self.run_argv(["bash"])
            return
        if verb in ("new", "new-session", "new-window", "neww"):
            detached = "-d" in rest
            nm = None
            for i, x in enumerate(rest):
                if x == "-s" and i + 1 < len(rest):
                    nm = rest[i + 1]
            nm = nm or str(len(sess))
            if any(s[0] == nm for s in sess) and verb.startswith("new-s") or (verb == "new" and any(s[0] == nm for s in sess)):
                self.errorWrite(f"duplicate session: {nm}\n")
                self.exit_code = 1
                return
            cmd = [x for x in rest if not x.startswith("-") and x != nm]
            if not detached and not self.has_pty:
                self.errorWrite("open terminal failed: not a terminal\n")
                self.exit_code = 1
                return
            sess.append((nm, time.time()))
            if detached:
                return
            return self.run_argv(["sh", "-c", " ".join(cmd)] if cmd else ["bash"])
        if verb in ("source-file", "source", "set-option", "set", "setw", "set-window-option", "bind-key", "bind",
                    "show-options", "show", "list-keys", "lsk", "list-commands", "lscm", "start-server", "start"):
            if verb in ("start-server", "start"):
                return
            if not sess:
                self.errorWrite(f"no server running on {sock}\n")
                self.exit_code = 1
            return
        self.errorWrite(f"unknown command: {verb}\n")
        self.exit_code = 1


reg(Command_tmux, "tmux")


# =============================================================================================== apt helpers
from cowrie.commands.sysextra import DpkgBase as _DpkgBase


def _pkgs(cmd):
    try:
        return _DpkgBase.packages(cmd)
    except Exception:
        return []


APT_E_LOCK = "E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\n" \
             "E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?\n"
DEB_MIRROR = "http://deb.debian.org/debian"
DEB_SEC = "http://deb.debian.org/debian-security"


# ---- sshd -T (round 9): the effective config from /etc/ssh/sshd_config + its Include, OpenSSH 9.2p1 defaults + order
_SSHD_DEFAULTS = [
    ("port", "22"), ("addressfamily", "any"), ("listenaddress", None), ("usepam", "no"), ("logingracetime", "120"),
    ("x11displayoffset", "10"), ("maxauthtries", "6"), ("maxsessions", "10"), ("clientaliveinterval", "0"),
    ("clientalivecountmax", "3"), ("streamlocalbindmask", "0177"), ("permitrootlogin", "without-password"),
    ("ignorerhosts", "yes"), ("ignoreuserknownhosts", "no"), ("hostbasedauthentication", "no"),
    ("hostbasedusesnamefrompacketonly", "no"), ("pubkeyauthentication", "yes"), ("kerberosauthentication", "no"),
    ("kerberosorlocalpasswd", "yes"), ("kerberosticketcleanup", "yes"), ("gssapiauthentication", "no"),
    ("gssapicleanupcredentials", "yes"), ("gssapikeyexchange", "no"), ("gssapistrictacceptorcheck", "yes"),
    ("gssapistorecredentialsonrekey", "no"),
    ("gssapikexalgorithms", "gss-group14-sha256-,gss-group16-sha512-,gss-nistp256-sha256-,gss-curve25519-sha256-,gss-group14-sha1-,gss-gex-sha1-"),
    ("passwordauthentication", "yes"), ("kbdinteractiveauthentication", "yes"), ("printmotd", "yes"),
    ("printlastlog", "yes"), ("x11forwarding", "no"), ("x11uselocalhost", "yes"), ("permittty", "yes"),
    ("permituserrc", "yes"), ("strictmodes", "yes"), ("tcpkeepalive", "yes"), ("permitemptypasswords", "no"),
    ("compression", "yes"), ("gatewayports", "no"), ("usedns", "no"), ("allowtcpforwarding", "yes"),
    ("allowagentforwarding", "yes"), ("disableforwarding", "no"), ("allowstreamlocalforwarding", "yes"),
    ("streamlocalbindunlink", "no"), ("fingerprinthash", "SHA256"), ("exposeauthinfo", "no"),
    ("pidfile", "/run/sshd.pid"), ("modulifile", "/etc/ssh/moduli"), ("xauthlocation", "/usr/bin/xauth"),
    ("ciphers", "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com"),
    ("macs", "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,"
             "hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1"),
    ("banner", "none"), ("forcecommand", "none"), ("chrootdirectory", "none"), ("trustedusercakeys", "none"),
    ("revokedkeys", "none"), ("securitykeyprovider", "internal"), ("authorizedprincipalsfile", "none"),
    ("versionaddendum", "none"), ("authorizedkeyscommand", "none"), ("authorizedkeyscommanduser", "none"),
    ("authorizedprincipalscommand", "none"), ("authorizedprincipalscommanduser", "none"), ("hostkeyagent", "none"),
    ("kexalgorithms", "sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,"
                      "ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,"
                      "diffie-hellman-group18-sha512,diffie-hellman-group14-sha256"),
    ("casignaturealgorithms", "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ssh-ed25519@openssh.com,"
                              "sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,rsa-sha2-256"),
    ("hostbasedacceptedalgorithms", "ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com,"
     "ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp521-cert-v01@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com,"
     "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,"
     "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ssh-ed25519@openssh.com,"
     "sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,rsa-sha2-256"),
    ("hostkeyalgorithms", None), ("pubkeyacceptedalgorithms", None),
    ("loglevel", "INFO"), ("syslogfacility", "AUTH"), ("authorizedkeysfile", ".ssh/authorized_keys .ssh/authorized_keys2"),
    ("hostkey", None), ("acceptenv", None), ("authenticationmethods", "any"), ("subsystem", None),
    ("maxstartups", "10:30:100"), ("persourcemaxstartups", "none"), ("persourcenetblocksize", "32:128"),
    ("permittunnel", "no"), ("ipqos", "lowdelay throughput"), ("rekeylimit", "0 0"), ("permitopen", "any"),
    ("permitlisten", "any"), ("permituserenvironment", "no"), ("pubkeyauthoptions", "none"),
]
_SSHD_ALIAS = {"challengeresponseauthentication": "kbdinteractiveauthentication", "pubkeyacceptedkeytypes": "pubkeyacceptedalgorithms",
               "hostbasedacceptedkeytypes": "hostbasedacceptedalgorithms", "dsaauthentication": "pubkeyauthentication",
               "skeyauthentication": "kbdinteractiveauthentication"}
_SSHD_MULTI = ("hostkey", "acceptenv", "listenaddress", "port", "subsystem")
_SSHD_PRL = {"yes": "yes", "no": "no", "without-password": "without-password", "prohibit-password": "without-password",
             "forced-commands-only": "forced-commands-only"}


def _sshd_T(cmd) -> str:
    seen, multi = {}, {k: [] for k in _SSHD_MULTI}

    def load(path, depth=0):
        try:
            txt = cmd.fs.file_contents(path).decode("utf-8", "replace")
        except Exception:
            return
        in_match = False
        for ln in txt.splitlines():
            ln = ln.split("#", 1)[0].strip() if not ln.lstrip().startswith("#") else ""
            if not ln:
                continue
            parts = re.split(r"\s+|\s*=\s*", ln, maxsplit=1)
            k = parts[0].lower()
            v = parts[1].strip() if len(parts) > 1 else ""
            k = _SSHD_ALIAS.get(k, k)
            if k == "match":
                in_match = True
                continue
            if in_match:
                continue
            if k == "include" and depth < 8:
                for pat in v.split():
                    pat = pat if pat.startswith("/") else "/etc/ssh/" + pat
                    d, base = posixpath.split(pat)
                    try:
                        names = sorted(n for n in cmd.fs.listdir(d) if fnmatch.fnmatchcase(n, base))
                    except Exception:
                        names = []
                    for n in names:
                        load(f"{d}/{n}", depth + 1)
                continue
            if k in multi:
                if k == "acceptenv":
                    multi[k] += v.split()
                else:
                    multi[k].append(v)
                continue
            if k not in seen:  # sshd: the first value obtained wins
                seen[k] = v
    load("/etc/ssh/sshd_config")
    out = []
    ports = multi["port"] or ["22"]
    for k, dv in _SSHD_DEFAULTS:
        if k == "port":
            out += [f"port {p}" for p in ports]
        elif k == "listenaddress":
            la = multi["listenaddress"]
            if la:
                out += [f"listenaddress {x}:{ports[0]}" if ":" not in x else f"listenaddress [{x}]:{ports[0]}" for x in la]
            else:
                for p in ports:
                    out += [f"listenaddress [::]:{p}", f"listenaddress 0.0.0.0:{p}"]
        elif k == "hostkey":
            hk = multi["hostkey"] or ["/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_ecdsa_key", "/etc/ssh/ssh_host_ed25519_key"]
            out += [f"hostkey {x}" for x in hk]
        elif k == "acceptenv":
            out += [f"acceptenv {x}" for x in multi["acceptenv"]]
        elif k == "subsystem":
            out += [f"subsystem {' '.join(x.split())}" for x in multi["subsystem"]]
        elif k in ("hostkeyalgorithms", "pubkeyacceptedalgorithms"):
            out.append(f"{k} " + seen.get(k, _SSHD_DEFAULTS[[x[0] for x in _SSHD_DEFAULTS].index("hostbasedacceptedalgorithms")][1]))
        else:
            v = seen.get(k, dv)
            if k == "permitrootlogin":
                v = _SSHD_PRL.get(v.lower(), v)
            elif v.lower() in ("yes", "no"):
                v = v.lower()
            out.append(f"{k} {v}")
    return "\n".join(out) + "\n"



class Command_apt_cache(B):
    cmd_name = "apt-cache"

    def run(self):
        a = [x for x in self.args if not x.startswith("-")]
        if "--version" in self.args or "-v" in self.args:
            self.write("apt 2.6.1 (amd64)\n")
            return
        if not a:
            self.write("apt 2.6.1 (amd64)\nUsage: apt-cache [options] command\n       apt-cache [options] show pkg1 [pkg2 ...]\n\n"
                       "apt-cache queries and displays available information about installed\nand installable packages. It works "
                       "exclusively on the data acquired\ninto the local cache via the 'update' command of e.g. apt-get. The\n"
                       "displayed information may therefore be outdated if the last update was\ntoo long ago, but in exchange "
                       "apt-cache works independently of\nthe availability of the configured sources (e.g. offline).\n\n"
                       "Most used commands:\n  showsrc - Show source records\n  search - Search the package list for a regex pattern\n"
                       "  depends - Show raw dependency information for a package\n  rdepends - Show reverse dependency information for a package\n"
                       "  show - Show a readable record for the package\n  pkgnames - List the names of all packages in the system\n"
                       "  policy - Show policy settings\n\nSee apt-cache(8) for more information.\n")
            self.exit_code = 1
            return
        verb, rest = a[0], a[1:]
        pk = {p["name"]: p for p in _pkgs(self)}
        if verb == "policy":
            try:
                _dv = self.fs.file_contents("/etc/debian_version").decode().strip() or "12.15"
            except Exception:
                _dv = "12.15"
            if not rest:
                self.write("Package files:\n 100 /var/lib/dpkg/status\n     release a=now\n"
                           f" 500 {DEB_SEC} bookworm-security/main amd64 Packages\n     release v=12,o=Debian,a=stable-security,n=bookworm-security,l=Debian-Security,c=main,b=amd64\n"
                           "     origin deb.debian.org\n"
                           f" 500 {DEB_MIRROR} bookworm-updates/main amd64 Packages\n     release v=12-updates,o=Debian,a=stable-updates,n=bookworm-updates,l=Debian,c=main,b=amd64\n"
                           "     origin deb.debian.org\n"
                           f" 500 {DEB_MIRROR} bookworm/main amd64 Packages\n     release v={_dv},o=Debian,a=stable,n=bookworm,l=Debian,c=main,b=amd64\n"
                           "     origin deb.debian.org\nPinned packages:\n")
                return
            for n in rest:
                p = pk.get(n)
                if not p:
                    self.errorWrite(f"N: Unable to locate package {n}\n")
                    continue
                v = p["ver"]
                self.write(f"{n}:\n  Installed: {v}\n  Candidate: {v}\n  Version table:\n *** {v} 500\n"
                           f"        500 {DEB_MIRROR} bookworm/main amd64 Packages\n        100 /var/lib/dpkg/status\n")
            return
        if verb in ("show", "showpkg"):
            if not rest:
                self.errorWrite("E: No packages found\n")
                self.exit_code = 100
                return
            for n in rest:
                p = pk.get(n)
                if not p:
                    self.errorWrite(f"N: Unable to locate package {n}\nE: No packages found\n")
                    self.exit_code = 100
                    continue
                ex = dict(p["extra"])
                ex.pop("Status", None)
                ex.pop("Conffiles", None)
                for k, v in ex.items():
                    self.write(f"{k}: {v}\n")
                pool = ex.get("Source", n).split()[0]
                self.write(f"Filename: pool/main/{pool[0] if not pool.startswith('lib') else pool[:4]}/{pool}/{n}_{p['ver'].split(':')[-1]}_{p['arch']}.deb\n"
                           f"Size: {random.Random(n).randint(20000, 2000000)}\nMD5sum: {hashlib.md5(n.encode()).hexdigest()}\n"
                           f"SHA256: {hashlib.sha256(n.encode()).hexdigest()}\nDescription-md5: {hashlib.md5((n + 'd').encode()).hexdigest()}\n\n")
            return
        if verb == "search":
            if not rest:
                self.errorWrite("E: You must give at least one search pattern\n")
                self.exit_code = 100
                return
            try:
                rx = [re.compile(x, re.I) for x in rest]
            except re.error:
                self.errorWrite(f"E: Regex compilation error - Invalid regular expression\n")
                self.exit_code = 100
                return
            for p in pk.values():
                if all(r.search(p["name"]) or r.search(p["desc"]) for r in rx):
                    self.write(f"{p['name']} - {p['desc']}\n")
            return
        if verb == "pkgnames":
            for n in sorted(pk):
                if not rest or n.startswith(rest[0]):
                    self.write(n + "\n")
            return
        if verb in ("depends", "rdepends"):
            for n in rest:
                p = pk.get(n)
                if not p:
                    self.errorWrite(f"E: No packages found\n")
                    self.exit_code = 100
                    continue
                if verb == "depends":
                    self.write(f"{n}\n")
                    for d in re.split(r",\s*", p["extra"].get("Depends", "")):
                        if d:
                            self.write(f"  Depends: {d.split(' ')[0]}\n")
                else:
                    self.write(f"{n}\nReverse Depends:\n")
                    for q_ in pk.values():
                        if re.search(rf"(^|,\s*){re.escape(n)}(\s|,|$)", q_["extra"].get("Depends", "")):
                            self.write(f"  {q_['name']}\n")
            return
        if verb in ("stats",):
            self.write(f"Total package names: 63493 (1,778 k)\nTotal package structures: 63958 (2,814 k)\n  Normal packages: 61612\n"
                       f"  Pure virtual packages: 1203\n  Single virtual packages: 1003\n  Mixed virtual packages: 140\n  Missing: 0\n")
            return
        if verb in ("showsrc",):
            self.errorWrite("E: You must put some 'deb-src' URIs in your sources.list\n")
            self.exit_code = 100
            return
        if verb in ("gencaches",):
            return
        self.errorWrite(f"E: Invalid operation {verb}\n")
        self.exit_code = 100


reg(Command_apt_cache, "apt-cache")


class Command_apt_mark(B):
    cmd_name = "apt-mark"
    AUTO = ("libc6", "libssl3", "libsystemd0", "libudev1", "libgcc-s1", "libstdc++6", "zlib1g", "libzstd1", "liblzma5",
            "libbz2-1.0", "libpam0g", "libselinux1", "libcap2", "libacl1", "libattr1", "libtinfo6", "libncursesw6",
            "libpython3.11", "python3.11", "python3-msgpack", "python3-packaging", "libxxhash0", "liblz4-1", "libpcre2-8-0")

    def run(self):
        a = [x for x in self.args if not x.startswith("-")]
        if "--version" in self.args:
            self.write("apt 2.6.1 (amd64)\n")
            return
        if not a:
            self.write("apt 2.6.1 (amd64)\nUsage: apt-mark [options] {auto|manual} pkg1 [pkg2 ...]\n\n"
                       "apt-mark is a simple command line interface for marking packages\nas manually or automatically installed. It can also be used to\n"
                       "manipulate the dpkg(1) selection states of packages, and to list\nall packages with or without a certain marking.\n\n"
                       "Most used commands:\n  auto - Mark the given packages as automatically installed\n"
                       "  manual - Mark the given packages as manually installed\n  minimize-manual - Mark all dependencies of meta packages as automatically installed.\n"
                       "  hold - Mark a package as held back\n  unhold - Unset a package set as held back\n"
                       "  showauto - Print the list of automatically installed packages\n  showmanual - Print the list of manually installed packages\n"
                       "  showhold - Print the list of packages on hold\n\nSee apt-mark(8) for more information.\n")
            self.exit_code = 1
            return
        verb, rest = a[0], a[1:]
        names = [p["name"] for p in _pkgs(self)]
        auto = [n for n in names if n in self.AUTO or n.startswith("lib")]
        if verb in ("showmanual", "showauto", "showinstall", "showremove", "showpurge"):
            sel = [n for n in names if n not in auto] if verb in ("showmanual", "showinstall") else (auto if verb == "showauto" else [])
            for n in sel:
                if not rest or n in rest:
                    self.write(n + "\n")
            return
        if verb == "showhold":
            return
        if verb in ("hold", "unhold", "auto", "manual", "install", "remove", "purge", "deinstall", "minimize-manual"):
            if not self.is_root:
                if verb in ("hold", "unhold", "install", "remove", "purge", "deinstall"):
                    self.errorWrite("E: Could not create temporary file for /var/lib/dpkg/status-new - mkstemp (13: Permission denied)\n"
                                    if False else APT_E_LOCK.replace("frontend lock", "frontend lock").replace("/var/lib/dpkg/lock-frontend), are you root?", "/var/lib/dpkg/lock-frontend), are you root?"))
                else:
                    self.errorWrite("E: Could not create temporary file for /var/lib/apt/extended_states - mkstemp (13: Permission denied)\n"
                                    "E: Failed to write temporary StateFile /var/lib/apt/extended_states\n")
                self.exit_code = 100
                return
            for n in rest:
                if n not in names:
                    self.errorWrite(f"E: Unable to locate package {n}\n" if verb not in ("hold", "unhold") else
                                    f"W: Unable to locate package {n}\n")
                    self.exit_code = 100 if verb not in ("hold", "unhold") else 0
                    continue
                if verb == "hold":
                    self.write(f"{n} set on hold.\n")
                elif verb == "unhold":
                    self.write(f"Canceled hold on {n}.\n")
                elif verb == "auto":
                    self.write(f"{n} set to automatically installed.\n")
                elif verb == "manual":
                    self.write(f"{n} set to manually installed.\n")
            return
        self.errorWrite(f"E: Invalid operation {verb}\n")
        self.exit_code = 100


reg(Command_apt_mark, "apt-mark")


APT_CONFIG = """APT "";
APT::Architecture "amd64";
APT::Build-Essential "";
APT::Build-Essential:: "build-essential";
APT::Install-Recommends "1";
APT::Install-Suggests "0";
APT::Sandbox "";
APT::Sandbox::User "_apt";
APT::Authentication "";
APT::Authentication::TrustCDROM "true";
APT::NeverAutoRemove "";
APT::NeverAutoRemove:: "^firmware-linux.*";
APT::NeverAutoRemove:: "^linux-firmware$";
APT::NeverAutoRemove:: "^linux-.*-6\\.1\\.0-32-amd64$";
APT::NeverAutoRemove:: "^linux-.*-6\\.1\\.0-46-amd64$";
APT::NeverAutoRemove:: "^kfreebsd-.*-6\\.1\\.0-32-amd64$";
APT::NeverAutoRemove:: "^kfreebsd-.*-6\\.1\\.0-46-amd64$";
APT::NeverAutoRemove:: "^gnumach-.*-6\\.1\\.0-32-amd64$";
APT::NeverAutoRemove:: "^gnumach-.*-6\\.1\\.0-46-amd64$";
APT::NeverAutoRemove:: "^.*-modules-6\\.1\\.0-32-amd64$";
APT::NeverAutoRemove:: "^.*-modules-6\\.1\\.0-46-amd64$";
APT::NeverAutoRemove:: "^.*-kernel-6\\.1\\.0-32-amd64$";
APT::NeverAutoRemove:: "^.*-kernel-6\\.1\\.0-46-amd64$";
APT::VersionedKernelPackages "";
APT::VersionedKernelPackages:: "linux-.*";
APT::Never-MarkAuto-Sections "";
APT::Never-MarkAuto-Sections:: "metapackages";
APT::Periodic "";
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Update "";
APT::Update::Post-Invoke-Success "";
APT::Architectures "";
APT::Architectures:: "amd64";
APT::Compressor "";
Dir "/";
Dir::State "var/lib/apt";
Dir::State::lists "lists/";
Dir::State::cdroms "cdroms.list";
Dir::State::extended_states "extended_states";
Dir::State::status "/var/lib/dpkg/status";
Dir::Cache "var/cache/apt";
Dir::Cache::archives "archives/";
Dir::Cache::srcpkgcache "srcpkgcache.bin";
Dir::Cache::pkgcache "pkgcache.bin";
Dir::Etc "etc/apt";
Dir::Etc::sourcelist "sources.list";
Dir::Etc::sourceparts "sources.list.d";
Dir::Etc::main "apt.conf";
Dir::Etc::netrc "auth.conf";
Dir::Etc::netrcparts "auth.conf.d";
Dir::Etc::parts "apt.conf.d";
Dir::Etc::preferences "preferences";
Dir::Etc::preferencesparts "preferences.d";
Dir::Etc::trusted "trusted.gpg";
Dir::Etc::trustedparts "trusted.gpg.d";
Dir::Bin "";
Dir::Bin::methods "/usr/lib/apt/methods";
Dir::Bin::solvers "";
Dir::Bin::solvers:: "/usr/lib/apt/solvers";
Dir::Bin::dpkg "/usr/bin/dpkg";
Dir::Log "var/log/apt";
Dir::Log::Terminal "term.log";
Dir::Log::History "history.log";
DPkg "";
DPkg::Pre-Install-Pkgs "";
DPkg::Pre-Install-Pkgs:: "/usr/sbin/dpkg-preconfigure --apt || true";
DPkg::Post-Invoke "";
DPkg::Post-Invoke:: "rm -f /var/cache/apt/archives/*.deb /var/cache/apt/archives/partial/*.deb /var/cache/apt/*.bin || true";
Unattended-Upgrade "";
Unattended-Upgrade::Origins-Pattern "";
Unattended-Upgrade::Origins-Pattern:: "origin=Debian,codename=${distro_codename},label=Debian";
Unattended-Upgrade::Origins-Pattern:: "origin=Debian,codename=${distro_codename},label=Debian-Security";
Unattended-Upgrade::Origins-Pattern:: "origin=Debian,codename=${distro_codename}-security,label=Debian-Security";
"""


class Command_apt_config(B):
    cmd_name = "apt-config"

    def run(self):
        a = [x for x in self.args if not x.startswith("-")]
        if not a:
            self.write("apt 2.6.1 (amd64)\nUsage: apt-config [options] command\n\napt-config is an interface to the configuration settings used by\n"
                       "all APT tools, mainly intended for debugging and shell scripting.\n\nMost used commands:\n"
                       "  shell - get configuration values via shell evaluation\n  dump - show the active configuration setting\n\n"
                       "See apt-config(8) for more information.\n")
            self.exit_code = 1
            return
        if a[0] == "dump":
            pat = a[1] if len(a) > 1 else None
            for ln in APT_CONFIG.splitlines():
                if not pat or ln.startswith(pat):
                    self.write(ln + "\n")
            return
        if a[0] == "shell":
            pairs = a[1:]
            for i in range(0, len(pairs) - 1, 2):
                var, key = pairs[i], pairs[i + 1]
                m = re.search(rf'^{re.escape(key.rstrip("/").rstrip("d"))}\S* "([^"]*)";', APT_CONFIG, re.M)
                v = next((ln.split(' "', 1)[1][:-2] for ln in APT_CONFIG.splitlines() if ln.split(" ")[0] == key.rstrip("/d").rstrip("/")), None)
                if v is not None:
                    self.write(f"{var}='{v}'\n")
            return
        self.errorWrite(f"E: Invalid operation {a[0]}\n")
        self.exit_code = 100


reg(Command_apt_config, "apt-config")


class Command_apt_key(B):
    cmd_name = "apt-key"

    def run(self):
        a = [x for x in self.args if not x.startswith("-")]
        self.errorWrite("Warning: apt-key is deprecated. Manage keyring files in trusted.gpg.d instead (see apt-key(8)).\n")
        if not a:
            self.write("Usage: apt-key [--keyring file] [command] [arguments]\n\nManage apt's list of trusted keys\n\n"
                       "  apt-key add <file>          - add the key contained in <file> ('-' for stdin)\n"
                       "  apt-key del <keyid>         - remove the key <keyid>\n  apt-key export <keyid>      - output the key <keyid>\n"
                       "  apt-key exportall           - output all trusted keys\n  apt-key update              - update keys using the keyring package\n"
                       "  apt-key net-update          - update keys using the network\n  apt-key list                - list keys\n"
                       "  apt-key finger              - list fingerprints\n  apt-key adv                 - pass advanced options to gpg (download key)\n\n"
                       "If no specific keyring file is given the command applies to all keyring files.\n")
            self.exit_code = 1
            return
        if a[0] in ("list", "finger", "fingerprint"):
            for f, uid, fp, d in (("debian-archive-bookworm-automatic.asc", "Debian Archive Automatic Signing Key (12/bookworm) <ftpmaster@debian.org>", "B8B8 0B5B 623E AB6A D877  5C45 B7C5 D7D6 3509 47F8", "2023-01-21"),
                                  ("debian-archive-bookworm-security-automatic.asc", "Debian Security Archive Automatic Signing Key (12/bookworm) <ftpmaster@debian.org>", "05AB 9034 0C0C 5E79 7F44  A8C8 254C F3B5 AEC0 A8F0", "2023-01-21"),
                                  ("debian-archive-bookworm-stable.asc", "Debian Stable Release Key (12/bookworm) <debian-release@lists.debian.org>", "4D64 FEC1 19C2 0290 67D6  E791 F8D2 585B 8783 D481", "2023-01-23")):
                self.write(f"/etc/apt/trusted.gpg.d/{f}\n" + "-" * (len(f) + 23) + f"\npub   {'rsa4096' if 'Stable' not in uid else 'ed25519'} {d} [SC] [expires: 2031-01-19]\n"
                           f"      {fp}\nuid           [ unknown] {uid}\n" + ("sub   rsa4096 " + d + " [S] [expires: 2031-01-19]\n" if "Stable" not in uid else "") + "\n")
            return
        if a[0] in ("add", "del", "adv", "update", "net-update"):
            if not self.is_root:
                self.errorWrite("ERROR: This command can only be used by root.\n")
                self.exit_code = 1
                return
            if a[0] == "add":
                self.write("OK\n" if len(a) > 1 and (a[1] == "-" or self.fs.exists(self.ap(a[1]))) else "")
                if len(a) > 1 and a[1] != "-" and not self.fs.exists(self.ap(a[1])):
                    self.errorWrite(f"gpg: can't open '{a[1]}': No such file or directory\n")
                    self.exit_code = 2
            elif a[0] == "adv":
                self.errorWrite("Executing: /tmp/apt-key-gpghome.Xk3mPq9W2b/gpg.1.sh " + " ".join(self.args[1:]) + "\n"
                                "gpg: keyserver receive failed: Connection timed out\n")
                self.exit_code = 2
            return
        self.errorWrite(f"ERROR: unknown command {a[0]}\n")
        self.exit_code = 1


reg(Command_apt_key, "apt-key")


# =============================================================================================== alternatives / run-parts
ALT_PRIO = {"/usr/bin/vim.basic": 30, "/usr/bin/vim.tiny": 15, "/bin/nano": 40, "/usr/bin/nano": 40, "/bin/less": 77, "/usr/bin/less": 77,
            "/bin/more": 50, "/usr/bin/more": 50, "/usr/bin/pager": 0, "/usr/bin/mawk": 5, "/usr/bin/gawk": 10,
            "/usr/bin/which.debianutils": 0, "/usr/bin/setarch": 10, "/usr/bin/kmod": 0, "/usr/bin/python3.11": 0,
            "/usr/bin/rmt-tar": 50, "/usr/sbin/rmt-tar": 50, "/usr/bin/w.procps": 50}
ALT_LINKS = {"editor": "/usr/bin/editor", "vi": "/usr/bin/vi", "view": "/usr/bin/view", "ex": "/usr/bin/ex", "vim": "/usr/bin/vim",
             "rview": "/usr/bin/rview", "vimdiff": "/usr/bin/vimdiff", "rvim": "/usr/bin/rvim", "pager": "/usr/bin/pager",
             "awk": "/usr/bin/awk", "nawk": "/usr/bin/nawk", "which": "/usr/bin/which", "rmt": "/usr/sbin/rmt",
             "x86_64": "/usr/bin/x86_64", "lsmod": "/usr/bin/lsmod", "python3": "/usr/bin/python3"}


class Command_update_alternatives(B):
    cmd_name = "update-alternatives"

    def alts(self):
        try:
            names = sorted(x[0] for x in self.fs.get_path("/etc/alternatives") if x[0] != "README" and not x[0].endswith(".gz"))
        except Exception:
            names = []
        return names

    def target(self, name):
        n = self.fs.getfile(f"/etc/alternatives/{name}", follow_symlinks=False)
        t = n[F.A_TARGET] if n and n[F.A_TYPE] == F.T_LINK and n[F.A_TARGET] else None
        return ("/" + t) if t and not t.startswith("/") else t

    def run(self):
        a = list(self.args)
        if "--version" in a:
            self.write("update-alternatives 1.21.22.\n\nThis is free software; see the GNU General Public License version 2 or\n"
                       "later for copying conditions. There is NO warranty.\n")
            return
        act = next((x for x in a if x in ("--display", "--list", "--query", "--get-selections", "--config", "--set", "--install",
                                            "--remove", "--remove-all", "--auto", "--all", "--set-selections")), None)
        if not act:
            self.errorWrite("update-alternatives: error: need --display, --query, --list, --get-selections, --config, --set, "
                            "--set-selections, --install, --remove, --all, --remove-all or --auto\n\n"
                            "Use 'update-alternatives --help' for program usage information.\n")
            self.exit_code = 2
            return
        rest = [x for x in a[a.index(act) + 1:] if not x.startswith("--")]
        if act in ("--config", "--set", "--install", "--remove", "--remove-all", "--auto", "--all", "--set-selections") and not self.is_root:
            nm = rest[0] if rest else "editor"
            if act == "--install" and len(rest) > 1:
                nm = rest[1]
            if act == "--config" and nm in self.alts():
                self.show_config(nm)
                self.errorWrite(f"update-alternatives: error: unable to create file '/var/lib/dpkg/alternatives/{nm}.dpkg-tmp': Permission denied\n")
                self.exit_code = 2
                return
            self.errorWrite(f"update-alternatives: error: unable to create file '/var/log/alternatives.log': Permission denied\n" if act != "--config"
                            else f"update-alternatives: error: no alternatives for {nm}\n")
            self.exit_code = 2
            return
        if act == "--get-selections":
            for n in self.alts():
                self.write(f"{n:<28} auto     {self.target(n)}\n")
            return
        if not rest and act not in ("--all",):
            self.errorWrite(f"update-alternatives: error: {act} needs <name>\n\nUse 'update-alternatives --help' for program usage information.\n")
            self.exit_code = 2
            return
        nm = rest[0] if rest else ""
        if act == "--all":
            return
        if nm not in self.alts():
            self.errorWrite(f"update-alternatives: error: no alternatives for {nm}\n")
            self.exit_code = 2
            return
        tgt = self.target(nm) or ALT_LINKS.get(nm, "/usr/bin/" + nm)
        choices = self.choices(nm, tgt)
        if act == "--list":
            for c, _ in choices:
                self.write(c + "\n")
        elif act == "--display":
            best = max(choices, key=lambda x: x[1])[0] if choices else tgt
            self.write(f"{nm} - auto mode\n  link best version is {best}\n  link currently points to {tgt}\n"
                       f"  link {nm} is {ALT_LINKS.get(nm, '/usr/bin/' + nm)}\n")
            for c, p in choices:
                self.write(f"{c} - priority {p}\n")
        elif act == "--query":
            best = max(choices, key=lambda x: x[1])[0] if choices else tgt
            self.write(f"Name: {nm}\nLink: {ALT_LINKS.get(nm, '/usr/bin/' + nm)}\nStatus: auto\nBest: {best}\nValue: {tgt}\n")
            for c, p in choices:
                self.write(f"\nAlternative: {c}\nPriority: {p}\n")
        elif act == "--config":
            self.show_config(nm)
            self.write("Press <enter> to keep the current choice[*], or type selection number: " if len(choices) > 1 else "Nothing to configure.\n")
            if len(choices) > 1:
                return True
        elif act in ("--set", "--auto", "--install", "--remove", "--remove-all"):
            return

    def choices(self, nm, tgt):
        ch = [(tgt, ALT_PRIO.get(tgt, 10))] if tgt else []
        if nm in ("editor", "vi", "view", "ex", "vim", "rview", "vimdiff", "rvim") and tgt and "vim" in tgt:
            if nm == "editor" and self.fs.exists("/bin/nano"):
                ch.insert(0, ("/bin/nano", 40))
        if nm == "pager" and tgt:
            ch = [("/bin/less", 77), ("/bin/more", 50), ("/usr/bin/vim.basic", 0) if False else ("/bin/more", 50)][:2]
        return ch

    def show_config(self, nm):
        tgt = self.target(nm)
        choices = self.choices(nm, tgt)
        if len(choices) <= 1:
            self.write(f"There is only one alternative in link group {nm} (providing {ALT_LINKS.get(nm, '/usr/bin/' + nm)}): {tgt}\n")
            return
        best = max(choices, key=lambda x: x[1])
        self.write(f"There are {len(choices)} choices for the alternative {nm} (providing {ALT_LINKS.get(nm, '/usr/bin/' + nm)}).\n\n"
                   "  Selection    Path                Priority   Status\n------------------------------------------------------------\n")
        rows = [(0, best[0], best[1], "auto mode")] + [(i + 1, c, p, "manual mode") for i, (c, p) in enumerate(choices)]
        for i, c, p, s in rows:
            self.write(f"{'*' if c == tgt and i == 0 else ' '} {i:<12}{c:<20}{p:<11}{s}\n")
        self.write("\n")

    def lineReceived(self, line):
        self.exit()


reg(Command_update_alternatives, "update-alternatives")


class Command_run_parts(B):
    cmd_name = "run-parts"

    def run(self):
        a = list(self.args)
        if "--version" in a:
            self.write("Debian run-parts program, version 5.7\nCopyright (C) 1994 Ian Jackson, Copyright (C) 1996 Jeff Noxon.\n"
                       "Copyright (C) 1996, 1997, 1998 Guy Maor\nCopyright (C) 2002-2012 Clint Adams\n")
            return
        dirs = [x for x in a if not x.startswith("-")]
        if not dirs:
            self.errorWrite("run-parts: missing argument\nUsage: run-parts [OPTION]... DIRECTORY\n")
            self.exit_code = 1
            return
        if len(dirs) > 1:
            self.errorWrite("run-parts: too many arguments\nUsage: run-parts [OPTION]... DIRECTORY\n")
            self.exit_code = 1
            return
        d = self.ap(dirs[0])
        if not self.fs.isdir(d):
            self.errorWrite(f"run-parts: failed to open directory {dirs[0]}: No such file or directory\n")
            self.exit_code = 1
            return
        try:
            kids = sorted(x[0] for x in self.fs.get_path(d))
        except Exception:
            self.errorWrite(f"run-parts: failed to open directory {dirs[0]}: Permission denied\n")
            self.exit_code = 1
            return
        good = [k for k in kids if re.fullmatch(r"[A-Za-z0-9_-]+", k)]
        if "--list" in a:
            for k in good:
                self.write(f"{dirs[0].rstrip('/')}/{k}\n")
            return
        exe = [k for k in good if self.fs.is_executable(f"{d}/{k}", self.uid, self.user.get("gid", self.uid))
               if hasattr(self.fs, "is_executable")] if hasattr(self.fs, "is_executable") else good
        if "--test" in a:
            for k in exe:
                self.write(f"{dirs[0].rstrip('/')}/{k}\n")
            return
        if "-v" in a or "--verbose" in a:
            for k in exe:
                self.errorWrite(f"run-parts: executing {dirs[0].rstrip('/')}/{k}\n")


reg(Command_run_parts, "run-parts")


# =============================================================================================== account tools (shadow 4.13)
def _shadow_row(cmd, user):
    try:
        txt = cmd.fs.file_contents("/etc/shadow").decode("utf-8", "replace")
    except Exception:
        return None
    for ln in txt.splitlines():
        f = ln.split(":")
        if f and f[0] == user:
            return f + [""] * (9 - len(f))
    return None


class Command_chage(B):
    cmd_name = "chage"

    def run(self):
        a = list(self.args)
        ops = [x for x in a if not x.startswith("-")]
        if "-h" in a or "--help" in a or not a:
            (self.write if a else self.errorWrite)("Usage: chage [options] LOGIN\n\nOptions:\n"
                                                  "  -d, --lastday LAST_DAY        set date of last password change to LAST_DAY\n"
                                                  "  -E, --expiredate EXPIRE_DATE  set account expiration date to EXPIRE_DATE\n"
                                                  "  -h, --help                    display this help message and exit\n"
                                                  "  -i, --iso8601                 use YYYY-MM-DD when printing dates\n"
                                                  "  -I, --inactive INACTIVE       set password inactive after expiration\n                                to INACTIVE\n"
                                                  "  -l, --list                    show account aging information\n"
                                                  "  -m, --mindays MIN_DAYS        set minimum number of days before password\n                                change to MIN_DAYS\n"
                                                  "  -M, --maxdays MAX_DAYS        set maximum number of days before password\n                                change to MAX_DAYS\n"
                                                  "  -R, --root CHROOT_DIR         directory to chroot into\n"
                                                  "  -W, --warndays WARN_DAYS      set expiration warning days to WARN_DAYS\n\n")
            self.exit_code = 0 if a else 2
            return
        user = ops[-1] if ops else None
        if not user:
            self.errorWrite("Usage: chage [options] LOGIN\n")
            self.exit_code = 2
            return
        if not any(r[0] == user for r in self.passwd_rows()):
            self.errorWrite(f"chage: user '{user}' does not exist in /etc/passwd\n")
            self.exit_code = 1
            return
        listing = "-l" in a or "--list" in a
        if not self.is_root and not (listing and user == self.username):
            self.errorWrite("chage: Permission denied.\n")
            self.exit_code = 1
            return
        row = _shadow_row(self, user) or [user, "!", "19797", "0", "99999", "7", "", "", ""]
        if listing:
            iso = "-i" in a or "--iso8601" in a

            def d(days):
                if not days or not days.isdigit():
                    return "never"
                return time.strftime("%Y-%m-%d" if iso else "%b %d, %Y", time.gmtime(int(days) * 86400))
            last = d(row[2]) if row[2] != "0" else "password must be changed"
            mx = row[4] if row[4] else "-1"
            exp = "never" if not row[4] or row[4] == "99999" or not row[2].isdigit() else d(str(int(row[2]) + int(row[4])))
            self.write(f"Last password change\t\t\t\t\t: {last}\nPassword expires\t\t\t\t\t: {exp}\n"
                       f"Password inactive\t\t\t\t\t: {d(row[6]) if row[6] else 'never'}\nAccount expires\t\t\t\t\t\t: {d(row[7]) if row[7] else 'never'}\n"
                       f"Minimum number of days between password change\t\t: {row[3] or 0}\n"
                       f"Maximum number of days between password change\t\t: {mx}\n"
                       f"Number of days of warning before password expires\t: {row[5] or -1}\n")
            return
        if len(a) > 1:
            return
        self.fields = [("Minimum Password Age", row[3] or "0"), ("Maximum Password Age", row[4] or "99999"),
                       ("Last Password Change (YYYY-MM-DD)", time.strftime("%Y-%m-%d", time.gmtime(int(row[2]) * 86400)) if row[2].isdigit() else "-1"),
                       ("Password Expiration Warning", row[5] or "7"), ("Password Inactive", row[6] or "-1"),
                       ("Account Expiration Date (YYYY-MM-DD)", "-1")]
        self.write(f"Changing the aging information for {user}\nEnter the new value, or press ENTER for the default\n\n")
        self.ask()
        return True

    def ask(self):
        k, v = self.fields[0]
        self.write(f"\t{k} [{v}]: ")

    def lineReceived(self, line):
        self.fields.pop(0)
        if not self.fields:
            self.exit()
            return
        self.ask()


reg(Command_chage, "chage")


class Command_chfn(B):
    """chfn / chsh (PAM asks for the user's password first when not root)."""

    def run(self):
        name = self.cmd_name
        a = list(self.args)
        ops = [x for x in a if not x.startswith("-")]
        self.target = ops[-1] if ops and (name == "chfn" or "-s" not in a or a.index("-s") + 1 != a.index(ops[-1])) else self.username
        if name == "chsh" and "-s" in a:
            i = a.index("-s")
            self.newshell = a[i + 1] if i + 1 < len(a) else None
            rest = [x for j, x in enumerate(a) if j not in (i, i + 1) and not x.startswith("-")]
            self.target = rest[0] if rest else self.username
        else:
            self.newshell = None
        if "-l" in a and name == "chsh":
            try:
                self.write(self.text("/etc/shells").split("\n", 1)[1])
            except Exception:
                pass
            return
        if not any(r[0] == self.target for r in self.passwd_rows()):
            self.errorWrite(f"{name}: user '{self.target}' does not exist\n")
            self.exit_code = 1
            return
        if not self.is_root and self.target != self.username:
            self.errorWrite(f"{name}: You may not change the {'user information' if name == 'chfn' else 'shell'} for '{self.target}'.\n")
            self.exit_code = 1
            return
        if not self.is_root:
            self.write("Password: ")
            self.protocol.password_input = True
            self.state = "pw"
            return True
        return self.after_pw()

    def after_pw(self):
        row = next(r for r in self.passwd_rows() if r[0] == self.target)
        if self.cmd_name == "chsh":
            if self.newshell is not None:
                return self.check_shell(self.newshell)
            self.write(f"Changing the login shell for {self.target}\nEnter the new value, or press ENTER for the default\n"
                       f"\tLogin Shell [{row[6]}]: ")
            self.state = "shell"
            return True
        g = (row[4].split(",") + ["", "", "", ""])[:4]
        self.qs = [("Full Name", g[0]), ("Room Number", g[1]), ("Work Phone", g[2]), ("Home Phone", g[3])]
        self.write(f"Changing the user information for {self.target}\nEnter the new value, or press ENTER for the default\n")
        if not self.is_root:
            self.qs = self.qs[1:]
        self.write(f"\t{self.qs[0][0]} [{self.qs[0][1]}]: " if self.qs[0][1] else f"\t{self.qs[0][0]}: ")
        self.state = "fields"
        return True

    def check_shell(self, sh):
        shells = self.text("/etc/shells").splitlines()
        if sh and sh not in shells and not self.is_root:
            self.errorWrite(f"chsh: {sh} is an invalid shell\n")
            self.exit(1)
            return True
        if sh and not self.fs.exists(sh):
            self.errorWrite(f"chsh: {sh} does not exist\n")
            self.exit(1)
            return True
        self.exit(0)
        return True

    def lineReceived(self, line):
        st = getattr(self, "state", None)
        if st == "pw":
            self.protocol.password_input = False
            self.write("\n")
            self.state = None
            self.after_pw()
        elif st == "shell":
            self.check_shell(line.strip())
        elif st == "fields":
            self.qs.pop(0)
            if not self.qs:
                self.exit()
                return
            k, v = self.qs[0]
            self.write(f"\t{k} [{v}]: " if v else f"\t{k}: ")

    def handle_CTRL_C(self):
        self.protocol.password_input = False
        self.write("^C\n")
        self.exit(1)


reg(Command_chfn, "chfn", "chsh")


class Command_gpasswd(B):
    """gpasswd / newgrp / sg / expiry / faillog."""

    def run(self):
        name = self.cmd_name
        a = list(self.args)
        groups = {g[0]: g for g in self.group_rows()}
        if name == "gpasswd":
            ops = [x for x in a if not x.startswith("-")]
            if not ops:
                self.errorWrite("Usage: gpasswd [option] GROUP\n\nOptions:\n  -a, --add USER                add USER to GROUP\n"
                                "  -d, --delete USER             remove USER from GROUP\n  -h, --help                    display this help message and exit\n"
                                "  -Q, --root CHROOT_DIR         directory to chroot into\n  -r, --remove-password         remove the GROUP's password\n"
                                "  -R, --restrict                restrict access to GROUP to its members\n  -M, --members USER,...        set the list of members of GROUP\n"
                                "  -A, --administrators ADMIN,...\n                                set the list of administrators for GROUP\n"
                                "Except for the -A and -M options, the options cannot be combined.\n")
                self.exit_code = 2
                return
            grp = ops[-1]
            if grp not in groups:
                self.errorWrite(f"gpasswd: group '{grp}' does not exist in /etc/group\n")
                self.exit_code = 3
                return
            if not self.is_root:
                self.errorWrite("gpasswd: Permission denied.\n")
                self.exit_code = 3
                return
            if "-a" in a:
                u = a[a.index("-a") + 1] if a.index("-a") + 1 < len(a) else ""
                self.write(f"Adding user {u} to group {grp}\n")
            elif "-d" in a:
                u = a[a.index("-d") + 1] if a.index("-d") + 1 < len(a) else ""
                if u not in groups[grp][3].split(","):
                    self.errorWrite(f"gpasswd: user '{u}' is not a member of '{grp}'\n")
                    self.exit_code = 3
                else:
                    self.write(f"Removing user {u} from group {grp}\n")
            elif len(a) == 1:
                self.write(f"Changing the password for group {grp}\nNew Password: ")
                self.protocol.password_input = True
                self.state = "gp1"
                return True
            return
        if name in ("newgrp", "sg"):
            ops = [x for x in a if x != "-"]
            if name == "sg" and "-c" in ops:
                i = ops.index("-c")
                cmdtxt = " ".join(ops[i + 1:])
                ops = ops[:i]
            else:
                cmdtxt = " ".join(ops[1:]) if name == "sg" else None
            grp = ops[0] if ops else None
            if name == "sg" and not grp:
                self.errorWrite("Usage: sg group [[-c] command]\n")
                self.exit_code = 1
                return
            if grp and grp not in groups:
                self.errorWrite(f"{name}: group '{grp}' does not exist\n")
                self.exit_code = 1
                return
            member = not grp or self.is_root or self.username in groups[grp][3].split(",") or \
                str(self.user.get("gid", -1)) == groups[grp][2]
            self.cmdtxt = cmdtxt
            if member:
                return self.run_argv(["sh", "-c", cmdtxt] if cmdtxt else [self.environ.get("SHELL", "/bin/bash")])
            self.write("Password: ")
            self.protocol.password_input = True
            self.state = "grpw"
            return True
        if name == "expiry":
            if not a or a[0] not in ("-c", "-f", "--check", "--force"):
                self.errorWrite("Usage: expiry [options]\n\nOptions:\n  -c, --check                   check the user's password expiration\n"
                                "  -f, --force                   force password change if the user's password\n                                is expired\n"
                                "  -h, --help                    display this help message and exit\n\n")
                self.exit_code = 2
            return
        if name in ("faillog",):
            if not a:
                self.write("Login       Failures Maximum Latest                   On\n\n")
                return
            if "-u" in a or "-a" in a or "--all" in a:
                self.write("Login       Failures Maximum Latest                   On\n\n")
                rows = self.passwd_rows() if ("-a" in a or "--all" in a) else [r for r in self.passwd_rows() if r[0] in a]
                for r in rows:
                    self.write(f"{r[0]:<16}{0:>4}{0:>9}   01/01/70 00:00:00 +0000  \n")
                return
            if any(x in a for x in ("-r", "-l", "-m", "--reset", "--lock-secs", "--maximum")) and not self.is_root:
                self.errorWrite("faillog: Failed to reset fail count for UID 0\n")
                self.exit_code = 1
            return
        if name == "faillock":
            users = [a[a.index("--user") + 1]] if "--user" in a and a.index("--user") + 1 < len(a) else \
                ([self.username] if not self.is_root else [r[0] for r in self.passwd_rows() if r[6].endswith("sh")])
            if "--reset" in a and not self.is_root and users != [self.username]:
                self.errorWrite(f"faillock: Error opening the tally file for {users[0]}:Permission denied\n")
                self.exit_code = 1
                return
            for u in users:
                self.write(f"{u}:\nWhen                Type  Source                                           Valid\n")

    def lineReceived(self, line):
        st = getattr(self, "state", None)
        if st == "grpw":
            self.protocol.password_input = False
            self.write("\n")
            self.callLater(2.0, self._bad)
            self.state = None
        elif st == "gp1":
            self.write("\nRe-enter new password: ")
            self.state = "gp2"
        elif st == "gp2":
            self.protocol.password_input = False
            self.write("\n")
            self.exit()

    def _bad(self):
        self.errorWrite("Invalid password.\n")
        self.exit(1)

    def handle_CTRL_C(self):
        self.protocol.password_input = False
        self.write("\n")
        self.exit(1)


reg(Command_gpasswd, "gpasswd", "newgrp", "sg", "expiry", "faillog")
reg(Command_gpasswd, "faillock", sbin=True)


# =============================================================================================== misc real behaviour
def _cron_pid(cmd):
    try:
        procs, _ = cmd.procs()
        return next((p["pid"] for p in procs if p.get("comm") == "cron" or p["args"].startswith("/usr/sbin/cron")), 412)
    except Exception:
        return 412


def _mounted(dev: str) -> bool:
    return any(m[1] == dev for m in MOUNTS)


def _disk_names():
    out = set()
    for d in DISKS:
        out.add("/dev/" + d["name"])
        for p in d["parts"]:
            out.add("/dev/" + p["name"])
    return out


E2V = "1.47.0 (5-Feb-2023)"


class Command_misc(B):
    """Assorted small tools with real behaviour (dispatch on the name they were run as)."""

    def run(self):
        n = self.cmd_name
        fn = getattr(self, "c_" + re.sub(r"[^a-z0-9]", "_", n), None)
        if fn is None:
            return
        return fn(list(self.args))

    # --- util-linux / bsdutils
    def c_logger(self, a):
        if "-V" in a or "--version" in a:
            self.write("logger from util-linux 2.38.1\n")
        return None

    def c_mcookie(self, a):
        if "-V" in a or "--version" in a:
            self.write("mcookie from util-linux 2.38.1\n")
            return
        self.write(os.urandom(16).hex() + "\n")

    def c_namei(self, a):
        ops = [x for x in a if not x.startswith("-")]
        if not ops:
            self.errorWrite("namei: pathname argument is missing\nTry 'namei --help' for more information.\n")
            self.exit_code = 1
            return
        long_ = "-l" in a or "--long" in a
        for o in ops:
            self.write(f"f: {o}\n")
            p = self.ap(o)
            parts = [x for x in p.split("/") if x]
            cur = "/"
            rows = [("d", "/", "root", "root", "/")]
            ok = True
            for part in parts:
                cur = posixpath.join(cur, part)
                node = self.fs.getfile(cur, follow_symlinks=False) if self.fs.lexists(cur) else None
                if node is None:
                    self.write(f" {part} - No such file or directory\n")
                    self.exit_code = 1
                    ok = False
                    break
                t = {F.T_DIR: "d", F.T_LINK: "l", F.T_FILE: "-"}.get(node[F.A_TYPE], "-")
                name = part + (f" -> {node[F.A_TARGET]}" if t == "l" else "")
                rows.append((t, _stat.filemode(node[F.A_MODE]), self.uname(node[F.A_UID]) if hasattr(self, "uname") else node[F.A_UID],
                             str(node[F.A_GID]), name))
            for r in rows:
                if long_:
                    self.write(f" {r[1] if r[1] != '/' else 'drwxr-xr-x'} {r[2]:<4} {r[3]:<4} {r[4]}\n")
                else:
                    self.write(f" {r[0]} {r[4]}\n")
            if not ok:
                return

    def c_umount(self, a):
        if "-V" in a or "--version" in a:
            self.write("umount from util-linux 2.38.1 (libmount 2.38.1: selinux, smack, btrfs, verity, namespaces, assert, debug)\n")
            return
        ops = [x for x in a if not x.startswith("-")]
        if not ops:
            self.errorWrite("Usage:\n umount [-hV]\n umount -a [options]\n umount [options] <source> | <directory>\n\n"
                            "Unmount filesystems.\n\nOptions:\n -a, --all               unmount all filesystems\n"
                            "Try 'umount --help' for more information.\n" if False else
                            "umount: bad usage\nTry 'umount --help' for more information.\n")
            self.exit_code = 1
            return
        for o in ops:
            p = self.ap(o) if o.startswith("/") or not o.startswith("/dev") else o
            mounted = any(m[0] == p or m[1] == o for m in MOUNTS)
            if not mounted:
                self.errorWrite(f"umount: {o}: not mounted.\n" if self.fs.exists(p) else f"umount: {o}: no mount point specified.\n")
                self.exit_code = 32
            elif not self.is_root:
                self.errorWrite(f"umount: {o}: must be superuser to unmount.\n")
                self.exit_code = 32
            else:
                self.errorWrite(f"umount: {o}: target is busy.\n")
                self.exit_code = 32

    def c_swapon(self, a):
        if "-V" in a or "--version" in a:
            self.write(f"{self.cmd_name} from util-linux 2.38.1\n")
            return
        ops = [x for x in a if not x.startswith("-")]
        if self.cmd_name == "swapon" and (not a or "-s" in a or "--show" in a or "--summary" in a):
            if "-s" in a or "--summary" in a:
                self.write("Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n")
            return
        if not ops and "-a" not in a:
            self.errorWrite(f"{self.cmd_name}: bad usage\nTry '{self.cmd_name} --help' for more information.\n")
            self.exit_code = 1
            return
        for o in ops:
            if not self.fs.exists(self.ap(o)):
                self.errorWrite(f"{self.cmd_name}: cannot open {o}: No such file or directory\n")
                self.exit_code = 4 if self.cmd_name == "swapon" else 2
            elif not self.is_root:
                self.errorWrite(f"{self.cmd_name}: {o}: {'swapon' if self.cmd_name == 'swapon' else 'swapoff'} failed: Operation not permitted\n")
                self.exit_code = 4 if self.cmd_name == "swapon" else 2
            else:
                self.errorWrite(f"{self.cmd_name}: {o}: read swap header failed\n" if self.cmd_name == "swapon" else
                                f"swapoff: {o}: swapoff failed: Invalid argument\n")
                self.exit_code = 4 if self.cmd_name == "swapon" else 2

    c_swapoff = c_swapon

    def c_losetup(self, a):
        if "-V" in a or "--version" in a:
            self.write("losetup from util-linux 2.38.1\n")
            return
        if not a or "-a" in a or "-l" in a or "--list" in a:
            return
        if "-f" in a:
            if not self.is_root:
                self.errorWrite("losetup: cannot find an unused loop device: Permission denied\n" if len(a) > 1 else "")
                if len(a) > 1:
                    self.exit_code = 1
                    return
            self.write("/dev/loop0\n")
            return
        if not self.is_root:
            ops = [x for x in a if not x.startswith("-")]
            self.errorWrite(f"losetup: {ops[0] if ops else '/dev/loop0'}: failed to set up loop device: Permission denied\n")
            self.exit_code = 1

    def c_hwclock(self, a):
        if "-V" in a or "--version" in a:
            self.write("hwclock from util-linux 2.38.1\n")
            return
        if not self.is_root:
            self.errorWrite("hwclock: Cannot access the Hardware Clock via any known method.\n"
                            "hwclock: Use the --verbose option to see the details of our search for an access method.\n")
            self.exit_code = 1
            return
        if not a or "-r" in a or "--show" in a or "--get" in a:
            t = time.time() - 0.4
            self.write(time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(t)) + f".{int((t % 1) * 1e6):06d}+00:00\n")

    def c_unshare(self, a):
        if "-V" in a or "--version" in a:
            self.write(f"{self.cmd_name} from util-linux 2.38.1\n")
            return
        if not self.is_root and not ("-r" in a or "--map-root-user" in a or "-U" in a or "--user" in a):
            self.errorWrite("unshare: unshare failed: Operation not permitted\n" if self.cmd_name == "unshare" else
                            f"nsenter: cannot open /proc/1/ns/{'mnt' if '-m' in a else 'ipc' if '-i' in a else 'net' if '-n' in a else 'cgroup'}: Permission denied\n")
            self.exit_code = 1
            return
        if self.cmd_name == "unshare" and not self.is_root:
            self.errorWrite("unshare: unshare failed: Operation not permitted\n")
            self.exit_code = 1
            return
        ops = [x for x in a if not x.startswith("-")]
        return self.run_argv(ops or [self.environ.get("SHELL", "/bin/bash")])

    c_nsenter = c_unshare

    def c_prlimit(self, a):
        if "-V" in a or "--version" in a:
            self.write("prlimit from util-linux 2.38.1\n")
            return
        # round 10b: the session's own limits (= ulimit, /proc/self/limits, python's resource module)
        try:
            from cowrie.commands import r8cmds as _R8
            lim = _R8.session_limits(self)
        except Exception:
            lim = None
        spec = [("AS", "address space limit", "as", 1024, "bytes"), ("CORE", "max core file size", "core", 1024, "bytes"),
                ("CPU", "CPU time", "cpu", 1, "seconds"), ("DATA", "max data size", "data", 1024, "bytes"),
                ("FSIZE", "max file size", "fsize", 1024, "bytes"), ("LOCKS", "max number of file locks held", "locks", 1, "locks"),
                ("MEMLOCK", "max locked-in-memory address space", "memlock", 1024, "bytes"),
                ("MSGQUEUE", "max bytes in POSIX mqueues", "msgqueue", 1, "bytes"), ("NICE", "max nice prio allowed to raise", "nice", 1, ""),
                ("NOFILE", "max number of open files", "nofile", 1, "files"), ("NPROC", "max number of processes", "nproc", 1, "processes"),
                ("RSS", "max resident set size", "rss", 1024, "bytes"), ("RTPRIO", "max real-time priority", "rtprio", 1, ""),
                ("RTTIME", "timeout for real-time tasks", "rttime", 1, "microsecs"),
                ("SIGPENDING", "max number of pending signals", "sigpending", 1, "signals"), ("STACK", "max stack size", "stack", 1024, "bytes")]
        dflt = {"as": (-1, -1), "core": (0, -1), "cpu": (-1, -1), "data": (-1, -1), "fsize": (-1, -1), "locks": (-1, -1),
                "memlock": (8192, 8192), "msgqueue": (819200, 819200), "nice": (0, 0), "nofile": (1024, 524288),
                "nproc": (15838, 15838), "rss": (-1, -1), "rtprio": (0, 0), "rttime": (-1, -1), "sigpending": (15838, 15838),
                "stack": (8192, -1)}
        rows = []
        for res, desc, key, mul, unit in spec:
            s_, h_ = (lim["S"][key], lim["H"][key]) if lim else dflt[key]
            f = (lambda v: "unlimited" if v < 0 else str(v * mul))
            rows.append((res, desc, f(s_), f(h_), unit))
        # -n/--nofile, -u/--nproc ...: only those rows, in the order given (a `=value` is accepted and ignored)
        short = {"v": "AS", "c": "CORE", "t": "CPU", "d": "DATA", "f": "FSIZE", "x": "LOCKS", "l": "MEMLOCK",
                 "q": "MSGQUEUE", "e": "NICE", "n": "NOFILE", "u": "NPROC", "m": "RSS", "r": "RTPRIO", "y": "RTTIME",
                 "i": "SIGPENDING", "s": "STACK"}
        pick = []
        for x in a:
            if x.startswith("--") and x[2:].split("=")[0].upper() in {r[0] for r in rows}:
                pick.append(x[2:].split("=")[0].upper())
            elif re.match(r"^-[vctdfxlqenumryis]+(=.*)?$", x):
                pick += [short[ch] for ch in x[1:].split("=")[0]]
        if pick:
            rows = [next(r for r in rows if r[0] == k) for k in dict.fromkeys(pick)]
        for ln in pad_table([["RESOURCE", "DESCRIPTION", "SOFT", "HARD", "UNITS"]] + [list(r) for r in rows], "llrrl", trim_last=True):
            self.write(ln + "\n")

    def c_lsattr(self, a):
        ops = [x for x in a if not x.startswith("-")] or ["."]
        for o in ops:
            p = self.ap(o)
            if not self.fs.exists(p):
                self.errorWrite(f"lsattr: No such file or directory while trying to stat {o}\n")
                self.exit_code = 1
                continue
            items = [(o, p)]
            if self.fs.isdir(p) and "-d" not in a:
                try:
                    items = [(posixpath.join(o, x[0]) if o != "." else "./" + x[0], posixpath.join(p, x[0]))
                             for x in sorted(self.fs.get_path(p)) if not x[0].startswith(".") or "-a" in a]
                except Exception:
                    self.errorWrite(f"lsattr: Permission denied While reading flags on {o}\n")
                    self.exit_code = 1
                    continue
            for disp, path in items:
                if self.fs.islink(path):
                    continue
                if not self.is_root and self.read(path) is None and not self.fs.isdir(path):
                    self.errorWrite(f"lsattr: Permission denied While reading flags on {disp}\n")
                    self.exit_code = 1
                    continue
                self.write(f"--------------e------- {disp}\n")

    def c_fallocate(self, a):
        if "-V" in a or "--version" in a:
            self.write("fallocate from util-linux 2.38.1\n")
            return
        size = None
        ops = []
        i = 0
        while i < len(a):
            if a[i] in ("-l", "--length") and i + 1 < len(a):
                size = a[i + 1]
                i += 2
                continue
            if a[i].startswith("-l") and len(a[i]) > 2:
                size = a[i][2:]
            elif not a[i].startswith("-"):
                ops.append(a[i])
            i += 1
        if not ops:
            self.errorWrite("fallocate: no filename specified\nTry 'fallocate --help' for more information.\n")
            self.exit_code = 1
            return
        if size is None:
            self.errorWrite("fallocate: no length argument specified\n")
            self.exit_code = 1
            return
        ps = parse_size(size)
        n = ps[1] if ps and not ps[0] else None
        if n is None:
            self.errorWrite(f"fallocate: invalid length value specified\n")
            self.exit_code = 1
            return
        p = self.ap(ops[0])
        if not self.fs.exists(p) and not self.can_create(p):
            self.errorWrite(f"fallocate: cannot open {ops[0]}: Permission denied\n")
            self.exit_code = 1
            return
        if not self.fs.exists(p):
            self.put_file(p, b"")
        node = self.fs.getfile(p)
        if node:
            node[F.A_SIZE] = max(node[F.A_SIZE], n)

    def c_shred(self, a):
        ops = [x for x in a if not x.startswith("-")]
        if "--version" in a:
            self.write("shred (GNU coreutils) 9.1\n")
            return
        if not ops:
            self.errorWrite("shred: missing file operand\nTry 'shred --help' for more information.\n")
            self.exit_code = 1
            return
        rm = "-u" in a or "--remove" in a or any(x.startswith("-") and not x.startswith("--") and "u" in x for x in a)
        verbose = "-v" in a or any(x.startswith("-") and not x.startswith("--") and "v" in x for x in a)
        for o in ops:
            p = self.ap(o)
            if not self.fs.exists(p):
                self.errorWrite(f"shred: {o}: failed to open for writing: No such file or directory\n")
                self.exit_code = 1
                continue
            if not self.can_write(p):
                self.errorWrite(f"shred: {o}: failed to open for writing: Permission denied\n")
                self.exit_code = 1
                continue
            if verbose:
                for k in (1, 2, 3):
                    self.errorWrite(f"shred: {o}: pass {k}/3 (random)...\n")
            if rm:
                if verbose:
                    self.errorWrite(f"shred: {o}: removing\nshred: {o}: renamed to {'0' * len(posixpath.basename(o))}\nshred: {o}: removed\n")
                try:
                    self.fs.remove(p)
                except Exception:
                    pass

    def c_ischroot(self, a):
        self.exit_code = 1

    def c_tempfile(self, a):
        d = "/tmp"
        name = "tmp" + "".join(random.choice("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") for _ in range(6))
        p = f"{d}/{name}"
        self.put_file(p, b"", 0o100600)
        self.write(p + "\n")

    def c_dnsdomainname(self, a):
        if "-V" in a or "--version" in a:
            self.write("hostname 3.23+nmu1\n")
            return
        if self.cmd_name in ("domainname", "nisdomainname", "ypdomainname"):
            if [x for x in a if not x.startswith("-")]:
                if not self.is_root:
                    self.errorWrite(f"{self.cmd_name}: you must be root to change the domain name\n")
                    self.exit_code = 1
                return
            self.write("(none)\n")
            return
        self.write("\n")  # dnsdomainname = hostname -d: no DNS domain -> an empty line

    c_domainname = c_nisdomainname = c_ypdomainname = c_dnsdomainname

    def c_login(self, a):
        if not self.is_root:
            self.errorWrite("login: Cannot possibly work without effective root\n")
            self.exit_code = 1
            return
        self.write(f"{self.host} login: ")
        self.state = "login"
        return True

    def c_ld_so(self, a):
        if "--version" in a:
            self.write("ld.so (Debian GLIBC 2.36-9+deb12u14) stable release version 2.36.\n")
            return
        if "--list" in a or "--verify" in a or not a:
            if not a:
                self.errorWrite("/usr/bin/ld.so: missing program name\nTry '/usr/bin/ld.so --help' for more information.\n")
                self.exit_code = 127
                return
        ops = [x for x in a if not x.startswith("-")]
        return self.run_argv(ops) if ops else None

    def c_sensible_browser(self, a):
        self.errorWrite("Couldn't find a suitable web browser!\nSet the BROWSER environment variable to your desired browser.\n")
        self.exit_code = 1

    def c_select_editor(self, a):
        self.write("\nSelect an editor.  To change later, run 'select-editor'.\n  1. /bin/nano        <---- easiest\n"
                   "  2. /usr/bin/vim.basic\n\nChoose 1-2 [1]: ")
        self.state = "sel"
        return True

    def c_ssh_argv0(self, a):
        self.errorWrite("ssh-argv0: This script should not be run like this, see ssh-argv0(1) for details\n")
        self.exit_code = 1

    def c_ssh_copy_id(self, a):
        home = self.environ.get("HOME", "/root")
        ops = [x for x in a if not x.startswith("-")]
        keyf = None
        if "-i" in a and a.index("-i") + 1 < len(a):
            keyf = a[a.index("-i") + 1]
            ops = [x for x in ops if x != keyf]
        if not ops:
            self.errorWrite("Usage: /usr/bin/ssh-copy-id [-h|-?|-f|-n|-s|-x] [-i [identity_file]] [-p port] [-F alternative ssh_config file] "
                            "[-t target_path] [[-o <ssh -o options>] ...] [user@]hostname\n\t-f: force mode -- copy keys without trying to check if they are already installed\n"
                            "\t-n: dry run    -- no keys are actually copied\n\t-s: use sftp   -- use sftp instead of executing remote-commands. Can be useful if the remote only allows sftp\n"
                            "\t-x: debug      -- enables -x in this shell, for debugging\n\t-h|-?: print this help\n")
            self.exit_code = 1
            return
        cands = [keyf] if keyf else [f"{home}/.ssh/id_ed25519.pub", f"{home}/.ssh/id_rsa.pub", f"{home}/.ssh/id_ecdsa.pub"]
        pub = next((c for c in cands if c and self.fs.exists(self.ap(c if c.endswith(".pub") else c + ".pub"))), None)
        if not pub:
            self.errorWrite("/usr/bin/ssh-copy-id: ERROR: No identities found\n")
            self.exit_code = 1
            return
        self.errorWrite(f"/usr/bin/ssh-copy-id: INFO: Source of key(s) to be installed: \"{pub if pub.endswith('.pub') else pub + '.pub'}\"\n")
        host = ops[-1].split("@")[-1]
        if is_local_host(self, host):
            self.errorWrite("/usr/bin/ssh-copy-id: INFO: attempting to log in with the new key(s), to filter out any that are already installed\n"
                            "/usr/bin/ssh-copy-id: INFO: 1 key(s) remain to be installed -- if you are prompted now it is to install the new keys\n")
            self.write(f"{ops[-1] if '@' in ops[-1] else self.username + '@' + host}'s password: ")
            self.protocol.password_input = True
            self.state = "copyid"
            self.tries = 0
            self.dest = ops[-1] if "@" in ops[-1] else self.username + "@" + host
            return True
        self._host = host
        self.callLater(SYN_TIMEOUT, self._copyid_fail)
        return True

    def _copyid_fail(self):
        self.errorWrite(f"/usr/bin/ssh-copy-id: ERROR: ssh: connect to host {self._host} port 22: Connection timed out\r\n\n")
        self.exit(1)

    def c_sudoedit(self, a):
        return self.run_argv(["sudo", "-e"] + a)

    def c_zgrep(self, a):
        extra = {"zegrep": ["-E"], "zfgrep": ["-F"]}.get(self.cmd_name, [])
        if "--version" in a or "-V" in a:
            self.write(f"{self.cmd_name} (gzip) 1.12\nCopyright (C) 2010-2018 Free Software Foundation, Inc.\n")
            return
        if not a:
            self.errorWrite("Usage: zgrep [OPTION]... [-e] PATTERN [FILE]...\nLook for instances of PATTERN in the input FILEs.\n"
                            "Try 'zgrep --help' for more information.\n" if False else
                            f"Usage: {self.cmd_name} [OPTION]... [-e] PATTERN [FILE]...\nTry '{self.cmd_name} --help' for more information.\n")
            self.exit_code = 2
            return
        return self.zgrep_exec(extra, list(a))

    def zgrep_exec(self, extra, a):
        """round 8: zgrep reads the files decompressed (gzip -cdfq), so grep sees text, not gzip bytes."""
        import gzip as _gzm
        with_arg = set("efmABCdD")
        files, opts, have_pat, i = [], [], False, 0
        while i < len(a):
            x = a[i]
            if x == "--":
                opts.append(x)
                rest = a[i + 1:]
                if not have_pat and rest:
                    opts.append(rest.pop(0))
                    have_pat = True
                files += rest
                break
            if x.startswith("--"):
                opts.append(x)
                if x in ("--regexp", "--file", "--max-count", "--after-context", "--before-context", "--context"):
                    if i + 1 < len(a):
                        opts.append(a[i + 1])
                    i += 1
                if x.startswith(("--regexp", "--file")):
                    have_pat = True
            elif x.startswith("-") and len(x) > 1:
                opts.append(x)
                for j, ch in enumerate(x[1:]):
                    if ch in with_arg:
                        if ch in "ef":
                            have_pat = True
                        if j == len(x) - 2 and i + 1 < len(a):
                            opts.append(a[i + 1])
                            i += 1
                        break
            elif not have_pat:
                opts.append(x)
                have_pat = True
            else:
                files.append(x)
            i += 1
        if not files:
            data = bytes(self.input_data or b"")
            labels = []
        else:
            chunks, labels = [], []
            for nm in files:
                if nm == "-":
                    raw = bytes(self.input_data or b"")
                else:
                    p = self.fs.resolve_path(nm, self.cwd)
                    try:
                        if self.fs.isdir(p):
                            self.errorWrite(f"gzip: {nm} is a directory -- ignored\n")
                            continue
                        raw = self.fs.file_contents(p)
                    except Exception:
                        self.errorWrite(f"gzip: {nm}: No such file or directory\n")
                        self.exit_code = 2
                        continue
                if raw[:2] == b"\x1f\x8b":
                    try:
                        raw = _gzm.decompress(raw)
                    except Exception:
                        self.errorWrite(f"gzip: {nm}: unexpected end of file\n")
                        continue
                chunks.append(raw)
                labels.append(nm)
            data = b"".join(chunks)
            if not chunks:
                self.exit(2)
                return True
        try:
            self.pp.input_data = data
        except Exception:
            pass
        lab = []
        if len(labels) == 1:
            lab = [f"--label={labels[0]}"]
        elif len(labels) > 1:
            lab = ["-h"]
        return self.run_argv(["grep"] + extra + lab + opts)

    c_zegrep = c_zfgrep = c_zgrep

    def c_zcmp(self, a):
        return self.run_argv(["cmp" if self.cmd_name == "zcmp" else "diff"] + a)

    c_zdiff = c_zcmp

    def c_uncompress(self, a):
        return self.run_argv(["gunzip"] + a)

    def c_ldconfig(self, a):
        if "-V" in a or "--version" in a:
            self.write("ldconfig (Debian GLIBC 2.36-9+deb12u14) 2.36\n")
            return
        if "-p" in a or "--print-cache" in a:
            libs = ["libz.so.1", "libzstd.so.1", "libutil.so.1", "libudev.so.1", "libtinfo.so.6", "libsystemd.so.0", "libssl.so.3",
                    "libselinux.so.1", "librt.so.1", "libpthread.so.0", "libpam.so.0", "libpcre2-8.so.0", "libncursesw.so.6",
                    "libm.so.6", "liblzma.so.5", "liblz4.so.1", "libgcc_s.so.1", "libdl.so.2", "libcrypto.so.3", "libcrypt.so.1",
                    "libc.so.6", "libbz2.so.1.0", "libacl.so.1", "libstdc++.so.6", "libexpat.so.1", "libffi.so.8", "libmd.so.0"]
            self.write(f"{len(libs)} libs found in cache `/etc/ld.so.cache'\n")
            for l in libs:
                d = "/lib/x86_64-linux-gnu" if not l.startswith("libstdc") else "/lib/x86_64-linux-gnu"
                self.write(f"\t{l} (libc6,x86-64) => {d}/{l}\n")
            return
        if not self.is_root:
            self.errorWrite("/sbin/ldconfig.real: Can't create temporary cache file /etc/ld.so.cache~: Permission denied\n")
            self.exit_code = 1

    def c_chroot(self, a):
        if "--version" in a:
            self.write("chroot (GNU coreutils) 9.1\n")
            return
        ops = [x for x in a if not x.startswith("-")]
        if not ops:
            self.errorWrite("chroot: missing operand\nTry 'chroot --help' for more information.\n")
            self.exit_code = 125
            return
        d = self.ap(ops[0])
        if not self.is_root:
            self.errorWrite(f"chroot: cannot change root directory to '{ops[0]}': Operation not permitted\n")
            self.exit_code = 125
            return
        if not self.fs.isdir(d):
            self.errorWrite(f"chroot: cannot change root directory to '{ops[0]}': No such file or directory\n")
            self.exit_code = 125
            return
        sh = ops[1:] or [self.environ.get("SHELL", "/bin/bash"), "-i"]
        if d != "/" and not self.fs.exists(d + (sh[0] if sh[0].startswith("/") else "/usr/bin/" + sh[0])):
            self.errorWrite(f"chroot: failed to run command '{sh[0]}': No such file or directory\n")
            self.exit_code = 127
            return
        return self.run_argv(sh)

    # --- daemons / admin
    def c_sshd(self, a):
        if "-V" in a:
            self.errorWrite("OpenSSH_9.2p1 Debian-2+deb12u10, OpenSSL 3.0.20 7 Apr 2026\n")
            return
        argv0 = getattr(self.pp, "argv0", "") or ""
        if not argv0.startswith("/"):
            self.errorWrite("sshd re-exec requires execution with an absolute path\n")
            self.exit_code = 1
            return
        if not self.is_root:
            if "-t" in a or "-T" in a:
                self.errorWrite("sshd: no hostkeys available -- exiting.\n")
                self.exit_code = 1
                return
            self.errorWrite("sshd: no hostkeys available -- exiting.\n")
            self.exit_code = 1
            return
        if "-t" in a:
            return
        if "-T" in a:
            self.write(_sshd_T(self))
            return
        if "-D" in a or "-d" in a or True:
            self.errorWrite("Bind to port 22 on 0.0.0.0 failed: Address already in use.\nBind to port 22 on :: failed: Address already in use.\n"
                            "Cannot bind any address.\n")
            self.exit_code = 255

    def c_cron(self, a):
        if not self.is_root:
            self.errorWrite("cron: can't open or create /var/run/crond.pid: Permission denied\n")
        else:
            self.errorWrite(f"cron: can't lock /var/run/crond.pid, otherpid may be {_cron_pid(self)}: Resource temporarily unavailable\n")
        self.exit_code = 1

    def c_visudo(self, a):
        if "-V" in a or "--version" in a:
            self.write("visudo version 1.9.13p3\nvisudo grammar version 50\n")
            return
        if not self.is_root:
            self.errorWrite("visudo: /etc/sudoers: Permission denied\n")
            self.exit_code = 1
            return
        if "-c" in a or "--check" in a:
            self.write("/etc/sudoers: parsed OK\n")
            try:
                for x in sorted(self.fs.get_path("/etc/sudoers.d")):
                    if "." not in x[0] and not x[0].endswith("~"):
                        self.write(f"/etc/sudoers.d/{x[0]}: parsed OK\n")
            except Exception:
                pass
            return
        return self.run_argv(["vim.basic", "/etc/sudoers"])

    def c_vipw(self, a):
        f = "/etc/group" if self.cmd_name == "vigr" else "/etc/passwd"
        if "-s" in a:
            f = "/etc/gshadow" if self.cmd_name == "vigr" else "/etc/shadow"
        if not self.is_root:
            self.errorWrite(f"{self.cmd_name}: Couldn't lock file: Permission denied\n{self.cmd_name}: {f} is unchanged\n")
            self.exit_code = 1
            return
        return self.run_argv(["vim.basic", f])

    c_vigr = c_vipw

    def c_mke2fs(self, a):
        n = self.cmd_name
        if "-V" in a:
            self.write(f"mke2fs {E2V}\n\tUsing EXT2FS Library version 1.47.0\n")
            return
        ops = [x for x in a if not x.startswith("-")]
        skip = set()
        for i, x in enumerate(a):
            if x in ("-t", "-T", "-L", "-b", "-i", "-I", "-m", "-N", "-O", "-E", "-U", "-g", "-G", "-C", "-d", "-e", "-o", "-r", "-z", "-M", "-l", "-J") and i + 1 < len(a):
                skip.add(i + 1)
        ops = [x for i, x in enumerate(a) if not x.startswith("-") and i not in skip]
        if not ops:
            self.errorWrite(f"Usage: {n} [-c|-l filename] [-b block-size] [-C cluster-size]\n"
                            "\t[-i bytes-per-inode] [-I inode-size] [-J journal-options]\n"
                            "\t[-G flex-group-size] [-N number-of-inodes] [-d root-directory]\n"
                            "\t[-m reserved-blocks-percentage] [-o creator-os]\n"
                            "\t[-g blocks-per-group] [-L volume-label] [-M last-mounted-directory]\n"
                            "\t[-O feature[,...]] [-r fs-revision] [-E extended-option[,...]]\n"
                            "\t[-t fs-type] [-T usage-type ] [-U UUID] [-e errors_behavior][-z undo_file]\n"
                            "\t[-jnqvDFSV] device [blocks-count]\n")
            self.exit_code = 1
            return
        dev = ops[0]
        p = self.ap(dev) if not dev.startswith("/dev/") else dev
        self.write(f"mke2fs {E2V}\n")
        if not self.fs.exists(p):
            self.errorWrite(f"The file {dev} does not exist and no size was specified.\n")
            self.exit_code = 1
            return
        if not self.is_root and (dev.startswith("/dev/") or not self.can_write(p)):
            self.errorWrite(f"{n}: Permission denied while trying to determine filesystem size\n")
            self.exit_code = 1
            return
        if _mounted(dev):
            self.errorWrite(f"{dev} is mounted; will not make a filesystem here!\n")
            self.exit_code = 1
            return
        if dev in _disk_names():
            self.errorWrite(f"{dev} is apparently in use by the system; will not make a filesystem here!\n")
            self.exit_code = 1
            return
        node = self.fs.getfile(p)
        size = node[F.A_SIZE] if node else 0
        if size < 65536:
            self.errorWrite(f"{n}: Device size reported to be zero.  Invalid partition specified, or\n\tpartition table wasn't reread after running fdisk, "
                            "due to\n\ta modified partition being busy and in use.  You may need to reboot\n\tto re-read your partition table.\n")
            self.exit_code = 1
            return
        blocks = size // 4096
        u = "-".join(os.urandom(x).hex() for x in (4, 2, 2, 2, 6))
        self.write(f"Discarding device blocks: done                            \nCreating filesystem with {blocks} 4k blocks and {max(blocks // 4, 16)} inodes\n"
                   f"Filesystem UUID: {u}\n\nAllocating group tables: done                            \n"
                   "Writing inode tables: done                            \nCreating journal (1024 blocks): done\n"
                   "Writing superblocks and filesystem accounting information: done\n\n")

    c_mkfs_ext2 = c_mkfs_ext3 = c_mkfs_ext4 = c_mke2fs

    def lineReceived(self, line):
        st = getattr(self, "state", None)
        if st == "login":
            self.write("Password: ")
            self.protocol.password_input = True
            self.state = "loginpw"
        elif st == "loginpw":
            self.protocol.password_input = False
            self.write("\n")
            self.state = "wait"
            self.callLater(2.5, self._login_bad)
        elif st == "sel":
            self.exit()
        elif st == "copyid":
            self.tries += 1
            self.write("\n")
            if self.tries < 3:
                self.write(f"Permission denied, please try again.\n{self.dest}'s password: ")
            else:
                self.protocol.password_input = False
                self.errorWrite(f"{self.dest}: Permission denied (publickey,password).\r\n")
                self.exit(1)

    def _login_bad(self):
        self.write("\nLogin incorrect\n")
        self.exit(1)

    def handle_CTRL_C(self):
        self.protocol.password_input = False
        self.write("^C\n")
        self.exit(130)


reg(Command_misc, "logger", "mcookie", "namei", "umount", "prlimit", "lsattr", "fallocate", "shred", "ischroot", "tempfile",
    "dnsdomainname", "domainname", "nisdomainname", "ypdomainname", "login", "ld.so", "sensible-browser", "select-editor",
    "ssh-argv0", "ssh-copy-id", "sudoedit", "zgrep", "zegrep", "zfgrep", "zcmp", "zdiff", "uncompress", "unshare", "nsenter")
reg(Command_misc, "swapon", "swapoff", "losetup", "hwclock", "ldconfig", "chroot", "sshd", "cron", "visudo", "vipw", "vigr",
    "mke2fs", "mkfs.ext2", "mkfs.ext3", "mkfs.ext4", sbin=True)


# =============================================================================================== generic fallback
# Every other executable in /usr/bin and /usr/sbin of the fake fs gets a stub, so nothing says "Exec format error".
FAMILY_OF = {
    "coreutils": "coreutils", "util-linux": "util-linux", "util-linux-extra": "util-linux", "mount": "util-linux",
    "bsdutils": "util-linux", "e2fsprogs": "e2fs", "systemd": "systemd", "udev": "systemd", "procps": "procps",
    "iproute2": "iproute2", "dpkg": "dpkg", "passwd": "shadow", "login": "shadow", "gzip": "gzip", "diffutils": "diffutils",
    "ncurses-bin": "ncurses", "libc-bin": "glibc", "debconf": "debconf", "adduser": "adduser", "init-system-helpers": "ish",
    "libpam-modules-bin": "pam", "libpam-runtime": "pam", "debianutils": "debianutils", "sudo": "sudo",
    "python3": "python", "python3.11": "python", "python3-minimal": "python", "ucf": "ucf", "unattended-upgrades": "python",
}
DEV_TOOLS = {"badblocks", "debugfs", "dumpe2fs", "e2freefrag", "e2image", "e2label", "e2mmpstatus", "e2undo", "e4crypt", "e4defrag",
             "resize2fs", "tune2fs", "e2fsck", "fsck.ext2", "fsck.ext3", "fsck.ext4", "fsck", "fsck.cramfs", "fsck.minix",
             "mkfs", "mkfs.bfs", "mkfs.cramfs", "mkfs.minix", "mkswap", "wipefs", "blkdiscard", "blkzone", "blockdev", "fsfreeze",
             "fstrim", "isosize", "swaplabel", "findfs", "partx", "addpart", "delpart", "resizepart", "zramctl", "e2scrub"}
GROUP_TOOLS = {"groupadd", "groupdel", "groupmod", "groupmems", "grpck", "grpconv", "grpunconv", "chgpasswd", "addgroup", "delgroup"}
GETOPT_STYLE = {"shadow", "dpkg", "adduser", "sudo", "debianutils", "ish"}


class Command_stub(B):
    pkg = ""
    sbin = False

    def version_text(self):
        n, fam = self.cmd_name, FAMILY_OF.get(self.pkg, "")
        ver = pkg_version(self, self.pkg) if self.pkg else ""
        up = upstream(ver) if ver else ""
        if fam == "coreutils":
            return (f"{n} (GNU coreutils) 9.1\nCopyright (C) 2022 Free Software Foundation, Inc.\n"
                    "License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n"
                    "This is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n")
        if fam == "util-linux":
            return f"{n} from util-linux 2.38.1\n"
        if fam == "e2fs":
            return f"{n} {E2V}\n\tUsing EXT2FS Library version 1.47.0\n"
        if fam == "systemd":
            return SYSTEMD_VER
        if fam == "procps":
            return f"{n} {PROCPS_VER}"
        if fam == "iproute2":
            return f"{n} utility, iproute2-6.1.0, libbpf 1.1.0\n"
        if fam == "dpkg":
            return f"Debian {n} version {up or '1.21.22'}.\n\nThis is free software; see the GNU General Public License version 2 or\nlater for copying conditions. There is NO warranty.\n"
        if fam == "gzip":
            return f"{n} (gzip) 1.12\n"
        if fam == "diffutils":
            return f"{n} (GNU diffutils) 3.8\nCopyright (C) 2021 Free Software Foundation, Inc.\n"
        if fam == "ncurses":
            return "ncurses 6.4.20221231\n"
        if fam == "glibc":
            return f"{n} (Debian GLIBC {ver or '2.36-9+deb12u14'}) 2.36\nCopyright (C) 2022 Free Software Foundation, Inc.\n"
        if fam == "sudo":
            return f"{n} version {up or '1.9.13p3'}\n"
        if fam == "python":
            return f"Python {PY_VER}\n"
        return f"{n} ({self.pkg or n}) {up}\n" if up else None

    def usage_noargs(self):
        n, fam = self.cmd_name, FAMILY_OF.get(self.pkg, "")
        if fam == "coreutils":
            return f"{n}: missing operand\nTry '{n} --help' for more information.\n", 1
        if fam == "util-linux":
            return f"{n}: bad usage\nTry '{n} --help' for more information.\n", 1
        if fam == "e2fs":
            if n.startswith(("e2fsck", "fsck.ext")):
                return ("Usage: e2fsck [-panyrcdfktvDFV] [-b superblock] [-B blocksize]\n\t\t[-l|-L bad_blocks_file] [-C fd] [-j external_journal]\n"
                        "\t\t[-E extended-options] [-z undo_file] device\n"), 16
            return f"Usage: {n} [-options] device\n", 1
        if fam == "shadow":
            what = "GROUP" if n in GROUP_TOOLS else "LOGIN"
            return (f"Usage: {n} [options] {what}\n\nOptions:\n  -h, --help                    display this help message and exit\n"
                    "  -R, --root CHROOT_DIR         directory to chroot into\n\n"), 2
        if fam == "dpkg":
            return f"{n}: error: need an action option\n\nUse '{n} --help' for program usage information.\n", 2
        if fam == "debconf":
            return f"{n}: not enough parameters\n" if n != "debconf" else "debconf: usage: debconf [options] command [args]\n", 1
        if fam == "adduser":
            return f"{n}: Only one or two names allowed.\n" if False else f"fatal: Only root may add a user or group to the system.\n" \
                if not self.is_root and n.startswith("add") else f"{n}: Specify a name.\n", 1
        if fam == "gzip":
            return f"{n}: missing operand\nTry `{n} --help' for more information.\n" if n != "znew" else "", 1
        if fam == "diffutils":
            return f"{n}: missing operand after '{n}'\n{n}: Try '{n} --help' for more information.\n", 2
        if fam == "ncurses":
            return f"Usage: {n} [options] [terminal]\n", 2
        if fam == "iproute2":
            return f"Usage: {n} [ OPTIONS ] OBJECT {{ COMMAND | help }}\n", 255
        if fam == "glibc":
            return f"Usage: {n} [OPTION...]\nTry '{n} --help' or '{n} --usage' for more information.\n", 1
        return f"Usage: {n} [OPTION]... [ARG]...\nTry '{n} --help' for more information.\n", 1

    def nonroot_sbin(self):
        n, fam = self.cmd_name, FAMILY_OF.get(self.pkg, "")
        ops = [x for x in self.args if not x.startswith("-")]
        dev = ops[0] if ops else ""
        if fam == "e2fs" or n in DEV_TOOLS:
            if n.startswith("mkfs") or n == "mke2fs" or n == "mkswap":
                return f"{n}: Permission denied while trying to determine filesystem size\n" if fam == "e2fs" else \
                    f"{n}: cannot open {dev}: Permission denied\n", 1
            if n.startswith(("e2fsck", "fsck.ext")):
                return (f"e2fsck {E2V}\ne2fsck: Permission denied while trying to open {dev}\n"
                        "You must have r/w access to the filesystem or be root\n"), 8
            if fam == "e2fs":
                return f"{n} {E2V}\n{n}: Permission denied while trying to open {dev}\nCouldn't find valid filesystem superblock.\n", 1
            return f"{n}: cannot open {dev}: Permission denied\n", 1
        if fam == "shadow":
            f = "/etc/group" if n in GROUP_TOOLS else "/etc/passwd"
            return f"{n}: Permission denied.\n{n}: cannot lock {f}; try again later.\n", 1
        if fam == "adduser":
            return ("fatal: Only root may add a user or group to the system.\n" if n.startswith("add") else
                    f"/usr/sbin/{n}: Only root may remove a user or group from the system.\n"), 1
        if fam == "iproute2":
            return "RTNETLINK answers: Operation not permitted\n", 2
        if fam == "pam":
            return f"{n}: Permission denied\n" if n not in ("unix_chkpwd", "unix_update") else \
                "This binary is not designed for running in this way\n-- the system administrator has been informed\n", 1
        if fam == "ish":
            return f"{n}: Permission denied\n", 1
        if fam == "dpkg":
            return f"{n}: error: requested operation requires superuser privilege\n", 2
        if fam == "debconf":
            return f"{n} must be run as root\n", 1
        if fam == "util-linux":
            return f"{n}: {dev + ': ' if dev else ''}Permission denied\n" if n not in ("agetty", "getty", "sulogin") else \
                (f"{n}: must be root\n" if n == "sulogin" else f"{n}: bad speed: {dev or 'tty1'}\n"), 1
        return f"{n}: Permission denied\n", 1

    def run(self):
        a = list(self.args)
        if a and a[0] in ("--version", "-V") and (a[0] == "--version" or FAMILY_OF.get(self.pkg) in ("util-linux", "e2fs", "procps", "iproute2")):
            fam = FAMILY_OF.get(self.pkg, "")
            if fam == "shadow":
                self.errorWrite(f"{self.cmd_name}: unrecognized option '--version'\n")
                txt, code = self.usage_noargs()
                self.errorWrite(txt)
                self.exit_code = 2
                return
            v = self.version_text()
            if v:
                (self.errorWrite if fam == "e2fs" else self.write)(v)
                return
            self.errorWrite(f"{self.cmd_name}: unrecognized option '{a[0]}'\n")
            self.exit_code = 2 if self.pkg in GETOPT_STYLE else 1
            return
        if a and a[0] in ("--help", "-h") and FAMILY_OF.get(self.pkg) not in ("e2fs",):
            txt, _ = self.usage_noargs()
            self.write(txt.split("\nTry ")[0].replace(": missing operand", "").replace(": bad usage", "") + "\n"
                       if "Usage" in txt else f"Usage: {self.cmd_name} [OPTION]... [ARG]...\n")
            return
        if self.sbin and not self.is_root and a:
            txt, code = self.nonroot_sbin()
            if txt:
                self.errorWrite(txt)
            self.exit_code = code
            return
        if not a:
            if self.cmd_name in NOARGS_OK:
                out = NOARGS_OK[self.cmd_name]
                if out:
                    self.write(out(self) if callable(out) else out)
                return
            if self.sbin and not self.is_root and FAMILY_OF.get(self.pkg) in ("shadow", "adduser"):
                txt, code = self.nonroot_sbin()
                self.errorWrite(txt)
                self.exit_code = code
                return
            txt, code = self.usage_noargs()
            if txt:
                self.errorWrite(txt)
            self.exit_code = code
            return
        # with arguments: succeed quietly


NOARGS_OK = {
    "lsmem": "RANGE                                  SIZE  STATE REMOVABLE BLOCK\n0x0000000000000000-0x00000000bfffffff    3G online       yes  0-23\n"
             "0x0000000100000000-0x000000013fffffff    1G online       yes 32-39\n\nMemory block size:       128M\nTotal online memory:       4G\n"
             "Total offline memory:      0B\n",
    "lslocks": "COMMAND           PID  TYPE SIZE MODE  M START END PATH\n",
    "lsirq": "IRQ  TOTAL NAME\nLOC 2984101 Local timer interrupts\nCAL  412083 Function call interrupts\n 26  188331 virtio1-req.0\n"
             " 28   91412 virtio2-input.0\nRES   58200 Rescheduling interrupts\n 29   52099 virtio2-output.0\nTLB    4180 TLB shootdowns\n",
    "lsfd": "COMMAND PID USER ASSOC MODE TYPE SOURCE MNTID INODE NAME\n",
    "wdctl": None, "utmpdump": None, "toe": "ansi            ansi/pc-term compatible with color\ndumb            80-column dumb tty\n"
                                             "linux           Linux console\nscreen          VT 100/ANSI X3.64 virtual terminal\n"
                                             "tmux            tmux terminal multiplexer\nvt100           DEC VT100 (w/advanced video)\n"
                                             "vt220           DEC VT220\nxterm           xterm terminal emulator (X Window System)\n"
                                             "xterm-256color  xterm with 256 colors\n",
    "infocmp": lambda c: f"#\tReading terminfo entry for {c.environ.get('TERM', 'xterm')}.\n{c.environ.get('TERM', 'xterm')}|xterm terminal emulator (X Window System),\n"
                         "\tam, bce, km, mc5i, mir, msgr, npc, xenl,\n\tcolors#8, cols#80, it#8, lines#24, pairs#64,\n",
    "nstat": "#kernel\nIpInReceives                    218             0.0\nIpInDelivers                    218             0.0\n"
             "IpOutRequests                   244             0.0\nTcpInSegs                       216             0.0\nTcpOutSegs                      243             0.0\n",
    "lnstat": None, "rtstat": None, "ctstat": None, "routel": lambda c: "         target            gateway          source    proto    scope    dev tbl\n"
                                                                   "        default           10.0.3.1                     dhcp            eth0 \n",
    "tzselect": None, "savelog": None, "logsave": None, "fincore": None, "rdma": None, "py3versions": None,
    "lessecho": "\n", "lesspipe": "export LESSOPEN=\"| /usr/bin/lesspipe %s\";\nexport LESSCLOSE=\"/usr/bin/lesspipe %s %s\";\n",
    "lessfile": "export LESSOPEN=\"| /usr/bin/lessfile %s\";\nexport LESSCLOSE=\"/usr/bin/lessfile %s %s\";\n",
    "pam-auth-update": None, "update-shells": None, "unattended-upgrade": None, "unattended-upgrades": None,
    "debconf-show": None, "killall5": None, "zic": None, "iconvconfig": None, "pwck": None, "grpck": None,
    "deb-systemd-helper": None, "dpkg-statoverride": None, "dpkg-divert": lambda c: "", "e2scrub_all": None,
    "sudoreplay": None, "cvtsudoers": None, "qemu-ga": None, "logrotate": None, "bashbug": None, "rrsync": None,
    "vimtutor": None, "helpztags": None, "ucfq": None, "lcf": None, "py3clean": None, "py3compile": None,
}


# ---- aliases onto classes from earlier modules, then the stubs
def _known_commands():
    import sys as _sys
    known = {}
    for mname, mod in list(_sys.modules.items()):
        if mname.startswith("cowrie.commands.") and mname != __name__ and isinstance(getattr(mod, "commands", None), dict):
            for k, v in mod.commands.items():
                known.setdefault(k, v)
    return known


def _register_fallbacks():
    known = _known_commands()

    def cls_for(name):
        for k in (f"/usr/bin/{name}", f"/bin/{name}", f"/usr/sbin/{name}", f"/sbin/{name}", name):
            if k in commands:
                return commands[k]
            if k in known:
                return known[k]
        return None

    for alias, real in (("nawk", "awk"), ("mawk", "awk"), ("md5sum.textutils", "md5sum"), ("rbash", "bash"),
                        ("borgbackup", "borg"), ("rename.ul", None), ("pidwait", "pgrep")):
        c = cls_for(real) if real else None
        if c is not None:
            commands[f"/usr/bin/{alias}"] = c
    # all executables of the fake fs
    try:
        # trusted: this is cowrie's own fake-fs pickle (the same file cowrie.shell.fs loads), never attacker input
        import pickle
        path = CowrieConfig.get("shell", "filesystem", fallback="var/custom-fs.pickle")
        with open(path, "rb") as f:
            root = pickle.load(f)
    except Exception:
        return

    def find(p):
        n = root
        for part in [x for x in p.split("/") if x]:
            n = next((c for c in n[F.A_CONTENTS] or [] if c[F.A_NAME] == part), None)
            if n is None:
                return None
        return n

    def final_name(d, node):
        hops, cur_dir = 0, d
        while node is not None and node[F.A_TYPE] == F.T_LINK and hops < 8:
            tgt = node[F.A_TARGET] or ""
            full = tgt if tgt.startswith("/") else posixpath.normpath(posixpath.join(cur_dir, tgt))
            cur_dir = posixpath.dirname(full)
            node = find(full)
            hops += 1
            if node is None:
                return posixpath.basename(full)
        return node[F.A_NAME] if node is not None else None

    txt_base = CowrieConfig.get("honeypot", "txtcmds_path", fallback="share/cowrie/txtcmds")
    for d in ("/usr/bin", "/usr/sbin"):
        dn = find(d)
        if dn is None:
            continue
        for c in list(dn[F.A_CONTENTS] or []):
            name, typ = c[F.A_NAME], c[F.A_TYPE]
            if typ == F.T_DIR:
                continue
            if typ == F.T_FILE and not (c[F.A_MODE] & 0o111):
                continue
            key = f"{d}/{name}"
            alt = ("/bin/" if d == "/usr/bin" else "/sbin/") + name
            if key in commands or alt in commands or key in known or alt in known:
                continue
            if os.path.exists(txt_base + key) or os.path.exists(txt_base + alt):
                continue
            target = final_name(d, c) if typ == F.T_LINK else None
            if target and target != name:
                tc = cls_for(target)
                if tc is not None:
                    commands[key] = tc
                    continue
            pkg = PKG_OF.get(name, "")
            safe = re.sub(r"[^A-Za-z0-9]", "_", name)
            commands[key] = type(f"Command_stub_{safe}", (Command_stub,), {"cmd_name": name, "pkg": pkg, "sbin": d == "/usr/sbin"})


_register_fallbacks()


# ============================================================================================ aws (cli v2)
class Command_aws(B):
    """/usr/local/bin/aws (AWS CLI 2.15.30, persona.py AWSV). The box can't reach S3 (its offsite sync log says
    so), so real calls fail the same way after the CLI's connect retries."""
    cmd_name = "aws"
    USAGE = ("usage: aws [options] <command> <subcommand> [<subcommand> ...] [parameters]\n"
             "To see help text, you can run:\n\n  aws help\n  aws <command> help\n  aws <command> <subcommand> help\n\n")

    def run(self):
        a = list(self.args)
        if self.cmd_name == "aws_completer":
            return
        kver = CowrieConfig.get("shell", "kernel_version", fallback=KVER)
        if "--version" in a:
            self.write(f"aws-cli/2.15.30 Python/3.11.6 Linux/{kver} exe/x86_64.debian.12 prompt/off\n")
            return
        cmds = [x for x in a if not x.startswith("-")]
        if not cmds:
            self.errorWrite(self.USAGE + "aws: error: the following arguments are required: command\n")
            self.exit_code = 252
            return
        if cmds[0] == "help" or "help" in cmds[1:2]:
            self.errorWrite("Could not find executable named \"groff\"\n")
            self.exit_code = 255
            return
        if cmds[0] == "configure":
            if len(cmds) == 1 or cmds[1] not in ("list", "get", "set", "list-profiles"):
                self.errorWrite("\nEOF when reading a line\n" if len(cmds) == 1 else
                                self.USAGE + f"aws: error: argument operation: Invalid choice\n")
                self.exit_code = 1 if len(cmds) == 1 else 252
                return
        home = "/root" if self.is_root else f"/home/{self.login_name()}"
        # round 9: ~/.aws holds only the backup-s3 profile (aws configure --profile backup-s3); no default profile
        profiles, regions, keys, secrets = [], {}, {}, {}
        for fn in ("credentials", "config"):
            try:
                txt = self.fs.file_contents(f"{home}/.aws/{fn}").decode("utf-8", "replace")
            except Exception:
                continue
            cur = None
            for ln in txt.splitlines():
                m = re.match(r"\s*\[(?:profile\s+)?([^\]]+?)\s*\]", ln)
                if m:
                    cur = m.group(1)
                    if cur not in profiles:
                        profiles.append(cur)
                    continue
                m = re.match(r"\s*(\w+)\s*=\s*(\S+)", ln)
                if m and cur:
                    if m.group(1) == "region":
                        regions[cur] = m.group(2)
                    elif m.group(1) == "aws_access_key_id":
                        keys[cur] = m.group(2)
                    elif m.group(1) == "aws_secret_access_key":
                        secrets[cur] = m.group(2)
        prof, explicit = "default", False
        for k, x in enumerate(a):
            if x == "--profile" and k + 1 < len(a):
                prof, explicit = a[k + 1], True
            elif x.startswith("--profile="):
                prof, explicit = x.split("=", 1)[1], True
        if explicit and prof not in profiles:
            self.errorWrite(f"\nThe config profile ({prof}) could not be found\n")
            self.exit_code = 255
            return
        if cmds[0] == "configure":
            if cmds[1] == "list-profiles":
                self.write("".join(x + "\n" for x in profiles))
                return
            if cmds[1] == "list":
                row = lambda n, v, t, l: f"{n:>10} {v:>24} {t:>16}    {l}\n"
                ns = ("<not set>", "None", "None")
                out = row("Name", "Value", "Type", "Location") + row("----", "-----", "----", "--------")
                out += row("profile", *((prof, "manual", "--profile") if explicit else ns))
                if prof in keys:
                    out += row("access_key", "****************" + keys[prof][-4:], "shared-credentials-file", "")
                    out += row("secret_key", "****************" + secrets.get(prof, "????")[-4:], "shared-credentials-file", "")
                else:
                    out += row("access_key", *ns) + row("secret_key", *ns)
                out += row("region", *((regions[prof], "config-file", "~/.aws/config") if prof in regions else ns))
                self.write(out)
            elif cmds[1] == "get" and len(cmds) > 2:
                v = {"region": regions.get(prof), "aws_access_key_id": None}.get(cmds[2])
                if v:
                    self.write(v + "\n")
                else:
                    self.exit_code = 1
            return
        if prof not in keys:
            self.errorWrite("\nUnable to locate credentials. You can configure credentials by running \"aws configure\".\n")
            self.exit_code = 253
            return
        svc = cmds[0]
        host = "s3.eu-west-1.amazonaws.com" if svc == "s3" else f"{svc}.eu-west-1.amazonaws.com"
        self._msg = f"\nCould not connect to the endpoint URL: \"https://{host}/\"\n"
        self.callLater(21.0, self._fail)
        return True

    def _fail(self):
        self.errorWrite(self._msg)
        self.exit(255)


for _p in ("/usr/local/bin/aws", "aws"):
    commands[_p] = Command_aws
commands["/usr/local/bin/aws_completer"] = commands["aws_completer"] = type("Command_aws_completer", (Command_aws,), {"cmd_name": "aws_completer"})


class Command_wg(B):
    """/usr/bin/wg (wireguard-tools 1.0.20210914, installed 2025-06 for the office VPN). No interface is up."""
    cmd_name = "wg"

    def run(self):
        a = list(self.args)
        sub = a[0] if a else "show"
        if sub in ("--version", "-v", "version"):
            self.write("wireguard-tools v1.0.20210914 - https://git.zx2c4.com/wireguard-tools/\n")
            return
        if sub in ("--help", "-h", "help"):
            self.write("Usage: wg <cmd> [<args>]\n\nAvailable subcommands:\n"
                       "  show: Shows the current configuration and device information\n"
                       "  showconf: Shows the current configuration of a given WireGuard interface, for use with `setconf'\n"
                       "  set: Change the current configuration, add peers, remove peers, or change peers\n"
                       "  setconf: Applies a configuration file to a WireGuard interface\n"
                       "  addconf: Appends a configuration file to a WireGuard interface\n"
                       "  syncconf: Synchronizes a configuration file to a WireGuard interface\n"
                       "  genkey: Generates a new private key and writes it to stdout\n"
                       "  genpsk: Generates a new preshared key and writes it to stdout\n"
                       "  pubkey: Reads a private key from stdin and writes a public key to stdout\n"
                       "You may pass `--help' to any of these subcommands to view usage.\n")
            return
        if sub in ("genkey", "genpsk"):
            import base64 as _b64
            import os as _o
            k = bytearray(_o.urandom(32))
            if sub == "genkey":
                k[0] &= 248; k[31] = (k[31] & 127) | 64
            self.write(_b64.b64encode(bytes(k)).decode() + "\n")
            return
        if sub == "pubkey":
            import base64 as _b64
            import hashlib as _h
            data = (self.input_data or b"") if isinstance(getattr(self, "input_data", None), bytes) else b""
            try:
                raw = _b64.b64decode(data.strip(), validate=True)
                ok = len(raw) == 32
            except Exception:
                ok = False
            if not ok:
                self.errorWrite("pubkey: Key is not the correct length or format\n")
                self.exit_code = 1
                return
            self.write(_b64.b64encode(_h.sha256(b"x25519:" + raw).digest()).decode() + "\n")
            return
        if sub in ("show", "showconf", "set", "setconf", "addconf", "syncconf"):
            if not self.is_root:
                self.errorWrite("Unable to access interface: Operation not permitted\n")
                self.exit_code = 1
                return
            if sub == "show" and (len(a) < 2 or a[1] in ("all", "interfaces")):
                return  # no WireGuard interface exists
            self.errorWrite("Unable to access interface: No such device\n")
            self.exit_code = 1
            return
        self.errorWrite(f"Invalid subcommand: `{sub}'\n")
        self.exit_code = 1


class Command_wg_quick(B):
    cmd_name = "wg-quick"

    def run(self):
        a = list(self.args)
        if len(a) != 2 or a[0] not in ("up", "down", "save", "strip"):
            self.errorWrite("Usage: wg-quick [ up | down | save | strip ] [ CONFIG_FILE | INTERFACE ]\n\n"
                            "  CONFIG_FILE is a configuration file, whose filename is the interface name\n"
                            "  followed by `.conf'. Otherwise, INTERFACE is an interface name, with\n"
                            "  configuration found at /etc/wireguard/INTERFACE.conf. It is to be readable\n"
                            "  by wg(8)'s `setconf' sub-command, with the exception of the following additions\n"
                            "  to the [Interface] section, which are handled by wg-quick:\n\n"
                            "  - Address: may be specified one or more times and contains one or more\n"
                            "    IP addresses, with an optional CIDR mask, to be set for the interface.\n"
                            "  - DNS: an optional DNS server to use while the device is up.\n"
                            "  - MTU: an optional MTU for the interface; if unspecified, auto-calculated.\n"
                            "  - Table: an optional routing table to which routes will be added; if\n"
                            "    unspecified or `auto', the default table is used. If `off', no routes\n"
                            "    are added.\n"
                            "  - PreUp, PostUp, PreDown, PostDown: script snippets which will be executed\n"
                            "    by bash(1) at the corresponding phases of the link, most commonly used\n"
                            "    to configure DNS. The string `%i' is expanded to INTERFACE.\n"
                            "  - SaveConfig: if set to `true', the configuration is saved from the current\n"
                            "    state of the interface upon shutdown.\n\n"
                            "See wg-quick(8) for more info and examples.\n")
            self.exit_code = 1
            return
        if not self.is_root:
            self.errorWrite("wg-quick: Permission denied\n" if False else
                            f"[#] ip link add {a[1]} type wireguard\nRTNETLINK answers: Operation not permitted\n")
            self.exit_code = 2
            return
        name = a[1][:-5].rsplit("/", 1)[-1] if a[1].endswith(".conf") else a[1]
        conf = a[1] if "/" in a[1] else f"/etc/wireguard/{name}.conf"
        if not self.fs.exists(conf):
            self.errorWrite(f"wg-quick: `{conf}' does not exist\n")
            self.exit_code = 1
            return
        if a[0] == "down":
            self.errorWrite(f"wg-quick: `{name}' is not a WireGuard interface\n")
            self.exit_code = 1
            return
        try:
            txt = self.fs.file_contents(conf).decode("utf-8", "replace")
        except Exception:
            txt = ""
        ep = re.search(r"^\s*Endpoint\s*=\s*(\S+)", txt, re.M | re.I)
        host = ep.group(1).rsplit(":", 1)[0].strip("[]") if ep else ""
        self.errorWrite(f"[#] ip link add {name} type wireguard\n[#] wg setconf {name} /dev/fd/63\n")
        if host and not re.fullmatch(r"[\d.]+|[0-9a-fA-F:]+", host):  # no DNS out of this subnet (egress 80/443 only)
            self._lines = [f"Temporary failure in name resolution: `{ep.group(1)}'. Trying again in {x:.2f} seconds...\n"
                           for x in (1.0, 1.2, 1.44, 1.73, 2.07, 2.49, 2.99, 3.58, 4.3, 5.16)]
            self._name, self._ep = name, ep.group(1)
            self._step()
            return True
        self.errorWrite(f"[#] ip link delete dev {name}\n")
        self.exit_code = 1

    def _step(self):
        if self._lines:
            ln = self._lines.pop(0)
            self.errorWrite(ln)
            self.callLater(float(ln.rsplit(" in ", 1)[1].split()[0]), self._step)
            return
        self.errorWrite(f"Name or service not known: `{self._ep}'\nConfiguration parsing error\n[#] ip link delete dev {self._name}\n")
        self.exit(1)


for _p in ("/usr/bin/wg", "wg"):
    commands[_p] = Command_wg
for _p in ("/usr/bin/wg-quick", "wg-quick"):
    commands[_p] = Command_wg_quick
