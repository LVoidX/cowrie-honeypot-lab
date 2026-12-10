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

commands: dict = {}

KVER = "6.1.0-21-amd64"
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
