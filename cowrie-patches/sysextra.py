# lab realism patch 2026-12-10: "sysextra" - the Debian 12 tools that stock Cowrie answered with
# "cannot execute binary file: Exec format error" (or that were missing): systemctl, hostnamectl, timedatectl,
# journalctl, ss, ip, file, stat, readlink, realpath, lsblk, findmnt, blkid, od, xxd, seq, timeout, getent,
# dpkg / dpkg-query, sysctl, mktemp, tac, sha224/384/512sum, tty, nproc, lscpu, vmstat, watch, lsof,
# gzip/gunzip/zcat, diff, cmp, comm, rev, fold, nl, expand, split.
# Targets Debian 12 bookworm: coreutils 9.1, util-linux 2.38.1, systemd 252, iproute2 6.1, procps-ng 4.0.2, file 5.44.
#
# Install as src/cowrie/commands/sysextra.py and add "sysextra" to command_modules in
# src/cowrie/commands/__init__.py just BEFORE "netfw" (netfw must stay last).
# Needs no data files. Facts that must stay consistent with the rest of the honeypot live in the DATA section
# at the top (UNITS = systemd unit table, DISKS/MOUNTS = block devices, SOCKETS = listeners, PACKAGES = dpkg
# fallback list, SYSCTL). Add backup-job units to UNITS later.
#
# It reuses at runtime: ifconfig.py (MAC, fe80 address, counters), /proc/cpuinfo, /etc/passwd, /etc/group,
# /etc/hosts, /var/lib/dpkg/status (if it has content), realism/processes.json (via protocol.user.server.process),
# [honeypot] hostname / boot_epoch and [shell] kernel_version / kernel_build_string from cowrie.cfg.
from __future__ import annotations

import calendar
import difflib
import fnmatch
import getopt
import gzip as _gz
import hashlib
import math
import posixpath
import random
import re
import stat as _stat
import struct
import time
import traceback
import uuid as _uuid
import zlib

from twisted.internet import reactor

from cowrie.core.config import CowrieConfig
from cowrie.shell import fs as F
from cowrie.shell.command import HoneyPotCommand

commands: dict = {}

# =====================================================================================================
# DATA
# =====================================================================================================
# round 9: the kernel root installed by hand on 2026-10-21 (apt upgrade -y; reboot) = cowrie.cfg [shell]; the boots
# before that ran the kernel of the 12.10 cloud image (unattended-upgrades blacklists linux-, see persona.py)
KERNEL_FALLBACK = ("6.1.0-46-amd64", "#1 SMP PREEMPT_DYNAMIC Debian 6.1.172-1 (2026-10-08)")
KERNEL_OLD = ("6.1.0-32-amd64", "#1 SMP PREEMPT_DYNAMIC Debian 6.1.129-1 (2025-02-27)")
KPKG = {"6.1.0-46-amd64": "6.1.172-1", "6.1.0-32-amd64": "6.1.129-1"}
SYSTEMD_VERSION = "252.39-1~deb12u2"  # = dpkg status / systemctl --version
TASKS_LIMIT = 4575
MEM_KB = (4054744, 2166112, 1328460, 3652120)  # total, free, cache, avail: same as the fake /proc/meminfo / top.py
SD_PRESET = "enabled"
UNICODE = True  # Debian cloud images set LANG=C.UTF-8: systemd/lsblk draw with unicode bullets and tree lines

# ---- block devices (coordinator spec): sda = cloud root disk, sdb = 2 TB backup disk -----------------
# size in bytes; lsblk prints 2000398934016 as 1.8T, which matches df's "1.8T".
BIND_MPS = {"sda1": ["/var/tmp", "/tmp", "/home", "/"]}  # r13: fstab self-bind mounts (noexec), newest first
DISKS = [
    dict(name="sda", maj=8, min=0, size=53687091200, model="QEMU HARDDISK", parts=[
        dict(name="sda1", min=1, size=53551824896, fstype="ext4", fsver="1.0", label="", mount="/", avail="42G", use="8%"),
        dict(name="sda14", min=14, size=3145728, fstype="", fsver="", label="", mount=""),
        dict(name="sda15", min=15, size=130023424, fstype="vfat", fsver="FAT32", label="UEFI", mount="/boot/efi",
             avail="113M", use="10%"),
    ]),
    dict(name="sdb", maj=8, min=16, size=2000398934016, model="QEMU HARDDISK", parts=[
        dict(name="sdb1", min=17, size=2000397885440, fstype="ext4", fsver="1.0", label="backup",
             mount="/srv/backup", avail="662G", use="62%"),
    ]),
]

# ---- mount table (findmnt); keep in sync with the mount/df txtcmds. {uid}/{gid} filled per user ----------
MOUNTS = [
    ("/", "/dev/sda1", "ext4", "rw,relatime,discard,errors=remount-ro"),
    ("/sys", "sysfs", "sysfs", "rw,nosuid,nodev,noexec,relatime"),
    ("/sys/kernel/security", "securityfs", "securityfs", "rw,nosuid,nodev,noexec,relatime"),
    ("/sys/fs/cgroup", "cgroup2", "cgroup2", "rw,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot"),
    ("/sys/fs/pstore", "pstore", "pstore", "rw,nosuid,nodev,noexec,relatime"),
    ("/sys/fs/bpf", "bpf", "bpf", "rw,nosuid,nodev,noexec,relatime,mode=700"),
    ("/sys/kernel/debug", "debugfs", "debugfs", "rw,nosuid,nodev,noexec,relatime"),
    ("/sys/kernel/tracing", "tracefs", "tracefs", "rw,nosuid,nodev,noexec,relatime"),
    ("/sys/kernel/config", "configfs", "configfs", "rw,nosuid,nodev,noexec,relatime"),
    ("/sys/fs/fuse/connections", "fusectl", "fusectl", "rw,nosuid,nodev,noexec,relatime"),
    ("/proc", "proc", "proc", "rw,nosuid,nodev,noexec,relatime"),
    ("/proc/sys/fs/binfmt_misc", "systemd-1", "autofs",
     "rw,relatime,fd=30,pgrp=1,timeout=0,minproto=5,maxproto=5,direct,pipe_ino=13417"),
    ("/dev", "udev", "devtmpfs", "rw,nosuid,relatime,size=1995556k,nr_inodes=498889,mode=755,inode64"),
    ("/dev/pts", "devpts", "devpts", "rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000"),
    ("/dev/shm", "tmpfs", "tmpfs", "rw,nosuid,nodev,noexec,inode64"),
    ("/dev/mqueue", "mqueue", "mqueue", "rw,nosuid,nodev,noexec,relatime"),
    ("/dev/hugepages", "hugetlbfs", "hugetlbfs", "rw,relatime,pagesize=2M"),
    ("/run", "tmpfs", "tmpfs", "rw,nosuid,nodev,noexec,relatime,size=405476k,mode=755,inode64"),
    ("/run/lock", "tmpfs", "tmpfs", "rw,nosuid,nodev,noexec,relatime,size=5120k,inode64"),
    ("/boot/efi", "/dev/sda15", "vfat",
     "rw,relatime,fmask=0022,dmask=0022,codepage=437,iocharset=ascii,shortname=mixed,utf8,errors=remount-ro"),
    ("/srv/backup", "/dev/sdb1", "ext4", "rw,noatime"),
    ("/home", "/dev/sda1[/home]", "ext4", "rw,nosuid,nodev,noexec,relatime,discard,errors=remount-ro"),
    ("/tmp", "/dev/sda1[/tmp]", "ext4", "rw,nosuid,nodev,noexec,relatime,discard,errors=remount-ro"),
    ("/var/tmp", "/dev/sda1[/var/tmp]", "ext4", "rw,nosuid,nodev,noexec,relatime,discard,errors=remount-ro"),
    ("/run/user/{uid}", "tmpfs", "tmpfs",
     "rw,nosuid,nodev,relatime,size=405472k,nr_inodes=101368,mode=700{ug},inode64"),
]

# ---- listening sockets (ss / lsof); the established ssh session is added per connection -----------------
# (proto, local addr, port, recv-q, send-q, comm, pid, fd)
SOCKETS = [
    ("tcp", "0.0.0.0", 22, 0, 128, "sshd", 397, 3),
    ("tcp", "[::]", 22, 0, 128, "sshd", 397, 4),
    ("tcp", "0.0.0.0", 873, 0, 5, "rsync", 410, 4),
    ("tcp", "[::]", 873, 0, 5, "rsync", 410, 5),
    ("udp", "{ip}%eth0", 68, 0, 0, "systemd-network", 341, 15),
]
UNIX_SOCKETS = [  # (netid, state, path, inode, comm, pid, fd)
    ("u_str", "LISTEN", "/run/systemd/private", 11289, "systemd", 1, 25),
    ("u_str", "LISTEN", "/run/dbus/system_bus_socket", 11299, "systemd", 1, 36),
    ("u_dgr", "UNCONN", "/run/systemd/notify", 11262, "systemd", 1, 21),
    ("u_str", "LISTEN", "/run/systemd/journal/stdout", 11271, "systemd", 1, 27),
    ("u_dgr", "UNCONN", "/run/systemd/journal/socket", 11275, "systemd-journal", 187, 8),
    ("u_dgr", "UNCONN", "/run/systemd/journal/dev-log", 11277, "systemd-journal", 187, 10),
    ("u_seq", "LISTEN", "/run/udev/control", 11304, "systemd-udevd", 212, 3),
    ("u_str", "LISTEN", "/run/systemd/inaccessible/sock", 11307, "systemd", 1, 40),
]
SERVICES = {22: "ssh", 873: "rsync", 68: "bootpc", 53: "domain", 80: "http", 443: "https", 25: "smtp", 123: "ntp",
            21: "ftp", 23: "telnet", 3306: "mysql", 5432: "postgresql"}

# ---- systemd units -----------------------------------------------------------------------------------------
# Each entry: name, desc, active/sub, enabled (unit file state), preset, pid + cmd (main process, must exist in
# processes.json for running services), at (seconds after boot it became active), docs, path, extra status lines.
# Timers: sched = list of (weekday 0=Mon..6=Sun or None, hour, minute, second), svc = service it triggers.
# A timer's service is looked up by name; "last run" of a service comes from its timer.
UNITS: list = []


def _u(name, desc, active="active", sub=None, enabled="static", preset="-", pid=None, cmd=None, at=8,
       docs=(), path=None, **kw):
    kind = name.rsplit(".", 1)[1]
    if sub is None:
        sub = {"service": "running", "socket": "listening", "timer": "waiting", "target": "active",
               "mount": "mounted", "slice": "active", "scope": "running"}[kind]
    d = dict(name=name, desc=desc, kind=kind, active=active, sub=sub, enabled=enabled, preset=preset, pid=pid,
             cmd=cmd, at=at, docs=list(docs), path=path, load="loaded")
    d.update(kw)
    UNITS.append(d)
    return d


_SYS = "/lib/systemd/system/"
# --- services that really run (pids/cmdlines = realism/processes.json) ---
_u("cron.service", "Regular background program processing daemon", enabled="enabled", preset="enabled", pid=382,
   cmd="/usr/sbin/cron -f", at=9, docs=["man:cron(8)"], comm="cron", mem="1.1M", cpu="5.012s",
   exec_start="/usr/sbin/cron -f $EXTRA_OPTS")
_u("dbus.service", "D-Bus System Message Bus", pid=383, at=9, comm="dbus-daemon", mem="1.6M", cpu="2.331s",
   cmd="/usr/bin/dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only",
   docs=["man:dbus-daemon(1)"], exec_start="/usr/bin/dbus-daemon --system --address=systemd: --nofork --nopidfile "
                                          "--systemd-activation --syslog-only")
_u("getty@tty1.service", "Getty on tty1", enabled="enabled", preset="enabled", pid=401, at=12, comm="agetty",
   cmd="/sbin/agetty -o \"-p -- \\u\" --noclear - linux", mem="196.0K", cpu="21ms", docs=["man:agetty(8)", "man:systemd-getty-generator(8)"],
   path=_SYS + "getty@.service", exec_start="-/sbin/agetty -o '-p -- \\\\u' --noclear %I $TERM")
_u("serial-getty@ttyS0.service", "Serial Getty on ttyS0", enabled="enabled", preset="enabled", pid=402, at=12,
   comm="agetty", cmd="/sbin/agetty -o \"-p -- \\u\" --keep-baud 115200,57600,38400,9600 - vt220", mem="228.0K",
   cpu="25ms", docs=["man:agetty(8)", "man:systemd-getty-generator(8)"], path=_SYS + "serial-getty@.service",
   exec_start="-/sbin/agetty -o '-p -- \\\\u' --keep-baud 115200,57600,38400,9600 %I $TERM")
_u("qemu-guest-agent.service", "QEMU Guest Agent", pid=391, at=10, comm="qemu-ga", mem="1.9M", cpu="1min 3.114s",
   cmd="/usr/sbin/qemu-ga", path=_SYS + "qemu-guest-agent.service", exec_start="/usr/sbin/qemu-ga")
_u("rsync.service", "fast remote file copy program daemon", enabled="enabled", preset="enabled", pid=410, at=11,
   comm="rsync", cmd="/usr/bin/rsync --daemon --no-detach", docs=["man:rsyncd.conf(5)"], mem="1.5M", cpu="87ms",
   exec_start="/usr/bin/rsync --daemon --no-detach")
_u("ssh.service", "OpenBSD Secure Shell server", enabled="enabled", preset="enabled", pid=397, at=10, comm="sshd",
   cmd="sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", docs=["man:sshd(8)", "man:sshd_config(5)"],
   mem="9.2M", cpu="1.482s", exec_pre="/usr/sbin/sshd -t", exec_start="/usr/sbin/sshd -D $SSHD_OPTS",
   exec_pre_pid=396)
_u("systemd-journald.service", "Journal Service", pid=187, at=3, comm="systemd-journal", mem="31.4M", cpu="3.944s",
   cmd="/lib/systemd/systemd-journald", docs=["man:systemd-journald.service(8)", "man:journald.conf(5)"],
   exec_start="/lib/systemd/systemd-journald")
_u("systemd-logind.service", "User Login Management", pid=388, at=10, comm="systemd-logind", mem="3.7M",
   cpu="1.823s", cmd="/lib/systemd/systemd-logind", docs=["man:sd-login(3)", "man:systemd-logind.service(8)",
                                                          "man:logind.conf(5)", "man:org.freedesktop.login1(5)"],
   exec_start="/lib/systemd/systemd-logind")
_u("systemd-networkd.service", "Network Configuration", enabled="enabled", preset="enabled", pid=341, at=7,
   comm="systemd-network", mem="3.4M", cpu="1.047s", cmd="/lib/systemd/systemd-networkd",
   docs=["man:systemd-networkd.service(8)", "man:org.freedesktop.network1(5)"],
   exec_start="/lib/systemd/systemd-networkd")
_u("systemd-timesyncd.service", "Network Time Synchronization", enabled="enabled", preset="enabled", pid=365, at=8,
   comm="systemd-timesyn", mem="2.1M", cpu="1.912s", cmd="/lib/systemd/systemd-timesyncd",
   docs=["man:systemd-timesyncd.service(8)"], exec_start="/lib/systemd/systemd-timesyncd")
_u("systemd-udevd.service", "Rule-based Manager for Device Events and Files", pid=212, at=4, comm="systemd-udevd",
   mem="5.7M", cpu="1.201s", cmd="/lib/systemd/systemd-udevd", docs=["man:systemd-udevd.service(8)", "man:udev(7)"],
   exec_start="/lib/systemd/systemd-udevd")
_u("unattended-upgrades.service", "Unattended Upgrades Shutdown", enabled="enabled", preset="enabled", pid=433,
   at=11, comm="unattended-upgr", mem="9.5M", cpu="242ms", docs=["man:unattended-upgrade(8)"],
   cmd="/usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal",
   exec_start="/usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal")
# --- one-shots that ran at boot (active/exited) ---
for _n, _d, _e in [
    ("console-setup.service", "Set console font and keymap", "enabled"),
    ("e2scrub_reap.service", "Remove Stale Online ext4 Metadata Check Snapshots", "enabled"),
    ("keyboard-setup.service", "Set the console keyboard layout", "enabled"),
    ("kmod-static-nodes.service", "Create List of Static Device Nodes", "static"),
    ("systemd-journal-flush.service", "Flush Journal to Persistent Storage", "static"),
    ("systemd-modules-load.service", "Load Kernel Modules", "static"),
    ("systemd-random-seed.service", "Load/Save Random Seed", "static"),
    ("systemd-remount-fs.service", "Remount Root and Kernel File Systems", "static"),
    ("systemd-sysctl.service", "Apply Kernel Variables", "static"),
    ("systemd-tmpfiles-setup-dev.service", "Create Static Device Nodes in /dev", "static"),
    ("systemd-tmpfiles-setup.service", "Create System Files and Directories", "static"),
    ("systemd-udev-trigger.service", "Coldplug All udev Devices", "static"),
    ("systemd-update-utmp.service", "Record System Boot/Shutdown in UTMP", "static"),
    ("systemd-user-sessions.service", "Permit User Sessions", "static"),
]:
    _u(_n, _d, sub="exited", enabled=_e, preset="enabled" if _e == "enabled" else "-", at=5, oneshot=True)
# round 10: cloud-init (debian genericcloud image, Oracle datasource) ran its four stages this boot
for _n, _d, _at in [("cloud-init-local.service", "Initial cloud-init job (pre-networking)", 6),
                    ("cloud-init.service", "Initial cloud-init job (metadata service crawler)", 7),
                    ("cloud-config.service", "Apply the settings specified in cloud-config", 11),
                    ("cloud-final.service", "Execute cloud user/final scripts", 14)]:
    _u(_n, _d, sub="exited", enabled="enabled", preset="enabled", at=_at, oneshot=True, path=_SYS + _n,
       exec_start="/usr/bin/cloud-init " + {"cloud-init-local.service": "init --local", "cloud-init.service": "init",
                                            "cloud-config.service": "modules --mode=config",
                                            "cloud-final.service": "modules --mode=final"}[_n])
_u("user-runtime-dir@{uid}.service", "User Runtime Directory /run/user/{uid}", sub="exited", at=0, oneshot=True,
   path=_SYS + "user-runtime-dir@.service", dynamic="uid", docs=["man:user@.service(5)"])
# --- backup job: borg-check (weekly Sun 05:00, last run ok); add further backup units the same way ---
_u("borg-check.service", "Verify borg repositories", active="inactive", sub="dead", enabled="static",
   path="/etc/systemd/system/borg-check.service", oneshot=True, ran_by="borg-check.timer", cpu_ran="41min 17s",
   exec_start="/usr/local/sbin/borg-check-all", run_secs=2477, user="root", pid_inc=34,
   unit_text="[Unit]\nDescription=Verify borg repositories\nAfter=srv-backup.mount\nRequires=srv-backup.mount\n\n"
             "[Service]\nType=oneshot\nNice=10\nIOSchedulingClass=idle\nExecStart=/usr/local/sbin/borg-check-all\n")
_u("borg-check.timer", "Weekly borg repository check", enabled="enabled", preset="enabled", at=11,
   path="/etc/systemd/system/borg-check.timer", svc="borg-check.service", sched=[(6, 5, 0, 0)], jit=900,
   unit_text="[Unit]\nDescription=Weekly borg repository check\n\n[Timer]\nOnCalendar=Sun *-*-* 05:00:00\n"
             "RandomizedDelaySec=15min\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n")
# --- standard Debian timers and their (inactive) services ---
for _t, _d, _sd, _sched, _ss in [
    ("apt-daily", "Daily apt download activities", "Daily apt download activities",
     [(None, 6, 0, 0), (None, 18, 0, 0)], "apt-get update"),
    ("apt-daily-upgrade", "Daily apt upgrade and clean activities", "Daily apt upgrade and clean activities",
     [(None, 6, 0, 0)], "apt-get upgrade"),
    ("dpkg-db-backup", "Daily dpkg database backup timer", "Daily dpkg database backup service",
     [(None, 0, 0, 0)], "/usr/libexec/dpkg/dpkg-db-backup"),
    ("e2scrub_all", "Periodic ext4 Online Metadata Check for All Filesystems",
     "Online ext4 Metadata Check for All Filesystems", [(6, 3, 10, 0)], "/usr/lib/x86_64-linux-gnu/e2fsprogs/e2scrub_all_cron"),
    ("fstrim", "Discard unused blocks once a week", "Discard unused filesystem blocks", [(0, 0, 0, 0)],
     "/sbin/fstrim --listed-in /etc/fstab:/proc/self/mountinfo --verbose --quiet-unsupported"),
    ("logrotate", "Daily rotation of log files", "Rotate log files", [(None, 0, 0, 0)],
     "/usr/sbin/logrotate /etc/logrotate.conf"),
    ("man-db", "Daily man-db regeneration", "Daily man-db regeneration", [(None, 0, 0, 0)],
     "/usr/bin/mandb --quiet"),
    ("systemd-tmpfiles-clean", "Daily Cleanup of Temporary Directories", "Cleanup of Temporary Directories",
     [(None, 3, 27, 0)], "systemd-tmpfiles --clean"),
]:
    _u(_t + ".timer", _d, enabled="enabled", preset="enabled" if _t != "systemd-tmpfiles-clean" else "-",
       at=11, svc=_t + ".service", sched=_sched, path=_SYS + _t + ".timer")
    _u(_t + ".service", _sd, active="inactive", sub="dead", enabled="static", oneshot=True, ran_by=_t + ".timer",
       exec_start=_ss, run_secs=4, cpu_ran="38ms", user="root")
# real Debian timer settings: RandomizedDelaySec (jit), OnBootSec/OnUnitActiveSec (boot_rel); run time + pids used
for _n, _kw in [("apt-daily.timer", dict(jit=43200)), ("apt-daily-upgrade.timer", dict(jit=3600)),
                ("fstrim.timer", dict(jit=6000)), ("systemd-tmpfiles-clean.timer", dict(boot_rel=(900, 86400))),
                ("apt-daily.service", dict(run_secs=14, pid_inc=170)), ("apt-daily-upgrade.service", dict(run_secs=23, pid_inc=240)),
                ("man-db.service", dict(run_secs=9, pid_inc=38)), ("logrotate.service", dict(run_secs=2, pid_inc=12)),
                ("dpkg-db-backup.service", dict(run_secs=1, pid_inc=9)), ("e2scrub_all.service", dict(run_secs=1, pid_inc=7)),
                ("fstrim.service", dict(run_secs=1, pid_inc=4))]:
    next(_x for _x in UNITS if _x["name"] == _n).update(_kw)
# --- sockets, mounts, targets, slices ---
for _n, _d in [("dbus.socket", "D-Bus System Message Bus Socket"), ("systemd-initctl.socket", "initctl Compatibility Named Pipe"),
               ("systemd-journald-audit.socket", "Journal Audit Socket"),
               ("systemd-journald-dev-log.socket", "Journal Socket (/dev/log)"),
               ("systemd-journald.socket", "Journal Socket"),
               ("systemd-networkd.socket", "Network Service Netlink Socket"),
               ("systemd-udevd-control.socket", "udev Control Socket"),
               ("systemd-udevd-kernel.socket", "udev Kernel Socket")]:
    _u(_n, _d, at=2, enabled="static" if _n != "systemd-networkd.socket" else "enabled",
       preset="-" if _n != "systemd-networkd.socket" else "enabled", path=_SYS + _n)
for _n, _d, _src in [("-.mount", "Root Mount", "/dev/sda1"), ("boot-efi.mount", "/boot/efi", "/dev/sda15"),
                     ("srv-backup.mount", "/srv/backup", "/dev/sdb1"),
                     ("home.mount", "/home", "/home"), ("tmp.mount", "/tmp", "/tmp"),
                     ("var-tmp.mount", "/var/tmp", "/var/tmp"), ("dev-shm.mount", "/dev/shm", "tmpfs"),
                     ("dev-hugepages.mount", "Huge Pages File System", "hugetlbfs"),
                     ("dev-mqueue.mount", "POSIX Message Queue File System", "mqueue"),
                     ("sys-fs-fuse-connections.mount", "FUSE Control File System", "fusectl"),
                     ("sys-kernel-config.mount", "Kernel Configuration File System", "configfs"),
                     ("sys-kernel-debug.mount", "Kernel Debug File System", "debugfs"),
                     ("sys-kernel-tracing.mount", "Kernel Trace File System", "tracefs"),
                     ("proc-sys-fs-binfmt_misc.mount", "Arbitrary Executable File Formats File System", "systemd-1"),
                     ("run-user-{uid}.mount", "/run/user/{uid}", "tmpfs")]:
    _gen = ("-.mount", "boot-efi.mount", "srv-backup.mount", "home.mount", "tmp.mount", "var-tmp.mount", "dev-shm.mount")
    _u(_n, _d, at=2, enabled="generated" if _n in _gen else "static",
       path=("/run/systemd/generator/" + _n) if _n in _gen else _SYS + _n, what=_src,
       dynamic="uid" if "{uid}" in _n else None)
for _n, _d in [("basic.target", "Basic System"), ("cryptsetup.target", "Local Encrypted Volumes"),
               ("getty.target", "Login Prompts"), ("local-fs-pre.target", "Preparation for Local File Systems"),
               ("local-fs.target", "Local File Systems"), ("multi-user.target", "Multi-User System"),
               ("network-online.target", "Network is Online"), ("network-pre.target", "Preparation for Network"),
               ("network.target", "Network"), ("nss-user-lookup.target", "User and Group Name Lookups"),
               ("paths.target", "Path Units"), ("remote-fs.target", "Remote File Systems"),
               ("slices.target", "Slice Units"), ("sockets.target", "Socket Units"), ("swap.target", "Swaps"),
               ("sysinit.target", "System Initialization"), ("time-set.target", "System Time Set"),
               ("timers.target", "Timer Units"), ("veritysetup.target", "Local Verity Protected Volumes")]:
    _u(_n, _d, at=6, path=_SYS + _n, enabled="static")
for _n, _d in [("-.slice", "Root Slice"), ("system.slice", "System Slice"),
               ("system-getty.slice", "Slice /system/getty"), ("system-serial\\x2dgetty.slice", "Slice /system/serial-getty"),
               ("user.slice", "User and Session Slice"), ("user-{uid}.slice", "User Slice of UID {uid}")]:
    _u(_n, _d, at=1, path=_SYS + _n if "{" not in _n else "/run/systemd/transient/" + _n,
       dynamic="uid" if "{uid}" in _n else None)
_u("session-{sid}.scope", "Session {sid} of User {user}", at=0, dynamic="session",
   path="/run/systemd/transient/session-{sid}.scope", enabled="transient")

# extra unit *files* that exist on disk but are not loaded (list-unit-files); (name, state, preset)
EXTRA_UNIT_FILES = """apparmor.service|masked|enabled
autovt@.service|alias|-
chrony.service|masked|enabled
console-getty.service|disabled|disabled
container-getty@.service|static|-
cron.service|enabled|enabled
debug-shell.service|disabled|disabled
emergency.service|static|-
exim4.service|masked|enabled
getty@.service|enabled|enabled
halt.service|masked|enabled
ifupdown-wait-online.service|masked|enabled
initrd-cleanup.service|static|-
networking.service|masked|enabled
nftables.service|masked|disabled
poweroff.service|static|-
reboot.service|static|-
rescue.service|static|-
serial-getty@.service|disabled|enabled
ssh@.service|static|-
ssh.socket|disabled|enabled
systemd-boot-system-token.service|static|-
systemd-fsck-root.service|static|-
systemd-fsck@.service|static|-
systemd-hostnamed.service|static|-
systemd-localed.service|static|-
systemd-networkd-wait-online.service|disabled|enabled
systemd-nspawn@.service|disabled|disabled
systemd-resolved.service|disabled|enabled
systemd-timedated.service|static|-
user@.service|static|-
x11-common.service|masked|enabled""".splitlines()

# ---- sysctl -----------------------------------------------------------------------------------------------
SYSCTL = {
    "abi.vsyscall32": "1", "debug.exception-trace": "1", "dev.tty.ldisc_autoload": "1",
    "fs.aio-max-nr": "65536", "fs.aio-nr": "0", "fs.dir-notify-enable": "1", "fs.epoll.max_user_watches": "3300738",
    "fs.file-max": "9223372036854775807", "fs.file-nr": "992\t0\t9223372036854775807", "fs.inode-nr": "41268\t1127",
    "fs.inotify.max_queued_events": "16384", "fs.inotify.max_user_instances": "128", "fs.inotify.max_user_watches": "28944",
    "fs.lease-break-time": "45", "fs.leases-enable": "1", "fs.nr_open": "1048576", "fs.pipe-max-size": "1048576",
    "fs.pipe-user-pages-soft": "16384", "fs.protected_fifos": "1", "fs.protected_hardlinks": "1",
    "fs.protected_regular": "2", "fs.protected_symlinks": "1", "fs.suid_dumpable": "0",
    "kernel.acct": "4\t2\t30", "kernel.core_pattern": "core", "kernel.core_uses_pid": "0",
    "kernel.ctrl-alt-del": "0", "kernel.dmesg_restrict": "1", "kernel.domainname": "(none)",
    "kernel.hostname": "{host}", "kernel.hung_task_timeout_secs": "120", "kernel.keys.maxkeys": "200",
    "kernel.kptr_restrict": "1", "kernel.modules_disabled": "0", "kernel.msgmax": "8192", "kernel.msgmnb": "16384",
    "kernel.msgmni": "7922", "kernel.ngroups_max": "65536", "kernel.nmi_watchdog": "0", "kernel.numa_balancing": "0",
    "kernel.osrelease": "{krel}", "kernel.ostype": "Linux", "kernel.panic": "0", "kernel.panic_on_oops": "0",
    "kernel.perf_event_paranoid": "3", "kernel.pid_max": "4194304", "kernel.printk": "4\t4\t1\t7",
    "kernel.random.boot_id": "{bootid}", "kernel.random.entropy_avail": "256", "kernel.random.poolsize": "256",
    "kernel.random.uuid": "{randuuid}", "kernel.random.write_wakeup_threshold": "256",
    "kernel.randomize_va_space": "2", "kernel.sched_autogroup_enabled": "1", "kernel.sched_child_runs_first": "0",
    "kernel.sem": "32000\t1024000000\t500\t32000", "kernel.shmall": "18446744073692774399",
    "kernel.shmmax": "18446744073692774399", "kernel.shmmni": "4096", "kernel.sysrq": "438",
    "kernel.threads-max": "31697", "kernel.tainted": "0", "kernel.unprivileged_bpf_disabled": "2",
    "kernel.unprivileged_userns_clone": "1", "kernel.version": "{kver}", "kernel.yama.ptrace_scope": "0",
    "net.core.default_qdisc": "pfifo_fast", "net.core.netdev_max_backlog": "1000", "net.core.rmem_default": "212992",
    "net.core.rmem_max": "212992", "net.core.somaxconn": "4096", "net.core.wmem_default": "212992",
    "net.core.wmem_max": "212992",
    "net.ipv4.conf.all.accept_redirects": "1", "net.ipv4.conf.all.accept_source_route": "0",
    "net.ipv4.conf.all.forwarding": "0", "net.ipv4.conf.all.log_martians": "0", "net.ipv4.conf.all.rp_filter": "2",
    "net.ipv4.conf.all.send_redirects": "1", "net.ipv4.conf.default.rp_filter": "2",
    "net.ipv4.conf.eth0.forwarding": "0", "net.ipv4.conf.eth0.rp_filter": "2", "net.ipv4.icmp_echo_ignore_all": "0",
    "net.ipv4.icmp_echo_ignore_broadcasts": "1", "net.ipv4.ip_forward": "0",
    "net.ipv4.ip_local_port_range": "32768\t60999", "net.ipv4.ip_nonlocal_bind": "0",
    "net.ipv4.tcp_congestion_control": "cubic", "net.ipv4.tcp_fin_timeout": "60", "net.ipv4.tcp_keepalive_intvl": "75",
    "net.ipv4.tcp_keepalive_probes": "9", "net.ipv4.tcp_keepalive_time": "7200", "net.ipv4.tcp_max_syn_backlog": "512",
    "net.ipv4.tcp_rmem": "4096\t131072\t6291456", "net.ipv4.tcp_syncookies": "1", "net.ipv4.tcp_timestamps": "1",
    "net.ipv4.tcp_wmem": "4096\t16384\t4194304", "net.ipv6.conf.all.disable_ipv6": "0", "net.ipv6.conf.all.forwarding": "0",
    "net.ipv6.conf.default.disable_ipv6": "0", "net.ipv6.conf.lo.disable_ipv6": "0",
    "net.netfilter.nf_conntrack_max": "65536", "vm.dirty_background_ratio": "10", "vm.dirty_ratio": "20",
    "vm.drop_caches": "0", "vm.max_map_count": "65530", "vm.min_free_kbytes": "67584", "vm.mmap_min_addr": "65536",
    "vm.nr_hugepages": "0", "vm.overcommit_memory": "0", "vm.overcommit_ratio": "50", "vm.page-cluster": "3",
    "vm.panic_on_oom": "0", "vm.swappiness": "60", "vm.vfs_cache_pressure": "100",
}

# ---- dpkg fallback list (used when /var/lib/dpkg/status has no content): name|version|arch|description ----
PACKAGES_TXT = """adduser|3.134|all|add and remove users and groups
apt|2.6.1|amd64|commandline package manager
base-files|12.4+deb12u5|amd64|Debian base system miscellaneous files
base-passwd|3.6.1|amd64|Debian base system master password and group files
bash|5.2.15-2+b2|amd64|GNU Bourne Again SHell
borgbackup|1.2.4-1|amd64|deduplicating and compressing backup program
bsdutils|1:2.38.1-5+deb12u1|amd64|basic utilities from 4.4BSD-Lite
ca-certificates|20230311|all|Common CA certificates
cloud-guest-utils|0.33-1|all|cloud guest utilities
cloud-init|22.4.2-1+deb12u1|all|initialization and customization tool for cloud instances
coreutils|9.1-1|amd64|GNU core utilities
cron|3.0pl1-162|amd64|process scheduling daemon
cron-daemon-common|3.0pl1-162|all|process scheduling daemon's configuration files
curl|7.88.1-10+deb12u5|amd64|command line tool for transferring data with URL syntax
dash|0.5.12-2|amd64|POSIX-compliant shell
dbus|1.14.10-1~deb12u1|amd64|simple interprocess messaging system (system message bus)
dbus-bin|1.14.10-1~deb12u1|amd64|simple interprocess messaging system (command line utilities)
dbus-daemon|1.14.10-1~deb12u1|amd64|simple interprocess messaging system (reference message bus)
dbus-session-bus-common|1.14.10-1~deb12u1|all|simple interprocess messaging system (session bus configuration)
dbus-system-bus-common|1.14.10-1~deb12u1|all|simple interprocess messaging system (system bus configuration)
debconf|1.5.82|all|Debian configuration management system
debian-archive-keyring|2023.3+deb12u1|all|GnuPG archive keys of the Debian archive
debianutils|5.7-0.5~deb12u1|amd64|Miscellaneous utilities specific to Debian
diffutils|1:3.8-4|amd64|File comparison utilities
dpkg|1.21.22|amd64|Debian package management system
e2fsprogs|1.47.0-2|amd64|ext2/ext3/ext4 file system utilities
file|1:5.44-3|amd64|Recognize the type of data in a file using "magic" numbers
findutils|4.9.0-4|amd64|utilities for finding files--find, xargs
gcc-12-base:amd64|12.2.0-14|amd64|GCC, the GNU Compiler Collection (base package)
gpgv|2.2.40-1.1|amd64|GNU privacy guard - signature verification tool
grep|3.8-5|amd64|GNU grep, egrep and fgrep
gzip|1.12-1|amd64|GNU compression utilities
hostname|3.23+nmu1|amd64|utility to set/show the host name or domain name
init-system-helpers|1.65.2|all|helper tools for all init systems
iproute2|6.1.0-3|amd64|networking and traffic control tools
kmod|30+20221128-1|amd64|tools for managing Linux kernel modules
libacl1:amd64|2.3.1-3|amd64|access control list - shared library
libapt-pkg6.0:amd64|2.6.1|amd64|package management runtime library
libattr1:amd64|1:2.5.1-4|amd64|extended attribute handling - shared library
libaudit-common|1:3.0.9-1|all|Dynamic library for security auditing - common files
libaudit1:amd64|1:3.0.9-1|amd64|Dynamic library for security auditing
libblkid1:amd64|2.38.1-5+deb12u1|amd64|block device ID library
libbpf1:amd64|1:1.1.0-1|amd64|eBPF userspace library
libbrotli1:amd64|1.0.9-2+b6|amd64|library implementing brotli encoder and decoder (shared libraries)
libbsd0:amd64|0.11.7-2|amd64|utility functions from BSD systems - shared library
libbz2-1.0:amd64|1.0.8-5+b1|amd64|high-quality block-sorting file compressor library - runtime
libc-bin|2.36-9+deb12u4|amd64|GNU C Library: Binaries
libc6:amd64|2.36-9+deb12u4|amd64|GNU C Library: Shared libraries
libcap-ng0:amd64|0.8.3-1+b3|amd64|alternate POSIX capabilities library
libcap2-bin|1:2.66-4|amd64|POSIX 1003.1e capabilities (utilities)
libcap2:amd64|1:2.66-4|amd64|POSIX 1003.1e capabilities (library)
libcbor0.8:amd64|0.8.0-2+b1|amd64|library for parsing and generating CBOR (RFC 7049)
libcom-err2:amd64|1.47.0-2|amd64|common error description library
libcrypt1:amd64|1:4.4.33-2|amd64|libcrypt shared library
libcurl4:amd64|7.88.1-10+deb12u5|amd64|easy-to-use client-side URL transfer library (OpenSSL flavour)
libdb5.3:amd64|5.3.28+dfsg2-1|amd64|Berkeley v5.3 Database Libraries [runtime]
libdbus-1-3:amd64|1.14.10-1~deb12u1|amd64|simple interprocess messaging system (library)
libdebconfclient0:amd64|0.270|amd64|Debian Configuration Management System (C-implementation library)
libedit2:amd64|3.1-20221030-2|amd64|BSD editline and history libraries
libelf1:amd64|0.188-2.1|amd64|library to read and write ELF files
libexpat1:amd64|2.5.0-1|amd64|XML parsing C library - runtime library
libext2fs2:amd64|1.47.0-2|amd64|ext2/ext3/ext4 file system libraries
libffi8:amd64|3.4.4-1|amd64|Foreign Function Interface library runtime
libfido2-1:amd64|1.12.0-2+b1|amd64|library for generating and verifying FIDO 2.0 objects
libgcc-s1:amd64|12.2.0-14|amd64|GCC support library
libgcrypt20:amd64|1.10.1-3|amd64|LGPL Crypto library - runtime library
libgmp10:amd64|2:6.2.1+dfsg1-1.1|amd64|Multiprecision arithmetic library
libgnutls30:amd64|3.7.9-2+deb12u2|amd64|GNU TLS library - main runtime library
libgpg-error0:amd64|1.46-1|amd64|GnuPG development runtime library
libgpm2:amd64|1.20.7-10+b1|amd64|General Purpose Mouse - shared library
libgssapi-krb5-2:amd64|1.20.1-2+deb12u1|amd64|MIT Kerberos runtime libraries - krb5 GSS-API Mechanism
libhogweed6:amd64|3.8.1-2|amd64|low level cryptographic library (public-key cryptos)
libidn2-0:amd64|2.3.3-1+b1|amd64|Internationalized domain names (IDNA2008/TR46) library
libk5crypto3:amd64|1.20.1-2+deb12u1|amd64|MIT Kerberos runtime libraries - Crypto Library
libkeyutils1:amd64|1.6.3-2|amd64|Linux Key Management Utilities (library)
libkmod2:amd64|30+20221128-1|amd64|libkmod shared library
libkrb5-3:amd64|1.20.1-2+deb12u1|amd64|MIT Kerberos runtime libraries
libkrb5support0:amd64|1.20.1-2+deb12u1|amd64|MIT Kerberos runtime libraries - Support library
libldap-2.5-0:amd64|2.5.13+dfsg-5|amd64|OpenLDAP libraries
liblz4-1:amd64|1.9.4-1|amd64|Fast LZ compression algorithm library - runtime
liblzma5:amd64|5.4.1-0.2|amd64|XZ-format compression library
libmagic-mgc|1:5.44-3|amd64|File type determination library using "magic" numbers (compiled magic file)
libmagic1:amd64|1:5.44-3|amd64|Recognize the type of data in a file using "magic" numbers - library
libmd0:amd64|1.0.4-2|amd64|message digest functions from BSD systems - shared library
libmnl0:amd64|1.0.4-3|amd64|minimalistic Netlink communication library
libmount1:amd64|2.38.1-5+deb12u1|amd64|device mounting library
libncursesw6:amd64|6.4-4|amd64|shared libraries for terminal handling (wide character support)
libnettle8:amd64|3.8.1-2|amd64|low level cryptographic library (symmetric and one-way cryptos)
libnghttp2-14:amd64|1.52.0-1+deb12u1|amd64|library implementing HTTP/2 protocol (shared library)
libnsl2:amd64|1.3.0-2|amd64|Public client interface for NIS(YP) and NIS+
libp11-kit0:amd64|0.24.1-2|amd64|library for loading and coordinating access to PKCS#11 modules - runtime
libpam-modules-bin|1.5.2-6+deb12u1|amd64|Pluggable Authentication Modules for PAM - helper binaries
libpam-modules:amd64|1.5.2-6+deb12u1|amd64|Pluggable Authentication Modules for PAM
libpam-runtime|1.5.2-6+deb12u1|all|Runtime support for the PAM library
libpam-systemd:amd64|252.22-1~deb12u1|amd64|system and service manager - PAM module
libpam0g:amd64|1.5.2-6+deb12u1|amd64|Pluggable Authentication Modules library
libpcre2-8-0:amd64|10.42-1|amd64|New Perl Compatible Regular Expression Library- 8 bit runtime files
libproc2-0:amd64|2:4.0.2-3|amd64|library for accessing process information from /proc
libpsl5:amd64|0.21.2-1|amd64|Library for Public Suffix List (shared libraries)
libpython3-stdlib:amd64|3.11.2-1+b1|amd64|interactive high-level object-oriented language (default python3 version)
libpython3.11-minimal:amd64|3.11.2-6+deb12u2|amd64|Minimal subset of the Python language (version 3.11)
libpython3.11-stdlib:amd64|3.11.2-6+deb12u2|amd64|Interactive high-level object-oriented language (standard library, version 3.11)
libreadline8:amd64|8.2-1.3|amd64|GNU readline and history libraries, run-time libraries
librtmp1:amd64|2.4+20151223.gitfa8646d.1-2+b2|amd64|toolkit for RTMP streams (shared library)
libsasl2-2:amd64|2.1.28+dfsg-10|amd64|Cyrus SASL - authentication abstraction library
libsasl2-modules-db:amd64|2.1.28+dfsg-10|amd64|Cyrus SASL - pluggable authentication modules (DB)
libseccomp2:amd64|2.5.4-1+b3|amd64|high level interface to Linux seccomp filter
libselinux1:amd64|3.4-1+b6|amd64|SELinux runtime shared libraries
libsemanage-common|3.4-1|all|Common files for SELinux policy management libraries
libsemanage2:amd64|3.4-1+b5|amd64|SELinux policy management library
libsepol2:amd64|3.4-2.1|amd64|SELinux library for manipulating binary security policies
libsmartcols1:amd64|2.38.1-5+deb12u1|amd64|smart column output alignment library
libsodium23:amd64|1.0.18-1|amd64|Network communication, cryptography and signaturing library
libsqlite3-0:amd64|3.40.1-2|amd64|SQLite 3 shared library
libss2:amd64|1.47.0-2|amd64|command-line interface parsing library
libssh2-1:amd64|1.10.0-3+b1|amd64|SSH2 client-side library
libssl3:amd64|3.0.11-1~deb12u2|amd64|Secure Sockets Layer toolkit - shared libraries
libstdc++6:amd64|12.2.0-14|amd64|GNU Standard C++ Library v3
libsystemd-shared:amd64|252.22-1~deb12u1|amd64|systemd shared private library
libsystemd0:amd64|252.22-1~deb12u1|amd64|systemd utility library
libtasn1-6:amd64|4.19.0-2|amd64|Manage ASN.1 structures (runtime)
libtinfo6:amd64|6.4-4|amd64|shared low-level terminfo library for terminal handling
libtirpc-common|1.3.3+ds-1|all|transport-independent RPC library - common files
libtirpc3:amd64|1.3.3+ds-1|amd64|transport-independent RPC library
libudev1:amd64|252.22-1~deb12u1|amd64|libudev shared library
libunistring2:amd64|1.0-2|amd64|Unicode string library for C
libuuid1:amd64|2.38.1-5+deb12u1|amd64|Universally Unique ID library
libwrap0:amd64|7.6.q-32|amd64|Wietse Venema's TCP wrappers library
libxtables12:amd64|1.8.9-2|amd64|netfilter xtables library
libxxhash0:amd64|0.8.1-1|amd64|shared library for xxhash
libzstd1:amd64|1.5.4+dfsg2-5|amd64|fast lossless compression algorithm
linux-base|4.9|all|Linux image base package
linux-image-6.1.0-32-amd64|6.1.129-1|amd64|Linux 6.1 for 64-bit PCs (signed)
linux-image-6.1.0-46-amd64|6.1.172-1|amd64|Linux 6.1 for 64-bit PCs (signed)
linux-image-amd64|6.1.172-1|amd64|Linux for 64-bit PCs (meta-package)
login|1:4.13+dfsg1-1+b1|amd64|system login tools
logsave|1.47.0-2|amd64|save the output of a command in a log file
lsof|4.95.0-1|amd64|utility to list open files
mawk|1.3.4.20200120-3.1|amd64|Pattern scanning and text processing language
media-types|10.0.0|all|List of standard media types and their usual file extension
mount|2.38.1-5+deb12u1|amd64|tools for mounting and manipulating filesystems
ncurses-base|6.4-4|all|basic terminal type definitions
ncurses-bin|6.4-4|amd64|terminal-related programs and man pages
netbase|6.4|all|Basic TCP/IP networking system
openssh-client|1:9.2p1-2+deb12u2|amd64|secure shell (SSH) client, for secure access to remote machines
openssh-server|1:9.2p1-2+deb12u2|amd64|secure shell (SSH) server, for secure access from remote machines
openssh-sftp-server|1:9.2p1-2+deb12u2|amd64|secure shell (SSH) sftp server module, for SFTP access from remote machines
openssl|3.0.11-1~deb12u2|amd64|Secure Sockets Layer toolkit - cryptographic utility
passwd|1:4.13+dfsg1-1+b1|amd64|change and administer password and group data
perl-base|5.36.0-7+deb12u1|amd64|minimal Perl system
procps|2:4.0.2-3|amd64|/proc file system utilities
python3|3.11.2-1+b1|amd64|interactive high-level object-oriented language (default python3 version)
python3-apt|2.6.0|amd64|Python 3 interface to libapt-pkg
python3-minimal|3.11.2-1+b1|amd64|minimal subset of the Python language (default python3 version)
python3.11|3.11.2-6+deb12u2|amd64|Interactive high-level object-oriented language (version 3.11)
python3.11-minimal|3.11.2-6+deb12u2|amd64|Minimal subset of the Python language (version 3.11)
qemu-guest-agent|1:7.2+dfsg-7+deb12u5|amd64|Guest-side qemu-system agent
readline-common|8.2-1.3|all|GNU readline and history libraries, common files
rsync|3.2.7-1|amd64|fast, versatile, remote (and local) file-copying tool
runit-helper|2.15.2|all|dh-runit's helper
sed|4.9-1|amd64|GNU stream editor for filtering/transforming text
sensible-utils|0.0.17+nmu1|all|Utilities for sensible alternative selection
systemd|252.22-1~deb12u1|amd64|system and service manager
systemd-sysv|252.22-1~deb12u1|amd64|system and service manager - SysV compatibility symlinks
systemd-timesyncd|252.22-1~deb12u1|amd64|minimalistic service to synchronize local time with NTP servers
sysvinit-utils|3.06-4|amd64|System-V-like utilities
tar|1.34+dfsg-1.2+deb12u1|amd64|GNU version of the tar archiving utility
tzdata|2024a-0+deb12u1|all|time zone and daylight-saving time data
ucf|3.0043+nmu1|all|Update Configuration File(s): preserve user changes to config files
udev|252.22-1~deb12u1|amd64|/dev/ and hotplug management daemon
unattended-upgrades|2.9.1+nmu3|all|automatic installation of security upgrades
usr-is-merged|37~deb12u1|all|Transitional package to assert a merged-/usr system
util-linux|2.38.1-5+deb12u1|amd64|miscellaneous system utilities
util-linux-extra|2.38.1-5+deb12u1|amd64|interactive login tools
vim|2:9.0.1378-2|amd64|Vi IMproved - enhanced vi editor
vim-common|2:9.0.1378-2|all|Vi IMproved - Common files
vim-runtime|2:9.0.1378-2|all|Vi IMproved - Runtime files
wget|1.21.3-1+b2|amd64|retrieves files from the web
zlib1g:amd64|1:1.2.13.dfsg-1|amd64|compression library - runtime""".splitlines()

# well-known file -> owning package, used by `dpkg -S` when the .list files carry no content
PKG_OWNER = {"ls": "coreutils", "cat": "coreutils", "cp": "coreutils", "mv": "coreutils", "rm": "coreutils",
             "chmod": "coreutils", "chown": "coreutils", "date": "coreutils", "dd": "coreutils", "df": "coreutils",
             "bash": "bash", "sh": "dash", "dash": "dash", "grep": "grep", "sed": "sed", "tar": "tar", "gzip": "gzip",
             "ssh": "openssh-client", "scp": "openssh-client", "sshd": "openssh-server", "curl": "curl",
             "wget": "wget", "mount": "mount", "umount": "mount", "su": "util-linux", "lsblk": "util-linux",
             "passwd": "passwd", "login": "login", "ps": "procps", "top": "procps", "free": "procps",
             "systemctl": "systemd", "journalctl": "systemd", "ip": "iproute2", "ss": "iproute2",
             "cron": "cron", "rsync": "rsync", "file": "file", "lsof": "lsof", "vim": "vim", "apt": "apt",
             "dpkg": "dpkg", "perl": "perl-base", "python3": "python3-minimal", "borg": "borgbackup"}


# =====================================================================================================
# HELPERS
# =====================================================================================================
def _md5(s: str) -> str:
    return hashlib.md5(s.encode()).hexdigest()


def _sha1(s: str) -> str:
    return hashlib.sha1(s.encode()).hexdigest()


def gm(t: float, fmt: str) -> str:
    return time.strftime(fmt, time.gmtime(t))


def _pl(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


def rel_time(d: float) -> str:
    """systemd 252 style relative time ("1 month 6 days", "5h 3min", "12s")."""
    d = int(abs(d))
    if d < 60:
        return f"{d}s"
    if d < 3600:
        return f"{d // 60}min {d % 60}s"
    if d < 86400:
        return f"{d // 3600}h {d % 3600 // 60}min"
    if d < 604800:
        return f"{_pl(d // 86400, 'day')} {d % 86400 // 3600}h"
    if d < 2629800:
        return f"{_pl(d // 604800, 'week')} {_pl(d % 604800 // 86400, 'day')}"
    if d < 31557600:
        return f"{_pl(d // 2629800, 'month')} {_pl(d % 2629800 // 86400, 'day')}"
    return f"{_pl(d // 31557600, 'year')} {_pl(d % 31557600 // 2629800, 'month')}"


def human_size(n: int, units: str = "BKMGTP") -> str:
    """lsblk/util-linux style: 1024 based, one decimal, '.0' dropped (49.9G, 124M, 1.8T)."""
    x = float(n)
    i = 0
    while x >= 1024 and i < len(units) - 1:
        x /= 1024
        i += 1
    if i == 0:
        return str(int(x))
    s = f"{x:.1f}"
    if s.endswith(".0"):
        s = s[:-2]
    return s + units[i]


def pad_table(rows, aligns, sep=" ", trim_last=False):
    """rows: list of lists of str; aligns: 'l'/'r' per column; width = widest cell. Returns lines.
    trim_last: libsmartcols (lsblk) does not pad a left-aligned last column."""
    widths = [max(len(r[i]) for r in rows) for i in range(len(aligns))]
    out = []
    last = len(aligns) - 1
    for r in rows:
        cells = []
        for i, a in enumerate(aligns):
            if trim_last and i == last and a == "l":
                cells.append(r[i])
                continue
            cells.append(r[i].ljust(widths[i]) if a == "l" else r[i].rjust(widths[i]))
        out.append(sep.join(cells))
    return out


def schedule_times(sched, t0: float, t1: float):
    """All firing times (UTC epoch) of a timer schedule between t0 and t1."""
    res = []
    day = int(t0 // 86400) - 1
    while day * 86400 <= t1:
        wd = (day + 3) % 7  # 1970-01-01 was a Thursday (3)
        for dow, h, m, s in sched:
            if dow is None or dow == wd:
                t = day * 86400 + h * 3600 + m * 60 + s
                if t0 <= t <= t1:
                    res.append(t)
        day += 1
    return sorted(res)


# =====================================================================================================
# EVENT HISTORY (2026-12-10): ONE deterministic past of the box, shared by journalctl, systemctl status /
# list-timers, loginctl (session numbers), last/lastb/wtmp (fmtcmds), ps (session + kworker pids), ip -s link,
# /proc/net/dev and /var/log/rsyncd.log (procdyn). Pure function of [honeypot] hostname + boot_epoch; the only
# per-visitor parts are the visitor's own earlier logins (Cowrie's json logs, same IP only) and this login.
#   boots     Mon Oct 26 03:13:58 (maintenance) -> Nov 4 03:02:55 mark `sudo reboot`; short boot 03:03:48-03:11:13
#             (root reboots again); current boot = boot_epoch. Journal and wtmp begin with the Oct 26 boot.
#   pids      one counter per boot: ~455 after boot, every process start in time order takes the next pids plus
#             background drift (PID_RATE/s, jittered); this login's sshd sits between its neighbours (place()).
#   sessions  logind numbers count every ssh session of the boot (borg pushes, admin logins, the visitor's own
#             earlier logins) in time order; this login = number of earlier sessions + 1.
# =====================================================================================================
import bisect as _bisect
import base64 as _b64
import threading as _threading
from types import SimpleNamespace as _NS

DAY = 86400
PID_RATE = 0.041  # background pids per second (short-lived helpers that never reach the journal)
def _ed_fp(seed: str) -> str:
    """Fingerprint of persona.ed_pub(seed): SHA256 over the key blob, base64 without padding (= ssh-keygen -lf)."""
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + hashlib.sha256(seed.encode()).digest()
    return "ED25519 SHA256:" + _b64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


PHIL_FP = _ed_fp("mark@ws-mja")  # ~mark/.ssh/authorized_keys
ADMIN_HOSTS = ["10.0.3.14"] * 6  # r15 (audit #16): admins come in through bastion-01 only (/etc/hosts); 10.0.3.22 / 10.9.0.6 were unexplained
# (client, ip, minute after 00:00 UTC its nightly `borg create` connects, duration range s, GB sent range)
# kernel ring buffer of every boot = `dmesg` (realism/dmesg.txt is generated from this list) = `journalctl -k`
# (round 8: dmesg said i440FX, another root UUID, sd 0:0:0:0 and an ens3 rename; the journal said Q35 and 2:0:0:0)
KERNEL_LOG = [
    (0.000000, "Linux version {krel} (debian-kernel@lists.debian.org) (gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40) {kver}"),
    (0.000000, "Command line: BOOT_IMAGE=/boot/vmlinuz-{krel} root=UUID={rootuuid} ro console=tty0 console=ttyS0,115200 earlyprintk=ttyS0,115200 consoleblank=0"),
    (0.000000, "BIOS-provided physical RAM map:"),
    (0.000000, "BIOS-e820: [mem 0x0000000000000000-0x000000000009fbff] usable"),
    (0.000000, "BIOS-e820: [mem 0x000000000009fc00-0x000000000009ffff] reserved"),
    (0.000000, "BIOS-e820: [mem 0x00000000000f0000-0x00000000000fffff] reserved"),
    (0.000000, "BIOS-e820: [mem 0x0000000000100000-0x000000007ffdbfff] usable"),
    (0.000000, "BIOS-e820: [mem 0x000000007ffdc000-0x000000007fffffff] reserved"),
    (0.000000, "BIOS-e820: [mem 0x00000000b0000000-0x00000000bfffffff] reserved"),
    (0.000000, "BIOS-e820: [mem 0x00000000fed1c000-0x00000000fed1ffff] reserved"),
    (0.000000, "BIOS-e820: [mem 0x00000000feffc000-0x00000000feffffff] reserved"),
    (0.000000, "BIOS-e820: [mem 0x00000000fffc0000-0x00000000ffffffff] reserved"),
    (0.000000, "BIOS-e820: [mem 0x0000000100000000-0x000000017fffffff] usable"),
    (0.000000, "NX (Execute Disable) protection: active"),
    (0.000000, "SMBIOS 2.8 present."),
    (0.000000, "DMI: QEMU Standard PC (Q35 + ICH9, 2009), BIOS 1.16.2-debian-1.16.2-1 04/01/2014"),
    (0.000000, "Hypervisor detected: KVM"),
    (0.000000, "kvm-clock: Using msrs 4b564d01 and 4b564d00"),
    (0.000001, "kvm-clock: using sched offset of 6120577311 cycles"),
    (0.000004, "clocksource: kvm-clock: mask: 0xffffffffffffffff max_cycles: 0x1cd42e4dffb, max_idle_ns: 881590591483 ns"),
    (0.004215, "tsc: Detected 2399.998 MHz processor"),
    (0.012507, "ACPI: Early table checksum verification disabled"),
    (0.012566, "ACPI: RSDP 0x00000000000F5A50 000014 (v00 BOCHS )"),
    (0.012681, "ACPI: MCFG 0x000000007FFE2384 00003C (v01 BOCHS  BXPC     00000001 BXPC 00000001)"),
    (0.019310, "Memory: 4014852K/4193772K available (14342K kernel code, 2331K rwdata, 9056K rodata, 2796K init, 17384K bss, 178660K reserved, 0K cma-reserved)"),
    (0.021904, "SLUB: HWalign=64, Order=0-3, MinObjects=0, CPUs=2, Nodes=1"),
    (0.034112, "smp: Bringing up secondary CPUs ..."),
    (0.034871, "x86: Booting SMP configuration:"),
    (0.034873, ".... node  #0, CPUs:      #1"),
    (0.035920, "smp: Brought up 1 node, 2 CPUs"),
    (0.035922, "smpboot: Max logical packages: 2"),
    (0.035924, "smpboot: Total of 2 processors activated (9599.99 BogoMIPS)"),
    (0.209554, "PCI: MMCONFIG for domain 0000 [bus 00-ff] at [mem 0xb0000000-0xbfffffff] (base 0xb0000000)"),
    (0.229871, "PCI: Using configuration type 1 for base access"),
    (0.301446, "pci 0000:00:1f.0: quirk: [io  0x0600-0x067f] claimed by ICH6 ACPI/GPIO/TCO"),
    (0.388217, "clocksource: Switched to clocksource kvm-clock"),
    (0.475318, "Freeing initrd memory: 33612K"),
    (0.512003, "Freeing unused kernel image (initmem) memory: 2796K"),
    (0.512211, "Write protecting the kernel read-only data: 26624k"),
    (0.512894, "Freeing unused kernel image (text/rodata gap) memory: 2040K"),
    (0.513233, "Freeing unused kernel image (rodata/data gap) memory: 1184K"),
    (0.548127, "x86/mm: Checked W+X mappings: passed, no W+X pages found."),
    (0.548141, "Run /init as init process"),
    (0.719832, "ahci 0000:00:1f.2: AHCI 0001.0000 32 slots 2 ports 1.5 Gbps 0x3 impl SATA mode"),
    (0.721106, "scsi host0: ahci"),
    (0.721561, "scsi host1: ahci"),
    (0.722014, "ata1: SATA max UDMA/133 abar m4096@0xfea1a000 port 0xfea1a100 irq 41"),
    (0.722330, "ata2: SATA max UDMA/133 abar m4096@0xfea1a000 port 0xfea1a180 irq 41"),
    (0.791118, "scsi host2: Virtio SCSI HBA"),
    (0.797542, "scsi 2:0:0:0: Direct-Access     QEMU     QEMU HARDDISK    2.5+ PQ: 0 ANSI: 5"),
    (0.798810, "scsi 2:0:0:1: Direct-Access     QEMU     QEMU HARDDISK    2.5+ PQ: 0 ANSI: 5"),
    (0.812906, "sd 2:0:0:0: Power-on or device reset occurred"),
    (0.813221, "sd 2:0:0:1: Power-on or device reset occurred"),
    (0.813590, "sd 2:0:0:0: [sda] 104857600 512-byte logical blocks: (53.7 GB/50.0 GiB)"),
    (0.813611, "sd 2:0:0:0: [sda] Write Protect is off"),
    (0.813640, "sd 2:0:0:0: [sda] Mode Sense: 63 00 00 08"),
    (0.813702, "sd 2:0:0:0: [sda] Write cache: enabled, read cache: enabled, doesn't support DPO or FUA"),
    (0.814032, "sd 2:0:0:1: [sdb] 3907029168 512-byte logical blocks: (2.00 TB/1.82 TiB)"),
    (0.814055, "sd 2:0:0:1: [sdb] Write Protect is off"),
    (0.814081, "sd 2:0:0:1: [sdb] Mode Sense: 63 00 00 08"),
    (0.814140, "sd 2:0:0:1: [sdb] Write cache: enabled, read cache: enabled, doesn't support DPO or FUA"),
    (0.831207, " sda: sda1 sda14 sda15"),
    (0.831944, "sd 2:0:0:0: [sda] Attached SCSI disk"),
    (0.835468, " sdb: sdb1"),
    (0.836017, "sd 2:0:0:1: [sdb] Attached SCSI disk"),
    (0.990213, "ata1: SATA link down (SStatus 0 SControl 300)"),
    (0.990518, "ata2: SATA link down (SStatus 0 SControl 300)"),
    (1.214330, "EXT4-fs (sda1): mounted filesystem with ordered data mode. Quota mode: none."),
    (3.051227, "Not activating Mandatory Access Control as /sbin/tomoyo-init does not exist."),
    (3.602281, "EXT4-fs (sda1): re-mounted. Quota mode: none."),
    (4.204518, "input: Power Button as /devices/LNXSYSTM:00/LNXPWRBN:00/input/input0"),
    (4.231906, "ACPI: button: Power Button [PWRF]"),
    (4.389002, "RAPL PMU: API unit is 2^-32 Joules, 0 fixed counters, 10737418240 ms ovfl timer"),
    (4.402117, "cryptd: max_cpu_qlen set to 1000"),
    (4.441870, "AVX2 version of gcm_enc/dec engaged."),
    (4.442031, "AES CTR mode by8 optimization enabled"),
    (4.911674, "FAT-fs (sda15): Volume was not properly unmounted. Some data may be corrupt. Please run fsck."),
    (5.303315, "EXT4-fs (sdb1): mounted filesystem with ordered data mode. Quota mode: none."),
    (5.504426, "audit: type=1400 audit({audit}:2): apparmor=\"STATUS\" operation=\"profile_load\" profile=\"unconfined\" name=\"lsb_release\" pid=331 comm=\"apparmor_parser\""),
    (6.118215, "NET: Registered PF_PACKET protocol family"),
]


BORG_CLIENTS = [("sql01", "10.40.7.11", 64, (300, 760), (7.0, 13.5)), ("www01", "10.40.7.12", 81, (140, 420), (1.1, 2.6)),
                ("nas01", "10.40.7.14", 99, (480, 1560), (3.0, 8.5)), ("smtp01", "10.40.7.15", 126, (190, 600), (0.9, 2.2))]
# /etc/crontab + /etc/cron.d: (weekday 0=Mon..6=Sun|None, day of month|None, hour (-1 = every hour), minute, user,
# command as cron logs it, run time range s, pids used)
COMPACT_CMD = ('for r in /srv/backup/borg/repos/*/; do echo "== $(date -Is) compacting $r"; sudo -u borg borg compact '
               '--info "$r"; done >> /var/log/borg/compact.log 2>&1')
REPOS = ("sql01", "nas01", "smtp01", "www01")  # glob order of /srv/backup/borg/repos/*/
CRON_JOBS = [
    (None, None, -1, 17, "root", "cd / && run-parts --report /etc/cron.hourly", (0.004, 0.05), 3),
    (None, None, 3, 10, "root", "test -e /run/systemd/system || SERVICE_MODE=1 /sbin/e2scrub_all -A -r", (0.003, 0.02), 2),
    (None, None, 3, 15, "root", "/usr/local/sbin/offsite-sync >> /var/log/borg/offsite.log 2>&1", None, 64),
    (6, None, 3, 30, "root", "test -e /run/systemd/system || SERVICE_MODE=1 "
                             "/usr/lib/x86_64-linux-gnu/e2fsprogs/e2scrub_all_cron", (0.003, 0.02), 2),
    (None, None, 6, 25, "root", "test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }", (0.2, 1.4), 14),
    (6, None, 6, 30, "root", COMPACT_CMD, "compact", 16),
    (6, None, 6, 47, "root", "test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.weekly; }", (0.1, 0.8), 6),
    (None, 1, 6, 52, "root", "test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.monthly; }", (0.05, 0.3), 4),
]
SUDO_CMDS = ["/usr/bin/tail -n 50 /var/log/borg/offsite.log", "/usr/bin/tail /var/log/borg/check.log",
             "/usr/bin/tail -n 20 /var/log/borg/offsite.log", "/usr/bin/ls -la /var/log/borg",
             "/usr/bin/journalctl -u borg-check.service -n 50", "/usr/bin/systemctl status borg-check.service",
             "/usr/bin/df -h /srv/backup", "/usr/bin/apt update", "/usr/bin/apt list --upgradable", "/usr/bin/crontab -l",
             "/usr/bin/less /var/log/borg/compact.log", "/usr/bin/du -sh /srv/backup/borg/repos",
             "/usr/bin/systemctl list-timers", "/usr/bin/tail -n 30 /var/log/borg/compact.log"]
NOISE_USERS = ("admin user test ubuntu oracle postgres ftpuser git pi guest support deploy debian centos ec2-user jenkins "
               "hadoop minecraft steam mysql server ubnt test1 user1 dev www nagios backup testuser sa tomcat es elastic "
               "ansible docker kafka zabbix odoo sftp nginx demo vagrant administrator bitcoin sol solana validator ftp "
               "ts3 teamspeak mc admin1 user2 web redis gitlab apache dmdba ali hdfs flink ftptest sshd linux hduser node "
               "app tester operator ubuntu1 dspace kali master mongodb oscar steam1 test2 webadmin www-data").split()
NOISE_FIRST = [2, 5, 14, 23, 27, 31, 36, 37, 39, 41, 42, 43, 45, 46, 47, 49, 51, 58, 59, 60, 61, 62, 64, 66, 67, 68, 77, 78,
               79, 80, 81, 82, 85, 87, 88, 89, 91, 92, 93, 94, 95, 101, 103, 104, 106, 107, 109, 110, 111, 112, 113, 114,
               115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 134, 137, 138, 139, 140, 141, 143, 144, 146, 147,
               149, 150, 152, 154, 157, 159, 160, 161, 162, 164, 165, 167, 170, 171, 175, 176, 177, 178, 179, 180, 181,
               182, 183, 185, 186, 187, 188, 189, 190, 191, 193, 194, 195, 196, 197, 200, 201, 202, 203, 204, 205, 206,
               207, 209, 210, 211, 212, 213, 216, 217, 218, 219, 220, 221, 222, 223]
NOISE_SKIP = ("198.51.100.7", "203.0.113.20", "198.51.100.8", "198.51.100.9") + tuple(f"198.18.{i}." for i in range( 0, 16))  # + school eduroam 198.18.0.0/20
RSYNC_SINCE = (2025, 3, 20)  # rsyncd.conf is dated 2025-03-19 14:55: first push the night after
RSYNC_TOTAL0 = 18_731_402_117  # www01-static "total size" on the first night; random walk from there
J_T, J_ID, J_PID, J_MSG, J_UNIT, J_KERN, J_PRIO = range(7)


def boots(b0: float):
    """[(start, end|None)] oldest first; the last one is the running boot."""
    b0 = float(b0)
    return [(b0 - 9 * DAY + 118, b0 - 545), (b0 - 492, b0 - 47), (b0, None)]


def _gm_day(day: int):
    return time.gmtime(day * DAY)


def _client_fp(name: str) -> str:
    return _ed_fp("borg-client-key:" + name)  # = /srv/backup/borg/.ssh/authorized_keys


def _pub_ip(r) -> str:
    while True:
        a, b = r.choice(NOISE_FIRST), r.randint(0, 255)
        ip = f"{a}.{b}.{r.randint(0, 255)}.{r.randint(1, 254)}"
        if not ip.startswith(NOISE_SKIP) and not (a == 158 and b == 178):
            return ip


def _cpu_str(s: float) -> str:
    """systemd 'Consumed ... CPU time' format."""
    if s >= 60:
        m, sec = divmod(s, 60)
        return f"{int(m)}min {sec:.3f}s"
    if s >= 1:
        return f"{s:.3f}s"
    return f"{max(1, int(s * 1000))}ms"


def timer_fires(host: str, u: dict, t0: float, t1: float, bs: float | None = None):
    """Activation times of timer u in [t0, t1]: OnCalendar + a per-activation RandomizedDelaySec draw, or
    OnBootSec/OnUnitActiveSec ('boot_rel') counted from boot start bs."""
    jit = float(u.get("jit", 0) or 0)
    out = []
    if u.get("boot_rel") and bs is not None:
        first, period = u["boot_rel"]
        t = bs + first
        while t <= t1:
            if t >= t0:
                out.append(t)
            t += period + 2.7
        return out
    for t in schedule_times(u.get("sched") or [], t0 - jit, t1):
        d = random.Random(f"{host}:{u['name']}:{int(t)}").uniform(0, jit) if jit else 0.0
        if t0 <= t + d <= t1:
            out.append(t + d + random.Random(f"{host}:{u['name']}:ms:{int(t)}").uniform(0.001, 0.09))
    return out


class _Ref:
    __slots__ = ("pid",)

    def __init__(self):
        self.pid = 0


def _rsync_night(host: str, day: int):
    r = random.Random(f"{host}:rsync:{day}")
    st = day * DAY + 7627 + r.uniform(-45, 32)
    return st, r.uniform(23, 46), r.randint(1040, 1460), r.randint(14_800_000, 96_000_000)


_RS_TOTALS: dict = {}


def _rsync_total(host: str, day: int) -> int:
    d0 = int(calendar.timegm((*RSYNC_SINCE, 0, 0, 0)) // DAY)
    tab = _RS_TOTALS.setdefault(host, [RSYNC_TOTAL0])
    while len(tab) <= day - d0:
        r = random.Random(f"{host}:rstotal:{d0 + len(tab)}")
        step = r.randint(-11_500_000, 16_500_000) if r.random() < 0.8 else r.randint(-160_000_000, 240_000_000)
        tab.append(max(10_000_000_000, tab[-1] + step))
    return tab[max(0, day - d0)]


class History:
    """The box's past for all boots up to `upto` (shared by all sessions)."""

    def __init__(self, host: str, b0: float, upto: float):
        self.host, self.b0, self.upto = host, float(b0), float(upto)
        self.boots = boots(b0)
        self.krel = CowrieConfig.get("shell", "kernel_version", fallback=KERNEL_FALLBACK[0])
        self.kver = CowrieConfig.get("shell", "kernel_build_string", fallback=KERNEL_FALLBACK[1])
        self.raw: list = []
        self.procs: list = [[] for _ in self.boots]
        self.sessions: list = []
        self.xin: list = []  # current boot inbound bulk transfers (st, en, bytes)
        self.xout: list = []
        self.rsync: list = []  # (st, en, ref, sent, recv, total)
        self.runs: dict = {}  # service -> [(st, en, ref, bi, cpu_s)]
        self.fails: list = []  # (t, user, ip) failed authentications (btmp)
        self.cronruns: list = []  # (st, en, ref, bi, user, cmd)
        self._seq = 0
        self.pool = [_pub_ip(random.Random(f"{host}:pool:{i}")) for i in range(260)]
        for bi, (bs, be) in enumerate(self.boots):
            self._gen_boot(bi, bs, be)
        self._gen_admin()
        self._gen_sessions()
        self._assign()

    # ------------------------------------------------------------------ helpers
    def add(self, t, ident, pid, msg, unit=None, prio=6, sk=None, kern=False):
        self.raw.append((t, ident, pid, msg, unit, kern, prio, sk))

    def proc(self, bi, t, inc):
        ref = _Ref()
        self.procs[bi].append((t, self._seq, inc, ref))
        self._seq += 1
        return ref

    def boot_index(self, t: float) -> int:
        bi = 0
        for i, (bs, _be) in enumerate(self.boots):
            if t >= bs:
                bi = i
        return bi

    def boot_end(self, bi: int) -> float:
        be = self.boots[bi][1]
        return self.upto if be is None else be

    def unit(self, name):
        return next((x for x in UNITS if x["name"] == name), None)

    # ------------------------------------------------------------------ per boot
    def _gen_boot(self, bi, bs, be):
        end = self.boot_end(bi)
        self._boot_lines(bi, bs)
        for day in range(int(bs // DAY), int(end // DAY) + 1):
            D = day * DAY
            wd = (day + 3) % 7
            nightly = self._borg(bi, bs, end, D, day)
            self._cron(bi, bs, end, D, day, wd, nightly)
            self._rsync(bi, bs, end, day)
            self._noise(bi, bs, end, D, day)
        self._timers(bi, bs, end)
        if be is not None:
            self._shutdown_lines(bi, be)

    def _boot_lines(self, bi, b):
        add = self.add
        rootuuid = Base.FS_UUIDS["sda1"]
        krel, kver = (self.krel, self.kver) if bi == len(self.boots) - 1 else KERNEL_OLD
        for dt, msg in KERNEL_LOG:
            if dt > 3.0:
                continue  # after switch-root: interleaved with systemd below
            add(b + dt, "kernel", 0, msg.format(krel=krel, kver=kver, rootuuid=rootuuid, audit=f"{b + dt - 0.02:.3f}"), kern=True)
        for dt, msg in KERNEL_LOG:
            if dt > 3.0:
                add(b + dt, "kernel", 0, msg.format(krel=krel, kver=kver, rootuuid=rootuuid, audit=f"{b + dt - 0.02:.3f}"),
                    kern=True)
        add(b + 3.1, "systemd", 1, f"systemd {SYSTEMD_VERSION} running in system mode (+PAM +AUDIT +SELINUX +APPARMOR +IMA "
                                   "+SMACK +SECCOMP +GCRYPT -GNUTLS +OPENSSL +ACL +BLKID +CURL +ELFUTILS +FIDO2 +IDN2 -IDN "
                                   "+IPTC +KMOD +LIBCRYPTSETUP +LIBFDISK +PCRE2 -PWQUALITY +P11KIT +QRENCODE +TPM2 +BZIP2 "
                                   "+LZ4 +XZ +ZLIB +ZSTD -BPF_FRAMEWORK -XKBCOMMON +UTMP +SYSVINIT default-hierarchy=unified)")
        add(b + 3.1, "systemd", 1, "Detected virtualization kvm.")
        add(b + 3.1, "systemd", 1, "Detected architecture x86-64.")
        add(b + 3.2, "systemd", 1, f"Hostname set to <{self.host}>.")
        add(b + 3.9, "systemd", 1, "Queued start job for default target multi-user.target.")
        add(b + 4.2, "systemd-journald", 187, "Journal started", "systemd-journald.service")
        for _dt, _u, _d in ((4.6, "dev-shm.mount", "/dev/shm"), (4.7, "home.mount", "/home"), (4.7, "tmp.mount", "/tmp"),
                            (4.8, "var-tmp.mount", "/var/tmp")):
            add(b + _dt, "systemd", 1, f"Mounted {_u} - {_d}.", _u)
        add(b + 5.4, "systemd", 1, "Mounted srv-backup.mount - /srv/backup.", "srv-backup.mount")
        for u in UNITS:
            if u["kind"] == "service" and u.get("pid") and not u.get("dynamic"):
                add(b + u["at"], "systemd", 1, f"Started {u['name']} - {u['desc']}.", u["name"])
        add(b + 10.1, "systemd-logind", 388, "New seat seat0.", "systemd-logind.service")
        add(b + 10.1, "systemd-logind", 388, "Watching system buttons on /dev/input/event0 (Power Button)",
            "systemd-logind.service")
        add(b + 10.4, "sshd", 397, "Server listening on 0.0.0.0 port 22.", "ssh.service")
        add(b + 10.4, "sshd", 397, "Server listening on :: port 22.", "ssh.service")
        add(b + 11.2, "cron", 382, "(CRON) INFO (pidfile fd = 3)", "cron.service")
        add(b + 11.2, "cron", 382, "(CRON) INFO (Running @reboot jobs)", "cron.service")
        add(b + 12.8, "systemd", 1, "Reached target multi-user.target - Multi-User System.")
        add(b + 12.9, "systemd", 1, f"Startup finished in 2.416s (kernel) + 10.512s (userspace) = 12.928s.")
        add(b + 14.0, "systemd-timesyncd", 365, f"Initial clock synchronization to {gm(b + 14, '%a %Y-%m-%d %H:%M:%S')} UTC.",
            "systemd-timesyncd.service")

    def _shutdown_lines(self, bi, be):
        add = self.add
        t = be - 2.4
        add(t, "systemd-logind", 388, "The system will reboot now!", "systemd-logind.service")
        add(t + 0.002, "systemd-logind", 388, "System is rebooting.", "systemd-logind.service")
        steps = ["Stopped target multi-user.target - Multi-User System.",
                 "Stopping cron.service - Regular background program processing daemon...",
                 "Stopping rsync.service - fast remote file copy program daemon...",
                 "Stopping ssh.service - OpenBSD Secure Shell server...",
                 "Stopping systemd-logind.service - User Login Management..."]
        for i, m in enumerate(steps):
            add(t + 0.05 + i * 0.001, "systemd", 1, m)
        add(t + 0.06, "sshd", 397, "Received signal 15; terminating.", "ssh.service")
        for i, (n, d) in enumerate([("cron.service", "Regular background program processing daemon"),
                                    ("rsync.service", "fast remote file copy program daemon"),
                                    ("ssh.service", "OpenBSD Secure Shell server"),
                                    ("systemd-logind.service", "User Login Management")]):
            add(t + 0.08 + i * 0.01, "systemd", 1, f"{n}: Deactivated successfully.", n)
            add(t + 0.08 + i * 0.01, "systemd", 1, f"Stopped {n} - {d}.", n)
        for i, m in enumerate(["Unmounting srv-backup.mount - /srv/backup...", "srv-backup.mount: Deactivated successfully.",
                               "Unmounted srv-backup.mount - /srv/backup.", "Reached target shutdown.target - System Shutdown.",
                               "Reached target final.target - Late Shutdown Services.",
                               "systemd-reboot.service: Deactivated successfully.", "Finished systemd-reboot.service - System Reboot.",
                               "Reached target reboot.target - System Reboot.", "Shutting down."]):
            add(t + 1.2 + i * 0.05, "systemd", 1, m)
        add(t + 1.9, "systemd-journald", 187, "Journal stopped", "systemd-journald.service")

    def _borg(self, bi, bs, end, D, day):
        tot = 0
        for name, ip, st, du, nb, port, cpu in borg_night(self.host, day):
            if not (bs + 600 <= st and st + du <= end - 30):
                continue
            self.sessions.append(dict(st=st, en=st + du, user="borg", uid=1001, home="/srv/backup/borg", host=ip,
                                      port=port, auth="publickey", fp=_client_fp(name), bi=bi, kind="borg",
                                      key=("b", day, name), down=False, cpu=cpu, sudo=[], client=name))
            if bi == len(self.boots) - 1:
                self.xin.append((st + 1.5, st + du - 1, nb))
            tot += nb
        return tot

    def _cron(self, bi, bs, end, D, day, wd, nightly):
        add = self.add
        r = random.Random(f"{self.host}:cron:{day}")
        dom = _gm_day(day).tm_mday
        for dow, dmon, h, m, user, cmd, dur, inc in CRON_JOBS:
            if (dow is not None and dow != wd) or (dmon is not None and dmon != dom):
                continue
            for hh in (range(24) if h < 0 else (h,)):
                t = D + hh * 3600 + m * 60 + 1 + r.uniform(0.003, 0.08)
                if dur is None:  # offsite-sync: uploads what the clients sent tonight (own rng: = offsite.log)
                    t, d, nb = offsite_run(self.host, day, nightly)
                elif dur == "compact":
                    cr = compact_runs(self.host, day)
                    t = cr[0][0] - 0.02
                    nb, d = 0, cr[-1][1] - t + 0.4
                else:
                    nb, d = 0, r.uniform(*dur)
                if not (bs + 60 <= t and t + d <= end - 3):
                    continue
                ref = self.proc(bi, t, inc)
                uid = 1001 if user == "borg" else 0
                add(t, "CRON", ref, f"pam_unix(cron:session): session opened for user {user}(uid={uid}) by (uid=0)", "cron.service")
                add(t + random.Random(f"{self.host}:cronj:{t:.6f}").uniform(0.00018, 0.0011), "CRON", ref, f"({user}) CMD ({cmd})",
                    "cron.service")
                if dur == "compact":
                    for k, (a, b, repo) in enumerate(cr):
                        sudo_lines(add, a, b, (ref, 2 + 3 * k), "root", 0, "borg", 1001, "/",
                                   f"/usr/bin/borg compact --info /srv/backup/borg/repos/{repo}/", "cron.service")
                add(t + d, "CRON", ref, f"pam_unix(cron:session): session closed for user {user}", "cron.service")
                self.cronruns.append((t, t + d, ref, bi, user, cmd))
                if nb and bi == len(self.boots) - 1:
                    self.xout.append((t + 4, t + d - 2, nb))

    def _rsync(self, bi, bs, end, day):
        st, du, sent, recv = _rsync_night(self.host, day)
        if bs + 300 <= st and st + du <= end - 5:
            ref = self.proc(bi, st, 3)
            self.rsync.append((st, st + du, ref, sent, recv, _rsync_total(self.host, day)))
            if bi == len(self.boots) - 1:
                self.xin.append((st, st + du, recv))

    def _noise(self, bi, bs, end, D, day):
        r = random.Random(f"{self.host}:noise:{day}")
        attackers = []
        for _ in range(r.randint(30, 58)):
            n = min(90, 1 + int(r.paretovariate(1.25)))
            attackers.append((n, r.choice([(2.0, 9.0), (6.0, 40.0), (30.0, 420.0)])))
        if r.random() < 0.16:  # a dictionary run from one host
            attackers.append((r.randint(180, 560), (2.5, 11.0)))
        for n, gap in attackers:
            ip = r.choice(self.pool) if r.random() < 0.55 else _pub_ip(r)
            rootbot = r.random() < 0.38
            t = D + r.uniform(0, DAY)
            for _ in range(n):
                if bs + 40 <= t <= end - 8:
                    self._attempt(bi, t, ip, r, rootbot)
                t += r.uniform(*gap)

    def _attempt(self, bi, t, ip, r, rootbot):
        add, S = self.add, "ssh.service"
        ref = self.proc(bi, t, 2)
        port = r.randint(32768, 60999) if r.random() < 0.82 else r.randint(1024, 65535)
        k = r.random()
        # round 11 (audit-8 s.9): every gap jitters like real sshd/PAM timing (the client's think time, PAM's ~2 s
        # fail delay, network RTT), from its own seeded rng so the day's main rng - and every other line - is unchanged
        j = random.Random(f"{self.host}:att:{t:.6f}:{port}")
        if k < 0.13:
            v = r.randrange(5)
            if v == 0:
                add(t, "sshd", ref, f"Connection closed by {ip} port {port} [preauth]", S)
            elif v == 1:
                add(t, "sshd", ref, "error: kex_exchange_identification: Connection closed by remote host", S, prio=3)
                add(t + j.uniform(0.00002, 0.00011), "sshd", ref, f"Connection closed by {ip} port {port}", S)
            elif v == 2:
                add(t, "sshd", ref, "error: kex_exchange_identification: read: Connection reset by peer", S, prio=3)
                add(t + j.uniform(0.00002, 0.00011), "sshd", ref, f"Connection reset by {ip} port {port}", S)
            elif v == 3:
                add(t, "sshd", ref, f"banner exchange: Connection from {ip} port {port}: invalid format", S)
            else:
                add(t + j.uniform(0.08, 0.6), "sshd", ref, f"Unable to negotiate with {ip} port {port}: no matching host key "
                                                          "type found. Their offer: ssh-rsa,ssh-dss [preauth]", S)
            return
        user = "root" if (rootbot or r.random() < 0.18) else r.choice(NOISE_USERS)
        bye = r.random() < 0.78
        t1 = t + j.uniform(0.35, 2.9)            # the client sends its first password
        t2 = t1 + j.uniform(1.62, 2.45)          # pam_unix fail delay (2 s nominal, randomised by pam_faildelay)
        t3 = t2 + j.choice((j.uniform(0.04, 0.35), j.uniform(0.3, 1.6)))  # the bot gives up / tries the next one
        e1, e2 = j.uniform(0.00003, 0.00041), j.uniform(0.00002, 0.00019)
        if user == "root":
            add(t1, "sshd", ref, f"pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= "
                                 f"rhost={ip}  user=root", S, prio=5)
            add(t2, "sshd", ref, f"Failed password for root from {ip} port {port} ssh2", S)
            self.fails.append((t2, "root", ip))
            if bye:
                add(t3, "sshd", ref, f"Received disconnect from {ip} port {port}:11: Bye Bye [preauth]", S)
                add(t3 + e2, "sshd", ref, f"Disconnected from authenticating user root {ip} port {port} [preauth]", S)
            else:
                add(t3 + j.uniform(0.1, 0.5), "sshd", ref, f"Connection closed by authenticating user root {ip} port {port} "
                                                          "[preauth]", S)
            return
        add(t, "sshd", ref, f"Invalid user {user} from {ip} port {port}", S)
        add(t1, "sshd", ref, "pam_unix(sshd:auth): check pass; user unknown", S, prio=5)
        add(t1 + e1, "sshd", ref, f"pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= "
                                  f"rhost={ip}", S, prio=5)
        add(t2, "sshd", ref, f"Failed password for invalid user {user} from {ip} port {port} ssh2", S)
        self.fails.append((t2, user, ip))
        if bye:
            add(t3, "sshd", ref, f"Received disconnect from {ip} port {port}:11: Bye Bye [preauth]", S)
            add(t3 + e2, "sshd", ref, f"Disconnected from invalid user {user} {ip} port {port} [preauth]", S)
        else:
            add(t3 + j.uniform(0.1, 0.5), "sshd", ref, f"Connection closed by invalid user {user} {ip} port {port} [preauth]", S)

    def _timers(self, bi, bs, end):
        add = self.add
        for u in UNITS:
            if u["kind"] != "timer":
                continue
            svc = self.unit(u["svc"])
            if not svc:
                continue
            n, d = svc["name"], svc["desc"]
            for t in timer_fires(self.host, u, bs + 60, end, bs):
                r = random.Random(f"{self.host}:run:{n}:{int(t)}")
                base = svc.get("run_secs", 3)
                run = base * r.uniform(0.84, 1.22) if base > 60 else base * r.uniform(0.6, 1.5)
                if t + run > end - 3:
                    continue
                ref = self.proc(bi, t, svc.get("pid_inc", 6))
                cpu = run * r.uniform(0.86, 0.97) if base > 60 else run * r.uniform(0.004, 0.02)
                self.runs.setdefault(n, []).append((t, t + run, ref, bi, cpu))
                add(t, "systemd", 1, f"Starting {n} - {d}...", n)
                if n == "borg-check.service":
                    for k, (repo, a, b) in enumerate(check_parts(self.host, t, run)):
                        sudo_lines(add, a, b, (ref, 1 + 8 * k), "root", 0, "borg", 1001, "/",
                                   f"/usr/bin/borg check --repository-only --info /srv/backup/borg/repos/{repo}/", n)
                add(t + run, "systemd", 1, f"{n}: Deactivated successfully.", n)
                add(t + run, "systemd", 1, f"Finished {n} - {d}.", n)
                if base > 60:
                    add(t + run, "systemd", 1, f"{n}: Consumed {_cpu_str(cpu)} CPU time.", n)

    # ------------------------------------------------------------------ admin logins (= wtmp)
    def _gen_admin(self):
        out = []
        b2 = self.boots[0][0]
        for day in range(int(b2 // DAY), int(self.upto // DAY) + 1):
            base = day * DAY
            t = time.gmtime(base + 7200)
            rng = random.Random(f"fmt-last-{t.tm_year}-{t.tm_mon}-{t.tm_mday}")  # = fmtcmds' former _history
            weekday = t.tm_wday < 5
            cnt = rng.choice([0, 1, 1, 1, 2, 2, 3]) if weekday else rng.choice([0, 0, 0, 0, 1])
            lo, hi = (8 * 60 + 5, 18 * 60 + 30) if weekday else (10 * 60, 22 * 60)
            starts = sorted(rng.randint(lo, hi) for _ in range(cnt))
            prev_end = 0.0
            for sm in starts:
                st = base + sm * 60 + rng.randint(0, 59)
                u = rng.random()
                dur = rng.randint(190, 1500) if u < 0.55 else (rng.randint(1500, 5400) if u < 0.85 else rng.randint(5400, 14400))
                host = rng.choice(ADMIN_HOSTS)
                rng.random()
                if st < prev_end + 120:
                    continue
                en = st + dur
                prev_end = en
                bi = self.boot_index(st)
                bs, be = self.boots[bi]
                if st < bs + 3600 or (be is not None and en > be - 60):
                    continue
                out.append(dict(st=st, en=en, user="mark", host=host, bi=bi, down=False))
        (b2s, b2e), (b1s, b1e), (b0s, _x) = self.boots
        r0 = random.Random("fmt-root-" + str(int(self.b0)))
        s0 = self.b0 + 540 + r0.randint(0, 120)
        out.append(dict(st=s0, en=s0 + 1800 + r0.randint(0, 1700), user="root", host="10.0.3.14", bi=2, down=False))
        out.append(dict(st=b1s + 151.3, en=b1e, user="root", host="10.0.3.14", bi=1, down=True))
        out.append(dict(st=b2e - 1187.4, en=b2e, user="mark", host="10.0.3.14", bi=0, down=True,
                        sudo=[(b2e - 1002.1, "/usr/bin/tail -n 20 /var/log/borg/offsite.log"),
                              (b2e - 951.7, "/usr/bin/systemctl status borg-check.service"),
                              (b2e - 31.2, "/usr/sbin/reboot")]))
        out.append(dict(st=b2s + 402.6, en=b2s + 1435.9, user="mark", host="10.0.3.14", bi=0, down=False,
                        sudo=[(b2s + 466.0, "/usr/bin/systemctl --failed"), (b2s + 702.4, "/usr/bin/df -h /srv/backup")]))
        out.sort(key=lambda s: s["st"])
        placed = []
        for i, s in enumerate(out):
            r = random.Random(f"{self.host}:adm:{int(s['st'])}")
            used = {n for a, e, n in placed if a < s["en"] and e > s["st"]}
            n = 0
            while n in used:
                n += 1
            placed.append((s["st"], s["en"], n))
            root = s["user"] == "root"
            s.update(uid=0 if root else 1000, home="/root" if root else "/home/mark", port=r.randint(40000, 60999),
                     auth="password" if root else "publickey", fp=PHIL_FP, kind="admin", key=("a", int(s["st"])),
                     tty=f"pts/{n}", cpu=(s["en"] - s["st"]) * r.uniform(0.0004, 0.002))
            if "sudo" not in s:
                sudo = []
                if not root and r.random() < 0.42:
                    k = r.choice([1, 1, 2, 3])
                    for ts in sorted(r.uniform(s["st"] + 25, s["en"] - 15) for _ in range(k)):
                        sudo.append((ts, r.choice(SUDO_CMDS)))
                s["sudo"] = sudo
            s["sudo"] = [(ts, c, self.proc(s["bi"], ts, 3)) for ts, c in s["sudo"]]
            self.sessions.append(s)

    def _gen_sessions(self):
        self.sessions.sort(key=lambda s: s["st"])
        for s in self.sessions:
            s["ref"] = self.proc(s["bi"], s["st"], 8)
        for i, s in enumerate(self.sessions):
            start_mgr, stop_mgr = mgr_flags(s, self.sessions)
            ref = s["ref"]
            session_lines(s, lambda k, ref=ref: (ref, k), self.add, start_mgr, stop_mgr,
                          random.Random(f"{self.host}:sl:{int(s['st'])}"))
        for bi, (bs, be) in enumerate(self.boots):
            if be is None:
                continue
            for s in self.sessions:
                if s["bi"] == bi and s.get("down"):
                    down_lines(s, (s["ref"], 0), self.add, be)

    # ------------------------------------------------------------------ pids
    def _assign(self):
        self.ptimes, self.pstart, self.pend = [], [], []
        for bi, (bs, _be) in enumerate(self.boots):
            ps = sorted(self.procs[bi], key=lambda x: (x[0], x[1]))
            r = random.Random(f"{self.host}:pids:{bi}")
            prev, prev_t = 454, bs + 25
            ts, a, b = [], [], []
            for t, _seq, inc, ref in ps:
                dt = max(0.0, t - prev_t)
                pid = prev + 1 + int(dt * PID_RATE * r.uniform(0.5, 1.5)) + r.randint(0, 2)
                ref.pid = pid
                prev, prev_t = pid + inc - 1, t
                ts.append(t)
                a.append(pid)
                b.append(prev)
            self.ptimes.append(ts)
            self.pstart.append(a)
            self.pend.append(b)

        def res(p):
            if isinstance(p, _Ref):
                return p.pid
            if isinstance(p, tuple):
                return p[0].pid + p[1]
            return p

        lines = [(t, i, res(p), m, u, k, pr, sk) for t, i, p, m, u, k, pr, sk in self.raw]
        lines.sort(key=lambda e: e[0])
        self.lines = lines
        self.times = [e[0] for e in lines]
        self.raw = None
        self.procs = None

    def place(self, t: float) -> int:
        """PID of an sshd [priv] that started at t: just after the process before it, leaving room for the session's
        own processes before the next one."""
        bi = self.boot_index(t)
        ts = self.ptimes[bi]
        i = _bisect.bisect_right(ts, t)
        if i:
            a, ta = self.pend[bi][i - 1], ts[i - 1]
        else:
            a, ta = 454, self.boots[bi][0] + 25
        if i < len(ts):
            b, tb = self.pstart[bi][i], ts[i]
        else:
            b, tb = a + 400, t + 3600
        frac = (t - ta) / (tb - ta) if tb > ta else 0.0
        return a + 1 + int(max(0, b - a - 1 - 90) * min(1.0, max(0.0, frac)))

    def pid_time(self, pid: int) -> float:
        """When the running boot's pid counter passed pid (for long-lived kernel workers in ps)."""
        bi = len(self.boots) - 1
        i = _bisect.bisect_left(self.pstart[bi], pid)
        if i >= len(self.ptimes[bi]):
            return time.time() - 60
        return self.ptimes[bi][i] - (self.pstart[bi][i] - pid) / max(PID_RATE, 0.001)

    # ------------------------------------------------------------------ network counters (running boot)
    def counters(self, t: float):
        bs = self.boots[-1][0]
        el = max(0.0, t - bs)
        rxb, txb, rxp, txp = el * 2140.0, el * 1530.0, el * 6.3, el * 5.2
        for st, en, nb in self.xin:
            if t <= st:
                continue
            got = nb if t >= en else nb * (t - st) / max(1.0, en - st)
            pk = got / 1448.0
            rxb += got + pk * 66
            rxp += pk
            txp += pk / 2
            txb += pk / 2 * 66
        for st, en, nb in self.xout:
            if t <= st:
                continue
            got = nb if t >= en else nb * (t - st) / max(1.0, en - st)
            pk = got / 1448.0
            txb += got + pk * 66
            txp += pk
            rxp += pk / 2.2
            rxb += pk / 2.2 * 66
        lo = el * 412.0
        return int(rxb), int(txb), int(rxp), int(txp), int(lo), int(el * 2.1)


def mgr_flags(s, sessions):
    """Does session s start / stop its user's systemd --user (user@UID.service lingers 10 s after the last session)?"""
    uid = s["uid"]
    start = not any(o is not s and o["uid"] == uid and o["st"] <= s["st"] and (o["en"] is None or o["en"] + 10 > s["st"])
                    for o in sessions)
    stop = s["en"] is not None and not s.get("down") and not any(
        o is not s and o["uid"] == uid and o["st"] <= s["en"] + 10 and (o["en"] is None or o["en"] > s["en"])
        for o in sessions)
    return start, stop


def sudo_lines(add, a, b, pid, user, uid, ruser, ruid, pwd, cmd, unit, tty=None):
    """Debian sudo journal lines of one successful sudo run from a (to b)."""
    add(a, "sudo", pid, f"{user:>8} : {'TTY=' + tty + ' ; ' if tty else ''}PWD={pwd} ; USER={ruser} ; COMMAND={cmd}", unit, 5)
    add(a + random.Random(f"sudoj:{a:.6f}").uniform(0.0011, 0.0034), "sudo", pid,
        f"pam_unix(sudo:session): session opened for user {ruser}(uid={ruid}) by {user}(uid={uid})", unit)
    if b is not None:
        add(b, "sudo", pid, f"pam_unix(sudo:session): session closed for user {ruser}", unit)


def session_lines(s, P, emit, start_mgr, stop_mgr, r):
    """journal lines of one ssh login: P(k) = pid of the session's k-th process (0 = sshd [priv], 2 = systemd --user,
    3 = (sd-pam), 6 = sshd user@tty). Session numbers are '{S}', sudo ttys '{T}' (filled per visitor).
    Round 11 (audit-8 s.9): every gap between two lines jitters (own rng per login, so `r` and the rest stay as
    they were and repeated reads are identical); they used to be fixed offsets (.677350, .681350, .686351 ...)."""
    u, uid, ip, port, st, en = s["user"], s["uid"], s["host"], s["port"], s["st"], s["en"]
    sk = s["key"]
    sc, lg = "session-{S}.scope", "systemd-logind.service"
    j = random.Random(f"sl-j:{st:.4f}:{u}:{port}")
    clk = [st]

    def nx(lo, hi):
        clk[0] += j.uniform(lo, hi)
        return clk[0]

    if s["auth"] == "password":
        acc = f"Accepted password for {u} from {ip} port {port} ssh2"
    else:
        acc = f"Accepted publickey for {u} from {ip} port {port} ssh2: {s['fp']}"
    emit(st, "sshd", P(0), acc, "ssh.service")
    emit(nx(0.0041, 0.0187), "sshd", P(0), f"pam_unix(sshd:session): session opened for user {u}(uid={uid}) by (uid=0)", "ssh.service")
    emit(nx(0.0029, 0.0141), "systemd-logind", 388, f"New session {{S}} of user {u}.", lg, 6, sk)
    m, rd = f"user@{uid}.service", f"user-runtime-dir@{uid}.service"
    if start_mgr:
        emit(nx(0.0061, 0.0196), "systemd", 1, f"Created slice user-{uid}.slice - User Slice of UID {uid}.", f"user-{uid}.slice")
        emit(nx(0.0007, 0.0049), "systemd", 1, f"Starting {rd} - User Runtime Directory /run/user/{uid}...", rd)
        emit(nx(0.0052, 0.0211), "systemd", 1, f"Finished {rd} - User Runtime Directory /run/user/{uid}.", rd)
        emit(nx(0.0006, 0.0042), "systemd", 1, f"Starting {m} - User Manager for UID {uid}...", m)
        emit(nx(0.0043, 0.0162), "(sd-pam)", P(3), f"pam_unix(systemd-user:session): session opened for user {u}(uid={uid}) by (uid=0)", m)
        emit(nx(0.0071, 0.0233), "systemd", P(2), "Queued start job for default target default.target.", m)
        emit(nx(0.0049, 0.0187), "systemd", P(2), "Created slice app.slice - User Application Slice.", m)
        emit(nx(0.0098, 0.0352), "systemd", P(2), "Reached target default.target - Main User Target.", m)
        emit(nx(0.0002, 0.0019), "systemd", P(2), f"Startup finished in {r.randint(68, 142)}ms.", m)
        emit(nx(0.0005, 0.0031), "systemd", 1, f"Started {m} - User Manager for UID {uid}.", m)
    emit(nx(0.0011, 0.0062), "systemd", 1, f"Started session-{{S}}.scope - Session {{S}} of User {u}.", sc, 6, sk)
    for item in s.get("sudo") or []:
        ts, cmd, ref = item
        emit(ts, "sudo", ref, f"{u:>8} : TTY={{T}} ; PWD={s.get('home', '/home/' + u)} ; USER=root ; COMMAND={cmd}", sc, 5, sk)
        emit(ts + j.uniform(0.0012, 0.0047), "sudo", ref, f"pam_unix(sudo:session): session opened for user root(uid=0) by {u}(uid={uid})", sc, 6, sk)
        if not cmd.endswith("reboot"):
            emit(ts + r.uniform(0.02, 4.0) + (r.uniform(20, 300) if "less" in cmd else 0), "sudo", ref,
                 "pam_unix(sudo:session): session closed for user root", sc, 6, sk)
    if en is None or s.get("down") or en == "gone":
        return
    clk[0] = en
    emit(en, "sshd", P(0), f"Received disconnect from {ip} port {port}:11: disconnected by user", sc, 6, sk)
    emit(nx(0.00006, 0.00058), "sshd", P(0), f"Disconnected from user {u} {ip} port {port}", sc, 6, sk)
    emit(nx(0.0019, 0.0071), "sshd", P(0), f"pam_unix(sshd:session): session closed for user {u}", sc, 6, sk)
    emit(nx(0.0024, 0.0093), "systemd", 1, "session-{S}.scope: Deactivated successfully.", sc, 6, sk)
    if s.get("cpu", 0) >= 1:
        emit(nx(0.00001, 0.00009), "systemd", 1, f"session-{{S}}.scope: Consumed {_cpu_str(s['cpu'])} CPU time.", sc, 6, sk)
    emit(nx(0.0013, 0.0058), "systemd-logind", 388, "Session {S} logged out. Waiting for processes to exit.", lg, 6, sk)
    emit(nx(0.0012, 0.0049), "systemd-logind", 388, "Removed session {S}.", lg, 6, sk)
    if stop_mgr:
        clk[0] = en + 10.0 + j.uniform(0.004, 0.21)  # UserStopDelaySec=10s
        t = clk[0]
        emit(t, "systemd", 1, f"Stopping {m} - User Manager for UID {uid}...", m)
        emit(nx(0.0008, 0.0041), "systemd", P(2), "Activating special unit exit.target...", m)
        emit(nx(0.0151, 0.0412), "systemd", P(2), "Reached target exit.target - Exit the Session.", m)
        emit(nx(0.0061, 0.0179), "systemd", 1, f"{m}: Deactivated successfully.", m)
        emit(nx(0.00002, 0.00021), "systemd", 1, f"Stopped {m} - User Manager for UID {uid}.", m)
        emit(nx(0.0047, 0.0168), "systemd", 1, f"Stopping {rd} - User Runtime Directory /run/user/{uid}...", rd)
        emit(nx(0.0049, 0.0137), "systemd", 1, f"run-user-{uid}.mount: Deactivated successfully.", f"run-user-{uid}.mount")
        emit(nx(0.0021, 0.0083), "systemd", 1, f"{rd}: Deactivated successfully.", rd)
        emit(nx(0.00002, 0.00019), "systemd", 1, f"Stopped {rd} - User Runtime Directory /run/user/{uid}.", rd)
        emit(nx(0.0064, 0.0191), "systemd", 1, f"Removed slice user-{uid}.slice - User Slice of UID {uid}.", f"user-{uid}.slice")


def down_lines(s, P0, emit, be):
    """A session still open when the box rebooted."""
    sk, u = s["key"], s["user"]
    sc = "session-{S}.scope"
    j = random.Random(f"dl-j:{s['st']:.4f}:{u}")
    t = be - 2.3 + j.uniform(-0.03, 0.03)
    t1 = t + j.uniform(0.021, 0.058)
    t2 = t1 + j.uniform(0.004, 0.017)
    emit(t, "systemd", 1, f"Stopping session-{{S}}.scope - Session {{S}} of User {u}...", sc, 6, sk)
    emit(t1, "sshd", P0, f"pam_unix(sshd:session): session closed for user {u}", sc, 6, sk)
    emit(t2, "systemd", 1, "session-{S}.scope: Deactivated successfully.", sc, 6, sk)
    emit(t2 + j.uniform(0.00002, 0.0002), "systemd", 1, f"Stopped session-{{S}}.scope - Session {{S}} of User {u}.", sc, 6, sk)
    emit(t2 + j.uniform(0.004, 0.012), "systemd-logind", 388, "Removed session {S}.", "systemd-logind.service", 6, sk)


_H_LOCK = _threading.Lock()
_H_CACHE: dict = {}
_H_BUSY: list = []


def history(host: str, b0: float, now: float | None = None, _force: bool = False) -> History:
    now = time.time() if now is None else now
    upto = (int(now // DAY) + 2) * DAY
    key = (host, int(b0), upto)
    h = _H_CACHE.get(key)
    if h is not None:
        return h
    # round 10 (audit-7 s.12 "channel closed by the server"): a question about the PAST (btmp.1 asks for the end of
    # last month) is answered by any cached history that already reaches that far. Before, such a call built a
    # shorter history in the background that then REPLACED the current one, so the next call rebuilt the whole
    # history synchronously on the reactor: `ls -la /var/log` took 140 s / 55 s CPU and the session CPU limit
    # closed the SSH channel.
    if not _force:
        cover = next((x for k, x in list(_H_CACHE.items()) if k[:2] == key[:2] and x.upto >= upto), None)
        if cover is not None:
            return cover
    old = None if _force else next((x for k, x in list(_H_CACHE.items()) if k[:2] == key[:2] and x.upto > now + 3600), None)
    if old is not None:
        if not _H_BUSY:
            _H_BUSY.append(1)

            def _bg():
                try:
                    history(host, b0, now, _force=True)
                finally:
                    _H_BUSY.clear()
            _threading.Thread(target=_bg, daemon=True).start()
        return old
    with _H_LOCK:
        h = _H_CACHE.get(key)
        if h is None:
            h = History(host, b0, upto)
            _H_CACHE.clear()
            _H_CACHE[key] = h
    return h


def _host_boot(proto):
    host = getattr(proto, "hostname", None) or CowrieConfig.get("honeypot", "hostname", fallback="svr04")
    try:
        b0 = float(proto.boot_time())
    except Exception:
        b0 = float(CowrieConfig.getint("honeypot", "boot_epoch", fallback=int(time.time() - 30 * DAY)))
    return host, b0


def _prewarm():
    try:
        b0 = CowrieConfig.getint("honeypot", "boot_epoch", fallback=0)
        if b0 > 0:
            history(CowrieConfig.get("honeypot", "hostname", fallback="svr04"), b0)
    except Exception:
        pass




# ---------------------------------------------------------------- shared pid clock (round 8, 2026-12-10)
# One pid counter per visitor IP for the running boot: every pid this visitor's sessions take (sshd/login block,
# shells, commands) is base + n, base = where the box's pid history stands at that moment (place()), n = pids the
# visitor took before. History pids after such an allocation move up by the allocations below them (shift()), so
# journal CRON[pid]s, wtmp, rsyncd.log and ps stay monotonic with $$, $PPID, ss and new commands. Persisted in
# var/lib/hh-pidclock.json (per boot+IP, pruned after 14 idle days); also holds journal lines sessions added (sudo).
import json as _json
import os as _os
import atexit as _atexit

_PC_FILE = "var/lib/hh-pidclock.json"
_PC = {"loaded": False, "data": {}, "saved": 0.0, "pending": False}
_PC_LOCK = _threading.RLock()


def _pc_load():
    if _PC["loaded"]:
        return
    _PC["loaded"] = True
    try:
        with open(_PC_FILE) as f:
            d = _json.load(f)
        if isinstance(d, dict):
            cut = time.time() - 14 * DAY
            _PC["data"] = {k: v for k, v in d.items() if isinstance(v, dict) and v.get("t", 0) > cut}
    except Exception:
        pass


def _pc_save():
    _PC["pending"] = False
    try:
        with _PC_LOCK:
            txt = _json.dumps(_PC["data"], separators=(",", ":"))
        tmp = _PC_FILE + ".tmp"
        _os.makedirs(_os.path.dirname(_PC_FILE), exist_ok=True)
        with open(tmp, "w") as f:
            f.write(txt)
        _os.replace(tmp, _PC_FILE)
        _PC["saved"] = time.time()
    except Exception:
        pass


def _pc_dirty():
    if _PC["pending"]:
        return
    _PC["pending"] = True
    try:
        reactor.callLater(3, _pc_save)
    except Exception:
        _pc_save()


_atexit.register(lambda: _PC["loaded"] and _pc_save())


def _pc_ip(proto) -> str:
    return str(getattr(proto, "clientIP", None) or getattr(proto, "realClientIP", "127.0.0.1"))


def _pc_entry(proto, create=True):
    _pc_load()
    _host, b0 = _host_boot(proto)
    key = f"{int(b0)}|{_pc_ip(proto)}"
    e = _PC["data"].get(key)
    if e is None and create:
        e = _PC["data"][key] = {"b": [], "s": {}, "j": [], "t": time.time()}
    return e


_PC_GLOBAL = "*"  # round 11 (audit-8 s.7): ONE pid counter for the whole box, shared by every visitor


def _pc_clock(proto):
    """The box-wide pid clock of the running boot: {"b": [[base, n], ...] sorted by base, "fs": {session: first pid}}.
    Round 8-10 kept one clock per visitor IP, so a concurrent visitor's sshd/bash pids came from ANOTHER counter and
    could be lower than pids handed out earlier (audit-8: sshd 185898 after 190562). Created once from the union of
    the old per-IP clocks, so every pid handed out from now on is above all of them."""
    _pc_load()
    _host, b0 = _host_boot(proto)
    key = f"{int(b0)}|{_PC_GLOBAL}"
    e = _PC["data"].get(key)
    if e is None:
        with _PC_LOCK:
            e = _PC["data"].get(key)
            if e is None:
                runs = []
                for k, v in list(_PC["data"].items()):
                    if k.startswith(f"{int(b0)}|") and isinstance(v, dict):
                        runs.extend([int(b), int(c)] for b, c in v.get("b") or [])
                runs.sort(key=lambda x: x[0])
                e = _PC["data"][key] = {"b": runs, "s": {}, "j": [], "fs": {}, "t": time.time()}
    e.setdefault("fs", {})
    return e


def _pc_shift_fn(proto):
    """p -> p + allocations below p (unshifted history pid of the running boot)."""
    e = _pc_clock(proto)
    if not e or not e["b"]:
        return None
    bases, cum, n = [], [], 0
    for b, c in e["b"]:
        n += c
        bases.append(b)
        cum.append(n)

    def f(p):
        if not isinstance(p, int) or p < 455:
            return p
        i = _bisect.bisect_left(bases, p)
        return p + (cum[i - 1] if i else 0)
    return f, len(e["b"]), n


def shift_pid(proto, p, t=None):
    """A history pid as this visitor sees it (t = when the process ran; only the running boot moves)."""
    try:
        host, b0 = _host_boot(proto)
        if t is not None and t < b0:
            return p
        f = _pc_shift_fn(proto)
        return f[0](p) if f else p
    except Exception:
        return p


def alloc_pids(proto, n: int = 1, t: float | None = None) -> int:
    """First of n fresh consecutive pids for this visitor at time t (now)."""
    host, b0 = _host_boot(proto)
    t = time.time() if t is None else t
    H = history(host, b0, t)
    base = H.place(t) if t >= b0 else 30000
    with _PC_LOCK:
        e = _pc_clock(proto)
        runs = e["b"]
        k = sum(c for _b, c in runs)
        if runs and base < runs[-1][0]:
            base = runs[-1][0]
        if runs and runs[-1][0] == base:
            runs[-1][1] += n
        else:
            runs.append([base, n])
            if len(runs) > 6000:  # bounded: fold the oldest runs into their neighbours (old history pids move a bit)
                for i in range(0, 1000, 1):
                    runs[i][1] += runs[i + 1][1]
                    runs[i + 1][1] = 0
                runs[:] = [r for r in runs if r[1]]
        e["t"] = t
    _pc_dirty()
    return base + k


def login_pid_at(proto, st: float):
    """sshd [priv] pid of this visitor's earlier login that started at st (None if unknown)."""
    e = _pc_entry(proto, create=False)
    if not e:
        return None
    best = None
    for k, v in e["s"].items():
        try:
            d = abs(float(k) - st)
        except ValueError:
            continue
        if d <= 5 and (best is None or d < best[0]):
            best = (d, v)
    return best[1] if best else None


def journal_add(proto, lines):
    """Journal lines a session caused (sudo): [(t, ident, pid, msg, unit, prio)], kept for this visitor."""
    try:
        with _PC_LOCK:
            e = _pc_entry(proto)
            e["j"].extend([list(x) for x in lines])
            del e["j"][:-400]
            e["t"] = time.time()
        _pc_dirty()
        v = proto.__dict__.get("_hh_visit")
        if v is not None:
            v._lines = None
    except Exception:
        pass


def init_login_pid(proto) -> None:
    """Called when a session starts (procdyn.attach): sshd [priv] .. sshd user@pts take 7 pids from the pid clock;
    every later pid of the session (shells, commands) comes from the same clock."""
    try:
        lt = float(getattr(proto, "logintime", 0) or time.time())
        first = alloc_pids(proto, 7, max(lt, time.time() - 5))
        with _PC_LOCK:
            _pc_entry(proto)["s"][f"{lt:.1f}"] = first
            try:  # round 11: other visitors find this login's pids after it ended (journal of a foreign session)
                fs = _pc_clock(proto)["fs"]
                fs[str(proto.getProtoTransport().transportId)] = first
                if len(fs) > 4000:
                    for k in list(fs)[:1000]:
                        del fs[k]
            except Exception:
                pass
        p = first + 6
        proto.login_pid = p
        proto.last_pid = p

        def _next(proto=proto):
            pid = alloc_pids(proto, 1)
            proto.last_pid = pid
            return pid
        proto.next_pid = _next
    except Exception:
        pass


# ---- the visitor's own logins (round 9): every successful login from Cowrie's json logs (pty AND exec), with the
# client port; journal gets all of them, wtmp/last/who only the pty ones (sshd writes utmp/wtmp only for a pty).
_LG = {"files": {}, "sess": {}, "scanned": 0.0}
_LG_LOCK = _threading.Lock()
_LG_START = time.time()  # sessions without a close event that began before this process are 'gone' (crash/restart)


def _iso(s: str) -> float:
    try:
        base = calendar.timegm(time.strptime(s[:19], "%Y-%m-%dT%H:%M:%S"))
        frac = re.match(r"\.(\d+)", s[19:])
        return base + (float("0." + frac.group(1)) if frac else 0.0)
    except Exception:
        return 0.0


def scan_logins() -> dict:
    """session id -> {start, end, user, ip, port, pty} from var/log/cowrie/cowrie.json* (incremental, cheap).
    round 10: never blocks the reactor - offsets are kept per inode (the midnight rotation renames the file, it is not
    re-read), a backlog over 1 MB (first call after a restart) is parsed in a background thread while callers get
    what is known so far, and a scan already running elsewhere is never waited for."""
    now = time.time()
    if now - _LG["scanned"] < 1.0 or not _LG_LOCK.acquire(blocking=False):
        return _LG["sess"]
    try:
        _LG["scanned"] = now
        d = CowrieConfig.get("honeypot", "log_path", fallback="var/log/cowrie")
        try:
            names = [n for n in _os.listdir(d) if n.startswith("cowrie.json")]
        except OSError:
            return _LG["sess"]
        names.sort(key=lambda n: (n == "cowrie.json", n))
        todo, backlog = [], 0
        for n in names:
            path = _os.path.join(d, n)
            try:
                st = _os.stat(path)
            except OSError:
                continue
            off = _LG["files"].get(st.st_ino, 0)
            if off > st.st_size:
                off = 0
            if off == st.st_size:
                continue
            todo.append((path, st.st_ino, off))
            backlog += st.st_size - off
        if not todo:
            return _LG["sess"]
        in_reactor = _threading.current_thread() is _threading.main_thread()
        if in_reactor and backlog > (1 << 20):
            if not _LG.get("bg"):
                _LG["bg"] = True
                _LG["scanned"] = 0.0
                _threading.Thread(target=_scan_bg, name="hh-scan-logins", daemon=True).start()
            return _LG["sess"]
        for path, ino, off in todo:
            _scan_file(path, ino, off, not in_reactor)
        return _LG["sess"]
    finally:
        _LG_LOCK.release()


def _scan_bg():
    try:
        _LG_bg_pass()
    except Exception:
        pass
    finally:
        _LG["bg"] = False


def _LG_bg_pass():
    # same as scan_logins' body, but from this thread (no backlog limit)
    with _LG_LOCK:
        d = CowrieConfig.get("honeypot", "log_path", fallback="var/log/cowrie")
        try:
            names = [n for n in _os.listdir(d) if n.startswith("cowrie.json")]
        except OSError:
            return
        names.sort(key=lambda n: (n == "cowrie.json", n))
        for n in names:
            path = _os.path.join(d, n)
            try:
                st = _os.stat(path)
            except OSError:
                continue
            off = _LG["files"].get(st.st_ino, 0)
            if off > st.st_size:
                off = 0
            if off < st.st_size:
                _scan_file(path, st.st_ino, off, True)
        _LG["scanned"] = time.time()


def _scan_file(path, ino, off, polite):
    sess, conn = _LG["sess"], _LG.setdefault("conn", {})
    try:
        f = open(path, "rb")
    except OSError:
        return
    with f:
        f.seek(off)
        k = 0
        while True:
            data = f.read(4 << 20)
            if not data:
                break
            end = data.rfind(b"\n") + 1
            if end == 0:
                if len(data) < (4 << 20):
                    break
                end = len(data)
            f.seek(off + end)
            off += end
            for line in data[:end].split(b"\n"):
                if b'"cowrie.session.connect"' in line:
                    kind = 0
                elif b'"cowrie.login.success"' in line:
                    kind = 1
                elif b'"cowrie.session.closed"' in line:
                    kind = 2
                elif b'"cowrie.client.size"' in line:
                    kind = 3
                else:
                    continue
                k += 1
                if polite and k % 2000 == 0:
                    time.sleep(0.005)  # background thread: hand the GIL to the reactor now and then
                try:
                    e = _json.loads(line)
                except ValueError:
                    continue
                sid = e.get("session")
                if not sid:
                    continue
                if kind == 0:
                    try:
                        conn[sid] = int(e.get("src_port") or 0)
                    except (TypeError, ValueError):
                        conn[sid] = 0
                    continue
                rec = sess.get(sid)
                if kind == 1:
                    if rec is None:
                        sess[sid] = {"start": _iso(e.get("timestamp", "")), "user": str(e.get("username", "")),
                                     "ip": str(e.get("src_ip", "")), "end": None, "port": conn.pop(sid, 0),
                                     "pty": e.get("protocol") == "telnet"}
                elif rec is None:
                    conn.pop(sid, None)
                    continue
                elif kind == 2:
                    rec["end"] = _iso(e.get("timestamp", ""))
                else:
                    rec["pty"] = True
            if len(conn) > 5000:
                conn.clear()
            _LG["files"][ino] = off
        if len(sess) > 60000:  # bounded memory: keep the newest logins
            for sid in sorted(sess, key=lambda x: sess[x]["start"])[:len(sess) - 50000]:
                del sess[sid]


reactor.callLater(3, scan_logins)  # warm the login index in the background after a restart


def _own_cutoff(proto) -> float:
    """var/lib/cowrie/own-cutoff (hp-reset-own) for our own IPs (NOISE_SKIP), else 0."""
    ip = str(getattr(proto, "realClientIP", None) or getattr(proto, "clientIP", None) or "127.0.0.1")
    if not ip.startswith(NOISE_SKIP):
        return 0.0
    try:
        with open(_os.path.join(CowrieConfig.get("honeypot", "state_path", fallback="var/lib/cowrie"), "own-cutoff")) as f:
            return float(f.read().strip() or 0)
    except (OSError, ValueError):
        return 0.0


def _my_logins(proto, before: float):
    """This visitor's (same source IP) earlier successful logins of the running boot, oldest first:
    (start, end|None|'gone', user, ip, port, pty)."""
    ip = str(getattr(proto, "realClientIP", None) or getattr(proto, "clientIP", None) or "127.0.0.1")
    try:
        me = str(proto.getProtoTransport().transportId)
    except Exception:
        me = ""
    out = []
    # 12-10: own IPs (the owner/hub/school, NOISE_SKIP) forget their test logins before var/lib/cowrie/own-cutoff (epoch),
    # so a blind audit from home doesn't see dozens of our own probe logins as "someone else from my IP".
    cut = 0.0
    if ip.startswith(NOISE_SKIP):
        try:
            with open(_os.path.join(CowrieConfig.get("honeypot", "state_path", fallback="var/lib/cowrie"), "own-cutoff")) as f:
                cut = float(f.read().strip() or 0)
        except (OSError, ValueError):
            cut = 0.0
    for sid, r in list(scan_logins().items()):
        if sid == me or r["ip"] != ip or not r["start"] or r["start"] >= before or r["start"] < cut:
            continue
        en = r["end"]
        if en is None:
            en = "gone" if r["start"] < _LG_START else None
        else:
            en = max(en, r["start"] + 0.5)
        out.append((r["start"], en, r["user"], r["ip"], r["port"], r["pty"], sid))
    out.sort(key=lambda x: x[0])
    return out[-600:]


_UIDS = {"root": (0, "/root"), "mark": (1000, "/home/mark"), "borg": (1001, "/srv/backup/borg")}


class _Down(float):
    """Logout time of a session ended by a reboot (`last` prints 'down')."""


def _burst_follower(scan, sid, r, bs) -> bool:
    """round 11b: a pty login that began while an earlier pty login from the same source was still on (procdyn._FOLLOW)."""
    st = r["start"]
    for k, o in scan.items():
        if k == sid or o.get("ip") != r.get("ip") or not o.get("pty") or not o.get("start") or o["start"] < bs:
            continue
        if (o["start"], k) < (st, sid) and (o.get("end") is None or o["end"] > st):
            return True
    return False


class Visit:
    """The history as one visitor sees it: its own earlier logins + this login added, session numbers filled in."""

    def __init__(self, proto):
        self.proto = proto
        host, b0 = _host_boot(proto)
        now = time.time()
        self.H = H = history(host, b0, now)
        self.lt = lt = float(getattr(proto, "logintime", now) or now)
        try:
            self.user = str(proto.user.username)
        except Exception:
            self.user = "root"
        self.uid = 0
        self.home = "/root"
        try:
            av = proto.user
            self.uid = int(getattr(av, "uid", 0))
            self.home = getattr(av, "home", "/root")
        except Exception:
            pass
        self.ip = str(getattr(proto, "clientIP", None) or getattr(proto, "realClientIP", "127.0.0.1"))
        self.port = int(getattr(proto, "realClientPort", 40000) or 40000)
        self.pty = bool(getattr(getattr(proto, "terminal", None), "has_pty", True))
        lp = int(getattr(proto, "login_pid", 0) or 0) or (H.place(lt) + 6)
        cur_bi = H.boot_index(lt)
        try:
            real = _my_logins(proto, lt - 1.0)
        except Exception:
            real = []
        vis = []
        for i, (st, en, u, ip, port, pty, sid_) in enumerate(real):
            if H.boot_index(st) != cur_bi:
                continue
            r = random.Random(f"{host}:real:{int(st)}")
            uid_, home_ = _UIDS.get(u, (self.uid, self.home))
            vis.append(dict(st=st, en=en, user=u, uid=uid_, home=home_, host=ip, port=port or r.randint(40000, 64999),
                            auth="password", fp="", bi=cur_bi, kind="real", key=("r", int(st * 10)), down=False, sudo=[],
                            pty=pty, sid=sid_, cpu=0.0 if en in (None, "gone") else (en - st) * 0.003,
                            pid=login_pid_at(proto, st) or shift_pid(proto, H.place(st), st)))
        cur = dict(st=lt - 0.25, en=None, user=self.user, uid=self.uid, home=self.home, host=self.ip, port=self.port,
                   auth="password", fp="", bi=cur_bi, kind="cur", key=("cur",), down=False, sudo=[], cpu=0.0, pid=lp - 6)
        vis.append(cur)
        self.excl = {s["key"] for s in H.sessions if s["kind"] == "admin" and not s.get("down") and s["en"] > lt - 120}
        self.login_pid = lp
        self._vis, self._host, self._lines, self._times = vis, host, None, None
        self._cur_bi, self._fsig, self._fchk, self.sid = cur_bi, None, 0.0, None
        self._setup(self._foreign(now))

    # round 11 (audit-8 s.7): logins from OTHER visitors (other source IPs) that overlap one of this visitor's own
    # sessions are real logins on this box as far as this visitor can tell (w/ps/ss show them), so they get the
    # whole story: journal (Accepted password, pam_unix, logind New session, session scope, logout), wtmp/last, ss.
    # Their source address is always the VCN bastion (procdyn.BASTION), never their real IP; pids come from the
    # box-wide pid clock; the tty is the one the registry gave them while they were logged in.
    def _foreign(self, now):
        out = {}
        try:
            from cowrie.shell import procdyn as _pd
        except Exception:
            return []
        H, lt, proto = self.H, self.lt, self.proto
        mine = str(getattr(proto, "realClientIP", None) or getattr(proto, "clientIP", None) or "")
        try:
            me = str(proto.getProtoTransport().transportId)
        except Exception:
            me = ""
        fs = _pc_clock(proto).get("fs", {})
        own = [(v["st"], v["en"]) for v in self._vis]
        cut = min([a for a, _b in own] + [lt])
        bs = H.boots[-1][0]

        def overlaps(st, en):
            e1 = now if en is None else (_LG_START if en == "gone" else en)
            for a, b in own:
                b2 = now if b is None else (_LG_START if b == "gone" else b)
                if st < b2 and e1 > a:
                    return True
            return False

        def add(sid, st, en, user, pid, tty):
            uid_, home_ = _UIDS.get(user, (0 if user == "root" else 1000, "/root" if user == "root" else "/home/" + user))
            port = 32768 + int(_md5("bastion-port:" + sid)[:8], 16) % 28200
            cpu = 0.0 if en in (None, "gone") else max(0.0, en - st) * 0.002
            out[sid] = dict(st=st, en=en, user=user, uid=uid_, home=home_, host=_pd.BASTION, port=port, auth="password",
                            fp="", bi=self._cur_bi, kind="foreign", key=("f", sid), down=False, sudo=[], pty=True,
                            cpu=cpu, pid=pid, tty=tty)

        scan = scan_logins()
        for ls in _pd.sessions():
            q = ls["ref"]()
            if q is None or q is proto or ls["pts"] is None or not ls.get("sid"):
                continue
            if ls["ip"] == mine:
                continue  # the same client: shown as itself (see `live` in _setup)
            if ls.get("follow"):
                continue  # round 11b: 2nd+ login of a burst from one source (procdyn._FOLLOW)
            lp = int(getattr(q, "login_pid", 0) or 0)
            st = float(ls["t"]) - 0.12  # sshd logs "Accepted" just before it writes utmp (= w / utmpdump)
            add(ls["sid"], st, None, ls["user"], (lp - 6) if lp else shift_pid(proto, H.place(st), st), f"pts/{ls['pts']}")
        for sid, r in list(scan.items()):
            st = r["start"]
            if not st or st < cut - 4 * 3600 or st < bs or sid == me or sid in out or r["ip"] == mine or not r["pty"]:
                continue
            if _pd.is_follower(sid):
                continue
            if _pd.login_t(sid) is None and _burst_follower(scan, sid, r, bs):
                continue  # not in this run's registry (restart): same rule from the log times
            en = r["end"]
            if en is None:
                if st >= _LG_START:
                    continue  # still connected, but not (or no longer) in the registry: no pty session
                en = "gone"
            else:
                en = max(en, st + 0.5)
            if not overlaps(st, en):
                continue
            lt0 = _pd.login_t(sid)
            if lt0:
                st = float(lt0) - 0.12  # the same login time it had while it was live
            add(sid, st, en, r["user"], fs.get(sid) or shift_pid(proto, H.place(st), st), _pd.pts_log(sid))
        return sorted(out.values(), key=lambda x: x["st"])

    def _maybe_refresh(self):
        now = time.time()
        if now - self._fchk < 2.0:
            return
        self._fchk = now
        ended = False
        open_ = [v for v in self._vis if v["kind"] == "real" and v["en"] is None and v.get("sid")]
        if open_:  # an own earlier login (same client) that was live when this one started has logged out since
            scan = scan_logins()
            for v in open_:
                r = scan.get(v["sid"])
                if r and r.get("end"):
                    v["en"] = max(float(r["end"]), v["st"] + 0.5)
                    v["cpu"] = (v["en"] - v["st"]) * 0.003
                    ended = True
        fr = self._foreign(now)
        if ended or tuple((f["key"], f["en"] is None, f["en"]) for f in fr) != self._fsig:
            self._setup(fr)

    def _setup(self, foreign):
        H, lt, proto, now, host, vis, cur_bi = self.H, self.lt, self.proto, time.time(), self._host, self._vis, self._cur_bi
        self._fsig = tuple((f["key"], f["en"] is None, f["en"]) for f in foreign)
        self._foreign_list = foreign
        # round 10: live logins come from the shared registry (procdyn): own tty, the other visitors' ttys, and a
        # foreign login's FROM via shown_ip (never another visitor's real address)
        live, live_tty, my_tty = [], {}, None
        try:
            from cowrie.shell import procdyn as _pd
            my_tty = _pd.tty_of(proto)
            mine = str(getattr(proto, "realClientIP", None) or getattr(proto, "clientIP", None) or "")
            for ls in _pd.sessions():
                q = ls["ref"]()
                if q is None or q is proto:
                    continue
                hit = next((v for v in vis if v["kind"] == "real" and v["en"] is None and abs(v["st"] - ls["t"]) < 3), None)
                tt = f"pts/{ls['pts']}" if ls["pts"] is not None else "notty"
                if hit is not None:
                    live_tty[hit["key"]] = tt
                    continue
                if ls["pts"] is None or ls["ip"] != mine:
                    continue  # another visitor: a "foreign" session (self._foreign), or no pty
                uid_, home_ = _UIDS.get(ls["user"], (ls["uid"], "/home/" + ls["user"]))
                live.append(dict(st=ls["t"], en=None, user=ls["user"], uid=uid_, home=home_, host=_pd.shown_ip(ls, proto),
                                 port=_pd.shown_port(ls, proto), auth="password", fp="", bi=cur_bi, kind="live",
                                 key=("live", ls["seq"]), down=False, sudo=[], pty=True, cpu=0.0,
                                 pid=int(getattr(q, "login_pid", 0) or 0) or (H.place(ls["t"]) + 6)))
                live_tty[("live", ls["seq"])] = tt
            for v in vis:  # an own earlier login keeps the tty the registry gave it while it was live
                if v["kind"] == "real" and v["key"] not in live_tty and v.get("pty", True) and v.get("sid"):
                    t0 = _pd.pts_log(v["sid"])
                    if t0:
                        live_tty[v["key"]] = t0
            for f in foreign:
                if f.get("tty"):
                    live_tty[f["key"]] = f["tty"]
        except Exception:
            pass
        sess = [s for s in H.sessions if s["key"] not in self.excl] + vis + live + foreign
        # pts numbers: lowest free; ttys in use right now (registry) are never handed to history sessions
        busy = {int(t[4:]) for t in list(live_tty.values()) + [my_tty or "pts/0"] if t.startswith("pts/")}
        tty = {}
        placed = [(s["st"], _NS_END(s, now), int(live_tty[s["key"]][4:])) for s in sess
                  if s["key"] in live_tty and live_tty[s["key"]].startswith("pts/")]
        for s in sorted([x for x in sess if x["kind"] not in ("borg", "cur", "live") and x.get("pty", True)
                         and x["key"] not in live_tty], key=lambda x: x["st"]):
            e = _NS_END(s, now)
            used = {n for a, b, n in placed if a < e and b > s["st"]}
            if e > lt:
                used |= busy
            n = 0
            while n in used:
                n += 1
            placed.append((s["st"], e, n))
            tty[s["key"]] = f"pts/{n}"
        tty.update(live_tty)
        tty[("cur",)] = (my_tty or "pts/0") if self.pty else "notty"
        for s in vis:
            if not s.get("pty", True):
                tty[s["key"]] = "notty"
        num = {}
        for bi in range(len(H.boots)):
            k = 0
            for s in sorted([x for x in sess if x["bi"] == bi], key=lambda x: x["st"]):
                k += 1
                num[s["key"]] = k
        if self.sid is not None and num.get(("cur",)) != self.sid:
            num[("cur",)] = self.sid  # $XDG_SESSION_ID was handed out at login: it never changes
        self.num, self.tty, self.sessions = num, tty, sess
        self.sid = num[("cur",)]
        self._lines = None

    def _ledger_ver(self):
        e = _pc_entry(self.proto, create=False)
        c = _pc_clock(self.proto)
        return (len(c["b"]), sum(n for _b, n in c["b"]), len(e["j"]) if e else 0, self._fsig)

    @property
    def lines(self):
        self._maybe_refresh()
        if self._lines is None or getattr(self, "_lv", None) != self._ledger_ver():
            self._build()
        return self._lines

    @property
    def times(self):
        self.lines
        return self._times

    def _build(self):
        H, num, tty, sess, host, vis = self.H, self.num, self.tty, self.sessions, self._host, self._vis
        self._lv = self._ledger_ver()
        sh = _pc_shift_fn(self.proto)
        sh = sh[0] if sh else None
        cb = H.boots[-1][0]
        extra = []

        def emit(t, ident, pid, msg, unit=None, prio=6, sk=None):
            extra.append((t, ident, pid, msg, unit, False, prio, sk))

        for s in vis + list(getattr(self, "_foreign_list", None) or []):
            a, b = mgr_flags(s, [x for x in sess if x["uid"] == s["uid"]])
            p0 = s["pid"]
            session_lines(s, lambda k, p0=p0: p0 + k, emit, a, b, random.Random(f"{host}:vl:{int(s['st'])}"))
        lines = []
        for e in H.lines:
            sk = e[7]
            if sk is not None:
                if sk in self.excl:
                    continue
                n = str(num.get(sk, 1))
                msg = e[3].replace("{S}", n)
                if "{T}" in msg:
                    msg = msg.replace("{T}", tty.get(sk, "pts/0"))
                unit = e[4].replace("{S}", n) if e[4] else e[4]
                e = (e[0], e[1], e[2], msg, unit, e[5], e[6], sk)
            if sh is not None and e[0] >= cb and isinstance(e[2], int) and e[2] >= 455:
                e = (e[0], e[1], sh(e[2])) + tuple(e[3:])
            lines.append(e)
        e0 = _pc_entry(self.proto, create=False)
        _ocut = _own_cutoff(self.proto)  # r14: our own earlier test sessions' sudo lines go with their logins
        for t, ident, pid, msg, unit, prio in (e0["j"] if e0 else []):
            if t < _ocut:
                continue
            lines.append((t, ident, pid, msg, unit, False, prio, None))
        for e in extra:
            sk = e[7]
            if sk is not None:
                n = str(num.get(sk, 1))
                e = (e[0], e[1], e[2], e[3].replace("{S}", n), e[4].replace("{S}", n) if e[4] else e[4], e[5], e[6], sk)
            lines.append(e)
        lines.sort(key=lambda x: x[0])
        self._lines = lines
        self._times = [x[0] for x in lines]
        self.__dict__.pop("_short", None)  # journalctl's rendered-line cache is keyed by id(): stale after a rebuild

    def events(self, now: float | None = None):
        now = time.time() if now is None else now
        return self.lines[:_bisect.bisect_right(self.times, now)]

    def wtmp(self):
        """(login, logout|None|'gone'|_Down, user, tty, host, pid) newest first, current login included."""
        self._maybe_refresh()
        out = []
        for s in self.sessions:
            if s["kind"] == "borg":
                continue
            if s["kind"] == "live":
                out.append((s["st"], None, s["user"], self.tty.get(s["key"], "pts/0"), s["host"], s["pid"]))
                continue
            if s["kind"] == "foreign":
                out.append((s["st"], s["en"], s["user"], self.tty.get(s["key"], "pts/0"), s["host"], s["pid"] + 6))
                continue
            if s["kind"] == "cur":
                if self.pty:
                    out.append((self.lt, None, s["user"], self.tty[s["key"]], s["host"], self.login_pid))
                continue
            if not s.get("pty", True):
                continue  # exec without a pty: sshd writes no utmp/wtmp record (journal + loginctl still have it)
            if s.get("down"):
                en = _Down(self.H.boots[s["bi"]][1])
            else:
                en = s["en"]
            pid = (shift_pid(self.proto, s["ref"].pid, s["st"]) if "ref" in s else s.get("pid", 0)) + 6
            out.append((s["st"], en, s["user"], self.tty.get(s["key"], "pts/0"), s["host"], pid))
        out.sort(key=lambda x: -x[0])
        return out

    def runs(self, svc: str, now: float | None = None):
        now = time.time() if now is None else now
        return [r for r in self.H.runs.get(svc, []) if r[0] <= now]


def _NS_END(s, now):
    en = s["en"]
    if en is None:
        return now + 3600
    if en == "gone":
        return now
    return en


def visit(proto) -> Visit:
    """Per-session cache (rebuilt when the shared history rolls over to a new day)."""
    v = proto.__dict__.get("_hh_visit")
    host, b0 = _host_boot(proto)
    if v is None or v.H is not history(host, b0):
        v = Visit(proto)
        proto.__dict__["_hh_visit"] = v
    return v


def session_number(proto) -> int:
    try:
        return visit(proto).sid
    except Exception:
        return 10 + int(getattr(proto, "sessionno", 0) or 0) % 900


def net_counters(proto, now: float | None = None):
    host, b0 = _host_boot(proto)
    now = time.time() if now is None else now
    return history(host, b0, now).counters(now)


def proc_net_dev(proto) -> bytes:
    rx, tx, rxp, txp, lo, lop = net_counters(proto)
    row = "%6s:%8d %7d %4d %4d %4d %5d %10d %9d %8d %7d %4d %4d %4d %5d %7d %10d\n"
    return ("Inter-|   Receive                                                |  Transmit\n"
            " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
            + row % ("lo", lo, lop, 0, 0, 0, 0, 0, 0, lo, lop, 0, 0, 0, 0, 0, 0)
            + row % ("eth0", rx, rxp, 0, 0, 0, 0, 0, 0, tx, txp, 0, 0, 0, 0, 0, 0)).encode()


def rsyncd_log(proto, now: float | None = None):
    """/var/log/rsyncd.log as of now: (bytes, mtime). Every night www01 pushed since rsyncd was set up; pids of the
    nights in the journal's boots come from the pid history."""
    host, b0 = _host_boot(proto)
    now = time.time() if now is None else now
    H = history(host, b0, now)
    out = []
    last = 0.0
    known = {int(st // DAY): (st, en, ref, sent, recv, tot) for st, en, ref, sent, recv, tot in H.rsync}
    first_boot = H.boots[0][0]
    d0 = int(calendar.timegm((*RSYNC_SINCE, 0, 0, 0)) // DAY)

    def ts(t):
        return time.strftime("%Y/%m/%d %H:%M:%S", time.gmtime(t))

    starts = [(bs + 11.3, 410) for bs, _be in H.boots]
    for day in range(d0, int(now // DAY) + 1):
        for bt, bp in starts:
            if day * DAY <= bt < (day + 1) * DAY and bt <= now:
                out.append(f"{ts(bt)} [{bp}] rsyncd version 3.2.7 starting, listening on port 873\n")
                last = max(last, bt)
        if day in known:
            st, en, ref, sent, recv, tot = known[day]
            pid = shift_pid(proto, ref.pid, st)
        else:
            st, du, sent, recv = _rsync_night(host, day)
            en = st + du
            if st >= first_boot:
                continue  # the box was down at 02:07 that night
            pid = 2000 + (day * 7919 + 104729) % 61000
            tot = _rsync_total(host, day)
        if st > now:
            continue
        p = f"[{pid}]"
        out.append(f"{ts(st)} {p} connect from www01 (10.40.7.12)\n"
                   f"{ts(st)} {p} rsync allowed access on module www01-static from www01 (10.40.7.12)\n"
                   f"{ts(st)} {p} rsync to www01-static/ from www01@www01 (10.40.7.12)\n"
                   f"{ts(st)} {p} receiving file list\n")
        last = st
        if en <= now:
            out.append(f"{ts(en)} {p} sent {sent} bytes  received {recv} bytes  total size {tot}\n")
            last = en
    return "".join(out).encode(), last


def btmp_records(proto, now: float | None = None):
    """Failed logins since the monthly btmp rotation (logrotate, 1st of the month 00:00): (t, user, ip)."""
    host, b0 = _host_boot(proto)
    now = time.time() if now is None else now
    H = history(host, b0, now)
    g = time.gmtime(now)
    since = calendar.timegm((g.tm_year, g.tm_mon, 1, 0, 0, 0))
    return sorted(f for f in H.fails if since <= f[0] <= now), since


# ---------------------------------------------------------------- borg repos + logs (round 8, 2026-12-10)
# One model for /var/log/borg/{offsite,check,compact}.log, the repo trees under /srv/backup/borg/repos (segment
# numbers only grow, segment mtimes fall inside that client's nightly session, index/hints/integrity right after the
# session or compaction that committed them), the journal (CRON / borg-check.service / sudo) and ps/ss while a job
# runs. Pure functions of hostname + time, so every session sees the same past.
REPO_INIT = calendar.timegm((2025, 3, 19, 13, 58, 54))  # borg init (persona: T_USERS + 2000)
OFFSITE_FROM = calendar.timegm((2025, 3, 19, 0, 0, 0))  # /etc/cron.d/offsite-sync written 2025-03-18 16:31
JOBS_FROM = calendar.timegm((2025, 3, 18, 16, 30, 0))  # borg-check.timer / borg-compact cron installed
REPO_TARGET = {"sql01": 824, "nas01": 759, "smtp01": 298, "www01": 331}  # live segments on 2026-12-10 (= du -sh)
REPO_STORE = {"sql01": 0.17, "nas01": 0.22, "smtp01": 0.42, "www01": 0.36}  # stored share of what a client sends
SEG_MAX = 524_288_000
S3_IP = "52.218.97.235"  # s3.eu-west-1.amazonaws.com
# round 11 (audit-8 s.11): the nightly S3 sync claimed uploads nobody could verify. Since the night after the admin's
# hand-off (2026-10-21) the backup-s3 key lost its bucket rights (policy cleanup during offboarding), so every 03:15
# offsite-sync dies within seconds with AccessDenied on the first ListObjectsV2 -- weeks of failures nobody has read.
# HTTPS egress itself works (same as curl/wget on the real VM), only the permission is gone.
OFFSITE_BROKEN = calendar.timegm((2026, 11, 4, 3, 12, 0))
OFFSITE_ERR = "fatal error: An error occurred (AccessDenied) when calling the ListObjectsV2 operation: Access Denied\n"


def borg_night(host: str, day: int):
    """[(client, ip, start, duration, bytes sent, port, cpu s)] of the nightly `borg create` pushes."""
    r = random.Random(f"{host}:borg:{day}")
    out = []
    for name, ip, m0, dur, gb in BORG_CLIENTS:
        st = day * DAY + m0 * 60 + r.uniform(-540, 540)
        du = r.uniform(*dur)
        nb = int(r.uniform(*gb) * 1e9)
        port = r.randint(32768, 60999)
        out.append((name, ip, st, du, nb, port, du * r.uniform(0.18, 0.4)))
    return out


def offsite_run(host: str, day: int, nightly: int | None = None):
    """(cron start, duration, bytes uploaded) of the 03:15 offsite-sync."""
    r = random.Random(f"{host}:offsite:{day}")
    t = day * DAY + 3 * 3600 + 15 * 60 + 1 + r.uniform(0.003, 0.08)
    if t >= OFFSITE_BROKEN:  # round 11: aws starts (~1.2 s), one ListObjectsV2 -> 403, nothing sent
        return t, r.uniform(1.9, 3.6), 0
    if nightly is None:
        nightly = sum(x[4] for x in borg_night(host, day))
    d = r.uniform(420, 720)
    return t, d, int(nightly * r.uniform(0.05, 0.11))


def compact_runs(host: str, day: int):
    """[(start, end, repo)] of the Sunday 06:30 compaction, one repo after the other."""
    r = random.Random(f"{host}:compact:{day}")
    t = day * DAY + 6 * 3600 + 30 * 60 + 1 + r.uniform(0.02, 0.09)
    out = []
    for name in REPOS:
        d = r.uniform(18, 70) * (REPO_TARGET[name] / 300.0) ** 0.5
        out.append((t + 0.004, t + d, name))
        t += d + r.uniform(0.01, 0.05)
    return out


def check_parts(host: str, t: float, run: float):
    """[(repo, start, end)] inside one borg-check.service run of length run."""
    r = random.Random(f"{host}:chk:{int(t)}")
    w = [REPO_TARGET[n] * r.uniform(0.85, 1.15) for n in REPOS]
    tot = sum(w)
    out, a = [], t + 0.05
    for n, x in zip(REPOS, w):
        b = a + (run - 0.3) * x / tot
        out.append((n, a, b))
        a = b + 0.01
    return out


def check_runs(host: str, t0: float, t1: float):
    """borg-check.service runs (start, end) before the journal begins (= History._timers, no boot limits)."""
    u = next((x for x in UNITS if x["name"] == "borg-check.timer"), None)
    if u is None:
        return []
    out = []
    for t in timer_fires(host, u, t0, t1, None):
        r = random.Random(f"{host}:run:borg-check.service:{int(t)}")
        out.append((t, t + 2477 * r.uniform(0.84, 1.22)))
    return out


def _isots(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(t))


class Repos:
    """Event history of the four repos (built once per History)."""

    def __init__(self, H):
        self.H = H
        host = H.host
        today = int(H.upto // DAY)
        jb = H.boots[0][0]
        down = [(H.boots[i][1], H.boots[i + 1][0]) for i in range(len(H.boots) - 1)]
        # pushes: History's sessions inside the journal, borg_night() before it
        pushes = {n: [] for n in REPOS}
        for d in range(int(REPO_INIT // DAY) + 1, today + 1):
            for name, ip, st, du, nb, port, cpu in borg_night(host, d):
                if st + du < jb:
                    pushes[name].append((st, st + du, nb))
        for s in H.sessions:
            if s["kind"] == "borg" and s.get("client") in pushes:
                pushes[s["client"]].append((s["st"], s["en"], int(next((x[4] for x in borg_night(host, int(s["st"] // DAY))
                                                                          if x[0] == s["client"]), 5e9))))
        self.compacts = []  # (start, end, repo)
        for d in range(int(JOBS_FROM // DAY) + 1, today + 1):
            if (d + 3) % 7 == 6:
                for st, en, name in compact_runs(host, d):
                    if not any(a <= st <= b for a, b in down):
                        self.compacts.append((st, en, name))
        self.checks = [x for x in check_runs(host, JOBS_FROM, jb)]
        self.checks += [(a, b) for a, b, _ref, _bi, _cpu in H.runs.get("borg-check.service", [])]
        self.checks.sort()
        self.ev = {}
        for name in REPOS:
            ev = [(st, en, "push", nb) for st, en, nb in pushes[name]]
            ev += [(st, en, "compact", 0) for st, en, n in self.compacts if n == name]
            ev.sort()
            self.ev[name] = self._replay(name, ev)
        self._cache: dict = {}

    def _replay(self, name, ev):
        """Expand events into steps: (t_done, [(num, size, mtime) added], [nums removed], idx_t, freed_bytes)."""
        r = random.Random(f"{self.H.host}:repo:{name}")
        live: dict = {}
        nxt = 1
        steps = []
        span = max(1.0, calendar.timegm((2026, 12, 10, 0, 0, 0)) - REPO_INIT)
        for st, en, kind, nb in ev:
            if kind == "push":
                stored = nb * REPO_STORE[name] * r.uniform(0.6, 1.4)
                k = max(1, int(stored // SEG_MAX) + 1)
                add = []
                for i in range(k):
                    size = r.randint(500_000_000, SEG_MAX + 1200) if i < k - 1 else r.randint(3_000_000, 380_000_000)
                    mt = st + 4 + (en - st - 6) * (i + 1) / k + r.uniform(-1, 0)
                    add.append((nxt, size, mt))
                    nxt += 1
                for a in add:
                    live[a[0]] = a
                steps.append((en - r.uniform(0.3, 1.8), add, [], en - r.uniform(0.2, 0.9), 0))
            else:
                target = REPO_TARGET[name] * (0.12 + 0.88 * (st - REPO_INIT) / span)
                keep = r.uniform(0.3, 0.6)
                nums = sorted(live)
                pool = nums[:-12] if len(nums) > 12 else []
                m = int(max(0.0, len(live) - target) / (1 - keep)) + r.randint(1, 6)
                m = min(m, len(pool))
                victims = sorted(r.sample(pool[: max(m, int(len(pool) * 0.8))], m)) if m else []
                vbytes = sum(live[v][1] for v in victims)
                newb = int(vbytes * keep)
                add = []
                k = max(1, -(-newb // SEG_MAX)) if victims else 0
                for i in range(k):
                    size = min(SEG_MAX + 900, newb - i * 500_000_000) if i == k - 1 else r.randint(500_000_000, SEG_MAX)
                    add.append((nxt, max(size, 1_200_000), st + (en - st) * (i + 1) / (k + 1)))
                    nxt += 1
                for v in victims:
                    live.pop(v, None)
                for a in add:
                    live[a[0]] = a
                steps.append((en - 0.2, add, victims, en - 0.1, max(0, vbytes - newb)))
        return steps

    def state(self, name, now):
        """(live {num: (num, size, mtime)}, last segment, index time, dir mtimes {dirno: t}) at now."""
        steps = self.ev[name]
        n = _bisect.bisect_right([s[0] for s in steps], now) if steps else 0
        key = (name, n)
        if key in self._cache:
            return self._cache[key]
        live, dirs, last, idx_t = {}, {}, 0, REPO_INIT
        for t, add, rem, it, _f in steps[:n]:
            for v in rem:
                if v in live:
                    dirs[v // 1000] = t
                    del live[v]
            for a in add:
                live[a[0]] = a
                dirs[a[0] // 1000] = max(dirs.get(a[0] // 1000, 0), a[2])
                last = max(last, a[0])
            idx_t = it
        if len(self._cache) > 64:
            self._cache.clear()
        res = (live, last, idx_t, dirs)
        self._cache[key] = res
        return res

    def last_seg(self, name, t):
        return self.state(name, t)[1]

    def freed(self, name, t_end):
        for t, _a, _r, _it, f in self.ev[name]:
            if abs(t - (t_end - 0.2)) < 0.01:
                return f
        return 0


def repos(H) -> Repos:
    rp = H.__dict__.get("_repos")
    if rp is None:
        rp = H.__dict__["_repos"] = Repos(H)
    return rp


def _gb(n: int) -> str:
    """borg format_file_size (decimal, 2 decimals)."""
    for unit, f in (("TB", 1e12), ("GB", 1e9), ("MB", 1e6), ("kB", 1e3)):
        if n >= f:
            return f"{n / f:.2f} {unit}"
    return f"{n} B"


def borg_log(proto, name: str, now: float | None = None):
    """(bytes, mtime) of /var/log/borg/<name> as of now."""
    host, b0 = _host_boot(proto)
    now = time.time() if now is None else now
    H = history(host, b0, now)
    rp = repos(H)
    out = []  # (t, text)
    if name == "offsite.log":
        jb = H.boots[0][0]
        runs = [(a, b) for a, b, _r, _bi, _u, cm in H.cronruns if "offsite-sync" in cm]
        for day in range(int(OFFSITE_FROM // DAY), int(jb // DAY) + 1):
            t, d, _nb = offsite_run(host, day)
            if t + d < jb:
                runs.append((t, t + d))
        runs.sort()
        for st, en in runs:
            if st + 0.01 <= now:
                out.append((st + 0.01, f"{_isots(st + 0.01)} offsite-sync start\n"))
            if st >= OFFSITE_BROKEN:  # round 11: set -e -> no "done" line after the aws failure
                if en - 0.03 <= now:
                    out.append((en - 0.03, OFFSITE_ERR))
                continue
            if en - 0.04 <= now:
                out.append((en - 0.04, f"{_isots(en - 0.04)} offsite-sync done\n"))
    elif name == "check.log":
        for st, en in rp.checks:
            for repo, a, b in check_parts(host, st, en - st):
                if a > now:
                    break
                out.append((a, f"== {_isots(a)} checking /srv/backup/borg/repos/{repo}/\nStarting repository check\n"))
                mid = a + (b - a) * 0.93
                if mid <= now:
                    out.append((mid, f"finished segment check at segment {rp.last_seg(repo, a)}\n"
                                     "Starting repository index check\n"))
                if b <= now:
                    out.append((b, "Index object count match.\nFinished full repository check, no problems found.\n"))
    elif name == "compact.log":
        for st, en, repo in rp.compacts:
            if st > now:
                break
            out.append((st, f"== {_isots(st)} compacting /srv/backup/borg/repos/{repo}/\n"))
            if en <= now:
                out.append((en - 0.2, f"compaction freed about {_gb(rp.freed(repo, en))} repository space.\n"))
    else:
        return b"", now
    out.sort(key=lambda x: x[0])
    return "".join(x[1] for x in out).encode(), (out[-1][0] if out else JOBS_FROM)


def running_jobs(proto, now: float | None = None):
    """Processes of jobs running right now: [dict(pid, ppid, user, uid, args, start, cpu, rss, vsz, stat, sock)]."""
    host, b0 = _host_boot(proto)
    now = time.time() if now is None else now
    H = history(host, b0, now)
    out = []

    def P(pid, ppid, user, args, start, vsz=7000, rss=3500, stat="S", sock=None):
        uid = {"root": 0, "borg": 1001}.get(user, 0)
        out.append(dict(pid=shift_pid(proto, pid, start), ppid=shift_pid(proto, ppid, start) if ppid > 454 else ppid,
                        user=user, uid=uid, args=args, start=start, vsz=vsz, rss=rss, stat=stat, sock=sock))

    for st, en, ref, bi, user, cmd in H.cronruns:
        if not (st <= now < en) or bi != len(H.boots) - 1:
            continue
        p = ref.pid
        if "offsite-sync" in cmd:
            P(p, 382, "root", "/usr/sbin/CRON -f", st, 8228, 2844)
            P(p + 1, p, "root", f"/bin/sh -c {cmd}", st, 2576, 900, "Ss")
            P(p + 2, p + 1, "root", "/bin/bash /usr/local/sbin/offsite-sync", st, 7264, 3388)
            P(p + 4, p + 2, "root", "/usr/local/aws-cli/v2/2.15.30/dist/aws s3 sync /srv/backup/borg/repos "
                                    "s3://hbx-backup-offsite/bkp-node-04/ --profile backup-s3 --only-show-errors "
                                    "--storage-class STANDARD_IA", st + 0.02, 1312480, 151236, "Sl",
              sock=(S3_IP, 443, random.Random(int(st)).randint(40000, 60999)))
        elif "compacting" in cmd:
            P(p, 382, "root", "/usr/sbin/CRON -f", st, 8228, 2844)
            P(p + 1, p, "root", f"/bin/sh -c {cmd}", st, 2576, 900, "Ss")
            for k, (a, b, repo) in enumerate(compact_runs(host, int(st // DAY))):
                if a <= now < b:
                    P(p + 2 + 3 * k, p + 1, "root", f"sudo -u borg borg compact --info /srv/backup/borg/repos/{repo}/", a, 10804, 5560)
                    P(p + 3 + 3 * k, p + 2 + 3 * k, "borg", f"/usr/bin/python3 /usr/bin/borg compact --info "
                                                           f"/srv/backup/borg/repos/{repo}/", a + 0.01, 211836, 78104, "D")
    for st, en, ref, bi, _cpu in H.runs.get("borg-check.service", []):
        if st <= now < en and bi == len(H.boots) - 1:
            p = ref.pid
            P(p, 1, "root", "/bin/bash /usr/local/sbin/borg-check-all", st, 7264, 3300, "SNs")
            for k, (repo, a, b) in enumerate(check_parts(host, st, en - st)):
                if a <= now < b:
                    P(p + 1 + 8 * k, p, "root", f"sudo -u borg borg check --repository-only --info /srv/backup/borg/repos/{repo}/",
                      a, 10804, 5490, "SN")
                    P(p + 2 + 8 * k, p + 1 + 8 * k, "borg", "/usr/bin/python3 /usr/bin/borg check --repository-only --info "
                                                            f"/srv/backup/borg/repos/{repo}/", a + 0.01, 98112, 61220, "DN")
    for s in H.sessions:
        if s["kind"] == "borg" and s["st"] <= now < s["en"] and s["bi"] == len(H.boots) - 1:
            p = s["ref"].pid
            P(p, 397, "root", "sshd: borg [priv]", s["st"], 16644, 10620, "Ss")
            P(p + 6, p, "borg", "sshd: borg@notty", s["st"] + 0.1, 16984, 6700, "S",
              sock=(s["host"], s["port"], 22))
            P(p + 7, p + 6, "borg", f"/usr/bin/python3 /usr/bin/borg serve --restrict-to-path /srv/backup/borg/repos/"
                                    f"{s.get('client', 'sql01')} --append-only", s["st"] + 0.15, 104200, 71836, "Ss")
    return out


# ---------------------------------------------------------------- /proc, /sys and repo contents (round 8)
CMDLINE_TAIL = "ro console=tty0 console=ttyS0,115200 earlyprintk=ttyS0,115200 consoleblank=0"


def kernel_cmdline() -> str:
    krel = CowrieConfig.get("shell", "kernel_version", fallback=KERNEL_FALLBACK[0])
    return f"BOOT_IMAGE=/boot/vmlinuz-{krel} root=UUID={Base.FS_UUIDS['sda1']} {CMDLINE_TAIL}"


def _uptime(proto, now):
    host, b0 = _host_boot(proto)
    return max(1.0, now - b0), b0


# round 10: /proc/loadavg and /proc/stat are served by procdyn (proc_dynamic.R10_FILES); the old models are gone.


def _hexip(ip: str, port: int) -> str:
    a = [int(x) for x in ip.split(".")] if ip.count(".") == 3 else [0, 0, 0, 0]
    return "%02X%02X%02X%02X:%04X" % (a[3], a[2], a[1], a[0], port)


def proc_net(proto, name: str) -> bytes:
    """/proc/net/{tcp,tcp6,udp,udp6,unix} from the same rows as ss."""
    sb = SockBase.__new__(SockBase)
    sb.protocol = proto
    try:
        sb.user = dict(proto.cmdstack[0].user)
    except Exception:
        sb.user = {"uid": 0, "username": "root"}
    try:
        rows = sb.socks()
    except Exception:
        rows = []
    st = {"LISTEN": "0A", "ESTAB": "01", "UNCONN": "07"}
    r = random.Random(f"inode:{name}")
    if name == "unix":
        out = ["Num       RefCount Protocol Flags    Type St Inode Path"]
        for netid, state, path, ino, _c, _p, _f in UNIX_SOCKETS:
            typ = {"u_str": "0001", "u_dgr": "0002", "u_seq": "0005"}[netid]
            flags = "00010000" if state == "LISTEN" else "00000000"
            out.append(f"0000000000000000: 00000002 00000000 {flags} {typ} {'01' if state == 'LISTEN' else '07'} {ino} {path}")
        return ("\n".join(out) + "\n").encode()
    v6 = name.endswith("6")
    proto_ = name.rstrip("6")
    if v6:
        out = ["  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"]
    else:
        out = ["  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"]
    n = 0
    for row in rows:
        if row["netid"] != proto_ or bool(row.get("v6")) != v6:
            continue
        la = str(row["la"]).split("%")[0].strip("[]")
        pa = str(row["pa"]).strip("[]")
        pp = 0 if row["pp"] == "*" else int(row["pp"])
        if v6:
            loc = "0" * 32 + ":%04X" % int(row["lp"])
            rem = "0" * 32 + ":%04X" % pp
        else:
            loc, rem = _hexip(la if la != "*" else "0.0.0.0", int(row["lp"])), _hexip(pa if pa != "*" else "0.0.0.0", pp)
        ino = 11000 + r.randint(0, 40000) if row["state"] != "ESTAB" else 180000 + r.randint(0, 90000)
        tm = "02:000A3F1C" if row["state"] == "ESTAB" else "00:00000000"
        out.append(f"{n:4d}: {loc} {rem} {st.get(row['state'], '07')} {int(row.get('sq', 0)):08X}:{int(row.get('rq', 0)):08X} "
                   f"{tm} 00000000 {int(row.get('uid', 0)):5d}        0 {ino} 1 0000000000000000 20 4 30 10 -1")
        n += 1
    return ("\n".join(out) + "\n").encode()


DISKS_IO = [("sda", 8, 0), ("sda1", 8, 1), ("sda14", 8, 14), ("sda15", 8, 15), ("sdb", 8, 16), ("sdb1", 8, 17)]


def disk_counters(proto, dev: str, now: float | None = None):
    """17 /sys/block/<dev>/stat fields (Linux 6.1): root disk = steady system writes, sdb = the backup traffic."""
    now = time.time() if now is None else now
    up, b0 = _uptime(proto, now)
    host = _host_boot(proto)[0]
    r = random.Random(f"{host}:io:{dev}")
    if dev.startswith("sdb"):
        rx, tx = net_counters(proto, now)[:2]
        H = history(host, b0, now)
        chk = sum(min(now, en) - st for st, en, _r, bi, _c in H.runs.get("borg-check.service", [])
                  if bi == len(H.boots) - 1 and st <= now)
        rbytes = tx * 0.8 + chk * 4.4e8 + up * 900
        wbytes = rx * 0.35 + up * 2400
    else:
        rbytes, wbytes = 4.1e8 + up * 310, up * 5200
    if dev in ("sda14", "sda15"):
        rbytes, wbytes = (r.randint(400, 900) * 4096.0, 0.0) if dev == "sda15" else (r.randint(1, 9) * 4096.0, 0.0)
    rs, ws = int(rbytes // 512), int(wbytes // 512)
    rio, wio = max(1, rs // r.randint(180, 600)), max(0, ws // r.randint(40, 160)) if ws else 0
    rt, wt = int(rio * r.uniform(0.4, 1.6)), int(wio * r.uniform(1.2, 3.4))
    flush = int(wio / 9) if not dev[-1].isdigit() else 0
    return [rio, int(rio * 0.02), rs, rt, wio, int(wio * 0.6), ws, wt, 0, int((rt + wt) * 0.8), rt + wt,
            0, 0, 0, 0, flush, int(flush * 0.3)]


def sys_block_stat(proto, dev: str) -> bytes:
    return ("".join("%8u " % x if i < 16 else "%8u" % x for i, x in enumerate(disk_counters(proto, dev))) + "\n").encode()


def proc_diskstats(proto) -> bytes:
    out = []
    for i in range(8):
        out.append(f"   7       {i} loop{i} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0")
    for name, ma, mi in DISKS_IO:
        out.append(f"{ma:4d} {mi:7d} {name} " + " ".join(str(x) for x in disk_counters(proto, name)))
    return ("\n".join(out) + "\n").encode()


def sys_net_stat(proto, iface: str, key: str):
    rx, tx, rxp, txp, lo, lop = net_counters(proto)
    if iface == "lo":
        v = {"rx_bytes": lo, "tx_bytes": lo, "rx_packets": lop, "tx_packets": lop}
    else:
        v = {"rx_bytes": rx, "tx_bytes": tx, "rx_packets": rxp, "tx_packets": txp, "multicast": 0}
    return (str(int(v.get(key, 0))) + "\n").encode()


# ---- repo trees (/srv/backup/borg/repos/<client>/...) -----------------------------------------------
SEG_CAP = 2 << 20  # bytes actually produced when a segment/index is read (cat/md5sum of 500 MB stays cheap)


def _mp(o) -> bytes:
    """tiny msgpack encoder (dict/int/str/bytes)."""
    if isinstance(o, dict):
        n = len(o)
        h = bytes([0x80 | n]) if n < 16 else (b"\xde" + struct.pack(">H", n) if n < 65536 else b"\xdf" + struct.pack(">I", n))
        return h + b"".join(_mp(k) + _mp(v) for k, v in o.items())
    if isinstance(o, bool):
        return b"\xc3" if o else b"\xc2"
    if isinstance(o, int):
        if 0 <= o < 128:
            return bytes([o])
        if 0 <= o < 1 << 16:
            return b"\xcd" + struct.pack(">H", o)
        if 0 <= o < 1 << 32:
            return b"\xce" + struct.pack(">I", o)
        return b"\xcf" + struct.pack(">Q", o)
    if isinstance(o, str):
        o = o.encode()
        return (bytes([0xa0 | len(o)]) if len(o) < 32 else b"\xd9" + bytes([len(o)])) + o
    if isinstance(o, bytes):
        return b"\xc4" + bytes([len(o)]) + o
    return b"\xc0"


def _xxh(seed: str) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()[:16]


def _repo_files(rid: str, live: dict, last: int):
    hints = _mp({"version": 2, "segments": {n: 1 + (n * 7919) % 900 for n in sorted(live)},
                 "compact": {n: (n * 104729) % 9_000_000 for n in sorted(live) if n % 5 == 0},
                 "storage_quota_use": sum(v[1] for v in live.values())})
    integ = _json.dumps({"hints": _json.dumps({"algorithm": "XXH64", "digests": {"final": _xxh(f"{rid}:h:{last}")}}),
                         "index": _json.dumps({"algorithm": "XXH64", "digests": {"HashHeader": _xxh(f"{rid}:hh:{last}"),
                                                                                 "final": _xxh(f"{rid}:i:{last}")}}),
                         "version": 2}).encode()
    buckets = 1031
    while buckets < len(live) * 640 / 0.75:
        buckets = buckets * 2 + 1
    return hints, integ, 18 + buckets * 44


def repo_children(proto, repo: str, now: float | None = None):
    """Dynamic entries of /srv/backup/borg/repos/<repo>: [(name, kind, size, mtime, children)], newest state."""
    host, b0 = _host_boot(proto)
    now = time.time() if now is None else now
    rp = repos(history(host, b0, now))
    if repo not in rp.ev:
        return None, None
    live, last, idx_t, dirs = rp.state(repo, now)
    hints, integ, isize = _repo_files(repo, live, last)
    data = {}
    for num, size, mt in live.values():
        data.setdefault(num // 1000, []).append((str(num), size, mt))
    ddirs = [(str(d), sorted(v, key=lambda x: int(x[0])), dirs.get(d, REPO_INIT)) for d, v in sorted(data.items())]
    files = [(f"hints.{last}", len(hints), idx_t), (f"index.{last}", isize, idx_t),
             (f"integrity.{last}", len(integ), idx_t), ("nonce", 16, idx_t - 0.4)] if last else []
    return ddirs, files, idx_t


def repo_content(proto, repo: str, rest: list):
    """Bytes of a repo file (segments/index capped at SEG_CAP)."""
    now = time.time()
    host, b0 = _host_boot(proto)
    rp = repos(history(host, b0, now))
    if repo not in rp.ev:
        return None
    live, last, _it, _d = rp.state(repo, now)
    name = rest[-1]
    if rest[0] == "data" and len(rest) == 3 and name.isdigit():
        seg = live.get(int(name))
        if seg is None or rest[1] != str(int(name) // 1000):
            return None
        n = min(seg[1], SEG_CAP)
        rnd = hashlib.shake_256(f"{repo}:seg:{name}".encode()).digest(n)
        out = bytearray(b"BORG_SEG")
        pos = 0
        r = random.Random(f"{repo}:segent:{name}")
        while len(out) < n:
            dl = min(r.choice((r.randint(200, 4000), r.randint(20_000, 2_100_000))), n - len(out) - 41)
            if dl <= 0:
                break
            body = bytes([0]) + rnd[pos:pos + 32] + rnd[pos + 32:pos + 32 + dl]
            pos = (pos + dl + 32) % max(1, n - 2_200_000) if n > 2_200_000 else 0
            hdr_size = 9 + 32 + dl
            crc_part = struct.pack("<I", hdr_size) + body
            out += struct.pack("<I", zlib.crc32(crc_part) & 0xffffffff) + crc_part
        return bytes(out[:n])
    if len(rest) != 1:
        return None
    hints, integ, isize = _repo_files(repo, live, last)
    if name == f"hints.{last}":
        return hints
    if name == f"integrity.{last}":
        return integ
    if name == "nonce":
        return f"{(last * 0x2c9a5 + 0x1000) & 0xffffffffffffffff:016x}".encode()
    if name == f"index.{last}":
        n = min(isize, SEG_CAP)
        b = (isize - 18) // 44
        return (b"BORG_IDX" + struct.pack("<iiBB", len(live) * 640, b, 32, 12)
                + hashlib.shake_256(f"{repo}:idx:{last}".encode()).digest(n - 18))
    return None


class Base(HoneyPotCommand):
    """Common plumbing: error-safe start(), option parsing, filesystem and host helpers."""

    cmd_name = ""
    sbin_only = False  # lives in /usr/sbin: a non-root shell has no sbin in PATH -> "command not found"
    keep_open = False  # run() returns True and calls self.exit() itself later (async commands)

    # ---- lifecycle --------------------------------------------------------------------------------
    def start(self) -> None:
        stay = False
        try:
            if self.sbin_only and not self.is_root and self._bare_name():
                path = self.environ.get("PATH", "")
                if "sbin" not in path:
                    prefix = getattr(self.shell, "error_prefix", lambda: "-bash: ")()
                    self.errorWrite(f"{prefix}{self.cmd_name}: command not found\n")
                    self.exit(127)
                    return
            stay = bool(self.run())
        except Exception:
            self._log.error("sysextra {c} crashed: {e}", c=self.cmd_name, e=traceback.format_exc())
            self.exit_code = self.exit_code or 1
            stay = False
        if not stay:
            self.exit()

    def _bare_name(self) -> bool:
        argv0 = getattr(self.pp, "argv0", None) or ""
        return bool(argv0) and "/" not in argv0

    def run(self):  # pragma: no cover
        raise NotImplementedError

    # ---- identity / host --------------------------------------------------------------------------
    @property
    def is_root(self) -> bool:
        return self.user.get("uid", 1) == 0

    def in_groups(self, *names) -> bool:
        """Member of any of these groups per the fake /etc/group (same source as `id`)."""
        try:
            raw = self.fs.file_contents("/etc/group").decode("utf-8", "replace")
        except Exception:
            return False
        for line in raw.splitlines():
            f = line.split(":")
            if len(f) >= 4 and f[0] in names and self.username in f[3].split(","):
                return True
        return False

    @property
    def can_read_journal(self) -> bool:
        # Debian: root and members of adm / systemd-journal read the whole system journal
        return self.is_root or self.in_groups("adm", "systemd-journal")

    @property
    def host(self) -> str:
        return self.protocol.hostname

    @property
    def uid(self) -> int:
        return self.user.get("uid", 0)

    @property
    def username(self) -> str:
        return self.user.get("username", "root")

    @property
    def boot(self) -> float:
        return float(self.protocol.boot_time())

    @property
    def has_pty(self) -> bool:
        return bool(getattr(getattr(self.protocol, "terminal", None), "has_pty", True))

    def cols(self, default: int = 80) -> int:
        try:
            return int(self.environ.get("COLUMNS") or self.protocol.user.windowSize[1] or default)
        except Exception:
            return default

    def kernel(self):
        return (CowrieConfig.get("shell", "kernel_version", fallback=KERNEL_FALLBACK[0]),
                CowrieConfig.get("shell", "kernel_build_string", fallback=KERNEL_FALLBACK[1]))

    def machine_id(self) -> str:
        # = /etc/machine-id written by build_fs.py (md5 of the hostname)
        import hashlib
        return _uuid.UUID(hex=hashlib.md5(self.host.encode()).hexdigest(), version=4).hex

    def boot_id(self) -> str:
        # a v4 UUID like the kernel's (version nibble 4, variant 8-b); hostnamectl/journalctl print it without dashes
        return _uuid.UUID(hex=_md5(f"boot-id:{self.host}:{int(self.boot)}"), version=4).hex

    def session_id(self) -> int:
        """logind session number of this login (= loginctl, the journal's "New session N", /proc/self/sessionid)."""
        return session_number(self.protocol)

    def procs(self) -> list:
        try:
            return list(getattr(self.protocol.user.server, "process", None) or [])
        except Exception:
            return []

    # ---- options ----------------------------------------------------------------------------------
    def parse(self, shorts: str, longs=(), status: int = 1, args=None):
        """gnu_getopt with coreutils-style error messages. Returns (opts, rest) or None after printing."""
        try:
            return getopt.gnu_getopt(self.args if args is None else args, shorts, list(longs))
        except getopt.GetoptError as e:
            m = e.msg
            if "not recognized" in m:
                if e.opt and len(e.opt) > 1:
                    self.errorWrite(f"{self.cmd_name}: unrecognized option '--{e.opt}'\n")
                else:
                    self.errorWrite(f"{self.cmd_name}: invalid option -- '{e.opt}'\n")
            elif "requires argument" in m:
                if e.opt and len(e.opt) > 1:
                    self.errorWrite(f"{self.cmd_name}: option '--{e.opt}' requires an argument\n")
                else:
                    self.errorWrite(f"{self.cmd_name}: option requires an argument -- '{e.opt}'\n")
            else:
                self.errorWrite(f"{self.cmd_name}: {m}\n")
            self.errorWrite(f"Try '{self.cmd_name} --help' for more information.\n")
            self.exit_code = status
            return None

    # ---- filesystem -------------------------------------------------------------------------------
    def ap(self, p: str) -> str:
        return self.fs.resolve_path(p, self.cwd)

    def node(self, path: str, follow: bool = True):
        try:
            return self.fs.getfile(path, follow_symlinks=follow)
        except Exception:
            return None

    def read(self, path: str):
        """File content as bytes, or None when missing / a directory."""
        try:
            return bytes(self.fs.file_contents(path) or b"")
        except Exception:
            return None

    def text(self, path: str) -> str:
        d = self.read(path)
        return d.decode("utf-8", "replace") if d else ""

    def passwd_rows(self):
        rows = []
        for ln in self.text("/etc/passwd").splitlines():
            f = ln.split(":")
            if len(f) >= 7:
                rows.append(f)
        return rows or [["root", "x", "0", "0", "root", "/root", "/bin/bash"]]

    def group_rows(self):
        rows = []
        for ln in self.text("/etc/group").splitlines():
            f = ln.split(":")
            if len(f) >= 4:
                rows.append(f)
        return rows or [["root", "x", "0", ""]]

    def uname(self, uid: int) -> str:
        for f in self.passwd_rows():
            if f[2] == str(uid):
                return f[0]
        return "UNKNOWN"

    def gname(self, gid: int) -> str:
        for f in self.group_rows():
            if f[2] == str(gid):
                return f[0]
        return "UNKNOWN"

    def inputs(self, names, name_for_stdin="-"):
        """Yield (display_name, bytes|None) for file operands (or stdin); prints errors like coreutils."""
        res = []
        if not names:
            res.append((name_for_stdin, bytes(self.input_data or b"")))
            return res
        for n in names:
            if n == "-":
                res.append((n, bytes(self.input_data or b"")))
                continue
            p = self.ap(n)
            if not self.fs.exists(p):
                self.errorWrite(f"{self.cmd_name}: {n}: No such file or directory\n")
                self.exit_code = 1
                res.append((n, None))
            elif self.fs.isdir(p):
                self.errorWrite(f"{self.cmd_name}: {n}: Is a directory\n")
                self.exit_code = 1
                res.append((n, None))
            else:
                res.append((n, self.read(p) or b""))
        return res

    def put_file(self, path: str, data: bytes, mode: int = 0o100644) -> bool:
        try:
            if not self.fs.mkfile(path, self.uid, self.user.get("gid", 0), len(data), mode):
                return False
            nd = self.node(path)
            nd[F.A_CONTENTS] = bytes(data)
            nd[F.A_SIZE] = len(data)
            return True
        except Exception:
            return False

    def real(self, path: str, mode: str = "m"):
        """Canonicalise like realpath(1). mode 'e' all components must exist, 'f' all but the last,
        'm' none. Returns the path or None when it does not qualify."""
        path = self.ap(path)
        parts = [x for x in path.split("/") if x]
        cur = ""
        hops = 0
        i = 0
        while i < len(parts):
            comp = parts[i]
            cand = cur + "/" + comp
            n = self.node(cand, follow=False)
            if n is not None and n[F.A_TYPE] == F.T_LINK:
                hops += 1
                if hops > 40:
                    return None
                tgt = n[F.A_TARGET] or ""
                newp = self.fs.resolve_path(tgt, "/" if tgt.startswith("/") else (cur or "/"))
                parts = [x for x in newp.split("/") if x] + parts[i + 1:]
                cur = ""
                i = 0
                continue
            if n is None:
                last = i == len(parts) - 1
                if mode == "e" or (mode == "f" and not last):
                    return None
            cur = cand
            i += 1
        return cur or "/"

    # ---- network facts shared by ip / ss / lsof --------------------------------------------------
    def ipaddr(self) -> str:
        return getattr(self.protocol, "kippoIP", None) or "10.0.3.15"

    def my_tty(self) -> str:
        """This login's tty from the shared session registry ("pts/N" or "notty"), = ps/who/w/SSH_TTY."""
        try:
            from cowrie.shell import procdyn as _pd
            return _pd.tty_of(self.protocol)
        except Exception:
            return "pts/0"

    def gateway(self) -> str:
        return self.ipaddr().rsplit(".", 1)[0] + ".1"

    def bcast(self) -> str:
        return self.ipaddr().rsplit(".", 1)[0] + ".255"

    def mac(self) -> str:
        """Stable across restarts (stock ifconfig.HWaddr was random per process, sometimes a multicast address):
        an OCI/KVM-style locally administered 02:00:17:xx:xx:xx."""
        h = _md5("mac" + self.host)
        return f"02:00:17:{h[0:2]}:{h[2:4]}:{h[4:6]}"

    def ll6(self) -> str:
        """EUI-64 link-local address of mac()."""
        b = [int(x, 16) for x in self.mac().split(":")]
        b[0] ^= 2
        w = [b[0] << 8 | b[1], b[2] << 8 | 0xff, 0xfe << 8 | b[3], b[4] << 8 | b[5]]
        import ipaddress
        return str(ipaddress.IPv6Address(int("fe80" + "0" * 12 + "".join(f"{x:04x}" for x in w), 16)))

    def counters(self):
        """(rx_bytes, tx_bytes, rx_pkts, tx_pkts, lo_bytes, lo_pkts): the backup traffic of the event history
        (= /proc/net/dev)."""
        try:
            return net_counters(self.protocol)
        except Exception:
            return 98765432, 23456789, 91234, 40123, 41234567, 52345

    def client(self):
        return (getattr(self.protocol, "clientIP", None) or getattr(self.protocol, "realClientIP", "127.0.0.1"),
                int(getattr(self.protocol, "realClientPort", 40000) or 40000))

    def sshd_pids(self):
        """(privileged sshd, session sshd) pids for this connection: stable per session."""
        lp = getattr(self.protocol, "login_pid", None)
        if lp:  # = ps / proc_dynamic: "sshd: user [priv]" = login_pid - 6, "sshd: user@pts/0" = login_pid
            return int(lp) - 6, int(lp)
        base =30000 + (int(getattr(self.protocol, "sessionno", 0) or 0) * 7) % 20000
        return base, base + 1

    # ---- disks / mounts ---------------------------------------------------------------------------
    # the filesystem UUIDs /etc/fstab uses (build_fs.py UUID_ROOT/UUID_EFI/UUID_BACKUP)
    FS_UUIDS = {"sda1": "9c2e7b41-3f6a-4d8e-a1b5-60d4f2c8e7a3", "sda15": "5D2E-8B4A",
                "sdb1": "4e7a1c93-b2d5-4a6f-8e10-c3f9d7a2b541"}

    def disk_uuid(self, dev: str) -> str:
        if dev in self.FS_UUIDS:
            return self.FS_UUIDS[dev]
        return str(_uuid.UUID(_md5(f"uuid:{self.host}:{dev}"), version=4))

    def fat_uuid(self, dev: str) -> str:
        if dev in self.FS_UUIDS:
            return self.FS_UUIDS[dev]
        h = _md5(f"fat:{self.host}:{dev}")[:8].upper()
        return h[:4] + "-" + h[4:]

    def part_uuid(self, dev: str) -> str:
        return str(_uuid.UUID(_md5(f"partuuid:{self.host}:{dev}"), version=4))

    def mounts(self):
        ug = "" if self.uid == 0 else f",uid={self.uid},gid={self.user.get('gid', self.uid)}"
        out = []
        for t, s, f, o in MOUNTS:
            out.append((t.replace("{uid}", str(self.uid)), s, f, o.replace("{ug}", ug)))
        return out

    # ---- time --------------------------------------------------------------------------------------
    def unit_start(self, u) -> float:
        return self.boot + u.get("at", 8) + (int(_md5(u["name"])[:4], 16) % 3) * 0.0

    def journal(self, since: float | None = None):
        """The journal as this visitor sees it (tuples, see J_*), oldest first, up to now."""
        ev = visit(self.protocol).events()
        if since is not None:
            ev = [e for e in ev if e[J_T] >= since]
        return ev

    def jline(self, e) -> str:
        who = e[J_ID] if (not e[J_PID] or e[J_KERN]) else f"{e[J_ID]}[{e[J_PID]}]"
        return f"{gm(e[J_T], '%b %d %H:%M:%S')} {self.host} {who}: {e[J_MSG]}"


# =====================================================================================================
# systemd: systemctl, hostnamectl, timedatectl, journalctl
# =====================================================================================================
KINDS = ("service", "socket", "timer", "target", "mount", "slice", "scope", "path", "device", "swap")
ALIASES = {"sshd.service": "ssh.service", "syslog.service": "systemd-journald.service",
           "dbus-org.freedesktop.network1.service": "systemd-networkd.service",
           "dbus-org.freedesktop.timesync1.service": "systemd-timesyncd.service",
           "dbus-org.freedesktop.login1.service": "systemd-logind.service"}
GOOD_ENABLED = ("enabled", "enabled-runtime", "static", "alias", "indirect", "generated", "transient")
WK = "%a %Y-%m-%d %H:%M:%S"


class SystemUnits(Base):
    """Unit table access shared by systemctl / journalctl / timedatectl."""

    def units(self):
        subs = {"{uid}": str(self.uid), "{sid}": str(self.session_id()), "{user}": self.username}
        state = self.protocol.__dict__.get("_sysx", {})
        out = []
        for u in UNITS:
            d = dict(u)
            for k in ("name", "desc", "path", "what"):
                if isinstance(d.get(k), str):
                    for a, b in subs.items():
                        d[k] = d[k].replace(a, b)
            d.update(state.get(d["name"], {}))
            out.append(d)
        return out

    @staticmethod
    def norm(name: str) -> str:
        if not any(name.endswith("." + k) for k in KINDS):
            name += ".service"
        return ALIASES.get(name, name)

    def find(self, name: str):
        name = self.norm(name)
        for u in self.units():
            if u["name"] == name:
                return u
        return None

    def extra_file(self, name: str):
        name = self.norm(name)
        for ln in EXTRA_UNIT_FILES:
            n, st, pr = ln.split("|")
            if n == name:
                return n, st, pr
        return None

    def unit_since(self, u) -> float:
        return u.get("since") or (self.boot + u.get("at", 8))

    def timer_of(self, u):
        return next((x for x in self.units() if x["name"] == u.get("ran_by")), None)

    def last_rec(self, u):
        """(start, end, pidref, boot, cpu_s) of the last finished run of a timer-driven oneshot in this boot."""
        now = time.time()
        rs = [r for r in visit(self.protocol).runs(u["name"], now) if r[1] <= now and r[0] >= self.boot]
        return rs[-1] if rs else None

    def last_run(self, u):
        """Epoch a timer-driven oneshot last finished, or None."""
        r = self.last_rec(u)
        return r[1] if r else None

    def last_trigger(self, tm):
        now = time.time()
        rs = [r for r in visit(self.protocol).runs(tm.get("svc", ""), now) if r[0] >= self.boot]
        return rs[-1][0] if rs else None

    def next_run(self, tm):
        now = time.time()
        ts = timer_fires(self.host, tm, now, now + 9 * 86400, self.boot)
        return ts[0] if ts else None

    def bullet(self, active: str) -> str:
        if active == "failed":
            b = "×" if UNICODE else "x"
            return f"\x1b[0;1;31m{b}\x1b[0m" if self.has_pty else b
        if active == "active":
            b = "●" if UNICODE else "*"
            return f"\x1b[0;1;32m{b}\x1b[0m" if self.has_pty else b
        return "○" if UNICODE else "o"


class Command_systemctl(SystemUnits):
    cmd_name = "systemctl"
    ARG_OPTS = ("--type", "--state", "--property", "--lines", "--output", "--signal", "--host", "--machine")
    SHORT_ARG = ("-t", "-p", "-n", "-o", "-s", "-H", "-M")
    FLAGS = ("--no-pager", "--no-legend", "--all", "--full", "--quiet", "--failed", "--value", "--now", "--user",
             "--system", "--force", "--runtime", "--no-block", "--no-ask-password", "--version", "--help", "--reverse",
             "--plain", "--show-types")

    def run(self):
        opts = dict(legend=True, all=False, quiet=False, types=[], states=[], failed=False, props=[], value=False,
                    lines=10, user=False)
        rest = []
        a = list(self.args)
        i = 0
        while i < len(a):
            x = a[i]
            if x == "--":
                rest += a[i + 1:]
                break
            if x.startswith("--"):
                key, eq, val = x.partition("=")
                if key in self.ARG_OPTS:
                    if not eq:
                        if i + 1 >= len(a):
                            self.errorWrite(f"systemctl: option '{key}' requires an argument\n")
                            self.exit_code = 1
                            return
                        i += 1
                        val = a[i]
                    k = key[2:]
                    if k == "type":
                        opts["types"] += val.split(",")
                    elif k == "state":
                        opts["states"] += val.split(",")
                    elif k == "property":
                        opts["props"] += val.split(",")
                    elif k == "lines":
                        opts["lines"] = int(val) if val.isdigit() else 10
                elif key in self.FLAGS:
                    if key == "--no-legend":
                        opts["legend"] = False
                    elif key == "--all":
                        opts["all"] = True
                    elif key == "--quiet":
                        opts["quiet"] = True
                    elif key == "--failed":
                        opts["failed"] = True
                    elif key == "--value":
                        opts["value"] = True
                    elif key == "--user":
                        opts["user"] = True
                    elif key == "--version":
                        return self.version()
                    elif key == "--help":
                        return self.help()
                else:
                    self.errorWrite(f"systemctl: unrecognized option '{x}'\n")
                    self.exit_code = 1
                    return
            elif x.startswith("-") and len(x) > 1 and not x[1:].isdigit():
                j = 1
                while j < len(x):
                    c = x[j]
                    if "-" + c in self.SHORT_ARG:
                        val = x[j + 1:]
                        if not val:
                            i += 1
                            val = a[i] if i < len(a) else ""
                        if c == "t":
                            opts["types"] += val.split(",")
                        elif c == "p":
                            opts["props"] += val.split(",")
                        elif c == "n":
                            opts["lines"] = int(val) if val.isdigit() else 10
                        break
                    if c == "a":
                        opts["all"] = True
                    elif c == "q":
                        opts["quiet"] = True
                    elif c == "h":
                        return self.help()
                    elif c in "lfi":
                        pass
                    else:
                        self.errorWrite(f"systemctl: invalid option -- '{c}'\n")
                        self.exit_code = 1
                        return
                    j += 1
            else:
                rest.append(x)
            i += 1
        self.o = opts
        if opts["user"]:
            self.errorWrite("Failed to connect to bus: No medium found\n")
            self.exit_code = 1
            return
        verb = rest[0] if rest else "list-units"
        args = rest[1:]
        fn = getattr(self, "v_" + verb.replace("-", "_"), None)
        if fn:
            return fn(args)
        if verb in ("start", "stop", "restart", "reload", "try-restart", "reload-or-restart", "enable", "disable", "mask",
                    "unmask", "daemon-reload", "daemon-reexec", "reset-failed", "set-default", "isolate", "kill", "edit",
                    "link", "preset", "revert", "freeze", "thaw", "set-property", "import-environment", "poweroff",
                    "reboot", "halt", "kexec", "suspend", "hibernate", "rescue", "emergency"):
            return self.mutate(verb, args)
        self.errorWrite(f"Unknown command verb {verb}.\n")
        self.exit_code = 1

    # ---- informational ---------------------------------------------------------------------------
    def version(self):
        self.write(f"systemd 252 ({SYSTEMD_VERSION})\n+PAM +AUDIT +SELINUX +APPARMOR +IMA +SMACK +SECCOMP +GCRYPT -GNUTLS "
                   "+OPENSSL +ACL +BLKID +CURL +ELFUTILS +FIDO2 +IDN2 -IDN +IPTC +KMOD +LIBCRYPTSETUP +LIBFDISK +PCRE2 "
                   "-PWQUALITY +P11KIT +QRENCODE +TPM2 +BZIP2 +LZ4 +XZ +ZLIB +ZSTD -BPF_FRAMEWORK -XKBCOMMON +UTMP "
                   "+SYSVINIT default-hierarchy=unified\n")

    def help(self):
        self.write("systemctl [OPTIONS...] COMMAND ...\n\nQuery or send control commands to the system manager.\n\n"
                   "Unit Commands:\n  list-units [PATTERN...]         List units currently in memory\n"
                   "  list-sockets [PATTERN...]       List socket units currently in memory, ordered by address\n"
                   "  list-timers [PATTERN...]        List timer units currently in memory, ordered by next elapse\n"
                   "  start UNIT...                   Start (activate) one or more units\n"
                   "  stop UNIT...                    Stop (deactivate) one or more units\n"
                   "  restart UNIT...                 Start or restart one or more units\n"
                   "  status [PATTERN...|PID...]      Show runtime status of one or more units\n"
                   "  enable [UNIT...|PATH...]        Enable one or more unit files\n"
                   "  disable UNIT...                 Disable one or more unit files\n"
                   "  is-active PATTERN...            Check whether units are active\n"
                   "  is-enabled UNIT...              Check whether unit files are enabled\n\n"
                   "See the systemctl(1) man page for details.\n")

    def match(self, pool, args):
        if not args:
            return pool
        out = []
        for u in pool:
            for g in args:
                gg = g if any(c in g for c in "*?[") or "." in g else g + ".service"
                if fnmatch.fnmatch(u["name"], gg):
                    out.append(u)
                    break
        return out

    def v_list_units(self, args):
        res = self.units()
        if self.o["types"]:
            res = [u for u in res if u["kind"] in self.o["types"]]
        res = sorted(self.match(res, args), key=lambda u: u["name"])
        st = self.o["states"] or (["failed"] if self.o["failed"] else [])
        if st:
            res = [u for u in res if u["active"] in st or u["sub"] in st or u["load"] in st]
        elif not self.o["all"]:
            res = [u for u in res if u["active"] != "inactive"]
        rows = [[("● " if u["active"] == "failed" else "") + u["name"], u["load"], u["active"], u["sub"], u["desc"]] for u in res]
        hdr = ["UNIT", "LOAD", "ACTIVE", "SUB", "DESCRIPTION"]
        allrows = ([hdr] if self.o["legend"] else []) + rows
        if allrows:
            w = [max(len(r[i]) for r in allrows) for i in range(4)]
            for r in allrows:
                self.write("  " + " ".join(r[i].ljust(w[i]) for i in range(4)) + " " + r[4] + "\n")
        if self.o["legend"]:
            if not st:
                self.write("\nLOAD   = Reflects whether the unit definition was properly loaded.\n"
                           "ACTIVE = The high-level unit activation state, i.e. generalization of SUB.\n"
                           "SUB    = The low-level unit activation state, values depend on unit type.\n")
            self.write(f"\n{len(res)} loaded units listed.")
            if not self.o["all"] and not st:
                self.write(" Pass --all to see loaded but inactive units, too.\n"
                           "To show all installed unit files use 'systemctl list-unit-files'.\n")
            else:
                self.write("\n")

    def v_list_unit_files(self, args):
        seen = {}
        for u in self.units():
            if u["kind"] == "scope" or u["enabled"] == "transient" or "@" in u["name"]:
                continue
            seen[u["name"]] = (u["enabled"], u["preset"])
        for ln in EXTRA_UNIT_FILES:
            n, st, pr = ln.split("|")
            seen.setdefault(n, (st, pr))
        names = sorted(seen)
        if self.o["types"]:
            names = [n for n in names if n.rsplit(".", 1)[1] in self.o["types"]]
        if self.o["states"]:
            names = [n for n in names if seen[n][0] in self.o["states"]]
        if args:
            names = [n for n in names if any(fnmatch.fnmatch(n, g) or n == g for g in args)]
        rows = ([["UNIT FILE", "STATE", "PRESET"]] if self.o["legend"] else []) + [[n, seen[n][0], seen[n][1]] for n in names]
        for ln in pad_table(rows, "lll") if rows else []:
            self.write(ln + "\n")
        if self.o["legend"]:
            self.write(f"\n{_pl(len(names), 'unit file')} listed.\n")

    def v_list_timers(self, args):
        now = time.time()
        tms = [u for u in self.units() if u["kind"] == "timer"]
        pats = [a if "." in a or any(c in a for c in "*?[") else a + ".timer" for a in args if not a.startswith("-")]
        if pats:
            tms = [u for u in tms if any(fnmatch.fnmatchcase(u["name"], x) for x in pats)]
        items = []
        for t in tms:
            items.append((self.next_run(t) or 0, t, self.last_trigger(t)))
        rows = [["NEXT", "LEFT", "LAST", "PASSED", "UNIT", "ACTIVATES"]]
        for nx, t, lt in sorted(items, key=lambda x: x[0]):
            rows.append([gm(nx, WK) + " UTC", rel_time(nx - now) + " left", (gm(lt, WK) + " UTC") if lt else "n/a",
                         (rel_time(now - lt) + " ago") if lt else "n/a", t["name"], t["svc"]])
        for ln in pad_table(rows, "llllll"):
            self.write(ln + "\n")
        self.write(f"\n{len(tms)} timers listed.\nPass --all to see loaded but inactive timers, too.\n")

    def v_list_sockets(self, args):
        m = {"dbus.socket": ("/run/dbus/system_bus_socket", "dbus.service"),
             "systemd-journald.socket": ("/run/systemd/journal/stdout", "systemd-journald.service"),
             "systemd-journald-dev-log.socket": ("/run/systemd/journal/dev-log", "systemd-journald.service"),
             "systemd-udevd-control.socket": ("/run/udev/control", "systemd-udevd.service"),
             "systemd-initctl.socket": ("/run/initctl", "systemd-initctl.service")}
        rows = [["LISTEN", "UNIT", "ACTIVATES"]]
        for u in self.units():
            if u["name"] in m:
                rows.append([m[u["name"]][0], u["name"], m[u["name"]][1]])
        for ln in pad_table(rows, "lll"):
            self.write(ln + "\n")
        self.write(f"\n{len(rows) - 1} sockets listed.\nPass --all to see loaded but inactive sockets, too.\n")

    def v_list_jobs(self, args):
        self.write("No jobs running.\n")

    def v_list_dependencies(self, args):
        self.write((args[0] if args else "default.target") + "\n")
        kids = ["cron.service", "dbus.service", "qemu-guest-agent.service", "rsync.service", "ssh.service",
                "systemd-logind.service", "systemd-networkd.service", "unattended-upgrades.service", "basic.target",
                "getty.target", "remote-fs.target", "timers.target"]
        for i, k in enumerate(kids):
            br = ("└─" if i == len(kids) - 1 else "├─") if UNICODE else ("`-" if i == len(kids) - 1 else "|-")
            self.write(f"{br}{self.bullet('active')} {k}\n")

    def v_is_system_running(self, args):
        self.write("running\n")

    def v_get_default(self, args):
        self.write("multi-user.target\n")

    def v_show_environment(self, args):
        self.write("LANG=C.UTF-8\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n")

    def v_is_active(self, args):
        if not args:
            self.errorWrite("Too few arguments.\n")
            self.exit_code = 1
            return
        bad = False
        for n in args:
            u = self.find(n)
            st = u["active"] if u else "inactive"
            bad = bad or st != "active"
            if not self.o["quiet"]:
                self.write(st + "\n")
        self.exit_code = 3 if bad else 0

    def v_is_failed(self, args):
        res = 1
        for n in args:
            u = self.find(n)
            st = u["active"] if u else "inactive"
            if st == "failed":
                res = 0
            if not self.o["quiet"]:
                self.write(st + "\n")
        self.exit_code = res

    def v_is_enabled(self, args):
        if not args:
            self.errorWrite("Too few arguments.\n")
            self.exit_code = 1
            return
        res = 0
        for n in args:
            u = self.find(n)
            st = u["enabled"] if u else None
            if st is None:
                x = self.extra_file(n)
                st = x[1] if x else None
            if st is None:
                self.errorWrite(f"Failed to get unit file state for {self.norm(n)}: No such file or directory\n")
                res = 1
                continue
            if st not in GOOD_ENABLED:
                res = 1
            if not self.o["quiet"]:
                self.write(st + "\n")
        self.exit_code = res

    def v_cat(self, args):
        first = True
        for n in args:
            u = self.find(n)
            if not u:
                self.errorWrite(f"No files found for {self.norm(n)}.\n")
                self.exit_code = 1
                continue
            if not first:
                self.write("\n")
            first = False
            self.write(f"# {u.get('path') or _SYS + u['name']}\n")
            try:  # the packaged unit file in the fake fs wins (e.g. Debian's real rsync.service)
                real = self.fs.file_contents(u.get("path") or _SYS + u["name"])
                if real:
                    self.write(real.decode("utf-8", "replace"))
                    continue
            except Exception:
                pass
            if u.get("unit_text"):
                self.write(u["unit_text"])
                continue
            self.write("[Unit]\nDescription=" + u["desc"] + "\n")
            for d in u.get("docs", []):
                self.write("Documentation=" + d + "\n")
            if u["kind"] == "service":
                self.write("\n[Service]\n")
                if u.get("oneshot"):
                    self.write("Type=oneshot\n")
                self.write("ExecStart=" + (u.get("exec_start") or u.get("cmd") or "/bin/true") + "\n")
                if u["enabled"] == "enabled":
                    self.write("\n[Install]\nWantedBy=multi-user.target\n")

    def v_show(self, args):
        props = self.o["props"]
        for n in args:
            u = self.find(n)
            if not u:
                continue
            P = [("Type", "oneshot" if u.get("oneshot") else "simple"), ("Id", u["name"]), ("Names", u["name"]),
                 ("Description", u["desc"]), ("LoadState", u["load"]), ("ActiveState", u["active"]),
                 ("SubState", u["sub"]), ("FragmentPath", u.get("path") or _SYS + u["name"]),
                 ("UnitFileState", u["enabled"]), ("UnitFilePreset", u["preset"] if u["preset"] != "-" else "enabled"),
                 ("MainPID", str(u.get("pid") or 0)), ("ExecMainPID", str(u.get("pid") or 0)),
                 ("ActiveEnterTimestamp", gm(self.unit_since(u), WK) + " UTC" if u["active"] == "active" else ""),
                 ("Restart", "on-failure" if u["name"] in ("ssh.service", "rsync.service") else "no"),
                 ("Result", "success"), ("NRestarts", "0"), ("CanStart", "yes"), ("CanStop", "yes"), ("CanReload", "no")]
            for k, v in P:
                if props and k not in props:
                    continue
                self.write((v if self.o["value"] else f"{k}={v}") + "\n")
            if len(args) > 1:
                self.write("\n")

    # ---- status ----------------------------------------------------------------------------------
    def v_status(self, args):
        if not args:
            return self.system_status()
        res = 0
        first = True
        for n in args:
            if n.isdigit():
                continue
            u = self.find(n)
            if not u:
                self.errorWrite(f"Unit {self.norm(n)} could not be found.\n")
                res = 4
                continue
            if not first:
                self.write("\n")
            first = False
            self.unit_status(u)
            if u["active"] != "active":
                res = max(res, 3)
        self.exit_code = res

    def unit_status(self, u):
        now = time.time()
        L = []

        def w(label, val):
            L.append(label.rjust(12) + " " + val)

        L.append(f"{self.bullet(u['active'])} {u['name']} - {u['desc']}")
        path = u.get("path") or _SYS + u["name"]
        st, pr = u["enabled"], u["preset"]
        if st == "masked":
            loaded = f"masked ({path}; masked)"
        elif pr != "-" and st not in ("static", "generated", "transient"):
            loaded = f"loaded ({path}; {st}; preset: {pr})"
        else:
            loaded = f"loaded ({path}; {st})"
        w("Loaded:", loaded)
        since = self.unit_since(u)
        ran = self.last_run(u) if u.get("ran_by") else None
        if u["active"] == "active":
            w("Active:", f"active ({u['sub']}) since {gm(since, WK)} UTC; {rel_time(now - since)} ago")
        elif ran:
            w("Active:", f"inactive (dead) since {gm(ran, WK)} UTC; {rel_time(now - ran)} ago")
        elif u.get("stopped"):
            w("Active:", f"inactive (dead) since {gm(u['stopped'], WK)} UTC; {rel_time(now - u['stopped'])} ago")
        else:
            w("Active:", f"{u['active']} ({u['sub']})")
        if u["kind"] == "timer":
            nx = self.next_run(u)
            if nx:
                w("Trigger:", f"{gm(nx, WK)} UTC; {rel_time(nx - now)} left")
            w("Triggers:", f"{self.bullet('inactive')} {u['svc']}")
        if u.get("ran_by"):
            w("TriggeredBy:", f"{self.bullet('active')} {u['ran_by']}")
        for i, d in enumerate(u.get("docs") or []):
            if i == 0:
                w("Docs:", d)
            else:
                L.append(" " * 13 + d)
        pid = u.get("pid")
        h = int(_md5(u["name"])[:6], 16)
        if u["kind"] == "service":
            if u.get("exec_pre"):
                w("Process:", f"{u.get('exec_pre_pid', 300)} ExecStartPre={u['exec_pre']} (code=exited, status=0/SUCCESS)")
            if pid and u["active"] == "active":
                w("Main PID:", f"{pid} ({u.get('comm') or u['name']})")
                w("Tasks:", f"{1 + h % 2} (limit: {TASKS_LIMIT})")
                w("Memory:", u.get("mem", "1.0M"))
                w("CPU:", u.get("cpu", "10ms"))
                nm = u["name"]
                sl = "system-getty.slice" if nm.startswith("getty@") else \
                    "system-serial\\x2dgetty.slice" if nm.startswith("serial-getty@") else "system.slice"
                w("CGroup:", f"/{sl}/{nm}")
                cm = u.get("cmd") or ""
                cm = f'"{cm}"' if cm.startswith("sshd:") else cm
                L.append(" " * 13 + ("└─" if UNICODE else "`-") + f"{pid} {cm}")
            elif u.get("oneshot"):
                if u["active"] == "active":
                    ex = u.get("exec_start") or "/lib/systemd/" + u["name"].rsplit(".", 1)[0]
                    w("Process:", f"{200 + h % 120} ExecStart={ex} (code=exited, status=0/SUCCESS)")
                    w("Main PID:", f"{200 + h % 120} (code=exited, status=0/SUCCESS)")
                    w("CPU:", f"{5 + h % 40}ms")
                elif ran:
                    rec = self.last_rec(u)
                    p = rec[2].pid if rec else 400000 + h % 600000
                    w("Process:", f"{p} ExecStart={u.get('exec_start') or '/bin/true'} (code=exited, status=0/SUCCESS)")
                    w("Main PID:", f"{p} (code=exited, status=0/SUCCESS)")
                    w("CPU:", _cpu_str(rec[4]) if rec else u.get("cpu_ran", "20ms"))
        elif u["kind"] == "mount":
            w("Where:", "/" if u["name"] == "-.mount" else "/" + u["name"][:-6].replace("-", "/"))
            w("What:", u.get("what", "tmpfs"))
        elif u["kind"] == "socket":
            w("Triggers:", f"{self.bullet('active')} {u['name'][:-7]}.service")
        self.write("\n".join(L) + "\n")
        if u["kind"] in ("service", "timer", "socket", "mount"):
            if not self.can_read_journal:
                self.write("\nWarning: some journal files were not opened due to insufficient permissions.\n")
            else:
                ev = [e for e in self.journal() if e[J_UNIT] == u["name"]][-self.o["lines"]:]
                if ev:
                    self.write("\n" + "\n".join(self.jline(e) for e in ev) + "\n")

    def system_status(self):
        now = time.time()
        us = self.units()
        loaded = len([u for u in us if u["load"] == "loaded"])
        failed = len([u for u in us if u["active"] == "failed"])
        L = [f"{self.bullet('active')} {self.host}", f"    State: {'running' if not failed else 'degraded'}",
             f"    Units: {loaded + 6} loaded (incl. loaded aliases)", "     Jobs: 0 queued",
             f"   Failed: {_pl(failed, 'unit')}",
             f"    Since: {gm(self.boot + 3, WK)} UTC; {rel_time(now - self.boot - 3)} ago",
             f"  systemd: {SYSTEMD_VERSION}", "   CGroup: /"]
        T = ("├─", "└─", "│ ", "  ") if UNICODE else ("|-", "`-", "| ", "  ")
        pre = " " * 11
        L += [f"{pre}{T[0]}init.scope", f"{pre}{T[2]}{T[1]}1 /sbin/init", f"{pre}{T[0]}system.slice"]
        svcs = [u for u in us if u["kind"] == "service" and u.get("pid") and u["active"] == "active"]
        for i, u in enumerate(svcs):
            last = i == len(svcs) - 1
            cm = u.get("cmd") or ""
            cm = f'"{cm}"' if cm.startswith("sshd:") else cm
            L.append(f"{pre}{T[2]}{T[1] if last else T[0]}{u['name']}")
            L.append(f"{pre}{T[2]}{T[3] if last else T[2]}{T[1]}{u['pid']} {cm}")
        L += [f"{pre}{T[1]}user.slice", f"{pre}{T[3]}{T[1]}user-{self.uid}.slice",
              f"{pre}{T[3]}{T[3]}{T[1]}session-{self.session_id()}.scope"]
        self.write("\n".join(L) + "\n")

    # ---- changing state ----------------------------------------------------------------------------
    def mutate(self, verb, args):
        st = self.protocol.__dict__.setdefault("_sysx", {})
        if not self.is_root:
            msg = {"daemon-reload": "Failed to reload daemon", "daemon-reexec": "Failed to reexecute manager",
                   "enable": "Failed to enable unit", "disable": "Failed to disable unit", "mask": "Failed to mask unit",
                   "unmask": "Failed to unmask unit", "set-default": "Failed to set default target",
                   "reset-failed": "Failed to reset failed state"}
            if verb in ("poweroff", "reboot", "halt"):
                what = {"poweroff": "power off", "reboot": "reboot", "halt": "halt"}[verb]
                self.errorWrite(f"Failed to {what} system via logind: Interactive authentication required.\n"
                                f"Failed to start {verb}.target: Interactive authentication required.\n"
                                f"See system logs and 'systemctl status {verb}.target' for details.\n")
            elif verb in msg:
                self.errorWrite(f"{msg[verb]}: Interactive authentication required.\n")
            else:
                n = args[0] if args else ""
                n = self.norm(n) if n else ""
                self.errorWrite(f"Failed to {verb} {n}: Interactive authentication required.\n"
                                f"See system logs and 'systemctl status {n}' for details.\n")
            self.exit_code = 1
            return
        if verb in ("poweroff", "reboot", "halt"):
            cls = self.protocol.commands.get("/sbin/" + verb) or self.protocol.commands.get(verb)
            if cls:
                self.exec_command(self.pp, cls)
            return
        if verb not in ("start", "stop", "restart", "reload", "try-restart", "reload-or-restart", "enable", "disable",
                        "mask", "unmask"):
            return
        for n in args:
            nm = self.norm(n)
            u = self.find(n)
            if verb in ("start", "stop", "restart", "reload", "try-restart", "reload-or-restart"):
                v = "restart" if verb in ("try-restart", "reload-or-restart") else verb
                if not u:
                    if verb == "try-restart":
                        continue
                    if verb == "stop":
                        self.errorWrite(f"Failed to stop {nm}: Unit {nm} not loaded.\n")
                    else:
                        self.errorWrite(f"Failed to {v} {nm}: Unit {nm} not found.\n")
                    self.exit_code = 5
                    continue
                if u["enabled"] == "masked":
                    self.errorWrite(f"Failed to {v} {nm}: Unit {nm} is masked.\n")
                    self.exit_code = 1
                    continue
                if verb == "stop":
                    st.setdefault(u["name"], {}).update(active="inactive", sub="dead", stopped=time.time())
                elif u["kind"] == "service" and not u.get("oneshot") and verb != "reload":
                    st.setdefault(u["name"], {}).update(active="active", sub="running", since=time.time())
                continue
            x = u["enabled"] if u else (self.extra_file(n)[1] if self.extra_file(n) else None)
            if x is None:
                self.errorWrite(f"Failed to {verb} unit: Unit file {nm} does not exist.\n")
                self.exit_code = 1
                continue
            path = (u.get("path") if u else None) or _SYS + nm
            if verb == "enable" and x == "disabled":
                self.write(f"Created symlink /etc/systemd/system/multi-user.target.wants/{nm} → {path}.\n")
                st.setdefault(nm, {}).update(enabled="enabled")
            elif verb == "disable" and x == "enabled":
                self.write(f'Removed "/etc/systemd/system/multi-user.target.wants/{nm}".\n')
                st.setdefault(nm, {}).update(enabled="disabled")
            elif verb == "mask":
                self.write(f"Created symlink /etc/systemd/system/{nm} → /dev/null.\n")
                st.setdefault(nm, {}).update(enabled="masked")
            elif verb == "unmask" and x == "masked":
                self.write(f'Removed "/etc/systemd/system/{nm}".\n')
                st.setdefault(nm, {}).update(enabled="disabled")


class Command_hostnamectl(SystemUnits):
    cmd_name = "hostnamectl"

    def run(self):
        a = [x for x in self.args if not x.startswith("--no-")]
        if "--version" in a:
            return Command_systemctl.version(self)
        verbs = [x for x in a if not x.startswith("-")]
        verb = verbs[0] if verbs else "status"
        if verb == "hostname":
            self.write(self.host + "\n")
            return
        if verb.startswith("set-"):
            if not self.is_root:
                what = {"set-hostname": "Could not set hostname", "set-icon-name": "Could not set icon name",
                        "set-chassis": "Could not set chassis", "set-deployment": "Could not set deployment",
                        "set-location": "Could not set location"}.get(verb, "Failed")
                self.errorWrite(f"{what}: Interactive authentication required.\n")
                self.exit_code = 1
            return
        if verb != "status":
            self.errorWrite(f"Unknown command verb {verb}.\n")
            self.exit_code = 1
            return
        if "--static" in a or "--transient" in a:
            self.write(self.host + "\n")
            return
        if "--pretty" in a:
            self.write("\n")
            return
        krel, _ = self.kernel()
        rows = [("Static hostname", self.host), ("Icon name", "computer-vm"), ("Chassis", "vm 🖴" if UNICODE else "vm"),
                ("Machine ID", self.machine_id()), ("Boot ID", self.boot_id()), ("Virtualization", "kvm"),
                ("Operating System", "Debian GNU/Linux 12 (bookworm)"), ("Kernel", f"Linux {krel}"),
                ("Architecture", "x86-64"), ("Hardware Vendor", "QEMU"),
                ("Hardware Model", "Standard PC _Q35 + ICH9, 2009_"), ("Firmware Version", "1.16.2-debian-1.16.2-1")]
        for k, v in rows:
            self.write(f"{k.rjust(16)}: {v}\n")


class Command_timedatectl(SystemUnits):
    cmd_name = "timedatectl"

    def run(self):
        a = [x for x in self.args if not x.startswith("--no-")]
        verbs = [x for x in a if not x.startswith("-")]
        verb = verbs[0] if verbs else "status"
        now = time.time()
        tz = self.text("/etc/timezone").strip() or "Etc/UTC"
        if verb in ("set-time", "set-timezone", "set-ntp", "set-local-rtc"):
            if not self.is_root:
                what = {"set-time": "Failed to set time", "set-timezone": "Failed to set time zone",
                        "set-ntp": "Failed to set ntp", "set-local-rtc": "Failed to set local RTC"}[verb]
                self.errorWrite(f"{what}: Interactive authentication required.\n")
                self.exit_code = 1
            return
        if verb == "list-timezones":
            for z in ("Africa/Abidjan", "America/New_York", "Asia/Tokyo", "Europe/Amsterdam", "Europe/London", "UTC"):
                self.write(z + "\n")
            return
        if verb == "show":
            self.write(f"Timezone={tz}\nLocalRTC=no\nCanNTP=yes\nNTP=yes\nNTPSynchronized=yes\n"
                       f"TimeUSec={gm(now, WK)} UTC\nRTCTimeUSec={gm(now, WK)} UTC\n")
            return
        if verb == "timesync-status":
            self.write("       Server: 169.254.169.254 (169.254.169.254)\nPoll interval: 8min 32s (min: 32s; max 34min 8s)\n"
                       "         Leap: normal\n      Version: 4\n      Stratum: 2\n    Reference: A9FEA9FE\n"
                       "    Precision: 1us (-24)\n")
            return
        rows = [("Local time", gm(now, WK) + " UTC"), ("Universal time", gm(now, WK) + " UTC"),
                ("RTC time", gm(now, WK)), ("Time zone", f"{tz} (UTC, +0000)"),
                ("System clock synchronized", "yes"), ("NTP service", "active"), ("RTC in local TZ", "no")]
        for k, v in rows:
            self.write(f"{k.rjust(26)}: {v}\n")


class Command_journalctl(SystemUnits):
    cmd_name = "journalctl"
    PRIOS = {"emerg": 0, "alert": 1, "crit": 2, "err": 3, "warning": 4, "notice": 5, "info": 6, "debug": 7}
    COMM = {"CRON": "cron", "systemd-journald": "systemd-journal", "systemd-timesyncd": "systemd-timesyn"}
    EXE = {"sshd": "/usr/sbin/sshd", "CRON": "/usr/sbin/cron", "cron": "/usr/sbin/cron", "sudo": "/usr/bin/sudo",
           "systemd-logind": "/usr/lib/systemd/systemd-logind", "systemd": "/usr/lib/systemd/systemd",
           "(sd-pam)": "/usr/lib/systemd/systemd", "systemd-journald": "/usr/lib/systemd/systemd-journald",
           "systemd-timesyncd": "/usr/lib/systemd/systemd-timesyncd"}
    UNITS_S = ("s", "sec", "second", "seconds", "m", "min", "minute", "minutes", "h", "hr", "hour", "hours", "d", "day",
               "days", "w", "week", "weeks", "M", "month", "months", "y", "year", "years", "ms", "msec", "us", "usec")

    # ---- time parsing (systemd.time(7)) -------------------------------------------------------------
    def _span(self, s: str):
        tot, pos = 0.0, 0
        s = s.strip()
        if not s:
            return None
        for m in re.finditer(r"\s*(\d+(?:\.\d+)?)\s*([A-Za-z]*)", s):
            if m.start() != pos:
                return None
            pos = m.end()
            n, u = float(m.group(1)), m.group(2) or "s"
            if u in ("ms", "msec"):
                mul = 0.001
            elif u in ("us", "usec"):
                mul = 1e-6
            elif u == "M" or u.startswith("month"):
                mul = 2629800
            elif u.lower() in ("s", "sec", "second", "seconds"):
                mul = 1
            elif u.lower() in ("m", "min", "minute", "minutes"):
                mul = 60
            elif u.lower() in ("h", "hr", "hour", "hours"):
                mul = 3600
            elif u.lower() in ("d", "day", "days"):
                mul = 86400
            elif u.lower() in ("w", "week", "weeks"):
                mul = 604800
            elif u.lower() in ("y", "year", "years"):
                mul = 31557600
            else:
                return None
            tot += n * mul
        return tot if pos == len(s) else None

    def tparse(self, v: str):
        now = time.time()
        s = v.strip()
        today = now - now % 86400
        low = s.lower()
        if low == "now":
            return now
        if low == "today":
            return today
        if low == "yesterday":
            return today - 86400
        if low == "tomorrow":
            return today + 86400
        if s.startswith("@"):
            try:
                return float(s[1:])
            except ValueError:
                return None
        if s[:1] in "+-":
            sp = self._span(s[1:])
            return None if sp is None else (now + sp if s[0] == "+" else now - sp)
        m = re.match(r"^(.*\S)\s+(ago|left)$", s)
        if m:
            sp = self._span(m.group(1))
            return None if sp is None else (now - sp if m.group(2) == "ago" else now + sp)
        s2 = re.sub(r"^(Mon|Tue|Wed|Thu|Fri|Sat|Sun)[a-z]*\s+", "", s, flags=re.I)
        s2 = re.sub(r"\s+(UTC|GMT|Z)$", "", s2)
        m = re.match(r"^(\d{4})-(\d{1,2})-(\d{1,2})(?:[ T](\d{1,2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?)?$", s2)
        if m:
            y, mo, d, hh, mi, ss = (int(x) if x else 0 for x in m.groups())
            try:
                return float(calendar.timegm((y, mo, d, hh, mi, ss, 0, 0, 0))) if 1 <= mo <= 12 and 1 <= d <= 31 and hh < 24 and mi < 60 and ss < 61 else None
            except Exception:
                return None
        m = re.match(r"^(\d{1,2}):(\d{2})(?::(\d{2}))?$", s2)
        if m:
            hh, mi, ss = int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)
            if hh < 24 and mi < 60 and ss < 61:
                return today + hh * 3600 + mi * 60 + ss
        return None

    # ---- fields ---------------------------------------------------------------------------------------
    def field(self, e, name, boots_, host):
        ident, pid, unit = e[J_ID], e[J_PID], e[J_UNIT]
        if name == "MESSAGE":
            return e[J_MSG]
        if name == "SYSLOG_IDENTIFIER":
            return ident
        if name == "_COMM":
            return None if e[J_KERN] else self.COMM.get(ident, ident)
        if name == "_EXE":
            return None if e[J_KERN] else self.EXE.get(ident)
        if name == "_PID":
            return None if e[J_KERN] else str(pid)
        if name == "PRIORITY":
            return str(e[J_PRIO])
        if name == "_SYSTEMD_UNIT":
            return None if e[J_KERN] else ("init.scope" if pid == 1 else unit)
        if name == "UNIT":
            return unit if pid == 1 else None
        if name == "_TRANSPORT":
            return "kernel" if e[J_KERN] else ("syslog" if ident in ("sshd", "CRON", "sudo", "cron", "(sd-pam)") else "journal")
        if name == "_HOSTNAME":
            return host
        if name == "_BOOT_ID":
            return self.bid(boots_[self.bidx(e[J_T], boots_)][0])
        if name == "_UID":
            if e[J_KERN]:
                return None
            if unit and unit.startswith("user@") and pid != 1:
                return unit[5:].split(".")[0]
            return "0"
        if name == "_SYSTEMD_USER_UNIT":
            return "init.scope" if unit and unit.startswith("user@") and pid != 1 else None
        return None

    def bid(self, bs) -> str:
        return _uuid.UUID(hex=_md5(f"boot-id:{self.host}:{int(bs)}"), version=4).hex

    @staticmethod
    def bidx(t, boots_):
        i = 0
        for k, (bs, _be) in enumerate(boots_):
            if t >= bs - 0.5:
                i = k
        return i

    # ---- output ----------------------------------------------------------------------------------------
    def fmt(self, e, outfmt, nohost, boots_):
        t = e[J_T]
        who = e[J_ID] if (e[J_KERN] or not e[J_PID]) else f"{e[J_ID]}[{e[J_PID]}]"
        h = "" if nohost else self.host + " "
        if outfmt in ("short", "short-full", "short-iso", "short-iso-precise", "short-precise", "short-unix",
                      "short-monotonic", "with-unit"):
            if outfmt == "short-full":
                ts = gm(t, "%a %Y-%m-%d %H:%M:%S UTC")
            elif outfmt == "short-iso":
                ts = gm(t, "%Y-%m-%dT%H:%M:%S+00:00")
            elif outfmt == "short-iso-precise":
                ts = gm(t, "%Y-%m-%dT%H:%M:%S") + f".{int((t % 1) * 1e6):06d}+00:00"
            elif outfmt == "short-precise":
                ts = gm(t, "%b %d %H:%M:%S") + f".{int((t % 1) * 1e6):06d}"
            elif outfmt == "short-unix":
                ts = f"{t:.6f}"
            elif outfmt == "short-monotonic":
                ts = f"[{t - boots_[self.bidx(t, boots_)][0]:12.6f}]"
            else:
                ts = gm(t, "%b %d %H:%M:%S")
            return f"{ts} {h}{who}: {e[J_MSG]}"
        if outfmt == "cat":
            return e[J_MSG]
        names = ["_BOOT_ID", "PRIORITY", "SYSLOG_IDENTIFIER", "_TRANSPORT", "_PID", "_UID", "_COMM", "_EXE",
                 "_SYSTEMD_UNIT", "UNIT", "_HOSTNAME", "MESSAGE"]
        d = {"__REALTIME_TIMESTAMP": str(int(t * 1e6)),
             "__MONOTONIC_TIMESTAMP": str(int((t - boots_[self.bidx(t, boots_)][0]) * 1e6))}
        for n in names:
            v = self.field(e, n, boots_, self.host)
            if v is not None:
                d[n] = v
        if outfmt == "verbose":
            out = [gm(t, "%a %Y-%m-%d %H:%M:%S") + f".{int((t % 1) * 1e6):06d} UTC [s={_md5('c' + str(t))[:32]};"
                   f"i={int(t) % 0xfffff:x};b={d['_BOOT_ID']};m={int(d['__MONOTONIC_TIMESTAMP']):x};"
                   f"t={int(t * 1e6):x};x={_md5('x' + str(t))[:16]}]"]
            out += [f"    {k}={v}" for k, v in d.items() if not k.startswith("__")]
            return "\n".join(out)
        import json as _json
        if outfmt == "json-pretty":
            return _json.dumps(d, indent=8).replace("\n}", "\n}")
        return _json.dumps(d, separators=(",", ":"))

    # ---- main --------------------------------------------------------------------------------------------
    def run(self):
        args, raw = [], list(self.args)
        i = 0
        while i < len(raw):
            a = raw[i]
            nxt = raw[i + 1] if i + 1 < len(raw) else None
            if a in ("-b", "--boot"):
                if nxt is not None and re.match(r"^(-?\d+|[0-9a-fA-F]{32}([+-]\d+)?|all)$", nxt):
                    args.append("--boot=" + nxt)
                    i += 2
                    continue
                args.append("--boot=0")
            elif a in ("-n", "--lines"):
                if nxt is not None and re.match(r"^(\+?\d+|all)$", nxt):
                    args += ["--lines=" + nxt]
                    i += 2
                    continue
                args.append("--lines=10")
            elif re.match(r"^-[a-zA-Z]*b$", a) and len(a) > 2 and a[1] != "-":
                args.append(a[:-1])
                if nxt is not None and re.match(r"^(-?\d+|[0-9a-fA-F]{32}|all)$", nxt):
                    args.append("--boot=" + nxt)
                    i += 2
                    continue
                args.append("--boot=0")
            else:
                args.append(a)
            i += 1
        o = self.parse("u:n:rfkqp:o:t:T:g:xeS:U:almNF:D:M:", [
            "unit=", "user-unit=", "lines=", "reverse", "follow", "dmesg", "quiet", "priority=", "output=",
            "identifier=", "exclude-identifier=", "grep=", "no-pager", "since=", "until=", "disk-usage", "list-boots",
            "utc", "no-hostname", "system", "user", "full", "catalog", "pager-end", "version", "verify", "vacuum-size=",
            "vacuum-time=", "vacuum-files=", "flush", "rotate", "all", "merge", "no-tail", "boot=", "output-fields=",
            "case-sensitive=", "fields", "field=", "directory=", "machine=", "header", "sync", "relinquish-var",
            "smart-relinquish-var", "show-cursor", "cursor=", "after-cursor=", "facility=", "list-catalog",
            "update-catalog", "help"], args=args)
        if o is None:
            return
        opts, rest = o
        units, uunits, n, rev, kern, quiet, idents, xidents = [], [], None, False, False, False, [], []
        grep, outfmt, follow, since, until, boot, prio = None, "short", False, None, None, None, None
        nohost, user_j, pager_end, case = False, False, False, None
        for k, v in opts:
            if k in ("-u", "--unit"):
                units.append(v)
            elif k == "--user-unit":
                uunits.append(v)
            elif k in ("-n", "--lines"):
                n = -1 if v == "all" else (int(v.lstrip("+")) if v.lstrip("+").isdigit() else None)
                if n is None:
                    self.errorWrite(f'Failed to parse lines \'{v}\'\n')
                    self.exit_code = 1
                    return
            elif k in ("-r", "--reverse"):
                rev = True
            elif k in ("-k", "--dmesg"):
                kern = True
            elif k in ("-q", "--quiet"):
                quiet = True
            elif k in ("-t", "--identifier"):
                idents.append(v)
            elif k in ("-T", "--exclude-identifier"):
                xidents.append(v)
            elif k in ("-g", "--grep"):
                grep = v
            elif k == "--case-sensitive":
                case = v not in ("no", "false", "0")
            elif k in ("-o", "--output"):
                if v not in ("short", "short-full", "short-iso", "short-iso-precise", "short-precise", "short-unix",
                             "short-monotonic", "cat", "json", "json-pretty", "json-sse", "json-seq", "verbose", "export",
                             "with-unit"):
                    self.errorWrite(f'Failed to parse output format "{v}".\n')
                    self.exit_code = 1
                    return
                outfmt = {"json-sse": "json", "json-seq": "json", "export": "verbose"}.get(v, v)
            elif k in ("-f", "--follow"):
                follow = True
            elif k in ("-S", "--since", "-U", "--until"):
                t = self.tparse(v)
                if t is None:
                    self.errorWrite(f"Failed to parse timestamp: {v}\n")
                    self.exit_code = 1
                    return
                if k in ("-S", "--since"):
                    since = t
                else:
                    until = t
            elif k == "--boot":
                boot = v
            elif k in ("-p", "--priority"):
                lo_hi = v.split("..")
                try:
                    vals = [int(x) if x.isdigit() else self.PRIOS[x] for x in lo_hi]
                except KeyError:
                    self.errorWrite(f"Unknown log level {v}\n")
                    self.exit_code = 1
                    return
                prio = (min(vals), max(vals)) if len(vals) == 2 else (0, vals[0])
            elif k == "--no-hostname":
                nohost = True
            elif k == "--user":
                user_j = True
            elif k in ("-e", "--pager-end"):
                pager_end = True
            elif k == "--help":
                self.write(f"journalctl [OPTIONS...] [MATCHES...]\n\nQuery the journal.\n")
                return
            elif k == "--version":
                return Command_systemctl.version(self)
            elif k == "--disk-usage":
                tot = 0
                d = f"/var/log/journal/{self.machine_id()}"
                try:
                    for nd in self.fs.get_path(d):
                        tot += int(nd[F.A_SIZE] or 0)
                except Exception:
                    tot = 0
                if not self.can_read_journal:
                    tot = sum(int(nd[F.A_SIZE] or 0) for nd in (self.fs.get_path(d) if self.fs.exists(d) else [])
                              if nd[F.A_NAME].startswith(f"user-{self.uid}"))
                self.write(f"Archived and active journals take up {(tot or 33554432) / 1048576:.1f}M in the file system.\n")
                return
            elif k == "--list-boots":
                if not self.can_read_journal:
                    self.errorWrite("No journal files were opened due to insufficient permissions.\n")
                    self.exit_code = 1
                    return
                v = visit(self.protocol)
                ev = v.events()
                bl = v.H.boots
                rows = ["IDX BOOT ID                          FIRST ENTRY                 LAST ENTRY                 "]
                for bi, (bs, be) in enumerate(bl):
                    last = be if be is not None else (ev[-1][J_T] if ev else time.time())
                    if be is not None:
                        last = max([e[J_T] for e in ev[_bisect.bisect_left(v.times, be - 30):_bisect.bisect_right(v.times, be + 1)]] or [be])
                    rows.append(f"{bi - len(bl) + 1:3d} {self.bid(bs)} {gm(bs, WK)} UTC {gm(last, WK)} UTC")
                self.write("\n".join(rows) + "\n")
                return
            elif k in ("--vacuum-size", "--vacuum-time", "--vacuum-files", "--flush", "--rotate", "--verify", "--sync",
                       "--relinquish-var", "--smart-relinquish-var", "--update-catalog"):
                if not self.is_root:
                    if k == "--verify":
                        self.errorWrite("No journal files were opened due to insufficient permissions.\n")
                    else:
                        self.errorWrite("Failed to " + k.lstrip("-").split("-")[0] + " journal: Operation not permitted\n")
                    self.exit_code = 1
                return
        matches: dict = {}
        for a in rest:
            if a == "+":
                continue
            if "=" in a and re.match(r"^[A-Z0-9_]+=", a):
                f, _, val = a.partition("=")
                matches.setdefault(f, set()).add(val)
            elif a.startswith("/"):
                matches.setdefault("_EXE", set()).add(a if not a.startswith(("/bin/", "/sbin/")) else "/usr" + a)
            else:
                self.errorWrite(f"Failed to add match '{a}': Invalid argument\n")
                self.exit_code = 1
                return
        if since is not None and until is not None and since > until:
            self.errorWrite("--since= must be before --until=.\n")
            self.exit_code = 1
            return
        own_only = False
        if not self.can_read_journal and not user_j:
            # round 10: like systemd 252, a user outside adm/systemd-journal gets the hint and then the entries of
            # their own user journal (user-<uid>.journal exists once they have logged in), not an error
            if not quiet:
                self.errorWrite("Hint: You are currently not seeing messages from other users and the system.\n"
                                "      Users in groups 'adm', 'systemd-journal' can see all messages.\n"
                                "      Pass -q to turn off this notice.\n")
            own_only = True
        v = visit(self.protocol)
        bl = v.H.boots
        ev = v.events()
        if kern and boot is None:
            boot = "0"
        if boot is not None and boot != "all":
            idx = None
            m = re.match(r"^([0-9a-fA-F]{32})?([+-]?\d+)?$", boot)
            if m and m.group(1):
                ids = [self.bid(bs) for bs, _ in bl]
                if m.group(1).lower() in ids:
                    idx = ids.index(m.group(1).lower()) + int(m.group(2) or 0)
            elif m and m.group(2) is not None:
                off = int(m.group(2))
                idx = len(bl) - 1 + off if off <= 0 else off - 1
            if idx is None or not (0 <= idx < len(bl)):
                self.errorWrite(f"Data from the specified boot ({boot}) is not available: No such boot ID in journal\n")
                self.exit_code = 1
                return
            bs, be = bl[idx]
            lo = _bisect.bisect_left(v.times, bs - 0.5)
            hi = len(ev) if idx == len(bl) - 1 else _bisect.bisect_left(v.times, bl[idx + 1][0] - 0.5)
            ev = ev[lo:hi]
        if own_only:  # after the boot slice (that bisects v.times, which indexes the full list)
            _want = f"user@{self.uid}.service"
            ev = [e for e in ev if e[J_UNIT] == _want and e[J_PID] != 1]
        if since is not None:
            ev = ev[_bisect.bisect_left([e[J_T] for e in ev], since):]
        if until is not None:
            ev = ev[:_bisect.bisect_right([e[J_T] for e in ev], until)]
        if kern:
            ev = [e for e in ev if e[J_KERN]]
        if user_j:
            want = f"user@{self.uid}.service"
            ev = [e for e in ev if e[J_UNIT] == want and e[J_PID] != 1]
            if uunits:
                ev = []
        if units:
            pats = []
            for x in units:
                pats.append(self.norm(x) if not any(c in x for c in "*?[") else x)
            ev = [e for e in ev if e[J_UNIT] and any(fnmatch.fnmatchcase(e[J_UNIT], p) for p in pats)]
        if idents:
            ev = [e for e in ev if e[J_ID] in idents]
        if xidents:
            ev = [e for e in ev if e[J_ID] not in xidents]
        for f, vals in matches.items():
            ev = [e for e in ev if self.field(e, f, bl, self.host) in vals]
        if prio is not None:
            ev = [e for e in ev if prio[0] <= e[J_PRIO] <= prio[1]]
        if grep:
            try:
                flags = 0 if (case if case is not None else any(c.isupper() for c in grep)) else re.I
                rg = re.compile(grep, flags)
                ev = [e for e in ev if rg.search(e[J_MSG])]
            except re.error:
                self.errorWrite(f'Failed to compile pattern "{grep}"\n')
                self.exit_code = 1
                return
        if n is None and follow:
            n = 10
        if n is None and pager_end:
            n = 1000
        if n is not None and n >= 0:
            ev = ev[-n:] if n else []
        if rev:
            ev = ev[::-1]
        if not ev:
            if not quiet:
                self.write("-- No entries --\n")
            return
        out = []
        short = outfmt.startswith("short") or outfmt == "with-unit"
        cache = v.__dict__.setdefault("_short", {})  # rendered lines, reused by later journalctl runs of this session
        prev = None
        for e in ev:
            if short and not quiet:
                b = self.bidx(e[J_T], bl)
                if prev is not None and b != prev:
                    out.append(f"-- Boot {self.bid(bl[b][0])} --")
                prev = b
            if outfmt == "short" and not nohost:
                ln = cache.get(id(e))
                if ln is None:
                    ln = cache[id(e)] = self.fmt(e, outfmt, nohost, bl)
                out.append(ln)
            else:
                out.append(self.fmt(e, outfmt, nohost, bl))
        self.write("\n".join(out) + "\n")


for _c, _n in ((Command_systemctl, "systemctl"), (Command_hostnamectl, "hostnamectl"),
               (Command_timedatectl, "timedatectl"), (Command_journalctl, "journalctl")):
    commands[_n] = _c
    commands["/usr/bin/" + _n] = _c
    commands["/bin/" + _n] = _c


# =====================================================================================================
# network: ip, ss, lsof   (addresses/counters/MAC come from the same source as ifconfig.py)
# =====================================================================================================
def _reg(cls, name, dirs=("/usr/bin", "/bin")):
    commands[name] = cls
    for d in dirs:
        commands[f"{d}/{name}"] = cls


class Command_ip(Base):
    cmd_name = "ip"
    OBJS = ["address", "link", "route", "neighbour", "rule", "netns", "maddress", "monitor", "tunnel", "tcp_metrics",
            "xfrm", "mroute", "vrf", "token", "netconf", "l2tp", "fou", "ila", "ioam", "macsec", "mptcp", "mrule", "nexthop",
            "ntable", "sr", "stats", "tuntap"]
    USAGE = ("Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n"
             "       ip [ -force ] -batch filename\n"
             "where  OBJECT := { address | addrlabel | fou | help | ila | ioam | l2tp | link | macsec |\n"
             "                   maddress | monitor | mptcp | mroute | mrule | neighbor | neighbour |\n"
             "                   netconf | netns | nexthop | ntable | ntbl | route | rule | sr | tap |\n"
             "                   tcpmetrics | token | tunnel | tuntap | vrf | xfrm }\n"
             "       OPTIONS := { -V[ersion] | -s[tatistics] | -d[etails] | -r[esolve] |\n"
             "                    -h[uman-readable] | -iec | -j[son] | -p[retty] |\n"
             "                    -f[amily] { inet | inet6 | mpls | bridge | link } |\n"
             "                    -4 | -6 | -M | -B | -0 |\n"
             "                    -l[oops] { maximum-addr-flush-attempts } | -br[ief] |\n"
             "                    -o[neline] | -t[imestamp] | -ts[hort] | -b[atch] [filename] |\n"
             "                    -rc[vbuf] [size] | -n[etns] name | -N[umeric] | -a[ll] |\n"
             "                    -c[olor]}\n")

    def ifaces(self):
        rx, tx, rxp, txp, lo, lop = self.counters()
        ip = self.ipaddr()
        lease = 86400 - int(time.time() - self.boot) % 86400
        lt = f"valid_lft {lease}sec preferred_lft {lease}sec"
        gua = getattr(self.protocol, "kippoIPv6", "") or ""
        v6 = []
        if gua:
            v6.append((f"{gua}/64", "scope global dynamic mngtmpaddr noprefixroute ", "valid_lft 86212sec preferred_lft 14212sec"))
        v6.append((f"{self.ll6()}/64", "scope link ", "valid_lft forever preferred_lft forever"))
        return [
            dict(idx=1, name="lo", flags="LOOPBACK,UP,LOWER_UP", mtu=65536, qdisc="noqueue", state="UNKNOWN", qlen=1000,
                 link="loopback", mac="00:00:00:00:00:00", brd="00:00:00:00:00:00", rxb=lo, txb=lo, rxp=lop, txp=lop,
                 v4=[("127.0.0.1/8", "scope host lo", "valid_lft forever preferred_lft forever")],
                 v6=[("::1/128", "scope host noprefixroute ", "valid_lft forever preferred_lft forever")]),
            dict(idx=2, name="eth0", flags="BROADCAST,MULTICAST,UP,LOWER_UP", mtu=1500, qdisc="fq_codel", state="UP", qlen=1000,
                 link="ether", mac=self.mac(), brd="ff:ff:ff:ff:ff:ff", rxb=rx, txb=tx, rxp=rxp, txp=txp,
                 v4=[(f"{ip}/24", f"metric 1024 brd {self.bcast()} scope global dynamic eth0", lt)], v6=v6),
        ]

    def run(self):
        a = list(self.args)
        o = dict(fam=None, brief=False, one=False, stats=0, details=False)
        while a and a[0].startswith("-") and len(a[0]) > 1:
            x = a.pop(0)
            if x in ("-4", "-family=inet"):
                o["fam"] = 4
            elif x == "-6":
                o["fam"] = 6
            elif x in ("-f", "-family") and a:
                o["fam"] = {"inet": 4, "inet6": 6}.get(a.pop(0))
            elif x in ("-br", "-brief", "--brief"):
                o["brief"] = True
            elif x in ("-o", "-oneline", "--oneline"):
                o["one"] = True
            elif x in ("-s", "-stats", "-statistics"):
                o["stats"] += 1
            elif x in ("-d", "-details"):
                o["details"] = True
            elif x in ("-V", "-Version"):
                self.write("ip utility, iproute2-6.1.0, libbpf 1.1.0\n")
                return
            elif x in ("-c", "-color", "-j", "-json", "-p", "-pretty", "-r", "-resolve", "-h", "-human", "-human-readable",
                       "-iec", "-a", "-all", "-N", "-Numeric", "-t", "-timestamp", "-ts", "-tshort", "-M", "-B", "-0", "-D"):
                pass
            elif x in ("-n", "-netns", "-l", "-loops", "-rc", "-rcvbuf") and a:
                a.pop(0)
            else:
                self.errorWrite(f'Option "{x}" is unknown, try "ip -help".\n')
                self.exit_code = 255
                return
        self.o = o
        if not a:
            self.errorWrite(self.USAGE)
            self.exit_code = 255
            return
        obj = a.pop(0)
        if obj in ("help", "-h"):
            self.errorWrite(self.USAGE)
            self.exit_code = 255
            return
        full = next((x for x in self.OBJS if x.startswith(obj)), None)
        if obj in ("addr", "a", "ad", "add"):
            full = "address"
        if obj in ("l", "li"):
            full = "link"
        if obj in ("r", "ro"):
            full = "route"
        if obj in ("n", "neigh", "neighbor"):
            full = "neighbour"
        if full is None:
            self.errorWrite(f'Object "{obj}" is unknown, try "ip help".\n')
            self.exit_code = 1
            return
        fn = getattr(self, "o_" + full, None)
        if fn is None:
            if a and a[0] in ("show", "list", "lst", "ls", "s") or not a:
                return
            return self.denied()
        return fn(a)

    def denied(self):
        self.errorWrite("RTNETLINK answers: Operation not permitted\n")
        self.exit_code = 2

    def is_show(self, a) -> bool:
        return not a or a[0] in ("show", "list", "lst", "ls", "s", "sh", "l", "lis")

    def pick(self, a):
        """device filter from 'show dev X' / 'show X'; returns list of ifaces or None after error."""
        rest = a[1:] if a else []
        dev = None
        i = 0
        while i < len(rest):
            if rest[i] == "dev" and i + 1 < len(rest):
                dev = rest[i + 1]
                i += 2
            elif rest[i] in ("up", "scope", "to", "label", "type", "master", "primary", "secondary", "dynamic", "permanent"):
                i += 2 if rest[i] in ("scope", "to", "label", "type", "master") else 1
            else:
                dev = rest[i]
                i += 1
        ifs = self.ifaces()
        if dev:
            ifs = [x for x in ifs if x["name"] == dev]
            if not ifs:
                self.errorWrite(f'Device "{dev}" does not exist.\n')
                self.exit_code = 1
                return None
        return ifs

    # ---- address ---------------------------------------------------------------------------------
    def o_address(self, a):
        if not self.is_show(a):
            if a[0] in ("flush", "f") or self.is_root and a[0] not in ("add", "del", "delete", "change", "replace"):
                return
            return self.denied() if not self.is_root else None
        ifs = self.pick(a)
        if ifs is None:
            return
        o = self.o
        if o["brief"]:
            for i in ifs:
                ad = []
                if o["fam"] != 6:
                    ad += [x[0] for x in i["v4"]]
                if o["fam"] != 4:
                    ad += [x[0] for x in i["v6"]]
                self.write(f"{i['name']:<16} {i['state']:<14} {' '.join(ad)} \n".replace(" \n", " \n"))
            return
        for i in ifs:
            head = f"{i['idx']}: {i['name']}: <{i['flags']}> mtu {i['mtu']} qdisc {i['qdisc']} state {i['state']} group default qlen {i['qlen']}"
            if o["one"]:
                lines = [f"{head}\\    link/{i['link']} {i['mac']} brd {i['brd']}"]
            else:
                lines = [head, f"    link/{i['link']} {i['mac']} brd {i['brd']}"]
            for fam, key in ((4, "v4"), (6, "v6")):
                if o["fam"] not in (None, fam):
                    continue
                for cidr, extra, life in i[key]:
                    inet = "inet" if fam == 4 else "inet6"
                    if o["one"]:
                        lines.append(f"{i['idx']}: {i['name']}    {inet} {cidr} {extra}\\       {life}")
                    else:
                        lines.append(f"    {inet} {cidr} {extra}")
                        lines.append(f"       {life}")
            if o["one"] and o["fam"] is not None:
                lines = lines[1:] if len(lines) > 1 else lines
            self.write("\n".join(lines) + "\n")

    # ---- link ------------------------------------------------------------------------------------
    def o_link(self, a):
        if not self.is_show(a):
            return self.denied() if not self.is_root else None
        ifs = self.pick(a)
        if ifs is None:
            return
        o = self.o
        for i in ifs:
            if o["brief"]:
                self.write(f"{i['name']:<16} {i['state']:<14} {i['mac']} <{i['flags']}> \n")
                continue
            self.write(f"{i['idx']}: {i['name']}: <{i['flags']}> mtu {i['mtu']} qdisc {i['qdisc']} state {i['state']} mode DEFAULT group default qlen {i['qlen']}\n"
                       f"    link/{i['link']} {i['mac']} brd {i['brd']}\n")
            if o["stats"]:
                c = [9, 7, 6, 7, 7, 7, 10]  # iproute2 6.1 size_columns(): header widths grown to the numbers
                for a, b in ((i["rxb"], i["txb"]), (i["rxp"], i["txp"])):
                    k = 0 if a is i["rxb"] else 1
                    c[k] = max(c[k], len(str(a)), len(str(b)))
                hdr = "    {x}: {b:>{w0}} {p:>{w1}} {e:>{w2}} {d:>{w3}} {m:>{w4}} {c5:>{w5}} {z:>{w6}}\n"
                num = "    " + "".join(f"{{{j}:>{c[j]}}} " for j in range(6)) + "\n"
                self.write(hdr.format(x="RX", b="bytes", p="packets", e="errors", d="dropped", m="missed", c5="mcast", z="",
                                      w0=c[0] - 4, w1=c[1], w2=c[2], w3=c[3], w4=c[4], w5=c[5], w6=c[6])
                           + num.format(i["rxb"], i["rxp"], 0, 0, 0, 0)
                           + hdr.format(x="TX", b="bytes", p="packets", e="errors", d="dropped", m="carrier", c5="collsns",
                                        z="", w0=c[0] - 4, w1=c[1], w2=c[2], w3=c[3], w4=c[4], w5=c[5], w6=c[6])
                           + num.format(i["txb"], i["txp"], 0, 0, 0, 0))

    # ---- route -----------------------------------------------------------------------------------
    def routes(self, fam):
        ip, gw = self.ipaddr(), self.gateway()
        net = ip.rsplit(".", 1)[0] + ".0/24"
        if fam == 4:
            return [f"default via {gw} dev eth0 proto dhcp src {ip} metric 1024 ",
                    f"{net} dev eth0 proto kernel scope link src {ip} metric 1024 ",
                    f"{gw} dev eth0 proto dhcp scope link src {ip} metric 1024 "]
        r = ["::1 dev lo proto kernel metric 256 pref medium", "fe80::/64 dev eth0 proto kernel metric 256 pref medium"]
        gua = getattr(self.protocol, "kippoIPv6", "") or ""
        if gua:
            r.insert(1, f"{gua.rsplit(':', 1)[0]}::/64 dev eth0 proto ra metric 1024 expires 86212sec pref medium")
        return r

    def o_route(self, a):
        if a and a[0] == "get":
            tgt = a[1] if len(a) > 1 else ""
            ip, gw = self.ipaddr(), self.gateway()
            if tgt.startswith("127.") or tgt in ("localhost",):
                self.write(f"local {tgt} dev lo src 127.0.0.1 uid {self.uid} \n    cache <local> \n")
            elif tgt == ip:
                self.write(f"local {ip} dev lo src {ip} uid {self.uid} \n    cache <local> \n")
            elif tgt.rsplit(".", 1)[0] == ip.rsplit(".", 1)[0]:
                self.write(f"{tgt} dev eth0 src {ip} uid {self.uid} \n    cache \n")
            elif re.match(r"^\d+\.\d+\.\d+\.\d+$", tgt):
                self.write(f"{tgt} via {gw} dev eth0 src {ip} uid {self.uid} \n    cache \n")
            else:
                self.errorWrite(f'Error: inet address expected.\n' if False else "Error: any valid prefix is expected rather than \"%s\".\n" % tgt)
                self.exit_code = 1
            return
        if not self.is_show(a):
            return self.denied() if not self.is_root else None
        if a and "table" in a and "local" in a:
            ip = self.ipaddr()
            self.write(f"local {ip} dev eth0 proto kernel scope host src {ip} \nbroadcast {self.bcast()} dev eth0 proto kernel scope link src {ip} \n"
                       "local 127.0.0.0/8 dev lo proto kernel scope host src 127.0.0.1 \nlocal 127.0.0.1 dev lo proto kernel scope host src 127.0.0.1 \n"
                       "broadcast 127.255.255.255 dev lo proto kernel scope link src 127.0.0.1 \n")
            return
        fam = self.o["fam"] or 4
        for r in self.routes(fam):
            self.write(r + "\n")

    def o_neighbour(self, a):
        if not self.is_show(a):
            return self.denied() if not self.is_root else None
        gw = self.gateway()
        m = _md5("neigh" + gw)
        mac = "42:%s:%s:%s:%s:%s" % (m[0:2], m[2:4], m[4:6], m[6:8], m[8:10])
        if self.o["fam"] != 6:
            self.write(f"{gw} dev eth0 lladdr {mac} REACHABLE \n")
        if self.o["fam"] != 4:
            self.write(f"{self.ll6().split('::')[0]}::1 dev eth0 lladdr {mac} router STALE \n")

    def o_rule(self, a):
        if not self.is_show(a):
            return self.denied() if not self.is_root else None
        if self.o["fam"] == 6:
            self.write("0:\tfrom all lookup local\n32766:\tfrom all lookup main\n")
        else:
            self.write("0:\tfrom all lookup local\n32766:\tfrom all lookup main\n32767:\tfrom all lookup default\n")

    def o_netns(self, a):
        return

    def o_maddress(self, a):
        self.write("1:\tlo\n\tinet  224.0.0.1\n\tinet6 ff02::1\n\tinet6 ff01::1\n2:\teth0\n\tlink  01:00:5e:00:00:01\n\tlink  33:33:00:00:00:01\n"
                   "\tinet  224.0.0.1\n\tinet6 ff02::1\n\tinet6 ff01::1\n")


_reg(Command_ip, "ip", ("/usr/bin", "/bin", "/usr/sbin", "/sbin"))


class SockBase(Base):
    def fmt_addr(self, ip: str) -> str:
        return f"[{ip}]" if ":" in ip and not ip.startswith("[") else ip

    def socks(self):
        ip = self.ipaddr()
        cip, cport = self.client()
        p1, p2 = self.sshd_pids()
        rows = []
        for proto, la, port, rq, sq, comm, pid, fd in SOCKETS:
            rows.append(dict(netid=proto, state="LISTEN" if proto == "tcp" else "UNCONN", rq=rq, sq=sq,
                             la=la.replace("{ip}", ip), lp=port, pa="[::]" if la.startswith("[") else "0.0.0.0", pp="*",
                             proc=[(comm, pid, fd)], uid=0, v6=la.startswith("["), comm=comm, pid=pid, fd=fd))
        rows.append(dict(netid="tcp", state="ESTAB", rq=0, sq=0, la=ip, lp=22, pa=self.fmt_addr(cip), pp=cport,
                         proc=[("sshd", p2, 4), ("sshd", p1, 4)], uid=self.uid, v6=False, comm="sshd", pid=p2, fd=4))
        try:  # round 11 (audit-8 s.7): every other login on the box has its :22 connection too (= w / ps / journal)
            from cowrie.shell import procdyn as _pd
            for s in _pd.sessions():
                q = s["ref"]()
                if q is None or q is self.protocol or not _pd.visible(s, self.protocol):
                    continue
                lp = int(getattr(q, "login_pid", 0) or 0)
                if not lp:
                    continue
                rows.append(dict(netid="tcp", state="ESTAB", rq=0, sq=0, la=ip, lp=22,
                                 pa=self.fmt_addr(_pd.shown_ip(s, self.protocol)), pp=_pd.shown_port(s, self.protocol),
                                 proc=[("sshd", lp, 4), ("sshd", lp - 6, 4)], uid=int(s["uid"]), v6=False, comm="sshd",
                                 pid=lp, fd=4))
        except Exception:
            pass
        try:  # jobs running right now: borg pushes over ssh, offsite-sync's aws -> S3 (= ps)
            for j in running_jobs(self.protocol):
                if not j.get("sock"):
                    continue
                rip, rport, lport = j["sock"]
                if lport == 22:
                    rows.append(dict(netid="tcp", state="ESTAB", rq=0, sq=0, la=ip, lp=22, pa=rip, pp=rport,
                                     proc=[("sshd", j["pid"], 4), ("sshd", j["pid"] - 6, 4)], uid=0, v6=False,
                                     comm="sshd", pid=j["pid"], fd=4))
                else:
                    _den = j.get("start", 0) >= OFFSITE_BROKEN  # round 11: only the 403'd ListObjectsV2
                    rows.append(dict(netid="tcp", state="ESTAB", rq=0,
                                     sq=0 if _den else random.randint(30000, 980000), la=ip,
                                     lp=lport, pa=rip, pp=rport, proc=[("aws", j["pid"], 7)], uid=0, v6=False,
                                     comm="aws", pid=j["pid"], fd=7))
        except Exception:
            pass
        return rows


class Command_ss(SockBase):
    cmd_name = "ss"

    def run(self):
        o = self.parse("tuwxlanpsrHoe46hVOQSmiZ0A:f:", ["tcp", "udp", "raw", "unix", "listening", "all", "numeric", "processes",
                                                        "summary", "resolve", "no-header", "options", "extended", "ipv4", "ipv6",
                                                        "help", "version", "memory", "info", "context", "packet", "family=",
                                                        "oneline", "query=", "sctp", "dccp", "vsock", "kill"], status=1)
        if o is None:
            return
        opts, rest = o
        f = set()
        for k, v in opts:
            f.add(k.lstrip("-") if not k.startswith("--") else {"tcp": "t", "udp": "u", "raw": "w", "unix": "x",
                                                                "listening": "l", "all": "a", "numeric": "n",
                                                                "processes": "p", "summary": "s", "no-header": "H",
                                                                "ipv4": "4", "ipv6": "6", "resolve": "r"}.get(k[2:], k[2:]))
        if "V" in f or "version" in f:
            self.write("ss utility, iproute2-6.1.0\n")
            return
        if "h" in f or "help" in f:
            self.errorWrite("Usage: ss [ OPTIONS ]\n       ss [ OPTIONS ] [ FILTER ]\n   -h, --help          this message\n"
                            "   -V, --version       output version information\n   -n, --numeric       don't resolve service names\n")
            return
        if "s" in f:
            return self.summary()
        want = {k for k in ("t", "u", "x", "w") if k in f}
        allsock, listen = "a" in f, "l" in f
        no_type = not want
        if no_type:
            want = {"t", "u", "x"} if not allsock and not listen else {"t", "u", "x"}
            if not allsock and not listen:
                want = {"t", "u", "x"}
        v4, v6 = "4" in f, "6" in f
        numeric = "n" in f
        procs = "p" in f
        # sockets
        rows = []
        for s in self.socks():
            t = "t" if s["netid"] == "tcp" else "u"
            if t not in want:
                continue
            lis = s["state"] in ("LISTEN", "UNCONN")
            if not allsock and (lis != listen):
                continue
            if v4 and s["v6"] or v6 and not s["v6"]:
                continue
            rows.append(s)
        urows = []
        if "x" in want:
            for nid, st, path, ino, comm, pid, fd in UNIX_SOCKETS:
                lis = st in ("LISTEN",)
                if not allsock and (lis != listen) and not (listen and st == "UNCONN"):
                    continue
                if v4 or v6:
                    continue
                urows.append(dict(netid=nid, state=st, rq=0, sq=128 if st == "LISTEN" else 0, la=path, lp=ino, pa="*", pp=0,
                                  proc=[(comm, pid, fd)], uid=0, v6=False))
        types = set(s["netid"] for s in rows) | set(s["netid"] for s in urows)
        show_netid = len(want) > 1 or allsock and no_type or want == {"x"}
        hdr = ["State", "Recv-Q", "Send-Q"]
        table = []
        for s in rows + urows:
            la = s["la"]
            lp = str(s["lp"]) if numeric or s["netid"].startswith("u_") else SERVICES.get(s["lp"], str(s["lp"]))
            pp = str(s["pp"]) if numeric or s["pp"] == "*" or not isinstance(s["pp"], int) else str(s["pp"])
            if not numeric and isinstance(s["pp"], int) and s["pp"] in SERVICES and s["pp"] < 1024:
                pp = SERVICES[s["pp"]]
            proc = ""
            if procs:
                if self.is_root:
                    proc = "users:(" + ",".join(f'("{c}",pid={p},fd={d})' for c, p, d in s["proc"]) + ")"
                elif s["state"] == "ESTAB" and int(s.get("uid", -1)) == self.uid:  # ss -p: own processes only
                    proc = f'users:(("sshd",pid={s["proc"][0][1]},fd=4))'
            table.append((s["netid"], s["state"], str(s["rq"]), str(s["sq"]), la, lp, s["pa"], pp, proc))
        if not table and "H" in f:
            return
        wN = max([5] + [len(r[0]) for r in table])
        wS = max([5] + [len(r[1]) for r in table])
        wR = max([6] + [len(r[2]) for r in table])
        wQ = max([6] + [len(r[3]) for r in table])
        wLA = max([13] + [len(r[4]) for r in table])
        wLP = max([4] + [len(r[5]) for r in table])
        wPA = max([12] + [len(r[6]) for r in table])
        wPP = max([4] + [len(r[7]) for r in table])

        def line(n, s, rq, sq, la, lp, pa, pp, pr):
            head = (n.ljust(wN) + " " if show_netid else "")
            c = " " if n.startswith("u_") else ":"
            return (head + s.ljust(wS) + " " + rq.ljust(wR) + " " + sq.ljust(wQ) + " " + la.rjust(wLA) + c + lp.ljust(wLP)
                    + "  " + pa.rjust(wPA) + c + pp.ljust(wPP) + " " + pr).rstrip() if pr else \
                (head + s.ljust(wS) + " " + rq.ljust(wR) + " " + sq.ljust(wQ) + " " + la.rjust(wLA) + c + lp.ljust(wLP)
                 + "  " + pa.rjust(wPA) + c + pp.ljust(wPP) + " ")

        out = []
        if "H" not in f:
            out.append(line("Netid", "State", "Recv-Q", "Send-Q", "Local Address", "Port", "Peer Address", "Port", "Process"))
        for r in table:
            out.append(line(*r))
        self.write("\n".join(out) + ("\n" if out else ""))

    def summary(self):
        socks = self.socks()
        tcp = [s for s in socks if s["netid"] == "tcp"]
        udp = [s for s in socks if s["netid"] == "udp"]
        t4 = len([s for s in tcp if not s["v6"]])
        t6 = len([s for s in tcp if s["v6"]])
        estab = len([s for s in tcp if s["state"] == "ESTAB"])
        n_unix = 57 + len(UNIX_SOCKETS)
        self.write(f"Total: {120 + len(self.procs()) // 2}\nTCP:   {len(tcp)} (estab {estab}, closed 0, orphaned 0, timewait 0)\n\n"
                   "Transport Total     IP        IPv6\n"
                   f"RAW\t  1         0         1        \nUDP\t  {len(udp)}         {len(udp)}         0        \n"
                   f"TCP\t  {len(tcp)}         {t4}         {t6}        \nINET\t  {len(tcp) + len(udp) + 1}         {t4 + len(udp)}         {t6 + 1}        \n"
                   "FRAG\t  0         0         0        \n\n")


_reg(Command_ss, "ss", ("/usr/bin", "/bin", "/usr/sbin", "/sbin"))


class Command_lsof(SockBase):
    cmd_name = "lsof"

    @staticmethod
    def u8(u) -> str:
        u = str(u)
        return u if len(u) <= 8 else u[:7] + "+"

    def run(self):
        a = []
        for x in self.args:
            if x == "-i" or (a and a[-1] == "-i" and False):
                x = "-iall"
            elif a and a[-1] == "-iall" and re.match(r"^(4|6)?(tcp|udp|TCP|UDP)?(@[^:]*)?(:\w+)?$", x) and x:
                a[-1] = "-i" + x
                continue
            a.append(x)
        o = self.parse("i:p:u:c:nPtlRVhs:U", ["help", "version"], status=1, args=a)
        if o is None:
            return
        opts, rest = o
        inet = None
        pidf = None
        userf = None
        cmdf = None
        terse = False
        for k, v in opts:
            if k == "-i":
                inet = "" if v == "all" else v
            elif k == "-p":
                pidf = {int(x) for x in v.split(",") if x.isdigit()}
            elif k == "-u":
                userf = v
            elif k == "-c":
                cmdf = v
            elif k == "-t":
                terse = True
            elif k == "-V" or k == "--version":
                self.write("lsof version information:\n    revision: 4.95.0\n")
                return
        if inet is not None:
            return self.inet(inet, pidf, userf, cmdf, terse)
        # plain listing: cwd/rtd/txt of every real process (root), or only the user's own
        rows = []
        procs = self.procs()
        if self.is_root:
            for p in procs:
                comm = str(p.get("COMM") or p.get("COMMAND"))
                real = int(p.get("VSZ") or 0) > 0
                for fd, nm in (("cwd", "/"), ("rtd", "/")):
                    rows.append((comm[:9], p["PID"], self.u8(p["USER"]), fd, "DIR", "8,1", "4096", "2", nm))
                if real:
                    exe = str(p.get("COMMAND", "")).split(" ")[0]
                    exe = exe if exe.startswith("/") else "/usr/sbin/" + comm
                    rows.append((comm[:9], p["PID"], self.u8(p["USER"]), "txt", "REG", "8,1", str(100000 + int(_md5(exe)[:5], 16) % 900000),
                                 str(130000 + int(_md5(exe)[5:9], 16) % 1500000), exe))
        else:
            p1, p2 = self.sshd_pids()
            un = self.username[:8]
            for pid, comm in ((p2, "sshd"), (p2 + 2, "bash")):
                for fd, nm in (("cwd", self.user.get("home", "/")), ("rtd", "/")):
                    rows.append((comm, pid, un, fd, "DIR", "8,1", "4096", "2", nm))
                rows.append((comm, pid, un, "txt", "REG", "8,1", "1265648" if comm == "bash" else "855360", "1055062", "/usr/bin/" + comm if comm == "bash" else "/usr/sbin/sshd"))
        if pidf:
            rows = [r for r in rows if r[1] in pidf]
        if userf:
            rows = [r for r in rows if r[2] == userf[:8]]
        if cmdf:
            rows = [r for r in rows if r[0].startswith(cmdf)]
        self.table(rows, terse)

    def table(self, rows, terse=False):
        if terse:
            seen = []
            for r in rows:
                if r[1] not in seen:
                    seen.append(r[1])
                    self.write(f"{r[1]}\n")
            return
        if not rows:
            return
        hdr = ("COMMAND", "PID", "USER", "FD", "TYPE", "DEVICE", "SIZE/OFF", "NODE", "NAME")
        allr = [hdr] + [tuple(str(x) for x in r) for r in rows]
        w = [max(len(r[i]) for r in allr) for i in range(9)]
        for r in allr:
            self.write(f"{r[0].ljust(w[0])} {r[1].rjust(w[1])} {r[2].ljust(w[2])} {r[3].rjust(w[3])} {r[4].ljust(w[4])} "
                       f"{r[5].ljust(w[5])} {r[6].rjust(w[6])} {r[7].ljust(w[7])} {r[8]}\n")

    def inet(self, spec, pidf, userf, cmdf, terse):
        port = None
        proto = None
        m = re.match(r"^(?:(4|6))?(?:(tcp|udp|TCP|UDP))?(?:@[^:]*)?(?::(\w+))?$", spec)
        if m:
            proto = (m.group(2) or "").upper() or None
            port = m.group(3)
        rows = []
        ip = self.ipaddr()
        cip, cport = self.client()
        names = {"ssh": 22, "rsync": 873, "bootpc": 68}
        if port and port.isdigit():
            port = int(port)
        elif port:
            port = names.get(port, port)
        for s in self.socks():
            if not self.is_root and s["state"] != "ESTAB":
                continue
            if proto and proto != s["netid"].upper():
                continue
            if port and s["lp"] != port and s["pp"] != port:
                continue
            comm = s["proc"][-1][0] if s["state"] == "ESTAB" else s["comm"]
            pid = s["proc"][0][1] if s["state"] == "ESTAB" else s["pid"]
            user = "root" if s["state"] != "ESTAB" else (self.username if not self.is_root else "root")
            if comm.startswith("systemd-network"):
                user = "systemd-network"
            user = user if len(user) <= 8 else user[:7] + "+"
            fam = "IPv6" if s["v6"] else "IPv4"
            node = "UDP" if s["netid"] == "udp" else "TCP"
            lport = SERVICES.get(s["lp"], s["lp"]) if "-nP" not in " ".join(self.args) and "n" not in "".join(a for a in self.args if a.startswith("-") and not a.startswith("--") and "i" not in a) else s["lp"]
            if s["state"] == "ESTAB":
                name = f"{ip}:{lport}->{cip}:{cport} (ESTABLISHED)"
            elif node == "UDP":
                name = f"{s['la'].split('%')[0]}:{lport}"
            else:
                name = f"{'*' if s['la'] in ('0.0.0.0', '[::]') else s['la']}:{lport} (LISTEN)"
            dev = str(20000 + int(_md5(f"{pid}{s['lp']}{s['la']}")[:4], 16) % 9000)
            rows.append((comm[:9], pid, user, f"{s['fd']}u", fam, dev, "0t0", node, name))
        if pidf:
            rows = [r for r in rows if r[1] in pidf]
        if userf:
            rows = [r for r in rows if r[2] == userf[:8]]
        if cmdf:
            rows = [r for r in rows if r[0].startswith(cmdf)]
        rows.sort(key=lambda r: r[1])
        if not rows:
            self.exit_code = 1
            return
        self.table(rows, terse)


_reg(Command_lsof, "lsof", ("/usr/bin", "/bin", "/usr/sbin", "/sbin"))


# =====================================================================================================
# storage: lsblk, findmnt, blkid
# =====================================================================================================
class Command_lsblk(Base):
    cmd_name = "lsblk"
    COLS = {"NAME": "l", "KNAME": "l", "PATH": "l", "MAJ:MIN": "l", "RM": "r", "SIZE": "r", "RO": "r", "TYPE": "l",
            "MOUNTPOINT": "l", "MOUNTPOINTS": "l", "FSTYPE": "l", "FSVER": "l", "LABEL": "l", "UUID": "l", "PARTUUID": "l",
            "FSAVAIL": "r", "FSUSE%": "r", "MODEL": "l", "VENDOR": "l", "ROTA": "r", "STATE": "l", "OWNER": "l", "GROUP": "l",
            "MODE": "l", "PTTYPE": "l", "SERIAL": "l", "HCTL": "l", "TRAN": "l", "RQ-SIZE": "r", "PARTTYPE": "l", "PARTLABEL": "l",
            "FSSIZE": "r", "FSUSED": "r"}

    def devices(self):
        out = []
        for d in DISKS:
            out.append(dict(d, kind="disk", parent=None))
            for p in d["parts"]:
                out.append(dict(p, kind="part", parent=d, maj=d["maj"]))
        return out

    def cell(self, dev, col, byt, tree, last, paths):
        kind = dev["kind"]
        n = dev["name"]
        mnt = dev.get("mount", "")
        if col == "NAME":
            if paths:
                return "/dev/" + n
            if kind == "disk" or not tree or dev.get("orphan"):
                return n
            return ("└─" if UNICODE else "`-") + n if last else ("├─" if UNICODE else "|-") + n
        if col == "KNAME":
            return n
        if col == "PATH":
            return "/dev/" + n
        if col == "MAJ:MIN":
            return f"{dev['maj']:>3}:{dev.get('min', 0)}"
        if col in ("RM", "RO"):
            return "0"
        if col == "SIZE":
            return str(dev["size"]) if byt else human_size(dev["size"])
        if col == "TYPE":
            return kind
        if col in ("MOUNTPOINT", "MOUNTPOINTS"):
            return mnt
        if col == "FSTYPE":
            return dev.get("fstype", "")
        if col == "FSVER":
            return dev.get("fsver", "")
        if col == "LABEL":
            return dev.get("label", "")
        if col == "UUID":
            if kind == "part" and dev.get("fstype") == "vfat":
                return self.fat_uuid(n)
            return self.disk_uuid(n) if kind == "part" and dev.get("fstype") else ""
        if col == "PARTUUID":
            return self.part_uuid(n) if kind == "part" else ""
        if col == "FSAVAIL":
            return dev.get("avail", "") if mnt else ""
        if col == "FSUSE%":
            return dev.get("use", "") if mnt else ""
        if col in ("FSSIZE", "FSUSED"):
            return ""
        if col == "MODEL":
            return dev.get("model", "") if kind == "disk" else ""
        if col == "VENDOR":
            return "QEMU    " if kind == "disk" else ""
        if col == "ROTA":
            return "1" if kind == "disk" else "1"
        if col == "STATE":
            return "running" if kind == "disk" else ""
        if col == "OWNER":
            return "root"
        if col == "GROUP":
            return "disk"
        if col == "MODE":
            return "brw-rw----"
        if col == "PTTYPE":
            return "gpt" if kind == "disk" else ""
        if col == "HCTL":
            return ("2:0:0:0" if n == "sda" else "2:0:0:1") if kind == "disk" else ""
        if col == "TRAN":
            return ""
        return ""

    def run(self):
        o = self.parse("abdfilmnrpo:JOPSsDtxhVwE:e:I:M", ["all", "bytes", "nodeps", "fs", "list", "noheadings", "raw", "paths",
                                                          "output=", "json", "output-all", "perms", "ascii", "inverse",
                                                          "topology", "help", "version", "exclude=", "include=", "sort=",
                                                          "tree", "width=", "pairs", "scsi", "zoned", "discard", "mpoints",
                                                          "merge", "dedup="])
        if o is None:
            return
        opts, rest = o
        f = {k: v for k, v in opts}
        if "-V" in f or "--version" in f:
            self.write("lsblk from util-linux 2.38.1\n")
            return
        byt = "-b" in f or "--bytes" in f
        nodeps = "-d" in f or "--nodeps" in f
        lst = "-l" in f or "--list" in f or "-r" in f or "--raw" in f
        noh = "-n" in f or "--noheadings" in f
        paths = "-p" in f or "--paths" in f
        if "-f" in f or "--fs" in f:
            cols = ["NAME", "FSTYPE", "FSVER", "LABEL", "UUID", "FSAVAIL", "FSUSE%", "MOUNTPOINTS"]
        elif "-m" in f or "--perms" in f:
            cols = ["NAME", "SIZE", "OWNER", "GROUP", "MODE"]
        elif "-o" in f or "--output" in f:
            v = f.get("-o") or f.get("--output")
            cols = [c.upper() for c in v.lstrip("+").split(",") if c]
            if v.startswith("+"):
                cols = ["NAME", "MAJ:MIN", "RM", "SIZE", "RO", "TYPE", "MOUNTPOINTS"] + cols
        else:
            cols = ["NAME", "MAJ:MIN", "RM", "SIZE", "RO", "TYPE", "MOUNTPOINTS"]
        for c in cols:
            if c not in self.COLS:
                self.errorWrite(f"lsblk: unknown column: {c}\n")
                self.exit_code = 1
                return
        if "-J" in f or "--json" in f:
            return self.json(cols, byt, nodeps)
        devs = self.devices()
        only = [r for r in rest]
        if only:
            sel = []
            for r in only:
                nm = r.replace("/dev/", "")
                m = [d for d in devs if d["name"] == nm]
                if m and m[0]["kind"] == "disk" and not nodeps:
                    # `lsblk /dev/sdb` lists the disk with its partitions
                    m += [d for d in devs if d.get("parent") and d["parent"]["name"] == nm]
                elif m and m[0]["kind"] == "part":
                    m = [dict(m[0], orphan=True)]  # `lsblk /dev/sda1`: no tree line
                if not m:
                    self.errorWrite(f"lsblk: {r}: not a block device\n")
                    self.exit_code = 32
                    continue
                sel += m
            devs = sel
            if not devs:
                return
        if nodeps:
            devs = [d for d in devs if d["kind"] == "disk" or only]
        rows = []
        for i, d in enumerate(devs):
            sib = [x for x in devs if x.get("parent") is d.get("parent")]
            last = sib and sib[-1] is d
            rows.append([self.cell(d, c, byt, not lst, last, paths) for c in cols])
            mps = BIND_MPS.get(d.get("name", "")) if "MOUNTPOINTS" in cols else None
            if mps:  # r13: util-linux 2.38 lists every mountpoint of the device (bind mounts), newest first
                ci = cols.index("MOUNTPOINTS")
                rows[-1][ci] = mps[0]
                for mp in mps[1:]:
                    r = [""] * len(cols)
                    if "NAME" in cols and not lst and d.get("parent") is not None and not d.get("orphan"):
                        r[cols.index("NAME")] = " " if last else ("│" if UNICODE else "|")
                    r[ci] = mp
                    rows.append(r)
        aligns = [self.COLS[c] for c in cols]
        if not noh:
            rows.insert(0, list(cols))
        for ln in pad_table(rows, aligns, trim_last=True):
            self.write(ln + "\n")

    def json(self, cols, byt, nodeps):
        import json as _j
        def node(d):
            o = {}
            for c in cols:
                v = (self.cell(d, c, byt, False, False, False) or None)
                k = c.lower().replace(":", "_").replace("%", "")
                if c == "MAJ:MIN" and v:
                    v = v.strip()
                if c in ("RM", "RO"):
                    v = False
                if c == "ROTA":
                    v = True
                if c == "MOUNTPOINTS":
                    v = list(BIND_MPS.get(d.get("name", ""), [v]))
                o[k] = v
            return o
        out = []
        for d in DISKS:
            n = node(dict(d, kind="disk"))
            if not nodeps:
                n["children"] = [node(dict(p, kind="part", maj=d["maj"])) for p in d["parts"]]
            out.append(n)
        self.write(_j.dumps({"blockdevices": out}, indent=3).replace("\n   ", "\n   ") + "\n")


_reg(Command_lsblk, "lsblk")


class Command_findmnt(Base):
    cmd_name = "findmnt"

    def run(self):
        o = self.parse("lnrt:o:T:S:M:AcDfFkmpPRsuUvVxhJi", ["list", "noheadings", "raw", "types=", "output=", "target=", "source=",
                                                           "mountpoint=", "all", "canonicalize", "df", "first-only", "kernel",
                                                           "mtab", "poll", "pairs", "real", "fstab", "submounts", "uniq",
                                                           "version", "help", "json", "evaluate", "nofsroot", "notruncate",
                                                           "pseudo", "task=", "shadow", "tree", "id", "direction=", "options=",
                                                           "invert", "list-columns"])
        if o is None:
            return
        opts, rest = o
        f = {}
        for k, v in opts:
            f[k] = v
        if "-V" in f or "--version" in f:
            self.write("findmnt from util-linux 2.38.1\n")
            return
        mounts = self.mounts()
        cols = ["TARGET", "SOURCE", "FSTYPE", "OPTIONS"]
        if "-o" in f or "--output" in f:
            v = f.get("-o") or f.get("--output")
            cols = [c.upper() for c in v.lstrip("+").split(",")]
            if v.startswith("+"):
                cols = ["TARGET", "SOURCE", "FSTYPE", "OPTIONS"] + cols
        valid = {"TARGET", "SOURCE", "FSTYPE", "OPTIONS", "FSROOT", "ID", "PARENT", "VFS-OPTIONS", "FS-OPTIONS", "LABEL",
                 "UUID", "MAJ:MIN", "PROPAGATION", "FSSIZE", "FSAVAIL", "FSUSED", "FSUSE%", "SIZE", "AVAIL", "USED", "USE%"}
        for c in cols:
            if c not in valid:
                self.errorWrite(f"findmnt: unknown column: {c}\n")
                self.exit_code = 1
                return
        tys = f.get("-t") or f.get("--types")
        if tys:
            want = tys.split(",")
            mounts = [m for m in mounts if m[2] in want]
        if "--real" in f or "-R" in f and False:
            mounts = [m for m in mounts if m[1].startswith("/dev/")]
        tflag = f.get("-T") or f.get("--target")
        sflag = f.get("-S") or f.get("--source")
        mflag = f.get("-M") or f.get("--mountpoint")
        targets = list(rest)
        picked = None
        if targets or tflag or sflag or mflag:
            picked = []
            for t in targets + ([tflag] if tflag else []) + ([mflag] if mflag else []):
                if t.startswith("/") and not t.startswith("/dev/") or t.startswith("/dev/") is False:
                    pass
                if tflag and t == tflag:
                    p = self.ap(t)
                    best = None
                    for m in mounts:
                        if p == m[0] or p.startswith(m[0].rstrip("/") + "/") or m[0] == "/":
                            if best is None or len(m[0]) > len(best[0]):
                                best = m
                    if best:
                        picked.append(best)
                    continue
                for m in mounts:
                    if m[0] == self.ap(t) or m[1] == t or m[0] == t:
                        picked.append(m)
            if sflag:
                picked += [m for m in mounts if m[1] == sflag]
            if not picked:
                self.exit_code = 1
                return
            mounts = picked
        lst = bool(picked) or "-l" in f or "--list" in f or "-r" in f or "--raw" in f
        raw = "-r" in f or "--raw" in f
        noh = "-n" in f or "--noheadings" in f
        width = self.cols(0) if self.has_pty and "--notruncate" not in f else 0
        rows = []
        if lst:
            for m in mounts:
                rows.append((m, m[0]))
        else:
            rows = self.tree(mounts)
        data = []
        for m, tgt in rows:
            r = []
            for c in cols:
                if c == "TARGET":
                    r.append(tgt)
                elif c == "SOURCE":
                    r.append(m[1])
                elif c == "FSTYPE":
                    r.append(m[2])
                elif c == "OPTIONS":
                    r.append(m[3])
                elif c == "FSROOT":
                    r.append("/")
                elif c == "ID":
                    r.append(str(20 + mounts.index(m)))
                elif c == "PROPAGATION":
                    r.append("shared")
                elif c == "MAJ:MIN":
                    r.append("8:1" if m[1] == "/dev/sda1" else "0:" + str(20 + mounts.index(m)))
                elif c in ("LABEL", "UUID"):
                    dev = m[1].replace("/dev/", "")
                    q = Command_blkid.lookup(self, dev, c)
                    r.append(q)
                else:
                    r.append("")
            data.append(r)
        if raw:
            for r in ([] if noh else [cols]) + data:
                self.write(" ".join(x.replace(" ", "\\x20") for x in r) + "\n")
            return
        allr = ([] if noh else [list(cols)]) + data
        if not allr:
            return
        w = [max(len(r[i]) for r in allr) for i in range(len(cols))]
        for r in allr:
            cells = [r[i].ljust(w[i]) for i in range(len(cols))]
            if cols[-1] == "OPTIONS" or True:
                cells[-1] = r[-1]
            ln = " ".join(cells)
            if width and len(ln) > width and cols[-1] in ("OPTIONS", "SOURCE"):
                keep = width - (len(ln) - len(r[-1]))
                if keep > 3:
                    ln = ln[:len(ln) - len(r[-1])] + r[-1][:keep - 3] + "..."
            self.write(ln.rstrip() + "\n")

    def tree(self, mounts):
        mounts = list(mounts)
        kids = {m[0]: [] for m in mounts}
        top = []
        for m in mounts:
            t = m[0]
            parent = None
            if t != "/":
                p = posixpath.dirname(t)
                while True:
                    if p in kids:
                        parent = p
                        break
                    if p == "/" or not p:
                        break
                    p = posixpath.dirname(p)
            if parent is None:
                top.append(m)
            else:
                kids[parent].append(m)
        rows = []
        V, T, L, S = ("│ ", "├─", "└─", "  ") if UNICODE else ("| ", "|-", "`-", "  ")

        def walk(m, prefix, last, depth):
            if depth == 0:
                rows.append((m, m[0]))
            else:
                rows.append((m, prefix + (L if last else T) + m[0]))
            ch = kids[m[0]]
            for i, c in enumerate(ch):
                walk(c, prefix + ("" if depth == 0 else (S if last else V)), i == len(ch) - 1, depth + 1)

        for m in top:
            walk(m, "", True, 0)
        return rows


_reg(Command_findmnt, "findmnt")


class Command_blkid(Base):
    cmd_name = "blkid"
    sbin_only = True

    def entries(self):
        out = []
        for d in DISKS:
            for p in d["parts"]:
                n = p["name"]
                tags = []
                if p["fstype"] == "vfat":
                    tags = [("LABEL_FATBOOT", p["label"]), ("LABEL", p["label"]), ("UUID", self.fat_uuid(n)),
                            ("BLOCK_SIZE", "512"), ("TYPE", "vfat")]
                elif p["fstype"]:
                    tags = ([("LABEL", p["label"])] if p["label"] else []) + [("UUID", self.disk_uuid(n)), ("BLOCK_SIZE", "4096"),
                                                                              ("TYPE", p["fstype"])]
                tags.append(("PARTUUID", self.part_uuid(n)))
                out.append(("/dev/" + n, tags))
        return out

    def lookup(self, dev, col):  # used by findmnt
        for path, tags in self.entries():
            if path == "/dev/" + dev or path == dev:
                return dict(tags).get(col, "")
        return ""

    def run(self):
        o = self.parse("s:o:L:U:t:cgpw:ilhV", ["match-tag=", "output=", "label=", "uuid=", "match-types=", "probe", "list-one",
                                              "help", "version", "match-token="])
        if o is None:
            return
        opts, rest = o
        if not self.is_root:
            self.exit_code = 2
            return
        tags_f, outfmt, label, uid_ = [], "full", None, None
        for k, v in opts:
            if k in ("-s", "--match-tag"):
                tags_f.append(v)
            elif k in ("-o", "--output"):
                outfmt = v
            elif k in ("-L", "--label"):
                label = v
            elif k in ("-U", "--uuid"):
                uid_ = v
            elif k in ("-V", "--version"):
                self.write("blkid from util-linux 2.38.1  (libblkid 2.38.1, 04-Nov-2022)\n")
                return
        ents = self.entries()
        if label or uid_:
            for path, tags in ents:
                d = dict(tags)
                if (label and d.get("LABEL") == label) or (uid_ and d.get("UUID") == uid_):
                    self.write(path + "\n")
                    return
            self.exit_code = 2
            return
        if rest:
            sel = [e for e in ents if e[0] in rest]
            for r in rest:
                if not any(e[0] == r for e in ents) and not r.startswith("/dev/sd"):
                    self.exit_code = 2
            if not sel:
                self.exit_code = 2
            ents = sel
        for path, tags in ents:
            if tags_f:
                tags = [t for t in tags if t[0] in tags_f]
            if not tags and tags_f:
                continue
            if outfmt == "value":
                for k, v in tags:
                    self.write(v + "\n")
            elif outfmt == "device":
                self.write(path + "\n")
            elif outfmt == "export":
                self.write(f"DEVNAME={path}\n" + "".join(f"{k}={v}\n" for k, v in tags) + "\n")
            else:
                self.write(f"{path}: " + " ".join(f'{k}="{v}"' for k, v in tags) + "\n")


_reg(Command_blkid, "blkid", ("/usr/sbin", "/sbin"))


# =====================================================================================================
# file / stat / readlink / realpath
# =====================================================================================================
def _ino(path: str, fs=None, follow: bool = False) -> int:
    """Same inode numbers as ls -i (fmtcmds._ino): symlinked directories resolved, a symlink keeps its own."""
    try:
        from cowrie.commands.fmtcmds import _ino as _fino
        return _fino(path, fs, follow)
    except Exception:
        return 2 if path == "/" else 131074 + int(_sha1("ino:" + path)[:6], 16) % 3800000


class Command_file(Base):
    cmd_name = "file"
    MIME = {"directory": "inode/directory; charset=binary", "symlink": "inode/symlink; charset=binary"}

    def kind(self, path: str, follow: bool):
        """-> (description, mime)"""
        n = self.node(path, follow=follow)
        if n is None:
            return None
        t = n[F.A_TYPE]
        mode = n[F.A_MODE]
        if t == F.T_LINK:
            tgt = n[F.A_TARGET] or ""
            return f"symbolic link to {tgt}", "inode/symlink; charset=binary"
        if t == F.T_DIR:
            extra = ""
            if mode & 0o1000:
                extra = " (sticky)" if False else ""
            d = "sticky directory" if mode & 0o1000 else "directory"
            return d, "inode/directory; charset=binary"
        if t in (getattr(F, "T_CHR", -1),) or path.startswith("/dev/") and path not in ("/dev/shm",) and not self.read(path):
            if path.startswith("/dev/"):
                return ("character special (1/3)" if path in ("/dev/null", "/dev/zero") else "character special"), \
                    "inode/chardevice; charset=binary"
        data = self.read(path)
        size = n[F.A_SIZE]
        if path.startswith(("/proc/", "/sys/")) and t == F.T_FILE:
            return "empty", "inode/x-empty; charset=binary"
        if not data:
            if not size:
                return "empty", "inode/x-empty; charset=binary"
            return self.elf(path, mode)
        return self.content(path, data, mode)

    def elf(self, path: str, mode: int):
        bid = _sha1("buildid:" + path)
        so = ".so" in posixpath.basename(path) and not mode & 0o111
        pre = "setuid " if mode & 0o4000 else ""
        pre += "setgid " if mode & 0o2000 else ""
        kind = "shared object" if so else "pie executable"
        d = (f"{pre}ELF 64-bit LSB {kind}, x86-64, version 1 (SYSV), dynamically linked, "
             + ("" if so else "interpreter /lib64/ld-linux-x86-64.so.2, ")
             + f"BuildID[sha1]={bid}, for GNU/Linux 3.2.0, stripped")
        return d, ("application/x-sharedlib; charset=binary" if so else "application/x-pie-executable; charset=binary")

    def content(self, path, data: bytes, mode: int):
        ex = bool(mode & 0o111)
        if data[:4] == b"\x7fELF":
            return self.elf(path, mode)
        if data[:2] == b"\x1f\x8b":
            osz = struct.unpack("<I", data[-4:])[0] if len(data) >= 4 else 0
            return f"gzip compressed data, from Unix, original size modulo 2^32 {osz}", "application/gzip; charset=binary"
        if data[:8] == b"\x89PNG\r\n\x1a\n":
            return "PNG image data", "image/png; charset=binary"
        if data[:3] == b"\xff\xd8\xff":
            return "JPEG image data", "image/jpeg; charset=binary"
        if data[:4] == b"PK\x03\x04":
            return "Zip archive data, at least v2.0 to extract", "application/zip; charset=binary"
        if data[:4] == b"%PDF":
            return "PDF document, version 1.4", "application/pdf; charset=binary"
        if len(data) > 262 and data[257:262] == b"ustar":
            return "POSIX tar archive (GNU)", "application/x-tar; charset=binary"
        if data[:3] == b"BZh":
            return "bzip2 compressed data, block size = 900k", "application/x-bzip2; charset=binary"
        if data[:6] == b"\xfd7zXZ\x00":
            return "XZ compressed data, checksum CRC64", "application/x-xz; charset=binary"
        if data[:2] == b"MZ":
            return "PE32 executable (console) Intel 80386, for MS Windows", "application/vnd.microsoft.portable-executable; charset=binary"
        low = data.count(b"\x00") + sum(1 for b in data[:4096] if b < 9 or 13 < b < 32 and b != 27)
        if low:
            return "data", "application/octet-stream; charset=binary"
        try:
            s = data.decode("utf-8")
            ascii_only = all(b < 128 for b in data)
            enc = "ASCII" if ascii_only else "Unicode"
            enc_m = "us-ascii" if ascii_only else "utf-8"
        except UnicodeDecodeError:
            s = data.decode("latin-1")
            enc, enc_m = "ISO-8859", "iso-8859-1"
        first = s.split("\n", 1)[0]
        desc = None
        mime = "text/plain"
        if first.startswith("#!"):
            interp = first[2:].strip().split()
            ip = interp[0] if interp else ""
            base = posixpath.basename(ip)
            if base == "env" and len(interp) > 1:
                base = posixpath.basename(interp[1])
            names = {"bash": ("Bourne-Again shell script", "text/x-shellscript"),
                     "sh": ("POSIX shell script", "text/x-shellscript"), "dash": ("POSIX shell script", "text/x-shellscript"),
                     "python3": ("Python script", "text/x-script.python"), "python": ("Python script", "text/x-script.python"),
                     "perl": ("Perl script text", "text/x-perl"), "ruby": ("Ruby script", "text/x-ruby"),
                     "php": ("PHP script", "text/x-php")}
            if base.startswith("python"):
                base = "python3"
            if base in names:
                desc, mime = names[base]
            else:
                desc = f"a {ip} script"
                mime = "text/plain"
        elif s.lstrip().startswith("<?xml"):
            desc, mime = "XML 1.0 document", "text/xml"
        elif s.lstrip()[:15].lower().startswith(("<!doctype html", "<html")):
            desc, mime = "HTML document", "text/html"
        elif s.lstrip()[:1] in "{[" and path.endswith(".json"):
            desc, mime = "JSON text data", "application/json"
        txt = f"{enc} text"
        if enc == "Unicode":
            txt = "Unicode text, UTF-8 text"
        if enc == "ISO-8859":
            txt = "ISO-8859 text"
        longest = max((len(x) for x in s.split("\n")), default=0)
        if longest > 300:
            txt += f", with very long lines ({longest})"
        if "\r\n" in s:
            txt += ", with CRLF line terminators"
        if desc is not None:
            out = f"{desc}, {txt}" + (" executable" if ex and "script" in desc.lower() else "")
            if desc.startswith("a ") and not ex:
                out = f"{desc}, {txt}"
            if desc.startswith("Perl script") or desc.startswith("a "):
                out = f"{desc}" + (", " + txt if desc.startswith("a ") else "") if not desc.startswith("Perl") else f"{desc} executable" if ex else desc
            return out, f"{mime}; charset={enc_m}"
        if desc is None and path.endswith(".py") and "def " in s:
            return f"Python script, {txt}" + (" executable" if ex else ""), f"text/x-script.python; charset={enc_m}"
        if not data.endswith(b"\n") and "\n" in s and False:
            txt += ", with no line terminators"
        if "\n" not in s and len(data) > 0:
            txt += ", with no line terminators"
        return txt, f"{mime}; charset={enc_m}"

    def run(self):
        o = self.parse("bhiLNsvzZ0f:F:m:e:P:", ["brief", "mime", "mime-type", "mime-encoding", "dereference", "no-dereference",
                                              "version", "help", "files-from=", "separator=", "uncompress", "keep-going",
                                              "no-pad", "raw", "special-files", "exclude=", "parameter="])
        if o is None:
            return
        opts, names = o
        f = {k for k, _ in opts}
        if "-v" in f or "--version" in f:
            self.write("file-5.44\nmagic file from /etc/magic:/usr/share/misc/magic\n")
            return
        if "--help" in f:
            self.write("Usage: file [OPTION...] [FILE...]\nDetermine type of FILEs.\n\n"
                       "      --help                 display this help and exit\n  -v, --version              output version information and exit\n"
                       "  -b, --brief                do not prepend filenames to output lines\n  -i, --mime                 output MIME type strings (--mime-type and\n"
                       "                             --mime-encoding)\n")
            return
        if not names:
            self.errorWrite("Usage: file [-bcCdEhikLlNnprsSvzZ0] [--apple] [--extension] [--mime-encoding]\n"
                            "            [--mime-type] [-e testname] [-F separator] [-f namefile]\n"
                            "            [-m magicfiles] [-P name=value] file ...\n"
                            "       file -C [-m magicfiles]\n       file [--help]\n")
            self.exit_code = 1
            return
        brief = "-b" in f or "--brief" in f
        mime = "-i" in f or "--mime" in f or "--mime-type" in f
        follow = "-L" in f or "--dereference" in f
        w = max(len(n) for n in names) + 1
        for n in names:
            if n == "-":
                r = self.content("-", bytes(self.input_data or b""), 0) if self.input_data else ("empty", "inode/x-empty; charset=binary")
                lab = "/dev/stdin"
            else:
                p = self.ap(n)
                r = self.kind(p, follow)
                lab = n
            if r is None:
                r = (f"cannot open `{n}' (No such file or directory)", "cannot open `%s' (No such file or directory)" % n)
                mimeval = f"cannot open `{n}' (No such file or directory)"
                val = r[0]
                mimeval = val
            else:
                val = r[1] if mime else r[0]
            if "--mime-type" in f:
                val = val.split(";")[0]
            if brief:
                self.write(val + "\n")
            else:
                self.write(f"{lab + ':':<{w}} {val}\n")


_reg(Command_file, "file")


IMAGE_T = 1742026320  # 2025-03-15 08:12 UTC, Debian cloud image build (= build_fs IMAGE)


class Command_stat(Base):
    cmd_name = "stat"
    FT = {F.T_DIR: "directory", F.T_LINK: "symbolic link", F.T_FILE: "regular file"}

    def modestr(self, n) -> str:
        m = n[F.A_MODE]
        t = {F.T_DIR: "d", F.T_LINK: "l", F.T_CHR: "c", F.T_BLK: "b"}.get(n[F.A_TYPE], "-")
        s = ""
        for i, c in enumerate("rwxrwxrwx"):
            s += c if m & (1 << (8 - i)) else "-"
        s = list(s)
        if m & 0o4000:
            s[2] = "s" if s[2] == "x" else "S"
        if m & 0o2000:
            s[5] = "s" if s[5] == "x" else "S"
        if m & 0o1000:
            s[8] = "t" if s[8] == "x" else "T"
        return t + "".join(s)

    def ts(self, n, path, which):
        base = float(n[F.A_CTIME] or self.boot)
        if which in ("b", "c") and base < IMAGE_T:
            # files unpacked from packages keep the build mtime, but change/birth = when they landed on this disk
            base = IMAGE_T + int(_md5(f"inst:{path}")[:4], 16) % 900
        elif which == "a" and base < IMAGE_T:
            # relatime: the first read after install bumps atime past ctime; programs that run every day stay
            # within the last 24 h, other package files were last read around install time
            inst = IMAGE_T + int(_md5(f"inst:{path}")[:4], 16) % 900
            if path.startswith(("/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/")):
                now = time.time()
                base = max(inst, now - 86400 + int(_md5(f"use:{path}:{int(now // 86400)}")[:5], 16) % 80000)
                base = min(base, now - 30)
            else:
                base = inst + 1 + int(_md5(f"rd:{path}")[:4], 16) % 7200
        ns = int(_md5(f"ns:{path}:{which}")[:8], 16) % 1000000000
        if which in ("b", "m", "a"):  # Birth <= Modify <= Access within the same second (round 8)
            nm = int(_md5(f"ns:{path}:m")[:8], 16) % 1000000000
            if which == "b":
                ns = min(ns, nm)
            elif which == "a":
                ns = max(ns, nm)
        return base, ns

    def mnt(self, p):
        """(target, major, minor) of the mount holding p (= df/findmnt/mountpoint)."""
        try:
            from cowrie.commands.dfmount import mount_of, devno
            r = mount_of(p, self.user if isinstance(self.user, dict) else {})
            ma, mi = devno(r[1])
            return r[1], ma, mi
        except Exception:
            return "/", 8, 1

    def tfmt(self, n, path, which, fmt="%Y-%m-%d %H:%M:%S"):
        t, ns = self.ts(n, path, which)
        return f"{gm(t, fmt)}.{ns:09d} +0000"

    def run(self):
        o = self.parse("Lc:fth", ["dereference", "format=", "file-system", "terse", "printf=", "help", "version", "cached="])
        if o is None:
            return
        opts, names = o
        f = {}
        for k, v in opts:
            f[k] = v
        if "--version" in f:
            self.write("stat (GNU coreutils) 9.1\n")
            return
        if not names:
            self.errorWrite("stat: missing operand\nTry 'stat --help' for more information.\n")
            self.exit_code = 1
            return
        fmt = f.get("-c") or f.get("--format")
        pf = f.get("--printf")
        for nm in names:
            p = self.ap(nm)
            n = self.node(p, follow="-L" in f or "--dereference" in f)
            if n is None:
                self.errorWrite(f"stat: cannot statx '{nm}': No such file or directory\n")
                self.exit_code = 1
                continue
            if "-f" in f or "--file-system" in f:
                self._fsfmt = fmt if fmt is not None else (pf.replace(chr(92) + "n", "\n") if pf is not None else None)
                self.fsstat(nm, p)
                continue
            if fmt is not None or pf is not None:
                self.write(self.format(fmt if fmt is not None else pf, nm, p, n, pf is not None) + ("\n" if fmt is not None else ""))
                continue
            if "-t" in f or "--terse" in f:
                self.write(self.format("%n %s %b %f %u %g %D %i %h %t %T %X %Y %Z %W %o", nm, p, n, False) + "\n")
                continue
            size = n[F.A_SIZE] or 0
            typ = self.FT.get(n[F.A_TYPE], "regular file")
            if n[F.A_TYPE] == F.T_FILE and size == 0:
                typ = "regular empty file"
            blocks = 0 if n[F.A_TYPE] == F.T_LINK and size < 60 else ((size + 4095) // 4096) * 8
            if n[F.A_TYPE] == F.T_DIR:
                size, blocks = 4096, 8
            links = 1
            if n[F.A_TYPE] == F.T_DIR:
                links = 2 + sum(1 for c in (n[F.A_CONTENTS] or []) if c[F.A_TYPE] == F.T_DIR)
            nameline = nm
            if n[F.A_TYPE] == F.T_LINK:
                nameline = f"{nm} -> {n[F.A_TARGET]}"
            ino = _ino(p, self.fs, follow=n[F.A_TYPE] != F.T_LINK)
            uid, gid = n[F.A_UID], n[F.A_GID]
            self.write(f"  File: {nameline}\n  Size: {size:<10}\tBlocks: {blocks:<10} IO Block: 4096   {typ}\n"
                       f"Device: {self.mnt(p)[1]},{self.mnt(p)[2]}\tInode: {ino:<10}  Links: " + _devlinks(p, n, links) + "\n"
                       f"Access: ({n[F.A_MODE] & 0o7777:04o}/{self.modestr(n)})  Uid: ({uid:5d}/{self.uname(uid):>8})   "
                       f"Gid: ({gid:5d}/{self.gname(gid):>8})\n"
                       f"Access: {self.tfmt(n, p, 'a')}\nModify: {self.tfmt(n, p, 'm')}\nChange: {self.tfmt(n, p, 'c')}\n"
                       f" Birth: {self.tfmt(n, p, 'b')}\n")

    def fsstat(self, nm, p):
        try:
            from cowrie.commands.dfmount import statfs
            s = statfs(p, self.user if isinstance(self.user, dict) else {}, self.host)
        except Exception:  # round 10: no invented numbers; dfmount is the only source (df -B4096 = stat -f)
            self.errorWrite(f"stat: cannot read file system information for '{nm}': No such file or directory\n")
            self.exit_code = 1
            return
        fmt = getattr(self, "_fsfmt", None)
        if fmt is not None:
            rep = {"n": nm, "i": s["fsid"], "l": str(s["namelen"]), "t": f"{s.get('magic', 0):x}", "T": s["type"],
                   "b": str(s["blocks"]), "f": str(s["bfree"]), "a": str(s["bavail"]), "s": str(s["bsize"]),
                   "S": str(s["bsize"]), "c": str(s["files"]), "d": str(s["ffree"])}
            self.write(re.sub(r"%([a-zA-Z%])", lambda m: "%" if m.group(1) == "%" else rep.get(m.group(1), "?"), fmt) + "\n")
            return
        self.write(f"  File: \"{nm}\"\n    ID: {s['fsid']} Namelen: {s['namelen']:<7} Type: {s['type']}\n"
                   f"Block size: {s['bsize']:<10} Fundamental block size: {s['bsize']}\n"
                   f"Blocks: Total: {s['blocks']:<10} Free: {s['bfree']:<10} Available: {s['bavail']}\n"
                   f"Inodes: Total: {s['files']:<10} Free: {s['ffree']}\n")

    def format(self, fmt, nm, p, n, escapes) -> str:
        if escapes:
            fmt = fmt.replace("\\n", "\n").replace("\\t", "\t").replace("\\0", "\0")
        size = n[F.A_SIZE] or 0
        if n[F.A_TYPE] == F.T_DIR:
            size = 4096
        uid, gid = n[F.A_UID], n[F.A_GID]
        t, ns = self.ts(n, p, "m")
        links = 1 if n[F.A_TYPE] != F.T_DIR else 2 + sum(1 for c in (n[F.A_CONTENTS] or []) if c[F.A_TYPE] == F.T_DIR)
        typ = self.FT.get(n[F.A_TYPE], "regular file")
        if n[F.A_TYPE] == F.T_FILE and size == 0:
            typ = "regular empty file"
        rep = {"n": nm, "N": f"'{nm}'" + (f" -> '{n[F.A_TARGET]}'" if n[F.A_TYPE] == F.T_LINK else ""), "s": str(size),
               "a": f"{n[F.A_MODE] & 0o7777:o}", "A": self.modestr(n), "u": str(uid), "g": str(gid), "U": self.uname(uid),
               "G": self.gname(gid), "F": typ, "i": str(_ino(p, self.fs, follow=n[F.A_TYPE] != F.T_LINK)), "h": str(links), "b": str(((size + 4095) // 4096) * 8),
               "B": "512", "d": str(self.mnt(p)[1] * 256 + self.mnt(p)[2]), "D": f"{self.mnt(p)[1] * 256 + self.mnt(p)[2]:x}",
               "f": f"{n[F.A_MODE]:x}", "o": "4096", "t": "0", "T": "0", "m": self.mnt(p)[0],
               "y": f"{gm(t, '%Y-%m-%d %H:%M:%S')}.{ns:09d} +0000", "Y": str(int(t)), "z": self.tfmt(n, p, "c"),
               "Z": str(int(self.ts(n, p, "c")[0])), "x": self.tfmt(n, p, "a"), "X": str(int(self.ts(n, p, "a")[0])), "w": self.tfmt(n, p, "b"),
               "W": str(int(self.ts(n, p, "b")[0])),
               "C": "?", "e": "0", "R": "0"}
        out = []
        i = 0
        while i < len(fmt):
            c = fmt[i]
            if c == "%" and i + 1 < len(fmt):
                k = fmt[i + 1]
                if k == "%":
                    out.append("%")
                    i += 2
                    continue
                j = i + 1
                while j < len(fmt) and fmt[j] in "-+ #0123456789":
                    j += 1
                k = fmt[j] if j < len(fmt) else ""
                out.append(rep.get(k, "?" + k) if k else "%")
                i = j + 1
                continue
            out.append(c)
            i += 1
        return "".join(out)



def _devlinks(p, n, links):
    """round 11: coreutils 9.1 default format: 'Links: %-5h Device type: %Hr,%Lr' for device nodes."""
    if n[F.A_TYPE] in (F.T_CHR, F.T_BLK):
        try:
            from cowrie.commands.devices import rdev
            mm = rdev(p, n) or (0, 0)
        except Exception:
            mm = (0, 0)
        return f"{links:<5} Device type: {mm[0]},{mm[1]}"
    return str(links)

_reg(Command_stat, "stat")


class Command_readlink(Base):
    cmd_name = "readlink"

    def run(self):
        o = self.parse("fenmqsvz", ["canonicalize", "canonicalize-existing", "canonicalize-missing", "no-newline", "quiet",
                                    "silent", "verbose", "zero", "help", "version"])
        if o is None:
            return
        opts, names = o
        f = {k for k, _ in opts}
        if not names:
            self.errorWrite("readlink: missing operand\nTry 'readlink --help' for more information.\n")
            self.exit_code = 1
            return
        mode = "e" if f & {"-e", "--canonicalize-existing"} else "m" if f & {"-m", "--canonicalize-missing"} else \
            "f" if f & {"-f", "--canonicalize"} else None
        nl = "" if f & {"-n", "--no-newline"} else "\n"
        for nm in names:
            if mode:
                r = self.real(nm, mode)
                if r is None:
                    self.exit_code = 1
                    continue
                self.write(r + nl)
                continue
            n = self.node(self.ap(nm), follow=False)
            if n is None or n[F.A_TYPE] != F.T_LINK:
                if "-v" in f and "-q" not in f:
                    self.errorWrite(f"readlink: {nm}: {'No such file or directory' if n is None else 'Invalid argument'}\n")
                self.exit_code = 1
                continue
            self.write((n[F.A_TARGET] or "") + nl)


_reg(Command_readlink, "readlink")


class Command_realpath(Base):
    cmd_name = "realpath"

    def run(self):
        o = self.parse("eLmPqsz", ["canonicalize-existing", "canonicalize-missing", "logical", "physical", "quiet",
                                   "strip", "no-symlinks", "zero", "relative-to=", "relative-base=", "help", "version"])
        if o is None:
            return
        opts, names = o
        f = dict(opts)
        if not names:
            self.errorWrite("realpath: missing operand\nTry 'realpath --help' for more information.\n")
            self.exit_code = 1
            return
        mode = "e" if "-e" in f or "--canonicalize-existing" in f else "m" if "-m" in f or "--canonicalize-missing" in f else "f"
        strip = "-s" in f or "--strip" in f or "--no-symlinks" in f
        for nm in names:
            r = self.ap(nm) if strip else self.real(nm, mode)
            if r is None or (mode == "e" and not self.fs.exists(r)):
                if "-q" not in f and "--quiet" not in f:
                    self.errorWrite(f"realpath: {nm}: No such file or directory\n")
                self.exit_code = 1
                continue
            if "--relative-to" in f:
                r = posixpath.relpath(r, self.real(f["--relative-to"], "m") or "/")
            self.write(r + "\n")


_reg(Command_realpath, "realpath")


# =====================================================================================================
# od / xxd / seq / timeout / getent / mktemp
# =====================================================================================================
class Command_od(Base):
    cmd_name = "od"
    W = {"o1": 3, "d1": 4, "u1": 3, "x1": 2, "o2": 6, "d2": 6, "u2": 5, "x2": 4, "o4": 11, "d4": 11, "u4": 10, "x4": 8,
         "o8": 22, "d8": 20, "u8": 20, "x8": 16, "c": 3, "a": 3}
    ASCII = ["nul", "soh", "stx", "etx", "eot", "enq", "ack", "bel", " bs", " ht", " nl", " vt", " ff", " cr", " so", " si",
             "dle", "dc1", "dc2", "dc3", "dc4", "nak", "syn", "etb", "can", " em", "sub", "esc", " fs", " gs", " rs", " us"]

    def run(self):
        o = self.parse("A:j:N:t:abcdfhiloxvs:w::", ["address-radix=", "skip-bytes=", "read-bytes=", "format=", "output-duplicates",
                                                    "width=", "traditional", "strings=", "endian=", "help", "version"])
        if o is None:
            return
        opts, names = o
        radix, skip, count, types, dup, width = "o", 0, None, [], False, 16
        for k, v in opts:
            if k in ("-A", "--address-radix"):
                if v not in ("d", "o", "x", "n"):
                    self.errorWrite(f"od: invalid output address radix '{v}'; it must be one character from [doxn]\n"
                                    "Try 'od --help' for more information.\n")
                    self.exit_code = 1
                    return
                radix = v
            elif k in ("-j", "--skip-bytes"):
                skip = int(v, 0) if v.replace("0x", "").isalnum() else 0
            elif k in ("-N", "--read-bytes"):
                count = int(v, 0)
            elif k in ("-t", "--format"):
                types += [x for x in re.findall(r"[acdfoux]\d*", v)]
            elif k == "-c":
                types.append("c")
            elif k == "-x":
                types.append("x2")
            elif k == "-b":
                types.append("o1")
            elif k == "-a":
                types.append("a")
            elif k == "-d":
                types.append("u2")
            elif k == "-o":
                types.append("o2")
            elif k == "-i":
                types.append("d4")
            elif k in ("-v", "--output-duplicates"):
                dup = True
            elif k in ("-w", "--width"):
                width = int(v) if v else 32
        if not types:
            types = ["o2"]
        norm = []
        for t in types:
            if t in ("c", "a"):
                norm.append(t)
            else:
                ty, sz = t[0], t[1:] or {"d": "4", "u": "4", "o": "4", "x": "4"}.get(t[0], "4")
                if t in ("d", "u", "o", "x"):
                    sz = "4"
                norm.append(ty + sz)
        types = norm
        data = b"".join(d for _, d in self.inputs(names) if d is not None)
        data = data[skip:]
        if count is not None:
            data = data[:count]
        total = len(data)

        def addr(a):
            if radix == "n":
                return ""
            return {"o": f"{a:07o}", "d": f"{a:07d}", "x": f"{a:06x}"}[radix]

        prev, star = None, False
        for off in range(0, total, width):
            chunk = data[off:off + width]
            if chunk == prev and not dup and len(chunk) == width:
                if not star:
                    self.write("*\n")
                    star = True
                continue
            star = False
            prev = chunk
            for ti, t in enumerate(types):
                line = (addr(skip + off) if ti == 0 else " " * len(addr(skip + off)))
                line += self.fmt(t, chunk)
                self.write(line.rstrip() + "\n" if ti == 0 and radix == "n" and False else line + "\n")
        if radix != "n":
            self.write(addr(skip + total) + "\n")

    def fmt(self, t, chunk):
        out = []
        if t == "c":
            for b in chunk:
                if b in (7, 8, 9, 10, 11, 12, 13, 0):
                    s = {7: "\\a", 8: "\\b", 9: "\\t", 10: "\\n", 11: "\\v", 12: "\\f", 13: "\\r", 0: "\\0"}[b]
                elif 32 <= b < 127:
                    s = chr(b)
                else:
                    s = f"{b:03o}"
                out.append(" " + s.rjust(3))
            return "".join(out)
        if t == "a":
            for b in chunk:
                b &= 0x7f
                s = self.ASCII[b] if b < 32 else "del" if b == 127 else chr(b)
                out.append(" " + s.rjust(3))
            return "".join(out)
        ty, sz = t[0], int(t[1:])
        w = self.W[t]
        for i in range(0, len(chunk), sz):
            part = chunk[i:i + sz].ljust(sz, b"\0")
            v = int.from_bytes(part, "little", signed=(ty == "d"))
            s = {"o": f"{v:0{(sz * 8 + 2) // 3}o}", "x": f"{v:0{sz * 2}x}", "d": str(v), "u": str(v)}[ty]
            out.append(" " + s.rjust(w))
        return "".join(out)


_reg(Command_od, "od")


class Command_xxd(Base):
    cmd_name = "xxd"

    def run(self):
        o = self.parse("bcdeEgil:o:pPrs:uvahR:", ["bits", "cols", "capitalize", "decimal", "ebcdic", "groupsize", "include",
                                                  "len", "ps", "postscript", "plain", "revert", "seek", "uppercase", "version",
                                                  "help", "autoskip"])
        if o is None:
            return
        opts, names = o
        f = {}
        for k, v in opts:
            f[k] = v
        # option arguments are glued in real xxd ("-c8", "-g 1"): re-scan raw args
        cols, grp, ln, seek = 16, 2, None, 0
        a = list(self.args)
        rest = []
        i = 0
        while i < len(a):
            x = a[i]
            m = re.match(r"^-([cgls])(\d*)$", x)
            if m:
                val = m.group(2)
                if not val and i + 1 < len(a):
                    i += 1
                    val = a[i]
                try:
                    v = int(val, 0)
                except ValueError:
                    v = 0
                if m.group(1) == "c":
                    cols = v
                elif m.group(1) == "g":
                    grp = v
                elif m.group(1) == "l":
                    ln = v
                else:
                    seek = v
            elif x.startswith("-") and len(x) > 1 and x not in ("-p", "-u", "-r", "-i", "-b", "-ps", "-plain", "-v", "-h", "-a", "-e", "-E", "-d"):
                if x in ("--version", "-v"):
                    self.write("xxd 2022-01-14 by Juergen Weigert et al.\n")
                    return
                self.errorWrite(f"xxd: Sorry, unknown option '{x}'\n")
                self.exit_code = 1
                return
            else:
                rest.append(x)
            i += 1
        if "-v" in a or "-version" in a:
            self.write("xxd 2022-01-14 by Juergen Weigert et al.\n")
            return
        plain = "-p" in a or "-ps" in a or "-plain" in a
        upper = "-u" in a
        data = b"".join(d for _, d in self.inputs(rest[:1]) if d is not None)
        data = data[seek:]
        if ln is not None:
            data = data[:ln]
        if "-i" in a:
            name = re.sub(r"\W", "_", rest[0]) if rest else ""
            body = ""
            for j in range(0, len(data), 12):
                body += "  " + ", ".join(f"0x{b:02x}" for b in data[j:j + 12]) + (",\n" if j + 12 < len(data) else "\n")
            self.write(f"unsigned char {name}[] = {{\n{body}}};\nunsigned int {name}_len = {len(data)};\n")
            return
        if plain:
            cols = 30 if cols == 16 else cols
            for j in range(0, len(data), cols):
                h = data[j:j + cols].hex()
                self.write((h.upper() if upper else h) + "\n")
            return
        if "-r" in a:
            return
        for j in range(0, len(data), cols):
            chunk = data[j:j + cols]
            hx = ""
            for k in range(0, cols, grp or cols):
                grpb = chunk[k:k + (grp or cols)]
                h = grpb.hex()
                hx += (h.upper() if upper else h).ljust((grp or cols) * 2 if k + (grp or cols) <= cols else len(grpb) * 2 + 0, " " if False else " ") + " "
            width = sum(((grp or cols) * 2 + 1) for _ in range(0, cols, grp or cols))
            hx = hx.ljust(width)
            txt = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            self.write(f"{seek + j:08x}: {hx} {txt}\n")


_reg(Command_xxd, "xxd")


class Command_seq(Base):
    cmd_name = "seq"

    def run(self):
        a = []
        sep, fmt, equal = "\n", None, False
        i = 0
        args = list(self.args)
        while i < len(args):
            x = args[i]
            if x in ("-w", "--equal-width"):
                equal = True
            elif x in ("-s", "--separator") and i + 1 < len(args):
                i += 1
                sep = args[i]
            elif x.startswith("-s") and len(x) > 2 and not re.match(r"^-\d", x):
                sep = x[2:]
            elif x.startswith("--separator="):
                sep = x.split("=", 1)[1]
            elif x in ("-f", "--format") and i + 1 < len(args):
                i += 1
                fmt = args[i]
            elif x.startswith("--format="):
                fmt = x.split("=", 1)[1]
            elif x == "--version":
                self.write("seq (GNU coreutils) 9.1\n")
                return
            elif x == "--":
                a += args[i + 1:]
                break
            elif x.startswith("-") and not re.match(r"^-[\d.]", x) and len(x) > 1:
                self.errorWrite(f"seq: invalid option -- '{x.lstrip('-')[0]}'\nTry 'seq --help' for more information.\n")
                self.exit_code = 1
                return
            else:
                a.append(x)
            i += 1
        if not a:
            self.errorWrite("seq: missing operand\nTry 'seq --help' for more information.\n")
            self.exit_code = 1
            return
        if len(a) > 3:
            self.errorWrite(f"seq: extra operand '{a[3]}'\nTry 'seq --help' for more information.\n")
            self.exit_code = 1
            return
        vals = []
        for x in a:
            try:
                vals.append(float(x) if re.match(r"^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$", x) else float("x"))
            except ValueError:
                self.errorWrite(f"seq: invalid floating point argument: '{x}'\nTry 'seq --help' for more information.\n")
                self.exit_code = 1
                return
        first, inc, last = (1.0, 1.0, vals[0]) if len(vals) == 1 else (vals[0], 1.0, vals[1]) if len(vals) == 2 else tuple(vals)
        if inc == 0:
            self.errorWrite(f"seq: invalid Zero increment value: '{a[1]}'\nTry 'seq --help' for more information.\n")
            self.exit_code = 1
            return
        dec = max((len(x.split(".")[1].split("e")[0]) if "." in x else 0) for x in a if x is not None)
        isint = dec == 0
        if isint and not fmt and all(v == int(v) and abs(v) < 2 ** 53 for v in (first, inc, last)):
            # round 10: integer fast path (seq 1 200000 was 1.2 s of CPU in the loop below; this is ~20 ms)
            f0, i0, l0 = int(first), int(inc), int(last)
            rng = range(f0, l0 + (1 if i0 > 0 else -1), i0)[:2000001]
            strs = list(map(str, rng))
            if equal:
                w = max((len(x) for x in strs), default=0)
                strs = [x.zfill(w) for x in strs]
            if strs:
                self.write(sep.join(strs) + "\n")
            return
        out = []
        n = 0
        cur = first
        cnt = 0
        while (inc > 0 and cur <= last + 1e-9) or (inc < 0 and cur >= last - 1e-9):
            out.append(cur)
            cnt += 1
            cur = first + cnt * inc
            if cnt > 2000000:
                break
        def f(v):
            if fmt:
                try:
                    return fmt % v
                except Exception:
                    return str(v)
            return str(int(v)) if isint else f"{v:.{dec}f}"
        strs = [f(v) for v in out]
        if equal and not fmt:
            w = max((len(s) for s in strs), default=0)
            strs = [s.rjust(w, "0") if not s.startswith("-") else "-" + s[1:].rjust(w - 1, "0") for s in strs]
        if strs:
            self.write(sep.join(strs) + "\n")


_reg(Command_seq, "seq")


class Command_timeout(Base):
    cmd_name = "timeout"
    keep_open = True

    def run(self):
        a = list(self.args)
        opts = []
        while a and a[0].startswith("-") and a[0] != "-":
            x = a.pop(0)
            if x in ("-s", "-k", "--signal", "--kill-after") and a:
                a.pop(0)
            elif x in ("--preserve-status", "--foreground", "-v", "--verbose") or x.startswith(("--signal=", "--kill-after=", "-s", "-k")):
                pass
            elif x == "--version":
                self.write("timeout (GNU coreutils) 9.1\n")
                self.exit()
                return True
            elif x == "--":
                break
            else:
                self.errorWrite(f"timeout: unrecognized option '{x}'\nTry 'timeout --help' for more information.\n")
                self.exit(125)
                return True
        if len(a) < 2:
            msg = "missing operand" if not a else f"missing operand after '{a[0]}'"
            self.errorWrite(f"timeout: {msg}\nTry 'timeout --help' for more information.\n")
            self.exit(125)
            return True
        dur = a[0]
        m = re.match(r"^(\d+\.?\d*|\.\d+)([smhd]?)$", dur)
        if not m:
            self.errorWrite(f"timeout: invalid time interval '{dur}'\nTry 'timeout --help' for more information.\n")
            self.exit(125)
            return True
        secs = float(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
        cmd, cargs = a[1], a[2:]
        if cmd == "sleep" and cargs and re.match(r"^\d+(\.\d+)?[smhd]?$", cargs[0]):
            sm = re.match(r"^(\d+\.?\d*)([smhd]?)$", cargs[0])
            sl = float(sm.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[sm.group(2)]
            if secs and sl > secs:
                self.callLater(secs, self.exit, 124)
                return True
        cls = self.protocol.getCommand(cmd, self.environ.get("PATH", "/usr/bin:/bin").split(":"), self.cwd)
        if cls is None:
            self.errorWrite(f"timeout: failed to run command '{cmd}': No such file or directory\n")
            self.exit(127)
            return True
        try:  # r11: argv0 + a real deadline for any command
            from cowrie.shell import hh_r11 as _r11
            _r11.run_with_deadline(self, secs, cmd, cls, cargs)
        except ImportError:
            self.exec_command(self.pp, cls, *cargs)
        return True


_reg(Command_timeout, "timeout")


_DNS_NAME = re.compile(r"(?=.{1,253}\.?$)([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\.?")


def _ahost_rows(db, addr, canon):
    """getent ahosts/ahostsv4: one line per socket type, the canonical name only on the first."""
    return [f"{addr:<15} {'STREAM':<6} {canon}", f"{addr:<15} {'DGRAM':<6} ", f"{addr:<15} {'RAW':<6} "]


def _dns_lookup(name, db):
    """Runs in a thread: the host's resolver (= the VCN resolver the fake resolv.conf names)."""
    import socket
    out = {"canon": name.rstrip("."), "v4": [], "v6": []}
    for fam, key in ((socket.AF_INET, "v4"), (socket.AF_INET6, "v6")):
        if key == "v6" and db == "ahostsv4":
            continue
        try:
            for f_, _t, _p, cn, sa in socket.getaddrinfo(name, None, fam, socket.SOCK_STREAM, 0, socket.AI_CANONNAME):
                if cn and key == "v4":
                    out["canon"] = cn
                elif cn and not out["v4"]:
                    out["canon"] = cn
                if sa[0] not in out[key]:
                    out[key].append(sa[0])
        except (OSError, UnicodeError):
            pass
    return out


class Command_getent(Base):
    cmd_name = "getent"

    def _dns(self, db, res, dns):
        from twisted.internet import threads

        state = {"left": len(dns), "done": False}

        def fin():
            if state["done"]:
                return
            state["done"] = True
            for i, _k in dns:
                if res[i] is None:
                    self.exit_code = 2
            try:
                self.write("".join(r + "\n" for rr in res if rr for r in rr))
            finally:
                self.exit()

        def got(r, i, k):
            if r["v4"] or r["v6"]:
                canon = r["canon"]
                if db == "hosts":  # gethostbyname2(AF_INET6) first, then AF_INET (glibc getent)
                    names = canon + ("" if canon == k.rstrip(".") else " " + k.rstrip("."))
                    res[i] = [f"{a:<15} {names}" for a in (r["v6"] or r["v4"])]
                else:  # no global IPv6 here: RFC 6724 puts the IPv4 addresses first
                    rows = []
                    for a in r["v4"] + ([] if db == "ahostsv4" else r["v6"]):
                        rows += _ahost_rows(db, a, "")
                    if rows:
                        rows[0] = rows[0].rstrip() + " " + canon
                    res[i] = rows
            state["left"] -= 1
            if state["left"] <= 0:
                fin()

        for i, k in dns:
            d = threads.deferToThread(_dns_lookup, k, db)
            d.addCallbacks(lambda r, i=i, k=k: got(r, i, k), lambda f, i=i, k=k: got({"v4": [], "v6": []}, i, k))
        reactor.callLater(8, fin)
        return True
    SERV = [("ssh", 22, "tcp"), ("rsync", 873, "tcp"), ("domain", 53, "tcp"), ("domain", 53, "udp"), ("http", 80, "tcp"),
            ("https", 443, "tcp"), ("smtp", 25, "tcp"), ("ntp", 123, "udp"), ("ftp", 21, "tcp"), ("telnet", 23, "tcp"),
            ("mysql", 3306, "tcp"), ("postgresql", 5432, "tcp"), ("imap2", 143, "tcp"), ("pop3", 110, "tcp")]

    def run(self):
        a = [x for x in self.args if not x.startswith("-")]
        if not a:
            self.errorWrite("Usage: getent [OPTION...] database [key ...]\n")
            self.exit_code = 1
            return
        db, keys = a[0], a[1:]
        if db == "passwd":
            rows = [":".join(r) for r in self.passwd_rows()]
            key = lambda ln: (ln.split(":")[0], ln.split(":")[2])  # noqa: E731
        elif db == "group":
            rows = [":".join(r) for r in self.group_rows()]
            key = lambda ln: (ln.split(":")[0], ln.split(":")[2])  # noqa: E731
        elif db == "shadow":
            if not self.is_root:
                self.exit_code = 2
                return
            rows = [ln for ln in self.text("/etc/shadow").splitlines()]
            key = lambda ln: (ln.split(":")[0],)  # noqa: E731
        elif db in ("hosts", "ahosts", "ahostsv4"):
            ip = self.ipaddr()
            ents = []  # (addr, [names]) from the fake /etc/hosts, like glibc's files backend
            try:
                for ln in self.text("/etc/hosts").splitlines():
                    f = ln.split("#", 1)[0].split()
                    if len(f) >= 2:
                        ents.append((f[0], f[1:]))
            except Exception:
                ents = []
            if not ents:
                ents = [("127.0.0.1", ["localhost"]), (ip, [self.host])]
            v4 = db == "ahostsv4"

            def row(addr, names):
                return f"{addr:<15} " + " ".join(names)

            if keys:
                res, dns = [], []
                for k in keys:
                    hit = None
                    if re.match(r"^[0-9.]+$", k) or ":" in k:
                        hit = next((e for e in ents if e[0] == k), None)
                    else:
                        cands = [e for e in ents if k in e[1]]
                        six = [e for e in cands if ":" in e[0]]
                        four = [e for e in cands if ":" not in e[0]]
                        hit = (four or [None])[0] if v4 else ((six or four or [None])[0])
                        if hit is None and k == self.host:
                            hit = (ip, [self.host])
                    if hit is None:
                        if _DNS_NAME.fullmatch(k) and not k.endswith((".local", ".internal", ".lan")):
                            dns.append((len(res), k))  # round 10: files miss -> the VCN resolver (dns in nsswitch)
                            res.append(None)
                        else:
                            self.exit_code = 2
                    else:
                        res.append([row(*hit)] if db == "hosts" else _ahost_rows(db, hit[0], hit[1][0]))
                if dns:
                    return self._dns(db, res, dns)
                self.write("".join(r + "\n" for rr in res if rr for r in rr))
                return
            self.write("".join(row(a, n) + "\n" for a, n in ents if not (v4 and ":" in a)))
            return
        elif db == "services":
            for k in keys:
                hit = [s for s in self.SERV if s[0] == k or str(s[1]) == k.split("/")[0]]
                if not hit:
                    self.exit_code = 2
                for n, p, pr in hit[:1]:
                    self.write(f"{n:<21} {p}/{pr}\n")
            if not keys:
                for n, p, pr in self.SERV:
                    self.write(f"{n:<21} {p}/{pr}\n")
            return
        elif db == "protocols":
            tbl = {"tcp": 6, "udp": 17, "icmp": 1, "ip": 0}
            for k in keys:
                if k in tbl:
                    self.write(f"{k:<21} {tbl[k]} {k.upper()}\n")
                else:
                    self.exit_code = 2
            return
        else:
            self.errorWrite(f"Unknown database: {db}\nTry `getent --help' or `getent --usage' for more information.\n")
            self.exit_code = 1
            return
        if not keys:
            self.write("".join(r + "\n" for r in rows))
            return
        for k in keys:
            hit = [r for r in rows if k in key(r)]
            if not hit:
                self.exit_code = 2
            self.write("".join(r + "\n" for r in hit[:1]))


_reg(Command_getent, "getent")


class Command_mktemp(Base):
    cmd_name = "mktemp"

    def run(self):
        o = self.parse("dqtup:", ["directory", "quiet", "tmpdir", "dry-run", "suffix=", "help", "version"])
        if o is None:
            return
        opts, rest = o
        f = dict(opts)
        isdir = "-d" in f or "--directory" in f
        dry = "-u" in f or "--dry-run" in f
        pdir = f.get("-p") or f.get("--tmpdir") or None
        suffix = f.get("--suffix", "")
        tpl = rest[0] if rest else "tmp.XXXXXXXXXX"
        m = re.search(r"X+$", tpl.split("/")[-1] if suffix else tpl)
        if not re.search(r"XXX", tpl):
            if "-q" not in f:
                self.errorWrite(f"mktemp: too few X's in template '{tpl}'\n")
            self.exit_code = 1
            return
        alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        name = re.sub(r"X+$", lambda mm: "".join(random.choice(alpha) for _ in mm.group(0)), tpl) if tpl.endswith("X") or True else tpl
        if not rest or "-t" in f or pdir:
            base = pdir if pdir and pdir is not True else self.environ.get("TMPDIR", "/tmp")
            if rest and "/" in tpl and "-t" in f:
                self.errorWrite(f"mktemp: invalid template, '{tpl}', contains directory separator\n")
                self.exit_code = 1
                return
            path = posixpath.join(base, name + suffix)
        else:
            path = name + suffix
        full = self.ap(path)
        if dry:
            self.write(path + "\n")
            return
        parent = posixpath.dirname(full)
        if not self.fs.isdir(parent):
            if "-q" not in f:
                self.errorWrite(f"mktemp: failed to create {'directory' if isdir else 'file'} via template '{path}': No such file or directory\n")
            self.exit_code = 1
            return
        if isdir:
            try:
                self.fs.mkdir(full, self.uid, self.user.get("gid", 0), 4096, 0o40700)
            except Exception:
                self.exit_code = 1
                return
        else:
            self.put_file(full, b"", 0o100600)
        self.write(path + "\n")


_reg(Command_mktemp, "mktemp")


# =====================================================================================================
# dpkg / dpkg-query / sysctl / lscpu / nproc / vmstat / watch / tty
# =====================================================================================================
def _pkgs_from_fallback():
    out = []
    for ln in PACKAGES_TXT.strip().splitlines():
        p = ln.split("|")
        if len(p) >= 4:
            out.append(dict(name=p[0], ver=p[1], arch=p[2], desc=p[3], status="install ok installed", extra={}))
    return out


class DpkgBase(Base):
    def packages(self):
        txt = self.text("/var/lib/dpkg/status")
        res = []
        if txt.strip():
            for blk in re.split(r"\n\n+", txt.strip()):
                d = {}
                last = None
                for ln in blk.splitlines():
                    if ln[:1] in " \t" and last:
                        d[last] += "\n" + ln
                    elif ":" in ln:
                        k, v = ln.split(":", 1)
                        d[k] = v.strip()
                        last = k
                if "Package" in d:
                    res.append(dict(name=d["Package"], ver=d.get("Version", ""), arch=d.get("Architecture", "amd64"),
                                    desc=d.get("Description", "").split("\n")[0], status=d.get("Status", "install ok installed"),
                                    extra=d))
        if not res:
            res = _pkgs_from_fallback()
        return sorted(res, key=lambda p: p["name"])

    def match(self, pkgs, pats):
        if not pats:
            return pkgs, []
        out, missing = [], []
        for pt in pats:
            nm, _, arch = pt.partition(":")
            hit = [p for p in pkgs if fnmatch.fnmatchcase(p["name"], nm) and (not arch or arch in (p["arch"], "all"))]
            if not hit:
                missing.append(pt)
            for h in hit:
                if h not in out:
                    out.append(h)
        return out, missing

    def abbrev(self, st: str) -> str:
        w, _, s = st.split(" ")[0], 0, st.split(" ")[-1]
        a = {"install": "i", "deinstall": "r", "purge": "p", "hold": "h", "unknown": "u"}.get(w, "i")
        b = {"installed": "i", "not-installed": "n", "config-files": "c", "unpacked": "U", "half-installed": "H"}.get(s, "i")
        return a + b + " "


class Command_dpkg_query(DpkgBase):
    cmd_name = "dpkg-query"

    def run(self):
        o = self.parse("lWsLSf:", ["list", "show", "status", "listfiles", "search", "showformat=", "version", "help",
                                   "control-path", "print-avail", "no-pager"])
        if o is None:
            return
        opts, pats = o
        f = {}
        for k, v in opts:
            f[k] = v
        if "--version" in f:
            self.write("Debian 'dpkg-query' package management program version 1.21.22 (amd64).\n")
            return
        if not f or "--help" in f:
            self.errorWrite("Usage: dpkg-query [<option> ...] <command>\n\nCommands:\n  -l|--list [<pattern> ...]       List packages concisely.\n"
                            "  -s|--status [<package> ...]     Display package status details.\n  -L|--listfiles <package> ...    List files 'owned' by package(s).\n"
                            "  -S|--search <pattern> ...       Find package(s) owning file(s).\n  -W|--show [<pattern> ...]       Show information on package(s).\n")
            self.exit_code = 2 if not f else 0
            return
        return Dpkg.dispatch(self, f, pats, query=True)


class Command_dpkg(DpkgBase):
    cmd_name = "dpkg"

    def run(self):
        a = list(self.args)
        o = self.parse("lsLSPWiIrpEGBCcgf:xXV", ["list", "status", "listfiles", "search", "install", "remove", "purge", "configure",
                                               "get-selections", "set-selections", "print-architecture", "print-foreign-architectures",
                                               "version", "help", "audit", "verify", "force-all=", "force-depends", "unpack", "ignore-depends=",
                                               "clear-avail", "show", "showformat=", "compare-versions", "configure", "no-pager",
                                               "add-architecture", "assert-multi-arch", "extract", "contents", "info", "field",
                                               "yes", "dry-run", "simulate", "no-act", "force-confnew", "force-confold", "force-overwrite",
                                               "force-confdef", "force-confmiss", "refuse-downgrade", "root=", "instdir=", "admindir=",
                                               "pending", "triggers-only", "update-avail", "merge-avail"])
        if o is None:
            return
        opts, pats = o
        f = {}
        for k, v in opts:
            f[k] = v
        if "--version" in f:
            self.write("Debian 'dpkg' package management program version 1.21.22 (amd64).\nThis is free software; see the GNU General Public License version 2 or\nlater for copying conditions. There is NO warranty.\n")
            return
        if not f and not pats:
            self.errorWrite("Type dpkg --help for help about installing and deinstalling packages [*];\n"
                            "Use 'apt' or 'aptitude' for user-friendly package management;\n"
                            "Type dpkg -Dhelp for a list of dpkg debug flag values;\n"
                            "Type dpkg --force-help for a list of forcing options;\n"
                            "Type dpkg-deb --help for help about manipulating *.deb files;\n\n"
                            "Options marked [*] produce a lot of output - pipe it through 'less' or 'more' !\n")
            return
        if "--print-architecture" in f:
            self.write("amd64\n")
            return
        if "--print-foreign-architectures" in f:
            return
        if "--get-selections" in f:
            for p in self.packages():
                self.write(f"{p['name']}\t\t\t\t\tinstall\n")
            return
        if f.keys() & {"-i", "--install", "-r", "--remove", "-P", "--purge", "--configure", "--unpack", "--set-selections",
                       "--add-architecture", "--clear-avail"}:
            if not self.is_root:
                self.errorWrite("dpkg: error: requested operation requires superuser privilege\n")
                self.exit_code = 2
                return
            if "-i" in f or "--install" in f or "--unpack" in f:
                if not pats:
                    self.errorWrite("dpkg: error: --install needs at least one package archive file argument\n\nType dpkg --help for help about installing and deinstalling packages [*];\n")
                    self.exit_code = 2
                    return
                for pt in pats:
                    if not self.fs.exists(self.ap(pt)):
                        self.errorWrite(f"dpkg: error: cannot access archive '{pt}': No such file or directory\n")
                        self.exit_code = 2
                        return
                self.errorWrite(f"dpkg: error: dpkg-deb: error: '{pats[0]}' is not a Debian format archive\n" if False else
                                f"dpkg-deb: error: '{pats[0]}' is not a Debian format archive\n"
                                f"dpkg: error processing archive {pats[0]} (--install):\n dpkg-deb --control subprocess returned error exit status 2\n"
                                "Errors were encountered while processing:\n " + pats[0] + "\n")
                self.exit_code = 1
                return
            names = pats
            have = {p["name"] for p in self.packages()}
            for nm in names:
                if nm not in have:
                    self.errorWrite(f"dpkg: warning: ignoring request to remove {nm} which isn't installed\n")
            return
        if "--verify" in f or "-V" in f:
            return _dpkg_verify(self, pats)
        if "--audit" in f or "-C" in f:
            return
        if "-p" in f or "--print-avail" in f:
            for pt in pats or [""]:
                self.errorWrite(f"dpkg-query: package '{pt}' is not available\n"
                                "Use dpkg --info (= dpkg-deb --info) to examine archive files.\n")
            self.exit_code = 1
            return
        if "--compare-versions" in f:
            return
        return Dpkg.dispatch(self, f, pats, query=False)


class Dpkg:
    @staticmethod
    def dispatch(self, f, pats, query):
        pk = self.packages()
        if "-l" in f or "--list" in f:
            sel, missing = self.match(pk, pats)
            for m in missing:
                self.errorWrite(f"dpkg-query: no packages found matching {m}\n")
            if missing and not sel:
                self.exit_code = 1
                return
            if missing:
                self.exit_code = 1
            cols = self.cols()
            if self.has_pty is False and not self.environ.get("COLUMNS"):
                cols = 80
            nw = min(max([len(p["name"]) for p in sel] + [4]), 25 + (cols - 80) // 4)
            vw = min(max([len(p["ver"]) for p in sel] + [7]), 20 + (cols - 80) // 4)
            aw = max([len(p["arch"]) for p in sel] + [12])
            dw = max(cols - 4 - nw - vw - aw - 3, 1)
            hdr = ("Desired=Unknown/Install/Remove/Purge/Hold\n| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n"
                   "|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n")
            self.write(hdr)
            self.write("||/ " + "Name".ljust(nw) + " " + "Version".ljust(vw) + " " + "Architecture".ljust(aw) + " Description\n")
            self.write("+++-" + "=" * nw + "-" + "=" * vw + "-" + "=" * aw + "-" + "=" * dw + "\n")
            for p in sel:
                self.write(self.abbrev(p["status"]) + " " + p["name"][:nw].ljust(nw) + " " + p["ver"][:vw].ljust(vw) + " "
                           + p["arch"].ljust(aw) + " " + p["desc"][:dw] + "\n")
            return
        if "-W" in f or "--show" in f:
            sel, missing = self.match([p for p in pk if p["status"].endswith("installed")], pats)
            fmt = (f.get("-f") or f.get("--showformat") or "${binary:Package}\t${Version}\n").lstrip("=")
            for m in missing:
                self.errorWrite(f"dpkg-query: no packages found matching {m}\n")
            if missing:
                self.exit_code = 1
            for p in sel:
                self.write(self.render(fmt, p))
            return
        if "-s" in f or "--status" in f:
            for pt in pats:
                hit = [p for p in pk if p["name"] == pt.split(":")[0]]
                if not hit:
                    self.errorWrite(f"dpkg-query: package '{pt}' is not installed and no information is available\n"
                                    "Use dpkg --info (= dpkg-deb --info) to examine archive files.\n")
                    self.exit_code = 1
                    continue
                self.write(self.status_block(hit[0]) + "\n")
            return
        if "-L" in f or "--listfiles" in f:
            for pt in pats:
                hit = [p for p in pk if p["name"] == pt.split(":")[0]]
                if not hit:
                    self.errorWrite(f"dpkg-query: package '{pt}' is not installed\n"
                                    "Use dpkg --contents (= dpkg-deb --contents) to list archive files contents.\n")
                    self.exit_code = 1
                    continue
                lst = _dpkg_list(self, hit[0]["name"])
                if lst:
                    self.write(lst if lst.endswith("\n") else lst + "\n")
                else:
                    self.write(f"Package '{hit[0]['name']}' does not contain any files (!)\n")
            return
        if "-S" in f or "--search" in f:
            if not pats:
                self.errorWrite("dpkg-query: error: --search needs at least one file name pattern argument\n\n"
                                "Use --help for help about querying packages.\n")
                self.exit_code = 2
                return
            idx = _dpkg_index(self)
            for pt in pats:
                if any(ch in pt for ch in "*?["):
                    test = lambda x, pt=pt: fnmatch.fnmatchcase(x, pt if pt.startswith(("/", "*")) else "*" + pt)
                elif pt.startswith("/"):
                    q = posixpath.normpath(pt)
                    test = lambda x, q=q: x == q
                else:
                    test = lambda x, pt=pt: pt in x
                hits = [(path, owners) for path, owners in idx.items() if test(path)]
                if not hits:
                    self.errorWrite(f"dpkg-query: no path found matching pattern {pt}\n")
                    self.exit_code = 1
                    continue
                for path, owners in hits:
                    self.write(f"{', '.join(owners)}: {path}\n")
            return
        self.errorWrite("dpkg: error: need an action option\n\nType dpkg --help for help about installing and deinstalling packages [*];\n")
        self.exit_code = 2

    @staticmethod
    def _unused():
        pass


def _render(self, fmt: str, p) -> str:
    fmt = fmt.replace("\\n", "\n").replace("\\t", "\t")
    ex = p.get("extra") or {}
    vals = {"Package": p["name"], "binary:Package": p["name"], "Version": p["ver"], "Architecture": p["arch"],
            "Status": p["status"], "db:Status-Abbrev": self.abbrev(p["status"]), "Description": p["desc"],
            "binary:Summary": p["desc"], "Installed-Size": ex.get("Installed-Size", "100"),
            "Maintainer": ex.get("Maintainer", "Debian Maintainers <debian@lists.debian.org>"),
            "Section": ex.get("Section", "misc"), "Priority": ex.get("Priority", "optional"), "Source": ex.get("Source", p["name"]),
            "Homepage": ex.get("Homepage", "")}
    return re.sub(r"\$\{([^}]+)\}", lambda m: vals.get(m.group(1).split(";")[0], ""), fmt)


def _status_block(self, p) -> str:
    ex = p.get("extra") or {}
    if ex:
        keys = ["Package", "Status", "Priority", "Section", "Installed-Size", "Maintainer", "Architecture", "Multi-Arch", "Source",
                "Version", "Replaces", "Provides", "Depends", "Pre-Depends", "Recommends", "Suggests", "Breaks", "Conflicts",
                "Conffiles", "Description", "Homepage"]
        out = []
        for k in keys:
            if k in ex:
                out.append(f"{k}: {ex[k]}")
        return "\n".join(out)
    h = int(_md5(p["name"])[:6], 16)
    return (f"Package: {p['name']}\nStatus: {p['status']}\nPriority: optional\nSection: misc\nInstalled-Size: {200 + h % 4000}\n"
            f"Maintainer: Debian Maintainers <debian-devel@lists.debian.org>\nArchitecture: {p['arch']}\nVersion: {p['ver']}\n"
            f"Description: {p['desc']}")

_DPKG_IDX: dict = {}


def _dpkg_list(self, name):
    """/var/lib/dpkg/info/<name>[:amd64].list as text ('' if dpkg has none)."""
    for fn in (f"{name}.list", f"{name}:amd64.list"):
        t = self.text(f"/var/lib/dpkg/info/{fn}")
        if t:
            return t
    return ""


def _dpkg_names(self):
    d = self.node("/var/lib/dpkg/info")
    if not d or not isinstance(d[F.A_CONTENTS], list):
        return []
    return sorted(c[F.A_NAME] for c in d[F.A_CONTENTS] if c[F.A_NAME].endswith(".list"))


def _dpkg_index(self):
    """path -> [owning packages], in .list order (= what dpkg -S searches), built once per fs."""
    key = id(self.protocol.fs.fs) if hasattr(self.protocol.fs, "fs") else 0
    if _DPKG_IDX.get("key") == key and _DPKG_IDX.get("idx"):
        return _DPKG_IDX["idx"]
    idx: dict = {}
    for fn in _dpkg_names(self):
        pkg = fn[:-5].split(":")[0]
        for ln in self.text(f"/var/lib/dpkg/info/{fn}").splitlines():
            if ln and ln != "/.":
                own = idx.setdefault(ln, [])
                if pkg not in own:
                    own.append(pkg)
    _DPKG_IDX.update(key=key, idx=idx)
    return idx


def _dpkg_md5(self, path):
    """md5 of what the fake fs serves at path; None = missing, '' = cannot tell (no contents: treat as intact)."""
    n = self.node(path, follow=True)
    if n is None:
        return None
    if n[F.A_TYPE] != F.T_FILE:
        return ""
    real = n[F.A_REALFILE] if len(n) > F.A_REALFILE else None
    if isinstance(real, str) and "realism/rootfs/" in real:
        return ""  # unpacked from the .deb and never touched
    if not real and not isinstance(n[F.A_CONTENTS], bytes) and not self.read(path):
        return ""
    return hashlib.md5(self.read(path) or b"").hexdigest()


def _dpkg_verify(self, pats):
    pk = self.packages()
    if pats:
        names = []
        for pt in pats:
            hit = [p for p in pk if p["name"] == pt.split(":")[0]]
            if not hit:
                self.errorWrite(f"dpkg: package '{pt}' is not installed\n")
                self.exit_code = 1
                continue
            names.append(hit[0])
    else:
        names = [p for p in pk if p["status"].endswith(" installed")]
    bad = False
    for p in names:
        name = p["name"]
        conf = {}
        for ln in (p.get("extra") or {}).get("Conffiles", "").splitlines():
            f_ = ln.split()
            if len(f_) >= 2 and f_[0].startswith("/") and "obsolete" not in f_[2:]:
                conf[f_[0]] = f_[1]
        sums = ""
        for fn in (f"{name}.md5sums", f"{name}:amd64.md5sums"):
            sums = self.text(f"/var/lib/dpkg/info/{fn}")
            if sums:
                break
        for ln in sums.splitlines():
            m, _, rel = ln.partition("  ")
            if len(m) != 32 or not rel:
                continue
            path = "/" + rel
            if m == hashlib.md5(("pkgfile:" + name + path).encode()).hexdigest():
                continue  # no .deb behind this package's list
            got = _dpkg_md5(self, path)
            if got is None:
                self.write(f"missing     {path}\n")
                bad = True
            elif got and got != m:
                self.write(f"??5??????   {path}\n")
                bad = True
        for path, m in conf.items():
            n = self.node(path, follow=True)
            if n is None:
                self.write(f"missing   c {path}\n")
                bad = True
                continue
            got = hashlib.md5(self.read(path) or b"").hexdigest()
            if m != "newconffile" and got != m:
                self.write(f"??5?????? c {path}\n")
                bad = True
    if bad:
        self.exit_code = 1


DpkgBase.render = _render
DpkgBase.status_block = _status_block

_reg(Command_dpkg, "dpkg", ("/usr/bin", "/bin"))
_reg(Command_dpkg_query, "dpkg-query", ("/usr/bin", "/bin"))


# round 8: openssl (Debian 12: ca-certificates depends on it). Version = dpkg libssl3/openssl 3.0.20-1~deb12u2 = ssh -V.
OPENSSL_VER = "OpenSSL 3.0.20 7 Apr 2026"


class Command_openssl(Base):
    cmd_name = "openssl"
    DIGESTS = {"md5": "MD5", "sha1": "SHA1", "sha224": "SHA2-224", "sha256": "SHA2-256", "sha384": "SHA2-384",
               "sha512": "SHA2-512"}
    HELP = ("help:\n\nStandard commands\n"
            "asn1parse         ca                ciphers           cmp               \n"
            "cms               crl               crl2pkcs7         dgst              \n"
            "dhparam           dsa               dsaparam          ec                \n"
            "ecparam           enc               engine            errstr            \n"
            "fipsinstall       gendsa            genpkey           genrsa            \n"
            "help              info              kdf               list              \n"
            "mac               nseq              ocsp              passwd            \n"
            "pkcs12            pkcs7             pkcs8             pkey              \n"
            "pkeyparam         pkeyutl           prime             rand              \n"
            "rehash            req               rsa               rsautl            \n"
            "s_client          s_server          s_time            sess_id           \n"
            "smime             speed             spkac             srp               \n"
            "storeutl          ts                verify            version           \n"
            "x509              \n\nMessage Digest commands (see the `dgst' command for more details)\n"
            "blake2b512        blake2s256        md4               md5               \n"
            "rmd160            sha1              sha224            sha256            \n"
            "sha3-224          sha3-256          sha3-384          sha3-512          \n"
            "sha384            sha512            sha512-224        sha512-256        \n"
            "shake128          shake256          sm3               \n")

    def run(self):
        a = list(self.args)
        if not a:
            self.write("OpenSSL> ")
            return
        sub, rest = a[0], a[1:]
        if sub == "version":
            if "-a" in rest:
                self.write(f"{OPENSSL_VER} (Library: {OPENSSL_VER})\nbuilt on: Tue Apr  7 18:21:44 2026 UTC\n"
                           "platform: debian-amd64\noptions:  bn(64,64)\n"
                           "compiler: gcc -fPIC -pthread -m64 -Wa,--noexecstack -Wall -fzero-call-used-regs=used-gpr "
                           "-DOPENSSL_TLS_SECURITY_LEVEL=2 -Wa,--noexecstack -g -O2 -ffile-prefix-map=/build/reproducible-path/openssl-3.0.20=. "
                           "-fstack-protector-strong -Wformat -Werror=format-security -DOPENSSL_USE_NODELETE -DL_ENDIAN "
                           "-DOPENSSL_PIC -DOPENSSL_BUILDING_OPENSSL -DNDEBUG -Wdate-time -D_FORTIFY_SOURCE=2\n"
                           'OPENSSLDIR: "/usr/lib/ssl"\nENGINESDIR: "/usr/lib/x86_64-linux-gnu/engines-3"\n'
                           'MODULESDIR: "/usr/lib/x86_64-linux-gnu/ossl-modules"\nSeeding source: os-specific\n'
                           "CPUINFO: OPENSSL_ia32cap=0xfeda32235f8bffff:0x21cbfbb\n")
            elif "-v" in rest or not rest:
                self.write(f"{OPENSSL_VER} (Library: {OPENSSL_VER})\n")
            else:
                self.write(f"{OPENSSL_VER} (Library: {OPENSSL_VER})\n")
            return
        if sub in ("help", "-help", "--help"):
            self.errorWrite(self.HELP)
            return
        if sub == "rand":
            enc, n = None, None
            for x in rest:
                if x in ("-hex", "-base64"):
                    enc = x
                elif x.isdigit():
                    n = int(x)
            if n is None:
                self.errorWrite("rand: Missing num argument\nrand: Use -help for summary.\n")
                self.exit_code = 1
                return
            data = random.SystemRandom().randbytes(min(n, 1 << 20))
            if enc == "-hex":
                self.write(data.hex() + "\n")
            elif enc == "-base64":
                b = _b64.b64encode(data).decode()
                self.write("".join(b[i:i + 64] + "\n" for i in range(0, len(b), 64)))
            else:
                self.writeBytes(data) if hasattr(self, "writeBytes") else self.write(data.decode("latin-1"))
            return
        if sub in self.DIGESTS or sub == "dgst":
            algo = sub if sub != "dgst" else "sha256"
            files, rev = [], False
            for x in rest:
                if x.startswith("-") and x[1:] in self.DIGESTS:
                    algo = x[1:]
                elif x == "-r":
                    rev = True
                elif not x.startswith("-"):
                    files.append(x)
            for name, data in self.inputs(files, "stdin"):
                if data is None:
                    continue
                h = hashlib.new(algo, data).hexdigest()
                if rev:
                    self.write(f"{h} *{name}\n")
                elif not files:
                    self.write(f"{self.DIGESTS[algo]}(stdin)= {h}\n")
                else:
                    self.write(f"{self.DIGESTS[algo]}({name})= {h}\n")
            return
        if sub == "passwd":
            alg = "1"
            pw = [x for x in rest if not x.startswith("-")]
            for x in rest:
                if x in ("-1", "-5", "-6"):
                    alg = x[1:]
            salt = "".join(random.choice("./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz") for _ in range(16 if alg != "1" else 8))
            try:
                import crypt as _crypt
                for w in pw or [""]:
                    self.write(_crypt.crypt(w, f"${alg}${salt}$") + "\n")
            except Exception:
                self.errorWrite("passwd: Can't read password\n")
                self.exit_code = 1
            return
        if sub == "enc" and ("-base64" in rest or "-a" in rest) and not any(x.startswith("-aes") for x in rest):
            data = bytes(self.input_data or b"")
            if "-d" in rest:
                try:
                    self.write(_b64.b64decode(b"".join(data.split())).decode("latin-1"))
                except Exception:
                    self.errorWrite("bad decrypt\n")
                    self.exit_code = 1
            else:
                b = _b64.b64encode(data).decode()
                self.write("".join(b[i:i + 64] + "\n" for i in range(0, len(b), 64)))
            return
        known = {"asn1parse", "ca", "ciphers", "cmp", "cms", "crl", "crl2pkcs7", "dhparam", "dsa", "dsaparam", "ec", "ecparam",
                 "enc", "engine", "errstr", "gendsa", "genpkey", "genrsa", "info", "kdf", "list", "mac", "nseq", "ocsp",
                 "pkcs12", "pkcs7", "pkcs8", "pkey", "pkeyparam", "pkeyutl", "prime", "rehash", "req", "rsa", "rsautl",
                 "s_client", "s_server", "s_time", "sess_id", "smime", "speed", "spkac", "srp", "storeutl", "ts", "verify", "x509"}
        if sub in known:
            if sub == "s_client":
                self.errorWrite("Connecting to 0.0.0.0\n40B7F2E1C17F0000:error:8000006F:system library:BIO_connect:Connection refused:"
                                "../crypto/bio/bio_sock2.c:114:calling connect()\n"
                                "40B7F2E1C17F0000:error:10000067:BIO routines:BIO_connect:connect error:../crypto/bio/bio_sock2.c:116:\n"
                                "connect:errno=111\n")
            else:
                self.errorWrite(f"{sub}: Use -help for summary.\n")
            self.exit_code = 1
            return
        self.errorWrite(f"Invalid command '{sub}'; type \"help\" for a list.\n")
        self.exit_code = 1


_reg(Command_openssl, "openssl", ("/usr/bin",))


class Command_sysctl(Base):
    cmd_name = "sysctl"
    sbin_only = True

    def table(self):
        krel, kver = self.kernel()
        build = kver or KERNEL_FALLBACK[1]
        d = {}
        for k, v in SYSCTL.items():
            d[k] = v.replace("{host}", self.host).replace("{krel}", krel).replace("{kver}", build).replace("{bootid}", str(_uuid.UUID(hex=self.boot_id()))) \
                .replace("{randuuid}", str(_uuid.uuid4()))
        d["kernel.hostname"] = self.host
        d["kernel.osrelease"] = krel
        d["kernel.ostype"] = "Linux"
        d["kernel.domainname"] = "(none)"
        d["net.ipv4.conf.all.arp_ignore"] = "0"
        st = self.protocol.__dict__.get("_sysctl", {})
        d.update(st)
        return d

    def run(self):
        o = self.parse("aAXnNeqwpVh", ["all", "binary", "ignore", "names", "values", "system", "write", "quiet", "pattern=",
                                       "load=", "version", "help", "deprecated", "dry-run", "noerror", "no-pager"])
        if o is None:
            return
        opts, args = o
        f = {k for k, _ in opts}
        if "-V" in f or "--version" in f:
            self.write("sysctl from procps-ng 4.0.2\n")
            return
        tbl = self.table()
        if "-a" in f or "--all" in f or "-A" in f or "-X" in f:
            if not self.is_root:
                pass
            for k in sorted(tbl):
                self.write(f"{k} = {tbl[k]}\n")
            return
        if "-p" in f or "--system" in f or "--load" in f:
            if not self.is_root:
                self.errorWrite("sysctl: permission denied on key 'kernel.sysrq'\n" if False else "")
            return
        if not args:
            self.errorWrite("sysctl: no variables specified\nTry `sysctl --help' for more information.\n")
            self.exit_code = 255
            return
        for a in args:
            if "=" in a:
                k, v = a.split("=", 1)
                k = k.replace("/", ".")
                if k not in tbl:
                    self.errorWrite(f"sysctl: cannot stat /proc/sys/{k.replace('.', '/')}: No such file or directory\n")
                    self.exit_code = 255
                    continue
                if not self.is_root:
                    self.errorWrite(f"sysctl: permission denied on key '{k}'\n")
                    self.exit_code = 255
                    continue
                self.protocol.__dict__.setdefault("_sysctl", {})[k] = v
                self.write(f"{k} = {v}\n" if "-q" not in f else "")
                continue
            k = a.replace("/", ".")
            if k not in tbl:
                if "-e" not in f and "--ignore" not in f:
                    self.errorWrite(f"sysctl: cannot stat /proc/sys/{k.replace('.', '/')}: No such file or directory\n")
                    self.exit_code = 255
                continue
            if k in ("kernel.random.uuid",):
                tbl[k] = str(_uuid.uuid4())
            if k in ("net.ipv4.tcp_wmem",) or True:
                pass
            if "-n" in f or "--values" in f:
                self.write(tbl[k] + "\n")
            elif "-N" in f or "--names" in f:
                self.write(k + "\n")
            else:
                self.write(f"{k} = {tbl[k]}\n")


_reg(Command_sysctl, "sysctl", ("/usr/sbin", "/sbin"))


class Command_lscpu(Base):
    cmd_name = "lscpu"

    def info(self):
        txt = self.text("/proc/cpuinfo")
        blocks = [b for b in re.split(r"\n\n+", txt.strip()) if "processor" in b]
        d = {}
        for ln in (blocks[0].splitlines() if blocks else []):
            if ":" in ln:
                k, v = ln.split(":", 1)
                d[k.strip()] = v.strip()
        d["_n"] = max(len(blocks), 1)
        return d

    def run(self):
        o = self.parse("abBCeJpxhVs:", ["all", "online", "offline", "parse", "extended", "json", "version", "help", "caches",
                                        "hex", "output=", "sysroot=", "physical", "bytes", "summary"])
        if o is None:
            return
        opts, _ = o
        f = {k for k, _ in opts}
        if "-V" in f or "--version" in f:
            self.write("lscpu from util-linux 2.38.1\n")
            return
        d = self.info()
        n = d["_n"]
        model = d.get("model name", "Intel(R) Xeon(R) CPU E5-2673 v4 @ 2.30GHz")
        flags = d.get("flags", "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx lm constant_tsc rep_good nopl xtopology cpuid pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand hypervisor lahf_lm abm")
        mhz = d.get("cpu MHz", "2399.998")
        cache = d.get("cache size", "40960 KB")
        csz = int(re.match(r"\d+", cache).group(0)) if re.match(r"\d+", cache) else 35840
        lst = "0" if n == 1 else f"0-{n - 1}"
        rows = [("Architecture:", "x86_64"), ("CPU op-mode(s):", "32-bit, 64-bit"), ("Address sizes:", "40 bits physical, 48 bits virtual"),
                ("Byte Order:", "Little Endian"), ("CPU(s):", str(n)), ("On-line CPU(s) list:", lst),
                ("Vendor ID:", d.get("vendor_id", "GenuineIntel")), ("Model name:", model),
                ("CPU family:", d.get("cpu family", "6")), ("Model:", d.get("model", "79")),
                ("Thread(s) per core:", "1"), ("Core(s) per socket:", str(n)), ("Socket(s):", "1"),
                ("Stepping:", d.get("stepping", "1")), ("BogoMIPS:", d.get("bogomips", "4799.99")), ("Flags:", flags),
                ("Hypervisor vendor:", "KVM"), ("Virtualization type:", "full"),
                ("L1d cache:", f"{32 * n} KiB ({n} instance{'s' if n > 1 else ''})"),
                ("L1i cache:", f"{32 * n} KiB ({n} instance{'s' if n > 1 else ''})"),
                ("L2 cache:", f"{256 * n} KiB ({n} instance{'s' if n > 1 else ''})"),
                ("L3 cache:", f"{csz // 1024} MiB (1 instance)"), ("NUMA node(s):", "1"), ("NUMA node0 CPU(s):", lst),
                ("Vulnerability Itlb multihit:", "KVM: Mitigation: VMX unsupported"), ("Vulnerability L1tf:", "Mitigation; PTE Inversion"),
                ("Vulnerability Mds:", "Mitigation; Clear CPU buffers; SMT Host state unknown"),
                ("Vulnerability Meltdown:", "Mitigation; PTI"),
                ("Vulnerability Spec store bypass:", "Mitigation; Speculative Store Bypass disabled via prctl"),
                ("Vulnerability Spectre v1:", "Mitigation; usercopy/swapgs barriers and __user pointer sanitization"),
                ("Vulnerability Spectre v2:", "Mitigation; Retpolines, IBPB conditional, IBRS_FW, STIBP disabled, RSB filling, PBRSB-eIBRS Not affected"),
                ("Vulnerability Srbds:", "Not affected"), ("Vulnerability Tsx async abort:", "Not affected")]
        w = max(len(k) for k, _ in rows) + 1
        for k, v in rows:
            self.write(f"{k:<{w}} {v}\n" if False else f"{k:<32} {v}\n")


_reg(Command_lscpu, "lscpu")


class Command_nproc(Base):
    cmd_name = "nproc"

    def run(self):
        o = self.parse("", ["all", "ignore=", "version", "help"])
        if o is None:
            return
        opts, _ = o
        if any(k == "--version" for k, _ in opts):
            self.write("nproc (GNU coreutils) 9.1\n")
            return
        n = Command_lscpu.info(self)["_n"]
        for k, v in opts:
            if k == "--ignore" and v.isdigit():
                n = max(1, n - int(v))
        self.write(f"{n}\n")


_reg(Command_nproc, "nproc")


class Command_vmstat(Base):
    cmd_name = "vmstat"
    keep_open = True

    def row(self, first, w):
        total, free, cache, avail = MEM_KB
        buff = 94528
        r = random.Random(int(time.time() * 1000) if not first else _md5(self.host)[:6])
        if first:
            sample = (0, 0, 0, free, buff, cache - buff, 0, 0, 38, 14, 91, 120, 1, 1, 98, 0, 0)
            return sample
        return (r.choice([0, 0, 0, 1]), 0, 0, free - r.randint(0, 40), buff, cache - buff + r.randint(0, 4), 0, 0,
                r.choice([0, 0, 0, 4]), r.choice([0, 0, 12, 36]), 80 + r.randint(0, 40), 110 + r.randint(0, 60),
                r.choice([0, 1, 1, 2]), r.choice([0, 0, 1]), 98 - r.randint(0, 2), 0, 0)

    def fmt(self, v):
        return "%2d %2d %6d %6d %6d %6d %4d %4d %5d %5d %4d %4d %2d %2d %2d %2d %2d" % (v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8], v[9], v[10], v[11], v[12], v[13], v[14], v[15], v[16])

    def run(self):
        a = [x for x in self.args if not x.startswith("-")]
        flags = [x for x in self.args if x.startswith("-")]
        if "-V" in flags or "--version" in flags:
            self.write("vmstat from procps-ng 4.0.2\n")
            self.exit()
            return True
        if "-s" in flags:
            t, fr, ca, av = MEM_KB
            self.write(f"{t:>13} K total memory\n{t - fr - ca:>13} K used memory\n{ca + 120000:>13} K active memory\n{ca // 2:>13} K inactive memory\n"
                       f"{fr:>13} K free memory\n{94528:>13} K buffer memory\n{ca - 94528:>13} K swap cache\n{0:>13} K total swap\n"
                       f"{0:>13} K used swap\n{0:>13} K free swap\n")
            self.exit()
            return True
        hdr = ("procs -----------memory---------- ---swap-- -----io---- -system-- ------cpu-----\n"
               " r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st\n")
        self.write(hdr)
        self.write(self.fmt(self.row(True, 0)) + "\n")
        delay = int(a[0]) if a and a[0].isdigit() else 0
        count = int(a[1]) if len(a) > 1 and a[1].isdigit() else (None if delay else 1)
        if not delay or count == 1:
            self.exit()
            return True
        self.left = (count - 1) if count else None
        self.delay = delay
        self.callLater(delay, self.tick)
        return True

    def tick(self):
        self.write(self.fmt(self.row(False, 0)) + "\n")
        if self.left is not None:
            self.left -= 1
            if self.left <= 0:
                self.exit()
                return
        self.callLater(self.delay, self.tick)


_reg(Command_vmstat, "vmstat", ("/usr/bin", "/bin"))


class Command_watch(Base):
    cmd_name = "watch"
    keep_open = True

    def run(self):
        a = list(self.args)
        interval = 2.0
        while a and a[0].startswith("-"):
            x = a.pop(0)
            if x in ("-n", "--interval") and a:
                try:
                    interval = float(a.pop(0))
                except ValueError:
                    self.errorWrite("watch: failed to parse argument: 'x'\n")
                    self.exit(1)
                    return True
            elif x.startswith("-n") and len(x) > 2:
                interval = float(x[2:]) if x[2:].replace(".", "").isdigit() else interval
            elif x in ("-v", "--version"):
                self.write("watch from procps-ng 4.0.2\n")
                self.exit()
                return True
            elif x == "--":
                break
        if not a:
            self.errorWrite("\nUsage: watch [options] command\n\nOptions:\n  -b, --beep             beep if command has a non-zero exit\n"
                            "  -d, --differences[=<permanent>]\n                         highlight changes between updates\n"
                            "  -n, --interval <secs>  seconds to wait between updates\n\nFor more details see watch(1).\n")
            self.exit(1)
            return True
        line = " ".join(a)
        hdr = f"Every {interval:.1f}s: {line}"
        stamp = f"{self.host}: {time.strftime('%a %b %d %H:%M:%S %Y', time.gmtime())}"
        pad = max(self.cols() - len(hdr) - len(stamp), 1)
        self.write("\x1b[H\x1b[2J" + hdr + " " * pad + stamp + "\n\n")
        import shlex
        try:
            argv = shlex.split(line)
        except ValueError:
            argv = line.split()
        cls = self.protocol.getCommand(argv[0], self.environ.get("PATH", "/usr/bin:/bin").split(":"), self.cwd)
        if cls is None:
            self.write(f"sh: 1: {argv[0]}: not found\n")
            self.exit(127)
            return True
        try:
            self.pp.argv0 = argv[0]
        except Exception:
            pass
        self.exec_command(self.pp, cls, *argv[1:])
        return True


_reg(Command_watch, "watch")


class Command_tty(Base):
    cmd_name = "tty"

    def run(self):
        if "-s" in self.args:
            self.exit_code = 0 if self.has_pty else 1
            return
        if not self.has_pty:
            self.write("not a tty\n")
            self.exit_code = 1
            return
        try:
            from cowrie.shell import procdyn as _pd
            self.write(f"/dev/{_pd.tty_of(self.protocol)}\n")  # = ps/w/who/SSH_TTY (shared session registry)
        except Exception:
            self.write("/dev/pts/0\n")


_reg(Command_tty, "tty")


# =====================================================================================================
# checksums and text tools (Priority B)
# =====================================================================================================
class ShaSum(Base):
    algo = "sha512"

    def run(self):
        o = self.parse("bctwz", ["binary", "check", "tag", "text", "zero", "quiet", "status", "warn", "strict", "ignore-missing",
                                 "help", "version"])
        if o is None:
            return
        opts, names = o
        f = {k for k, _ in opts}
        if "--version" in f:
            self.write(f"{self.cmd_name} (GNU coreutils) 9.1\n")
            return
        if "-c" in f or "--check" in f:
            bad = fail = 0
            for nm, data in self.inputs(names):
                if data is None:
                    continue
                for ln in data.decode("utf-8", "replace").splitlines():
                    m = re.match(r"^([0-9a-fA-F]+)\s[ *](.+)$", ln)
                    if not m:
                        bad += 1
                        continue
                    p = self.ap(m.group(2))
                    c = self.read(p) if self.fs.exists(p) and not self.fs.isdir(p) else None
                    if c is None:
                        self.errorWrite(f"{self.cmd_name}: {m.group(2)}: No such file or directory\n{m.group(2)}: FAILED open or read\n")
                        fail += 1
                        continue
                    if hashlib.new(self.algo, c).hexdigest() == m.group(1).lower():
                        if "--quiet" not in f and "--status" not in f:
                            self.write(f"{m.group(2)}: OK\n")
                    else:
                        if "--status" not in f:
                            self.write(f"{m.group(2)}: FAILED\n")
                        fail += 1
            if fail:
                if "--status" not in f:
                    self.errorWrite(f"{self.cmd_name}: WARNING: {fail} computed checksum{'s' if fail > 1 else ''} did NOT match\n")
                self.exit_code = 1
            return
        for nm, data in self.inputs(names):
            if data is None:
                continue
            h = hashlib.new(self.algo, data).hexdigest()
            if "--tag" in f:
                self.write(f"{self.algo.upper()} ({nm}) = {h}\n")
            else:
                self.write(f"{h}  {nm}\n")


def _mk_sha(name, algo):
    cls = type(f"Command_{name}", (ShaSum,), {"cmd_name": name, "algo": algo})
    _reg(cls, name)


for _n, _a in (("sha224sum", "sha224"), ("sha384sum", "sha384"), ("sha512sum", "sha512")):
    _mk_sha(_n, _a)


class Command_tac(Base):
    cmd_name = "tac"

    def run(self):
        o = self.parse("brs:", ["before", "regex", "separator=", "help", "version"])
        if o is None:
            return
        opts, names = o
        for nm, data in self.inputs(names):
            if data is None:
                continue
            parts = data.split(b"\n")
            tail = parts.pop() if parts and parts[-1] == b"" else None
            lines = [p + b"\n" for p in parts]
            if tail is None and parts:
                lines[-1] = lines[-1][:-1] + b"\n"
            elif tail is not None:
                pass
            self.writeBytes(b"".join(reversed(lines)))


_reg(Command_tac, "tac")


class Command_rev(Base):
    cmd_name = "rev"

    def run(self):
        for nm, data in self.inputs([a for a in self.args if not a.startswith("-")]):
            if data is None:
                continue
            s = data.decode("utf-8", "replace")
            for ln in s.splitlines():
                self.write(ln[::-1] + "\n")


_reg(Command_rev, "rev", ("/usr/bin", "/bin"))


class Command_fold(Base):
    cmd_name = "fold"

    def run(self):
        o = self.parse("bsw:", ["bytes", "spaces", "width=", "help", "version"])
        if o is None:
            return
        opts, names = o
        w, sp = 80, False
        for k, v in opts:
            if k in ("-w", "--width"):
                if not v.isdigit() or int(v) < 1:
                    self.errorWrite(f"fold: invalid number of columns: '{v}'\n")
                    self.exit_code = 1
                    return
                w = int(v)
            elif k in ("-s", "--spaces"):
                sp = True
        for nm, data in self.inputs(names):
            if data is None:
                continue
            for ln in data.decode("utf-8", "replace").split("\n")[:-1] if data.endswith(b"\n") else data.decode("utf-8", "replace").split("\n"):
                while len(ln) > w:
                    cut = w
                    if sp:
                        k = ln.rfind(" ", 0, w)
                        if k >= 0:
                            cut = k + 1
                    self.write(ln[:cut] + "\n")
                    ln = ln[cut:]
                self.write(ln + ("\n" if True else ""))


_reg(Command_fold, "fold")


class Command_nl(Base):
    cmd_name = "nl"

    def run(self):
        o = self.parse("b:n:w:s:v:i:", ["body-numbering=", "number-format=", "number-width=", "number-separator=", "starting-line-number=",
                                       "line-increment=", "help", "version"])
        if o is None:
            return
        opts, names = o
        body, nf, wid, sep, start, inc = "t", "rn", 6, "\t", 1, 1
        for k, v in opts:
            if k in ("-b", "--body-numbering"):
                body = v
            elif k in ("-n", "--number-format"):
                nf = v
            elif k in ("-w", "--number-width"):
                wid = int(v)
            elif k in ("-s", "--number-separator"):
                sep = v
            elif k in ("-v", "--starting-line-number"):
                start = int(v)
            elif k in ("-i", "--line-increment"):
                inc = int(v)
        n = start
        for nm, data in self.inputs(names):
            if data is None:
                continue
            for ln in data.decode("utf-8", "replace").splitlines():
                if body == "a" or (body == "t" and ln.strip()):
                    num = str(n)
                    num = num.ljust(wid) if nf == "ln" else num.rjust(wid, "0") if nf == "rz" else num.rjust(wid)
                    self.write(num + sep + ln + "\n")
                    n += inc
                else:
                    self.write(" " * wid + sep.replace("\t", "") * 0 + ("" if body == "n" else "") + ("\n" if not ln else (" " * len(sep) + ln + "\n" if False else ln + "\n")))


_reg(Command_nl, "nl")


class Command_expand(Base):
    cmd_name = "expand"

    def run(self):
        o = self.parse("it:", ["initial", "tabs=", "help", "version"])
        if o is None:
            return
        opts, names = o
        ts = 8
        for k, v in opts:
            if k in ("-t", "--tabs"):
                ts = int(v) if v.isdigit() else 8
        for nm, data in self.inputs(names):
            if data is None:
                continue
            for ln in data.decode("utf-8", "replace").split("\n")[:-1] if data.endswith(b"\n") else data.decode("utf-8", "replace").split("\n"):
                out = ""
                for ch in ln:
                    out += " " * (ts - len(out) % ts) if ch == "\t" else ch
                self.write(out + "\n")


_reg(Command_expand, "expand")


class Command_comm(Base):
    cmd_name = "comm"

    def run(self):
        o = self.parse("123", ["output-delimiter=", "check-order", "nocheck-order", "total", "help", "version"])
        if o is None:
            return
        opts, names = o
        f = {k for k, _ in opts}
        if len(names) != 2:
            msg = "missing operand" if not names else f"missing operand after '{names[0]}'" if len(names) == 1 else f"extra operand '{names[2]}'"
            self.errorWrite(f"comm: {msg}\nTry 'comm --help' for more information.\n")
            self.exit_code = 1
            return
        got = self.inputs(names)
        if any(d is None for _, d in got):
            return
        a = got[0][1].decode("utf-8", "replace").splitlines()
        b = got[1][1].decode("utf-8", "replace").splitlines()
        i = j = 0
        t1 = "" if "-1" in f else "\t"
        t2 = "\t" * (("-1" not in f) + ("-2" not in f)) if "-2" not in f else ""
        c1 = "\t" if "-1" not in f else ""
        c2 = "\t" if "-2" not in f else ""

        def emit(col, text):
            if col == 1 and "-1" not in f:
                self.write(text + "\n")
            elif col == 2 and "-2" not in f:
                self.write(("\t" if "-1" not in f else "") + text + "\n")
            elif col == 3 and "-3" not in f:
                self.write(("\t" if "-1" not in f else "") + ("\t" if "-2" not in f else "") + text + "\n")

        while i < len(a) or j < len(b):
            if j >= len(b) or (i < len(a) and a[i] < b[j]):
                emit(1, a[i])
                i += 1
            elif i >= len(a) or b[j] < a[i]:
                emit(2, b[j])
                j += 1
            else:
                emit(3, a[i])
                i += 1
                j += 1


_reg(Command_comm, "comm")


class Command_split(Base):
    cmd_name = "split"

    def run(self):
        o = self.parse("l:b:n:da:", ["lines=", "bytes=", "number=", "numeric-suffixes", "suffix-length=", "help", "version"])
        if o is None:
            return
        opts, names = o
        lines, size, num, alen = 1000, None, None, 2
        for k, v in opts:
            if k in ("-l", "--lines"):
                lines = int(v)
            elif k in ("-b", "--bytes"):
                m = re.match(r"^(\d+)([KMG]?)$", v)
                size = int(m.group(1)) * {"": 1, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3}[m.group(2)] if m else None
                if not m:
                    self.errorWrite(f"split: invalid number of bytes: '{v}'\n")
                    self.exit_code = 1
                    return
            elif k in ("-a", "--suffix-length"):
                alen = int(v)
        numeric = any(k in ("-d", "--numeric-suffixes") for k, _ in opts)
        src = names[0] if names else "-"
        prefix = names[1] if len(names) > 1 else "x"
        got = self.inputs([src] if src != "-" else [])
        data = got[0][1]
        if data is None:
            return
        chunks = []
        if size:
            chunks = [data[i:i + size] for i in range(0, len(data), size)]
        else:
            ls = data.splitlines(True)
            chunks = [b"".join(ls[i:i + lines]) for i in range(0, len(ls), lines)]

        def suf(i):
            if numeric:
                return str(i).zfill(alen)
            s = ""
            for _ in range(alen):
                s = chr(97 + i % 26) + s
                i //= 26
            return s

        for i, c in enumerate(chunks):
            self.put_file(self.ap(prefix + suf(i)), c)


_reg(Command_split, "split")


class Command_cmp(Base):
    cmd_name = "cmp"

    def run(self):
        o = self.parse("lsbn:i:", ["verbose", "silent", "quiet", "print-bytes", "bytes=", "ignore-initial=", "help", "version"])
        if o is None:
            return
        opts, names = o
        f = {k for k, _ in opts}
        if len(names) < 2:
            self.errorWrite("cmp: missing operand after '%s'\ncmp: Try 'cmp --help' for more information.\n" % (names[0] if names else "cmp"))
            self.exit_code = 2
            return
        got = []
        for n in names[:2]:
            if n == "-":
                got.append(bytes(self.input_data or b""))
                continue
            p = self.ap(n)
            if not self.fs.exists(p):
                self.errorWrite(f"cmp: {n}: No such file or directory\n")
                self.exit_code = 2
                return
            got.append(self.read(p) or b"")
        a, b = got
        silent = "-s" in f or "--silent" in f or "--quiet" in f
        diffs = []
        line = 1
        for i in range(min(len(a), len(b))):
            if a[i] != b[i]:
                if "-l" in f or "--verbose" in f:
                    diffs.append((i + 1, a[i], b[i]))
                    continue
                if not silent:
                    self.write(f"{names[0]} {names[1]} differ: byte {i + 1}, line {a[:i].count(b'\n') + 1}\n")
                self.exit_code = 1
                return
        if diffs:
            for i, x, y in diffs:
                self.write(f"{i} {x:o} {y:o}\n".replace(f"{i} ", f"{i:>7} " if False else f"{i} ", 1))
            self.exit_code = 1
        if len(a) != len(b):
            short = names[0] if len(a) < len(b) else names[1]
            if not silent:
                self.errorWrite(f"cmp: EOF on {short} after byte {min(len(a), len(b))}, line {(a if len(a) < len(b) else b).count(b'\n') + 1}\n")
            self.exit_code = 1


_reg(Command_cmp, "cmp")


class Command_diff(Base):
    cmd_name = "diff"

    def run(self):
        o = self.parse("uUcqrsyiwBNa", ["unified", "context", "brief", "recursive", "report-identical-files", "side-by-side",
                                        "ignore-case", "ignore-all-space", "ignore-blank-lines", "new-file", "text", "help", "version",
                                        "color", "label="])
        if o is None:
            return
        opts, names = o
        f = {k for k, _ in opts}
        if "--version" in f:
            self.write("diff (GNU diffutils) 3.8\n")
            return
        if len(names) != 2:
            msg = "missing operand after 'diff'" if not names else f"missing operand after '{names[0]}'" if len(names) == 1 else f"extra operand '{names[2]}'"
            self.errorWrite(f"diff: {msg}\ndiff: Try 'diff --help' for more information.\n")
            self.exit_code = 2
            return
        pa, pb = self.ap(names[0]), self.ap(names[1])
        for nm, p in zip(names, (pa, pb)):
            if nm != "-" and not self.fs.exists(p):
                self.errorWrite(f"diff: {nm}: No such file or directory\n")
                self.exit_code = 2
                return
        if self.fs.isdir(pa) or self.fs.isdir(pb):
            if self.fs.isdir(pa) and self.fs.isdir(pb):
                self.errorWrite(f"diff: {names[0]}: directory comparison not supported here\n") if False else None
                la, lb = sorted(self.fs.listdir(pa)), sorted(self.fs.listdir(pb))
                for x in sorted(set(la) | set(lb)):
                    if x not in lb:
                        self.write(f"Only in {names[0]}: {x}\n")
                    elif x not in la:
                        self.write(f"Only in {names[1]}: {x}\n")
                    elif not self.fs.isdir(posixpath.join(pa, x)) and self.read(posixpath.join(pa, x)) != self.read(posixpath.join(pb, x)):
                        self.write(f"Files {names[0].rstrip('/')}/{x} and {names[1].rstrip('/')}/{x} differ\n")
                        self.exit_code = 1
                    elif x not in la or x not in lb:
                        self.exit_code = 1
                if any(x not in lb or x not in la for x in set(la) | set(lb)):
                    self.exit_code = 1
                return
            d, fl = (pa, pb) if self.fs.isdir(pa) else (pb, pa)
            self.errorWrite(f"diff: {posixpath.join(names[0] if d == pa else names[1], posixpath.basename(fl))}: No such file or directory\n")
            self.exit_code = 2
            return
        da = (bytes(self.input_data or b"") if names[0] == "-" else self.read(pa) or b"").decode("utf-8", "replace")
        db = (bytes(self.input_data or b"") if names[1] == "-" else self.read(pb) or b"").decode("utf-8", "replace")
        if da == db:
            if "-s" in f or "--report-identical-files" in f:
                self.write(f"Files {names[0]} and {names[1]} are identical\n")
            return
        self.exit_code = 1
        if "-q" in f or "--brief" in f:
            self.write(f"Files {names[0]} and {names[1]} differ\n")
            return
        la, lb = da.splitlines(), db.splitlines()
        if "-i" in f:
            la2, lb2 = [x.lower() for x in la], [x.lower() for x in lb]
        else:
            la2, lb2 = la, lb
        if f & {"-u", "-U", "--unified"}:
            ta = self.node(pa)
            tb = self.node(pb)
            fa = f"{gm(float(ta[F.A_CTIME] or self.boot), '%Y-%m-%d %H:%M:%S')}.{int(_md5(pa)[:8], 16) % 10 ** 9:09d} +0000" if ta else ""
            fb = f"{gm(float(tb[F.A_CTIME] or self.boot), '%Y-%m-%d %H:%M:%S')}.{int(_md5(pb)[:8], 16) % 10 ** 9:09d} +0000" if tb else ""
            self.write(f"--- {names[0]}\t{fa}\n+++ {names[1]}\t{fb}\n")
            for ln in difflib.unified_diff(la, lb, n=3, lineterm=""):
                if ln.startswith(("---", "+++")):
                    continue
                self.write(ln + "\n")
            return
        sm = difflib.SequenceMatcher(None, la2, lb2, autojunk=False)
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag == "equal":
                continue
            def rng(a, b):
                return f"{a + 1}" if b - a == 1 else f"{a + 1},{b}" if b > a else f"{a}"
            if tag == "insert":
                self.write(f"{i1}a{rng(j1, j2)}\n")
            elif tag == "delete":
                self.write(f"{rng(i1, i2)}d{j1}\n")
            else:
                self.write(f"{rng(i1, i2)}c{rng(j1, j2)}\n")
            for x in la[i1:i2]:
                self.write(f"< {x}\n")
            if tag == "replace":
                self.write("---\n")
            for x in lb[j1:j2]:
                self.write(f"> {x}\n")


_reg(Command_diff, "diff")


class Command_gzip(Base):
    cmd_name = "gzip"
    mode = "z"

    def run(self):
        o = self.parse("cdfhklLnNqrStvV123456789", ["stdout", "to-stdout", "decompress", "uncompress", "force", "keep", "list",
                                                    "test", "quiet", "verbose", "fast", "best", "suffix=", "help", "version", "no-name"])
        if o is None:
            return
        opts, names = o
        f = {k for k, _ in opts}
        if "-V" in f or "--version" in f:
            self.write("gzip 1.12\nCopyright (C) 2022 Free Software Foundation, Inc.\nThis is free software.  You may redistribute copies of it under the terms of\nthe GNU General Public License <https://www.gnu.org/licenses/gpl.html>.\nThere is NO WARRANTY, to the extent permitted by law.\n\nWritten by Jean-loup Gailly.\n")
            return
        dec = self.mode == "d" or self.mode == "zc" or f & {"-d", "--decompress", "--uncompress"}
        toout = self.mode == "zc" or f & {"-c", "--stdout", "--to-stdout"}
        keep = f & {"-k", "--keep"}
        if f & {"-l", "--list"}:
            self.write("         compressed        uncompressed  ratio uncompressed_name\n")
            for nm in names:
                d = self.read(self.ap(nm))
                if d is None:
                    self.errorWrite(f"gzip: {nm}: No such file or directory\n")
                    self.exit_code = 1
                    continue
                try:
                    raw = _gz.decompress(d)
                except Exception:
                    self.errorWrite(f"gzip: {nm}: not in gzip format\n")
                    self.exit_code = 1
                    continue
                ratio = f"{100 * (1 - len(d) / max(len(raw), 1)):.1f}%"
                self.write(f"{len(d):>19} {len(raw):>19} {ratio:>6} {nm[:-3] if nm.endswith('.gz') else nm}\n")
            return
        if not names:
            data = bytes(self.input_data or b"")
            if not data and not self.input_data:
                if self.has_pty:
                    self.errorWrite("gzip: compressed data not " + ("read from" if dec else "written to") + " a terminal. Use -f to force " + ("decompression" if dec else "compression") + ".\nFor help, type: gzip -h\n")
                    self.exit_code = 1
                    return
            try:
                self.writeBytes(_gz.decompress(data) if dec else _gz.compress(data, mtime=0))
            except Exception:
                self.errorWrite("gzip: stdin: not in gzip format\n")
                self.exit_code = 1
            return
        for nm in names:
            p = self.ap(nm)
            if not self.fs.exists(p):
                self.errorWrite(f"gzip: {nm}: No such file or directory\n")
                self.exit_code = 1
                continue
            if self.fs.isdir(p):
                self.errorWrite(f"gzip: {nm} is a directory -- ignored\n")
                self.exit_code = 2
                continue
            data = self.read(p) or b""
            node = self.node(p)
            if dec:
                if not nm.endswith((".gz", ".z", ".Z", "-gz", ".tgz")) and not toout and "-f" not in f:
                    self.errorWrite(f"gzip: {nm}: unknown suffix -- ignored\n")
                    self.exit_code = 2
                    continue
                try:
                    out = _gz.decompress(data)
                except Exception:
                    self.errorWrite(f"gzip: {nm}: not in gzip format\n")
                    self.exit_code = 1
                    continue
                if f & {"-t", "--test"}:
                    continue
                if toout:
                    self.writeBytes(out)
                    continue
                dst = nm[:-3] if nm.endswith(".gz") else nm[:-4] + ".tar" if nm.endswith(".tgz") else nm
                self.put_file(self.ap(dst), out, node[F.A_MODE])
                if not keep:
                    self.fs.remove(p)
            else:
                if nm.endswith(".gz") and "-f" not in f:
                    self.errorWrite(f"gzip: {nm} already has .gz suffix -- unchanged\n")
                    self.exit_code = 2
                    continue
                out = _gz.compress(data, mtime=int(node[F.A_CTIME] or 0))
                if toout:
                    self.writeBytes(out)
                    continue
                self.put_file(self.ap(nm + ".gz"), out, node[F.A_MODE])
                if not keep:
                    self.fs.remove(p)


class Command_gunzip(Command_gzip):
    cmd_name = "gunzip"
    mode = "d"


class Command_zcat(Command_gzip):
    cmd_name = "zcat"
    mode = "zc"


_reg(Command_gzip, "gzip")
_reg(Command_gunzip, "gunzip")
_reg(Command_zcat, "zcat")

_threading.Thread(target=_prewarm, name="sysextra-history", daemon=True).start()


# round 10 (audit-7 s.12): `ls /var/log` took 14 s because the listing looks /var/log up dozens of times and every
# lookup regenerated wtmp/btmp/btmp.1/rsyncd.log (~0.2 s per pass). The bytes only change when the box's history
# does, so one pass is reused for 2 s per session (procdyn.var_log is looked up as a module global at call time).
def _memo_var_log():
    try:
        from cowrie.shell import procdyn as _pd
    except Exception:
        return
    orig = getattr(_pd, "var_log", None)
    if orig is None or getattr(orig, "_r10_memo", False):
        return
    cache: dict = {}

    def var_log(p, name, now):
        key = (id(p), name)
        hit = cache.get(key)
        if hit is not None and 0 <= now - hit[0] < 2.0 and hit[1] is p:
            return hit[2]
        r = orig(p, name, now)
        if len(cache) > 400:
            cache.clear()
        cache[key] = (now, p, r)
        return r
    var_log._r10_memo = True
    _pd.var_log = var_log


_memo_var_log()
