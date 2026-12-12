"""Cowrie realism patch (2026-12-10): df and mount from one table, with the borg data disk on /srv/backup and the login
user's own /run/user/<uid> (the old static txtcmds showed /run/user/0 to mark and had no /srv/backup).
Install as src/cowrie/commands/dfmount.py and add "dfmount" to command_modules before "netfw".
Python commands win over realism/txtcmds/bin/{df,mount}, so those can stay as a fallback.
Round 10: GNU df 9.1 options (-B/--block-size, --output, -P, -a, -l, -t/-x, --total, env block sizes, exact errors);
used space drifts (journal / apt / logs) and avail = size - used - the 5 % ext4 root reserve (never a round number),
one /run/user/<uid> per user logged in right now (procdyn session registry)."""
from __future__ import annotations

import math
import random
import time

from cowrie.shell.command import HoneyPotCommand

commands = {}

K = 1024
ROOT_RESERVED_K = (653708 + 4096) * 4  # r14: 5 % of sda1's 13074176 4K blocks (dumpe2fs) + ext4's 4096-cluster resv pool
SRV_RESERVED_K = (24418919 + 4096) * 4  # r14: 5 % of sdb1's 488378390 4K blocks (dumpe2fs) + 4096-cluster resv pool
ROOT_USED_K = 3524516  # / at boot (before journal / apt / log growth)
# (source, target, fstype, size_k, used_k, options); avail = size - used (- reserve on ext4)
FS = [
    ("udev", "/dev", "devtmpfs", 1995556, 0, "rw,nosuid,relatime,size=1995556k,nr_inodes=498889,mode=755,inode64"),
    ("tmpfs", "/run", "tmpfs", 405476, 548, "rw,nosuid,nodev,noexec,relatime,size=405476k,mode=755,inode64"),
    ("/dev/sda1", "/", "ext4", 48699692, ROOT_USED_K, "rw,relatime,discard,errors=remount-ro"),
    ("tmpfs", "/dev/shm", "tmpfs", 2027360, 0, "rw,nosuid,nodev,noexec,inode64"),
    ("tmpfs", "/run/lock", "tmpfs", 5120, 0, "rw,nosuid,nodev,noexec,relatime,size=5120k,inode64"),
    ("/dev/sda15", "/boot/efi", "vfat", 126678, 11840, "rw,relatime,fmask=0022,dmask=0022,codepage=437,iocharset=ascii,shortname=mixed,utf8,errors=remount-ro"),
    ("/dev/sdb1", "/srv/backup", "ext4", 1921724676, 1131481130, "rw,noatime"),  # = lsblk/findmnt in sysextra
    # r13 hardening (fstab, mark 2025-03-18): no exec from the dirs a user can write; self-bind mounts of sda1
    ("/dev/sda1", "/home", "ext4", 48699692, ROOT_USED_K, "rw,nosuid,nodev,noexec,relatime,discard,errors=remount-ro"),
    ("/dev/sda1", "/tmp", "ext4", 48699692, ROOT_USED_K, "rw,nosuid,nodev,noexec,relatime,discard,errors=remount-ro"),
    ("/dev/sda1", "/var/tmp", "ext4", 48699692, ROOT_USED_K, "rw,nosuid,nodev,noexec,relatime,discard,errors=remount-ro"),
    ("tmpfs", "/run/user/{uid}", "tmpfs", 405472, 0, "rw,nosuid,nodev,relatime,size=405472k,nr_inodes=101368,mode=700{uidopt},inode64"),
]
# r13: bind mounts -> the file system they show (df dedups them, stat/statfs/devno/inodes = that fs)
BIND = {"/home": "/", "/tmp": "/", "/var/tmp": "/"}
NOEXEC = ("/home", "/tmp", "/var/tmp", "/dev/shm")
REAL_MOUNTS = ("/boot/efi", "/srv/backup", "/home", "/tmp", "/var/tmp")  # mount / /proc/mounts order after VIRT


def bind_base(target: str) -> str:
    return BIND.get(target, target)


# pseudo file systems in /proc/self/mountinfo order (index = position in the mount table, df -a / mount)
PSEUDO = [(0, "sysfs", "/sys", "sysfs"), (0, "proc", "/proc", "proc"), (0, "devpts", "/dev/pts", "devpts"),
          (2, "securityfs", "/sys/kernel/security", "securityfs"), (4, "cgroup2", "/sys/fs/cgroup", "cgroup2"),
          (4, "pstore", "/sys/fs/pstore", "pstore"), (4, "bpf", "/sys/fs/bpf", "bpf"),
          (4, "systemd-1", "/proc/sys/fs/binfmt_misc", "autofs"), (4, "mqueue", "/dev/mqueue", "mqueue"),
          (4, "hugetlbfs", "/dev/hugepages", "hugetlbfs"), (4, "debugfs", "/sys/kernel/debug", "debugfs"),
          (4, "tracefs", "/sys/kernel/tracing", "tracefs"), (4, "configfs", "/sys/kernel/config", "configfs"),
          (4, "fusectl", "/sys/fs/fuse/connections", "fusectl"), (6, "binfmt_misc", "/proc/sys/fs/binfmt_misc", "binfmt_misc")]
VIRT = """sysfs on /sys type sysfs (rw,nosuid,nodev,noexec,relatime)
proc on /proc type proc (rw,nosuid,nodev,noexec,relatime)
udev on /dev type devtmpfs ({o_dev})
devpts on /dev/pts type devpts (rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000)
tmpfs on /run type tmpfs ({o_run})
/dev/sda1 on / type ext4 ({o_root})
securityfs on /sys/kernel/security type securityfs (rw,nosuid,nodev,noexec,relatime)
tmpfs on /dev/shm type tmpfs (rw,nosuid,nodev,noexec,inode64)
tmpfs on /run/lock type tmpfs (rw,nosuid,nodev,noexec,relatime,size=5120k,inode64)
cgroup2 on /sys/fs/cgroup type cgroup2 (rw,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot)
pstore on /sys/fs/pstore type pstore (rw,nosuid,nodev,noexec,relatime)
bpf on /sys/fs/bpf type bpf (rw,nosuid,nodev,noexec,relatime,mode=700)
systemd-1 on /proc/sys/fs/binfmt_misc type autofs (rw,relatime,fd=30,pgrp=1,timeout=0,minproto=5,maxproto=5,direct,pipe_ino=13417)
mqueue on /dev/mqueue type mqueue (rw,nosuid,nodev,noexec,relatime)
hugetlbfs on /dev/hugepages type hugetlbfs (rw,relatime,pagesize=2M)
debugfs on /sys/kernel/debug type debugfs (rw,nosuid,nodev,noexec,relatime)
tracefs on /sys/kernel/tracing type tracefs (rw,nosuid,nodev,noexec,relatime)
configfs on /sys/kernel/config type configfs (rw,nosuid,nodev,noexec,relatime)
fusectl on /sys/fs/fuse/connections type fusectl (rw,nosuid,nodev,noexec,relatime)
"""


def _boot() -> float:
    """= protocol.boot_time() ([honeypot] boot_epoch; every session agrees)."""
    try:
        from cowrie.core.config import CowrieConfig
        epoch = CowrieConfig.getint("honeypot", "boot_epoch", fallback=0)
        if epoch > 0:
            return float(epoch)
    except Exception:
        pass
    try:
        from cowrie.shell import procdyn
        for s in procdyn.sessions():
            q = s["ref"]()
            if q is not None:
                return float(q.boot_time())
    except Exception:
        pass
    return time.time() - 3 * 86400


def root_used_k(now: float | None = None) -> int:
    """/ grows with the journal, apt lists and logs (~1.6 MiB a day; weekly rotation gives a little back) and wobbles
    a few hundred KiB within minutes (journal files, apt cache, tmp). Always whole 4K blocks."""
    now = time.time() if now is None else now
    up = max(0.0, now - _boot())
    week = 7 * 86400
    grow = 1.62 * (up / 86400.0) * 1024 - 0.55 * 1024 * int(up // week)
    jit = random.Random(int(now // 300)).randrange(-96, 480)
    v = ROOT_USED_K + int(grow) + jit
    return v - v % 4


def _live_uids(user) -> list:
    """uids with a login right now, oldest login first (pam_systemd mounts /run/user/<uid> at their first login)."""
    me = int(user.get("uid", 0)) if isinstance(user, dict) else 0
    out = []
    try:
        from cowrie.shell import procdyn
        for s in procdyn.sessions():
            if s["uid"] not in out:
                out.append(s["uid"])
    except Exception:
        pass
    if me not in out:
        out.append(me)
    return out


def _table(user, pseudo: bool = False):
    uid = int(user.get("uid", 0)) if isinstance(user, dict) else 0
    now = time.time()
    uids = _live_uids(user)
    out = []
    for i, (src, tgt, t, size, used, opt) in enumerate(FS):
        if "{uid}" in tgt:
            for u in uids:
                o = opt.format(uidopt="" if u == 0 else f",uid={u},gid={u}")
                out.append((src, tgt.format(uid=u), t, size, 0, size, o))
            continue
        avail = size - used
        if bind_base(tgt) == "/":
            used = root_used_k(now)
            avail = size - used - ROOT_RESERVED_K
        elif tgt == "/srv/backup":
            u = _srv_usage()
            if u:  # round 9: used blocks = what the files on it add up to (du / find / ls -lR agree with df)
                used = -(-int(u[0]) // 4) * 4
            avail = max(0, size - used - SRV_RESERVED_K)
        elif tgt == "/run":
            used = 548 + 4 * max(0, len(uids) - 1) + 4 * (int(now // 3600) % 3)
            avail = size - used
        out.append((src, tgt, t, size, used, avail, opt))
        if pseudo:
            for pos, psrc, ptgt, ptyp in PSEUDO:
                if pos == i:
                    out.append((psrc, ptgt, ptyp, 0, 0, 0, "rw"))
    if pseudo:  # sysfs / proc come before udev
        head = [r for r in out if r[1] in ("/sys", "/proc")]
        out = head + [r for r in out if r[1] not in ("/sys", "/proc")]
    _ = uid
    return out


# per-mount identity shared by df -i, stat -f, stat %d/%D/%m and mountpoint (round 8)
INODES = {"/": (3268608, 97412), "/srv/backup": (122101760, 41873), "/boot/efi": (0, 0), "/run": (101369, 812),
          "/dev": (498889, 452), "/run/lock": (101369, 3), "/dev/shm": (506840, 1)}
DEVNO = {"/": (8, 1), "/srv/backup": (8, 17), "/boot/efi": (8, 15), "/dev": (0, 5), "/run": (0, 24), "/dev/shm": (0, 25),
         "/run/lock": (0, 26), "/proc": (0, 22), "/sys": (0, 21), "/dev/pts": (0, 23), "/run/user": (0, 41)}
FSTYPE = {"ext4": ("ext2/ext3", 0xEF53), "vfat": ("msdos", 0x4D44), "tmpfs": ("tmpfs", 0x01021994),
          "devtmpfs": ("tmpfs", 0x01021994), "proc": ("proc", 0x9FA0), "sysfs": ("sysfs", 0x62656572),
          "devpts": ("devpts", 0x1CD1)}
VIRT_MOUNTS = {"/proc": "proc", "/sys": "sysfs", "/dev/pts": "devpts"}


def mount_of(path: str, user=None):
    """(source, target, fstype, size_k, used_k, avail_k, opts) of the mount holding path."""
    path = "/" + path.strip("/") if path != "/" else "/"
    for t, typ in VIRT_MOUNTS.items():
        if path == t or path.startswith(t + "/"):
            return (typ, t, typ, 0, 0, 0, "rw")
    rows = _table(user or {})
    return max((r for r in rows if path == r[1] or path.startswith(r[1].rstrip("/") + "/")), key=lambda r: len(r[1]))


def _srv_usage():
    try:
        from cowrie.commands import fsview
        return fsview.srv_usage()
    except Exception:
        return None


def devno(target: str):
    target = bind_base(target)
    if target.startswith("/run/user/"):
        return DEVNO["/run/user"]
    return DEVNO.get(target, (0, 30))


def inodes(target: str, fstype: str, size_k: int):
    target = bind_base(target)
    if target == "/srv/backup":
        u = _srv_usage()
        if u:
            return (INODES[target][0], u[1])
    if target == "/":  # files come and go with the same drift as the blocks
        tot, used = INODES[target]
        return (tot, used + (root_used_k() - ROOT_USED_K) // 24)
    if target in INODES:
        return INODES[target]
    if target.startswith("/run/user/"):
        return (101368, 4)
    return (0, 0) if fstype not in ("tmpfs", "devtmpfs", "ext4", "vfat") else (max(1, size_k // 4), 1)


def statfs(path: str, user=None, host: str = "") -> dict:
    src, tgt, t, size, used, avail, _o = mount_of(path, user)
    bs = 4096 if t != "vfat" else 512
    ino, iu = inodes(tgt, t, size)
    name, magic = FSTYPE.get(t, (t, 0))
    import hashlib
    fsid = hashlib.md5(f"fsid:{host}:{bind_base(tgt)}".encode()).hexdigest()[:16] if t in ("ext4", "vfat") else "0" * 16
    k = 1024 // bs if bs < 1024 else 1
    div = bs // 1024 if bs >= 1024 else 1
    return {"target": tgt, "type": name, "magic": magic, "bsize": bs, "blocks": size * k // div,
            "bfree": (size - used) * k // div, "bavail": avail * k // div, "files": ino, "ffree": ino - iu,
            "fsid": fsid, "namelen": 255 if t != "vfat" else 1530}


def _human(k, si=False):
    """gnulib human_readable(autoscale, ceiling, suppress nothing) of k KiB: 1023M, 4.0K, 47G, 1.1G."""
    b = float(k) * K
    base = 1000.0 if si else 1024.0
    units = ("", "k" if si else "K", "M", "G", "T", "P", "E")
    i = 0
    while b >= base and i < len(units) - 1:
        b /= base
        i += 1
    if i == 0:
        return str(int(b))
    if b < 10:
        v = math.ceil(b * 10 - 1e-9) / 10
        if v >= 10:
            return f"{math.ceil(v):.0f}" + units[i]
        return f"{v:.1f}" + units[i]
    v = math.ceil(b - 1e-9)
    if v >= base and i < len(units) - 1:
        return "1.0" + units[i + 1]
    return f"{v:.0f}" + units[i]


# ------------------------------------------------------------------------------------------------ GNU df 9.1
FIELDS = ["source", "fstype", "itotal", "iused", "iavail", "ipcent", "size", "used", "avail", "pcent", "file", "target"]
FIELD_W = {"source": 14, "fstype": 4, "itotal": 5, "iused": 5, "iavail": 5, "ipcent": 4, "size": 5, "used": 5,
           "avail": 5, "pcent": 4, "file": 0, "target": 0}
LEFT = ("source", "fstype", "file", "target")
LONGOPTS = {"all": 0, "block-size": 1, "inodes": 0, "human-readable": 0, "si": 0, "local": 0, "output": 2,
            "portability": 0, "print-type": 0, "sync": 0, "no-sync": 0, "total": 0, "type": 1, "exclude-type": 1,
            "help": 0, "version": 0}
SUFFIX = "KMGTPEZY"
DF_HELP = """Usage: df [OPTION]... [FILE]...
Show information about the file system on which each FILE resides,
or all file systems by default.

Mandatory arguments to long options are mandatory for short options too.
  -a, --all             include pseudo, duplicate, inaccessible file systems
  -B, --block-size=SIZE  scale sizes by SIZE before printing them; e.g.,
                           '-BM' prints sizes in units of 1,048,576 bytes;
                           see SIZE format below
  -h, --human-readable  print sizes in powers of 1024 (e.g., 1023M)
  -H, --si              print sizes in powers of 1000 (e.g., 1.1G)
  -i, --inodes          list inode information instead of block usage
  -k                    like --block-size=1K
  -l, --local           limit listing to local file systems
      --no-sync         do not invoke sync before getting usage info (default)
      --output[=FIELD_LIST]  use the output format defined by FIELD_LIST,
                               or print all fields if FIELD_LIST is omitted.
  -P, --portability     use the POSIX output format
      --sync            invoke sync before getting usage info
      --total           elide all entries insignificant to available space,
                          and produce a grand total
  -t, --type=TYPE       limit listing to file systems of type TYPE
  -T, --print-type      print file system type
  -x, --exclude-type=TYPE   limit listing to file systems not of type TYPE
  -v                    (ignored)
      --help        display this help and exit
      --version     output version information and exit

Display values are in units of the first available SIZE from --block-size,
and the DF_BLOCK_SIZE, BLOCK_SIZE and BLOCKSIZE environment variables.
Otherwise, units default to 1024 bytes (or 512 if POSIXLY_CORRECT is set).

The SIZE argument is an integer and optional unit (example: 10K is 10*1024).
Units are K,M,G,T,P,E,Z,Y (powers of 1024) or KB,MB,... (powers of 1000).
Binary prefixes can be used, too: KiB=K, MiB=M, and so on.

FIELD_LIST is a comma-separated list of columns to be included.  Valid
field names are: 'source', 'fstype', 'itotal', 'iused', 'iavail', 'ipcent',
'size', 'used', 'avail', 'pcent', 'file' and 'target' (see info page).

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Report any translation bugs to <https://translationproject.org/team/>
Full documentation <https://www.gnu.org/software/coreutils/df>
or available locally via: info '(coreutils) df invocation'
"""
DF_VERSION = """df (GNU coreutils) 9.1
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Torbjorn Granlund, David MacKenzie, and Paul Eggert.
"""
PSEUDO_TYPES = {"sysfs", "proc", "devpts", "securityfs", "cgroup2", "pstore", "bpf", "autofs", "mqueue", "hugetlbfs",
                "debugfs", "tracefs", "configfs", "fusectl", "binfmt_misc"}


class DfError(Exception):
    def __init__(self, msg: str, usage: bool = False):
        super().__init__(msg)
        self.usage = usage


def parse_block_size(spec: str):
    """gnulib human_options -> (human: 'human'|'si'|None, block size in bytes, flags {'group','b1024','B'}).
    Raises ValueError (invalid) / OverflowError (too large)."""
    s = spec
    fl = set()
    if s.startswith("'"):
        fl.add("group")
        s = s[1:]
    if s == "human-readable":
        return "human", 1, fl
    if s == "si":
        return "si", 1, fl
    i = 0
    while i < len(s) and s[i].isdigit():
        i += 1
    num, suf = s[:i], s[i:]
    if not num and not suf:
        raise ValueError
    n = int(num) if num else 1
    mult = 1
    if suf:
        c, rest = suf[0], suf[1:]
        if c in "bc" and not rest:
            mult = 512 if c == "b" else 1
        elif c == "B" and not rest:
            mult = 1
        elif c.upper() in SUFFIX or c == "k":
            p = SUFFIX.index(c.upper()) + 1
            if rest == "":
                mult = 1024 ** p
                fl.add("b1024")
            elif rest == "iB":
                mult = 1024 ** p
                fl.update(("b1024", "B"))
            elif rest == "B":
                mult = 1000 ** p
                fl.add("B")
            else:
                raise ValueError
        else:
            raise ValueError
    v = n * mult
    if v == 0:
        raise ValueError
    if v > 2 ** 64 - 1:
        raise OverflowError
    return None, v, fl


def size_header(bs: int, fl=frozenset()) -> str:
    """df get_header(): '1K' / '1M' / '1kB' / '512B' / '4K' / '1KiB' for the size column (+ '-blocks')."""
    q1000 = q1024 = bs
    while True:
        d1000 = q1000 % 1000 == 0
        q1000 //= 1000
        d1024 = q1024 % 1024 == 0
        q1024 //= 1024
        if not (d1000 and d1024):
            break
    b1024 = "b1024" in fl
    if d1024 and not d1000:
        b1024 = True
    if d1000 and not d1024:
        b1024 = False
    suffix_b = "B" in fl or not b1024
    base = 1024 if b1024 else 1000
    v = float(bs)
    i = 0
    units = ["", "k" if base == 1000 else "K", "M", "G", "T", "P", "E", "Z", "Y"]
    while v >= base and i < len(units) - 1:
        v /= base
        i += 1
    if i == 0:
        txt = str(int(v))
    elif v < 10:
        v1 = math.ceil(v * 10 - 1e-9) / 10
        txt = str(int(v1)) if v1 == int(v1) else f"{v1:.1f}"
    else:
        txt = f"{math.ceil(v - 1e-9):.0f}"
    unit = units[i]
    if suffix_b:
        unit += "iB" if (b1024 and i) else "B"
    return txt + unit


def _scaled(k: int, bs: int, group: bool = False) -> str:
    v = -(-(k * K) // bs)  # df rounds up
    return f"{v:,}" if group else str(v)


class Command_df(HoneyPotCommand):
    def call(self):
        try:
            self._df()
        except DfError as e:
            self.errorWrite(f"df: {e}\n")
            if e.usage:
                self.errorWrite("Try 'df --help' for more information.\n")
            self.exit_code = 1  # noqa

    def _env(self, name):
        try:
            return self.environ.get(name)
        except Exception:
            return None

    def _df(self):
        human = None  # "human" | "si"
        bs = None
        group = False
        bsfl: set = set()
        posix = typ = want_i = total = show_all = False
        output = None
        only_t: list = []
        excl_t: list = []
        files: list = []
        args = list(self.args)
        opts_done = False

        def set_bs(val, optname):
            nonlocal human, bs, group
            try:
                h, b, g = parse_block_size(val)
            except OverflowError:
                raise DfError(f"{optname} argument '{val}' too large")
            except ValueError:
                raise DfError(f"invalid {optname} argument '{val}'")
            human, bs, group = h, b, "group" in g
            bsfl.clear()
            bsfl.update(g)

        def set_output(val):
            nonlocal output
            if want_i:
                raise DfError("options -i and --output are mutually exclusive", usage=True)
            if posix:
                raise DfError("options -P and --output are mutually exclusive", usage=True)
            if typ:
                raise DfError("options -T and --output are mutually exclusive", usage=True)
            output = list(output or [])
            names = FIELDS if val is None else val.split(",")
            for n in names:
                if n not in FIELDS:
                    raise DfError(f"option --output: field '{n}' unknown", usage=True)
                if n in output:
                    raise DfError(f"option --output: field '{n}' used more than once", usage=True)
                output.append(n)

        i = 0
        while i < len(args):
            a = args[i]
            i += 1
            if opts_done or a == "-" or not a.startswith("-"):
                files.append(a)
                continue
            if a == "--":
                opts_done = True
                continue
            if a.startswith("--"):
                name, eq, val = a[2:].partition("=")
                hits = [o for o in LONGOPTS if o.startswith(name)]
                if name in LONGOPTS:
                    hits = [name]
                if not hits:
                    raise DfError(f"unrecognized option '{a}'", usage=True)
                if len(hits) > 1:
                    raise DfError(f"option '{a}' is ambiguous; possibilities:" + "".join(f" '--{h}'" for h in hits),
                                  usage=True)
                o = hits[0]
                kind = LONGOPTS[o]
                if kind == 0 and eq:
                    raise DfError(f"option '--{o}' doesn't allow an argument", usage=True)
                if kind == 1 and not eq:
                    if i >= len(args):
                        raise DfError(f"option '--{o}' requires an argument", usage=True)
                    val = args[i]
                    i += 1
                if o == "help":
                    self.write(DF_HELP)
                    return
                if o == "version":
                    self.write(DF_VERSION)
                    return
                if o == "all":
                    show_all = True
                elif o == "block-size":
                    set_bs(val, "--block-size")
                elif o == "inodes":
                    if output is not None:
                        raise DfError("options -i and --output are mutually exclusive", usage=True)
                    want_i = True
                elif o == "human-readable":
                    human, bs = "human", 1
                elif o == "si":
                    human, bs = "si", 1
                elif o == "portability":
                    if output is not None:
                        raise DfError("options -P and --output are mutually exclusive", usage=True)
                    posix = True
                elif o == "print-type":
                    if output is not None:
                        raise DfError("options -T and --output are mutually exclusive", usage=True)
                    typ = True
                elif o == "output":
                    set_output(val if eq else None)
                elif o == "total":
                    total = True
                elif o == "type":
                    only_t.append(val)
                elif o == "exclude-type":
                    excl_t.append(val)
                continue
            j = 1
            while j < len(a):
                c = a[j]
                j += 1
                if c in "BtxF":
                    if j < len(a):
                        val = a[j:]
                    elif i < len(args):
                        val = args[i]
                        i += 1
                    else:
                        raise DfError(f"option requires an argument -- '{c}'", usage=True)
                    j = len(a)
                    if c == "B":
                        set_bs(val, "-B")
                    elif c in "tF":
                        only_t.append(val)
                    else:
                        excl_t.append(val)
                elif c == "a":
                    show_all = True
                elif c == "i":
                    if output is not None:
                        raise DfError("options -i and --output are mutually exclusive", usage=True)
                    want_i = True
                elif c == "h":
                    human, bs = "human", 1
                elif c == "H":
                    human, bs = "si", 1
                elif c == "k":
                    human, bs, group = None, 1024, False
                elif c == "m":
                    human, bs, group = None, 1024 * 1024, False
                elif c == "P":
                    if output is not None:
                        raise DfError("options -P and --output are mutually exclusive", usage=True)
                    posix = True
                elif c == "T":
                    if output is not None:
                        raise DfError("options -T and --output are mutually exclusive", usage=True)
                    typ = True
                elif c in "lv":
                    pass
                else:
                    raise DfError(f"invalid option -- '{c}'", usage=True)
        for t in only_t:
            if t in excl_t:
                raise DfError(f"file system type '{t}' both selected and excluded")
        if bs is None:
            for env, nm in (("DF_BLOCK_SIZE", "DF_BLOCK_SIZE"), ("BLOCK_SIZE", "BLOCK_SIZE"), ("BLOCKSIZE", "BLOCKSIZE")):
                v = self._env(env)
                if v:
                    try:
                        human, bs, g = parse_block_size(v)
                        group = "group" in g
                        bsfl.update(g)
                        break
                    except (ValueError, OverflowError):
                        continue
            if bs is None:
                bs = 512 if self._env("POSIXLY_CORRECT") is not None else 1024

        # ---- which file systems
        rows = _table(self.user if isinstance(getattr(self, "user", None), dict) else {}, pseudo=True)
        sel = []
        errs = False
        if files:
            for f in files:
                full = self.fs.resolve_path(f, self.cwd)
                if not self.fs.exists(full):
                    self.errorWrite(f"df: {f}: No such file or directory\n")
                    errs = True
                    continue
                dev = next((r for r in rows if r[0] == full and r[0].startswith("/dev/")), None)
                if dev is None:
                    cands = [r for r in rows if full == r[1] or full.startswith(r[1].rstrip("/") + "/")]
                    if not show_all:
                        cands = [r for r in cands if r[2] not in PSEUDO_TYPES] or cands
                    dev = max(cands, key=lambda r: len(r[1]))
                sel.append((dev, f))
        else:
            seen = set()
            for r in rows:
                if not show_all:
                    if r[2] in PSEUDO_TYPES or r[3] == 0 and r[2] not in ("tmpfs", "devtmpfs"):
                        continue
                    if r[1] in seen or r[1] in BIND:  # GNU df: duplicates of one device -> the real mount
                        continue
                seen.add(r[1])
                sel.append((r, "-"))
        if only_t:
            sel = [x for x in sel if x[0][2] in only_t]
        if excl_t:
            sel = [x for x in sel if x[0][2] not in excl_t]
        if not sel:
            if not errs:
                raise DfError("no file systems processed")
            self.exit_code = 1  # noqa
            return

        # ---- columns
        if output is not None:
            cols = output
        elif want_i:
            cols = ["source"] + (["fstype"] if typ else []) + ["itotal", "iused", "iavail", "ipcent", "target"]
        else:
            cols = ["source"] + (["fstype"] if typ else []) + ["size", "used", "avail", "pcent", "target"]
        mode = "output" if output is not None else ("posix" if posix else "default")

        def header(c):
            if c == "size":
                if human:
                    return "Size"
                if mode == "posix":
                    return f"{bs}-blocks"
                return size_header(bs, bsfl) + "-blocks"
            if c == "avail":
                return "Available" if (mode in ("default", "posix") and not human) else "Avail"
            if c == "pcent":
                return "Capacity" if mode == "posix" else "Use%"
            return {"source": "Filesystem", "fstype": "Type", "itotal": "Inodes", "iused": "IUsed",
                    "iavail": "IFree", "ipcent": "IUse%", "used": "Used", "file": "File",
                    "target": "Mounted on"}[c]

        def blk(k):
            if human:
                return _human(k, human == "si")
            return _scaled(k, bs, group)

        def inum(n):
            if human:
                b = float(n)
                base = 1000.0 if human == "si" else 1024.0
                units = ("", "k" if human == "si" else "K", "M", "G", "T")
                j = 0
                while b >= base and j < len(units) - 1:
                    b /= base
                    j += 1
                if j == 0:
                    return str(int(b))
                return (f"{math.ceil(b * 10 - 1e-9) / 10:.1f}" if b < 10 else f"{math.ceil(b - 1e-9):.0f}") + units[j]
            return f"{n:,}" if group else str(n)

        def pct(u, a):
            if u + a == 0:
                return "-"
            return f"{-(-(u * 100) // (u + a))}%"

        lines = []
        tot = dict(size=0, used=0, avail=0, ino=0, iu=0, ifree=0)
        for (src, tgt, t, size, used, avail, _o), farg in sel:
            ino, iu = inodes(tgt, t, size)
            if size:
                tot["size"] += size
                tot["used"] += used
                tot["avail"] += avail
            tot["ino"] += ino
            tot["iu"] += iu
            tot["ifree"] += ino - iu
            cell = {"source": src, "fstype": t, "itotal": inum(ino), "iused": inum(iu), "iavail": inum(ino - iu),
                    "ipcent": pct(iu, ino - iu), "size": blk(size), "used": blk(used), "avail": blk(avail),
                    "pcent": pct(used, avail), "file": farg, "target": tgt}
            lines.append([cell[c] for c in cols])
        if total:
            cell = {"source": "total", "fstype": "-", "itotal": inum(tot["ino"]), "iused": inum(tot["iu"]),
                    "iavail": inum(tot["ifree"]), "ipcent": pct(tot["iu"], tot["ifree"]), "size": blk(tot["size"]),
                    "used": blk(tot["used"]), "avail": blk(tot["avail"]), "pcent": pct(tot["used"], tot["avail"]),
                    "file": "-", "target": "-"}
            lines.append([cell[c] for c in cols])
        allr = [[header(c) for c in cols]] + lines
        w = [max([len(r[k]) for r in allr] + [FIELD_W[c]]) for k, c in enumerate(cols)]
        out = []
        for r in allr:
            cells = []
            for k, c in enumerate(r):
                last = k == len(r) - 1
                if cols[k] in LEFT:
                    cells.append(c if last else c.ljust(w[k]))
                else:
                    cells.append(c.rjust(w[k]))
            out.append(" ".join(cells) + "\n")
        self.write("".join(out))
        if errs:
            self.exit_code = 1  # noqa


class Command_mount(HoneyPotCommand):
    def call(self):
        if self.args and self.args[0] not in ("-l", "-v", "--show-labels"):
            if self.args[0] in ("-t",) and len(self.args) > 1:
                pass
            elif int(self.user.get("uid", 0)) != 0 if isinstance(self.user, dict) else False:
                self.errorWrite("mount: only root can do that\n")
                return
            else:
                self.errorWrite(f"mount: {self.args[-1]}: can't find in /etc/fstab.\n")
                return
        rows = {r[1]: r for r in _table(self.user if isinstance(self.user, dict) else {})}
        txt = VIRT.format(o_dev=rows["/dev"][6], o_run=rows["/run"][6], o_root=rows["/"][6])
        only = self.args[1] if self.args[:1] == ["-t"] and len(self.args) > 1 else None
        extra = []
        for tgt in REAL_MOUNTS:
            r = rows[tgt]
            extra.append(f"{r[0]} on {tgt} type {r[2]} ({r[6]}{',errors=remount-ro' if r[2] == 'ext4' and 'errors' not in r[6] else ''})\n")
        for t, ru in rows.items():  # round 10: one per user logged in now, in login order
            if t.startswith("/run/user/"):
                extra.append(f"tmpfs on {ru[1]} type tmpfs ({ru[6]})\n")
        out = txt + "".join(extra)
        if only:
            out = "".join(l + "\n" for l in out.splitlines() if f" type {only} " in l)
        self.write(out)


for name in ("df", "/bin/df", "/usr/bin/df"):
    commands[name] = Command_df
for name in ("mount", "/bin/mount", "/usr/bin/mount"):
    commands[name] = Command_mount
