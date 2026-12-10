"""Cowrie realism patch (2026-12-10): df and mount from one table, with the borg data disk on /srv/backup and the login
user's own /run/user/<uid> (the old static txtcmds showed /run/user/0 to mark and had no /srv/backup).
Install as src/cowrie/commands/dfmount.py and add "dfmount" to command_modules before "netfw".
Python commands win over realism/txtcmds/bin/{df,mount}, so those can stay as a fallback."""
from __future__ import annotations

from cowrie.shell.command import HoneyPotCommand

commands = {}

K = 1024
# (source, target, fstype, size_k, used_k, options[, avail_k]); avail defaults to size - used
FS = [
    ("udev", "/dev", "devtmpfs", 1995556, 0, "rw,nosuid,relatime,size=1995556k,nr_inodes=498889,mode=755,inode64"),
    ("tmpfs", "/run", "tmpfs", 405476, 548, "rw,nosuid,nodev,noexec,relatime,size=405476k,mode=755,inode64"),
    ("/dev/sda1", "/", "ext4", 48699692, 3524516, "rw,relatime,discard,errors=remount-ro", 43000000),
    ("tmpfs", "/dev/shm", "tmpfs", 2027360, 0, "rw,nosuid,nodev,inode64"),
    ("tmpfs", "/run/lock", "tmpfs", 5120, 0, "rw,nosuid,nodev,noexec,relatime,size=5120k,inode64"),
    ("/dev/sda15", "/boot/efi", "vfat", 126678, 11840, "rw,relatime,fmask=0022,dmask=0022,codepage=437,iocharset=ascii,shortname=mixed,utf8,errors=remount-ro"),
    ("/dev/sdb1", "/srv/backup", "ext4", 1921724676, 1131481130, "rw,noatime", 694000000),  # = lsblk/findmnt in sysextra
    ("tmpfs", "/run/user/{uid}", "tmpfs", 405472, 0, "rw,nosuid,nodev,relatime,size=405472k,nr_inodes=101368,mode=700{uidopt},inode64"),
]
VIRT = """sysfs on /sys type sysfs (rw,nosuid,nodev,noexec,relatime)
proc on /proc type proc (rw,nosuid,nodev,noexec,relatime)
udev on /dev type devtmpfs ({o_dev})
devpts on /dev/pts type devpts (rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000)
tmpfs on /run type tmpfs ({o_run})
/dev/sda1 on / type ext4 ({o_root})
securityfs on /sys/kernel/security type securityfs (rw,nosuid,nodev,noexec,relatime)
tmpfs on /dev/shm type tmpfs (rw,nosuid,nodev,inode64)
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


def _table(user):
    uid = int(user.get("uid", 0)) if isinstance(user, dict) else 0
    out = []
    for src, tgt, t, size, used, opt, *av in FS:
        tgt = tgt.format(uid=uid)
        opt = opt.format(uidopt="" if uid == 0 else f",uid={uid},gid={uid}")
        avail = av[0] if av else size - used
        if tgt == "/srv/backup":
            u = _srv_usage()
            if u:  # round 9: used blocks = what the files on it add up to (du / find / ls -lR agree with df)
                used, avail = u[0], max(0, size - u[0] - SRV_RESERVED_K)
        out.append((src, tgt, t, size, used, avail, opt))
    return out


# per-mount identity shared by df -i, stat -f, stat %d/%D/%m and mountpoint (round 8)
INODES = {"/": (3268608, 97412), "/srv/backup": (122093568, 41873), "/boot/efi": (0, 0), "/run": (101369, 812),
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


SRV_RESERVED_K = 1921724676 - 1131481130 - 694000000  # ext4 root reserve of sdb1 (unchanged by usage)


def _srv_usage():
    try:
        from cowrie.commands import fsview
        return fsview.srv_usage()
    except Exception:
        return None


def devno(target: str):
    if target.startswith("/run/user/"):
        return DEVNO["/run/user"]
    return DEVNO.get(target, (0, 30))


def inodes(target: str, fstype: str, size_k: int):
    if target == "/srv/backup":
        u = _srv_usage()
        if u:
            return (INODES[target][0], u[1])
    if target in INODES:
        return INODES[target]
    if target.startswith("/run/user/"):
        return (101368, 4)
    return (0, 0) if fstype in ("proc", "sysfs", "devpts") else (max(1, size_k // 4), 1)


def statfs(path: str, user=None, host: str = "") -> dict:
    src, tgt, t, size, used, avail, _o = mount_of(path, user)
    bs = 4096 if t != "vfat" else 512
    ino, iu = inodes(tgt, t, size)
    name, magic = FSTYPE.get(t, (t, 0))
    import hashlib
    fsid = hashlib.md5(f"fsid:{host}:{tgt}".encode()).hexdigest()[:16] if t in ("ext4", "vfat") else "0" * 16
    k = 1024 // bs if bs < 1024 else 1
    div = bs // 1024 if bs >= 1024 else 1
    return {"target": tgt, "type": name, "magic": magic, "bsize": bs, "blocks": size * k // div,
            "bfree": (size - used) * k // div, "bavail": avail * k // div, "files": ino, "ffree": ino - iu,
            "fsid": fsid, "namelen": 255 if t != "vfat" else 1530}


def _human(k, si=False):
    b = float(k) * K
    base = 1000.0 if si else 1024.0
    for unit in ("", "K", "M", "G", "T", "P"):
        if b < base or unit == "P":
            break
        b /= base
    if unit == "":
        return str(int(b))
    # GNU rounds up, one decimal below 10
    import math
    if b < 10:
        v = math.ceil(b * 10) / 10
        return (f"{v:.1f}" if v < 10 else f"{math.ceil(v):.0f}") + unit
    return f"{math.ceil(b):.0f}" + unit


class Command_df(HoneyPotCommand):
    def call(self):
        human = si = typ = want_i = total = False
        only_t = []
        paths = []
        args = list(self.args)
        while args:
            a = args.pop(0)
            if a in ("-h", "--human-readable"):
                human = True
            elif a in ("-H", "--si"):
                si = True
            elif a in ("-T", "--print-type"):
                typ = True
            elif a in ("-i", "--inodes"):
                want_i = True
            elif a in ("--total",):
                total = True
            elif a in ("-k", "-P", "--portability", "-a", "--all", "-l", "--local", "-x"):
                if a == "-x" and args:
                    args.pop(0)
            elif a.startswith("-t") or a.startswith("--type="):
                v = a[2:] if a.startswith("-t") and len(a) > 2 else (a.split("=", 1)[1] if "=" in a else (args.pop(0) if args else ""))
                only_t.append(v)
            elif a == "--help":
                self.write("Usage: df [OPTION]... [FILE]...\nShow information about the file system on which each FILE resides,\nor all file systems by default.\n")
                return
            elif a == "--version":
                self.write("df (GNU coreutils) 9.1\n")
                return
            elif a.startswith("-") and len(a) > 1:
                for ch in a[1:]:
                    if ch == "h":
                        human = True
                    elif ch == "T":
                        typ = True
                    elif ch == "i":
                        want_i = True
                    elif ch == "H":
                        si = True
                    elif ch in "kPalx":
                        pass
                    else:
                        self.errorWrite(f"df: invalid option -- '{ch}'\nTry 'df --help' for more information.\n")
                        self.exit_code = 1  # noqa
                        return
            else:
                paths.append(a)
        rows = _table(self.user if hasattr(self, "user") else {})
        rc = 0
        if paths:
            sel = []
            for p in paths:
                full = self.fs.resolve_path(p, self.cwd)
                if not self.fs.exists(full):
                    self.errorWrite(f"df: {p}: No such file or directory\n")
                    rc = 1
                    continue
                best = max((r for r in rows if full == r[1] or full.startswith(r[1].rstrip("/") + "/")), key=lambda r: len(r[1]))
                sel.append(best)
            rows = sel
        if only_t:
            rows = [r for r in rows if r[2] in only_t]
        hdr = ["Filesystem"] + (["Type"] if typ else [])
        if want_i:
            hdr += ["Inodes", "IUsed", "IFree", "IUse%"]
        else:
            hdr += ["Size" if (human or si) else "1K-blocks", "Used", "Avail" if (human or si) else "Available", "Use%"]
        hdr += ["Mounted on"]
        lines = []
        tot = [0, 0, 0]
        for src, tgt, t, size, used, avail, _ in rows:
            line = [src] + ([t] if typ else [])
            if want_i:
                ino, iu = inodes(tgt, t, size)  # = stat -f
                line += [str(ino), str(iu), str(ino - iu), f"{-(-iu * 100 // ino)}%" if ino else "-"]
            else:
                tot = [tot[0] + size, tot[1] + used, tot[2] + avail]
                pct = f"{-(-used * 100 // (used + avail))}%" if (used + avail) else "-"
                if human or si:
                    line += [_human(size, si), _human(used, si) if used else "0", _human(avail, si), pct]
                else:
                    line += [str(size), str(used), str(avail), pct]
            lines.append(line + [tgt])
        if total and not want_i:
            pct = f"{-(-tot[1] * 100 // (tot[1] + tot[2]))}%"
            f = (lambda v: _human(v, si)) if (human or si) else str
            lines.append(["total"] + (["-"] if typ else []) + [f(tot[0]), f(tot[1]), f(tot[2]), pct, "-"])
        if not lines and paths:
            self.exit_code = rc  # noqa
            return
        allr = [hdr] + lines
        mins = {"Filesystem": 14, "Use%": 4, "IUse%": 5, "Type": 4}
        w = [max([len(r[i]) for r in allr] + [mins.get(hdr[i], 5 if (human or si) else 9)]) for i in range(len(hdr))]
        for r in allr:
            cells = []
            for i, c in enumerate(r):
                if i == len(r) - 1:
                    cells.append(c)
                elif i == 0 or (typ and i == 1):
                    cells.append(c.ljust(w[i]))
                else:
                    cells.append(c.rjust(w[i]))
            self.write(" ".join(cells).rstrip() + "\n")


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
        for tgt in ("/boot/efi", "/srv/backup"):
            r = rows[tgt]
            extra.append(f"{r[0]} on {tgt} type {r[2]} ({r[6]}{',errors=remount-ro' if r[2] == 'ext4' and 'errors' not in r[6] else ''})\n")
        ru = [r for t, r in rows.items() if t.startswith("/run/user/")][0]
        extra.append(f"tmpfs on {ru[1]} type tmpfs ({ru[6]})\n")
        out = txt + "".join(extra)
        if only:
            out = "".join(l + "\n" for l in out.splitlines() if f" type {only} " in l)
        self.write(out)


for name in ("df", "/bin/df", "/usr/bin/df"):
    commands[name] = Command_df
for name in ("mount", "/bin/mount", "/usr/bin/mount"):
    commands[name] = Command_mount
