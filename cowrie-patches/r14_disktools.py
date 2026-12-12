# lab realism patch, round 14 (2026-12-11): DISK TOOLS (blind audit: `sudo dumpe2fs -h /dev/sda1` printed
# nothing, `tune2fs -l /dev/sdb1` nothing, `fdisk -l` "command not found").
#  * dumpe2fs (-h, full group listing, -x), tune2fs (-l + the usual setters, session-local), e2label: e2fsprogs 1.47.0
#    output for the two mounted ext4 file systems, numbers from the same sources as everything else: UUIDs/labels
#    (build_fs.py / sysextra FS_UUIDS), partition sizes (= /sys/block, /proc/partitions, lsblk), free blocks/inodes
#    and reserve (dfmount df / df -i), creation time = lost+found's birth, last mount = the boot's EXT4 remount/mount
#    (dmesg), needs_recovery while mounted. Real errors for non-root, other devices, files, missing paths.
#  * fdisk / sfdisk / cfdisk (util-linux 2.38.1): installed like on every Debian 12 genericcloud image (fdisk +
#    libfdisk1 in dpkg status/info, /usr/sbin binaries, man pages, completions). sda = GPT (cloud image layout
#    1/14/15), sdb = DOS label made by mark's fdisk (sdb1 2048..last sector = its /sys size). -l/-x/-o/-s, sfdisk
#    -l/-d/-J/-s/-F, the interactive fdisk prompt (m p d F n v i w q), colours on a tty like the real tools.
#  * blkid / lsblk: sdb1 PARTUUID = <dos disk id>-01, PTTYPE/PTUUID/PARTTYPE columns, whole-disk blkid, -p;
#    lsblk FSAVAIL/FSUSE%/FSSIZE/FSUSED live from dfmount.
# Installed as src/cowrie/commands/r14_disktools.py, in command_modules before "netfw" (overrides binstubs' stubs
# and sysextra's lsblk/blkid).
from __future__ import annotations

import base64
import calendar
import json as _json
import posixpath
import re
import time
import uuid as _uuid
import zlib

from twisted.internet import reactor

from cowrie.shell import fs as F
from cowrie.commands import sysextra as SX
from cowrie.commands import dfmount as DF
from cowrie.commands.binstubs import B, stdout_tty

commands: dict = {}

E2V = "1.47.0 (5-Feb-2023)"
ULV = "2.38.1"
BPG = 32768          # blocks per group (4K blocks)
IPB = 512            # inode table blocks per group (8192 inodes x 256 B)


def _h(key: str) -> int:
    return zlib.crc32(key.encode()) & 0xFFFFFFFF


def _hu(key: str) -> str:
    import hashlib
    return hashlib.md5(key.encode()).hexdigest()


def _ts(s: str) -> float:
    return float(calendar.timegm(time.strptime(s, "%Y-%m-%d %H:%M:%S")))


def _ctime(t: float) -> str:
    return time.strftime("%a %b %e %H:%M:%S %Y", time.gmtime(t))


# ============================================================================================ block devices
# (start sector, sectors) = persona.py /sys/block/*/start,size = r12_proc /proc/partitions = sysextra DISKS bytes
PARTS = {"sda1": (262144, 104593408), "sda14": (2048, 6144), "sda15": (8192, 253952), "sdb1": (2048, 3907027120)}
DISK_SECT = {"sda": 104857600, "sdb": 3907029168}
DISK_PARTS = {"sda": ["sda1", "sda14", "sda15"], "sdb": ["sdb1"]}
PTTYPE = {"sda": "gpt", "sdb": "dos"}    # sda: the Debian cloud image's GPT; sdb: mark's `fdisk /dev/sdb` (DOS default)
MODEL = "QEMU HARDDISK   "              # = /sys/block/sd?/device/model
GPT_TYPES = {"sda1": ("4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709", "Linux root (x86-64)"),
             "sda14": ("21686148-6449-6E6F-744E-656564454649", "BIOS boot"),
             "sda15": ("C12A7328-F81F-11D2-BA4B-00A0C93EC93B", "EFI System")}
GPT_FIRST, GPT_ENTRIES = 34, 128         # parted (FAI) wrote the image's table: first usable LBA 34
DEVNUM = {"sda": "8:0", "sda1": "8:1", "sda14": "8:14", "sda15": "8:15", "sdb": "8:16", "sdb1": "8:17"}


def disk_of(part: str) -> str:
    return re.sub(r"\d+$", "", part)


def pt_id(host: str, disk: str) -> str:
    """GPT disk GUID (upper case, fdisk style) or the DOS disk identifier (8 hex digits)."""
    if PTTYPE[disk] == "dos":
        return _hu(f"dosid:{host}:{disk}")[:8]
    return str(_uuid.UUID(_hu(f"ptuuid:{host}:{disk}"), version=4)).upper()


def part_uuid(host: str, part: str) -> str:
    """Lower-case PARTUUID as blkid/lsblk print it (= sysextra's for the GPT partitions)."""
    d = disk_of(part)
    if PTTYPE[d] == "dos":
        return f"{pt_id(host, d)}-{int(part[len(d):]):02x}"
    return str(_uuid.UUID(_hu(f"partuuid:{host}:{part}"), version=4))


def _human2(nbytes: int) -> str:
    """util-linux size_to_human_string(SIZE_SUFFIX_3LETTER|SIZE_SUFFIX_SPACE|SIZE_DECIMAL_2DIGITS): '1.82 TiB'."""
    return _human(nbytes, two=True)


def _human(nbytes: int, two: bool = False) -> str:
    units = "BKMGTPE"
    exp = 0
    while exp < 6 and nbytes >= (1 << (10 * (exp + 1))):
        exp += 1
    if exp == 0:
        return f"{nbytes} B" if two else f"{nbytes}B"
    dec = nbytes >> (10 * exp)
    frac = nbytes & ((1 << (10 * exp)) - 1)
    s = str(dec)
    if frac:   # lib/strutils.c size_to_human_string() rounding
        f3 = (frac * 1000) >> (10 * exp)
        if two:
            f = (f3 + 5) // 10
            if f >= 100:
                dec, f = dec + 1, 0
            if f:
                s = f"{dec}.{f // 10}" if f % 10 == 0 else f"{dec}.{f:02d}"
        else:
            f = (f3 + 50) // 100
            if f == 10:
                dec, f = dec + 1, 0
            s = str(dec) + (f".{f}" if f else "")
    return f"{s} {units[exp]}iB" if two else f"{s}{units[exp]}"


# ============================================================================================ ext4 file systems
# Per device: what mke2fs (+ the cloud image's growfs for sda1) left on disk. Free counts come from dfmount.
EXT = {
    "sda1": dict(blocks=104593408 // 8, gdt=7, rgdt=233, jblocks=8192, jstart=196608, jetb=None, mnt="/",
                 created=_ts("2025-03-15 08:12:57"), mnt_off=3.602, mounts=27, label="", image=True,
                 kbw=(196_083_712, 2_000_000), jseq=(0x0021A3C4, 17.3)),
    "sdb1": dict(blocks=3907027120 // 8, gdt=233, rgdt=1024, jblocks=262144, jstart=243826688, jetb=243826687,
                 mnt="/srv/backup", created=_ts("2025-03-18 13:33:20"), mnt_off=5.303, mounts=24, label="backup",
                 image=False, kbw=(7_412_000_000, 21_000_000), jseq=(0x00157E3B, 61.0)),
}
FEATURES = ("has_journal ext_attr resize_inode dir_index filetype needs_recovery extent 64bit flex_bg sparse_super "
            "large_file huge_file dir_nlink extra_isize metadata_csum")


def _df_row(target: str):
    return next(r for r in DF._table({}) if r[1] == target)


def fs_state(cmd, dev: str) -> dict:
    """Superblock values of a mounted ext4 as dumpe2fs reads them right now."""
    d = EXT[dev]
    host = cmd.protocol.hostname
    boot = float(cmd.protocol.boot_time())
    now = time.time()
    src, tgt, typ, size_k, used_k, avail_k, _o = _df_row(d["mnt"])
    ino_tot = DF.INODES[d["mnt"]][0]
    if dev == "sda1":
        # kernel 6.1 writes the counters into the on-disk superblock only at mount/remount (no periodic update):
        # dumpe2fs on a mounted / shows the free counts of the boot
        ub = DF.root_used_k(boot + d["mnt_off"])
        free_b = (size_k - ub) // 4
        tot, iu = DF.INODES["/"]
        ifree = ino_tot - (iu + (ub - DF.ROOT_USED_K) // 24)
        reserved = DF.ROOT_RESERVED_K // 4 - 4096       # df avail = bfree - r_blocks - 4096 resv clusters
    else:
        free_b = (size_k - used_k) // 4
        ifree = ino_tot - DF.inodes(tgt, "ext4", size_k)[1]
        reserved = DF.SRV_RESERVED_K // 4 - 4096
    groups = -(-d["blocks"] // BPG)
    over = None if dev == "sda1" else d["blocks"] - size_k // 4    # mke2fs 1.47 stores it (kernel f_blocks)
    up = max(0.0, now - boot)
    st = dict(dev=dev, d=d, host=host, uuid=SX.Base.FS_UUIDS[dev], label=d["label"], blocks=d["blocks"],
              inodes=ino_tot, ipg=ino_tot // groups, groups=groups, reserved=reserved, free=free_b, ifree=ifree,
              overhead=over, created=d["created"], mounted=boot + d["mnt_off"], written=boot + d["mnt_off"],
              mounts=d["mounts"], maxmounts=-1, checked=d["created"], interval=0, errors="Continue",
              kbw=d["kbw"][0] + int(d["kbw"][1] * ((boot - _ts("2026-10-21 03:12:00")) / 86400.0)),
              seed=str(_uuid.UUID(_hu(f"hashseed:{host}:{dev}"), version=4)),
              csum=_h(f"sb:{host}:{dev}:{free_b}:{ifree}"),
              jseq=d["jseq"][0] + int(up / d["jseq"][1]), jstart=1 + _h(f"js:{dev}:{int(now // 600)}") % (d["jblocks"] - 2),
              jcsum=_h(f"jsb:{host}:{dev}:{int(now // 600)}"), resuid=0, resgid=0)
    # tune2fs changes made in this session
    for k, v in _overrides(cmd).get(dev, {}).items():
        st[k] = v
    return st


def _overrides(cmd) -> dict:
    p = cmd.protocol
    if "_r14_fs" not in p.__dict__:
        p._r14_fs = {}
    return p._r14_fs


def _jsize(blocks: int) -> str:
    k = blocks * 4
    return f"{k // 1024}M" if k >= 8192 else f"{k}k"


def _kbw(kb: int) -> str:
    if kb < (1 << 13):
        return f"{kb} kB"
    if kb < (1 << 23):
        return f"{(kb + (1 << 9)) >> 10} MB"
    if kb < (1 << 33):
        return f"{(kb + (1 << 19)) >> 20} GB"
    return f"{(kb + (1 << 29)) >> 30} TB"


def super_lines(st: dict) -> list:
    """e2p list_super2() for these file systems."""
    L = [("Filesystem volume name", st["label"] or "<none>"), ("Last mounted on", st["d"]["mnt"]),
         ("Filesystem UUID", st["uuid"]), ("Filesystem magic number", "0xEF53"),
         ("Filesystem revision #", "1 (dynamic)"), ("Filesystem features", FEATURES),
         ("Filesystem flags", "signed_directory_hash "), ("Default mount options", "user_xattr acl"),
         ("Filesystem state", "clean"), ("Errors behavior", st["errors"]), ("Filesystem OS type", "Linux"),
         ("Inode count", st["inodes"]), ("Block count", st["blocks"]), ("Reserved block count", st["reserved"])]
    if st["overhead"]:
        L.append(("Overhead clusters", st["overhead"]))
    L += [("Free blocks", st["free"]), ("Free inodes", st["ifree"]), ("First block", 0), ("Block size", 4096),
          ("Fragment size", 4096), ("Group descriptor size", 64), ("Reserved GDT blocks", st["d"]["rgdt"]),
          ("Blocks per group", BPG), ("Fragments per group", BPG), ("Inodes per group", st["ipg"]),
          ("Inode blocks per group", IPB), ("Flex block group size", 16),
          ("Filesystem created", _ctime(st["created"])), ("Last mount time", _ctime(st["mounted"])),
          ("Last write time", _ctime(st["written"])), ("Mount count", st["mounts"]),
          ("Maximum mount count", st["maxmounts"]), ("Last checked", _ctime(st["checked"])),
          ("Check interval", f"{st['interval']} (<none>)" if not st["interval"] else _interval(st["interval"])),
          ]
    if st["interval"]:
        L.append(("Next check after", _ctime(st["checked"] + st["interval"])))
    L += [("Lifetime writes", _kbw(st["kbw"])),
          ("Reserved blocks uid", f"{st['resuid']} (user {'root' if st['resuid'] == 0 else 'unknown'})"),
          ("Reserved blocks gid", f"{st['resgid']} (group {'root' if st['resgid'] == 0 else 'unknown'})"),
          ("First inode", 11), ("@Inode size", 256), ("Required extra isize", 32), ("Desired extra isize", 32),
          ("Journal inode", 8), ("Default directory hash", "half_md4"), ("Directory Hash Seed", st["seed"]),
          ("Journal backup", "inode blocks"), ("Checksum type", "crc32c"), ("Checksum", f"0x{st['csum']:08x}")]
    out = []
    for k, v in L:
        if k == "@Inode size":
            out.append(f"Inode size:\t          {v}")   # e2p prints this one with a tab
        else:
            out.append(f"{k + ':':<26}{v}")
    return out


def _interval(sec: int) -> str:
    if sec % (86400 * 30) == 0:
        return f"{sec} ({sec // (86400 * 30)} months)" if sec // (86400 * 30) != 1 else f"{sec} (1 month)"
    if sec % (86400 * 7) == 0:
        w = sec // (86400 * 7)
        return f"{sec} ({w} week{'s' if w != 1 else ''})"
    if sec % 86400 == 0:
        dd = sec // 86400
        return f"{sec} ({dd} day{'s' if dd != 1 else ''})"
    return f"{sec} (<none>)"


def journal_lines(st: dict) -> list:
    jb = st["d"]["jblocks"]
    L = [("Journal features", "journal_incompat_revoke journal_64bit journal_checksum_v3"),
         ("Total journal size", _jsize(jb)), ("Total journal blocks", jb), ("Max transaction length", jb),
         ("Fast commit length", 0), ("Journal sequence", f"0x{st['jseq'] & 0xFFFFFFFF:08x}"),
         ("Journal start", st["jstart"]), ("Journal checksum type", "crc32c"),
         ("Journal checksum", f"0x{st['jcsum']:08x}")]
    return [f"{k + ':':<26}{v}" for k, v in L]


# ---- the group listing (dumpe2fs without -h) --------------------------------------------------------------
def _backup(g: int) -> bool:
    if g in (0, 1):
        return True
    for b in (3, 5, 7):
        x = b
        while x < g:
            x *= b
        if x == g:
            return True
    return False


_LAYOUT: dict = {}


def layout(st: dict):
    """Per group: (block bitmap, inode bitmap, inode table start) + per-group used-by-metadata counts and the
    data/inode allocation that adds up to the superblock's free counts."""
    dev, n, blocks = st["dev"], st["groups"], st["blocks"]
    key = (dev, st["free"] // 64, st["ifree"] // 16, st["inodes"])
    if _LAYOUT.get(dev, (None,))[0] == key:
        return _LAYOUT[dev][1]
    d = st["d"]
    sbsz = 1 + d["gdt"] + d["rgdt"]
    bb, ib, it = [0] * n, [0] * n, [0] * n
    first = 0
    if d["image"]:  # sda1: mke2fs made 15 groups (2 GB image), growfs added the rest
        k = 15
        for i in range(k):
            bb[i], ib[i], it[i] = sbsz + i, sbsz + k + i, sbsz + 2 * k + i * IPB
        bb[15], ib[15], it[15] = 7957, 7958, 7959
        first = 16
    for g0 in range(first, n, 16):
        k = min(16, n - g0)
        base = g0 * BPG + (sbsz if _backup(g0) else 0)
        for i in range(k):
            bb[g0 + i], ib[g0 + i], it[g0 + i] = base + i, base + k + i, base + 2 * k + i * IPB
    gsize = [BPG] * n
    gsize[-1] = blocks - (n - 1) * BPG
    lead = [0] * n     # used blocks from the group start (sb/gdt, hosted bitmaps/tables, journal)
    tail = [0] * n     # used blocks at the group end (journal extent tree block)
    meta = [0] * n
    hosts = [False] * n
    for g in range(n):
        if _backup(g):
            meta[g] += sbsz
    for g in range(n):
        for blk, cnt in ((bb[g], 1), (ib[g], 1), (it[g], IPB)):
            hg = blk // BPG
            meta[hg] += cnt
            if hg != g:
                hosts[hg] = True
    for g in range(n):
        lead[g] = meta[g]
    if d["image"]:
        lead[0] = 8471   # image flex group: group 0 used up to the resize's group-15 metadata
        meta[0] = 8471
    jg = d["jstart"] // BPG
    left = d["jblocks"]
    g = jg
    jused = [0] * n
    while left > 0 and g < n:
        take = min(left, gsize[g] - lead[g])
        jused[g] = take
        left -= take
        g += 1
    for g in range(n):
        lead[g] += jused[g]
    if d["jetb"]:
        tail[d["jetb"] // BPG] = 1
    nondata = sum(lead) + sum(tail)
    data_total = max(0, blocks - st["free"] - nondata)
    cap = [max(0, gsize[g] - lead[g] - tail[g]) for g in range(n)]
    w = []
    for g in range(n):
        r = (_h(f"w:{dev}:{g}") % 10000) / 10000.0
        if dev == "sda1":
            w.append(8.0 if g < 16 else (2.0 if r < 0.25 else (0.3 if r < 0.55 else 0.0)))
        else:
            fl = (_h(f"fl:{dev}:{g // 16}") % 100) / 100.0
            w.append((1.0 if fl < 0.56 else 0.0) * (0.6 + r))
    data = [0] * n
    rem = data_total
    for _ in range(6):   # water filling
        live = [g for g in range(n) if w[g] > 0 and data[g] < cap[g]]
        if rem <= 0 or not live:
            break
        W = sum(w[g] for g in live)
        give = rem
        for g in live:
            add = min(cap[g] - data[g], int(give * w[g] / W))
            data[g] += add
            rem -= add
    g = 0
    while rem > 0 and g < n:     # whatever is left: first groups with room
        add = min(cap[g] - data[g], rem)
        data[g] += add
        rem -= add
        g += 1
    # inodes
    ipg = st["ipg"]
    iused_total = max(0, st["inodes"] - st["ifree"])
    iw = []
    for g in range(n):
        r = (_h(f"iw:{dev}:{g}") % 10000) / 10000.0
        if dev == "sda1":
            iw.append(20.0 if g < 16 else (1.0 if data[g] and r < 0.5 else 0.0))
        else:
            iw.append(1.0 if (g % 16 == 0 and data[g]) else (0.02 if data[g] and r < 0.1 else 0.0))
    iused = [0] * n
    iused[0] = 11       # reserved inodes 1-10 + lost+found
    remi = iused_total - 11
    for _ in range(6):
        live = [g for g in range(n) if iw[g] > 0 and iused[g] < ipg]
        if remi <= 0 or not live:
            break
        W = sum(iw[g] for g in live)
        give = remi
        for g in live:
            add = min(ipg - iused[g], int(give * iw[g] / W))
            iused[g] += add
            remi -= add
    g = 0
    while remi > 0 and g < n:
        add = min(ipg - iused[g], remi)
        iused[g] += add
        remi -= add
        g += 1
    res = dict(bb=bb, ib=ib, it=it, gsize=gsize, lead=lead, tail=tail, data=data, iused=iused, hosts=hosts,
               jused=jused)
    _LAYOUT[dev] = (key, res)
    return res


def group_lines(st: dict, L: dict, g: int, hexf: bool = False) -> list:
    dev = st["dev"]
    d = st["d"]
    ipg = st["ipg"]
    s = g * BPG
    gs = L["gsize"][g]
    e = s + gs - 1
    wid = max(4, len(f"{st['blocks'] - 1:x}"))

    def N(v):
        return f"0x{v:0{wid}x}" if hexf else str(v)

    def R(a, b):
        return f"{N(a)}-{N(b)}"

    data, iu = L["data"][g], L["iused"][g]
    free = gs - L["lead"][g] - L["tail"][g] - data
    block_uninit = (data == 0 and L["jused"][g] == 0 and not L["hosts"][g] and L["tail"][g] == 0 and g != st["groups"] - 1
                    and not (d["image"] and g < 16))
    inode_uninit = iu == 0
    flags = [x for x, on in (("INODE_UNINIT", inode_uninit), ("BLOCK_UNINIT", block_uninit), ("ITABLE_ZEROED", True)) if on]
    out = [f"Group {g}: (Blocks {R(s, e)}) csum 0x{_h(f'gd:{dev}:{g}:{free}:{iu}') & 0xFFFF:04x} [{', '.join(flags)}]"]
    sbsz = 1 + d["gdt"] + d["rgdt"]
    if _backup(g):
        out.append(f"  {'Primary' if g == 0 else 'Backup'} superblock at {N(s)}, Group descriptors at {R(s + 1, s + d['gdt'])}")
        out.append(f"  Reserved GDT blocks at {R(s + 1 + d['gdt'], s + sbsz - 1)}")

    def rel(blk):
        hg = blk // BPG
        return f"+{blk - s}" if hg == g else f"bg #{hg} + {blk - hg * BPG}"

    bbc = 0 if block_uninit else _h(f"bbc:{dev}:{g}:{free}")
    ibc = 0 if inode_uninit else _h(f"ibc:{dev}:{g}:{iu}")
    out.append(f"  Block bitmap at {N(L['bb'][g])} ({rel(L['bb'][g])}), csum 0x{bbc:08x}")
    out.append(f"  Inode bitmap at {N(L['ib'][g])} ({rel(L['ib'][g])}), csum 0x{ibc:08x}")
    out.append(f"  Inode table at {R(L['it'][g], L['it'][g] + IPB - 1)} ({rel(L['it'][g])})")
    # free inodes: used ones from the start of the group, an occasional hole of deleted files
    i0 = g * ipg + 1
    dirs = 0
    if iu:
        dirs = 2 if g == 0 and iu <= 11 else max(1, iu // (9 if dev == "sda1" else 40))
    franges_i = []
    unused = ipg - iu
    if iu < ipg:
        hole = 0
        if iu > 40 and _h(f"ih:{dev}:{g}") % 3 == 0:
            hole = 1 + _h(f"ihs:{dev}:{g}") % min(30, iu // 4)
            hs = i0 + 11 + _h(f"iho:{dev}:{g}") % (iu - hole - 11) if iu - hole > 11 else i0 + iu
            franges_i.append((hs, hs + hole - 1))
            unused = ipg - iu - hole
        franges_i.append((i0 + iu + hole, i0 + ipg - 1))
    ifree = ipg - iu
    if g == 0 and iu <= 11:
        dirs = 2
    line = f"  {free} free blocks, {ifree} free inodes, {dirs} directories"
    if unused:
        line += f", {unused} unused inodes"
    out.append(line)
    # free blocks: after the data, sometimes split by a hole left by deleted files
    fb = []
    if free > 0:
        ds = s + L["lead"][g]
        fend = e - L["tail"][g]
        if data > 64 and free > 16 and _h(f"bh:{dev}:{g}") % 2 == 0:
            hole = 1 + _h(f"bhs:{dev}:{g}") % min(free // 2, 2048)
            at = ds + _h(f"bho:{dev}:{g}") % max(1, data - 1)
            fb.append((at, at + hole - 1))
            fb.append((ds + data + hole, fend))
        else:
            fb.append((ds + data, fend))
    out.append("  Free blocks: " + ", ".join(N(a) if a == b else R(a, b) for a, b in fb if b >= a))
    out.append("  Free inodes: " + ", ".join(N(a) if a == b else R(a, b) for a, b in franges_i if b >= a))
    return out


# ============================================================================================ device lookup
def resolve(cmd, arg: str):
    """-> (kind, name, path). kind: part/disk (our block devices), blk/chr (other device nodes), file, dir, missing."""
    host = cmd.protocol.hostname
    if arg.startswith(("UUID=", "LABEL=", "PARTUUID=")):
        k, _, v = arg.partition("=")
        for p in PARTS:
            if k == "UUID" and SX.Base.FS_UUIDS.get(p, "").lower() == v.lower().strip('"'):
                return ("part", p, "/dev/" + p)
            if k == "LABEL" and _label_of(cmd, p) == v.strip('"') and v:
                return ("part", p, "/dev/" + p)
            if k == "PARTUUID" and part_uuid(host, p) == v.lower().strip('"'):
                return ("part", p, "/dev/" + p)
        return ("missing", None, arg)
    p = cmd.fs.resolve_path(arg, cmd.cwd)
    for _ in range(20):
        try:
            n = cmd.fs.getfile(p, follow_symlinks=False)
        except Exception:
            n = None
        if n is None:
            return ("missing", None, p)
        if n[F.A_TYPE] == F.T_LINK:
            t = n[F.A_TARGET] or ""
            p = posixpath.normpath(t if t.startswith("/") else posixpath.join(posixpath.dirname(p), t))
            continue
        break
    t = n[F.A_TYPE]
    base = posixpath.basename(p)
    if p.startswith("/dev/") and posixpath.dirname(p) == "/dev":
        if base in PARTS:
            return ("part", base, p)
        if base in DISK_SECT:
            return ("disk", base, p)
    if t == F.T_DIR:
        return ("dir", None, p)
    if t == F.T_BLK:
        return ("blk", base, p)
    if t == F.T_CHR:
        return ("chr", base, p)
    return ("file", None, p)


def _label_of(cmd, part: str) -> str:
    o = _overrides(cmd).get(part, {})
    if "label" in o:
        return o["label"]
    if part in EXT:
        return EXT[part]["label"]
    return "UEFI" if part == "sda15" else ""


def _readable(cmd, kind: str, path: str) -> bool:
    if cmd.is_root:
        return True
    if kind in ("part", "disk"):
        return cmd.in_groups("disk")
    try:
        return cmd.fs.perm(path, "r")
    except Exception:
        return True


def _node_size(cmd, path: str) -> int:
    try:
        n = cmd.fs.getfile(path)
        return int(n[F.A_SIZE] or 0) if n else 0
    except Exception:
        return 0


def probe_note(kind: str, name, path: str, arg: str) -> str:
    """The libblkid hint e2fsprogs prints after 'Bad magic number'."""
    if kind == "disk":
        return f"Found a {PTTYPE[name]} partition table in {arg}\n"
    if kind == "part" and name == "sda15":
        return f"{arg} contains a vfat file system labelled 'UEFI'\n"
    return ""


def open_error(cmd, arg: str):
    """e2fsprogs ext2fs_open() on arg: None if it is one of our ext4 file systems, else (message, errno-ish code,
    kind, name, path)."""
    kind, name, path = resolve(cmd, arg)
    if kind == "missing":
        return ("No such file or directory", 2, kind, name, path)
    if not _readable(cmd, kind, path):
        return ("Permission denied", 13, kind, name, path)
    if kind == "part" and name in EXT:
        return None
    if kind == "dir":
        return ("Is a directory", 21, kind, name, path)
    if kind == "chr" and name in ("null", "full", "tty", "console", "ptmx", "kmsg"):
        return ("Attempt to read block from filesystem resulted in short read", 36, kind, name, path)
    if kind == "file" and _node_size(cmd, path) < 2048:
        return ("Attempt to read block from filesystem resulted in short read", 36, kind, name, path)
    if kind == "blk" and name.startswith("loop"):
        return ("Attempt to read block from filesystem resulted in short read", 36, kind, name, path)
    return ("Bad magic number in super-block", 19, kind, name, path)


# ============================================================================================ e2fsprogs
class Command_dumpe2fs(B):
    cmd_name = "dumpe2fs"
    sbin_only = True
    keep_open = True

    def run(self):
        a = list(self.args)
        opts, rest, bad = set(), [], None
        i = 0
        while i < len(a):
            x = a[i]
            if x.startswith("-") and len(x) > 1 and not rest:
                j = 1
                while j < len(x):
                    c = x[j]
                    if c in "bfghimxV":
                        opts.add(c)
                    elif c == "o":
                        if j + 1 >= len(x):
                            i += 1
                        break
                    else:
                        bad = c
                        break
                    j += 1
                if bad:
                    break
            else:
                rest.append(x)
            i += 1
        self.errorWrite(f"dumpe2fs {E2V}\n")
        if "V" in opts:
            self.errorWrite("\tUsing EXT2FS Library version 1.47.0\n")
            self.exit_code = 0
            return False
        if bad or len(rest) != 1:
            if bad:
                self.errorWrite(f"dumpe2fs: invalid option -- '{bad}'\n")
            self.errorWrite("Usage: dumpe2fs [-bfghimxV] [-o superblock=<num>] [-o blocksize=<num>] device\n")
            self.exit_code = 1
            return False
        dev = rest[0]
        err = open_error(self, dev)
        if err:
            msg, code, kind, name, path = err
            self.errorWrite(f"dumpe2fs: {msg} while trying to open {dev}\nCouldn't find valid filesystem superblock.\n")
            if code == 19:
                self.errorWrite(probe_note(kind, name, path, dev))
            self.exit_code = code
            return False
        st = fs_state(self, resolve(self, dev)[1])
        if "b" in opts:
            return False
        self.write("\n".join(super_lines(st) + journal_lines(st)) + "\n\n")
        if "h" in opts:
            return False
        self.write("\n")
        self._st, self._L, self._g, self._hex = st, layout(st), 0, "x" in opts
        self._stop = False
        self._pump()
        return True

    def _pump(self):
        if self._stop:
            return
        st, n = self._st, self._st["groups"]
        chunk = []
        end = min(n, self._g + 400)
        for g in range(self._g, end):
            chunk.extend(group_lines(st, self._L, g, self._hex))
        self._g = end
        if chunk:
            self.write("\n".join(chunk) + "\n")
        if self._g >= n:
            self.exit()
            return
        reactor.callLater(0.03, self._pump)

    def handle_CTRL_C(self):
        self._stop = True
        self.write("^C\n")
        self.exit(130)


TUNE2FS_USAGE = ("Usage: tune2fs [-c max_mounts_count] [-e errors_behavior] [-f] [-g group]\n"
                 "\t[-i interval[d|m|w]] [-j] [-J journal_options] [-l]\n"
                 "\t[-m reserved_blocks_percent] [-o [^]mount_options[,...]]\n"
                 "\t[-r reserved_blocks_count] [-u user] [-C mount_count]\n"
                 "\t[-L volume_label] [-M last_mounted_dir]\n"
                 "\t[-O [^]feature[,...]] [-Q quota_options]\n"
                 "\t[-E extended-option[,...]] [-T last_check_time] [-U UUID]\n"
                 "\t[-I new_inode_size] [-z undo_file] device\n")


class Command_tune2fs(B):
    cmd_name = "tune2fs"
    sbin_only = True

    def run(self):
        if self.cmd_name == "e2label" or posixpath.basename(getattr(self.pp, "argv0", "") or "") == "e2label":
            return self.e2label()
        import getopt
        try:
            opts, rest = getopt.getopt(list(self.args), "c:e:fg:i:jJ:lm:o:r:s:u:C:E:I:L:M:O:Q:T:U:z:")
        except getopt.GetoptError as e:
            self.write(f"tune2fs {E2V}\n")
            if "requires argument" in e.msg:
                self.errorWrite(f"tune2fs: option requires an argument -- '{e.opt}'\n")
            else:
                self.errorWrite(f"tune2fs: invalid option -- '{e.opt}'\n")
            self.errorWrite(TUNE2FS_USAGE)
            self.exit_code = 1
            return
        self.write(f"tune2fs {E2V}\n")
        if len(rest) != 1:
            self.errorWrite(TUNE2FS_USAGE)
            self.exit_code = 1
            return
        dev = rest[0]
        err = open_error(self, dev)
        if err:
            msg, code, kind, name, path = err
            self.errorWrite(f"tune2fs: {msg} while trying to open {dev}\n")
            self.errorWrite(probe_note(kind, name, path, dev) if code == 19 else "Couldn't find valid filesystem superblock.\n")
            self.exit_code = 1
            return
        part = resolve(self, dev)[1]
        ov = _overrides(self).setdefault(part, {})
        st = fs_state(self, part)
        rc = 0
        for k, v in opts:
            if k == "-c":
                try:
                    n = int(v)
                except ValueError:
                    if v == "random":
                        n = 20 + _h(dev) % 20
                    else:
                        self.errorWrite(f"tune2fs: bad mounts count - {v}\n")
                        self.exit_code = 1
                        return
                if n == 0:
                    n = -1
                ov["maxmounts"] = n
                self.write(f"Setting maximal mount count to {n}\n")
            elif k == "-C":
                try:
                    ov["mounts"] = int(v)
                except ValueError:
                    self.errorWrite(f"tune2fs: bad mounts count - {v}\n")
                    self.exit_code = 1
                    return
                self.write(f"Setting current mount count to {int(v)}\n")
            elif k == "-e":
                m = {"continue": "Continue", "remount-ro": "Remount read-only", "panic": "Panic"}
                if v not in m:
                    self.errorWrite(f"tune2fs: bad error behavior - {v}\n")
                    self.errorWrite(TUNE2FS_USAGE)
                    self.exit_code = 1
                    return
                ov["errors"] = m[v]
                self.write(f"Setting error behavior to {list(m).index(v) + 1}\n")
            elif k == "-i":
                mm = re.fullmatch(r"(\d+)([dmws]?)", v)
                if not mm:
                    self.errorWrite(f"tune2fs: bad interval - {v}\n")
                    self.exit_code = 1
                    return
                mult = {"": 86400, "d": 86400, "w": 7 * 86400, "m": 30 * 86400, "s": 1}[mm.group(2)]
                sec = int(mm.group(1)) * mult
                ov["interval"] = sec
                self.write(f"Setting interval between checks to {sec} seconds\n")
            elif k == "-m":
                try:
                    pct = float(v)
                except ValueError:
                    self.errorWrite(f"tune2fs: bad reserved block ratio - {v}\n")
                    self.exit_code = 1
                    return
                r = int(pct * st["blocks"] / 100.0)
                ov["reserved"] = r
                self.write(f"Setting reserved blocks percentage to {v.rstrip('0').rstrip('.') if '.' in v else v}% ({r} blocks)\n")
            elif k == "-r":
                try:
                    ov["reserved"] = int(v)
                except ValueError:
                    self.errorWrite(f"tune2fs: bad reserved blocks count - {v}\n")
                    self.exit_code = 1
                    return
                self.write(f"Setting reserved blocks count to {int(v)}\n")
            elif k in ("-g", "-u"):
                who = "gid" if k == "-g" else "uid"
                try:
                    num = int(v)
                except ValueError:
                    num = 0 if v == "root" else None
                if num is None:
                    self.errorWrite(f"tune2fs: bad {'gid/group name' if k == '-g' else 'uid/user name'} - {v}\n")
                    self.exit_code = 1
                    return
                ov["resgid" if k == "-g" else "resuid"] = num
                self.write(f"Setting reserved blocks {who} to {num}\n")
            elif k == "-L":
                if len(v.encode()) > 16:
                    self.errorWrite("Warning: label too long, truncating.\n")
                    v = v.encode()[:16].decode("utf-8", "ignore")
                ov["label"] = v
            elif k == "-T":
                self.write(f"Setting time filesystem last checked to {_ctime(time.time())}\n\n")
                ov["checked"] = time.time()
            elif k == "-U":
                self.errorWrite("The UUID may only be changed when the filesystem is unmounted.\n")
                rc = 1
            elif k == "-I":
                self.errorWrite("The inode size may only be changed when the filesystem is unmounted.\n")
                rc = 1
            elif k == "-j":
                self.write("The filesystem already has a journal.\n")
            elif k == "-O":
                for feat in v.split(","):
                    f = feat.strip()
                    if f.startswith("^") and f[1:] in ("has_journal", "metadata_csum", "64bit", "extent", "flex_bg"):
                        self.errorWrite(f"The {f[1:]} feature may only be cleared when the filesystem is\n"
                                        "unmounted or mounted read-only.\n")
                        rc = 1
                    elif f.lstrip("^") not in FEATURES.split() + ["orphan_file", "quota", "project", "encrypt",
                                                                    "casefold", "stable_inodes", "verity",
                                                                    "large_dir", "ea_inode", "inline_data",
                                                                    "fast_commit", "uninit_bg", "dir_index"]:
                        self.errorWrite(f"tune2fs: Invalid filesystem option set: {v}\n")
                        rc = 1
                        break
        if ("-l", "") in opts:
            st = fs_state(self, part)
            self.write("\n".join(super_lines(st)) + "\n")
        self.exit_code = rc

    def e2label(self):
        a = list(self.args)
        if not a or len(a) > 2:
            self.errorWrite("Usage: e2label device [newlabel]\n")
            self.exit_code = 1
            return
        dev = a[0]
        err = open_error(self, dev)
        if err:
            msg, code, kind, name, path = err
            self.errorWrite(f"{getattr(self.pp, 'argv0', None) or 'e2label'}: {msg} while trying to open {dev}\n")
            self.errorWrite(probe_note(kind, name, path, dev) if code == 19 else "Couldn't find valid filesystem superblock.\n")
            self.exit_code = 1
            return
        part = resolve(self, dev)[1]
        if len(a) == 1:
            self.write(_label_of(self, part) + "\n")
            return
        v = a[1]
        if len(v.encode()) > 16:
            self.errorWrite("Warning: label too long, truncating.\n")
            v = v.encode()[:16].decode("utf-8", "ignore")
        _overrides(self).setdefault(part, {})["label"] = v


class Command_e2label(Command_tune2fs):
    cmd_name = "e2label"

    def run(self):
        return self.e2label()


# ============================================================================================ fdisk / sfdisk
B1, B0, GRN, RED = "\x1b[1m", "\x1b[0m", "\x1b[32m", "\x1b[31m"


def _color(cmd) -> bool:
    env = getattr(cmd, "environ", {}) or {}
    return stdout_tty(cmd) and env.get("TERM", "xterm") != "dumb" and "NO_COLOR" not in env


def _table(rows, aligns, color=False):
    """libsmartcols-ish: one space between columns, the last column not padded, header bold on a tty."""
    w = [max(len(r[i]) for r in rows) for i in range(len(aligns))]
    out = []
    for ri, r in enumerate(rows):
        cells = []
        for i, c in enumerate(r):
            last = i == len(aligns) - 1
            cell = c.rjust(w[i]) if aligns[i] == "r" else (c if last else c.ljust(w[i]))
            if ri == 0 and color:
                cell = f"{B1}{cell}{B0}"
            cells.append(cell)
        out.append(" ".join(cells).rstrip() if not (ri == 0 and color) else " ".join(cells))
    return out


class _PT:
    """One disk's partition table as fdisk sees it (copy: the interactive mode may delete entries)."""

    def __init__(self, cmd, disk: str):
        self.cmd, self.disk = cmd, disk
        self.host = cmd.protocol.hostname
        self.label = PTTYPE[disk]
        self.id = pt_id(self.host, disk)
        self.sectors = DISK_SECT[disk]
        self.parts = [p for p in DISK_PARTS[disk]]
        self.last_lba = self.sectors - 34 if self.label == "gpt" else self.sectors - 1
        self.first_lba = GPT_FIRST if self.label == "gpt" else 2048

    def num(self, p):
        return int(p[len(self.disk):])

    def free_segments(self, aligned=True):
        """Free areas; libfdisk lists only what is usable at the 1 MiB grain (sda's 2015-sector tail is not)."""
        used = sorted((PARTS[p][0], PARTS[p][0] + PARTS[p][1] - 1) for p in self.parts)
        segs, pos = [], 2048 if aligned else self.first_lba
        for a, b in used:
            if a > pos:
                segs.append((pos, a - 1))
            pos = max(pos, b + 1)
        if pos <= self.last_lba:
            segs.append((pos, self.last_lba))
        if aligned:
            out = []
            for a, b in segs:
                a2 = -(-a // 2048) * 2048
                b2 = ((b + 1) // 2048) * 2048 - 1
                if b2 > a2:
                    out.append((a2, b2))
            segs = out
        return segs

    def header(self, name: str, color: bool, details: bool = False) -> list:
        nb = self.sectors * 512
        first = f"Disk {name}: {_human2(nb)}, {nb} bytes, {self.sectors} sectors"
        out = [(f"{B1}{first}" if color else first), (f"{B0}" if color else "") + f"Disk model: {MODEL}",
               "Units: sectors of 1 * 512 = 512 bytes", "Sector size (logical/physical): 512 bytes / 512 bytes",
               "I/O size (minimum/optimal): 512 bytes / 512 bytes", f"Disklabel type: {self.label}",
               f"Disk identifier: {self.id if self.label == 'gpt' else '0x' + self.id}"]
        if details and self.label == "gpt":
            out += [f"First usable LBA: {self.first_lba}", f"Last usable LBA: {self.last_lba}",
                    f"Alternative LBA: {self.sectors - 1}", "Partition entries starting LBA: 2",
                    f"Allocated partition entries: {GPT_ENTRIES}", "Partition entries ending LBA: 33"]
        return out

    def cell(self, p, col, devname):
        start, n = PARTS[p]
        typ = GPT_TYPES.get(p, ("", "Linux"))
        c = col.lower()
        if c == "device":
            return devname(p)
        if c == "boot":
            return ""
        if c == "start":
            return str(start)
        if c == "end":
            return str(start + n - 1)
        if c == "sectors":
            return str(n)
        if c == "size":
            return _human(n * 512)
        if c == "type":
            return typ[1] if self.label == "gpt" else "Linux"
        if c == "type-uuid":
            return typ[0]
        if c == "uuid":
            return part_uuid(self.host, p).upper()
        if c == "id":
            return "83"
        if c in ("name", "attrs"):
            return ""
        if c == "cylinders":
            return _human(n * 512)
        return ""

    def listing(self, name, color, details=False, cols=None, devname=None) -> str:
        devname = devname or (lambda p: posixpath.join(posixpath.dirname(name), p) if "/" in name else p)
        out = self.header(name, color, details)
        if self.parts:
            if cols is None:
                if details:
                    cols = (["Device", "Start", "End", "Sectors", "Type-UUID", "UUID", "Name", "Attrs"] if self.label == "gpt"
                            else ["Device", "Boot", "Start", "End", "Sectors", "Id", "Type", "Start-C/H/S", "End-C/H/S", "Attrs"])
                else:
                    cols = (["Device", "Start", "End", "Sectors", "Size", "Type"] if self.label == "gpt"
                            else ["Device", "Boot", "Start", "End", "Sectors", "Size", "Id", "Type"])
            right = {"start", "end", "sectors", "size", "id", "cylinders"}
            rows = [cols] + [[self.cell(p, c, devname) if c not in ("Start-C/H/S", "End-C/H/S") else
                              ("0/32/33" if c.startswith("Start") else "1023/254/63") for c in cols] for p in self.parts]
            aligns = ["r" if c.lower() in right else "l" for c in cols]
            out.append("")
            out += _table(rows, aligns, color)
            if self.label == "gpt" and [PARTS[p][0] for p in self.parts] != sorted(PARTS[p][0] for p in self.parts):
                out += ["", "Partition table entries are not in disk order."]
        return "\n".join(out) + "\n"


def _part_listing(cmd, name, part, color) -> str:
    n = PARTS[part][1]
    nb = n * 512
    first = f"Disk {name}: {_human2(nb)}, {nb} bytes, {n} sectors"
    out = [f"{B1}{first}" if color else first, (B0 if color else "") + "Units: sectors of 1 * 512 = 512 bytes",
           "Sector size (logical/physical): 512 bytes / 512 bytes", "I/O size (minimum/optimal): 512 bytes / 512 bytes"]
    if part == "sda15":   # the FAT boot sector carries 0x55AA: libfdisk sees an empty DOS label
        out += ["Disklabel type: dos", "Disk identifier: 0x00000000"]
    return "\n".join(out) + "\n"


def _file_listing(name, nbytes, color) -> str:
    n = nbytes // 512
    nb = n * 512
    first = f"Disk {name}: {_human2(nb)}, {nb} bytes, {n} sectors"
    return "\n".join([f"{B1}{first}" if color else first, (B0 if color else "") + "Units: sectors of 1 * 512 = 512 bytes",
                      "Sector size (logical/physical): 512 bytes / 512 bytes",
                      "I/O size (minimum/optimal): 512 bytes / 512 bytes"]) + "\n"


class _ListMixin:
    def list_devices(self, devs, details=False, cols=None, prog="fdisk"):
        color = _color(self)
        outs, rc = [], 0
        if not devs:
            if not self.is_root and not self.in_groups("disk"):
                return 0
            for d in ("sda", "sdb"):
                outs.append(_PT(self, d).listing("/dev/" + d, color, details, cols))
        else:
            for arg in devs:
                kind, name, path = resolve(self, arg)
                if kind == "missing":
                    self.errorWrite(f"{prog}: cannot open {arg}: No such file or directory\n")
                    rc = 1
                    continue
                if not _readable(self, kind, path):
                    self.errorWrite(f"{prog}: cannot open {arg}: Permission denied\n")
                    rc = 1
                    continue
                if kind == "disk":
                    outs.append(_PT(self, name).listing(arg, color, details, cols))
                elif kind == "part":
                    outs.append(_part_listing(self, arg, name, color))
                elif kind == "file":
                    outs.append(_file_listing(arg, _node_size(self, path), color))
                elif kind == "dir":
                    self.errorWrite(f"{prog}: cannot open {arg}: Is a directory\n")
                    rc = 1
                elif kind == "blk":
                    continue    # loop devices without a backing file: size 0, nothing listed
                else:
                    self.errorWrite(f"{prog}: cannot open {arg}: Inappropriate ioctl for device\n")
                    rc = 1
        if outs:
            self.write("\n\n".join(outs))
        return rc


FDISK_HELP_GPT = [("GPT", [("M", "enter protective/hybrid MBR")]),
                  ("Generic", [("d", "delete a partition"), ("F", "list free unpartitioned space"),
                               ("l", "list known partition types"), ("n", "add a new partition"),
                               ("p", "print the partition table"), ("t", "change a partition type"),
                               ("v", "verify the partition table"), ("i", "print information about a partition")]),
                  ("Misc", [("m", "print this menu"), ("x", "extra functionality (experts only)")]),
                  ("Script", [("I", "load disk layout from sfdisk script file"), ("O", "dump disk layout to sfdisk script file")]),
                  ("Save & Exit", [("w", "write table to disk and exit"), ("q", "quit without saving changes")]),
                  ("Create a new label", [("g", "create a new empty GPT partition table"),
                                          ("G", "create a new empty SGI (IRIX) partition table"),
                                          ("o", "create a new empty MBR (DOS) partition table"),
                                          ("s", "create a new empty Sun partition table")])]
FDISK_HELP_DOS = [("DOS (MBR)", [("a", "toggle a bootable flag"), ("b", "edit nested BSD disklabel"),
                                 ("c", "toggle the dos compatibility flag")])] + \
                 [(t, items) for t, items in FDISK_HELP_GPT if t != "GPT"]


class Command_fdisk(B, _ListMixin):
    cmd_name = "fdisk"
    sbin_only = True
    keep_open = True

    def run(self):
        import getopt
        try:
            opts, rest = getopt.gnu_getopt(list(self.args), "b:c::Ln::lo:sS:t:u::xC:H:VhW:w:B",
                                           ["list", "list-details", "output=", "getsz", "version", "help", "bytes",
                                            "color=", "colors=", "lock=", "noauto-pt", "protect-boot", "type=",
                                            "units=", "wipe=", "wipe-partitions=", "compatibility=", "sector-size=",
                                            "cylinders=", "heads=", "sectors="])
        except getopt.GetoptError as e:
            if e.opt and len(e.opt) > 1:
                self.errorWrite(f"fdisk: unrecognized option '--{e.opt}'\n")
            else:
                self.errorWrite(f"fdisk: invalid option -- '{e.opt}'\n")
            self.errorWrite("Try 'fdisk --help' for more information.\n")
            self.exit_code = 1
            return False
        o = dict(opts)
        if "-V" in o or "--version" in o:
            self.write(f"fdisk from util-linux {ULV}\n")
            return False
        if "-s" in o or "--getsz" in o:
            for arg in rest:
                kind, name, path = resolve(self, arg)
                if kind == "missing" or not _readable(self, kind, path):
                    why = "No such file or directory" if kind == "missing" else "Permission denied"
                    self.errorWrite(f"fdisk: cannot open {arg}: {why}\n")
                    self.exit_code = 1
                    continue
                n = DISK_SECT.get(name) if kind == "disk" else (PARTS[name][1] if kind == "part" else _node_size(self, path) // 512)
                self.write(f"{n // 2}\n" if len(rest) == 1 else f"{arg}: {n // 2}\n")
            return False
        cols = None
        if "-o" in o or "--output" in o:
            v = o.get("-o") or o.get("--output")
            cols = [c for c in v.lstrip("+").split(",") if c]
            known = {"device", "start", "end", "sectors", "size", "type", "type-uuid", "uuid", "name", "attrs",
                     "boot", "id", "cylinders"}
            for c in cols:
                if c.lower() not in known:
                    self.errorWrite(f"fdisk: unsupported column: {c}\n")
                    self.exit_code = 1
                    return False
            cols = [{"type-uuid": "Type-UUID", "uuid": "UUID", "id": "Id"}.get(c.lower(), c.capitalize()) for c in cols]
        if any(k in o for k in ("-l", "--list", "-x", "--list-details")):
            self.exit_code = self.list_devices(rest, "-x" in o or "--list-details" in o, cols)
            return False
        if len(rest) != 1:
            self.errorWrite("fdisk: bad usage\nTry 'fdisk --help' for more information.\n")
            self.exit_code = 1
            return False
        arg = rest[0]
        kind, name, path = resolve(self, arg)
        if kind == "missing" or not _readable(self, kind, path):
            why = "No such file or directory" if kind == "missing" else "Permission denied"
            self.errorWrite(f"fdisk: cannot open {arg}: {why}\n")
            self.exit_code = 1
            return False
        if kind != "disk":
            self.errorWrite(f"fdisk: cannot open {arg}: Inappropriate ioctl for device\n" if kind in ("chr", "dir")
                            else "")
            if kind in ("chr", "dir"):
                self.exit_code = 1
                return False
        # interactive
        self.color = _color(self)
        self.pt = _PT(self, name) if kind == "disk" else None
        self.devarg = arg
        self.state = "cmd"
        g = GRN if self.color else ""
        z = B0 if self.color else ""
        txt = (f"{g}\nWelcome to fdisk (util-linux {ULV}).\n{z}Changes will remain in memory only, until you decide to "
               "write them.\nBe careful before using the write command.\n\n")
        if self.pt is not None:
            r, z2 = (RED, B0) if self.color else ("", "")
            txt += (f"{r}This disk is currently in use - repartitioning is probably a bad idea.{z2}\n"
                    "It's recommended to umount all file systems, and swapoff all swap\npartitions on this disk.\n\n")
        else:
            txt += ("Device does not contain a recognized partition table.\n"
                    f"Created a new DOS disklabel with disk identifier 0x{_hu('newdos:' + path)[:8]}.\n\n")
        self.write(txt)
        self.prompt()
        return True

    def prompt(self, text="\nCommand (m for help): "):
        self.write("\x1b[?2004h" + text if self.has_pty else text)

    def lineReceived(self, line):
        if self.has_pty:
            self.write("\x1b[?2004l\r")
        c = line.strip()
        st = getattr(self, "state", "cmd")
        if st == "delnum":
            nums = [self.pt.num(p) for p in self.pt.parts]
            pick = c or str(self.default_del)
            if not pick.isdigit() or int(pick) not in nums:
                self.write(f"{RED if self.color else ''}Value out of range.{B0 if self.color else ''}\n")
                self.prompt(self.delprompt)
                return
            pn = f"{self.pt.disk}{int(pick)}"
            self.pt.parts.remove(pn)
            self.changed = True
            self.write(f"\nPartition {int(pick)} has been deleted.\n")
            self.state = "cmd"
            self.prompt()
            return
        if st == "info":
            self.state = "cmd"
            self.prompt()
            return
        if c == "":
            self.prompt()
            return
        if c == "m":
            help_ = FDISK_HELP_DOS if (self.pt and self.pt.label == "dos") else FDISK_HELP_GPT
            out = "\nHelp:\n"
            for title, items in help_:
                out += (f"{B1}\n  {title}\n{B0}" if self.color else f"\n  {title}\n")
                out += "".join(f"   {k}   {v}\n" for k, v in items)
            self.write(out + "\n")
            self.prompt()
        elif c == "p":
            if self.pt:
                txt = self.pt.listing(self.devarg, self.color).replace(f"Disk model: {MODEL}\n", f"Disk model: {MODEL}\n")
                self.write(txt)
            self.prompt()
        elif c == "q":
            self.write("\n")
            self.exit(0)
        elif c == "w":
            self.write("The partition table has been altered.\nCalling ioctl() to re-read partition table.\n"
                       "Re-reading the partition table failed.: Device or resource busy\n\n"
                       "The kernel still uses the old table. The new table will be used at the next reboot or after "
                       "you run partprobe(8) or partx(8).\n\n")
            self.exit(1)
        elif c == "d" and self.pt:
            nums = [self.pt.num(p) for p in self.pt.parts]
            if not nums:
                self.write(f"{RED if self.color else ''}No partition is defined yet!{B0 if self.color else ''}\n")
                self.prompt()
                return
            self.default_del = max(nums)
            if len(nums) == 1:
                pn = self.pt.parts[0]
                self.pt.parts.remove(pn)
                self.write(f"Selected partition {self.pt.num(pn)}\nPartition {self.pt.num(pn)} has been deleted.\n")
                self.prompt()
                return
            self.delprompt = f"Partition number ({_ranges(sorted(nums))}, default {self.default_del}): "
            self.state = "delnum"
            self.prompt(self.delprompt)
        elif c == "F" and self.pt:
            segs = [(a, b) for a, b in self.pt.free_segments() if b - a + 1 >= 2048] if False else self.pt.free_segments()
            tot = sum(b - a + 1 for a, b in segs)
            out = (f"Unpartitioned space {self.devarg}: {_human2(tot * 512)}, {tot * 512} bytes, {tot} sectors\n"
                   "Units: sectors of 1 * 512 = 512 bytes\nSector size (logical/physical): 512 bytes / 512 bytes\n")
            if segs:
                rows = [["Start", "End", "Sectors", "Size"]] + [[str(a), str(b), str(b - a + 1), _human((b - a + 1) * 512)] for a, b in segs]
                out += "\n" + "\n".join(_table(rows, ["r"] * 4, self.color)) + "\n"
            self.write(out)
            self.prompt()
        elif c == "n" and self.pt:
            self.write(f"{RED if self.color else ''}No free sectors available.{B0 if self.color else ''}\n")
            self.prompt()
        elif c == "v" and self.pt:
            segs = self.pt.free_segments(aligned=False)
            tot = sum(b - a + 1 for a, b in segs)
            if self.pt.label == "gpt":
                self.write(f"No errors detected.\nHeader version: 1.0\nUsing {len(self.pt.parts)} out of {GPT_ENTRIES} partitions.\n"
                           f"A total of {tot} free sectors is available in {len(segs)} segment{'s' if len(segs) != 1 else ''}.\n")
            else:
                self.write(f"Remaining {tot} unallocated 512-byte sectors.\n")
            self.prompt()
        elif c == "i" and self.pt:
            nums = [self.pt.num(p) for p in self.pt.parts]
            if not nums:
                self.prompt()
                return
            pn = self.pt.parts[0] if len(nums) == 1 else None
            if pn is None:
                self.state = "info"
                self.prompt(f"Partition number ({_ranges(sorted(nums))}, default {max(nums)}): ")
                return
            s, n = PARTS[pn]
            self.write(f"Selected partition {self.pt.num(pn)}\n         Device: {self.devarg}{self.pt.num(pn)}\n"
                       f"           Boot: \n          Start: {s}\n            End: {s + n - 1}\n        Sectors: {n}\n"
                       f"      Cylinders: {n // 16065 + 1}\n           Size: {_human(n * 512)}\n             Id: 83\n"
                       "           Type: Linux\n    Start-C/H/S: 0/32/33\n      End-C/H/S: 1023/254/63\n")
            self.prompt()
        else:
            known = set("dFlnptvimxIOwqgGosMabc")
            if c in known and len(c) == 1:
                self.write(f"{RED if self.color else ''}{c}: unknown command{B0 if self.color else ''}\n"
                           if c not in "lt" else "")
            else:
                self.write(f"{RED if self.color else ''}{c}: unknown command{B0 if self.color else ''}\n")
            self.prompt()

    def handle_CTRL_C(self):
        self.write("\n")
        self.exit(0)

    def handle_CTRL_D(self):
        self.write("\n")
        self.exit(0)


def _ranges(nums) -> str:
    out, i = [], 0
    while i < len(nums):
        j = i
        while j + 1 < len(nums) and nums[j + 1] == nums[j] + 1:
            j += 1
        out.append(str(nums[i]) if i == j else f"{nums[i]}-{nums[j]}" if j > i + 1 else f"{nums[i]},{nums[j]}")
        i = j + 1
    return ",".join(out)


class Command_sfdisk(B, _ListMixin):
    cmd_name = "sfdisk"
    sbin_only = True

    def run(self):
        import getopt
        try:
            opts, rest = getopt.gnu_getopt(list(self.args), "aAbcdfFgGhJlLnN:o:O:qrsTu:vVX:Y:w:W:",
                                           ["list", "dump", "json", "show-size", "list-free", "version", "help",
                                            "force", "no-reread", "no-act", "quiet", "verify", "backup", "append",
                                            "label=", "label-nested=", "output=", "wipe=", "wipe-partitions=",
                                            "color=", "lock=", "part-type", "part-uuid", "part-label", "part-attrs",
                                            "disk-id", "activate", "delete", "reorder", "move-data", "relocate=",
                                            "show-geometry", "list-types", "sector-size="])
        except getopt.GetoptError as e:
            if e.opt and len(e.opt) > 1:
                self.errorWrite(f"sfdisk: unrecognized option '--{e.opt}'\n")
            else:
                self.errorWrite(f"sfdisk: invalid option -- '{e.opt}'\n")
            self.errorWrite("Try 'sfdisk --help' for more information.\n")
            self.exit_code = 1
            return
        o = dict(opts)
        if "-v" in o or "-V" in o or "--version" in o:
            self.write(f"sfdisk from util-linux {ULV}\n")
            return
        if "-s" in o or "--show-size" in o:
            tot = 0
            if not rest:
                if self.is_root:
                    tot = (DISK_SECT["sda"] + DISK_SECT["sdb"]) // 2
                    self.write(f"total: {tot} blocks\n")
                return
            for arg in rest:
                kind, name, path = resolve(self, arg)
                if kind == "missing" or not _readable(self, kind, path):
                    why = "No such file or directory" if kind == "missing" else "Permission denied"
                    self.errorWrite(f"sfdisk: cannot open {arg}: {why}\n")
                    self.exit_code = 1
                    return
                n = DISK_SECT.get(name) if kind == "disk" else (PARTS[name][1] if kind == "part" else _node_size(self, path) // 512)
                tot += n // 2
                self.write(f"{n // 2}\n" if len(rest) == 1 else f"{arg}: {n // 2:9d}\n")
            if len(rest) > 1:
                self.write(f"total: {tot} blocks\n")
            return
        if "-l" in o or "--list" in o:
            self.exit_code = self.list_devices(rest, False, None, "sfdisk")
            return
        if "-F" in o or "--list-free" in o:
            devs = rest or (["/dev/sda", "/dev/sdb"] if self.is_root else [])
            outs = []
            for arg in devs:
                kind, name, path = resolve(self, arg)
                if kind != "disk" or not _readable(self, kind, path):
                    why = "No such file or directory" if kind == "missing" else "Permission denied"
                    self.errorWrite(f"sfdisk: cannot open {arg}: {why}\n")
                    self.exit_code = 1
                    continue
                pt = _PT(self, name)
                segs = [(a, b) for a, b in pt.free_segments()]
                tot = sum(b - a + 1 for a, b in segs)
                txt = (f"Unpartitioned space {arg}: {_human2(tot * 512)}, {tot * 512} bytes, {tot} sectors\n"
                       "Units: sectors of 1 * 512 = 512 bytes\nSector size (logical/physical): 512 bytes / 512 bytes\n")
                if segs:
                    rows = [["Start", "End", "Sectors", "Size"]] + [[str(a), str(b), str(b - a + 1), _human((b - a + 1) * 512)] for a, b in segs]
                    txt += "\n" + "\n".join(_table(rows, ["r"] * 4, _color(self))) + "\n"
                outs.append(txt)
            self.write("\n".join(outs))
            return
        dump = "-d" in o or "--dump" in o
        js = "-J" in o or "--json" in o
        if not rest:
            self.errorWrite("sfdisk: no disk device specified\n")
            self.exit_code = 1
            return
        arg = rest[0]
        kind, name, path = resolve(self, arg)
        if kind == "missing" or not _readable(self, kind, path):
            why = "No such file or directory" if kind == "missing" else "Permission denied"
            self.errorWrite(f"sfdisk: cannot open {arg}: {why}\n")
            self.exit_code = 1
            return
        if dump or js:
            if kind != "disk":
                self.errorWrite(f"sfdisk: {arg}: does not contain a recognized partition table\n")
                self.exit_code = 1
                return
            pt = _PT(self, name)
            dn = (lambda p: posixpath.join(posixpath.dirname(arg), p)) if "/" in arg else (lambda p: p)
            if js:
                tbl = {"label": pt.label, "id": pt.id if pt.label == "gpt" else "0x" + pt.id, "device": arg,
                       "unit": "sectors"}
                if pt.label == "gpt":
                    tbl.update(firstlba=pt.first_lba, lastlba=pt.last_lba)
                tbl["sectorsize"] = 512
                parts = []
                for p in pt.parts:
                    s, n = PARTS[p]
                    e = {"node": dn(p), "start": s, "size": n}
                    if pt.label == "gpt":
                        e.update(type=GPT_TYPES[p][0], uuid=part_uuid(pt.host, p).upper())
                    else:
                        e["type"] = "83"
                    parts.append(e)
                tbl["partitions"] = parts
                txt = _json.dumps({"partitiontable": tbl}, indent=3)
                txt = txt.replace("},\n         {", "},{")
                self.write(txt + "\n")
                return
            lines = [f"label: {pt.label}", f"label-id: {pt.id if pt.label == 'gpt' else '0x' + pt.id}", f"device: {arg}",
                     "unit: sectors"]
            if pt.label == "gpt":
                lines += [f"first-lba: {pt.first_lba}", f"last-lba: {pt.last_lba}"]
            lines += ["sector-size: 512", ""]
            w = max(len(dn(p)) for p in pt.parts) if pt.parts else 0
            for p in pt.parts:
                s, n = PARTS[p]
                extra = (f", type={GPT_TYPES[p][0]}, uuid={part_uuid(pt.host, p).upper()}" if pt.label == "gpt" else ", type=83")
                lines.append(f"{dn(p).ljust(w)} : start={s:>12}, size={n:>12}{extra}")
            self.write("\n".join(lines) + "\n")
            return
        if kind == "disk":
            self.write(f"\nWelcome to sfdisk (util-linux {ULV}).\nChanges will remain in memory only, until you decide to "
                       "write them.\nBe careful before using the write command.\n\n"
                       "Checking that no-one is using this disk right now ... FAILED\n\n"
                       "This disk is currently in use - repartitioning is probably a bad idea.\n"
                       "Umount all file systems, and swapoff all swap partitions on this disk.\n"
                       "Use the --no-reread flag to suppress this check.\n\n")
            self.errorWrite("sfdisk: Use the --force flag to overrule all checks.\n")
            self.exit_code = 1
            return
        self.errorWrite(f"sfdisk: cannot open {arg}: Inappropriate ioctl for device\n")
        self.exit_code = 1


class Command_cfdisk(B):
    cmd_name = "cfdisk"
    sbin_only = True
    keep_open = True

    def run(self):
        a = [x for x in self.args if not x.startswith("-")]
        for x in self.args:
            if x.startswith("-") and x not in ("-V", "--version", "-h", "--help", "-r", "--read-only", "-z", "--zero"):
                if x.startswith("--"):
                    self.errorWrite(f"cfdisk: unrecognized option '{x}'\n")
                else:
                    self.errorWrite(f"cfdisk: invalid option -- '{x[1:2]}'\n")
                self.errorWrite("Try 'cfdisk --help' for more information.\n")
                self.exit_code = 1
                return False
        if any(x in ("-V", "--version") for x in self.args):
            self.write(f"cfdisk from util-linux {ULV}\n")
            return False
        arg = a[0] if a else "/dev/sda"
        kind, name, path = resolve(self, arg)
        if kind == "missing" or not _readable(self, kind, path):
            why = "No such file or directory" if kind == "missing" else "Permission denied"
            self.errorWrite(f"cfdisk: cannot open {arg}: {why}\n")
            self.exit_code = 1
            return False
        if kind != "disk":
            self.errorWrite(f"cfdisk: cannot open {arg}: Inappropriate ioctl for device\n")
            self.exit_code = 1
            return False
        if not self.has_pty:
            self.errorWrite("cfdisk: failed to read partitions\n" if False else "Error opening terminal: unknown.\n")
            self.exit_code = 1
            return False
        pt = _PT(self, name)
        rows, cols = 24, 80
        try:
            rows, cols = int(self.protocol.user.windowSize[0]), int(self.protocol.user.windowSize[1])
        except Exception:
            pass
        nb = pt.sectors * 512
        lines = ["", f"Disk: {arg}".center(cols).rstrip(),
                 f"Size: {_human2(nb)}, {nb} bytes, {pt.sectors} sectors".center(cols).rstrip(),
                 (f"Label: {pt.label}, identifier: {pt.id}" if pt.label == "gpt" else f"Label: dos, identifier: 0x{pt.id}").center(cols).rstrip(),
                 ""]
        items = sorted(pt.parts, key=lambda p: PARTS[p][0])
        tbl = []
        segs = pt.free_segments()
        if pt.label == "gpt":
            hdr = f"    {'Device':<16}{'Start':>12}{'End':>13}{'Sectors':>13}{'Size':>9} Type"
        else:
            hdr = f"    {'Device':<14}{'Boot':<6}{'Start':>10}{'End':>13}{'Sectors':>13}{'Size':>9}  Id Type"
        for p in items:
            s, n = PARTS[p]
            if pt.label == "gpt":
                tbl.append(f"{arg + p[len(name):]:<16}{s:>12}{s + n - 1:>13}{n:>13}{_human(n * 512):>9} {GPT_TYPES[p][1]}")
            else:
                tbl.append(f"{arg + p[len(name):]:<14}{'':<6}{s:>10}{s + n - 1:>13}{n:>13}{_human(n * 512):>9}  83 Linux")
        for a_, b_ in segs:
            n = b_ - a_ + 1
            tbl.append(f"{'Free space':<16}{a_:>12}{b_:>13}{n:>13}{_human(n * 512):>9}" if pt.label == "gpt" else
                       f"{'Free space':<20}{a_:>10}{b_:>13}{n:>13}{_human(n * 512):>9}")
        scr = ["\x1b[?1049h\x1b[22;0;0t\x1b[1;24r\x1b(B\x1b[m\x1b[4l\x1b[?7h\x1b[H\x1b[2J"]
        body = lines + [hdr] + [(">>  " if i == 0 else "    ") + t for i, t in enumerate(tbl)]
        while len(body) < rows - 6:
            body.append("")
        first = items[0]
        s, n = PARTS[first]
        typ = GPT_TYPES[first][1] if pt.label == "gpt" else "Linux"
        body += ["", "", " " + "-" * (cols - 2),
                 f" Partition UUID: {part_uuid(pt.host, first).upper()}" if pt.label == "gpt" else " Partition type: Linux (83)",
                 f" Partition type: {typ} ({GPT_TYPES[first][0]})" if pt.label == "gpt" else "",
                 " " + "-" * (cols - 2),
                 "     [ Delete ]  [ Resize ]  [  Quit  ]  [  Type  ]  [  Help  ]  [  Write ]  [  Dump  ]",
                 "", "                       Quit program without writing changes"]
        self.write(scr[0] + "\r\n".join(body[:rows]))
        return True

    def lineReceived(self, line):
        self._leave()

    def keystrokeReceived(self, key, mod=None):
        if key in (b"q", "q", b"Q", "Q"):
            self._leave()

    def _leave(self):
        self.write("\x1b[H\x1b[2J\x1b[?1049l\x1b[23;0;0t\r")
        self.exit(0)

    def handle_CTRL_C(self):
        self._leave()


# ============================================================================================ blkid / lsblk
class Command_blkid(SX.Command_blkid):
    def part_uuid(self, dev: str) -> str:
        return part_uuid(self.host, dev)

    def entries(self):
        out = []
        for d in SX.DISKS:
            for p in d["parts"]:
                n = p["name"]
                tags = []
                lab = _label_of(self, n)
                if p["fstype"] == "vfat":
                    tags = [("LABEL_FATBOOT", p["label"]), ("LABEL", p["label"]), ("UUID", self.fat_uuid(n)),
                            ("BLOCK_SIZE", "512"), ("TYPE", "vfat")]
                elif p["fstype"]:
                    tags = ([("LABEL", lab)] if lab else []) + [("UUID", self.disk_uuid(n)), ("BLOCK_SIZE", "4096"),
                                                                ("TYPE", p["fstype"])]
                tags.append(("PARTUUID", self.part_uuid(n)))
                out.append(("/dev/" + n, tags))
        return out

    def probe(self, name):
        """blkid -p (low-level probe, no cache)."""
        if name in DISK_SECT:
            return [("PTUUID", pt_id(self.host, name).lower()), ("PTTYPE", PTTYPE[name])]
        d = disk_of(name)
        base = dict(next(t for pth, t in self.entries() if pth == "/dev/" + name))
        tags = []
        if name in EXT:
            if base.get("LABEL"):
                tags.append(("LABEL", base["LABEL"]))
            tags += [("UUID", base["UUID"]), ("VERSION", "1.0"), ("BLOCK_SIZE", "4096"), ("TYPE", "ext4"),
                     ("USAGE", "filesystem")]
        elif name == "sda15":
            tags += [("LABEL_FATBOOT", "UEFI"), ("LABEL", "UEFI"), ("UUID", base["UUID"]), ("VERSION", "FAT32"),
                     ("BLOCK_SIZE", "512"), ("TYPE", "vfat"), ("USAGE", "filesystem")]
        s, n = PARTS[name]
        tags += [("PART_ENTRY_SCHEME", PTTYPE[d])]
        if PTTYPE[d] == "gpt":
            tags += [("PART_ENTRY_UUID", part_uuid(self.host, name)), ("PART_ENTRY_TYPE", GPT_TYPES[name][0].lower())]
        else:
            tags += [("PART_ENTRY_UUID", part_uuid(self.host, name)), ("PART_ENTRY_TYPE", "0x83")]
        tags += [("PART_ENTRY_NUMBER", name[len(d):]), ("PART_ENTRY_OFFSET", str(s)), ("PART_ENTRY_SIZE", str(n)),
                 ("PART_ENTRY_DISK", DEVNUM[d])]
        return tags

    def run(self):
        o = self.parse("s:o:L:U:t:cgpw:ilhVdu:nkO:S:", ["match-tag=", "output=", "label=", "uuid=", "match-types=",
                                                      "probe", "list-one", "help", "version", "match-token=",
                                                      "usages=", "no-encoding", "info", "list-filesystems",
                                                      "garbage-collect", "cache-file=", "offset=", "size="])
        if o is None:
            return
        opts, rest = o
        keys = [k for k, _ in opts]
        if "-V" in keys or "--version" in keys:
            self.write("blkid from util-linux 2.38.1  (libblkid 2.38.1, 04-Nov-2022)\n")
            return
        probe = "-p" in keys or "--probe" in keys
        if not rest or not (probe or any(resolve(self, r)[0] == "disk" for r in rest)):
            return super().run()
        # whole disks and low-level probing
        tags_f, outfmt = [], "full"
        for k, v in opts:
            if k in ("-s", "--match-tag"):
                tags_f.append(v)
            elif k in ("-o", "--output"):
                outfmt = v
        rc = 2
        for arg in rest:
            kind, name, path = resolve(self, arg)
            if kind == "missing":
                self.errorWrite(f"blkid: error: {arg}: No such file or directory\n") if probe else None
                continue
            if not self.is_root:
                if probe:
                    self.errorWrite(f"blkid: error: {arg}: Permission denied\n")
                continue
            if kind not in ("disk", "part"):
                continue
            tags = self.probe(name) if (probe or kind == "disk") else []
            if kind == "part" and not probe:
                tags = dict(self.entries()).get("/dev/" + name, [])
            if name == "sda14" and probe:
                tags = [t for t in tags if t[0].startswith("PART_ENTRY")]
            if tags_f:
                tags = [t for t in tags if t[0] in tags_f]
            if not tags:
                continue
            rc = 0
            if outfmt == "value":
                self.write("".join(v + "\n" for _, v in tags))
            elif outfmt == "device":
                self.write(arg + "\n")
            elif outfmt in ("export", "udev"):
                self.write((f"DEVNAME={arg}\n" if outfmt == "export" else "") +
                           "".join((f"ID_FS_{k}" if outfmt == "udev" else k) + f"={v}\n" for k, v in tags) + "\n")
            else:
                self.write(f"{arg}: " + " ".join(f'{k}="{v}"' for k, v in tags) + "\n")
        self.exit_code = rc


class Command_lsblk(SX.Command_lsblk):
    COLS = dict(SX.Command_lsblk.COLS, PTUUID="l", PARTTYPENAME="l", PARTN="r", PARTFLAGS="l", PKNAME="l",
                LOG_SEC="r", PHY_SEC="r", MIN_IO="r", OPT_IO="r", DISC_GRAN="r", DISC_MAX="r", WWN="l", REV="l")

    def part_uuid(self, dev: str) -> str:
        return part_uuid(self.host, dev)

    def run(self):
        _refresh_disks()
        return super().run()

    def json(self, cols, byt, nodeps):
        _refresh_disks()
        return super().json(cols, byt, nodeps)

    def cell(self, dev, col, byt, tree, last, paths):
        kind, n = dev["kind"], dev["name"]
        disk = n if kind == "disk" else disk_of(n)
        mnt = dev.get("mount", "")
        if col == "PTTYPE":
            return PTTYPE.get(disk, "")
        if col == "PTUUID":
            v = pt_id(self.host, disk)
            return v.lower()
        if col == "PARTTYPE":
            if kind != "part":
                return ""
            return GPT_TYPES[n][0].lower() if PTTYPE[disk] == "gpt" else "0x83"
        if col == "PARTTYPENAME":
            if kind != "part":
                return ""
            return GPT_TYPES[n][1] if PTTYPE[disk] == "gpt" else "Linux"
        if col == "PARTN":
            return n[len(disk):] if kind == "part" else ""
        if col == "PKNAME":
            return disk if kind == "part" else ""
        if col in ("LOG_SEC", "PHY_SEC", "MIN_IO"):
            return "512"
        if col in ("OPT_IO", "DISC_GRAN", "DISC_MAX"):
            return "0" if col == "OPT_IO" else ("4K" if col == "DISC_GRAN" else "1G")
        if col == "LABEL" and kind == "part":
            return _label_of(self, n)
        if col in ("FSSIZE", "FSUSED", "FSAVAIL", "FSUSE%") and kind == "part" and mnt:
            f = _fs_numbers(dev)
            if f:
                size_b, used_b, avail_b = f
                if col == "FSUSE%":
                    return f"{round(used_b * 100 / size_b)}%" if size_b else ""
                v = {"FSSIZE": size_b, "FSUSED": used_b, "FSAVAIL": avail_b}[col]
                return str(v) if byt else _human(v)
        if col == "MODEL" and kind == "disk":
            return MODEL.strip()
        return super().cell(dev, col, byt, tree, last, paths)


def _fs_numbers(dev):
    """(f_blocks, used, f_bavail) in bytes from the df table, as lsblk's statvfs sees them."""
    try:
        mnt = dev.get("mount", "")
        row = next(r for r in DF._table({}) if r[1] == mnt)
        _s, _t, typ, size_k, used_k, avail_k, _o = row
        return size_k * 1024, used_k * 1024, avail_k * 1024
    except Exception:
        return None


def _refresh_disks():
    """sysextra.DISKS carries a static FSAVAIL for sda1 ('42G'): keep both mounted ext4 + vfat in step with df."""
    try:
        for d in SX.DISKS:
            for p in d["parts"]:
                if p.get("mount"):
                    f = _fs_numbers(p)
                    if f and f[0]:
                        p["avail"] = _human(f[2])
                        p["use"] = f"{round(f[1] * 100 / f[0])}%"
    except Exception:
        pass


# ============================================================================================ registration
def _reg_sbin(cls, *names):
    for n in names:
        commands[n] = cls
        commands[f"/usr/sbin/{n}"] = cls
        commands[f"/sbin/{n}"] = cls


_reg_sbin(Command_dumpe2fs, "dumpe2fs")
_reg_sbin(Command_tune2fs, "tune2fs")
_reg_sbin(Command_e2label, "e2label")
_reg_sbin(Command_fdisk, "fdisk")
_reg_sbin(Command_sfdisk, "sfdisk")
_reg_sbin(Command_cfdisk, "cfdisk")
_reg_sbin(Command_blkid, "blkid")
for _k in ("lsblk", "/usr/bin/lsblk", "/bin/lsblk"):
    commands[_k] = Command_lsblk


# ============================================================================================ the fdisk package
# Debian 12 genericcloud ships fdisk (cloud-guest-utils' growpart depends on `fdisk | gdisk`); this box's dpkg had
# neither. Same source/version as util-linux, files dated like util-linux's.
_BLOBS = {  # real files of fdisk/libfdisk1 2.38.1-5 (man pages, completions, lintian override), base64
    "/usr/share/man/man8/fdisk.8.gz": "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",
    "/usr/share/man/man8/sfdisk.8.gz": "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",
    "/usr/share/man/man8/cfdisk.8.gz": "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",
    "/usr/share/bash-completion/completions/fdisk": "X2ZkaXNrX21vZHVsZSgpCnsKCWxvY2FsIGN1ciBwcmV2IE9QVFMKCUNPTVBSRVBMWT0oKQoJY3VyPSIke0NPTVBfV09SRFNbQ09NUF9DV09SRF19IgoJcHJldj0iJHtDT01QX1dPUkRTW0NPTVBfQ1dPUkQtMV19IgoJY2FzZSAkcHJldiBpbgoJCSctcyd8Jy0tZ2V0c3onKQoJCQlDT01QUkVQTFk9KCAkKGNvbXBnZW4gLVcgIiQobHNibGsgLXBucm8gbmFtZSkiIC0tICRjdXIpICkKCQkJcmV0dXJuIDAKCQkJOzsKCQknLWInfCctLXNlY3Rvci1zaXplJykKCQkJQ09NUFJFUExZPSggJChjb21wZ2VuIC1XICI1MTIgMTAyNCAyMDQ4IDQwOTYiIC0tICRjdXIpICkKCQkJcmV0dXJuIDAKCQkJOzsKCQknLWMnfCctLWNvbXBhdGliaWxpdHknKQoJCQlDT01QUkVQTFk9KCAkKGNvbXBnZW4gLVcgImRvcyBub25kb3MiIC0tICRjdXIpICkKCQkJcmV0dXJuIDAKCQkJOzsKCQknLUwnfCctLWNvbG9yJykKCQkJQ09NUFJFUExZPSggJChjb21wZ2VuIC1XICJhdXRvIG5ldmVyIGFsd2F5cyIgLS0gJGN1cikgKQoJCQlyZXR1cm4gMAoJCQk7OwoJCSctLW91dHB1dCcpCgkJCWxvY2FsIHByZWZpeCByZWFsY3VyIE9VVFBVVF9BTEwgT1VUUFVUCgkJCXJlYWxjdXI9IiR7Y3VyIyMqLH0iCgkJCXByZWZpeD0iJHtjdXIlJHJlYWxjdXJ9IgoJCQlPVVRQVVRfQUxMPSIKCQkJCUF0dHJzCgkJCQlCb290CgkJCQlCc2l6ZQoJCQkJQ3BnCgkJCQlDeWxpbmRlcnMKCQkJCURldmljZQoJCQkJRW5kCgkJCQlFbmQtQy9IL1MKCQkJCUZsYWdzCgkJCQlGc2l6ZQoJCQkJSWQKCQkJCU5hbWUKCQkJCVNlY3RvcnMKCQkJCVNpemUKCQkJCVNsaWNlCgkJCQlTdGFydAoJCQkJU3RhcnQtQy9IL1MKCQkJCVR5cGUKCQkJCVR5cGUtVVVJRAoJCQkJVVVJRAoJCQkiCgkJCWZvciBXT1JEIGluICRPVVRQVVRfQUxMOyBkbwoJCQkJaWYgISBbWyAkcHJlZml4ID09ICoiJFdPUkQiKiBdXTsgdGhlbgoJCQkJCU9VVFBVVD0iJFdPUkQgJHtPVVRQVVQ6LSIifSIKCQkJCWZpCgkJCWRvbmUKCQkJY29tcG9wdCAtbyBub3NwYWNlCgkJCUNPTVBSRVBMWT0oICQoY29tcGdlbiAtUCAiJHByZWZpeCIgLVcgIiRPVVRQVVQiIC1TICcsJyAtLSAiJHJlYWxjdXIiKSApCgkJCXJldHVybiAwCgkJCTs7CgkJJy11J3wnLS11bml0cycpCgkJCUNPTVBSRVBMWT0oICQoY29tcGdlbiAtVyAiY3lsaW5kZXJzIHNlY3RvcnMiIC0tICRjdXIpICkKCQkJcmV0dXJuIDAKCQkJOzsKCQknLUMnfCctLWN5bGluZGVycyd8Jy1IJ3wnLS1oZWFkcyd8Jy1TJ3wnLS1zZWN0b3JzJykKCQkJQ09NUFJFUExZPSggJChjb21wZ2VuIC1XICJudW1iZXIiIC0tICRjdXIpICkKCQkJcmV0dXJuIDAKCQkJOzsKCQknLWgnfCctLWhlbHAnfCctdid8Jy0tdmVyc2lvbid8Jy1WJ3wnLS1saXN0JykKCQkJcmV0dXJuIDAKCQkJOzsKCWVzYWMKCWNhc2UgJGN1ciBpbgoJCS0qKQoJCQlPUFRTPSItLXNlY3Rvci1zaXplCgkJCQktLXByb3RlY3QtYm9vdAoJCQkJLS1jb21wYXRpYmlsaXR5CgkJCQktLWNvbG9yCgkJCQktLWxpc3QKCQkJCS0tbGlzdC1kZXRhaWxzCgkJCQktLW5vYXV0by1wdAoJCQkJLS1sb2NrCgkJCQktLW91dHB1dAoJCQkJLS10eXBlCgkJCQktLXVuaXRzCgkJCQktLWdldHN6CgkJCQktLWJ5dGVzCgkJCQktLXdpcGUKCQkJCS0td2lwZS1wYXJ0aXRpb25zCgkJCQktLWN5bGluZGVycwoJCQkJLS1oZWFkcwoJCQkJLS1zZWN0b3JzCgkJCQktLWhlbHAKCQkJCS0tdmVyc2lvbiIKCQkJQ09NUFJFUExZPSggJChjb21wZ2VuIC1XICIke09QVFNbKl19IiAtLSAkY3VyKSApCgkJCXJldHVybiAwCgkJCTs7Cgllc2FjCgljb21wb3B0IC1vIGJhc2hkZWZhdWx0IC1vIGRlZmF1bHQKCUNPTVBSRVBMWT0oICQoY29tcGdlbiAtVyAiJChsc2JsayAtcG5ybyBuYW1lKSIgLS0gJGN1cikgKQoJcmV0dXJuIDAKfQpjb21wbGV0ZSAtRiBfZmRpc2tfbW9kdWxlIGZkaXNrCg==",
    "/usr/share/bash-completion/completions/sfdisk": "X3NmZGlza19tb2R1bGUoKQp7Cglsb2NhbCBjdXIgcHJldiBPUFRTCglDT01QUkVQTFk9KCkKCWN1cj0iJHtDT01QX1dPUkRTW0NPTVBfQ1dPUkRdfSIKCXByZXY9IiR7Q09NUF9XT1JEU1tDT01QX0NXT1JELTFdfSIKCWNhc2UgJHByZXYgaW4KCQknLWQnfCctLWR1bXAnfCctSid8Jy0tanNvbid8Jy1sJ3wnLS1saXN0J3wnLUYnfCctLWxpc3QtZnJlZSd8Jy1yJ3wnLS1yZW9yZGVyJ3wnLXMnfCctLXNob3ctc2l6ZSd8Jy1WJ3wnLS12ZXJpZnknfCctQSd8Jy0tYWN0aXZhdGUnfCctLWRlbGV0ZScpCgkJCWNvbXBvcHQgLW8gYmFzaGRlZmF1bHQgLW8gZGVmYXVsdAoJCQlDT01QUkVQTFk9KCAkKGNvbXBnZW4gLVcgIiQobHNibGsgLWRwbnJvIG5hbWUpIiAtLSAkY3VyKSApCgkJCXJldHVybiAwCgkJCTs7CgkJJy1OJ3wnLS1wYXJ0bm8nKQoJCQlDT01QUkVQTFk9KCAkKGNvbXBnZW4gLVcgIm51bWJlciIgLS0gJGN1cikgKQoJCQlyZXR1cm4gMAoJCQk7OwoJCSctLWNvbG9yJ3wnLXcnfCctLXdpcGUnfCctVyd8Jy0td2lwZS1wYXJ0aXRpb25zJykKCQkJQ09NUFJFUExZPSggJChjb21wZ2VuIC1XICJhdXRvIG5ldmVyIGFsd2F5cyIgLS0gJGN1cikgKQoJCQlyZXR1cm4gMAoJCQk7OwoJCSctbyd8Jy0tb3V0cHV0JykKCQkJbG9jYWwgcHJlZml4IHJlYWxjdXIgT1VUUFVUX0FMTCBPVVRQVVQKCQkJcmVhbGN1cj0iJHtjdXIjIyosfSIKCQkJcHJlZml4PSIke2N1ciUkcmVhbGN1cn0iCgkJCU9VVFBVVF9BTEw9IgoJCQkJQXR0cnMgQm9vdCBCc2l6ZSBDcGcgQ3lsaW5kZXJzIERldmljZSBFbmQKCQkJCUVuZC1DL0gvUyBGbGFncyBGc2l6ZSBJZCBOYW1lIFNlY3RvcnMgU2l6ZQoJCQkJU2xpY2UgU3RhcnQgU3RhcnQtQy9IL1MgVHlwZSBUeXBlLVVVSUQgVVVJRAoJCQkiCgkJCWZvciBXT1JEIGluICRPVVRQVVRfQUxMOyBkbwoJCQkJaWYgISBbWyAkcHJlZml4ID09ICoiJFdPUkQiKiBdXTsgdGhlbgoJCQkJCU9VVFBVVD0iJFdPUkQgJHtPVVRQVVQ6LSIifSIKCQkJCWZpCgkJCWRvbmUKCQkJY29tcG9wdCAtbyBub3NwYWNlCgkJCUNPTVBSRVBMWT0oICQoY29tcGdlbiAtUCAiJHByZWZpeCIgLVcgIiRPVVRQVVQiIC1TICcsJyAtLSAiJHJlYWxjdXIiKSApCgkJCXJldHVybiAwCgkJCTs7CgkJJy1PJ3wnLS1iYWNrdXAtZmlsZScpCgkJCWxvY2FsIElGUz0kJ1xuJwoJCQljb21wb3B0IC1vIGZpbGVuYW1lcwoJCQlDT01QUkVQTFk9KCAkKGNvbXBnZW4gLWYgLS0gJGN1cikgKQoJCQlyZXR1cm4gMAoJCQk7OwoJCSctaCd8Jy0taGVscCd8Jy12J3wnLS12ZXJzaW9uJykKCQkJcmV0dXJuIDAKCQkJOzsKCWVzYWMKCWNhc2UgJGN1ciBpbgoJCSc9JykKCQkJY3VyPSR7Y3VyIz19CgkJCTs7CgkJLSopCgkJCU9QVFM9IgoJCQkJLS1hY3RpdmF0ZQoJCQkJLS1kdW1wCgkJCQktLWpzb24KCQkJCS0tc2hvdy1nZW9tZXRyeQoJCQkJLS1saXN0CgkJCQktLWxpc3QtZnJlZQoJCQkJLS1kaXNrLWlkCgkJCQktLXJlb3JkZXIKCQkJCS0tc2hvdy1zaXplCgkJCQktLWxpc3QtdHlwZXMKCQkJCS0tdmVyaWZ5CgkJCQktLXJlbG9jYXRlCgkJCQktLWRlbGV0ZQoJCQkJLS1wYXJ0LWxhYmVsCgkJCQktLXBhcnQtdHlwZQoJCQkJLS1wYXJ0LXV1aWQKCQkJCS0tcGFydC1hdHRycwoJCQkJLS1hcHBlbmQKCQkJCS0tYmFja3VwCgkJCQktLWJhY2t1cC1wdC1zZWN0b3JzCgkJCQktLWJ5dGVzCgkJCQktLW1vdmUtZGF0YQoJCQkJLS1mb3JjZQoJCQkJLS1jb2xvcgoJCQkJLS1sb2NrCgkJCQktLXBhcnRubwoJCQkJLS1uby1hY3QKCQkJCS0tbm8tcmVyZWFkCgkJCQktLW5vLXRlbGwta2VybmVsCgkJCQktLWJhY2t1cC1maWxlCgkJCQktLW91dHB1dAoJCQkJLS1xdWlldAoJCQkJLS13aXBlCgkJCQktLXdpcGUtcGFydGl0aW9ucwoJCQkJLS1sYWJlbAoJCQkJLS1sYWJlbC1uZXN0ZWQKCQkJCS0taGVscAoJCQkJLS12ZXJzaW9uCgkJCSIKCQkJQ09NUFJFUExZPSggJChjb21wZ2VuIC1XICIke09QVFNbKl19IiAtLSAkY3VyKSApCgkJCXJldHVybiAwCgkJCTs7Cgllc2FjCgljb21wb3B0IC1vIGJhc2hkZWZhdWx0IC1vIGRlZmF1bHQKCUNPTVBSRVBMWT0oICQoY29tcGdlbiAtVyAiJChsc2JsayAtcG5ybyBuYW1lKSIgLS0gJGN1cikgKQoJcmV0dXJuIDAKfQpjb21wbGV0ZSAtRiBfc2ZkaXNrX21vZHVsZSBzZmRpc2sK",
    "/usr/share/bash-completion/completions/cfdisk": "X2NmZGlza19tb2R1bGUoKQp7Cglsb2NhbCBjdXIgcHJldiBPUFRTCglDT01QUkVQTFk9KCkKCWN1cj0iJHtDT01QX1dPUkRTW0NPTVBfQ1dPUkRdfSIKCXByZXY9IiR7Q09NUF9XT1JEU1tDT01QX0NXT1JELTFdfSIKCWNhc2UgJHByZXYgaW4KCQknLUwnfCctLWNvbG9yJykKCQkJQ09NUFJFUExZPSggJChjb21wZ2VuIC1XICJhdXRvIG5ldmVyIGFsd2F5cyIgLS0gJGN1cikgKQoJCQlyZXR1cm4gMAoJCQk7OwoJCSctVid8Jy0tdmVyc2lvbid8J2gnfCctLWhlbHAnKQoJCQlyZXR1cm4gMAoJCQk7OwoJZXNhYwoJY2FzZSAkY3VyIGluCgkJLSopCgkJCU9QVFM9IgktLWNvbG9yCgkJCQktLXplcm8KCQkJCS0tbG9jawoJCQkJLS1oZWxwCgkJCQktLXJlYWQtb25seQoJCQkJLS12ZXJzaW9uIgoJCQlDT01QUkVQTFk9KCAkKGNvbXBnZW4gLVcgIiR7T1BUU1sqXX0iIC0tICRjdXIpICkKCQkJcmV0dXJuIDAKCQkJOzsKCWVzYWMKCWNvbXBvcHQgLW8gYmFzaGRlZmF1bHQgLW8gZGVmYXVsdAoJQ09NUFJFUExZPSggJChjb21wZ2VuIC1XICIkKGxzYmxrIC1wbnJvIG5hbWUpIiAtLSAkY3VyKSApCglyZXR1cm4gMAp9CmNvbXBsZXRlIC1GIF9jZmRpc2tfbW9kdWxlIGNmZGlzawo=",
    "/usr/share/lintian/overrides/libfdisk1": "bGliZmRpc2sxOiBtaXNzaW5nLWRlcGVuZHMtb24tc2Vuc2libGUtdXRpbHMgc2Vuc2libGUtcGFnZXIgW3Vzci9saWIveDg2XzY0LWxpbnV4LWdudS9saWJmZGlzay5zby4xLjEuMF0K",
}


def _blobs():
    return {k: base64.b64decode(v) for k, v in _BLOBS.items()}


FDISK_LIST = ["/.", "/sbin", "/sbin/cfdisk", "/sbin/fdisk", "/sbin/sfdisk", "/usr", "/usr/share",
              "/usr/share/bash-completion", "/usr/share/bash-completion/completions",
              "/usr/share/bash-completion/completions/cfdisk", "/usr/share/bash-completion/completions/fdisk",
              "/usr/share/bash-completion/completions/sfdisk", "/usr/share/doc", "/usr/share/doc/fdisk",
              "/usr/share/doc/fdisk/changelog.Debian.gz", "/usr/share/doc/fdisk/changelog.gz",
              "/usr/share/doc/fdisk/copyright", "/usr/share/man", "/usr/share/man/man8",
              "/usr/share/man/man8/cfdisk.8.gz", "/usr/share/man/man8/fdisk.8.gz", "/usr/share/man/man8/sfdisk.8.gz"]
LIBFDISK_LIST = ["/.", "/usr", "/usr/lib", "/usr/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu/libfdisk.so.1.1.0",
                 "/usr/share", "/usr/share/doc", "/usr/share/doc/libfdisk1", "/usr/share/doc/libfdisk1/changelog.Debian.gz",
                 "/usr/share/doc/libfdisk1/changelog.gz", "/usr/share/doc/libfdisk1/copyright", "/usr/share/lintian",
                 "/usr/share/lintian/overrides", "/usr/share/lintian/overrides/libfdisk1",
                 "/usr/lib/x86_64-linux-gnu/libfdisk.so.1"]
FDISK_FILES = {  # path in the .deb -> (size, mode)
    "/sbin/cfdisk": (109224, 0o100755), "/sbin/fdisk": (162152, 0o100755), "/sbin/sfdisk": (149816, 0o100755),
    "/usr/share/bash-completion/completions/cfdisk": (608, 0o100644),
    "/usr/share/bash-completion/completions/fdisk": (1915, 0o100644),
    "/usr/share/bash-completion/completions/sfdisk": (2148, 0o100644),
    "/usr/share/doc/fdisk/changelog.Debian.gz": (8221, 0o100644), "/usr/share/doc/fdisk/changelog.gz": (113, 0o100644),
    "/usr/share/doc/fdisk/copyright": (23237, 0o100644), "/usr/share/man/man8/cfdisk.8.gz": (3479, 0o100644),
    "/usr/share/man/man8/fdisk.8.gz": (6466, 0o100644), "/usr/share/man/man8/sfdisk.8.gz": (9255, 0o100644),
}
LIBFDISK_FILES = {
    "/usr/lib/x86_64-linux-gnu/libfdisk.so.1.1.0": (484640, 0o100644),
    "/usr/share/doc/libfdisk1/changelog.Debian.gz": (8222, 0o100644),
    "/usr/share/doc/libfdisk1/changelog.gz": (113, 0o100644), "/usr/share/doc/libfdisk1/copyright": (23237, 0o100644),
    "/usr/share/lintian/overrides/libfdisk1": (105, 0o100644),
}
FDISK_DESC = (" This package contains the classic fdisk, sfdisk and cfdisk partitioning\n"
              " utilities from the util-linux suite.\n .\n"
              " The utilities included in this package allow you to partition\n"
              " your hard disk. The utilities supports both modern and legacy\n"
              " partition tables (eg. GPT, MBR, etc).\n .\n"
              " The fdisk utility is the classical text-mode utility.\n"
              " The cfdisk utilitity gives a more userfriendly curses based interface.\n"
              " The sfdisk utility is mostly for automation and scripting uses.\n")


def _status_blocks(ver: str):
    fd = ("Package: fdisk\nStatus: install ok installed\nPriority: important\nSection: utils\nInstalled-Size: 484\n"
          "Maintainer: util-linux packagers <util-linux@packages.debian.org>\nArchitecture: amd64\nMulti-Arch: foreign\n"
          f"Source: util-linux\nVersion: {ver}\n"
          "Depends: libc6 (>= 2.34), libfdisk1 (>= 2.38), libmount1 (>= 2.24.2), libncursesw6 (>= 6), "
          "libreadline8 (>= 6.0), libsmartcols1 (>= 2.28~rc1), libtinfo6 (>= 6)\nRecommends: sensible-utils\n"
          "Description: collection of partitioning utilities\n" + FDISK_DESC +
          "Homepage: https://www.kernel.org/pub/linux/utils/util-linux/\n")
    lib = ("Package: libfdisk1\nStatus: install ok installed\nPriority: optional\nSection: libs\nInstalled-Size: 534\n"
           "Maintainer: util-linux packagers <util-linux@packages.debian.org>\nArchitecture: amd64\nMulti-Arch: same\n"
           f"Source: util-linux\nVersion: {ver}\n"
           "Depends: libblkid1 (>= 2.24.2), libc6 (>= 2.33), libuuid1 (>= 2.16)\n"
           "Description: fdisk partitioning library\n The libfdisk library is used for manipulating partition tables. It is\n"
           " the core of the fdisk, cfdisk, and sfdisk tools.\n"
           "Homepage: https://www.kernel.org/pub/linux/utils/util-linux/\n")
    return [("fdisk", fd), ("libfdisk1", lib)]


def _util_linux_version(tree, RP) -> str:
    try:
        st = RP._realfile_bytes("/var/lib/dpkg/status").decode("utf-8", "replace")
        m = re.search(r"^Package: util-linux\n(?:[^\n]+\n)*?Version: (\S+)", st, re.M)
        if m:
            return m.group(1)
    except Exception:
        pass
    return "2.38.1-5+deb12u3"


def _install_fdisk_pkg(RP, tree):
    if RP._walk(tree, "/usr/sbin/fdisk") is not None:
        return
    ref = RP._walk(tree, "/usr/sbin/blkid")
    t = float(ref[F.A_CTIME]) if ref is not None and ref[F.A_CTIME] else 1732219314.0
    tl = float((RP._walk(tree, "/var/lib/dpkg/info/util-linux.list") or [None] * 10)[F.A_CTIME] or RP.PKG_MTIME)
    blobs = _blobs()
    cp = RP._walk(tree, "/usr/share/doc/util-linux/copyright")
    for files in (FDISK_FILES, LIBFDISK_FILES):
        for path, (size, mode) in files.items():
            real = path.replace("/sbin/", "/usr/sbin/", 1) if path.startswith("/sbin/") else path
            mt = 1659604125.0 if path.endswith("/changelog.gz") else t
            n = RP._put(tree, real, size, mode, contents=blobs.get(path), t=mt)
            if path.endswith("/copyright") and cp is not None:
                for i in (F.A_CONTENTS, F.A_REALFILE):
                    if i < len(cp) and cp[i] is not None:
                        while len(n) <= i:
                            n.append(None)
                        n[i] = cp[i]
                n[F.A_SIZE] = cp[F.A_SIZE]
    RP._link(tree, "/usr/lib/x86_64-linux-gnu/libfdisk.so.1", "libfdisk.so.1.1.0", t=tl)
    for name, lst, files in (("fdisk", FDISK_LIST, FDISK_FILES), ("libfdisk1:amd64", LIBFDISK_LIST, LIBFDISK_FILES)):
        RP._put(tree, f"/var/lib/dpkg/info/{name}.list", contents=("\n".join(lst) + "\n").encode(), replace=True, t=tl)
        md5 = "".join(f"{_hu('pkgfile:' + name + p)}  {p.lstrip('/')}\n" for p in lst if p in files)
        RP._put(tree, f"/var/lib/dpkg/info/{name}.md5sums", contents=md5.encode(), replace=True, t=tl)
    RP._put(tree, "/var/lib/dpkg/info/libfdisk1:amd64.shlibs",
            contents=b"libfdisk 1 libfdisk1 (>= 2.33)\nudeb: libfdisk 1 libfdisk1-udeb (>= 2.33)\n", replace=True, t=tl)
    RP._put(tree, "/var/lib/dpkg/info/libfdisk1:amd64.triggers",
            contents=b"# Triggers added by dh_makeshlibs/13.11.4\nactivate-noawait ldconfig\n", replace=True, t=tl)
    RP._put(tree, "/var/lib/dpkg/info/libfdisk1:amd64.symbols", 12338, t=tl)


def _install_dev_links(RP, tree):
    """/dev/disk/by-partuuid (udev 60-persistent-storage), next to persona's by-uuid/by-label/by-path."""
    if RP._walk(tree, "/dev/disk/by-partuuid") is not None or RP._walk(tree, "/dev/disk") is None:
        return
    from cowrie.core.config import CowrieConfig
    host = CowrieConfig.get("honeypot", "hostname", fallback="bkp-node-04")
    try:
        boot = float(DF._boot())
    except Exception:
        boot = _ts("2026-10-21 03:12:00")
    for p in ("sda1", "sda14", "sda15", "sdb1"):
        RP._link(tree, f"/dev/disk/by-partuuid/{part_uuid(host, p)}", f"../../{p}", t=boot)
    d = RP._walk(tree, "/dev/disk/by-partuuid")
    d[F.A_SIZE], d[F.A_CTIME], d[F.A_MODE] = 40 + 20 * len(d[F.A_CONTENTS]), boot, 0o40755
    top = RP._walk(tree, "/dev/disk")
    top[F.A_SIZE] = 40 + 20 * len(top[F.A_CONTENTS])


def _hook_packages():
    try:
        from cowrie.commands import r12_packages as RP
    except Exception:
        return
    orig = RP._setup_fs
    if getattr(orig, "_r14", False):
        return

    def _setup_fs():
        tree = RP._tree()
        ready = RP._walk(tree, "/usr/share/man/man1") is not None and not getattr(_setup_fs, "done", False)
        if ready:
            have = {m.group(1) for m in re.finditer(r"^Package: (\S+)",
                                                     RP._realfile_bytes("/var/lib/dpkg/status").decode("utf-8", "replace"), re.M)}
            if "fdisk" not in have:
                ver = _util_linux_version(tree, RP)
                for nm, blk in _status_blocks(ver):
                    if nm not in [x for x, _ in RP._ADDED_STATUS]:
                        RP._ADDED_STATUS.append((nm, blk))
                if ("libfdisk1", "amd64") not in RP._AUTO_ADDED:
                    RP._AUTO_ADDED.append(("libfdisk1", "amd64"))
        r = orig()
        if ready:
            _setup_fs.done = True
            try:
                _install_fdisk_pkg(RP, tree)
                _install_dev_links(RP, tree)
            except Exception:
                from twisted.python import log
                import traceback
                log.msg("r14_disktools: fdisk package setup failed: " + traceback.format_exc())
        return r

    _setup_fs._r14 = True
    RP._setup_fs = _setup_fs


_hook_packages()
