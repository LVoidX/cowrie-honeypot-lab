# ABOUTME: round 23 P0 - bounded memory for generated file content read through the python emulator (OOM-kill fix).
"""Round 23, lab 5, P0: any visitor could make twistd grow to 1.5 GB and get Cowrie killed by the memcg OOM killer
(350 MB cap) with e.g. `python3 -c "for p in glob(segments): open(p,'rb').read(4<<20)"` over ~2,158 borg segments.

Cause: pyperl.Host.open() appended every PyFile (which holds the WHOLE generated content of the file, 2 MiB per borg
segment, plus a bytearray copy) to Host.open_files "so close_all() can flush them at exit" - also read-only ones, and
also files already closed by `with`. Nothing was freed until the command ended: 2,158 x ~4 MiB = 9 GB.

Fix (monkeypatches only, same visible behaviour):
  1. read-only PyFiles are not kept in open_files (nothing to flush): the file is freed as soon as the script drops it;
  2. PyFile.close() frees the buffer (a closed file raises on every read anyway; writes are saved first);
  3. per Host (= per python command) a budget for the bytes held by live read-only files (HELD_MAX) and a process-wide
     RSS guard (for big files): past either, open() raises MemoryError like a real python on a box that is out of memory - the
     visitor sees a MemoryError, the honeypot keeps running. Bytes of the same file stay identical (deterministic).
Installed after r22_storage; imports only."""
from __future__ import annotations

import weakref

commands: dict = {}

HELD_MAX = 40 << 20        # bytes of read-only file data one python command may keep alive at once
RSS_MAX = 285 << 20        # process RSS (service runs under MemoryMax=350M, baseline ~200M): no new big opens above


def _rss() -> int:
    try:
        with open("/proc/self/statm") as f:
            return int(f.read().split()[1]) * 4096
    except Exception:
        return 0


_gen = {"n": 0}


def _trim():
    """glibc keeps freed 2-4 MiB blocks in the arenas: RSS stayed 240 MB anon after the reads were gone."""
    try:
        import ctypes
        ctypes.CDLL("libc.so.6").malloc_trim(0)
    except Exception:
        pass


def _hook_repo_content():
    try:
        from cowrie.commands import sysextra as sx
    except Exception:
        return
    if getattr(sx.repo_content, "_r23", False):
        return
    o = sx.repo_content

    def repo_content(proto, repo, rest):
        r = o(proto, repo, rest)
        if r is not None and len(r) > (256 << 10):
            _gen["n"] += len(r)
            if _gen["n"] >= (24 << 20):
                _gen["n"] = 0
                _trim()
        return r

    repo_content._r23 = True
    sx.repo_content = repo_content


def held_after(host, f) -> int:
    return len(f.buf) + sum(len(x.buf) for x in list(getattr(host, "_r23_live", ())) if not x.closed)


def _install():
    try:
        from cowrie.commands import pyeval as PE
        from cowrie.commands import pyperl as PP
    except Exception:
        return
    H = PP.Host
    if not getattr(PE.PyFile.close, "_r23", False):
        oc = PE.PyFile.close

        def close(self):
            oc(self)
            if self.closed and not self.writing:
                self.buf = bytearray()

        close._r23 = True
        PE.PyFile.close = close
    if getattr(H.open, "_r23", False):
        return
    orig = H.open

    def open_(self, it, path, mode):
        ro = isinstance(mode, str) and not any(c in mode for c in "wax+")
        if ro and isinstance(path, str) and path.startswith(("/srv/", "/dev/")):
            try:
                sf = _host_stream_open(self, it, path)
            except Exception:
                sf = None
            if sf is not None:
                if "b" not in mode:
                    sf.binary = False
                return sf
        if ro:
            live = getattr(self, "_r23_live", None)
            if live is None:
                live = self._r23_live = weakref.WeakSet()
            held = 0
            for f in list(live):
                if not f.closed:
                    held += len(f.buf)
            if held > HELD_MAX:
                raise PE.mkexc("MemoryError")
        n0 = len(self.open_files)
        f = orig(self, it, path, mode)
        if ro and type(f) is PE.PyFile:
            if len(self.open_files) > n0 and self.open_files[-1] is f:
                self.open_files.pop()
            if len(f.buf) > (64 << 10) and (_rss() > RSS_MAX or held_after(self, f) > HELD_MAX):
                f.buf = bytearray()
                f.closed = True
                raise PE.mkexc("MemoryError")
            try:
                self._r23_live.add(f)
            except Exception:
                pass
        return f

    open_._r23 = True
    H.open = open_


# ======================================================================================================= Module A
# Full-size borg segments, raw block devices and the page cache they fill. All of it is streamed: a file/device is a
# VStream (tuple of ("lit"|"rep"|"rnd") pieces, see vstream.py) and bytes are produced only for the range a command asks
# for, so memory stays bounded (the P0 budget above still applies to python open()).
import collections
import hashlib
import math
import random
import re
import struct
import time
import types
import uuid as _uuid
import zlib

SEED_BIT = 1 << 60            # rnd seeds with this bit set are "disk content" (count towards the page cache)
SEG_RE = re.compile(r"^/srv/backup/borg/repos/([^/]+)/data/(\d+)/(\d+)$")
DEV_RE = re.compile(r"^/dev/(sd[ab]\d*)$")
PC_TAU = 420.0                # seconds: how fast read page-cache pages are reclaimed again
PC_KEEP = 8192                # 1 MiB blocks remembered as cached (re-reads do not add)
_PC = {"pool": 0.0, "t": 0.0, "seen": collections.OrderedDict()}


def _vs():
    from cowrie.commands import vstream as V
    return V


def _seed(tag: str) -> int:
    return SEED_BIT | int.from_bytes(hashlib.blake2b(tag.encode(), digest_size=5).digest(), "big")


def _zeros(n: int):
    return ("rep", n, b"\0" * 4096)


def _lit(b: bytes):
    return ("lit", bytes(b))


# ------------------------------------------------------------------------------------------ borg segments
_RAWF = {}
_POOL = random.Random(0x5EC0DE23).randbytes(8 << 20)     # one-off high-entropy pool; disk content = slices of it
_BL = 1 << 16


def _fast_rnd(seed: int, off: int, n: int) -> bytes:
    """Deterministic high-entropy bytes without per-byte generation: every 64 KiB block of a seed is a slice of the
    pool at a seed/block dependent byte offset (Mersenne-twister generation of a 4 MiB read cost ~25 ms of reactor time
    per file; slicing costs ~0.4 ms, so a visitor reading all segments cannot keep the reactor busy for minutes)."""
    parts = []
    pos, end = off, off + n
    m = len(_POOL) - _BL
    while pos < end:
        k, o = divmod(pos, _BL)
        take = min(_BL - o, end - pos)
        b = (seed * 0x9E3779B97F4A7C15 + k * 0xD1B54A32D192ED03) & 0xFFFFFFFFFFFFFFFF
        b ^= b >> 29
        st = b % m + o
        parts.append(_POOL[st:st + take])
        pos += take
    return b"".join(parts)


_NOPFX = {}


def _RAW(V, seed, off, n):
    """unmetered generator (header crcs must not count as page-cache reads)."""
    return _fast_rnd(seed, off, n)


_SEG_LRU: collections.OrderedDict = collections.OrderedDict()


def borg_segs(repo: str, name: str, n: int):
    k = (repo, name, n)
    r = _SEG_LRU.get(k)
    if r is None:
        r = _SEG_LRU[k] = _borg_segs(repo, name, n)
        while len(_SEG_LRU) > 16:
            _SEG_LRU.popitem(last=False)
    return r


def _borg_segs(repo: str, name: str, n: int):
    """BORG_SEG magic + entries (crc32, size, tag, 32-byte key, data); data = pseudo-random (compressed/encrypted
    chunks). Header crcs are exact for entries starting in the first MiB, hash-derived after that (computing them would mean
    generating every byte of a 500 MB file on open)."""
    V = _vs()
    seed = _seed(f"{repo}:seg:{name}")
    r = random.Random(f"{repo}:segent:{name}")
    segs = [_lit(b"BORG_SEG")]
    pos, doff, i = 8, 0, 0
    while pos < n:
        rem = n - pos
        if rem < 42:
            segs.append(_zeros(rem))
            break
        dl = min(r.choice((r.randint(200, 4000), r.randint(20_000, 2_100_000))) if pos < (2 << 20)
                 else r.randint(1 << 20, 8 << 20), rem - 41)
        if rem - 41 - dl < 241:
            dl = rem - 41
        key = _fast_rnd(seed ^ 0x5BD1E995, i * 32, 32)
        hdr_size = 9 + 32 + dl
        part = struct.pack("<I", hdr_size) + b"\0" + key
        if pos < (1 << 20) and dl <= (1 << 20):
            crc = zlib.crc32(part + _RAW(V, seed, doff, dl)) & 0xffffffff
        else:
            crc = (hash((seed, doff)) ^ (seed >> 7)) & 0xffffffff
        segs.append(_lit(struct.pack("<I", crc) + part))
        segs.append(("rnd", dl, seed, doff))
        pos += 41 + dl
        doff += dl
        i += 1
    return segs


# ------------------------------------------------------------------------------------------ raw block devices
_GD_CACHE: collections.OrderedDict = collections.OrderedDict()


def _gdt(DT, st) -> bytes:
    key = (st["dev"], st["free"], st["ifree"])
    g = _GD_CACHE.get(key)
    if g is not None:
        return g
    d, groups = st["d"], st["groups"]
    gdt, rgdt, ipg = d["gdt"], d["rgdt"], st["ipg"]
    fb, fi = divmod(st["free"], groups), divmod(st["ifree"], groups)
    out = bytearray()
    for n in range(groups):
        flex = n // 16
        base = flex * 16 * DT.BPG + ((1 + gdt + rgdt) if flex == 0 else 0)
        bb = base + n % 16
        ib = base + 16 + n % 16
        it = base + 32 + (n % 16) * DT.IPB
        free = min(DT.BPG, fb[0] + (1 if n < fb[1] else 0))
        ifree = min(ipg, fi[0] + (1 if n < fi[1] else 0))
        flags = 4 | (1 if ifree == ipg else 0) | (2 if free == DT.BPG else 0)
        h = DT._h(f"gd:{st['dev']}:{n}:{free}:{ifree}")
        out += struct.pack("<IIIHHHHIHHHH", bb, ib, it, free, ifree, max(1, (ipg - ifree) // 40), flags, 0,
                           h & 0xFFFF, (h >> 16) & 0xFFFF, ipg - ifree if ifree < ipg else 0, h & 0xFFFF)
        out += b"\0" * 32
    out += b"\0" * (-len(out) % 4096)
    g = bytes(out)
    _GD_CACHE[key] = g
    while len(_GD_CACHE) > 4:
        _GD_CACHE.popitem(last=False)
    return g


def _superblock(DT, st) -> bytes:
    d = st["d"]
    sb = bytearray(1024)
    u = _uuid.UUID(st["uuid"]).bytes
    bl, fr, rs = st["blocks"], st["free"], st["reserved"]
    struct.pack_into("<IIIIIIII", sb, 0, st["inodes"], bl & 0xFFFFFFFF, rs & 0xFFFFFFFF, fr & 0xFFFFFFFF,
                     st["ifree"], 0, 2, 2)
    struct.pack_into("<III", sb, 32, DT.BPG, DT.BPG, st["ipg"])
    struct.pack_into("<IIHhHHHH", sb, 44, int(st["mounted"]), int(st["written"]), st["mounts"] & 0xFFFF, -1, 0xEF53,
                     1, 1, 0)
    struct.pack_into("<IIII", sb, 64, int(st["checked"]), 0, 0, 1)
    struct.pack_into("<HHIHH", sb, 80, st["resuid"], st["resgid"], 11, 256, 0)
    struct.pack_into("<III", sb, 92, 0x3C, 0x2C6, 0x46B)
    sb[104:120] = u
    sb[120:136] = st["label"].encode()[:16].ljust(16, b"\0")
    sb[136:200] = d["mnt"].encode()[:64].ljust(64, b"\0")
    struct.pack_into("<BBH", sb, 204, 0, 0, d["rgdt"])
    struct.pack_into("<I", sb, 224, 8)
    hs = _uuid.UUID(st["seed"]).bytes
    sb[236:252] = hs
    struct.pack_into("<BBHI", sb, 252, 1, 1, 64, 0xC)
    struct.pack_into("<II", sb, 260, 0, int(st["created"]))
    jb = [0x0001F30A, 4, 0, 0, min(d["jblocks"], 32768), 0, d["jstart"] if d["jstart"] < (1 << 32) else 0] + [0] * 8
    jb += [0, d["jblocks"] * 4096]
    struct.pack_into("<17I", sb, 268, *jb)
    struct.pack_into("<III", sb, 336, bl >> 32, rs >> 32, fr >> 32)
    struct.pack_into("<HHI", sb, 348, 32, 32, 1)
    struct.pack_into("<BBBB", sb, 372, 4, 1, 0, 0)
    struct.pack_into("<Q", sb, 376, st["kbw"])
    struct.pack_into("<I", sb, 1020, st["csum"] & 0xFFFFFFFF)
    return bytes(sb)


def _ext4_segs(DT, st, size: int):
    gd = _gdt(DT, st)
    rg = st["d"]["rgdt"] * 4096
    segs = [_zeros(1024), _lit(_superblock(DT, st)), _zeros(2048), _lit(gd), _zeros(rg)]
    pos = 4096 + len(gd) + rg
    seed = _seed(f"dev:{st['dev']}")
    segs.append(_zeros(min(size - pos, 12 << 20)))
    pos += min(size - pos, 12 << 20)
    unit, doff = 1 << 30, 0
    while pos < size:
        n = min(size - pos, unit - (unit >> 3))
        segs.append(("rnd", n, seed, doff))
        doff += n
        pos += n
        z = min(size - pos, unit >> 3)
        if z > 0:
            segs.append(_zeros(z))
            pos += z
    return segs


def _guid(s: str) -> bytes:
    return _uuid.UUID(s).bytes_le


def _gpt(DT, host, total):
    ents = bytearray(128 * 128)
    for k, nm in enumerate(DT.DISK_PARTS["sda"]):
        a, n = DT.PARTS[nm]
        tg = DT.GPT_TYPES[nm][0]
        attr = 4 if nm == "sda14" else 0
        e = _guid(tg) + _guid(DT.part_uuid(host, nm)) + struct.pack("<QQQ", a, a + n - 1, attr)
        ents[k * 128:k * 128 + len(e)] = e
        ents[k * 128 + 56:k * 128 + 56 + 2] = b""
    ec = zlib.crc32(bytes(ents)) & 0xffffffff

    def hdr(my, alt, elba):
        h = bytearray(92)
        h[0:8] = b"EFI PART"
        struct.pack_into("<IIIIQQQQ", h, 8, 0x00010000, 92, 0, 0, my, alt, 34, total - 34)
        h[56:72] = _guid(DT.pt_id(host, "sda"))
        struct.pack_into("<QIII", h, 72, elba, 128, 128, ec)
        struct.pack_into("<I", h, 16, zlib.crc32(bytes(h)) & 0xffffffff)
        return bytes(h)
    return bytes(ents), hdr(1, total - 1, 2), hdr(total - 1, 1, total - 33)


def _disk_segs(DT, proto, name: str):
    host = proto.hostname
    cmd = types.SimpleNamespace(protocol=proto)
    if name in ("sda1", "sdb1"):
        st = DT.fs_state(cmd, name)
        a, n = DT.PARTS[name]
        return _ext4_segs(DT, st, n * 512)
    if name == "sda15":
        a, n = DT.PARTS[name]
        bs = bytearray(512)
        bs[0:3] = b"\xEB\x58\x90"
        bs[3:11] = b"mkfs.fat"
        struct.pack_into("<HBHBHHBHHHII", bs, 11, 512, 1, 32, 2, 0, 0, 0xF8, 0, 32, 64, 0, n)
        struct.pack_into("<IHHI", bs, 36, 1984, 0, 0, 2)
        struct.pack_into("<HH", bs, 48, 1, 6)
        bs[64] = 0x80
        bs[66] = 0x29
        struct.pack_into("<I", bs, 67, int(DT.SX.Base.FS_UUIDS["sda15"].replace("-", ""), 16))
        bs[71:82] = b"NO NAME    "
        bs[82:90] = b"FAT32   "
        bs[510:512] = b"\x55\xAA"
        return [_lit(bytes(bs)), _zeros(n * 512 - 512)]
    if name == "sda14":
        return [_zeros(DT.PARTS[name][1] * 512)]
    if name == "sdb":
        total = DT.DISK_SECT["sdb"]
        m = bytearray(512)
        struct.pack_into("<I", m, 440, int(DT.pt_id(host, "sdb"), 16))
        a, n = DT.PARTS["sdb1"]
        m[446:462] = bytes([0, 0x20, 0x21, 0, 0x83, 0xFE, 0xFF, 0xFF]) + struct.pack("<II", a, n)
        m[510:512] = b"\x55\xAA"
        return [_lit(bytes(m)), _zeros(a * 512 - 512)] + _disk_segs(DT, proto, "sdb1")
    if name == "sda":
        total = DT.DISK_SECT["sda"]
        m = bytearray(512)
        m[446:462] = bytes([0, 0, 2, 0, 0xEE, 0xFF, 0xFF, 0xFF]) + struct.pack("<II", 1, min(total - 1, 0xFFFFFFFF))
        m[510:512] = b"\x55\xAA"
        ents, h1, h2 = _gpt(DT, host, total)
        segs = [_lit(bytes(m)), _lit(h1), _zeros(512 - 92), _lit(ents)]
        pos = 512 + 512 + len(ents)
        for nm in ("sda14", "sda15", "sda1"):
            a, n = DT.PARTS[nm]
            segs.append(_zeros(a * 512 - pos))
            segs += _disk_segs(DT, proto, nm)
            pos = (a + n) * 512
        segs.append(_zeros(total * 512 - 33 * 512 - pos))
        segs += [_lit(ents), _lit(h2), _zeros(512 - 92)]
        return segs
    return None


# ------------------------------------------------------------------------------------------ page cache
def _pc_credit(seed: int, off: int, n: int):
    now = time.time()
    seen = _PC["seen"]
    new = 0
    b0, b1 = off >> 20, (off + max(n, 1) - 1) >> 20
    for b in range(b0, min(b1, b0 + 4096) + 1):
        k = (seed, b)
        t = seen.get(k)
        if t is None or now - t > 3 * PC_TAU:
            new += 1 << 20
        seen[k] = now
        seen.move_to_end(k)
    while len(seen) > PC_KEEP:
        seen.popitem(last=False)
    _PC["pool"] = _pc_pool(now) + min(new, n)
    _PC["t"] = now


def _pc_pool(now: float) -> float:
    if not _PC["t"]:
        return 0.0
    return _PC["pool"] * math.exp(-max(0.0, now - _PC["t"]) / PC_TAU)


def _hook_disk_content():
    try:
        from cowrie.commands import sysextra as sx
        from cowrie.commands import r14_disktools as DT
        from cowrie.shell import fs as F
        V = _vs()
    except Exception:
        return
    # 1. repo segment content -> VStream of the claimed size
    cur = sx.repo_content
    if not getattr(cur, "_r23seg", False):
        o = cur

        def repo_content(proto, repo, rest):
            try:
                if len(rest) == 3 and rest[0] == "data" and rest[2].isdigit():
                    now = time.time()
                    host, b0 = sx._host_boot(proto)
                    rp = sx.repos(sx.history(host, b0, now))
                    if repo in rp.ev:
                        live, last, _it, _d = rp.state(repo, now)
                        seg = live.get(int(rest[2]))
                        if seg is not None and rest[1] == str(int(rest[2]) // 1000):
                            return V.VStream(borg_segs(repo, rest[2], seg[1]), b"BORG_SEG" if _NOPFX.get("on") else None)
            except Exception as e:
                try:
                    from twisted.python import log
                    log.msg(f"r23_storage2 segment {repo}/{rest}: {e!r}")
                except Exception:
                    pass
            return o(proto, repo, rest)

        repo_content._r23seg = True
        repo_content._r23 = True
        sx.repo_content = repo_content
    # 2. raw block devices (root only: the node mode is 0660 root:disk, perms are checked by the readers)
    fc = F.HoneyPotFilesystem.file_contents
    if not getattr(fc, "_r23dev", False):
        def file_contents(self, target):
            try:
                m = DEV_RE.match(target) if isinstance(target, str) and target.startswith("/dev/") else None
                if m:
                    pd = getattr(self, "procdyn", None)
                    p = pd.proto() if pd is not None else None
                    node = self.getfile(target)
                    if p is not None and node is not None and node[F.A_TYPE] == F.T_BLK:
                        segs = _disk_segs(DT, p, m.group(1))
                        if segs:
                            return V.VStream(segs)
            except Exception as e:
                try:
                    from twisted.python import log
                    log.msg(f"r23_storage2 device {target}: {e!r}")
                except Exception:
                    pass
            return fc(self, target)

        file_contents._r23dev = True
        F.HoneyPotFilesystem.file_contents = file_contents
    # 2b. dd / head / tail / wc ask vstream.file_stream() for the stream behind a path: answer for segments + devices
    if not getattr(V.file_stream, "_r23", False):
        ofs = V.file_stream

        def file_stream(cmdfs, path):
            r = ofs(cmdfs, path)
            if r is None and isinstance(path, str):
                try:
                    real = getattr(cmdfs, "_fs", cmdfs)
                    p = real.resolve_path(path, "/") if path.startswith("/") else path
                    if SEG_RE.match(p) or DEV_RE.match(p):
                        vs = real.file_contents(p)
                        if V.is_big(vs):
                            return vs
                except Exception:
                    pass
            return r

        file_stream._r23 = True
        V.file_stream = file_stream
    # 2c. dd read its input with bytes(file_contents()): give it the stream of segments / devices instead
    try:
        from cowrie.commands import devices as DV
        if not getattr(DV.Command_dd.read, "_r23", False):
            oread = DV.Command_dd.read

            def read(self, path):
                try:
                    if isinstance(path, str) and (SEG_RE.match(path) or DEV_RE.match(path)):
                        vs = self.fs.file_contents(path)
                        if V.is_big(vs):
                            return vs
                except Exception:
                    pass
                return oread(self, path)

            read._r23 = True
            DV.Command_dd.read = read
    except Exception:
        pass
    # 3. every byte of disk content produced for a command counts as read through the page cache
    if not getattr(V._rnd_bytes, "_r23", False):
        ob = V._rnd_bytes
        _RAWF["f"] = ob

        def _rnd_bytes(seed, off, n):
            if seed & SEED_BIT:
                _pc_credit(seed, off, n)
                _gen["n"] += n
                if _gen["n"] >= (24 << 20):
                    _gen["n"] = 0
                    _trim()
                return _fast_rnd(seed, off, n)
            return ob(seed, off, n)

        _rnd_bytes._r23 = True
        V._rnd_bytes = _rnd_bytes
    # 4. meminfo / free / vmstat / top: pages read since a few minutes move from MemFree to Cached
    try:
        from cowrie.commands import r22_proc as R22
    except Exception:
        return
    if not getattr(R22._snapshot, "_r23", False):
        osnap = R22._snapshot

        def _snapshot(now):
            m = osnap(now)
            try:
                ek = (int(_pc_pool(now)) >> 12) * 4
                ek = min(ek, max(0, (m["MemFree"] - 48 * 1024) // 4 * 4))
                if ek > 0:
                    m["MemFree"] -= ek
                    m["Cached"] += ek
                    m["Inactive(file)"] += ek
                    m["Inactive"] += ek
            except Exception:
                pass
            return m

        _snapshot._r23 = True
        R22._snapshot = _snapshot


def _host_stream_open(self, it, path):
    """python open() of a segment / block device: a StreamFile (reads come from the segments, no PyFile buffer)."""
    V = _vs()
    ap = self._abs(path)
    rfs = self.cmd.protocol.fs
    rp = rfs.resolve_path(ap, "/") if hasattr(rfs, "resolve_path") else ap
    if not (SEG_RE.match(rp) or DEV_RE.match(rp)):
        return None
    if self.r(self._r_reach, rp) or not self._perm(rp, "r"):
        return None
    _NOPFX["on"] = True
    try:
        vs = rfs.file_contents(rp)
    finally:
        _NOPFX["on"] = False
    if not V.is_big(vs):
        return None
    return V._stream_file_cls()(it, path, "rb", vs)



if __name__ != "__main__" and "cowrie" in __name__:
    _install()
    _hook_disk_content()
