"""lab realism patch (round 9, 2026-12-10): ONE view of the filesystem for every tool.

Blind audit #6 found tools disagreeing about the same files:
 * /srv/backup/borg/repos: `ls -lR`/`stat`/`dd` saw 2,254 segment files (procdyn builds them per lookup), but `find`,
   `du` and python os.walk walk the directory nodes' child lists and saw only README/config/data.
   -> sync(): the dynamic repo trees are written INTO the tree nodes (in place, at most every 15 s per tree), so a
   walker that starts at /, /srv, ... sees exactly what a per-path lookup returns.
 * df said 1.1T used on /srv/backup while the files add up to ~0.95 TB.
   -> srv_usage(): df/df -i/stat -f/lsblk take used blocks + inodes of /srv/backup from the tree itself.
 * stat showed Change < Birth; ls --full-time, find -printf and python each had their own nanoseconds.
   -> times(): the one timestamp model (atime/mtime/ctime/birth + ns) used by stat, ls, find and python.
 * files with a size but no contents (www01-static uploads, /var/backups/*.gz, pycache, journal files ...) read as
   0 bytes (md5sum = d41d8..., zcat of a 25 KB .gz = nothing).
   -> file_contents(): such files get deterministic bytes of exactly their size, in their format (JPEG/PNG/WEBP/PDF
   headers, valid gzip/xz streams, pyc magic, journal/ELF/PE headers, text for text files).
 * rsyncd.log "total size" (25.5 GB) vs the 7.4 GB the www01-static module holds.
   -> rsync_total(): the total of every night is the size of the files the tree holds with an mtime before that
   night's sync (rsync -a keeps the source mtimes), patched into sysextra.
Installed as src/cowrie/commands/fsview.py (apply.sh module loop, FIRST); only monkeypatches, no commands."""
from __future__ import annotations

import bisect
import calendar
import gzip
import hashlib
import io
import lzma
import math
import posixpath
import random
import re
import struct
import threading
import time
import zlib

from cowrie.shell import fs as F

commands: dict = {}

REPO_ROOT = "/srv/backup/borg/repos"
RSYNC_ROOT = "/srv/backup/rsync/www01-static"
SRV = "/srv/backup"
_TRIG = {"/", "/srv", "/srv/backup", "/srv/backup/borg", REPO_ROOT}
SYNC_EVERY = 15.0
IMAGE_T = 1742026320  # = sysextra.IMAGE_T / build_fs IMAGE (2025-03-15 08:12 UTC)
NOATIME = ("/srv/backup",)  # mounted noatime (fstab)
EXT4_BASE_K = 78_112  # used blocks of an empty 1.8T ext4 (journal + root/lost+found), KiB
SRV_RESERVED_K = 97_692_060  # r14: = dfmount.SRV_RESERVED_K (5 % of 488378390 blocks + 4096 resv clusters) (df avail = size - used - reserve)
_busy = threading.local()


def _h(s: str) -> int:
    return int(hashlib.md5(s.encode("utf-8", "replace")).hexdigest()[:8], 16)


def _raw(tree, path):
    n = tree
    for piece in [x for x in path.split("/") if x]:
        if not isinstance(n, list) or n[F.A_TYPE] != F.T_DIR or not isinstance(n[F.A_CONTENTS], list):
            return None
        n = next((c for c in n[F.A_CONTENTS] if c[F.A_NAME] == piece), None)
        if n is None:
            return None
    return n


# ============================================================================== 1. dynamic trees written into nodes
def sync(fsobj, force: bool = False) -> None:
    """Copy procdyn's live repo trees into the tree's own nodes (every walker sees them)."""
    if getattr(_busy, "on", False):
        return
    now = time.time()
    last = fsobj.__dict__.get("_hh_view_sync", 0.0)
    if not force and now - last < SYNC_EVERY and fsobj.__dict__.get("_hh_view_tree") is fsobj.fs:
        return
    pd = getattr(fsobj, "procdyn", None)
    if pd is None:
        return
    _busy.on = True
    try:
        _patch_sysextra()
        root = _raw(fsobj.fs, REPO_ROOT)
        if root is None or not isinstance(root[F.A_CONTENTS], list):
            return
        done = 0
        for c in list(root[F.A_CONTENTS]):
            if c[F.A_TYPE] != F.T_DIR:
                continue
            try:
                dyn = pd.getfile(f"{REPO_ROOT}/{c[F.A_NAME]}", True)
            except Exception:
                continue
            if dyn is None or dyn is pd.MISS or dyn is c or not isinstance(dyn, list):
                continue
            c[F.A_CONTENTS] = list(dyn[F.A_CONTENTS])
            c[F.A_CTIME] = dyn[F.A_CTIME]
            done += 1
        if done:
            fsobj.__dict__["_hh_view_sync"] = now
            fsobj.__dict__["_hh_view_tree"] = fsobj.fs
    finally:
        _busy.on = False


_orig_getfile = F.HoneyPotFilesystem.getfile


_LAST: dict = {"fs": None}


def _getfile(self, path, follow_symlinks=True):
    _LAST["fs"] = self
    try:
        p = path.rstrip("/") or "/"
        if (p in _TRIG or p.startswith(REPO_ROOT + "/")) and not getattr(_busy, "on", False):
            sync(self)
            # fast path: the synced nodes ARE procdyn's tree of < SYNC_EVERY s ago, so a walk over 2k segments
            # does not rebuild the whole repo on every isdir/stat (procdyn's _x_srv does)
            if p.startswith(REPO_ROOT + "/") and self.__dict__.get("_hh_view_tree") is self.fs \
                    and time.time() - self.__dict__.get("_hh_view_sync", 0.0) < SYNC_EVERY:
                n = _raw(self.fs, p)
                if n is not None and n[F.A_TYPE] != F.T_LINK:
                    return n
    except Exception:
        pass
    return _orig_getfile(self, path, follow_symlinks)


if not getattr(F.HoneyPotFilesystem.getfile, "_hh_view", False):
    _getfile._hh_view = True  # type: ignore[attr-defined]
    F.HoneyPotFilesystem.getfile = _getfile


# ============================================================================== 2. /srv/backup usage (df, df -i, lsblk)
_USAGE = {"t": 0.0, "v": None}


def _walk_usage(n):
    """(allocated bytes, inodes) below directory node n (n itself not counted)."""
    alloc, ino = 0, 0
    stack = [n]
    while stack:
        d = stack.pop()
        for c in d[F.A_CONTENTS] if isinstance(d[F.A_CONTENTS], list) else []:
            ino += 1
            t = c[F.A_TYPE]
            if t == F.T_DIR:
                alloc += max(4096, int(c[F.A_SIZE] or 4096))
                stack.append(c)
            elif t == F.T_FILE:
                alloc += -(-int(c[F.A_SIZE] or 0) // 4096) * 4096
            elif t == F.T_LINK and int(c[F.A_SIZE] or 0) >= 60:
                alloc += 4096
    return alloc, ino


def srv_usage(fsobj=None):
    """(used KiB, used inodes) of /srv/backup as the tree holds it now (None without a tree)."""
    now = time.time()
    if _USAGE["v"] is not None and now - _USAGE["t"] < 60:
        return _USAGE["v"]
    if fsobj is None:
        fsobj = _LAST["fs"]
    if fsobj is None:
        return _USAGE["v"]
    try:
        sync(fsobj)
        n = _raw(fsobj.fs, SRV)
        if n is None:
            return _USAGE["v"]
        alloc, ino = _walk_usage(n)
        has_lf = any(c[F.A_NAME] == "lost+found" for c in n[F.A_CONTENTS])
        v = (alloc // 1024 + EXT4_BASE_K, ino + (10 if has_lf else 11))
        _USAGE.update(t=now, v=v)
        _update_lsblk(v[0])
        return v
    except Exception:
        return _USAGE["v"]


def _human(k: int) -> str:
    b = float(k) * 1024
    for unit in ("", "K", "M", "G", "T", "P"):
        if b < 1024 or unit == "P":
            break
        b /= 1024
    if b < 10:
        v = math.ceil(b * 10) / 10
        return (f"{v:.1f}" if v < 10 else f"{math.ceil(v):.0f}") + unit
    return f"{math.ceil(b):.0f}" + unit


def _update_lsblk(used_k: int) -> None:
    try:
        from cowrie.commands import dfmount, sysextra
        row = next(r for r in dfmount.FS if r[1] == SRV)
        size = row[3]
        avail = max(0, size - used_k - SRV_RESERVED_K)
        pct = math.ceil(used_k * 100 / max(1, used_k + avail))
        for d in sysextra.DISKS:
            for p in d.get("parts", []):
                if p.get("mount") == SRV:
                    p["avail"], p["use"] = _human(avail), f"{pct}%"
    except Exception:
        pass


# ============================================================================== 3. timestamps
def _frac_ns(t: float, key: str) -> int:
    f = t - math.floor(t)
    if f > 1e-7:
        return min(999_999_999, int(round(f * 1e9)))
    return _h(key) % 1_000_000_000


def _inst(path: str) -> int:
    return IMAGE_T + int(hashlib.md5(f"inst:{path}".encode()).hexdigest()[:4], 16) % 900


def _sub_ns(sec: int, ns: int, delta_ns: int):
    tot = sec * 1_000_000_000 + ns - delta_ns
    return tot // 1_000_000_000, tot % 1_000_000_000


def _cmp(a, b):
    return (a[0], a[1]) <= (b[0], b[1])


HOT_READ = ("/etc/passwd", "/etc/group", "/etc/shadow", "/etc/nsswitch.conf", "/etc/ld.so.cache", "/etc/localtime",
            "/etc/hosts", "/etc/resolv.conf", "/etc/sudoers", "/etc/bash.bashrc", "/etc/profile", "/etc/login.defs",
            "/etc/environment", "/etc/ssh/sshd_config", "/etc/hostname", "/etc/host.conf", "/etc/gai.conf")
_BIRTH_CACHE: dict = {}
_TS_RX = [(re.compile(rb"^(\d{4})-(\d\d)-(\d\d)[ T](\d\d):(\d\d):(\d\d)"), "iso"),
          (re.compile(rb"^(\d{4})/(\d\d)/(\d\d) (\d\d):(\d\d):(\d\d)"), "iso"),
          (re.compile(rb"^== (\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)"), "iso"),
          (re.compile(rb"^([A-Z][a-z]{2}) +(\d+) (\d\d):(\d\d):(\d\d)"), "syslog")]
_MON = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}


def _log_birth(fsobj, path: str, node, mt: float):
    """When a log file was created: right after its rotated predecessor stopped (path.1 / path.1.gz mtime), else
    just before its first line."""
    key = (path, int(mt))
    if key in _BIRTH_CACHE:
        return _BIRTH_CACHE[key]
    res = None
    try:
        par = _raw(fsobj.fs, posixpath.dirname(path)) if fsobj is not None else None
        name = posixpath.basename(path)
        if par is not None and not re.search(r"\.\d+(\.gz)?$", name):
            prev = [c for c in par[F.A_CONTENTS] if c[F.A_NAME] in (name + ".1", name + ".1.gz")]
            if prev:
                pt = float(prev[0][F.A_CTIME] or 0)
                if prev[0][F.A_NAME].endswith(".gz"):
                    pt -= 1  # .1.gz mtime = rotation + 1 (gzip after rotate)
                if 0 < pt <= mt:
                    res = pt + 0.0004 + (_h("rot:" + path) % 9000) / 1e6
        if res is None and fsobj is not None and int(node[F.A_SIZE] or 0) > 0:
            data = b""
            try:
                data = fsobj.file_contents(path)[:400]
            except Exception:
                data = b""
            if data[:2] == b"\x1f\x8b":
                data = b""
            if name in ("wtmp", "btmp", "btmp.1", "utmp", "lastlog") and len(data) >= 348 and data[0] in (1, 2, 5, 6, 7, 8):
                # round 11 (audit-8 s.8): a utmp-format log was created right before its first record (wtmp: the
                # reboot record of the first boot = "wtmp begins"); it was falling through to mtime = "born today"
                t0 = int.from_bytes(data[340:344], "little")
                if 0 < t0 <= mt:
                    res = t0 - 0.21 - (_h("first:" + path) % 900) / 1000.0
                    data = b""
            year = time.gmtime(mt).tm_year
            for rx, kind in _TS_RX:
                m = rx.match(data)
                if not m:
                    continue
                g = m.groups()
                if kind == "iso":
                    t0 = calendar.timegm(tuple(int(x) for x in g) + (0, 0, 0))
                else:
                    mo = _MON.get(g[0].decode(), 1)
                    y = year if mo <= time.gmtime(mt).tm_mon else year - 1
                    t0 = calendar.timegm((y, mo, int(g[1]), int(g[2]), int(g[3]), int(g[4]), 0, 0, 0))
                if t0 <= mt:
                    res = t0 - (_h("first:" + path) % 4000) / 1000.0
                break
    except Exception:
        res = None
    if len(_BIRTH_CACHE) > 4000:
        _BIRTH_CACHE.clear()
    _BIRTH_CACHE[key] = res
    return res


def _day_slot(key: str, now: float, lag: int) -> int:
    """A stable 'last read' second: a hashed slot in today's UTC day, or yesterday's if today's is still ahead.
    Anchored on the day boundary (not on now) so repeated stat/ls -u/python calls agree."""
    base = int(now // 86400) * 86400
    t = base + _h(f"{key}:{base}") % 80000
    if t > now - lag:
        t = base - 86400 + _h(f"{key}:{base - 86400}") % 80000
    return t


def times(fsobj, path: str, node, now: float | None = None) -> dict:
    """{'a','m','c','b'} -> (seconds, nanoseconds) of the file at canonical path. Invariants (ext4): birth <= modify
    <= change, birth <= access; package files keep their build mtime but change/birth = install."""
    now = time.time() if now is None else now
    mt = float(node[F.A_CTIME] or IMAGE_T)
    typ = node[F.A_TYPE]
    msec = int(math.floor(mt))
    m = (msec, _frac_ns(mt, f"ns:{path}:m"))
    hb, hc, ha = (_h(f"ns:{path}:{k}") % 1_000_000_000 for k in "bca")
    if mt < IMAGE_T and not path.startswith("/srv/backup/"):  # unpacked from a package: build mtime, change/birth = when dpkg put it on this disk
        inst = _inst(path)
        b = (inst, min(hb, hc))
        c = (inst, max(hb, hc))
        if path.startswith(("/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/")):
            a_s = max(inst + 1, _day_slot(f"use:{path}", now, 30))
        else:
            a_s = inst + 1 + int(hashlib.md5(f"rd:{path}".encode()).hexdigest()[:4], 16) % 7200
        a = (int(a_s), ha)
        if not _cmp(b, a):
            a = c
        return {"a": a, "m": m, "c": c, "b": b}
    c = m  # the last write set mtime and ctime together
    b = None
    if path.startswith(RSYNC_ROOT + "/") or path == RSYNC_ROOT:
        # rsync -a: the file was created here the first night after its source mtime, then got the source mtime
        # back (utime) -> birth/change = that night, modify = the source's (older) time; noatime keeps atime = birth
        st, du = _sync_night_after(_rs_oldest(node) if typ == F.T_DIR else mt)
        if st is not None and st <= now:
            off = (_h("rsoff:" + path) % max(1, int(du * 1000))) / 1000.0
            bt = st + off
            b = (int(bt), _frac_ns(bt, f"ns:{path}:b"))
            c = _sub_ns(b[0], b[1], -(150_000 + _h("rsc:" + path) % 4_000_000))
            return {"a": b, "m": m, "c": c, "b": b}
    if typ == F.T_FILE and path.startswith(REPO_ROOT + "/") and "/data/" in path:
        # a segment is written for as long as borg needs to fill it (~90 MB/s)
        dur = min(45.0, int(node[F.A_SIZE] or 0) / 90e6) + (_h("seg:" + path) % 900) / 1000.0
        b = _sub_ns(m[0], m[1], int(dur * 1e9))
    elif typ == F.T_FILE and path.startswith("/var/log/") and not path.endswith((".gz", ".xz")) \
            and not re.search(r"\.\d+$", path):
        lb = _log_birth(fsobj, path, node, mt)
        if lb is not None and lb < mt:
            b = (int(math.floor(lb)), _frac_ns(lb, f"ns:{path}:b"))
    elif typ == F.T_DIR and isinstance(node[F.A_CONTENTS], list) and node[F.A_CONTENTS]:
        # a directory is at least as old as its oldest entry (package files: as old as their install)
        oldest = min(float(x[F.A_CTIME] or mt) for x in node[F.A_CONTENTS])
        if oldest < IMAGE_T:
            oldest = _inst(path)
        if oldest < mt:
            b = _sub_ns(int(math.floor(oldest)), _frac_ns(oldest, f"ns:{path}:b"), 1_000_000 + _h("db:" + path) % 900_000_000)
    if b is None or not _cmp(b, m):
        # created by the same write that last set mtime: a few microseconds earlier
        b = _sub_ns(m[0], m[1], 2_000 + hb % 180_000)
    if path.startswith(tuple(p + "/" for p in NOATIME)) or path in NOATIME:
        a = b  # noatime: atime stays at creation
    elif path in HOT_READ or path.startswith(("/etc/pam.d/", "/etc/security/", "/etc/sudoers.d/")):
        a_s = max(mt, _day_slot(f"hot:{path}", now, 5))
        a = (int(a_s), ha) if int(a_s) != m[0] else (m[0], max(ha, m[1]))
    elif typ == F.T_DIR:
        a = (m[0], max(ha, m[1]))
    else:
        a = b  # set at creation; relatime only bumps it on a later read
    if not _cmp(b, a):
        a = b
    return {"a": a, "m": m, "c": c, "b": b}


_OLDEST: dict = {}


def _rs_oldest(n) -> float:
    """A synced directory was created when its oldest entry first arrived."""
    k = id(n)
    v = _OLDEST.get(k)
    if v is not None and v[0] is n:
        return v[1]
    best = float(n[F.A_CTIME] or 0)
    stack = [n]
    while stack:
        d = stack.pop()
        for c in d[F.A_CONTENTS] if isinstance(d[F.A_CONTENTS], list) else []:
            best = min(best, float(c[F.A_CTIME] or best))
            if c[F.A_TYPE] == F.T_DIR:
                stack.append(c)
    if len(_OLDEST) > 2000:
        _OLDEST.clear()
    _OLDEST[k] = (n, best)
    return best


def _sync_night_after(t: float):
    """(start, duration) of the first nightly www01 push that saw a file with source mtime t."""
    try:
        from cowrie.commands import sysextra as sx
        since = calendar.timegm((*sx.RSYNC_SINCE, 0, 0, 0)) // 86400
        day = max(int(t // 86400), since)
        for d in (day, day + 1, day + 2):
            st, du = sx._rsync_night("bkp-node-04", d)[:2]
            if st > t:
                return st, du
    except Exception:
        pass
    return None, 0


def tfloat(t) -> float:
    return t[0] + t[1] / 1e9


# ============================================================================== 4. per-file identity
def canon(fsobj, path: str, follow: bool) -> str:
    try:
        from cowrie.commands import fileident
        return fileident.canon(fsobj, path, follow)
    except Exception:
        return path


def ino(fsobj, path: str, follow: bool) -> int:
    try:
        from cowrie.commands import fmtcmds
        return fmtcmds._ino(path, fsobj, follow)
    except Exception:
        return 12 + zlib.crc32(path.encode("utf-8", "replace")) % 1900000


def nlink(node) -> int:
    if node[F.A_TYPE] == F.T_DIR:
        kids = node[F.A_CONTENTS] if isinstance(node[F.A_CONTENTS], list) else []
        return 2 + sum(1 for c in kids if c[F.A_TYPE] == F.T_DIR)
    return 1


def size(node) -> int:
    if node[F.A_TYPE] == F.T_DIR:
        return int(node[F.A_SIZE] or 4096) or 4096
    return int(node[F.A_SIZE] or 0)


def blocks(node) -> int:
    """512-byte blocks (stat %b, st_blocks)."""
    t = node[F.A_TYPE]
    s = size(node)
    if t == F.T_LINK:
        return 0 if s < 60 else 8
    return -(-s // 4096) * 8


def dev(path: str, user=None):
    """(major, minor) of the mount holding path."""
    try:
        from cowrie.commands.dfmount import devno, mount_of
        return devno(mount_of(path, user or {})[1])
    except Exception:
        return (8, 1)


# ============================================================================== 5. contents for size-only files
GEN_CAP = 16 << 20  # never build more than this per read
_GEN_CACHE: dict = {}
_GEN_LOCK = threading.Lock()

_orig_contents = F.HoneyPotFilesystem.file_contents


def _phantom(node) -> bool:
    return (node is not None and node[F.A_TYPE] == F.T_FILE and int(node[F.A_SIZE] or 0) > 0
            and not (len(node) > F.A_REALFILE and node[F.A_REALFILE])
            and not (isinstance(node[F.A_CONTENTS], bytes) and node[F.A_CONTENTS]))


def _file_contents(self, target):
    data = _orig_contents(self, target)
    if data:
        return data
    try:
        n = self.getfile(target, follow_symlinks=True)
        if not _phantom(n):
            return data
        p = target if target.startswith("/") else "/" + target
        if p.startswith(("/proc/", "/sys/", "/dev/")):
            return data
        return generate(p, int(n[F.A_SIZE]), float(n[F.A_CTIME] or 0)) or data
    except Exception:
        return data


if not getattr(F.HoneyPotFilesystem.file_contents, "_hh_view", False):
    _file_contents._hh_view = True  # type: ignore[attr-defined]
    F.HoneyPotFilesystem.file_contents = _file_contents


def _rbytes(seed: str, n: int) -> bytes:
    return hashlib.shake_256(seed.encode()).digest(n) if n > 0 else b""


_WORDS = ("the", "backup", "server", "data", "file", "config", "value", "default", "system", "user", "path", "set",
          "for", "with", "from", "this", "that", "not", "use", "only", "when", "and", "of", "to", "in", "is", "on")


def _text(seed: str, n: int, kind: str = "prose") -> bytes:
    r = random.Random(seed)
    out = []
    ln = 0
    if kind == "css":
        props = ("margin", "padding", "color", "display", "font-size", "line-height", "border", "width", "height",
                 "background", "flex", "opacity", "transition", "position", "top", "left", "z-index")
        while ln < n:
            sel = r.choice((".btn", ".card", ".nav", ".header", ".footer", ".product", ".grid", ".hero", "#cart",
                            ".price", ".thumb", ".modal", "a", "h2", ".form-row"))
            if r.random() < 0.4:
                sel += r.choice((":hover", " .title", ">li", "--active", " img", ":focus", "__body"))
            body = ";".join(f"{r.choice(props)}:{r.choice(('0', 'auto', '1rem', '12px', '#1d2b3a', 'flex', 'none', '100%', '.5s ease', 'absolute', '1.4'))}"
                            for _ in range(r.randint(1, 5)))
            s = f"{sel}{{{body}}}"
            out.append(s)
            ln += len(s)
        return "".join(out).encode()[:n]
    if kind == "js":
        while ln < n:
            v = "".join(r.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(r.randint(1, 2)))
            s = r.choice((f"function {v}(e,t){{return e&&t?e[t]:null}}", f"var {v}=document.querySelector('.{r.choice(_WORDS)}');",
                          f"{v}.addEventListener(\"click\",function(n){{n.preventDefault();}});", f"if(!{v})return!1;",
                          f"const {v}={r.randint(0, 9999)};", f"window.{v}={{init:function(){{}}}};"))
            out.append(s)
            ln += len(s)
        return "".join(out).encode()[:n]
    words = r.choices(_WORDS, k=max(8, n // 4 + 8))
    for i in range(9, len(words), 10):
        words[i] = words[i] + "\n"
    return " ".join(words).encode()[:n]


def _gzip_exact(payload: bytes, n: int, name: str = "", mtime: int = 0) -> bytes | None:
    """A valid gzip stream of exactly n bytes whose content starts with payload (cut/padded via FEXTRA)."""
    body = zlib.compressobj(9, zlib.DEFLATED, -15)
    comp = body.compress(payload) + body.flush()
    tail = struct.pack("<II", zlib.crc32(payload) & 0xffffffff, len(payload) & 0xffffffff)
    fname = (name.encode() + b"\0") if name else b""
    base = 10 + len(fname) + len(comp) + 8
    if base > n:
        return None
    pad = n - base
    flags = 0x08 if fname else 0
    hdr = b"\x1f\x8b\x08"
    extra = b""
    if pad:
        if pad < 4:
            return None
        flags |= 0x04
        x = pad - 2
        if x > 65535:
            return None
        extra = struct.pack("<H", x) + b"\0" * x
    hdr += bytes([flags]) + struct.pack("<I", mtime) + b"\x02\x03"
    return hdr + extra + fname + comp + tail


def gzip_of_size(seed: str, n: int, text_fn, name: str = "", mtime: int = 0) -> bytes:
    """A valid gzip file of exactly n bytes: compressed text, the rest made up with an FEXTRA field (<= 64 KiB).
    Big files (> 1 MiB) hold incompressible data in stored blocks (cheap to build)."""
    if n <= (256 << 10):
        want = max(n - 30000, int(n * 0.85)) if n > 64 else n - 24
        sample = text_fn(min(65536, n * 6))
        ratio = max(1.5, len(sample) / max(1, len(zlib.compress(sample, 9))))
        L = int(max(0, want) * ratio)
        for _ in range(8):
            payload = text_fn(L)
            g = _gzip_exact(payload, n, name, mtime)
            if g is not None:
                return g
            base = len(zlib.compress(payload, 9)) + 18 + len(name) + 1
            L = max(0, int(L * max(0, want) / max(1, base)))
        g = _gzip_exact(b"", n, name, mtime)
        if g is not None:
            return g
    rnd = _rbytes(seed, n)
    for plen in range(max(0, n - 18 - 5 * (n // 65535 + 1)), max(-1, n - 18 - 5 * (n // 65535 + 2) - 2), -1):
        nb = max(1, -(-plen // 65535))
        if 10 + 5 * nb + plen + 8 == n:
            payload = rnd[:plen]
            out = bytearray(b"\x1f\x8b\x08\x00" + struct.pack("<I", mtime) + b"\x00\x03")
            for i in range(nb):
                chunk = payload[i * 65535:(i + 1) * 65535]
                out += bytes([1 if i == nb - 1 else 0]) + struct.pack("<HH", len(chunk), len(chunk) ^ 0xffff) + chunk
            out += struct.pack("<II", zlib.crc32(payload) & 0xffffffff, len(payload))
            return bytes(out)
    return rnd


def _xz_of_size(seed: str, n: int, text_fn) -> bytes:
    """A valid .xz of exactly n bytes (payload length searched; no stream padding, Python's lzma rejects it)."""
    if n > 32768:
        return _rbytes(seed, n)
    sample = text_fn(min(65536, n * 8))
    ratio = max(1.2, len(sample) / max(1, len(lzma.compress(sample, preset=6))))
    L = int(max(0, n - 60) * ratio)
    comp = lambda k: lzma.compress(text_fn(k), format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64, preset=6)  # noqa: E731
    for _ in range(12):
        x = comp(L)
        if abs(len(x) - n) <= 8:
            break
        L = max(0, int(L * n / max(1, len(x))))
    step = 1 if len(comp(L)) <= n else -1
    for _ in range(150):
        x = comp(L)
        if len(x) == n:
            return x
        if (len(x) - n) * step > 0:
            step = -step
            L += step * 3
        L = max(0, L + step * (1 + (_ % 5)))
    return _rbytes(seed, n)


def _jpeg(seed, n):
    r = random.Random(seed)
    w, hgt = r.choice(((1920, 1280), (1200, 800), (768, 512), (300, 200), (150, 100), (2048, 1365)))
    head = (b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x01\x00H\x00H\x00\x00"
            b"\xff\xdb\x00C\x00" + bytes(r.randint(2, 40) for _ in range(64))
            + b"\xff\xc0\x00\x11\x08" + struct.pack(">HH", hgt, w) + b"\x03\x01\x22\x00\x02\x11\x01\x03\x11\x01"
            + b"\xff\xda\x00\x0c\x03\x01\x00\x02\x11\x03\x11\x00\x3f\x00")
    body = _rbytes(seed, max(0, n - len(head) - 2)).replace(b"\xff", b"\xfe")  # no markers in the scan data
    return (head + body + b"\xff\xd9")[:n]


def _png(seed, n):
    r = random.Random(seed)
    w, hgt = r.choice(((1200, 630), (800, 800), (512, 512), (300, 300), (64, 64), (1600, 900)))
    ihdr = struct.pack(">IIBBBBB", w, hgt, 8, 6, 0, 0, 0)
    chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)  # noqa: E731
    head = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
    iend = chunk(b"IEND", b"")
    dl = max(0, n - len(head) - len(iend) - 12)
    return (head + chunk(b"IDAT", _rbytes(seed, dl)) + iend)[:n]


def _webp(seed, n):
    body = _rbytes(seed, max(0, n - 20))
    return (b"RIFF" + struct.pack("<I", n - 8) + b"WEBPVP8 " + struct.pack("<I", len(body)) + body)[:n]


def _pdf(seed, n):
    r = random.Random(seed)
    head = (f"%PDF-1.{r.choice((4, 5, 6, 7))}\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n"
            f"2 0 obj\n<</Type/Pages/Count {r.randint(1, 24)}/Kids[3 0 R]>>\nendobj\n"
            f"4 0 obj\n<</Filter/FlateDecode/Length {max(0, n - 400)}>>\nstream\n").encode("latin-1")
    tail = (b"\nendstream\nendobj\nxref\n0 5\n0000000000 65535 f \ntrailer\n<</Size 5/Root 1 0 R>>\nstartxref\n"
            + str(max(0, n - 60)).encode() + b"\n%%EOF\n")
    mid = _rbytes(seed, max(0, n - len(head) - len(tail)))
    return (head + mid + tail)[:n] if n >= len(head) + len(tail) else (head + tail)[:n]


def _pyc(seed, n, mt):
    head = b"\xa7\x0d\x0d\x0a" + struct.pack("<III", 0, int(mt) & 0xffffffff, (n * 3) & 0xffffffff)
    return (head + b"\xe3" + _rbytes(seed, max(0, n - 17)))[:n]


def generate(path: str, n: int, mt: float) -> bytes:
    """Deterministic contents of exactly n bytes for a size-only file at path."""
    if n <= 0:
        return b""
    big = n > GEN_CAP
    key = (path, n)
    with _GEN_LOCK:
        if key in _GEN_CACHE:
            return _GEN_CACHE[key]
    m = min(n, GEN_CAP)
    seed = f"hh-gen:{path}:{n}"
    base = posixpath.basename(path)
    ext = base.rsplit(".", 1)[-1].lower() if "." in base else ""
    if ext in ("jpg", "jpeg"):
        data = _jpeg(seed, m)
    elif ext == "png":
        data = _png(seed, m)
    elif ext == "webp":
        data = _webp(seed, m)
    elif ext == "pdf":
        data = _pdf(seed, m)
    elif ext == "woff2":
        data = (b"wOF2\x00\x01\x00\x00" + struct.pack(">I", n) + _rbytes(seed, m))[:m]
    elif ext == "css":
        data = _text(seed, m, "css")
    elif ext == "js":
        data = _text(seed, m, "js")
    elif ext == "pyc":
        data = _pyc(seed, m, mt)
    elif ext == "gz" and not big:
        data = gzip_of_size(seed, n, lambda k: _text(seed + ":t", k), mtime=int(mt))
    elif ext == "xz" and not big:
        data = _xz_of_size(seed, n, lambda k: _text(seed + ":t", k))
    elif ext == "lz4":
        data = (b"\x04\x22\x4d\x18\x64\x40\xa7" + _rbytes(seed, m))[:m]
    elif ext == "journal":
        data = (b"LPKSHHRH" + struct.pack("<II", 0, 0) + _rbytes(seed, 16) + b"\0" * 64 + _rbytes(seed + "j", m))[:m]
    elif ext in ("efi",):
        data = (b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00" + _rbytes(seed, m))[:m]
    elif base.startswith("vmlinuz"):
        raw = bytearray(_rbytes(seed, m))
        raw[0:2] = b"MZ"
        if m > 0x206:
            raw[0x202:0x206] = b"HdrS"
        data = bytes(raw)
    elif base.startswith("initrd.img"):
        data = (b"070701" + _rbytes(seed, m))[:m]
    elif base == "aws" or path.startswith(("/usr/bin/", "/usr/sbin/", "/usr/local/")) and ext == "":
        data = (b"\x7fELF\x02\x01\x01\x00" + b"\0" * 8 + b"\x02\x00\x3e\x00\x01\x00\x00\x00" + _rbytes(seed, m))[:m]
    elif path.startswith("/usr/share/zoneinfo/"):
        data = (b"TZif2" + b"\0" * 15 + _rbytes(seed, m))[:m]
    elif base in ("ld.so.cache",):
        data = (b"glibc-ld.so.cache1.1" + _rbytes(seed, m))[:m]
    elif ext in ("bin", "dat", "tar", "0", "gpg", "cache") or base.endswith(".tar.0") or "aux-cache" in base:
        data = _rbytes(seed, m)
    else:
        data = _text(seed, m)
    with _GEN_LOCK:
        if len(_GEN_CACHE) > 64:
            _GEN_CACHE.clear()
        if m <= (4 << 20):
            _GEN_CACHE[key] = data
    return data


# ============================================================================== 6. rsync totals follow the tree
_RS = {"tab": None}


def _rsync_files(tree):
    n = _raw(tree, RSYNC_ROOT)
    if n is None:
        return None
    out = []
    stack = [n]
    while stack:
        d = stack.pop()
        for c in d[F.A_CONTENTS] if isinstance(d[F.A_CONTENTS], list) else []:
            if c[F.A_TYPE] == F.T_DIR:
                stack.append(c)
            elif c[F.A_TYPE] == F.T_FILE:
                out.append((float(c[F.A_CTIME] or 0), int(c[F.A_SIZE] or 0)))
            elif c[F.A_TYPE] == F.T_LINK:
                out.append((float(c[F.A_CTIME] or 0), len(c[F.A_TARGET] or "")))
    out.sort()
    times_, cum, s = [], [], 0
    for t, sz in out:
        s += sz
        times_.append(t)
        cum.append(s)
    return times_, cum


def rsync_total_at(t: float):
    tab = _RS["tab"]
    if tab is None:
        try:
            from cowrie.core import honeyfs
            tab = _rsync_files(honeyfs.get_tree())
        except Exception:
            tab = None
        _RS["tab"] = tab or False
    if not tab:
        return None
    times_, cum = tab
    i = bisect.bisect_right(times_, t)
    return cum[i - 1] if i else 0


_PATCHED = {"sx": False}


def _patch_sysextra() -> None:
    if _PATCHED["sx"]:
        return
    _PATCHED["sx"] = True
    try:
        from cowrie.commands import sysextra as sx
    except Exception:
        return
    orig_total = sx._rsync_total
    def _rsync_total(host, day):
        st = sx._rsync_night(host, day)[0]
        v = rsync_total_at(st)
        return v if v else orig_total(host, day)

    sx._rsync_total = _rsync_total
    orig_night = sx._rsync_night

    def _rsync_night(host, day):
        st, du, sent, recv = orig_night(host, day)
        try:
            tab = _RS["tab"] if _RS["tab"] is not None else (rsync_total_at(0) is not None and _RS["tab"])
            if tab:
                times_, cum = tab
                i1 = bisect.bisect_right(times_, st)
                i0 = bisect.bisect_right(times_, st - 86400)
                new_b = (cum[i1 - 1] if i1 else 0) - (cum[i0 - 1] if i0 else 0)
                r = random.Random(f"{host}:rsrecv:{day}")
                # file list (~38 B/entry, compressed) + the data of files new since the night before
                recv = int(i1 * 9.6) + r.randint(900, 4200) + int(new_b * 1.0004)
                sent = r.randint(1040, 1460) + (i1 - i0) * 44
                du = max(1.2, min(du, 2.5 + new_b / 48e6 + r.uniform(0, 1.5)))
        except Exception:
            pass
        return st, du, sent, recv

    sx._rsync_night = _rsync_night
    try:
        sx._H_CACHE.clear()  # histories built before this patch carry the old totals
    except Exception:
        pass
