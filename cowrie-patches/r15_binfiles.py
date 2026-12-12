"""lab realism patch r15 (blind audit #17): binaries read like binaries, ldd follows them, aws like aws-cli.

1. Size-only ("phantom") executables and libraries used to read as cowrie's 336-byte arch stub (stat 6.5 MB, wc -c
   336) or, for *.so files, as 8.0-entropy random bytes with no ELF header. Now every read (cat, wc, od, sha256sum,
   python open().read(), cp) returns exactly st_size bytes of a consistent x86-64 ELF: ELF header, program headers
   (PIE executables get PT_INTERP /lib64/ld-linux-x86-64.so.2, libraries a DT_SONAME), .note.gnu.build-id = the
   BuildID `file` prints, .dynstr with the DT_NEEDED libraries ldd lists, x86-64-like .text, string-laden .rodata,
   .eh_frame, .dynamic, .comment "GCC: (Debian 12.2.0-14) 12.2.0", section headers at the end. Entropy ~5.5-6.3.
   The aws-cli v2 binary is a PyInstaller bootloader with its CArchive in a "pydata" section (MEI cookie).
   /var/lib/dpkg/info/*.md5sums list the md5 of what a size-only file reads, so md5sum, the .md5sums and dpkg -V agree.
2. ldd follows the ELF: real (rootfs) binaries by their DT_NEEDED + the real libraries' DT_NEEDED (load order =
   breadth-first like ld.so), size-only binaries by a Debian 12 table; each library mapped at its real span.
   Libraries the tables need but the image lacked (libgdbm, libpipeline, libparted, ...) are added as files.
3. A command exec'd by another (timeout, nice, env, nohup, setsid, stdbuf, xargs...) inherits that process's identity,
   environment and cwd: `sudo timeout 40 id` was uid=1000 because only sudo's direct child ran as root.
4. aws: config/credentials from $HOME (or AWS_CONFIG_FILE / AWS_SHARED_CREDENTIALS_FILE), profile from --profile /
   AWS_PROFILE, real endpoint forms, and the behaviour the offsite log tells: the key is valid (sts works) but S3 is
   AccessDenied. Python/3.11.8 (the build 2.15.30 shipped). /usr/local/bin/aws_completer is no longer dangling.
Installed as src/cowrie/commands/r15_binfiles.py, in command_modules after r14_exec (before netfw)."""
from __future__ import annotations

import hashlib
import json as _json
import os
import posixpath
import random
import re
import stat as _stat
import struct
import threading
import time

from cowrie.core.config import CowrieConfig
from cowrie.shell import fs as F
from cowrie.shell.command import HoneyPotCommand

commands: dict = {}

A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET, A_REALFILE = range(10)
GEN_CAP = 16 << 20
ROOTFS_MARK = "/realism/rootfs/"


def _log(msg):
    try:
        from twisted.python import log as _tlog
        _tlog.msg(f"r15_binfiles: {msg}")
    except Exception:
        pass


# =========================================================================================== tables (Debian 12)
# direct DT_NEEDED of size-only programs, in link order (readelf -d of the Debian 12 binaries)
_U, _B, _R, _C, _E = "libuuid.so.1", "libblkid.so.1", "liburcu.so.8", "libc.so.6", "libedit.so.2"
PROG_NEEDED = {
    "fdisk": ["libfdisk.so.1", "libsmartcols.so.1", "libtinfo.so.6", "libreadline.so.8", _C],
    "sfdisk": ["libfdisk.so.1", "libsmartcols.so.1", "libtinfo.so.6", "libreadline.so.8", _C],
    "cfdisk": ["libsmartcols.so.1", "libfdisk.so.1", "libmount.so.1", "libncursesw.so.6", "libtinfo.so.6", _C],
    "parted": ["libparted.so.2", "libreadline.so.8", "libtinfo.so.6", _C], "partprobe": ["libparted.so.2", _C],
    "pigz": ["libm.so.6", "libpthread.so.0", "libz.so.1", _C], "unpigz": ["libm.so.6", "libpthread.so.0", "libz.so.1", _C],
    "zstd": ["libz.so.1", "liblzma.so.5", "liblz4.so.1", _C], "pzstd": ["libstdc++.so.6", "libgcc_s.so.1", _C],
    "nc.openbsd": ["libbsd.so.0", "libresolv.so.2", _C],
    "dhclient": [_C], "ifup": [_C], "ifdown": [_C], "ifquery": [_C],
    "smartctl": ["libselinux.so.1", "libstdc++.so.6", "libgcc_s.so.1", _C],
    "smartd": ["libcap-ng.so.0", "libsystemd.so.0", "libselinux.so.1", "libstdc++.so.6", "libgcc_s.so.1", _C],
    "mkfs.xfs": [_B, _U, "libinih.so.1", _R, _C], "xfs_repair": [_U, _B, _R, _C], "xfs_db": [_U, _R, _E, _C],
    "xfs_io": [_E, "libdevmapper.so.1.02.1", _C], "xfs_quota": [_E, _C], "xfs_spaceman": [_E, _C],
    "xfs_scrub": [_R, _C], "xfs_fsr": [_C], "xfs_copy": [_U, _R, _C], "xfs_logprint": [_U, _R, _C],
    "xfs_mdrestore": [_U, _R, _C], "xfs_estimate": [_C], "xfs_growfs": [_R, _C], "xfs_rtcp": [_C],
    "busybox": ["libresolv.so.2", _C],
    "aws": ["libdl.so.2", "libz.so.1", "libpthread.so.0", _C],
    "aws_completer": ["libdl.so.2", "libz.so.1", "libpthread.so.0", _C],
}
for _m in ("man", "mandb", "manpath", "whatis", "apropos", "catman", "lexgrog", "man-recode", "accessdb", "globbing",
           "manconv", "zsoelim"):
    PROG_NEEDED[_m] = ["libmandb-2.11.2.so", "libman-2.11.2.so", "libgdbm.so.6", "libpipeline.so.1", "libseccomp.so.2", _C]
# DT_NEEDED of size-only libraries (by soname)
LIB_NEEDED = {
    "libfdisk.so.1": [_U, _B, _C], "libparted.so.2": ["libdevmapper.so.1.02.1", _B, _U, _C],
    "libdevmapper.so.1.02.1": ["libselinux.so.1", "libudev.so.1", "libm.so.6", _C],
    "libgdbm.so.6": [_C], "libpipeline.so.1": [_C], "libinih.so.1": [_C], "liburcu.so.8": [_C], "libhandle.so.1": [_C],
    "libman-2.11.2.so": ["libpipeline.so.1", "libseccomp.so.2", "libz.so.1", _C],
    "libmandb-2.11.2.so": ["libman-2.11.2.so", "libgdbm.so.6", _C],
    "pam_systemd.so": ["libsystemd.so.0", "libpam.so.0", "libcap.so.2", _C],
}
SONAME_OF = {"libinih.so.55": "libinih.so.1"}
LIB_DIRS = {"libman-2.11.2.so": "/usr/lib/man-db", "libmandb-2.11.2.so": "/usr/lib/man-db"}
LIBDIR = "/usr/lib/x86_64-linux-gnu"
# libraries the tables need that the image lacked: (soname, file name, size) as in Debian 12 amd64
MISSING_LIBS = [
    ("libgdbm.so.6", "libgdbm.so.6.0.0", 71704), ("libpipeline.so.1", "libpipeline.so.1.5.7", 63320),
    ("libparted.so.2", "libparted.so.2.0.4", 320000), ("libdevmapper.so.1.02.1", "libdevmapper.so.1.02.1", 442696),
    ("libinih.so.1", "libinih.so.55", 14208), ("liburcu.so.8", "liburcu.so.8.0.0", 35376),
]

_IMPORTS = ("__cxa_finalize", "__libc_start_main", "__stack_chk_fail", "__errno_location", "malloc", "calloc",
            "realloc", "free", "strlen", "strcmp", "strncmp", "strchr", "strrchr", "strdup", "strndup", "strtol",
            "strtoul", "strtoull", "memcpy", "memmove", "memset", "memcmp", "snprintf", "__snprintf_chk",
            "__fprintf_chk", "__printf_chk", "__vfprintf_chk", "fputs", "fputc", "fwrite", "fflush", "fclose", "fopen",
            "fdopen", "fileno", "open", "openat", "close", "read", "write", "lseek", "fstat", "stat", "ioctl", "fcntl",
            "getenv", "setlocale", "bindtextdomain", "textdomain", "dcgettext", "getopt_long", "optarg", "optind",
            "stderr", "stdout", "exit", "_exit", "abort", "atexit", "strerror", "qsort", "isatty", "sysconf",
            "clock_gettime", "time", "localtime_r", "strftime", "signal", "sigaction", "getpid", "geteuid", "nl_langinfo",
            "__ctype_b_loc", "__ctype_tolower_loc", "__assert_fail", "error", "program_invocation_short_name")
_VERBS = ("new", "free", "get", "set", "read", "write", "init", "reset", "parse", "apply", "is", "has", "add", "remove",
          "ref", "unref", "next", "lookup", "probe", "open", "close", "assign", "copy", "enable", "list", "count")
_NOUNS = ("context", "table", "label", "partition", "device", "iter", "entry", "field", "column", "line", "cache", "type",
          "size", "name", "flags", "value", "buffer", "header", "option", "script", "sector", "geometry", "id", "path")
_WORDS = ("cannot", "open", "read", "write", "failed", "invalid", "option", "argument", "missing", "device", "file",
          "error", "warning", "unknown", "size", "too", "large", "small", "not", "supported", "allocate", "memory",
          "usage", "version", "help", "display", "this", "and", "exit", "output", "information", "the", "of", "to",
          "for", "with", "from", "no", "such", "directory", "permission", "denied", "value", "out", "range", "using",
          "default", "number", "bytes", "sectors", "partition", "table", "type", "label", "start", "end", "list")


# =========================================================================================== byte pools (built once)
_POOL: dict = {}
_POOL_LOCK = threading.Lock()


def _code_pool() -> bytes:
    """~384 KiB of gcc -O2-like x86-64: prologue, mov/lea/call/test/jcc bodies, epilogue, nop padding to 16."""
    p = _POOL.get("code")
    if p is not None:
        return p
    r = random.Random("r15-code-pool")
    rb = r.getrandbits

    def rel32():
        v = r.randint(-0x30000, 0x30000)
        return struct.pack("<i", v)

    def d8():
        return bytes([r.choice((0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38, 0x40, 0x48, 0x50, 0x58, 0x60, 0x68, 0x70, 0x78,
                                0xf8, 0xf0, 0xe8, 0xe0, 0xd8, 0xd0))])

    body = (
        lambda: b"\x48\x8b\x45" + d8(), lambda: b"\x48\x89\x45" + d8(), lambda: b"\x48\x89\xc7", lambda: b"\x48\x89\xde",
        lambda: b"\x48\x89\xef", lambda: b"\x4c\x89\xe7", lambda: b"\x4c\x89\xee", lambda: b"\x48\x89\xdf",
        lambda: b"\x48\x8d\x3d" + rel32(), lambda: b"\x48\x8d\x35" + rel32(), lambda: b"\x48\x8d\x15" + rel32(),
        lambda: b"\xe8" + rel32(), lambda: b"\xe8" + rel32(), lambda: b"\xe8" + rel32(), lambda: b"\x31\xc0",
        lambda: b"\x85\xc0", lambda: b"\x48\x85\xc0", lambda: b"\x48\x85\xdb", lambda: b"\x74" + bytes([rb(5) + 4]),
        lambda: b"\x75" + bytes([rb(5) + 4]), lambda: b"\x0f\x84" + struct.pack("<i", r.randint(8, 0x600)),
        lambda: b"\x0f\x85" + struct.pack("<i", r.randint(8, 0x600)), lambda: b"\xeb" + bytes([rb(6) + 2]),
        lambda: b"\x48\x8b\x05" + rel32(), lambda: b"\x48\x8b\x3d" + rel32(), lambda: b"\x89\xc3", lambda: b"\x41\x89\xc4",
        lambda: b"\x83\xf8" + bytes([rb(4)]), lambda: b"\x83\xf8\xff", lambda: b"\x48\x83\xc4" + d8(),
        lambda: b"\x0f\xb6\x43" + bytes([rb(4)]), lambda: b"\x48\x8b\x44\x24" + d8(), lambda: b"\x48\x89\x44\x24" + d8(),
        lambda: b"\xc7\x44\x24" + d8() + struct.pack("<I", rb(8)), lambda: b"\x48\x39\xc3", lambda: b"\x4c\x39\xe3",
        lambda: b"\x48\x63\xd0", lambda: b"\xff\x15" + rel32(), lambda: b"\xba" + struct.pack("<I", rb(10)),
        lambda: b"\xbe" + struct.pack("<I", rb(6)), lambda: b"\xbf" + struct.pack("<I", rb(4)),
        lambda: b"\x48\x8b\x53" + bytes([rb(3) * 8]), lambda: b"\x48\x8b\x7b" + bytes([rb(3) * 8]),
        lambda: b"\x48\x01\xd0", lambda: b"\x48\x29\xc2", lambda: b"\x48\xc1\xe0" + bytes([rb(2) + 2]),
        lambda: b"\x8b\x45" + d8(), lambda: b"\x89\x45" + d8(), lambda: b"\x45\x31\xc0", lambda: b"\x45\x31\xc9",
        lambda: b"\x4c\x8d\x05" + rel32(), lambda: b"\x0f\x1f\x00", lambda: b"\x48\x8d\x44\x24" + d8(),
    )
    pro = (b"\x55\x48\x89\xe5", b"\x41\x57\x41\x56\x41\x55\x41\x54\x55\x53", b"\x41\x54\x55\x53", b"\x53", b"\x55\x53",
           b"\x41\x55\x41\x54\x55\x53")
    epi = {0: b"\x5d\xc3", 1: b"\x5b\x5d\x41\x5c\x41\x5d\x41\x5e\x41\x5f\xc3", 2: b"\x5b\x5d\x41\x5c\xc3", 3: b"\x5b\xc3",
           4: b"\x5b\x5d\xc3", 5: b"\x5b\x5d\x41\x5c\x41\x5d\xc3"}
    pads = (b"\x90", b"\x66\x90", b"\x0f\x1f\x00", b"\x0f\x1f\x40\x00", b"\x0f\x1f\x44\x00\x00",
            b"\x66\x0f\x1f\x44\x00\x00", b"\x0f\x1f\x80\x00\x00\x00\x00", b"\x0f\x1f\x84\x00\x00\x00\x00\x00",
            b"\x66\x2e\x0f\x1f\x84\x00\x00\x00\x00\x00")
    out = bytearray()
    while len(out) < 384 * 1024:
        k = r.randrange(len(pro))
        out += pro[k]
        if r.random() < 0.7:
            out += b"\x48\x83\xec" + d8()
        for _ in range(r.randint(4, 60)):
            out += r.choice(body)()
        out += epi[k] if k else b"\xc9\xc3" if r.random() < 0.5 else epi[0]
        while len(out) % 16:
            gap = 16 - len(out) % 16
            out += max((x for x in pads if len(x) <= gap), key=len) if r.random() < 0.85 else b"\xcc" * gap
    p = bytes(out)
    _POOL["code"] = p
    return p


def _text_pool() -> bytes:
    p = _POOL.get("text")
    if p is not None:
        return p
    r = random.Random("r15-text-pool")
    out = bytearray()
    while len(out) < 192 * 1024:
        x = r.random()
        n = r.randint(1, 7)
        s = " ".join(r.choice(_WORDS) for _ in range(n))
        if x < 0.35:
            s = s.capitalize() + r.choice((": %s", " '%s'", ": %m", " %d", " %zu", " (%s)", "", ".", "\n", ": %s\n"))
        elif x < 0.5:
            s = "%s: " + s + r.choice((" %s", "\n", " %lu"))
        elif x < 0.6:
            s = "--" + "-".join(r.choice(_WORDS) for _ in range(r.randint(1, 2)))
        elif x < 0.68:
            s = "/" + "/".join(r.choice(("dev", "proc", "sys", "etc", "usr", "share", "lib", "run", "block", "self", "mounts",
                                         "locale", "class")) for _ in range(r.randint(1, 3)))
        elif x < 0.75:
            s = " -%s, --%s %s" % (r.choice("abcdefhlnoqrstuvwxyz"), r.choice(_WORDS), s)
        out += s.encode() + b"\0"
        if r.random() < 0.08:
            out += b"\0" * r.randint(1, 7)
        if r.random() < 0.04:
            out += bytes(r.choice((0, 0, 0, 1, 2, 3, 4, 8, 16, 0xff)) for _ in range(r.randint(16, 96)))
    p = bytes(out)
    _POOL["text"] = p
    return p


def _eh_pool() -> bytes:
    p = _POOL.get("eh")
    if p is not None:
        return p
    r = random.Random("r15-eh-pool")
    out = bytearray(b"\x14\x00\x00\x00\x00\x00\x00\x00\x01zR\x00\x01x\x10\x01\x1b\x0c\x07\x08\x90\x01\x00\x00")
    while len(out) < 96 * 1024:
        ins = bytearray()
        for _ in range(r.randint(1, 9)):
            ins += r.choice((b"\x41\x0e\x10", b"\x42\x0e\x18", b"\x42\x0e\x20", b"\x8f\x02", b"\x8e\x03", b"\x8d\x04",
                             b"\x8c\x05", b"\x86\x06", b"\x83\x07", b"\x44\x0e\x40", b"\x02" + bytes([r.randint(8, 200)]),
                             b"\x0a\x0e\x38\x41\x0b", b"\x41\x0e\x08", b"\x43\x0e\x30"))
        while (len(ins) + 16) % 8:
            ins += b"\x00"
        ln = 12 + len(ins)
        out += struct.pack("<IIiI", ln, len(out) + 4, -r.randint(0x100, 0x40000), r.randint(0x10, 0x800)) + b"\x00" + ins[:-1]
    p = bytes(out)
    _POOL["eh"] = p
    return p


def _tile(pool: bytes, n: int, seed: str, chunk: int = 4096) -> bytes:
    """n bytes cut from pool at per-file offsets (deterministic)."""
    if n <= 0:
        return b""
    k = -(-n // chunk)
    h = hashlib.shake_256(seed.encode()).digest(4 * k)
    span = len(pool) - chunk
    parts = []
    for i in range(k):
        off = int.from_bytes(h[4 * i:4 * i + 4], "little") % span
        off -= off % 16
        parts.append(pool[off:off + chunk])
    return b"".join(parts)[:n]


# =========================================================================================== the ELF builder
def _soname(base: str) -> str:
    if base in SONAME_OF:
        return SONAME_OF[base]
    m = re.match(r"^(.*?\.so\.\d+)(?:\.\d+)*$", base)
    return m.group(1) if m else base


def _symbols(base: str, kind: str, n: int, r) -> list:
    if kind == "exe":
        return list(_IMPORTS[: max(12, min(len(_IMPORTS), n))])
    if base.endswith(".cpython-311-x86_64-linux-gnu.so"):
        stem = base.split(".", 1)[0]
        return ["PyInit_" + stem] + [f"Py{x}" for x in ("Arg_ParseTuple", "Long_FromLong", "Err_SetString", "Bytes_FromStringAndSize",
                                                       "Object_GetAttrString", "Unicode_FromString", "Module_Create2")]
    pre = re.sub(r"^lib|[-.].*$", "", base).replace("+", "x") or "lib"
    names = set()
    while len(names) < n:
        names.add(f"{pre}_{r.choice(_VERBS)}_{r.choice(_NOUNS)}" + (f"_{r.choice(_NOUNS)}" if r.random() < 0.3 else ""))
    return sorted(names) + list(_IMPORTS[:14])


_START = bytes.fromhex("f30f1efa31ed4989d15e4889e24883e4f050544531c031c9488d3d") + b"\0\0\0\0" + b"\xff\x15\0\0\0\0\xf4"
_VERS = ["GLIBC_2.2.5", "GLIBC_2.3.4", "GLIBC_2.4", "GLIBC_2.14", "GLIBC_2.33", "GLIBC_2.34"]


def _al(x, a):
    return -(-x // a) * a


def _layout(P, text_len, ro_len, eh_len, d_len, pyd_len, gap, measure=False):
    """One ELF image; every address/offset in headers, .dynamic, relocs and symbols is from this layout."""
    path, base, seed, kind, needed, build_id, PG, nsym, nrela, small = P
    r = random.Random(seed + ":L")
    exe = kind != "lib"
    D = 0 if small else 0x1000
    nph = 11 if exe else 9
    syms = _symbols(base, "exe" if exe else "lib", nsym, random.Random(seed + ":sym"))
    soname = "" if exe else _soname(base)
    strs = [""] + list(needed) + ([soname] if soname else []) + syms + _VERS
    dynstr = b"\0".join(s.encode() for s in strs) + b"\0"
    stroff, o = {}, 0
    for s in strs:
        stroff.setdefault(s, o)
        o += len(s.encode()) + 1
    nplt = min(len(syms), 60)
    ngot = max(4, min(400, nsym // 2))
    nb = max(1, len(syms) // 4)
    nbloom = max(1, nb // 4)
    gnuhash = struct.pack("<IIII", nb, 1, nbloom, 6) + bytes(r.getrandbits(8) for _ in range(8 * nbloom)) \
        + b"".join(struct.pack("<I", r.randrange(1, len(syms) + 1)) for _ in range(nb)) \
        + b"".join(struct.pack("<I", (r.getrandbits(32) & ~1) if i % 5 else (r.getrandbits(32) | 1)) for i in range(len(syms)))
    versym = b"\0\0" + b"".join(struct.pack("<H", 1 if (not exe and s not in _IMPORTS) else r.choice((2, 2, 3, 4)))
                                for s in syms)
    libc_off = stroff.get("libc.so.6", stroff[strs[1]] if len(strs) > 1 else 0)
    verneed = struct.pack("<HHIII", 1, 4, libc_off, 16, 0) + b"".join(
        struct.pack("<IHHII", 0x09691a75 + 0x1000 * i, 0, 2 + i, stroff[v], 16 if i < 3 else 0)
        for i, v in enumerate(("GLIBC_2.2.5", "GLIBC_2.3.4", "GLIBC_2.4", "GLIBC_2.34")))
    secs = []
    buf = bytearray(64 + 56 * nph)

    def pad_to(a):
        buf.extend(b"\0" * (_al(len(buf), a) - len(buf)))

    def put(name, payload, align, flags, stype=1, ent=0, delta=0):
        pad_to(align)
        s = {"name": name, "off": len(buf), "addr": (len(buf) + delta) if flags & 2 else 0, "size": len(payload),
             "type": stype, "flags": flags, "align": align, "ent": ent, "link": 0, "info": 0}
        buf.extend(payload)
        secs.append(s)
        return s

    Z = (lambda n: b"\0" * n)  # noqa: E731
    if exe:
        put(".interp", b"/lib64/ld-linux-x86-64.so.2\0", 1, 2)
    s_bid = put(".note.gnu.build-id", struct.pack("<III", 4, 20, 3) + b"GNU\0" + build_id, 4, 2, 7)
    s_abi = put(".note.ABI-tag", struct.pack("<III", 4, 16, 1) + b"GNU\0" + struct.pack("<IIII", 0, 3, 2, 0), 4, 2, 7)
    s_hash = put(".gnu.hash", gnuhash, 8, 2, 0x6ffffff6)
    s_dsym = put(".dynsym", Z(24 * (len(syms) + 1)), 8, 2, 11, 24)
    s_dstr = put(".dynstr", dynstr, 1, 2, 3)
    s_vsym = put(".gnu.version", versym, 2, 2, 0x6fffffff, 2)
    s_vneed = put(".gnu.version_r", verneed, 8, 2, 0x6ffffffe)
    s_rdyn = put(".rela.dyn", Z(24 * nrela), 8, 2, 4, 24)
    s_rplt = put(".rela.plt", Z(24 * nplt), 8, 0x42, 4, 24)
    seg0_end = len(buf)
    pad_to(PG)
    s_init = put(".init", bytes.fromhex("f30f1efa4883ec08488b05") + Z(4) + bytes.fromhex("4885c07402ffd04883c408c3"), 4, 6)
    s_plt = put(".plt", Z(16 * (nplt + 1)), 16, 6, 1, 16)
    s_text = put(".text", Z(text_len) if measure else _tile(_code_pool(), text_len, seed + ":text"), 16, 6)
    s_fini = put(".fini", bytes.fromhex("f30f1efa4883ec084883c408c3"), 4, 6)
    seg1, seg1_end = s_init["off"], len(buf)
    pad_to(PG)
    ident = (f"{base}\0Usage: %s [options]\0Try '%s --help' for more information.\0--help\0--version\0"
             f"%s from %s\0{posixpath.dirname(path)}\0").encode()
    ro = Z(ro_len) if measure else (ident + _tile(_text_pool(), max(0, ro_len - len(ident)), seed + ":ro", 2048))[:ro_len]
    s_ro = put(".rodata", ro, 32, 2)
    nfde = max(2, min(eh_len // 48, 20000))
    s_ehh = put(".eh_frame_hdr", Z(12 + 8 * nfde), 4, 2)
    s_eh = put(".eh_frame", Z(eh_len) if measure else _tile(_eh_pool(), eh_len, seed + ":eh", 1024), 8, 2)
    seg2, seg2_end = s_ro["off"], len(buf)
    s_ia = put(".init_array", Z(8), 8, 3, 14, 8, D)
    s_fa = put(".fini_array", Z(8), 8, 3, 15, 8, D)
    s_drr = put(".data.rel.ro", Z(8 * max(4, d_len // 3 // 8)), 32, 3, 1, 0, D)
    dyn_tags = [1] * len(needed) + ([14] if soname else []) + [12, 13, 25, 27, 26, 28, 0x6ffffef5, 5, 6, 10, 11] \
        + ([21] if exe else []) + [3, 2, 20, 23, 7, 8, 9, 30, 0x6ffffffb, 0x6ffffffe, 0x6fffffff, 0x6ffffff0, 0x6ffffff9] \
        + [0] * 5
    s_dyn = put(".dynamic", Z(16 * len(dyn_tags)), 8, 3, 6, 16, D)
    s_got = put(".got", Z(8 * ngot), 8, 3, 1, 8, D)
    s_gplt = put(".got.plt", Z(8 * (3 + nplt)), 8, 3, 1, 8, D)
    dl = max(0x20, d_len - (len(buf) - s_ia["off"]))
    s_data = put(".data", Z(dl) if measure else _tile(_text_pool(), dl, seed + ":data", 512), 32, 3, 1, 0, D)
    seg3, seg3_end = s_ia["off"], len(buf)
    bss = {"name": ".bss", "off": seg3_end, "addr": _al(seg3_end + D, 32), "size": r.randrange(0x40, 0x4000, 0x20),
           "type": 8, "flags": 3, "align": 32, "ent": 0, "link": 0, "info": 0}
    secs.append(bss)
    put(".comment", b"GCC: (Debian 12.2.0-14) 12.2.0\0", 1, 0x30, 1, 1)
    if pyd_len:
        put("pydata", Z(pyd_len) if measure else _pyi_archive(seed, pyd_len), 1, 0)
    names = [s["name"] for s in secs] + [".shstrtab"]
    shstr = b"\0" + b"\0".join(n.encode() for n in names) + b"\0"
    put(".shstrtab", shstr, 1, 0, 3)
    buf.extend(Z(gap))
    sh_off = len(buf)
    nsh = len(secs) + 1
    if measure:
        return sh_off + 64 * nsh
    idx = {s["name"]: i + 1 for i, s in enumerate(secs)}
    T = s_text
    tr = lambda: T["addr"] + r.randrange(0, max(16, T["size"] - 16), 16)  # noqa: E731

    def patch(s, b):
        buf[s["off"]:s["off"] + len(b)] = b
    # dynsym
    ds = bytearray(24)
    for s in syms:
        imp = exe or s in _IMPORTS
        ds += struct.pack("<IBBHQQ", stroff[s], 0x11 if s in ("stderr", "stdout", "optarg", "optind") else 0x12, 0,
                          0 if imp else idx[".text"], 0 if imp else tr(), 0 if imp else r.randrange(8, 600, 1))
    patch(s_dsym, bytes(ds))
    rel_lo, rel_hi = s_ia["addr"], s_got["addr"] + s_got["size"]
    patch(s_rdyn, b"".join(struct.pack("<QQq", rel_lo + 8 * (i % max(1, (rel_hi - rel_lo) // 8)), 8, tr())
                           for i in range(nrela)))
    patch(s_rplt, b"".join(struct.pack("<QQq", s_gplt["addr"] + 24 + 8 * i, ((i + 1) << 32) | 7, 0) for i in range(nplt)))
    # .init got ref, .plt stubs
    patch({"off": s_init["off"] + 11}, struct.pack("<i", s_got["addr"] - (s_init["addr"] + 15)))
    plt = bytearray(b"\xff\x35" + struct.pack("<i", s_gplt["addr"] + 8 - (s_plt["addr"] + 6)) + b"\xff\x25"
                    + struct.pack("<i", s_gplt["addr"] + 16 - (s_plt["addr"] + 12)) + b"\x0f\x1f\x40\x00")
    for i in range(nplt):
        a = s_plt["addr"] + 16 * (i + 1)
        plt += b"\xff\x25" + struct.pack("<i", s_gplt["addr"] + 24 + 8 * i - (a + 6)) + b"\x68" + struct.pack("<I", i) \
            + b"\xe9" + struct.pack("<i", s_plt["addr"] - (a + 16))
    patch(s_plt, bytes(plt))
    entry = 0
    if exe:
        eo = min(_al(T["size"] // 7, 16), max(0, T["size"] - 64))
        eo -= eo % 16
        entry = T["addr"] + eo
        st = bytearray(_START)
        st[27:31] = struct.pack("<i", tr() - (entry + 31))
        st[33:37] = struct.pack("<i", s_got["addr"] - (entry + 37))
        patch({"off": T["off"] + eo}, bytes(st))
    patch(s_ia, struct.pack("<Q", tr()))
    patch(s_fa, struct.pack("<Q", tr()))
    patch(s_drr, b"".join(struct.pack("<Q", tr()) for _ in range(s_drr["size"] // 8)))
    gp = struct.pack("<QQQ", s_dyn["addr"], 0, 0) + b"".join(
        struct.pack("<Q", s_plt["addr"] + 16 * (i + 1) + 6) for i in range(nplt))
    patch(s_gplt, gp)
    ehh = struct.pack("<BBBBiI", 1, 0x1b, 3, 0x3b, s_eh["addr"] - (s_ehh["addr"] + 4), nfde)
    for i in range(nfde):
        ehh += struct.pack("<ii", T["addr"] + (T["size"] * i) // nfde - s_ehh["addr"],
                           s_eh["addr"] + 24 + (s_eh["size"] - 48) * i // nfde - s_ehh["addr"])
    patch(s_ehh, ehh)
    dv = {12: s_init["addr"], 13: s_fini["addr"], 25: s_ia["addr"], 27: 8, 26: s_fa["addr"], 28: 8,
          0x6ffffef5: s_hash["addr"], 5: s_dstr["addr"], 6: s_dsym["addr"], 10: len(dynstr), 11: 24, 21: 0,
          3: s_gplt["addr"], 2: 24 * nplt, 20: 7, 23: s_rplt["addr"], 7: s_rdyn["addr"], 8: 24 * nrela, 9: 24, 30: 8,
          0x6ffffffb: 0x08000001 if exe else 1, 0x6ffffffe: s_vneed["addr"], 0x6fffffff: 1, 0x6ffffff0: s_vsym["addr"],
          0x6ffffff9: max(1, nrela - nrela // 8), 0: 0, 14: stroff.get(soname, 0)}
    ni = iter(needed)
    patch(s_dyn, b"".join(struct.pack("<qQ", t, stroff[next(ni)] if t == 1 else dv[t]) for t in dyn_tags))
    # section headers
    sh = bytearray(64)
    noff, o = {}, 1
    for n in names:
        noff[n] = o
        o += len(n) + 1
    links = {".gnu.hash": (".dynsym", 0), ".dynsym": (".dynstr", 1), ".gnu.version": (".dynsym", 0),
             ".gnu.version_r": (".dynstr", 1), ".rela.dyn": (".dynsym", 0), ".rela.plt": (".dynsym", ".got.plt"),
             ".dynamic": (".dynstr", 0)}
    for s in secs:
        lk, inf = links.get(s["name"], (None, 0))
        lk = idx[lk] if lk else 0
        inf = idx[inf] if isinstance(inf, str) else inf
        sh += struct.pack("<IIQQQQIIQQ", noff[s["name"]], s["type"], s["flags"], s["addr"], s["off"], s["size"], lk, inf,
                          s["align"], s["ent"])
    buf.extend(sh)
    # program headers
    ph = []
    if exe:
        ph.append((6, 4, 64, 64, 56 * nph, 56 * nph, 8))
        it = secs[idx[".interp"] - 1]
        ph.append((3, 4, it["off"], it["addr"], it["size"], it["size"], 1))
    ph.append((1, 4, 0, 0, seg0_end, seg0_end, PG))
    ph.append((1, 5, seg1, seg1, seg1_end - seg1, seg1_end - seg1, PG))
    ph.append((1, 4, seg2, seg2, seg2_end - seg2, seg2_end - seg2, PG))
    ph.append((1, 6, seg3, seg3 + D, seg3_end - seg3, bss["addr"] + bss["size"] - (seg3 + D), PG))
    ph.append((2, 6, s_dyn["off"], s_dyn["addr"], s_dyn["size"], s_dyn["size"], 8))
    nlen = s_abi["off"] + s_abi["size"] - s_bid["off"]
    ph.append((4, 4, s_bid["off"], s_bid["addr"], nlen, nlen, 4))
    ph.append((0x6474e550, 4, s_ehh["off"], s_ehh["addr"], s_ehh["size"], s_ehh["size"], 4))
    ph.append((0x6474e551, 6, 0, 0, 0, 0, 16))
    rl = s_got["off"] + s_got["size"] - seg3
    ph.append((0x6474e552, 4, seg3, seg3 + D, rl, rl, 1))
    phb = b"".join(struct.pack("<IIQQQQQQ", t, f, o_, va, va, fs, ms, a) for t, f, o_, va, fs, ms, a in ph)
    ehdr = b"\x7fELF\x02\x01\x01\x00" + b"\0" * 8 + struct.pack(
        "<HHIQQQIHHHHHH", 3, 0x3e, 1, entry, 64, sh_off, 0, 64, 56, nph, 64, nsh, idx[".shstrtab"])
    buf[0:64] = ehdr
    buf[64:64 + len(phb)] = phb
    return bytes(buf)


def build_elf(path: str, size: int, kind: str, needed: list, build_id: bytes) -> bytes:
    """Exactly size bytes. kind: 'exe' (PIE + PT_INTERP) | 'lib' (shared object, DT_SONAME) | 'pyi' (PyInstaller)."""
    base = posixpath.basename(path)
    seed = f"r15:{path}:{size}"
    elf_size = size
    if kind == "pyi":
        elf_size = min(size, 0x1b000 + random.Random(seed).randrange(0, 0x3000, 8))
    pyd = size - elf_size
    small = elf_size < 0x4000
    PG = 0x10 if small else 0x1000
    nsym = 14 if small else max(16, min(2600, elf_size // (2200 if kind == "lib" else 9000)))
    nrela = 8 if small else max(8, min(9000, elf_size // 300))
    ro, eh, dl = int(elf_size * 0.17), int(elf_size * 0.09), int(elf_size * 0.05)
    for _ in range(12):
        P = (path, base, seed, kind, list(needed), build_id, PG, nsym, nrela, small)
        L0 = _layout(P, 0x40, ro, eh, dl, pyd, 0, True)
        if L0 <= size:
            break
        ro, eh, dl, nsym, nrela = ro // 2, eh // 2, dl // 2, max(6, nsym // 2), max(2, nrela // 2)
        if not small and ro < 0x400:
            small, PG = True, 0x10
    else:
        raise ValueError("too small")
    t = 0x40 + size - L0
    L = _layout(P, t, ro, eh, dl, pyd, 0, True)
    while L > size and t > 0x40:
        t = max(0x40, t - max(PG, L - size))
        L = _layout(P, t, ro, eh, dl, pyd, 0, True)
    for _ in range(6):
        d = size - L
        if 0 <= d < 32:
            break
        ro = max(0, ro + d - (16 if d > 0 else 32))
        L = _layout(P, t, ro, eh, dl, pyd, 0, True)
    d = size - L
    if d < 0:
        raise ValueError("layout overflow")
    out = _layout(P, t, ro, eh, dl, pyd, d)
    if len(out) != size:
        raise ValueError(f"layout {len(out)} != {size}")
    return out


def _pyi_archive(seed: str, n: int) -> bytes:
    """PyInstaller CArchive: compressed entries, TOC, cookie MEI\\014\\013\\012\\013\\016 + python 311."""
    if n < 200:
        return b"\0" * n
    names = [("pyimod01_archive", "m"), ("pyimod02_importers", "m"), ("pyimod03_ctypes", "m"), ("pyiboot01_bootstrap", "s"),
             ("pyi_rth_inspect", "s"), ("pyi_rth_pkgutil", "s"), ("pyi_rth_multiprocessing", "s"), ("aws", "s"),
             ("PYZ-00.pyz", "z"), ("struct", "m")]
    toc = bytearray()
    body_len = n - 88 - 4 * 64  # rough, TOC length added below
    pos = 0
    sizes = []
    r = random.Random(seed + ":pyi")
    for nm, t in names:
        sz = r.randint(900, 9000) if t != "z" else 0
        sizes.append(sz)
    pyz = max(0, body_len - sum(sizes) - 600)
    sizes[names.index(("PYZ-00.pyz", "z"))] = pyz
    for (nm, t), sz in zip(names, sizes):
        nmb = nm.encode() + b"\0"
        elen = 18 + len(nmb)
        elen = -(-elen // 16) * 16
        toc += struct.pack("!IIIIBc", elen, pos, sz, sz * 3 if t != "z" else sz, 1 if t != "z" else 0, t.encode()) \
            + nmb + b"\0" * (elen - 18 - len(nmb))
        pos += sz
    blob = hashlib.shake_256((seed + ":pyz").encode()).digest(pos)
    cookie_len = 88
    pkg_len = pos + len(toc) + cookie_len
    cookie = b"MEI\014\013\012\013\016" + struct.pack("!IIII", pkg_len, pos, len(toc), 311) \
        + b"libpython3.11.so.1.0".ljust(64, b"\0")
    out = blob + bytes(toc) + cookie
    if len(out) < n:
        out = hashlib.shake_256((seed + ":lead").encode()).digest(n - len(out)) + out
    return out[-n:]


# =========================================================================================== which files are ELF
_ELF_DIRS = ("/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/", "/usr/local/", "/opt/", "/usr/games/")
_SCRIPT_NAMES = {"update-smart-drivedb", "update-grub", "needrestart", "cloud-init"}


def _canon_usr(path: str) -> str:
    for p in ("/bin/", "/sbin/", "/lib/", "/lib64/", "/lib32/"):
        if path.startswith(p):
            return "/usr" + path
    return path


def elf_kind(path: str, node) -> str | None:
    """'exe' | 'lib' | 'pyi' | None for a size-only file at canonical path."""
    p = _canon_usr(path)
    if not p.startswith(_ELF_DIRS) or int(node[A_SIZE] or 0) < 1024:
        return None
    base = posixpath.basename(p)
    if re.search(r"\.so(\.\d+)*$", base):
        return "lib"
    if base in _SCRIPT_NAMES or "." in base and base.rsplit(".", 1)[1] in ("sh", "py", "pl", "rb", "txt", "conf", "gz",
                                                                             "xz", "json", "pem", "zip"):
        return None
    if node[A_MODE] & 0o111:
        if p.startswith("/usr/local/aws-cli/") and base in ("aws", "aws_completer"):
            return "pyi"
        return "exe"
    return None


def needed_for(path: str, kind: str) -> list:
    base = posixpath.basename(path)
    if kind == "lib":
        return LIB_NEEDED.get(_soname(base), LIB_NEEDED.get(base, ["libc.so.6"]))
    try:
        from cowrie.commands import binstubs as BS
        if base not in PROG_NEEDED and base in BS.LDD_LIBS:
            return [x for x in BS.LDD_LIBS[base]]
    except Exception:
        pass
    return PROG_NEEDED.get(base, ["libc.so.6"])


def build_id_for(fsobj, path: str) -> bytes:
    """= fileident.Command_file.build_id for a file without a realfile: sha1('buildid:' + canonical path)."""
    return hashlib.sha1(("buildid:" + path).encode("utf-8", "replace")).digest()


_CACHE: dict = {}
_CACHE_ORDER: list = []
_CACHE_LOCK = threading.Lock()
_CACHE_MAX = 40 << 20
_MD5: dict = {}


def elf_bytes(path: str, node) -> bytes | None:
    kind = elf_kind(path, node)
    if kind is None:
        return None
    size = int(node[A_SIZE] or 0)
    if size > GEN_CAP:
        return None
    key = (_canon_usr(path), size)
    with _CACHE_LOCK:
        b = _CACHE.get(key)
        if b is not None:
            return b
    try:
        b = build_elf(path, size, kind, needed_for(path, kind), build_id_for(None, path))
    except Exception as e:  # never break a read
        _log(f"build_elf {path}: {e!r}")
        return None
    if len(b) != size:
        _log(f"build_elf {path}: {len(b)} != {size}")
        return None
    with _CACHE_LOCK:
        _CACHE[key] = b
        _CACHE_ORDER.append(key)
        while sum(len(_CACHE[k]) for k in _CACHE_ORDER if k in _CACHE) > _CACHE_MAX and len(_CACHE_ORDER) > 1:
            _CACHE.pop(_CACHE_ORDER.pop(0), None)
    return b


_SH_LINES = (
    'set -e', 'if [ -z "$1" ]; then', 'fi', 'exit 0', 'case "$1" in', '    ;;', 'esac', 'done', 'for f in "$@"; do',
    '    echo "$0: $1" >&2', '    exit 1', 'test -x "$BIN" || exit 0', '. /usr/share/debconf/confmodule 2>/dev/null || true',
    'PATH=/usr/sbin:/usr/bin:/sbin:/bin', 'export LC_ALL=C', '[ -r /etc/default/$NAME ] && . /etc/default/$NAME',
    'TMPFILE=$(mktemp) || exit 1', 'trap "rm -f $TMPFILE" EXIT', 'while read -r line; do', 'shift', 'else',
    '    if [ -n "$VERBOSE" ]; then', '        printf "%s\\n" "$line"', 'usage() {', '}', 'grep -q "^$1" "$CONF" || return 1',
    'mv -f "$TMPFILE" "$DEST"', 'chmod 644 "$DEST"', '# ' + 'This program is free software; you can redistribute it',
    '# ' + 'and/or modify it under the terms of the GNU General Public License', '#')
_PL_LINES = (
    'use strict;', 'use warnings;', 'my $self = shift;', 'return unless(defined($self->{debug}));', '}', 'else {',
    'foreach my $pid (keys %ptable) {', 'next unless(-r "/proc/$pid/maps");', 'print STDERR "$LOGPREF $msg\\n" if($debug);',
    'my %restart_services;', 'sub new {', 'my $class = shift;', 'return bless {}, $class;', '    }', '1;',
    'use NeedRestart::Utils;', 'use Getopt::Std;', 'if(scalar @ARGV) {', 'exit(0);', '# ' + 'nagios plugin mode',
    'my ($pid, $exe) = @_;', 'local $/ = undef;', 'open(HMAPS, \'<\', "/proc/$pid/maps") || next;')


def script_bytes(path: str, size: int) -> bytes:
    """A shell/perl script of exactly size bytes for a size-only executable that is not an ELF."""
    base = posixpath.basename(path)
    perl = base in ("needrestart",)
    r = random.Random(f"r15-script:{path}:{size}")
    head = ("#!/usr/bin/perl\n\n# needrestart - Restart daemons after library updates.\n#\n# Authors:\n#   Thomas Liske\n\n"
            if perl else f"#!/bin/sh\n#\n# {base}\n#\n")
    pool = _PL_LINES if perl else _SH_LINES
    out = head
    depth = 0
    while len(out) < size:
        ln = r.choice(pool)
        out += "    " * (depth % 3) + ln + "\n"
        depth += 1 if ln.endswith(("{", "do", "then", "in")) else (-1 if ln in ("}", "fi", "done", "esac") else 0)
        if r.random() < 0.12:
            out += "\n"
    b = out.encode()[:size]
    return b[:-1] + b"\n" if size > 1 else b


def _phantom(node) -> bool:
    return (node is not None and node[A_TYPE] == F.T_FILE and int(node[A_SIZE] or 0) > 0
            and not (len(node) > A_REALFILE and node[A_REALFILE])
            and not (isinstance(node[A_CONTENTS], bytes) and node[A_CONTENTS]))


def _canon(fsobj, target: str) -> str:
    try:
        from cowrie.commands import fileident
        return fileident.canon(fsobj, target, True)
    except Exception:
        return target


def _pristine(path: str):
    """(canonical path, node) in the shared image tree (what dpkg unpacked), following symlinks."""
    from cowrie.core import honeyfs
    tree = honeyfs.get_tree()
    parts = [x for x in path.split("/") if x]
    cur, n, hops, i = [], tree, 0, 0
    while i < len(parts):
        part = parts[i]
        if part == "..":
            cur = cur[:-1]
            n = tree
            for q in cur:
                n = _child(n, q)
            i += 1
            continue
        if part == "." or n is None or n[A_TYPE] != F.T_DIR:
            if part != ".":
                return None, None
            i += 1
            continue
        c = _child(n, part)
        if c is None:
            return None, None
        if c[A_TYPE] == F.T_LINK:
            hops += 1
            if hops > 12:
                return None, None
            tgt = c[A_TARGET] or ""
            rest = parts[i + 1:]
            if tgt.startswith("/"):
                parts, cur, n, i = [x for x in tgt.split("/") if x] + rest, [], tree, 0
            else:
                parts = cur + [x for x in tgt.split("/") if x] + rest
                i, n2 = len(cur), tree
                for q in cur:
                    n2 = _child(n2, q)
                n = n2
            continue
        cur.append(part)
        n = c
        i += 1
    return "/" + "/".join(cur), n


_MD5_BUDGET = {"t": 0.0}


def _image_md5(path: str):
    """md5 of what the untouched image serves at path (None = cannot tell cheaply)."""
    cp, n = _pristine(path)
    if n is None or n[A_TYPE] != F.T_FILE:
        return None
    key = (cp, int(n[A_SIZE] or 0))
    h = _MD5.get(key)
    if h is not None:
        return h
    data = None
    rf = n[A_REALFILE] if len(n) > A_REALFILE else None
    if isinstance(n[A_CONTENTS], bytes) and n[A_CONTENTS]:
        data = n[A_CONTENTS]
    elif rf:
        try:
            if os.path.getsize(rf) <= GEN_CAP:
                with open(rf, "rb") as f:
                    data = f.read()
        except OSError:
            data = None
    elif _phantom(n) and int(n[A_SIZE]) <= GEN_CAP:
        data = elf_bytes(cp, n)
        if data is None:
            try:
                from cowrie.commands import fsview
                data = fsview.generate(cp, int(n[A_SIZE]), float(n[A_CTIME] or 0))
            except Exception:
                data = None
    elif int(n[A_SIZE] or 0) == 0:
        data = b""
    if data is None:
        return None
    h = hashlib.md5(data).hexdigest()
    if len(_MD5) > 60000:
        _MD5.clear()
    _MD5[key] = h
    return h


def _md5sums_fix(fsobj, target: str, data: bytes) -> bytes:
    """Lines that carried a placeholder ('pkgfile:' hash, no .deb behind them) or listed a size-only file get the md5
    of what the image itself serves there, so `md5sum -c`, the .md5sums and dpkg -V agree. Later edits by a session
    still show up in dpkg -V (the md5 is taken from the shared image, not the session's copy)."""
    pkg = posixpath.basename(target)[:-len(".md5sums")]
    names = {pkg, pkg.split(":")[0], pkg.split(":")[0] + ":amd64"}
    out, changed, t0 = [], False, time.monotonic()
    for ln in data.decode("utf-8", "replace").split("\n"):
        m, sep, rel = ln.partition("  ")
        if len(m) == 32 and sep and rel and time.monotonic() - t0 < 6.0:
            p = "/" + rel
            placeholder = any(m == hashlib.md5(("pkgfile:" + nm + p).encode()).hexdigest() for nm in names)
            fix = placeholder
            if not fix:
                _cp, pn = _pristine(p)
                fix = _phantom(pn)
            if fix:
                h = _image_md5(p)
                if h and h != m:
                    ln = f"{h}  {rel}"
                    changed = True
        out.append(ln)
    return "\n".join(out).encode() if changed else data


def _install_dpkg():
    """dpkg -V: a file the session never wrote to still serves the image's bytes = intact (no need to build it)."""
    try:
        from cowrie.commands import sysextra as SX
    except Exception:
        return
    if getattr(SX, "_r15_dpkg", False) or not hasattr(SX, "_dpkg_md5"):
        return
    SX._r15_dpkg = True
    o = SX._dpkg_md5

    def _dpkg_md5(self, path):
        try:
            n = self.node(path, follow=True)
            if _phantom(n):
                cp, pn = _pristine(path)
                if pn is not None and int(pn[A_SIZE] or 0) == int(n[A_SIZE] or 0) and _phantom(pn):
                    return ""
        except Exception:
            pass
        return o(self, path)

    SX._dpkg_md5 = _dpkg_md5


def _install_reads():
    H = F.HoneyPotFilesystem
    if getattr(H, "_r15_bin", False):
        return
    o_fc = H.file_contents

    def file_contents(self, target):
        try:
            if isinstance(target, str) and target.startswith("/") and not target.startswith(("/proc/", "/sys/", "/dev/")):
                cp = _canon(self, target)
                n = self.getfile(cp, follow_symlinks=True)
                if _phantom(n):
                    b = elf_bytes(cp, n)
                    if b is not None:
                        return b
                    if n[A_MODE] & 0o111 and 336 < int(n[A_SIZE]) <= GEN_CAP:
                        d = o_fc(self, target)
                        if d[:4] == b"\x7fELF" and len(d) != int(n[A_SIZE]):  # cowrie's arch stub
                            return script_bytes(cp, int(n[A_SIZE]))
                        return d
                elif cp.startswith("/var/lib/dpkg/info/") and cp.endswith(".md5sums"):
                    return _md5sums_fix(self, cp, o_fc(self, target))
        except Exception:
            pass
        return o_fc(self, target)

    H.file_contents = file_contents
    H._r15_bin = True


# =========================================================================================== ldd from the ELF
_RAW_NEEDED: dict = {}


def _parse_needed(b: bytes):
    """(DT_NEEDED list, mapped span) of an x86-64 ELF's bytes, or None."""
    try:
        if b[:4] != b"\x7fELF" or b[4] != 2:
            return None
        phoff, = struct.unpack_from("<Q", b, 32)
        phentsize, phnum = struct.unpack_from("<HH", b, 54)
        loads, dyn = [], None
        span = 0
        for i in range(min(phnum, 64)):
            p_type, _fl, off, vaddr, _pa, filesz, memsz = struct.unpack_from("<IIQQQQQ", b, phoff + i * phentsize)
            if p_type == 1:
                loads.append((vaddr, off, filesz))
                span = max(span, vaddr + memsz)
            elif p_type == 2:
                dyn = (off, filesz)
        if dyn is None:
            return [], span
        strtab, needed = None, []
        for j in range(0, dyn[1], 16):
            tag, val = struct.unpack_from("<qQ", b, dyn[0] + j)
            if tag == 0:
                break
            if tag == 5:
                strtab = val
            elif tag == 1:
                needed.append(val)
        if strtab is None:
            return [], span
        stro = next((off + strtab - va for va, off, fsz in loads if va <= strtab < va + fsz), strtab)
        out = []
        for v in needed:
            e = b.index(b"\0", stro + v)
            out.append(b[stro + v:e].decode("ascii", "replace"))
        return out, span
    except Exception:
        return None


def _read_head(real: str, limit: int = 4 << 20) -> bytes:
    try:
        with open(real, "rb") as f:
            return f.read(limit)
    except Exception:
        return b""


def _lib_node(fsobj, name: str):
    d = LIB_DIRS.get(name, LIBDIR)
    p = f"{d}/{name}"
    try:
        cp = _canon(fsobj, p)
        n = fsobj.getfile(cp, follow_symlinks=True)
        if n is not None and n[A_TYPE] == F.T_FILE:
            return ("/lib/x86_64-linux-gnu/" + name if d == LIBDIR else p), cp, n
    except Exception:
        pass
    return None, None, None


def _info(fsobj, cp: str, n):
    """(needed, span) of the file at canonical path cp."""
    key = (cp, int(n[A_SIZE] or 0))
    if key in _RAW_NEEDED:
        return _RAW_NEEDED[key]
    res = None
    rf = n[A_REALFILE] if len(n) > A_REALFILE else None
    if rf:
        res = _parse_needed(_read_head(rf))
    elif isinstance(n[A_CONTENTS], bytes) and n[A_CONTENTS]:
        res = _parse_needed(bytes(n[A_CONTENTS][:4 << 20]))
    if res is None:
        k = elf_kind(cp, n) or "exe"
        res = (needed_for(cp, k), -(-int(n[A_SIZE] or 0) // 0x1000) * 0x1000 + 0x5000)
    nd = [x for x in res[0] if not x.startswith("ld-linux")]
    res = (nd, res[1])
    if len(_RAW_NEEDED) > 4000:
        _RAW_NEEDED.clear()
    _RAW_NEEDED[key] = res
    return res


_LDD_CTX: dict = {"fs": None, "path": None}


def ldd_closure(fsobj, path: str):
    """[(name, shown path or None, span)] in ld.so load order (breadth-first)."""
    cp = _canon(fsobj, path)
    n = fsobj.getfile(cp, follow_symlinks=True)
    direct = _info(fsobj, cp, n)[0] if n is not None else ["libc.so.6"]
    out, seen, queue = [], set(), list(direct)
    while queue:
        lib = queue.pop(0)
        if lib in seen:
            continue
        seen.add(lib)
        shown, lcp, ln = _lib_node(fsobj, lib)
        if ln is None:
            out.append((lib, None, 0))
            continue
        nd, span = _info(fsobj, lcp, ln)
        out.append((lib, shown, max(span, 0x4000)))
        queue.extend(x for x in nd if x not in seen)
    return out


def _install_ldd():
    try:
        from cowrie.commands import r8cmds as R8
    except Exception:
        return
    if getattr(R8, "_r15_ldd", False):
        return
    R8._r15_ldd = True
    o_kind = R8._elf_kind
    o_lines = R8.ldd_lines

    def _elf_kind(cmd, path):
        k = o_kind(cmd, path)
        try:
            _LDD_CTX["fs"] = cmd.protocol.fs
            _LDD_CTX["path"] = cmd.real(path, "e") or path
        except Exception:
            _LDD_CTX["fs"] = None
        return k

    def ldd_lines(prog_base):
        fsobj, path = _LDD_CTX.get("fs"), _LDD_CTX.get("path")
        _LDD_CTX["fs"] = None
        if fsobj is None or not path or posixpath.basename(path) != prog_base:
            return o_lines(prog_base)
        try:
            libs = ldd_closure(fsobj, path)
        except Exception as e:
            _log(f"ldd {path}: {e!r}")
            return o_lines(prog_base)
        rr = random.SystemRandom()
        ld = (0x7f << 40) | (rr.randrange(0x0100000, 0xfffffff) << 12)
        vdso = (0x7ffc << 32) + (rr.randrange(0, 0x3fffe0) << 12)
        cur = ld - 0x2000 - rr.choice((0x0, 0x2000, 0x4000))
        out = [f"\tlinux-vdso.so.1 (0x{vdso:016x})"]
        for lib, shown, span in libs:
            if shown is None:
                out.append(f"\t{lib} => not found")
                continue
            cur -= -(-span // 0x1000) * 0x1000
            out.append(f"\t{lib} => {shown} (0x{cur:016x})")
        out.append(f"\t/lib64/ld-linux-x86-64.so.2 (0x{ld:016x})")
        return out

    R8._elf_kind = _elf_kind
    R8.ldd_lines = ldd_lines


def _install_buildid():
    """file: BuildID from the bytes' own GNU note for any ELF (copies, generated binaries), not from the path."""
    try:
        from cowrie.commands import fileident as FI
    except Exception:
        return
    C = getattr(FI, "Command_file", None)
    if C is None or getattr(C, "_r15_bid", False):
        return
    C._r15_bid = True
    o = C.build_id

    def build_id(self, path):
        try:
            real = FI.canon(self.fs, path, True)
            data = self.fs.file_contents(real) or b""
            if data[:4] == b"\x7fELF":
                m = FI._GNU_NOTE.search(data[:65536])
                if m:
                    return m.group(1).hex()
        except Exception:
            pass
        return o(self, path)

    C.build_id = build_id


# =========================================================================================== tree additions
def _child(d, name):
    for c in d[A_CONTENTS] or []:
        if c[A_NAME] == name:
            return c
    return None


def _walk(tree, path):
    n = tree
    for part in [x for x in path.split("/") if x]:
        if n is None or n[A_TYPE] != F.T_DIR:
            return None
        c = _child(n, part)
        if c is not None and c[A_TYPE] == F.T_LINK and part in ("lib", "bin", "sbin", "lib64") and n is tree:
            c = _child(tree, "usr") and _child(_child(tree, "usr"), part)
        n = c
    return n


def _add_tree():
    from cowrie.core import honeyfs
    tree = honeyfs.get_tree()
    libdir = _walk(tree, LIBDIR)
    if libdir is not None:
        ref = _child(libdir, "libbsd.so.0.11.7") or _child(libdir, "libc.so.6")
        t = float(ref[A_CTIME]) if ref is not None and ref[A_CTIME] else 1742026377.0
        for so, fn, sz in MISSING_LIBS:
            if _child(libdir, so) is not None or _child(libdir, fn) is not None:
                continue
            libdir[A_CONTENTS].append([fn, F.T_FILE, 0, 0, sz, _stat.S_IFREG | 0o644, t, None, None, None])
            if so != fn:
                libdir[A_CONTENTS].append([so, F.T_LINK, 0, 0, len(fn), _stat.S_IFLNK | 0o777, t, [], fn, None])
    # aws-cli v2: bin/aws_completer -> ../dist/aws_completer (the /usr/local/bin link pointed at nothing)
    ver = _walk(tree, "/usr/local/aws-cli/v2/2.15.30")
    if ver is not None:
        dist, bindir = _child(ver, "dist"), _child(ver, "bin")
        aws = _child(dist, "aws") if dist is not None else None
        if dist is not None and aws is not None and _child(dist, "aws_completer") is None:
            dist[A_CONTENTS].append(["aws_completer", F.T_FILE, 0, 0, int(aws[A_SIZE]) - 39608, aws[A_MODE], aws[A_CTIME],
                                     None, None, None])
        if bindir is not None and _child(bindir, "aws_completer") is None:
            lk = _child(bindir, "aws")
            t = lk[A_CTIME] if lk is not None else ver[A_CTIME]
            bindir[A_CONTENTS].append(["aws_completer", F.T_LINK, 0, 0, 21, _stat.S_IFLNK | 0o777, t, [],
                                       "../dist/aws_completer", None])


# =========================================================================================== exec inherits the process
def _install_exec():
    if getattr(HoneyPotCommand, "_r15_exec", False):
        return
    HoneyPotCommand._r15_exec = True
    o_exec = HoneyPotCommand.exec_command

    def exec_command(self, pp, cmdclass, *args):
        try:
            sh = getattr(self, "shell", None)
            user, env, cwd = dict(self.user), self.environ, self.cwd
            differs = sh is not None and (user.get("uid") != sh.user.get("uid") or env is not sh.environ
                                         or cwd != sh.cwd)
            if differs and isinstance(cmdclass, type) and not getattr(cmdclass, "_r15_inherit", False):
                exported = set(getattr(self, "exported", set()) or set())
                base_cls = cmdclass

                class _Inherit(base_cls):  # type: ignore[misc, valid-type]
                    _r15_inherit = True

                    def __init__(s, protocol, *a, **k):
                        super().__init__(protocol, *a, **k)
                        shell = getattr(s, "shell", None)
                        if shell is not None and s.environ is shell.environ:  # not given its own env (env X=1 cmd)
                            s.environ = dict(env)
                            s.exported = set(exported) if exported else set(env)
                        if shell is not None and s.user.get("uid") == shell.user.get("uid") \
                                and user.get("uid") != shell.user.get("uid"):
                            s.user = dict(user)
                            if int(user.get("uid", 0) or 0) == 0:
                                s.fs = protocol.fs
                            else:
                                try:
                                    from cowrie.shell.fs import ActorFS
                                    s.fs = ActorFS(protocol.fs, s.user)
                                except Exception:
                                    pass
                        if shell is not None and s.cwd == shell.cwd:
                            s.cwd = cwd

                _Inherit.__name__ = getattr(base_cls, "__name__", "Command")
                _Inherit.__qualname__ = getattr(base_cls, "__qualname__", _Inherit.__name__)
                _Inherit.__module__ = getattr(base_cls, "__module__", __name__)
                cmdclass = _Inherit
        except Exception:
            pass
        return o_exec(self, pp, cmdclass, *args)

    HoneyPotCommand.exec_command = exec_command


# =========================================================================================== aws
def _install_aws():
    from cowrie.commands import binstubs as BS

    class Command_aws(BS.Command_aws):
        """aws-cli 2.15.30. The backup-s3 key is valid (sts works) but every S3 call is AccessDenied, as the offsite
        log has said since 11-04."""
        PYV = "3.11.8"

        def _env(self, k):
            v = (self.environ or {}).get(k)
            return v if v not in (None, "") else None

        def _ini(self, path):
            try:
                txt = self.fs.file_contents(path).decode("utf-8", "replace")
            except Exception:
                return {}
            out, cur = {}, None
            for ln in txt.splitlines():
                m = re.match(r"\s*\[\s*(?:profile\s+)?([^\]]+?)\s*\]", ln)
                if m:
                    cur = m.group(1)
                    out.setdefault(cur, {})
                    continue
                m = re.match(r"\s*([\w-]+)\s*=\s*(\S*)", ln)
                if m and cur is not None:
                    out[cur][m.group(1)] = m.group(2)
            return out

        def run(self):
            a = list(self.args)
            if self.cmd_name == "aws_completer":
                return
            kver = CowrieConfig.get("shell", "kernel_version", fallback=BS.KVER)
            if "--version" in a:
                self.write(f"aws-cli/2.15.30 Python/{self.PYV} Linux/{kver} exe/x86_64.debian.12 prompt/off\n")
                return
            opts, cmds, i = {}, [], 0
            valued = ("--profile", "--region", "--output", "--endpoint-url", "--query", "--color", "--cli-read-timeout",
                      "--cli-connect-timeout", "--ca-bundle", "--bucket", "--key", "--cli-input-json", "--expires-in")
            while i < len(a):
                x = a[i]
                if x.startswith("--") and "=" in x:
                    k, v = x.split("=", 1)
                    opts[k] = v
                elif x in valued and i + 1 < len(a):
                    opts[x] = a[i + 1]
                    i += 1
                elif x.startswith("-"):
                    opts[x] = True
                else:
                    cmds.append(x)
                i += 1
            if not cmds:
                self.errorWrite(self.USAGE + "aws: error: the following arguments are required: command\n")
                self.exit_code = 252
                return
            if cmds[0] == "help" or "help" in cmds[1:3]:
                self.errorWrite("Could not find executable named \"groff\"\n")
                self.exit_code = 255
                return
            if cmds[0] == "configure" and (len(cmds) == 1 or cmds[1] not in ("list", "get", "set", "list-profiles")):
                self.errorWrite("\nEOF when reading a line\n" if len(cmds) == 1 else
                                self.USAGE + "aws: error: argument operation: Invalid choice\n")
                self.exit_code = 1 if len(cmds) == 1 else 252
                return
            home = self._env("HOME") or self.user.get("home") or ("/root" if self.is_root else f"/home/{self.login_name()}")
            cfg_path = self._env("AWS_CONFIG_FILE") or f"{home}/.aws/config"
            cred_path = self._env("AWS_SHARED_CREDENTIALS_FILE") or f"{home}/.aws/credentials"
            cfg, cred = self._ini(cfg_path), self._ini(cred_path)
            profiles = list(dict.fromkeys(list(cred) + list(cfg)))
            prof, src = "default", None
            if opts.get("--profile") not in (None, True):
                prof, src = opts["--profile"], "manual"
            elif self._env("AWS_PROFILE"):
                prof, src = self._env("AWS_PROFILE"), "env"
            elif self._env("AWS_DEFAULT_PROFILE"):
                prof, src = self._env("AWS_DEFAULT_PROFILE"), "env"
            if src and prof not in profiles:
                self.errorWrite(f"\nThe config profile ({prof}) could not be found\n")
                self.exit_code = 255
                return
            pc, pk = cfg.get(prof, {}), cred.get(prof, {})
            env_key = self._env("AWS_ACCESS_KEY_ID") and self._env("AWS_SECRET_ACCESS_KEY")
            key = self._env("AWS_ACCESS_KEY_ID") if env_key else pk.get("aws_access_key_id")
            secret = self._env("AWS_SECRET_ACCESS_KEY") if env_key else pk.get("aws_secret_access_key")
            region = opts.get("--region") if opts.get("--region") not in (None, True) else (
                self._env("AWS_REGION") or self._env("AWS_DEFAULT_REGION") or pc.get("region"))
            output = opts.get("--output") if opts.get("--output") not in (None, True) else (
                self._env("AWS_DEFAULT_OUTPUT") or pc.get("output") or "json")
            if cmds[0] == "configure":
                sub = cmds[1]
                if sub == "list-profiles":
                    self.write("".join(x + "\n" for x in profiles))
                elif sub == "list":
                    row = lambda n, v, t, l: f"{n:>10} {v:>24} {t:>16}    {l}\n"  # noqa: E731
                    ns = ("<not set>", "None", "None")
                    out = row("Name", "Value", "Type", "Location") + row("----", "-----", "----", "--------")
                    out += row("profile", *((prof, "manual", "--profile") if src == "manual" else
                                            (prof, "env", "['AWS_PROFILE', 'AWS_DEFAULT_PROFILE']") if src == "env" else ns))
                    if key:
                        t = ("env", "") if env_key else ("shared-credentials-file", "")
                        out += row("access_key", "****************" + key[-4:], *t)
                        out += row("secret_key", "****************" + (secret or "????")[-4:], *t)
                    else:
                        out += row("access_key", *ns) + row("secret_key", *ns)
                    out += row("region", *((region, "config-file", cfg_path.replace(home, "~", 1)) if region else ns))
                    self.write(out)
                elif sub == "get" and len(cmds) > 2:
                    v = {"region": region, "output": pc.get("output")}.get(cmds[2]) or pc.get(cmds[2])
                    if v:
                        self.write(v + "\n")
                    else:
                        self.exit_code = 1
                elif sub == "set":
                    self.errorWrite(f"[Errno 13] Permission denied: '{cfg_path}'\n" if not self.can_write(cfg_path)
                                    and self.fs.exists(cfg_path) else "")
                return
            need = {"cp": 4, "mv": 4, "sync": 4, "rm": 3, "mb": 3, "rb": 3, "presign": 3, "website": 3}
            if cmds[0] == "s3" and len(cmds) > 1 and cmds[1] not in ("ls", "website") and cmds[1] not in need:
                self.errorWrite(self.USAGE + "aws: error: argument subcommand: Invalid choice, valid choices are:\n\n"
                                "ls                                       | website                                 \n"
                                "cp                                       | mv                                      \n"
                                "rm                                       | sync                                    \n"
                                "mb                                       | rb                                      \n"
                                "presign                                 \n\n")
                self.exit_code = 252
                return
            if cmds[0] == "s3" and len(cmds) > 1 and len(cmds) < need.get(cmds[1], 0):
                self.errorWrite(self.USAGE + "aws: error: the following arguments are required: paths\n")
                self.exit_code = 252
                return
            if not key:
                self.errorWrite("\nUnable to locate credentials. You can configure credentials by running \"aws configure\".\n")
                self.exit_code = 253
                return
            if not region:
                self.errorWrite("\nYou must specify a region. You can also configure your region by running \"aws configure\".\n")
                self.exit_code = 253
                return
            svc, op = cmds[0], (cmds[1] if len(cmds) > 1 else "")
            h = hashlib.sha256(("r15-acct:" + key).encode()).hexdigest()
            acct = str(100000000000 + int(h[:12], 16) % 900000000000)
            uid = "AIDA" + "".join("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[int(h[12 + i:14 + i], 16) % 32] for i in range(0, 34, 2))[:17]
            arn = f"arn:aws:iam::{acct}:user/bkp-node-04"
            camel = "".join(w.capitalize() for w in op.split("-")) if op else ""
            self._out, self._err, self._code = "", "", 0
            if svc == "sts" and op == "get-caller-identity":
                if output == "text":
                    self._out = f"{acct}\t{arn}\t{uid}\n"
                elif output in ("yaml", "yaml-stream"):
                    self._out = f"Account: '{acct}'\nArn: {arn}\nUserId: {uid}\n"
                elif output == "table":
                    w = len(arn) + 2
                    self._out = (f"-{'-' * (w + 22)}\n|{'GetCallerIdentity':^{w + 22}}|\n+{'-' * (w + 22)}+\n"
                                 f"|  Account|  {acct:<{w + 11}}|\n|  Arn    |  {arn:<{w + 11}}|\n|  UserId |  {uid:<{w + 11}}|\n"
                                 f"+{'-' * (w + 22)}+\n")
                else:
                    self._out = _json.dumps({"UserId": uid, "Account": acct, "Arn": arn}, indent=4) + "\n"
            elif svc == "s3":
                tgt = next((x for x in cmds[2:] + cmds[1:2] if x.startswith("s3://")), "")
                if op == "ls":
                    o2 = "ListObjectsV2" if tgt else "ListBuckets"
                    self._err, self._code = f"\nAn error occurred (AccessDenied) when calling the {o2} operation: Access Denied\n", 254
                elif op in ("sync", "rm") or op in ("cp", "mv") and "--recursive" in opts:
                    self._err, self._code = ("fatal error: An error occurred (AccessDenied) when calling the ListObjectsV2 "
                                             "operation: Access Denied\n"), 1
                elif op in ("cp", "mv") and len(cmds) >= 4:
                    src_, dst_ = cmds[2], cmds[3]
                    if src_.startswith("s3://"):
                        self._err, self._code = ("fatal error: An error occurred (403) when calling the HeadObject operation: "
                                                 "Forbidden\n"), 1
                    else:
                        self._err, self._code = (f"upload failed: {src_} to {dst_} An error occurred (AccessDenied) when "
                                                 "calling the PutObject operation: Access Denied\n"), 1
                elif op in ("mb", "rb"):
                    o2 = "CreateBucket" if op == "mb" else "DeleteBucket"
                    self._err, self._code = (f"{'make' if op == 'mb' else 'remove'}_bucket failed: {tgt} An error occurred "
                                             f"(AccessDenied) when calling the {o2} operation: Access Denied\n"), 1
                elif op == "presign" and tgt:
                    self._out = self._presign(tgt, key, secret, region, opts.get("--expires-in")) + "\n"
                elif op == "website" and tgt:
                    self._err, self._code = ("\nAn error occurred (AccessDenied) when calling the PutBucketWebsite "
                                             "operation: Access Denied\n"), 254
                elif op in ("cp", "mv", "sync", "rm", "mb", "rb", "presign", "website"):
                    self.errorWrite(self.USAGE + "aws: error: the following arguments are required: paths\n")
                    self.exit_code = 252
                    return
                else:
                    self.errorWrite(self.USAGE + f"aws: error: argument subcommand: Invalid choice, valid choices are:\n\n"
                                    "ls                                       | website                                 \n"
                                    "cp                                       | mv                                      \n"
                                    "rm                                       | sync                                    \n"
                                    "mb                                       | rb                                      \n"
                                    "presign                                 \n\n")
                    self.exit_code = 252
                    return
            elif svc == "s3api" and camel:
                self._err, self._code = f"\nAn error occurred (AccessDenied) when calling the {camel} operation: Access Denied\n", 254
            elif camel:
                if svc == "ec2":
                    self._err = (f"\nAn error occurred (UnauthorizedOperation) when calling the {camel} operation: You are "
                                 f"not authorized to perform this operation. User: {arn} is not authorized to perform: "
                                 f"ec2:{camel} because no identity-based policy allows the ec2:{camel} action\n")
                else:
                    pre = {"sts": "sts", "s3control": "s3"}.get(svc, svc)
                    res = f" on resource: user bkp-node-04" if svc == "iam" else ""
                    self._err = (f"\nAn error occurred (AccessDenied) when calling the {camel} operation: User: {arn} is "
                                 f"not authorized to perform: {pre}:{camel}{res} because no identity-based policy allows "
                                 f"the {pre}:{camel} action\n")
                self._code = 254
            else:
                self.errorWrite(self.USAGE + "aws: error: the following arguments are required: operation\n")
                self.exit_code = 252
                return
            self.callLater(random.uniform(0.45, 1.3), self._done)
            return True

        @staticmethod
        def _presign(url, key, secret, region, expires):
            """SigV4 query-string presign, offline like the real CLI: https://<bucket>.s3.<region>.amazonaws.com/<key>."""
            import hmac
            from urllib.parse import quote
            bucket, _, obj = url[5:].partition("/")
            try:
                exp = max(1, min(604800, int(expires))) if expires not in (None, True) else 3600
            except ValueError:
                exp = 3600
            now = time.gmtime()
            amz, day = time.strftime("%Y%m%dT%H%M%SZ", now), time.strftime("%Y%m%d", now)
            host = f"{bucket}.s3.{region}.amazonaws.com"
            scope = f"{day}/{region}/s3/aws4_request"
            q = {"X-Amz-Algorithm": "AWS4-HMAC-SHA256", "X-Amz-Credential": f"{key}/{scope}", "X-Amz-Date": amz,
                 "X-Amz-Expires": str(exp), "X-Amz-SignedHeaders": "host"}
            cq = "&".join(f"{quote(k, safe='-_.~')}={quote(v, safe='-_.~')}" for k, v in sorted(q.items()))
            path = "/" + quote(obj, safe="/-_.~")
            creq = f"GET\n{path}\n{cq}\nhost:{host}\n\nhost\nUNSIGNED-PAYLOAD"
            sts = f"AWS4-HMAC-SHA256\n{amz}\n{scope}\n{hashlib.sha256(creq.encode()).hexdigest()}"
            k = ("AWS4" + (secret or "")).encode()
            for part in (day, region, "s3", "aws4_request"):
                k = hmac.new(k, part.encode(), hashlib.sha256).digest()
            sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
            return f"https://{host}{path}?{cq}&X-Amz-Signature={sig}"

        def _done(self):
            if self._out:
                self.write(self._out)
            if self._err:
                self.errorWrite(self._err)
            self.exit(self._code)

    Completer = type("Command_aws_completer", (Command_aws,), {"cmd_name": "aws_completer"})
    for p in ("/usr/local/bin/aws", "aws", "/usr/local/aws-cli/v2/current/bin/aws", "/usr/local/aws-cli/v2/2.15.30/bin/aws",
              "/usr/local/aws-cli/v2/current/dist/aws", "/usr/local/aws-cli/v2/2.15.30/dist/aws"):
        commands[p] = Command_aws
    for p in ("/usr/local/bin/aws_completer", "aws_completer", "/usr/local/aws-cli/v2/current/bin/aws_completer",
              "/usr/local/aws-cli/v2/2.15.30/bin/aws_completer", "/usr/local/aws-cli/v2/2.15.30/dist/aws_completer"):
        commands[p] = Completer
    for d in (BS.commands,):
        for p in list(commands):
            d[p] = commands[p]


for _f in (_install_reads, _install_dpkg, _install_buildid, _install_ldd, _add_tree, _install_exec, _install_aws):
    try:
        _f()
    except Exception:  # pragma: no cover
        import traceback
        _log(f"{_f.__name__} failed: {traceback.format_exc()}")
