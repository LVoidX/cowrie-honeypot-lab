"""lab realism patch r16 (hunt-1211-b items 3, 8, 10, 11): file contents, tmpfs totals, ip -j, openssl.

1. Kernel package = the real Debian 12 linux-image file list (r16_filecontent.json.gz, from the 6.1.176-1 .deb):
   ~4000 size-only .ko nodes per installed kernel under /usr/lib/modules/<abi>/kernel, the real modules.{dep,alias,
   order,builtin,builtin.modinfo,devname,softdep}, /boot/config-<abi> (real config, version line adjusted), the real
   83-byte System.map stub, dpkg -L = the real .list. A .ko reads as an ELF64 relocatable (.modinfo with the
   modules.dep depends + modules.alias aliases + vermagic, GNU build-id) of exactly st_size bytes; vmlinuz is a bzImage
   (real setup header, version string = uname -v); initrd starts with the early-microcode newc cpio. `file` says
   relocatable / bzImage / ASCII cpio / GNU message catalog, and "regular file, no read permission" when unreadable.
2. Phantom text files no longer read as 27-word salad (fsview._text): real copyright files of the packages r12 adds,
   real PyYAML/six/jsonpatch/... sources (node sizes follow), and type-appropriate generated text for the rest
   (python, Debian changelog, man page troff, md5sums from the .list, DEP-5 copyright, PGP armour, Release files,
   docs prose). .mo files are GNU gettext catalogs.
3. ls -l "total": tmpfs/devtmpfs/devpts/sysfs/cgroup2 directories, device nodes, sockets and fifos use 0 blocks.
4. ip -j / -json (+ -p / -pretty): iproute2 6.1 json_writer output for address, link, route, neighbour, rule.
5. openssl: x509 (-subject/-issuer/-dates/-serial/-fingerprint/-hash/-email/-noout/-nameopt RFC2253, PEM out),
   enc (AES-128/192/256-CBC in pure Python, -pbkdf2/-iter/-md, -k/-pass, -a, -d with "bad decrypt"), speed (timed,
   1/8-OCPU numbers), genrsa (stdlib Miller-Rabin key), list -digest-algorithms/-cipher-commands.
Installed as src/cowrie/commands/r16_filecontent.py (+ r16_filecontent.json.gz), in command_modules after r15_binfiles."""
from __future__ import annotations

import base64 as _b64
import gzip as _gzip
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

from cowrie.shell import fs as F

commands: dict = {}

A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET, A_REALFILE = range(10)
REF_ABI = "6.1.0-50-amd64"
REF_UP = "6.1.176"
REF_DEB = "6.1.176-1 (2026-07-02)"
KERNELS = {"6.1.0-46-amd64": ("6.1.172-1", "2026-10-08"), "6.1.0-32-amd64": ("6.1.129-1", "2025-02-27")}


def _log(msg):
    try:
        from twisted.python import log as _tlog
        _tlog.msg(f"r16_filecontent: {msg}")
    except Exception:
        pass


_D: dict = {}


def _data() -> dict:
    if not _D:
        p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "r16_filecontent.json.gz")
        with _gzip.open(p, "rt", encoding="utf-8") as f:
            _D.update(_json.load(f))
    return _D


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
        n = _child(n, part)
    return n


def _canon_usr(path: str) -> str:
    for p in ("/bin/", "/sbin/", "/lib/", "/lib64/"):
        if path.startswith(p):
            return "/usr" + path
    return path


def _phantom(node) -> bool:
    return (node is not None and node[A_TYPE] == F.T_FILE and int(node[A_SIZE] or 0) > 0
            and not (len(node) > A_REALFILE and node[A_REALFILE])
            and not (isinstance(node[A_CONTENTS], bytes) and node[A_CONTENTS]))


# =========================================================================================== 1. kernel tree
_REAL: dict = {}      # canonical path -> callable returning bytes (exact real content; node sizes follow)
_KO: dict = {}        # abi -> {"dep": {mod: [deps]}, "alias": {mod: [aliases]}, "softdep": {...}}


def _kver(abi: str):
    deb, date = KERNELS.get(abi, (None, None))
    if deb is None:
        m = re.match(r"(\d+\.\d+)\.0-(\d+)-amd64$", abi)
        deb, date = (f"{m.group(1)}.{100 + int(m.group(2)) * 2}-1" if m else "6.1.0-1"), "2026-01-01"
    return deb, deb.split("-")[0], date


def uname_v(abi: str) -> str:
    deb, _up, date = _kver(abi)
    return f"{abi} (debian-kernel@lists.debian.org) #1 SMP PREEMPT_DYNAMIC Debian {deb} ({date})"


def _config(abi):
    _deb, up, _d = _kver(abi)
    return _data()["config"].replace(f"# Linux/x86 {REF_UP} Kernel Configuration", f"# Linux/x86 {up} Kernel Configuration",
                                     1).encode()


def _klist(abi) -> bytes:
    out = []
    for t, mode, size, p, tgt in _data()["klist"]:
        out.append(p.replace(REF_ABI, abi))
    return ("\n".join(out) + "\n").encode()


_BIN_SIZES = {"modules.alias.bin": 1260045, "modules.builtin.alias.bin": 2437, "modules.builtin.bin": 7962,
              "modules.dep.bin": 703683, "modules.symbols.bin": 762591, "modules.symbols": 628366}


def _mk(name, typ, size, mode, t, contents=None):
    if typ == F.T_DIR:
        return [name, F.T_DIR, 0, 0, 4096, _stat.S_IFDIR | (mode & 0o7777), t, [], None, None]
    return [name, F.T_FILE, 0, 0, size, _stat.S_IFREG | (mode & 0o7777), t, contents, None, None]


def _set_real(node, path, fn):
    try:
        b = fn()
    except Exception as e:
        _log(f"real {path}: {e!r}")
        return
    node[A_SIZE] = len(b)
    if len(node) > A_REALFILE:
        node[A_REALFILE] = None
    if isinstance(node[A_CONTENTS], bytes):
        node[A_CONTENTS] = None
    _REAL[path] = fn


def _kernel_tree():
    from cowrie.core import honeyfs
    tree = honeyfs.get_tree()
    mods = _walk(tree, "/usr/lib/modules")
    if mods is None:
        return
    D = _data()
    for kd in list(mods[A_CONTENTS] or []):
        abi = kd[A_NAME]
        if kd[A_TYPE] != F.T_DIR or not re.match(r"^\d+\.\d+\.\d+-\d+-amd64$", abi):
            continue
        t = float(kd[A_CTIME] or 0)
        kn = _child(kd, "kernel")
        if kn is None:
            kn = _mk("kernel", F.T_DIR, 0, 0o755, t)
            kd[A_CONTENTS].append(kn)
        kt = float(kn[A_CTIME] or t)
        dirs = {"": kn}
        pre = f"/lib/modules/{REF_ABI}/kernel/"
        added = 0
        for typ, mode, size, p, _tgt in D["klist"]:
            if not p.startswith(pre):
                continue
            rel = p[len(pre):]
            parent, _, name = rel.rpartition("/")
            pn = dirs.get(parent)
            if pn is None:
                pn = _walk(kn, parent)
                if pn is None:
                    continue
                dirs[parent] = pn
            ex = _child(pn, name)
            if typ == "d":
                if ex is None:
                    ex = _mk(name, F.T_DIR, 0, mode, kt)
                    pn[A_CONTENTS].append(ex)
                dirs[rel] = ex
            elif ex is None:
                pn[A_CONTENTS].append(_mk(name, F.T_FILE, size, mode, kt))
                added += 1
        base = f"/usr/lib/modules/{abi}"
        mt = t
        for fn in ("modules.dep", "modules.alias", "modules.order", "modules.builtin", "modules.devname",
                   "modules.softdep", "modules.builtin.modinfo", "modules.alias.bin", "modules.builtin.alias.bin",
                   "modules.builtin.bin", "modules.dep.bin", "modules.symbols", "modules.symbols.bin"):
            n = _child(kd, fn)
            if n is None:
                ref = _child(kd, "modules.dep")
                n = _mk(fn, F.T_FILE, 0, 0o644, float(ref[A_CTIME]) if ref is not None else mt)
                kd[A_CONTENTS].append(n)
            if fn in _BIN_SIZES:
                if _phantom(n) or int(n[A_SIZE] or 0) == 0:
                    n[A_SIZE] = _BIN_SIZES[fn]
                continue
            if fn == "modules.builtin.modinfo":
                _set_real(n, f"{base}/{fn}", lambda: _b64.b64decode(_data()["modules.builtin.modinfo"]))
            else:
                _set_real(n, f"{base}/{fn}", (lambda k: lambda: _data()[k].encode())(fn))
        kd[A_CONTENTS].sort(key=lambda c: c[A_NAME])
        # /boot
        for fn, f in ((f"config-{abi}", lambda a=abi: _config(a)), (f"System.map-{abi}", lambda: _data()["sysmap"].encode())):
            n = _walk(tree, f"/boot/{fn}")
            if n is not None and n[A_TYPE] == F.T_FILE:
                _set_real(n, f"/boot/{fn}", f)
        # dpkg -L
        n = _walk(tree, f"/var/lib/dpkg/info/linux-image-{abi}.list")
        if n is not None and n[A_TYPE] == F.T_FILE:
            _set_real(n, f"/var/lib/dpkg/info/linux-image-{abi}.list", lambda a=abi: _klist(a))
        doc = _walk(tree, f"/usr/share/doc/linux-image-{abi}")
        if doc is not None:
            c = _child(doc, "copyright")
            if c is None:
                c = _mk("copyright", F.T_FILE, 0, 0o644, kt)
                doc[A_CONTENTS].append(c)
            if _phantom(c) or not int(c[A_SIZE] or 0):
                _set_real(c, f"/usr/share/doc/linux-image-{abi}/copyright",
                          lambda: _data()["copyright"]["linux-image"].encode())
            if _child(doc, "changelog.gz") is None and _child(doc, "changelog.Debian.gz") is None:
                doc[A_CONTENTS].append(_mk("changelog.gz", F.T_FILE, 1150705, 0o644, kt))
        _log(f"{abi}: {added} .ko nodes")
    n = _walk(tree, "/etc/python3/debian_config")
    if n is not None and _phantom(n):
        _set_real(n, "/etc/python3/debian_config", lambda: _data()["debian_config"].encode())


def _ko_index(abi):
    ix = _KO.get("idx")
    if ix is None:
        D = _data()
        dep, alias, soft = {}, {}, {}
        for ln in D["modules.dep"].splitlines():
            k, _, v = ln.partition(":")
            dep[posixpath.basename(k)[:-3]] = [posixpath.basename(x)[:-3].replace("-", "_") for x in v.split()]
        for ln in D["modules.alias"].splitlines():
            f = ln.split()
            if len(f) == 3 and f[0] == "alias":
                alias.setdefault(f[2], []).append(f[1])
        for ln in D["modules.softdep"].splitlines():
            f = ln.split(None, 2)
            if len(f) == 3 and f[0] == "softdep":
                soft[f[1]] = f[2]
        ix = _KO["idx"] = {"dep": dep, "alias": alias, "soft": soft}
    return ix


def ko_bytes(path: str, size: int) -> bytes:
    """An x86-64 ELF relocatable module of exactly size bytes."""
    from cowrie.commands import r15_binfiles as R
    m = re.search(r"/modules/([^/]+)/", path)
    abi = m.group(1) if m else "6.1.0-46-amd64"
    base = posixpath.basename(path)[:-3]
    name = base.replace("-", "_")
    ix = _ko_index(abi)
    rnd = random.Random("r16-ko:" + path)
    info = [f"alias={a}" for a in ix["alias"].get(name, [])[:400]]
    if name in ix["soft"]:
        info.insert(0, f"softdep={ix['soft'][name]}")
    info += ["license=GPL", "srcversion=" + "".join(rnd.choice("0123456789ABCDEF") for _ in range(23)),
             "depends=" + ",".join(ix["dep"].get(base, ix["dep"].get(name, []))), "retpoline=Y", "intree=Y",
             f"name={name}", f"vermagic={abi} SMP preempt mod_unload modversions "]
    modinfo = ("\0".join(info) + "\0").encode()
    bid = hashlib.sha1(("ko:" + path).encode()).digest()
    note = struct.pack("<III", 4, 20, 3) + b"GNU\0" + bid
    note_l = struct.pack("<III", 6, 4, 0x100) + b"Linux\0\0\0" + struct.pack("<I", 0)
    shstr_names = [b"", b".note.gnu.build-id", b".note.Linux", b".text", b".rodata", b".modinfo", b"__versions",
                   b".gnu.linkonce.this_module", b".symtab", b".strtab", b".shstrtab"]
    shstr = b"\0".join(shstr_names) + b"\0"
    nsec = len(shstr_names)
    tail = nsec * 64
    fixed = 64 + len(note) + len(note_l) + len(modinfo) + 0x380 + len(shstr) + tail
    avail = max(0, size - fixed)
    text_l = int(avail * 0.42)
    ro_l = int(avail * 0.14)
    ver_l = min(int(avail * 0.06) // 64 * 64, 64 * 60)
    sym_l = int(avail * 0.18) // 24 * 24
    str_l = avail - text_l - ro_l - ver_l - sym_l
    seed = "r16-ko:" + path
    text = R._tile(R._code_pool(), text_l, seed + ":t") if text_l else b""
    ro = R._tile(R._text_pool(), ro_l, seed + ":r") if ro_l else b""
    vers = b""
    syms = ("printk", "kmalloc_caches", "kfree", "__fentry__", "module_layout", "mutex_lock", "mutex_unlock",
            "_raw_spin_lock", "_raw_spin_unlock", "memcpy", "memset", "__x86_return_thunk", "__stack_chk_fail",
            "kmalloc_trace", "__kmalloc", "init_timer_key", "del_timer_sync", "jiffies", "schedule", "wake_up_process")
    while len(vers) < ver_l:
        s = rnd.choice(syms).encode()
        vers += struct.pack("<Q", rnd.getrandbits(32)) + s[:55].ljust(56, b"\0")
    vers = vers[:ver_l]
    strtab = b"\0" + b"\0".join(f"{name}_{rnd.choice(R._VERBS)}_{rnd.choice(R._NOUNS)}".encode()
                                for _ in range(max(1, str_l // 20)))
    strtab = (strtab + b"\0" * str_l)[:str_l]
    symtab = bytearray(R._tile(R._eh_pool(), sym_l, seed + ":s")) if sym_l else bytearray()
    this_mod = (name.encode()[:55].ljust(56, b"\0") * 16)[:0x380]
    body = [(b".note.gnu.build-id", note, 7, 2), (b".note.Linux", note_l, 7, 2), (b".text", text, 1, 6),
            (b".rodata", ro, 1, 2), (b".modinfo", modinfo, 1, 2), (b"__versions", vers, 1, 2),
            (b".gnu.linkonce.this_module", this_mod, 1, 3), (b".symtab", bytes(symtab), 2, 0), (b".strtab", strtab, 3, 0),
            (b".shstrtab", shstr, 3, 0)]
    out = bytearray(64)
    shdrs = [b"\0" * 64]
    for nm, payload, typ, flags in body:
        off = len(out)
        out += payload
        shdrs.append(struct.pack("<IIQQQQIIQQ", shstr.index(b"\0" + nm) + 1 if nm != b"" else 0, typ, flags, 0, off,
                                 len(payload), 9 if typ == 2 else 0, 1 if typ == 2 else 0, 8 if typ in (2, 7) else 1,
                                 24 if typ == 2 else 0))
    pad = size - len(out) - tail
    if pad > 0:
        out += b"\0" * pad
    shoff = len(out)
    out += b"".join(shdrs)
    out[0:64] = (b"\x7fELF\x02\x01\x01\x00" + b"\0" * 8 + struct.pack("<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, shoff, 0, 64, 0, 0,
                                                                         64, nsec, nsec - 1))
    b = bytes(out)
    if len(b) > size:  # tiny module: keep the header and the build-id note
        b = b[:size]
    return b


def bz_bytes(path: str, size: int) -> bytes:
    """bzImage of exactly size bytes: the real Debian setup header with this kernel's version string."""
    D = _data()
    m = re.search(r"vmlinuz-(\S+)$", path)
    abi = m.group(1) if m else "6.1.0-46-amd64"
    head = bytearray(_b64.b64decode(D["vm_head"]))
    o = D["vm_verofs"]
    old = head[o:head.index(b"\0", o)]
    new = uname_v(abi).encode()
    head[o:o + len(old)] = new[:len(old)].ljust(len(old), b"\0")
    head = bytes(head)
    if size <= len(head):
        return head[:size]
    return head + hashlib.shake_256(("r16-bz:" + path).encode()).digest(size - len(head))


def _newc(name: str, mode: int, data: bytes, ino: int) -> bytes:
    nm = name.encode() + b"\0"
    h = b"070701" + b"".join(b"%08X" % v for v in (ino, mode, 0, 0, 1 if mode & 0o40000 == 0 else 2, 0, len(data), 0, 0, 0,
                                                    0, len(nm), 0))
    rec = h + nm
    rec += b"\0" * (-len(rec) % 4)
    rec += data + b"\0" * (-len(data) % 4)
    return rec


def initrd_bytes(path: str, size: int) -> bytes:
    ucode = hashlib.shake_256(("r16-ucode:" + path).encode()).digest(30876)
    b = (_newc("kernel", 0o40755, b"", 1) + _newc("kernel/x86", 0o40755, b"", 2)
         + _newc("kernel/x86/microcode", 0o40755, b"", 3)
         + _newc("kernel/x86/microcode/AuthenticAMD.bin", 0o100644, ucode, 4) + _newc("TRAILER!!!", 0, b"", 0))
    b += b"\0" * (-len(b) % 512)
    b += b"\x28\xb5\x2f\xfd\x04\x58\xd4\x1c\x02\x00"
    if size <= len(b):
        return b[:size]
    return b + hashlib.shake_256(("r16-initrd:" + path).encode()).digest(size - len(b))


def mo_bytes(path: str, size: int) -> bytes:
    """GNU gettext catalog of exactly size bytes."""
    dom = posixpath.basename(path)[:-3]
    lang = path.split("/locale/")[1].split("/")[0] if "/locale/" in path else "de"
    rnd = random.Random("r16-mo:" + path)
    hdr = (f"Project-Id-Version: {dom}\nReport-Msgid-Bugs-To: \nPO-Revision-Date: 2022-09-14 21:02+0200\n"
           f"Last-Translator: Debian l10n <debian-l10n@lists.debian.org>\nLanguage-Team: {lang}\nLanguage: {lang}\n"
           "MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: 8bit\n"
           "Plural-Forms: nplurals=2; plural=(n != 1);\n").encode()
    from cowrie.commands import r15_binfiles as R
    pairs = [(b"", hdr)]
    room = size - 28 - len(hdr) - 16
    while room > 120:
        k = f"{rnd.choice(R._WORDS)} {rnd.choice(R._WORDS)} {rnd.choice(R._WORDS)}".encode()
        v = (k.decode()[::-1].title()).encode()
        pairs.append((k + b"\0" * 0, v))
        room -= len(k) + len(v) + 2 + 16
    pairs.sort(key=lambda kv: kv[0])
    n = len(pairs)
    o_tab, t_tab = 28, 28 + 8 * n
    s_off = t_tab + 8 * n
    ks, vs = bytearray(), bytearray()
    korig, vorig = [], []
    for k, _v in pairs:
        korig.append((len(k), s_off + len(ks)))
        ks += k + b"\0"
    v_off = s_off + len(ks)
    for _k, v in pairs:
        vorig.append((len(v), v_off + len(vs)))
        vs += v + b"\0"
    b = struct.pack("<IIIIIII", 0x950412de, 0, n, o_tab, t_tab, 0, 0)
    b += b"".join(struct.pack("<II", *x) for x in korig) + b"".join(struct.pack("<II", *x) for x in vorig)
    b += bytes(ks) + bytes(vs)
    return (b + b"\0" * size)[:size]


# =========================================================================================== 2. text generators
_SENT = (
    "This package provides the files needed to use the library from programs written in C.",
    "The configuration file is read at startup and can be overridden on the command line.",
    "See the manual page for a complete description of the available options.",
    "Bug reports should be sent to the Debian bug tracking system.",
    "If the file does not exist, the built-in defaults are used.",
    "The program exits with status 0 on success and non-zero on error.",
    "Older versions wrote the state file to a different location; it is migrated automatically.",
    "Support for the old command line syntax has been removed.",
    "The default value was changed to match the upstream documentation.",
    "Translations were updated by the Debian localisation teams.",
    "This release fixes several crashes on malformed input.",
    "Documentation for the plugin interface lives in the doc directory.",
    "Run the test suite with the provided Makefile target before installing.",
    "Thanks to everyone who reported problems and sent patches.",
    "The cache is rebuilt whenever the timestamp of the source directory changes.",
    "A warning is printed when an option is given more than once.",
    "Error messages now include the name of the file that could not be opened.",
    "Long options can be abbreviated as long as the abbreviation is unique.",
    "The library is thread safe as long as every thread uses its own handle.",
    "Building from source requires a C99 compiler and GNU make.",
)
_NAMES = ("Andreas Henriksson", "Michael Biebl", "Colin Watson", "Julien Cristau", "Salvatore Bonaccorso",
          "Stefano Rivera", "Thomas Goirand", "Bastian Blank", "Ben Hutchings", "Sandro Tosi", "Timo Aaltonen",
          "Emmanuel Bourg", "Paul Gevers", "Jochen Sprickerhof", "Matthias Klose", "Chris Hofstaedtler")
_LIC_MIT = ("Permission is hereby granted, free of charge, to any person obtaining a copy of this software and "
            "associated documentation files (the \"Software\"), to deal in the Software without restriction, including "
            "without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies "
            "of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following "
            "conditions:\n.\nThe above copyright notice and this permission notice shall be included in all copies or "
            "substantial portions of the Software.\n.\nTHE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, "
            "EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR "
            "PURPOSE AND NONINFRINGEMENT.")
_LIC_GPL = ("This program is free software; you can redistribute it and/or modify it under the terms of the GNU General "
            "Public License as published by the Free Software Foundation; either version 2 of the License, or (at your "
            "option) any later version.\n.\nThis program is distributed in the hope that it will be useful, but WITHOUT "
            "ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See "
            "the GNU General Public License for more details.\n.\nOn Debian systems, the complete text of the GNU General "
            "Public License version 2 can be found in \"/usr/share/common-licenses/GPL-2\".")


def _wrap(s: str, width=72, indent="") -> list:
    out, cur = [], indent
    for w in s.split():
        if len(cur) + len(w) + 1 > width and cur.strip():
            out.append(cur.rstrip())
            cur = indent
        cur += w + " "
    if cur.strip():
        out.append(cur.rstrip())
    return out


def _fit(gen, n: int, comment: str = "") -> bytes:
    """Whole lines from gen while they fit, then one line of exactly the remaining length."""
    out, used, nxt = [], 0, b""
    for ln in gen:
        b = (ln + "\n").encode("utf-8", "replace")
        if used + len(b) > n:
            nxt = b
            break
        out.append(b)
        used += len(b)
    r = n - used
    if r > 0:
        if r == 1:
            out.append(b"\n")
        else:
            cut = nxt.rstrip(b"\n").decode("utf-8", "ignore").encode("ascii", "replace")
            filler = cut if len(cut) >= r - 1 else cut + b" " + (comment + " ".join(_SENT)).encode()
            out.append(filler[: r - 1].ljust(r - 1, b" ") + b"\n")
    return b"".join(out)[:n]


def _date(rnd, y0=2016, y1=2023):
    t = rnd.randint(int(time.mktime((y0, 1, 1, 0, 0, 0, 0, 0, 0))), int(time.mktime((y1, 6, 1, 0, 0, 0, 0, 0, 0))))
    return time.strftime("%a, %d %b %Y %H:%M:%S +0000", time.gmtime(t))


def _pkg_of(path: str) -> str:
    m = re.search(r"/usr/share/doc/([^/]+)/", path)
    if m:
        return m.group(1)
    m = re.search(r"/dist-packages/([^/.]+)", path)
    return m.group(1) if m else posixpath.basename(path).split(".")[0]


def g_changelog(path, rnd):
    pkg = _pkg_of(path)
    major, minor = rnd.randint(1, 4), rnd.randint(0, 12)
    deb = "Debian" in posixpath.basename(path)
    while True:
        minor_p = minor
        ver = f"{major}.{minor_p}.{rnd.randint(0, 9)}" + (f"-{rnd.randint(1, 4)}" if deb else "")
        if deb:
            yield f"{pkg} ({ver}) unstable; urgency=medium"
            yield ""
            for _ in range(rnd.randint(1, 4)):
                for i, ln in enumerate(_wrap(rnd.choice(_SENT), 76, "    ")):
                    yield ("  * " + ln.strip()) if i == 0 else ln
            yield ""
            nm = rnd.choice(_NAMES)
            yield f" -- {nm} <{nm.split()[0].lower()}@debian.org>  {_date(rnd)}"
            yield ""
        else:
            yield f"Version {ver} ({time.strftime('%Y-%m-%d', time.gmtime(rnd.randint(1400000000, 1690000000)))})"
            yield "=" * (len(ver) + 21)
            yield ""
            for _ in range(rnd.randint(2, 6)):
                for i, ln in enumerate(_wrap(rnd.choice(_SENT), 76, "  ")):
                    yield ("- " + ln.strip()) if i == 0 else ln
            yield ""
        minor -= 1
        if minor < 0:
            major, minor = max(0, major - 1), rnd.randint(5, 12)


def g_man(path, rnd):
    base = posixpath.basename(path)
    if base.endswith(".gz"):
        base = base[:-3]
    name, _, sec = base.rpartition(".")
    sec = sec if sec else "1"
    up = name.upper()
    yield '.\\" generated by docbook-xsl / help2man; do not edit'
    yield f'.TH {up} "{sec}" "{time.strftime("%B %Y", time.gmtime(rnd.randint(1600000000, 1680000000)))}" "" "User Commands"'
    yield ".SH NAME"
    yield f"{name} \\- {rnd.choice(('manage', 'display', 'update', 'query', 'configure'))} {rnd.choice(('files', 'devices', 'the database', 'settings', 'packages'))}"
    yield ".SH SYNOPSIS"
    yield f".B {name}"
    yield "[\\fIOPTION\\fR]... [\\fIFILE\\fR]..."
    yield ".SH DESCRIPTION"
    yield ".PP"
    for s in rnd.sample(_SENT, 4):
        yield s
    yield ".SH OPTIONS"
    opts = "abcdefhlnqrstvxV"
    i = 0
    while True:
        o = opts[i % len(opts)]
        yield ".TP"
        yield f"\\fB\\-{o}\\fR, \\fB\\-\\-{rnd.choice(('all', 'force', 'quiet', 'verbose', 'list', 'recursive', 'dry-run', 'config', 'directory', 'help', 'version', 'output'))}\\fR"
        yield rnd.choice(_SENT)
        i += 1
        if i % 9 == 0:
            yield f".SH {rnd.choice(('EXIT STATUS', 'FILES', 'ENVIRONMENT', 'NOTES', 'BUGS', 'SEE ALSO', 'AUTHOR'))}"
            yield ".PP"
            yield rnd.choice(_SENT)


def g_copyright(path, rnd):
    pkg = _pkg_of(path)
    yield "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/"
    yield f"Upstream-Name: {pkg}"
    yield f"Source: https://salsa.debian.org/debian/{pkg}"
    yield ""
    yield "Files: *"
    nm = rnd.choice(_NAMES)
    yield f"Copyright: {rnd.randint(1998, 2012)}-{rnd.randint(2018, 2023)} {nm} <{nm.split()[0].lower()}@debian.org>"
    lic = rnd.choice(("GPL-2+", "Expat"))
    yield f"License: {lic}"
    yield ""
    yield "Files: debian/*"
    nm = rnd.choice(_NAMES)
    yield f"Copyright: {rnd.randint(2005, 2020)}-2023 {nm} <{nm.split()[0].lower()}@debian.org>"
    yield f"License: {lic}"
    yield ""
    while True:
        for l2 in ("GPL-2+", "Expat"):
            yield f"License: {l2}"
            for para in (_LIC_GPL if l2 == "GPL-2+" else _LIC_MIT).split("\n"):
                for ln in _wrap(para, 78, " ") if para != "." else [" ."]:
                    yield ln
            yield ""


_PY_IMPORTS = ("os", "sys", "re", "io", "logging", "warnings", "functools", "itertools", "collections", "typing", "codecs",
               "datetime", "json", "struct", "socket", "errno", "threading", "base64", "hashlib")


def g_python(path, rnd):
    mod = posixpath.basename(path)[:-3]
    pkg = _pkg_of(path)
    from cowrie.commands import r15_binfiles as R
    yield '"""'
    t = f"{pkg}.{mod}" if mod != "__init__" else pkg
    yield t
    yield "~" * len(t)
    yield ""
    yield rnd.choice(_SENT)
    yield '"""'
    for m in sorted(rnd.sample(_PY_IMPORTS, 4)):
        yield f"import {m}"
    yield ""
    yield f"__all__ = [{', '.join(repr(x) for x in rnd.sample(R._NOUNS, 3))}]"
    yield ""
    yield f"log = logging.getLogger(__name__)" if True else ""
    yield ""
    while True:
        cls = "".join(w.title() for w in rnd.sample(R._NOUNS, 2))
        yield ""
        yield f"class {cls}({rnd.choice(('object', 'Exception', 'dict', 'Base' + cls))}):"
        yield f'    """{rnd.choice(_SENT)}"""'
        yield ""
        yield "    def __init__(self, *args, **kwargs):"
        yield "        super().__init__()"
        for a in rnd.sample(R._NOUNS, 3):
            yield f"        self.{a} = kwargs.get({a!r})"
        for _ in range(rnd.randint(2, 5)):
            fn = f"{rnd.choice(R._VERBS)}_{rnd.choice(R._NOUNS)}"
            arg = rnd.choice(R._NOUNS)
            yield ""
            yield f"    def {fn}(self, {arg}, default=None):"
            yield f'        """{rnd.choice(_SENT)}"""'
            yield f"        if {arg} is None:"
            yield "            return default"
            yield f"        if not isinstance({arg}, (str, bytes)):"
            yield f"            raise TypeError('expected str or bytes, got %r' % type({arg}).__name__)"
            yield f"        result = self.{rnd.choice(R._NOUNS)}.get({arg}, default) if self.{rnd.choice(R._NOUNS)} else default"
            yield f"        log.debug('{fn}: %r -> %r', {arg}, result)"
            yield "        return result"
        yield ""


def g_md5sums(path, rnd):
    from cowrie.core import honeyfs
    info = path[:-len(".md5sums")] + ".list"
    tree = honeyfs.get_tree()
    n = _walk(tree, info)
    data = b""
    if n is not None:
        if isinstance(n[A_CONTENTS], bytes):
            data = n[A_CONTENTS]
        elif len(n) > A_REALFILE and n[A_REALFILE]:
            try:
                with open(n[A_REALFILE], "rb") as f:
                    data = f.read()
            except OSError:
                data = b""
    pkg = posixpath.basename(path)[:-len(".md5sums")]
    files = []
    for ln in data.decode("utf-8", "replace").splitlines():
        c = _walk(tree, _canon_usr(ln)) if ln.startswith("/") else None
        if c is not None and c[A_TYPE] == F.T_FILE:
            files.append(ln)
    if not files:
        files = [f"usr/share/doc/{pkg.split(':')[0]}/copyright"]
    while True:
        for p in files:
            yield f"{hashlib.md5(('pkgfile:' + pkg + p).encode()).hexdigest()}  {p.lstrip('/')}"
        files = [f"usr/share/doc/{pkg.split(':')[0]}/{x}" for x in ("README.Debian", "NEWS.Debian.gz", "TODO")]


def g_armor(path, rnd, kind="PUBLIC KEY BLOCK"):
    yield f"-----BEGIN PGP {kind}-----"
    yield ""
    while True:
        yield _b64.b64encode(bytes(rnd.getrandbits(8) for _ in range(48))).decode()


def g_release(path, rnd):
    suite = "bookworm-security" if "security" in path else ("bookworm-updates" if "updates" in path else "bookworm")
    yield "-----BEGIN PGP SIGNED MESSAGE-----"
    yield "Hash: SHA256"
    yield ""
    yield "Origin: Debian"
    yield "Label: Debian" + ("-Security" if "security" in suite else "")
    yield f"Suite: {'stable-security' if 'security' in suite else ('stable-updates' if 'updates' in suite else 'stable')}"
    yield "Version: 12.12" if suite == "bookworm" else "Version: 12"
    yield f"Codename: {suite}"
    yield f"Date: {time.strftime('%a, %d %b %Y %H:%M:%S UTC', time.gmtime(time.time() - 86400 * 3))}"
    yield "Acquire-By-Hash: yes"
    yield "No-Support-for-Architecture-all: Packages"
    yield "Architectures: all amd64 arm64 armel armhf i386 mips64el mipsel ppc64el s390x"
    yield "Components: main contrib non-free-firmware non-free"
    yield f"Description: Debian {'12.12 Released 13 September 2025' if suite == 'bookworm' else 'x.y Security Updates'}"
    yield "MD5Sum:"
    comps = ("main", "contrib", "non-free", "non-free-firmware")
    arches = ("amd64", "arm64", "armel", "armhf", "i386", "mips64el", "mipsel", "ppc64el", "s390x", "all")
    while True:
        for h, ln in (("MD5Sum:", 32), ("SHA256:", 64)):
            for c in comps:
                for a in arches:
                    for f in (f"{c}/binary-{a}/Packages", f"{c}/binary-{a}/Packages.xz", f"{c}/binary-{a}/Release",
                              f"{c}/Contents-{a}.gz", f"{c}/i18n/Translation-en.bz2"):
                        yield f" {hashlib.sha256((path + f + h).encode()).hexdigest()[:ln]} {rnd.randint(100, 49000000):>8} {f}"
            yield "SHA256:"


def g_html(path, rnd):
    yield '<!DOCTYPE html PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">'
    yield "<html><head><meta http-equiv=\"Content-Type\" content=\"text/html; charset=utf-8\">"
    yield f"<title>{posixpath.basename(path)}</title></head><body>"
    while True:
        yield f"<h2>{rnd.choice(_SENT)[:40]}</h2>"
        yield "<p>"
        for ln in _wrap(" ".join(rnd.sample(_SENT, 4)), 78):
            yield ln
        yield "</p>"


def g_doc(path, rnd):
    md = ".md" in path
    t = posixpath.basename(path).split(".")[0]
    yield (f"# {t}" if md else t)
    yield ("" if md else "=" * len(t))
    yield ""
    while True:
        for ln in _wrap(" ".join(rnd.sample(_SENT, rnd.randint(3, 6))), 72):
            yield ln
        yield ""
        if rnd.random() < 0.3:
            h = rnd.choice(("Installation", "Configuration", "Usage", "Known problems", "Changes", "Notes"))
            yield (f"## {h}" if md else h)
            yield ("" if md else "-" * len(h))
            yield ""


def g_conf(path, rnd):
    from cowrie.commands import r15_binfiles as R
    yield f"# {posixpath.basename(path)}"
    yield "#"
    while True:
        yield f"{rnd.choice(R._NOUNS)}_{rnd.choice(R._NOUNS)}: {rnd.choice(('yes', 'no', 'auto', '0', '1', 'default'))}"


def g_drivedb(path, rnd):
    yield "/*"
    yield " * drivedb.h - smartmontools drive database file"
    yield " *"
    yield " * Home page of code is: https://www.smartmontools.org"
    yield " */"
    yield ""
    yield "/*"
    yield "const drive_settings builtin_knowndrives[] = {"
    yield " */"
    while True:
        v = rnd.choice(("Seagate", "WDC", "Samsung", "TOSHIBA", "HGST", "Crucial", "Kingston", "INTEL", "Micron"))
        yield f'  {{ "{v} {rnd.choice(("Barracuda", "Red", "SSD", "MG", "Ultrastar", "MX"))} {rnd.randint(100, 999)}",'
        yield f'    "{v} [A-Z0-9]{{{rnd.randint(4, 9)}}}-?.*",'
        yield '    "", "",'
        yield f'    "-v {rnd.randint(1, 254)},raw48,{rnd.choice(("Total_LBAs_Written", "Power_On_Hours", "Wear_Leveling_Count"))}"'
        yield "  },"


_DEBCONF_Q = ("adduser/homedir-permission", "ca-certificates/trust_new_crts", "ca-certificates/enable_crts",
              "debconf/frontend", "debconf/priority", "keyboard-configuration/layout", "locales/default_environment_locale",
              "locales/locales_to_be_generated", "man-db/auto-update", "openssh-server/permit-root-login",
              "tzdata/Areas", "tzdata/Zones/Etc", "unattended-upgrades/enable_auto_updates", "grub-pc/install_devices",
              "grub-pc/timeout", "libpam-runtime/profiles", "libpam-modules/disable-screensaver", "needrestart/ui-query",
              "dash/sh", "iperf3/start_daemon", "smartmontools/start_smartd", "wireguard/restart")


def g_debconf(path, rnd):
    while True:
        for q in _DEBCONF_Q:
            pkg = q.split("/")[0]
            yield f"Name: {q}"
            yield f"Template: {q}"
            if "templates" not in path:
                yield f"Value: {rnd.choice(('true', 'false', 'medium', 'Dialog', 'Etc', 'UTC', 'en_US.UTF-8', '/dev/sda', '5'))}"
                yield f"Owners: {pkg}"
                if rnd.random() < 0.3:
                    yield "Flags: seen"
            else:
                yield f"Owners: {pkg}"
                yield f"Type: {rnd.choice(('boolean', 'select', 'string', 'multiselect'))}"
                yield f"Description: {rnd.choice(_SENT)}"
            yield ""


def g_pam(path, rnd):
    base = posixpath.basename(path)
    mods = ("unix", "systemd", "capability", "tmpdir", "mkhomedir")
    if base == "seen":
        while True:
            for m in mods:
                yield m
    while True:
        for m, pr in (("unix", 256), ("systemd", 0), ("capability", 0)):
            yield f"Module: {m}"
            yield f"Priority: {pr}"
            yield f"Type: {'Primary' if m == 'unix' else 'Additional'}"
            yield f"{base.split('-')[0].title()}:"
            yield f"\t[success=end default=ignore]\tpam_{m}.so"
            yield ""


def g_infodir(path, rnd):
    yield "This is the file .../info/dir, which contains the"
    yield "topmost node of the Info hierarchy, called (dir)Top."
    yield 'The first time you invoke Info you start off looking at this node.'
    yield "\x1f"
    yield "File: dir,\tNode: Top\tThis is the top of the INFO tree"
    yield ""
    yield "  This (the Directory node) gives a menu of major topics."
    yield '  Typing "q" exits, "H" lists all Info commands, "d" returns here,'
    yield '  "h" gives a primer for first-timers,'
    yield '  "mEmacs<Return>" visits the Emacs manual, etc.'
    yield ""
    yield "  In Emacs, you can click mouse button 2 on a menu item or cross reference"
    yield "  to select it."
    yield ""
    yield "* Menu:"
    yield ""
    for sec, items in (("Basics", (("Common options", "coreutils", "Common options."), ("Coreutils", "coreutils", "Core GNU (file, text, shell) utilities."), ("Date input formats", "coreutils", "Specifying date strings."), ("File permissions", "coreutils", "Access modes."))),
                       ("Text creation and manipulation", (("Diff", "diffutils", "Comparing and merging files."), ("Gawk", "gawk", "A text scanning and processing language."), ("grep", "grep", "Print lines that match patterns."), ("sed", "sed", "Stream EDitor."))),
                       ("Archiving", (("Tar", "tar", "Making tape (or disk) archives."), ("Cpio", "cpio", "Copy-in-copy-out archiver to tape or disk."))),
                       ("Individual utilities", (("find", "find", "Finding files."), ("gzip", "gzip", "General (de)compression of files (lzw)."), ("xargs", "find", "Operating on many files.")))):
        yield sec
        for a, b, c in items:
            yield f"* {a}: ({b}).{' ' * max(1, 30 - len(a) - len(b) - 6)}{c}"
        yield ""
    while True:
        yield ""


def text_for(path: str, n: int) -> bytes | None:
    """Type-appropriate text of exactly n bytes for a phantom file, or None (keep fsview's own)."""
    rnd = random.Random(f"r16-text:{path}:{n}")
    base = posixpath.basename(path)
    p = _canon_usr(path)
    py = _data()["py"].get(p)
    if py is not None:
        b = py.encode()
        return b if len(b) == n else _fit(iter(py.splitlines()), n, "# ")
    if base == "copyright":
        real = _data()["copyright"].get(_pkg_of(p))
        if real is not None:
            b = real.encode()
            return b if len(b) == n else _fit(iter(real.splitlines()), n)
        return _fit(g_copyright(p, rnd), n)
    if "/share/man/" in p:
        return _fit(g_man(p, rnd), n, '.\\" ')
    if re.search(r"(changelog|ChangeLog|NEWS|CHANGES)", base):
        return _fit(g_changelog(p, rnd), n)
    if base.endswith(".md5sums"):
        return _fit(g_md5sums(p, rnd), n)
    if base.endswith(".py"):
        return _fit(g_python(p, rnd), n, "# ")
    if base.endswith(".asc") or base.endswith(".gpg"):
        b = bytearray(_fit(g_armor(p, rnd), n))
        end = b"\n-----END PGP PUBLIC KEY BLOCK-----\n"
        if n > len(end) + 40:
            b[n - len(end):] = end
        return bytes(b)
    if base.endswith("InRelease") or base == "Release":
        return _fit(g_release(p, rnd), n)
    if base.endswith((".html", ".htm")):
        return _fit(g_html(p, rnd), n)
    if base.endswith(".h"):
        return _fit(g_drivedb(p, rnd), n, "// ")
    if "/debconf/" in p and (".dat" in base):
        return _fit(g_debconf(p, rnd), n)
    if p.startswith("/var/lib/pam/"):
        return _fit(g_pam(p, rnd), n)
    if p == "/usr/share/info/dir":
        return _fit(g_infodir(p, rnd), n)
    if base.endswith((".conf", ".cfg", ".dsh-also", ".state")) or "/var/lib/" in p:
        return _fit(g_conf(p, rnd), n, "# ")
    return _fit(g_doc(p, rnd), n)


_SEED_RE = re.compile(r"^hh-gen:(/.*):(\d+)(:t)?$")


def _install_text():
    from cowrie.commands import fsview
    if getattr(fsview._text, "_r16", False):
        return
    o_text = fsview._text

    def _text(seed: str, n: int, kind: str = "prose") -> bytes:
        if kind == "prose":
            m = _SEED_RE.match(seed)
            if m:
                path = m.group(1)
                if m.group(3) and path.endswith((".gz", ".xz")):
                    path = path[:-3]
                try:
                    b = text_for(path, n)
                    if b is not None and len(b) == n:
                        return b
                except Exception as e:
                    _log(f"text {path}: {e!r}")
        return o_text(seed, n, kind)

    _text._r16 = True
    fsview._text = _text


def special_bytes(cp: str, node) -> bytes | None:
    size = int(node[A_SIZE] or 0)
    f = _REAL.get(cp)
    if f is not None:
        b = f()
        return b if len(b) == size else None
    if cp.startswith("/usr/lib/modules/") and cp.endswith(".ko") and size <= (32 << 20):
        return ko_bytes(cp, size)
    if cp.startswith("/boot/vmlinuz-") and size <= (64 << 20):
        return bz_bytes(cp, size)
    if cp.startswith("/boot/initrd.img-") and size <= (64 << 20):
        return initrd_bytes(cp, size)
    if cp.endswith(".mo") and "/locale/" in cp and size <= (4 << 20):
        return mo_bytes(cp, size)
    if cp == "/var/lib/systemd/catalog/database":
        return (b"RHHHKSLP" + b"\0" * 8 + hashlib.shake_256(b"r16-catalog").digest(size))[:size]
    if cp == "/var/log/lastlog":
        return b"\0" * size
    return None


_CACHE: dict = {}
_CLOCK = threading.Lock()


def _install_reads():
    H = F.HoneyPotFilesystem
    if getattr(H, "_r16_fc", False):
        return
    o_fc = H.file_contents

    def file_contents(self, target):
        try:
            if isinstance(target, str) and target.startswith("/") and not target.startswith(("/proc/", "/sys/", "/dev/")):
                try:
                    from cowrie.commands import fileident
                    cp = fileident.canon(self, target, True)
                except Exception:
                    cp = target
                cp = _canon_usr(cp)
                n = self.getfile(cp, follow_symlinks=True)
                if cp in _REAL and n is not None and n[A_TYPE] == F.T_FILE and not (
                        isinstance(n[A_CONTENTS], bytes) and n[A_CONTENTS]):
                    b = _REAL[cp]()
                    if self._r16_size_ok(n, b):
                        return b
                if _phantom(n):
                    key = (cp, int(n[A_SIZE]))
                    with _CLOCK:
                        b = _CACHE.get(key)
                    if b is None:
                        b = special_bytes(cp, n)
                        if b is not None and len(b) <= (2 << 20):
                            with _CLOCK:
                                if len(_CACHE) > 48:
                                    _CACHE.clear()
                                _CACHE[key] = b
                    if b is not None:
                        return b
        except Exception as e:
            _log(f"read {target}: {e!r}")
        return o_fc(self, target)

    def _r16_size_ok(self, n, b):
        if len(b) != int(n[A_SIZE] or 0):  # honeyfs realfile re-attached per session: size follows the real data
            n[A_SIZE] = len(b)
        return True

    H._r16_size_ok = _r16_size_ok
    H.file_contents = file_contents
    H._r16_fc = True


def _fix_pysizes():
    """r12_packages creates the python deps (random sizes) once the reactor runs: real sources -> real sizes."""
    try:
        from cowrie.commands import r12_packages as P
    except Exception:
        return
    o = P._setup_fs
    if getattr(o, "_r16", False):
        return

    def _setup_fs():
        r = o()
        try:
            from cowrie.core import honeyfs
            tree = honeyfs.get_tree()
            for p, src in _data()["py"].items():
                n = _walk(tree, p)
                if n is not None and _phantom(n):
                    n[A_SIZE] = len(src.encode())
            for pkg, txt in _data()["copyright"].items():
                n = _walk(tree, f"/usr/share/doc/{pkg}/copyright")
                if n is not None and _phantom(n):
                    n[A_SIZE] = len(txt.encode())
        except Exception as e:
            _log(f"py sizes: {e!r}")
        return r

    _setup_fs._r16 = True
    _setup_fs.done = getattr(o, "done", False)
    P._setup_fs = _setup_fs


# =========================================================================================== file(1)
def _install_file():
    from cowrie.commands import sysextra as SX
    C = SX.Command_file
    if getattr(C, "_r16", False):
        return
    C._r16 = True
    o_content, o_kind = C.content, C.kind

    def content(self, path, data, mode):
        if data[:4] == b"\x7fELF" and len(data) >= 64 and data[16:18] == b"\x01\x00":
            m = re.search(rb"\x04\x00\x00\x00\x14\x00\x00\x00\x03\x00\x00\x00GNU\x00(.{20})", data[:4096], re.S)
            bid = f"BuildID[sha1]={m.group(1).hex()}, " if m else ""
            return (f"ELF 64-bit LSB relocatable, x86-64, version 1 (SYSV), {bid}not stripped",
                    "application/x-object; charset=binary")
        if data[:2] == b"MZ" and data[0x202:0x206] == b"HdrS" and len(data) > 0x210:
            o = struct.unpack("<H", data[0x20e:0x210])[0] + 0x200
            v = data[o:o + 256].split(b"\0")[0].decode("latin-1", "replace") if o < len(data) else ""
            return (f"Linux kernel x86 boot executable bzImage, version {v}, RO-rootFS, swap_dev 0X7, Normal VGA",
                    "application/octet-stream; charset=binary")
        if data[:6] == b"070701":
            return "ASCII cpio archive (SVR4 with no CRC)", "application/x-cpio; charset=binary"
        if data[:4] == b"\xde\x12\x04\x95" and len(data) >= 28:
            n = struct.unpack("<I", data[8:12])[0]
            pid = ""
            try:
                vo = struct.unpack("<I", data[16:20])[0]
                ln, off = struct.unpack("<II", data[vo:vo + 8])
                hdr = data[off:off + ln].decode("utf-8", "replace")
                m = re.search(r"Project-Id-Version: ([^\n]*)", hdr)
                pid = f", Project-Id-Version: {m.group(1)}" if m else ""
            except Exception:
                pass
            return (f"GNU message catalog (little endian), revision 0.0, {n} messages{pid}",
                    "application/x-gettext-translation; charset=binary")
        return o_content(self, path, data, mode)

    def kind(self, path, follow):
        try:
            n = self.node(path, follow=follow)
            if n is not None and n[A_TYPE] == F.T_FILE and int(n[A_SIZE] or 0) > 0 and not self.is_root \
                    and not path.startswith(("/proc/", "/sys/", "/dev/")):
                den = getattr(self.fs, "denied", None)
                k = len(den) if isinstance(den, list) else -1
                d = self.read(path)
                if d is None and isinstance(den, list) and len(den) > k:
                    return "regular file, no read permission", "regular file, no read permission"
        except Exception:
            pass
        return o_kind(self, path, follow)

    C.content = content
    C.kind = kind


# =========================================================================================== 3. ls total on tmpfs
_ZERO_FS = ("/dev", "/run", "/sys", "/proc")


def _zero_blocks(path: str) -> bool:
    p = posixpath.normpath(path or "/")
    return any(p == z or p.startswith(z + "/") for z in _ZERO_FS)


def _install_ls():
    from cowrie.commands import fmtcmds as fm
    LS = fm.Command_ls
    if getattr(LS, "_r16", False):
        return
    LS._r16 = True
    o_mk = LS._mk

    def _mk(self, name, path, follow):
        e = o_mk(self, name, path, follow)
        try:
            if e is not None:
                if getattr(e, "typ", "-") in "bcsp" or getattr(e, "typ", "") == "":
                    e.blocks = 0
                elif _zero_blocks(path):
                    real = posixpath.normpath(path)
                    if follow and e.typ == "l":
                        pass
                    elif e.typ in ("d", "l"):
                        e.blocks = 0
                    elif real.startswith(("/sys/", "/proc/")):
                        e.blocks = 0
        except Exception:
            pass
        return e

    LS._mk = _mk


# =========================================================================================== 4. ip -j
class JW:
    """iproute2 lib/json_writer.c, byte for byte."""

    def __init__(self, pretty: bool):
        self.pretty, self.depth, self.sep, self.out = pretty, 0, "\0", []

    def _indent(self):
        self.out.append("    " * self.depth)

    def _eol(self):
        if self.pretty:
            self.out.append("\n")
            self._indent()

    def _eor(self):
        if self.sep != "\0":
            self.out.append(self.sep)
        self.sep = ","

    def _begin(self, c):
        self._eor()
        self.out.append(c)
        self.depth += 1
        self.sep = "\0"

    def _end(self, c):
        self.depth -= 1
        if self.sep != "\0":
            self._eol()
        self.out.append(c)
        self.sep = ","

    def name(self, nm):
        self._eor()
        self._eol()
        self.sep = "\0"
        self.out.append(_json.dumps(nm) + (": " if self.pretty else ":"))

    def value(self, v):
        self._eor()
        if v is True:
            self.out.append("true")
        elif v is None:
            self.out.append("null")
        elif isinstance(v, int):
            self.out.append(str(v))
        else:
            self.out.append(_json.dumps(v))

    def emit(self, v):
        if isinstance(v, dict):
            self._begin("{")
            for k, x in v.items():
                self.name(k)
                self.emit(x)
            self._end("}")
        elif isinstance(v, list):
            self._begin("[")
            if self.pretty:
                self.out.append(" ")
            for x in v:
                self.emit(x)
            if self.pretty and self.sep != "\0":
                self.out.append(" ")
            self.sep = "\0"
            self._end("]")
        else:
            self.value(v)

    def dump(self, v) -> str:
        self.emit(v)
        return "".join(self.out) + "\n"


_FLAGS6 = ("secondary", "temporary", "nodad", "optimistic", "dadfailed", "home", "deprecated", "tentative",
           "permanent", "mngtmpaddr", "noprefixroute", "autojoin", "stable-privacy", "dynamic")


def _life(s: str):
    out = {}
    for k, v in re.findall(r"(valid_lft|preferred_lft) (\S+)", s):
        out["valid_life_time" if k == "valid_lft" else "preferred_life_time"] = \
            4294967295 if v == "forever" else int(v.rstrip("sec") or 0)
    return out


def _addr(fam, cidr, extra, life, ifname, brief=False):
    local, _, plen = cidr.partition("/")
    d = {"family": fam, "local": local, "prefixlen": int(plen or (32 if fam == "inet" else 128))}
    if brief:
        return {"local": local, "prefixlen": d["prefixlen"]}
    tok = extra.split()
    i, flags, label = 0, [], None
    while i < len(tok):
        t = tok[i]
        if t == "metric" and i + 1 < len(tok):
            d["metric"] = int(tok[i + 1])
            i += 2
        elif t == "brd" and i + 1 < len(tok):
            d["broadcast"] = tok[i + 1]
            i += 2
        elif t == "scope" and i + 1 < len(tok):
            d["scope"] = tok[i + 1]
            i += 2
        elif t in _FLAGS6:
            flags.append(t)
            i += 1
        else:
            label = t
            i += 1
    d.setdefault("scope", "global")
    for f in flags:
        d[f] = True
    if fam == "inet":
        d["label"] = label or ifname
    d.update(_life(life))
    return d


def _route_json(line: str) -> dict:
    tok = line.split()
    d = {"dst": tok[0]} if tok and tok[0] not in ("local", "broadcast") else {"type": tok[0], "dst": tok[1]}
    keys = {"via": "gateway", "dev": "dev", "proto": "protocol", "scope": "scope", "src": "prefsrc", "metric": "metric",
            "expires": "expires", "pref": "pref", "table": "table"}
    vals, i = {}, (1 if "type" not in d else 2)
    while i < len(tok) - 1:
        k = tok[i]
        if k in keys:
            v = tok[i + 1]
            vals[keys[k]] = int(v.rstrip("sec")) if k in ("metric", "expires") else v
            i += 2
        else:
            i += 1
    for k in ("gateway", "dev", "table", "protocol", "scope", "prefsrc", "metric"):
        if k in vals:
            d[k] = vals[k]
    d["flags"] = []
    if "expires" in vals:
        d["expires"] = vals["expires"]
    if "pref" in vals:
        d["pref"] = vals["pref"]
    return d


def _install_ip():
    from cowrie.commands import sysextra as SX
    Base = SX.Command_ip

    class Command_ip(Base):
        def run(self):
            js, pretty, keep = False, False, []
            a = list(self.args)
            i = 0
            while i < len(a):
                x = a[i]
                if not x.startswith("-") or len(x) < 2:
                    keep += a[i:]
                    break
                xx = x[1:] if x.startswith("--") else x
                if xx in ("-j", "-json", "-js", "-jso"):
                    js = True
                elif xx in ("-p", "-pretty", "-pr", "-pre", "-pret"):
                    pretty = True
                else:
                    keep.append(x)
                    if x in ("-f", "-family", "-n", "-netns", "-l", "-loops", "-rc", "-rcvbuf") and i + 1 < len(a):
                        keep.append(a[i + 1])
                        i += 1
                i += 1
            self._json = js
            self._pretty = pretty
            self.args = keep
            return super().run()

        def _jout(self, obj):
            self.write(JW(self._pretty).dump(obj))

        def _link_obj(self, i, linkmode):
            d = {"ifindex": i["idx"], "ifname": i["name"], "flags": i["flags"].split(","), "mtu": i["mtu"],
                 "qdisc": i["qdisc"], "operstate": i["state"]}
            if linkmode:
                d["linkmode"] = "DEFAULT"
            d.update({"group": "default", "txqlen": i["qlen"], "link_type": i["link"], "address": i["mac"],
                      "broadcast": i["brd"]})
            if i["name"] != "lo":
                d["altnames"] = ["enp0s3"] if False else None
                d.pop("altnames")
            return d

        def _stats(self, i):
            return {"rx": {"bytes": i["rxb"], "packets": i["rxp"], "errors": 0, "dropped": 0, "over_errors": 0,
                           "multicast": 0},
                    "tx": {"bytes": i["txb"], "packets": i["txp"], "errors": 0, "dropped": 0, "carrier_errors": 0,
                           "collisions": 0}}

        def o_address(self, a):
            if not getattr(self, "_json", False) or not self.is_show(a):
                return super().o_address(a)
            ifs = self.pick(a)
            if ifs is None:
                return
            fam = self.o["fam"]
            out = []
            for i in ifs:
                ai = []
                for f, key, nm in ((4, "v4", "inet"), (6, "v6", "inet6")):
                    if fam in (None, f):
                        ai += [_addr(nm, c, e, l, i["name"], self.o["brief"]) for c, e, l in i[key]]
                if self.o["brief"]:
                    out.append({"ifname": i["name"], "operstate": i["state"], "addr_info": ai})
                    continue
                d = self._link_obj(i, False)
                if self.o["stats"]:
                    d["stats64"] = self._stats(i)
                d["addr_info"] = ai
                out.append(d)
            self._jout(out)

        def o_link(self, a):
            if not getattr(self, "_json", False) or not self.is_show(a):
                return super().o_link(a)
            ifs = self.pick(a)
            if ifs is None:
                return
            out = []
            for i in ifs:
                if self.o["brief"]:
                    out.append({"ifname": i["name"], "operstate": i["state"], "address": i["mac"],
                                "flags": i["flags"].split(",")})
                    continue
                d = self._link_obj(i, True)
                if self.o["stats"]:
                    d["stats64"] = self._stats(i)
                out.append(d)
            self._jout(out)

        def o_route(self, a):
            if not getattr(self, "_json", False):
                return super().o_route(a)
            if a and a[0] == "get":
                tgt = a[1] if len(a) > 1 else ""
                if not re.match(r"^\d+\.\d+\.\d+\.\d+$", tgt) and tgt != "localhost":
                    return super().o_route(a)
                ip, gw = self.ipaddr(), self.gateway()
                if tgt.startswith("127.") or tgt == "localhost":
                    d = {"type": "local", "dst": tgt, "dev": "lo", "prefsrc": "127.0.0.1"}
                elif tgt == ip:
                    d = {"type": "local", "dst": ip, "dev": "lo", "prefsrc": ip}
                elif tgt.rsplit(".", 1)[0] == ip.rsplit(".", 1)[0]:
                    d = {"dst": tgt, "dev": "eth0", "prefsrc": ip}
                else:
                    d = {"dst": tgt, "gateway": gw, "dev": "eth0", "prefsrc": ip}
                d.update({"flags": [], "uid": self.uid, "cache": [] if d.get("type") != "local" else ["local"]})
                return self._jout([d])
            if not self.is_show(a) or a and "table" in a:
                return super().o_route(a)
            self._jout([_route_json(r) for r in self.routes(self.o["fam"] or 4)])

        def o_neighbour(self, a):
            if not getattr(self, "_json", False) or not self.is_show(a):
                return super().o_neighbour(a)
            gw = self.gateway()
            m = SX._md5("neigh" + gw)
            mac = "42:%s:%s:%s:%s:%s" % (m[0:2], m[2:4], m[4:6], m[6:8], m[8:10])
            out = []
            if self.o["fam"] != 6:
                out.append({"dst": gw, "dev": "eth0", "lladdr": mac, "state": ["REACHABLE"]})
            if self.o["fam"] != 4:
                out.append({"dst": self.ll6().split("::")[0] + "::1", "dev": "eth0", "lladdr": mac, "router": None,
                            "state": ["STALE"]})
            self._jout(out)

        def o_rule(self, a):
            if not getattr(self, "_json", False) or not self.is_show(a):
                return super().o_rule(a)
            r = [{"priority": 0, "src": "all", "table": "local"}, {"priority": 32766, "src": "all", "table": "main"}]
            if self.o["fam"] != 6:
                r.append({"priority": 32767, "src": "all", "table": "default"})
            self._jout(r)

    Command_ip.__name__ = "Command_ip"
    SX.Command_ip = Command_ip
    for p in ("ip", "/usr/bin/ip", "/bin/ip", "/usr/sbin/ip", "/sbin/ip"):
        commands[p] = Command_ip
        if SX.commands.get(p) is not None:
            SX.commands[p] = Command_ip


# =========================================================================================== 5. openssl
_SBOX = None


def _aes_tables():
    global _SBOX
    if _SBOX is None:
        sbox = [0] * 256
        p = q = 1
        while True:
            p = p ^ ((p << 1) & 0xff) ^ (0x1b if p & 0x80 else 0)
            q ^= q << 1
            q ^= q << 2
            q ^= q << 4
            q &= 0xff
            if q & 0x80:
                q ^= 0x09
            x = q ^ ((q << 1) | (q >> 7)) & 0xff ^ ((q << 2) | (q >> 6)) & 0xff ^ ((q << 3) | (q >> 5)) & 0xff \
                ^ ((q << 4) | (q >> 4)) & 0xff
            sbox[p] = (x ^ 0x63) & 0xff
            if p == 1:
                break
        sbox[0] = 0x63
        inv = [0] * 256
        for i, v in enumerate(sbox):
            inv[v] = i
        _SBOX = (sbox, inv)
    return _SBOX


def _xt(a):
    return ((a << 1) ^ 0x1b) & 0xff if a & 0x80 else a << 1


def _mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xt(a)
        b >>= 1
    return r


class _AES:
    def __init__(self, key: bytes):
        sbox, _ = _aes_tables()
        nk = len(key) // 4
        self.nr = nk + 6
        w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
        rcon = 1
        for i in range(nk, 4 * (self.nr + 1)):
            t = list(w[i - 1])
            if i % nk == 0:
                t = [sbox[b] for b in t[1:] + t[:1]]
                t[0] ^= rcon
                rcon = _xt(rcon)
            elif nk > 6 and i % nk == 4:
                t = [sbox[b] for b in t]
            w.append([w[i - nk][j] ^ t[j] for j in range(4)])
        self.rk = [sum(w[r * 4:r * 4 + 4], []) for r in range(self.nr + 1)]

    def enc(self, blk: bytes) -> bytes:
        sbox, _ = _aes_tables()
        s = [b ^ k for b, k in zip(blk, self.rk[0])]
        for r in range(1, self.nr + 1):
            s = [sbox[b] for b in s]
            s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]
            if r != self.nr:
                n = []
                for c in range(4):
                    a = s[4 * c:4 * c + 4]
                    n += [_xt(a[0]) ^ _xt(a[1]) ^ a[1] ^ a[2] ^ a[3], a[0] ^ _xt(a[1]) ^ _xt(a[2]) ^ a[2] ^ a[3],
                          a[0] ^ a[1] ^ _xt(a[2]) ^ _xt(a[3]) ^ a[3], _xt(a[0]) ^ a[0] ^ a[1] ^ a[2] ^ _xt(a[3])]
                s = n
            s = [b ^ k for b, k in zip(s, self.rk[r])]
        return bytes(s)

    def dec(self, blk: bytes) -> bytes:
        _, inv = _aes_tables()
        s = [b ^ k for b, k in zip(blk, self.rk[self.nr])]
        for r in range(self.nr - 1, -1, -1):
            s = [s[(i - 4 * (i % 4)) % 16] for i in range(16)]
            s = [inv[b] for b in s]
            s = [b ^ k for b, k in zip(s, self.rk[r])]
            if r:
                n = []
                for c in range(4):
                    a = s[4 * c:4 * c + 4]
                    n += [_mul(a[0], 14) ^ _mul(a[1], 11) ^ _mul(a[2], 13) ^ _mul(a[3], 9),
                          _mul(a[0], 9) ^ _mul(a[1], 14) ^ _mul(a[2], 11) ^ _mul(a[3], 13),
                          _mul(a[0], 13) ^ _mul(a[1], 9) ^ _mul(a[2], 14) ^ _mul(a[3], 11),
                          _mul(a[0], 11) ^ _mul(a[1], 13) ^ _mul(a[2], 9) ^ _mul(a[3], 14)]
                s = n
        return bytes(s)


def cbc(key, iv, data, decrypt=False):
    a = _AES(key)
    out, prev = bytearray(), iv
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        if decrypt:
            out += bytes(x ^ y for x, y in zip(a.dec(blk), prev))
            prev = blk
        else:
            prev = a.enc(bytes(x ^ y for x, y in zip(blk, prev)))
            out += prev
    return bytes(out)


_OID_SHORT = {"countryName": "C", "stateOrProvinceName": "ST", "localityName": "L", "organizationName": "O",
              "organizationalUnitName": "OU", "commonName": "CN", "emailAddress": "emailAddress",
              "serialNumber": "serialNumber", "domainComponent": "DC", "businessCategory": "businessCategory",
              "jurisdictionCountryName": "jurisdictionC", "givenName": "GN", "surname": "SN"}


def _dn(rdns, rfc2253=False):
    parts = []
    for rdn in rdns:
        for k, v in rdn:
            parts.append((_OID_SHORT.get(k, k), v))
    if rfc2253:
        return ",".join(f"{k}={v.replace(',', chr(92) + ',')}" for k, v in reversed(parts))
    return ", ".join(f"{k} = {v}" for k, v in parts)


def _install_openssl():
    from cowrie.commands import sysextra as SX
    Base = SX.Command_openssl
    VER = getattr(SX, "OPENSSL_VER", "OpenSSL 3.0.20 7 Apr 2026")

    class Command_openssl(Base):
        def run(self):
            a = list(self.args)
            sub = a[0] if a else ""
            try:
                if sub == "x509":
                    return self.x509(a[1:])
                if sub == "enc" or sub.startswith("aes-") and sub.endswith("-cbc"):
                    rest = a[1:] if sub == "enc" else ["-" + sub] + a[1:]
                    if sub == "enc" and ("-base64" in rest or "-a" in rest) and \
                            not any(re.match(r"^-(aes|des|bf|camellia|chacha|rc|sm4|aria|cast|seed)", x) for x in rest):
                        return super().run()
                    return self.enc(rest)
                if sub == "speed":
                    return self.speed(a[1:])
                if sub == "genrsa":
                    return self.genrsa(a[1:])
                if sub == "list":
                    return self.list_(a[1:])
            except Exception as e:  # never a traceback in the session
                _log(f"openssl {sub}: {e!r}")
            return super().run()

        # ---- x509
        def x509(self, a):
            inf, out_f, noout, inform, nameopt, actions, md = None, None, False, "PEM", "", [], "sha1"
            i = 0
            while i < len(a):
                x = a[i]
                nxt = a[i + 1] if i + 1 < len(a) else None
                if x == "-in" and nxt is not None:
                    inf, i = nxt, i + 1
                elif x == "-out" and nxt is not None:
                    out_f, i = nxt, i + 1
                elif x == "-inform" and nxt is not None:
                    inform, i = nxt.upper(), i + 1
                elif x == "-nameopt" and nxt is not None:
                    nameopt, i = nxt, i + 1
                elif x == "-noout":
                    noout = True
                elif x in ("-subject", "-issuer", "-dates", "-startdate", "-enddate", "-serial", "-fingerprint", "-hash",
                           "-subject_hash", "-issuer_hash", "-email", "-text", "-pubkey", "-modulus", "-purpose",
                           "-ocsp_uri", "-ext"):
                    actions.append(x)
                    if x == "-ext" and nxt is not None:
                        i += 1
                elif x[1:] in ("sha1", "sha256", "sha384", "sha512", "md5", "sha224"):
                    md = x[1:]
                elif x in ("-help", "--help"):
                    self.errorWrite("Usage: x509 [options]\n\nValid options are:\n -help                      Display this summary\n"
                                    " -in infile                 Certificate input, or CSR input file with -req (default stdin)\n"
                                    " -noout                     No output (except for printing as requested)\n")
                    return
                elif x.startswith("-") and x not in ("-checkend", "-days") or x in ("-checkend", "-days") and nxt is None:
                    self.errorWrite(f"x509: Unknown option: {x}\nx509: Use -help for summary.\n")
                    self.exit_code = 1
                    return
                elif x in ("-checkend", "-days"):
                    i += 1
                i += 1
            if inf is None:
                raw = bytes(self.input_data or b"")
                src = "stdin"
            else:
                p = self.ap(inf)
                n = self.node(p)
                raw = self.read(p) if n is not None and n[A_TYPE] == F.T_FILE else None
                src = inf
                if raw is None:
                    self.errorWrite(f"Could not open file or uri for loading certificate from {inf}\n"
                                    "40F7A0D1BE7F0000:error:16000069:STORE routines:ossl_store_get0_loader_int:unregistered "
                                    "scheme:../crypto/store/store_register.c:237:scheme=file\n"
                                    "40F7A0D1BE7F0000:error:80000002:system library:file_open:"
                                    + ("No such file or directory" if n is None else "Permission denied" if n[A_TYPE] == F.T_FILE
                                       else "Is a directory")
                                    + f":../providers/implementations/storemgmt/file_store.c:268:calling stat({inf})\n"
                                    "Unable to load certificate\n")
                    self.exit_code = 1
                    return
            der = None
            if inform == "DER":
                der = raw if raw[:1] == b"\x30" else None
            else:
                m = re.search(rb"-----BEGIN (?:TRUSTED |X509 )?CERTIFICATE-----(.+?)-----END (?:TRUSTED |X509 )?CERTIFICATE-----",
                              raw, re.S)
                if m:
                    try:
                        der = _b64.b64decode(b"".join(m.group(1).split()))
                    except Exception:
                        der = None
            info = self._decode(der) if der else None
            if info is None:
                self.errorWrite(f"Could not read certificate from {src if inf else '<stdin>'}\nUnable to load certificate\n")
                self.exit_code = 1
                return
            rfc = "RFC2253" in nameopt.upper()
            lines = []
            for x in actions:
                if x == "-subject":
                    lines.append("subject=" + _dn(info["subject"], rfc))
                elif x == "-issuer":
                    lines.append("issuer=" + _dn(info["issuer"], rfc))
                elif x == "-dates":
                    lines += ["notBefore=" + info["notBefore"], "notAfter=" + info["notAfter"]]
                elif x == "-startdate":
                    lines.append("notBefore=" + info["notBefore"])
                elif x == "-enddate":
                    lines.append("notAfter=" + info["notAfter"])
                elif x == "-serial":
                    lines.append("serial=" + info["serialNumber"])
                elif x == "-fingerprint":
                    h = hashlib.new(md, der).hexdigest().upper()
                    lab = "SHA1" if md == "sha1" else md
                    lines.append(f"{lab} Fingerprint=" + ":".join(h[i:i + 2] for i in range(0, len(h), 2)))
                elif x in ("-hash", "-subject_hash"):
                    lines.append(self._hash(inf) or hashlib.sha1(der).hexdigest()[:8])
                elif x == "-issuer_hash":
                    lines.append(self._hash(inf) if info["subject"] == info["issuer"] else hashlib.sha1(der[:64]).hexdigest()[:8])
                elif x == "-email":
                    pass
                elif x in ("-text", "-pubkey", "-modulus", "-purpose", "-ocsp_uri", "-ext"):
                    pass
            pem = b""
            if not noout:
                b = _b64.b64encode(der).decode()
                pem = ("-----BEGIN CERTIFICATE-----\n" + "".join(b[i:i + 64] + "\n" for i in range(0, len(b), 64))
                       + "-----END CERTIFICATE-----\n").encode()
            text = ("\n".join(lines) + "\n").encode() if lines else b""
            if out_f:
                self.write(text.decode())
                self.put_file(self.ap(out_f), pem)
            else:
                self.write((text + pem).decode())

        def _hash(self, inf):
            """the c_rehash name of the same file in /etc/ssl/certs (= X509_NAME_hash)."""
            if not inf:
                return None
            try:
                target = posixpath.basename(self.ap(inf))
                tree = self.fs.getfile("/etc/ssl/certs")
                for c in tree[A_CONTENTS] or []:
                    if re.match(r"^[0-9a-f]{8}\.\d$", c[A_NAME]) and c[A_TYPE] == F.T_LINK and \
                            posixpath.basename(c[A_TARGET] or "") == target:
                        return c[A_NAME][:8]
            except Exception:
                pass
            return None

        def _decode(self, der):
            import ssl
            import tempfile
            pem = ("-----BEGIN CERTIFICATE-----\n" + _b64.encodebytes(der).decode() + "-----END CERTIFICATE-----\n")
            fd, tmp = tempfile.mkstemp(suffix=".pem")
            try:
                with os.fdopen(fd, "w") as f:
                    f.write(pem)
                d = ssl._ssl._test_decode_cert(tmp)
            except Exception:
                return None
            finally:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
            return d

        # ---- enc
        def enc(self, a):
            cipher, dec, b64, pw, inf, outf, pbkdf2, it, md, salt_opt, nosalt, p_out = None, False, False, None, None, \
                None, False, None, "sha256", None, False, False
            i = 0
            while i < len(a):
                x = a[i]
                nxt = a[i + 1] if i + 1 < len(a) else None
                if x in ("-d", "-decrypt"):
                    dec = True
                elif x == "-e":
                    dec = False
                elif x in ("-a", "-base64"):
                    b64 = True
                elif x == "-A":
                    pass
                elif x == "-k" and nxt is not None:
                    pw, i = nxt, i + 1
                elif x == "-pass" and nxt is not None:
                    i += 1
                    if nxt.startswith("pass:"):
                        pw = nxt[5:]
                    elif nxt.startswith("env:"):
                        pw = self.environ.get(nxt[4:])
                        if pw is None:
                            self.errorWrite(f"Can't read environment variable {nxt[4:]}\nError getting password\n")
                            self.exit_code = 1
                            return
                    elif nxt.startswith("file:"):
                        d = self.read(self.ap(nxt[5:]))
                        if d is None:
                            self.errorWrite(f"Can't open file {nxt[5:]}\nError getting password\n")
                            self.exit_code = 1
                            return
                        pw = d.decode("latin-1").split("\n")[0]
                    else:
                        self.errorWrite(f"Invalid password argument, missing ':' within the first 5 chars\nError getting password\n")
                        self.exit_code = 1
                        return
                elif x == "-in" and nxt is not None:
                    inf, i = nxt, i + 1
                elif x == "-out" and nxt is not None:
                    outf, i = nxt, i + 1
                elif x == "-pbkdf2":
                    pbkdf2 = True
                elif x == "-iter" and nxt is not None:
                    it, pbkdf2, i = int(nxt) if nxt.isdigit() else 10000, True, i + 1
                elif x == "-md" and nxt is not None:
                    md, i = nxt.lower(), i + 1
                elif x == "-S" and nxt is not None:
                    salt_opt, i = nxt, i + 1
                elif x == "-nosalt":
                    nosalt = True
                elif x == "-p":
                    p_out = True
                elif x == "-P":
                    p_out = "only"
                elif x.startswith("-") and len(x) > 1:
                    c = x[1:].lower()
                    if re.match(r"^aes-?(128|192|256)(-cbc)?$", c) or c in ("aes128", "aes192", "aes256"):
                        cipher = int(re.search(r"(128|192|256)", c).group(1))
                    elif re.match(r"^(aes|des|des3|des-ede3|bf|camellia|chacha20|rc4|rc2|sm4|aria|cast5|seed)", c):
                        self.errorWrite(f"enc: Unknown cipher: {c}\nenc: Use -help for summary.\n"
                                        "40F79610AD790000:error:0308010C:digital envelope routines:inner_evp_generic_fetch:"
                                        f"unsupported:../crypto/evp/evp_fetch.c:386:Global default library context, Algorithm "
                                        f"({c} : 0), Properties (<null>)\n" if not re.match(r"^(aes-(128|192|256)-(ecb|ctr|cfb|ofb|gcm)|des3|des-ede3-cbc|chacha20|bf-cbc|camellia-256-cbc)$", c)
                                        else f"enc: {c}: cipher mode not supported on this build\n")
                        self.exit_code = 1
                        return
                    else:
                        self.errorWrite(f"enc: Unknown option: {x}\nenc: Use -help for summary.\n")
                        self.exit_code = 1
                        return
                i += 1
            if cipher is None:
                data = self._input(inf)
                if data is None:
                    return
                return self._emit(data, b64 and not dec, outf, decode=b64 and dec)
            if pw is None:
                self.errorWrite(f"enter AES-{cipher}-CBC {'de' if dec else 'en'}cryption password:\nbad password read\n")
                self.exit_code = 1
                return
            data = self._input(inf)
            if data is None:
                return
            if not pbkdf2 and not p_out:
                self.errorWrite("*** WARNING : deprecated key derivation used.\nUsing -iter or -pbkdf2 would be better.\n")
            if dec:
                if b64:
                    try:
                        data = _b64.b64decode(b"".join(data.split()), validate=False)
                    except Exception:
                        data = b""
                if nosalt:
                    salt = b""
                elif data[:8] == b"Salted__" and len(data) >= 16:
                    salt, data = data[8:16], data[16:]
                else:
                    self.errorWrite("bad magic number\n" if data else "error reading input file\n")
                    self.exit_code = 1
                    return
            else:
                salt = b"" if nosalt else (bytes.fromhex(salt_opt.ljust(16, "0")[:16]) if salt_opt
                                            else random.SystemRandom().randbytes(8))
            klen = cipher // 8
            hn = md if md in hashlib.algorithms_available else "sha256"
            if pbkdf2:
                km = hashlib.pbkdf2_hmac(hn, pw.encode(), salt, it or 10000, klen + 16)
            else:
                km, prev = b"", b""
                while len(km) < klen + 16:
                    prev = hashlib.new(hn, prev + pw.encode() + salt).digest()
                    km += prev
            key, iv = km[:klen], km[klen:klen + 16]
            if p_out:
                self.write((f"salt={salt.hex().upper()}\n" if salt else "") + f"key={key.hex().upper()}\niv ={iv.hex().upper()}\n")
                if p_out == "only":
                    return
            if len(data) > (1 << 20):
                data = data[:1 << 20]
            if dec:
                if not data or len(data) % 16:
                    self.errorWrite("bad decrypt\n40972874987C0000:error:1C80006B:Provider routines:ossl_cipher_generic_block_final:"
                                    "wrong final block length:../providers/implementations/ciphers/ciphercommon.c:443:\n")
                    self.exit_code = 1
                    return
                pt = cbc(key, iv, data, True)
                pad = pt[-1]
                if not 1 <= pad <= 16 or pt[-pad:] != bytes([pad]) * pad:
                    self.errorWrite("bad decrypt\n40972874987C0000:error:1C800064:Provider routines:ossl_cipher_unpadblock:"
                                    "bad decrypt:../providers/implementations/ciphers/ciphercommon_block.c:124:\n")
                    self.exit_code = 1
                    return
                return self._emit(pt[:-pad], False, outf)
            pad = 16 - len(data) % 16
            ct = cbc(key, iv, data + bytes([pad]) * pad)
            return self._emit((b"Salted__" + salt if salt else b"") + ct, b64, outf)

        def _input(self, inf):
            if inf is None:
                return bytes(self.input_data or b"")
            p = self.ap(inf)
            d = self.read(p)
            if d is None:
                n = self.node(p)
                self.errorWrite(f"Can't open \"{inf}\" for reading, "
                                f"{'No such file or directory' if n is None else 'Permission denied' if n[A_TYPE] == F.T_FILE else 'Is a directory'}\n"
                                f"40E7B2D9A27F0000:error:80000002:system library:BIO_new_file:"
                                f"{'No such file or directory' if n is None else 'Permission denied'}:../crypto/bio/bss_file.c:67:"
                                f"calling fopen({inf}, rb)\n40E7B2D9A27F0000:error:10000080:BIO routines:BIO_new_file:no such file:"
                                "../crypto/bio/bss_file.c:75:\n")
                self.exit_code = 1
                return None
            return d

        def _emit(self, data, b64, outf, decode=False):
            if decode:
                try:
                    data = _b64.b64decode(b"".join(data.split()))
                except Exception:
                    data = b""
            if b64:
                s = _b64.b64encode(data).decode()
                data = "".join(s[i:i + 64] + "\n" for i in range(0, len(s), 64)).encode()
            if outf:
                if not self.put_file(self.ap(outf), data):
                    self.errorWrite(f"Can't open \"{outf}\" for writing, Permission denied\n")
                    self.exit_code = 1
                return
            if hasattr(self, "writeBytes"):
                self.writeBytes(data)
            else:
                self.write(data.decode("latin-1"))

        # ---- speed
        _RATE = {"md5": 380e6, "sha1": 520e6, "sha256": 240e6, "sha512": 330e6, "aes-128-cbc": 560e6,
                 "aes-256-cbc": 410e6, "rsa2048": 0, "sha384": 330e6}

        def speed(self, a):
            secs, algs, i = 3, [], 0
            while i < len(a):
                x = a[i]
                if x == "-seconds" and i + 1 < len(a):
                    secs = max(1, int(a[i + 1]) if a[i + 1].isdigit() else 3)
                    i += 1
                elif x == "-evp" and i + 1 < len(a):
                    algs.append(a[i + 1].lower())
                    i += 1
                elif x.startswith("-"):
                    pass
                else:
                    algs.append(x.lower())
                i += 1
            algs = [x for x in algs if x in self._RATE and x != "rsa2048"] or ["md5", "sha1", "sha256", "sha512"]
            bad = [x for x in a if not x.startswith("-") and not x.isdigit() and x.lower() not in self._RATE]
            if bad:
                self.errorWrite(f"speed: Unknown algorithm {bad[0]}\n")
                self.exit_code = 1
                return
            sizes = (16, 64, 256, 1024, 8192, 16384)
            steps = [(al, sz) for al in algs for sz in sizes]
            rnd = random.Random()
            res = {}
            self._speed_state = (steps, secs, rnd, res, algs, sizes)
            self._speed_step(0)
            return True

        def _speed_step(self, k):
            steps, secs, rnd, res, algs, sizes = self._speed_state
            if k > 0:
                al, sz = steps[k - 1]
                eff = self._RATE[al] * (sz / (sz + 120.0)) * rnd.uniform(0.93, 1.03) * 0.92
                cnt = int(eff * secs / sz)
                t = secs - rnd.uniform(0.0, 0.03)
                res[(al, sz)] = cnt * sz / t / 1000.0
                self.write(f"{cnt} {al}'s in {t:.2f}s\n")
            if k < len(steps):
                al, sz = steps[k]
                self.write(f"Doing {al} for {secs}s on {sz} size blocks: ")
                self.callLater(secs, self._speed_step, k + 1)
                return
            v = VER.split()[1] if len(VER.split()) > 1 else "3.0.20"
            self.write(f"version: {v}\nbuilt on: Tue Apr  7 18:21:44 2026 UTC\noptions: bn(64,64)\n"
                       "compiler: gcc -fPIC -pthread -m64 -Wa,--noexecstack -Wall -fzero-call-used-regs=used-gpr "
                       "-DOPENSSL_TLS_SECURITY_LEVEL=2 -Wa,--noexecstack -g -O2 -ffile-prefix-map=/build/reproducible-path/"
                       f"openssl-{v}=. -fstack-protector-strong -Wformat -Werror=format-security -DOPENSSL_USE_NODELETE "
                       "-DL_ENDIAN -DOPENSSL_PIC -DOPENSSL_BUILDING_OPENSSL -DNDEBUG -Wdate-time -D_FORTIFY_SOURCE=2\n"
                       "CPUINFO: OPENSSL_ia32cap=0xfeda32235f8bffff:0x21cbfbb\n"
                       "The 'numbers' are in 1000s of bytes per second processed.\n"
                       "type             16 bytes     64 bytes    256 bytes   1024 bytes   8192 bytes  16384 bytes\n")
            for al in algs:
                self.write(f"{al:<13}" + "".join(f"{res[(al, s)]:12.2f}k" for s in sizes) + "\n")
            self.exit()

        # ---- genrsa
        def genrsa(self, a):
            bits, outf, i = 2048, None, 0
            while i < len(a):
                x = a[i]
                if x == "-out" and i + 1 < len(a):
                    outf, i = a[i + 1], i + 1
                elif x.isdigit():
                    bits = int(x)
                elif x in ("-aes128", "-aes256", "-des3", "-passout", "-quiet", "-verbose", "-3", "-f4", "-traditional"):
                    if x == "-passout":
                        i += 1
                else:
                    self.errorWrite(f"genrsa: Unknown option: {x}\ngenrsa: Use -help for summary.\n")
                    self.exit_code = 1
                    return
                i += 1
            if bits < 512 or bits > 4096:
                self.errorWrite(f"Warning: It is not recommended to use more than 16384 bit for RSA keys.\n"
                                if bits > 4096 else "genrsa: Error generating RSA key\n")
                if bits < 512:
                    self.exit_code = 1
                    return
                bits = min(bits, 4096)
            der = _rsa_pkcs8(bits)
            b = _b64.b64encode(der).decode()
            pem = "-----BEGIN PRIVATE KEY-----\n" + "".join(b[j:j + 64] + "\n" for j in range(0, len(b), 64)) + \
                "-----END PRIVATE KEY-----\n"
            delay = {512: 0.05, 1024: 0.3, 2048: 1.6, 3072: 5.0, 4096: 11.0}.get(bits, 1.0) * random.uniform(0.6, 1.8)
            self.callLater(delay, self._gen_done, pem, outf)
            return True

        def _gen_done(self, pem, outf):
            if outf:
                self._emit(pem.encode(), False, outf)
            else:
                self.write(pem)
            self.exit()

        def list_(self, a):
            if "-digest-algorithms" in a:
                self.write(_data()["digests"])
                return
            if "-digest-commands" in a:
                self.write("blake2b512        blake2s256        md4               md5               \nrmd160            "
                           "sha1              sha224            sha256            \nsha3-224          sha3-256          "
                           "sha3-384          sha3-512          \nsha384            sha512            sha512-224        "
                           "sha512-256        \nshake128          shake256          sm3               \n")
                return
            if "-cipher-commands" in a:
                self.write("aes-128-cbc       aes-128-ecb       aes-192-cbc       aes-192-ecb       \naes-256-cbc       "
                           "aes-256-ecb       aria-128-cbc      aria-128-cfb      \nbase64            bf                "
                           "bf-cbc            bf-cfb            \ncamellia-128-cbc  camellia-128-ecb  camellia-192-cbc  "
                           "camellia-192-ecb  \ncamellia-256-cbc  camellia-256-ecb  cast              cast-cbc          \n"
                           "des               des-cbc           des-ede           des-ede-cbc       \ndes-ede3          "
                           "des-ede3-cbc      des3              rc2               \nrc4               seed              "
                           "sm4-cbc           zlib              \n")
                return
            return super().run()

    Command_openssl.__name__ = "Command_openssl"
    SX.Command_openssl = Command_openssl
    for p in ("openssl", "/usr/bin/openssl"):
        commands[p] = Command_openssl
        if SX.commands.get(p) is not None:
            SX.commands[p] = Command_openssl


def _is_prime(n, rnd):
    if n < 4:
        return n in (2, 3)
    for p in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(24):
        x = pow(rnd.randrange(2, n - 2), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der(tag, body):
    return bytes([tag]) + _der_len(len(body)) + body


def _dint(v):
    b = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big")
    return _der(0x02, b)


def _rsa_pkcs8(bits: int) -> bytes:
    rnd = random.SystemRandom()
    e = 65537
    while True:
        ps = []
        for _ in range(2):
            while True:
                c = rnd.getrandbits(bits // 2) | (3 << (bits // 2 - 2)) | 1
                if (c - 1) % e and _is_prime(c, rnd):
                    ps.append(c)
                    break
        p, q = max(ps), min(ps)
        n = p * q
        if p != q and n.bit_length() == bits:
            break
    lam = (p - 1) * (q - 1)
    d = pow(e, -1, lam)
    rsa = _der(0x30, b"".join(_dint(x) for x in (0, n, e, d, p, q, d % (p - 1), d % (q - 1), pow(q, -1, p))))
    alg = _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d010101")) + b"\x05\x00")
    return _der(0x30, _dint(0) + alg + _der(0x04, rsa))


for _f in (_data, _kernel_tree, _install_text, _install_reads, _fix_pysizes, _install_file, _install_ls, _install_ip,
           _install_openssl):
    try:
        _f()
    except Exception:  # pragma: no cover
        import traceback
        _log(f"{_f.__name__} failed: {traceback.format_exc()}")
