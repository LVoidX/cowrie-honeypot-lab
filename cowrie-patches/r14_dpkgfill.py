"""lab round 14: every path the fake dpkg database lists exists in the fake filesystem.

Audit: 775 .list entries of 22 packages had no file behind them (`dpkg -L zstd` named /usr/bin/zstd, `ls` said
No such file, `zstd` was "command not found"; man-db's man pages/locales, needrestart, xfsprogs, smartmontools,
ifupdown, apt-listchanges, ...).
 * r14_dpkgfill.json.gz (next to this file) = the missing entries with the metadata of the real Debian 12 packages
   (type, mode, owner, size, symlink target; contents of small text files: /etc configs, cron files, apparmor
   profiles, scripts) taken from the .debs in a real bookworm container. Added to the shared honeyfs tree at import,
   dated like the package's /var/lib/dpkg/info/<pkg>.list (= its install time). Existing nodes are never touched.
 * The new executables get commands: zstd/unzstd/zstdcat/zstdmt/pzstd (writes valid zstd frames, reads its own +
   gzip input), pigz/unpigz (real gzip), parted/partprobe (-l/print with the disktools layout, interactive prompt),
   smartctl/smartd (QEMU disk without SMART), needrestart (list/batch mode); the rest fall back to binstubs'
   Command_stub. sbin tools are registered like r14_disktools (r14_pathfix keeps them off a non-root PATH).
Installed as src/cowrie/commands/r14_dpkgfill.py (+ r14_dpkgfill.json.gz), in command_modules before "netfw".
"""
from __future__ import annotations

import gzip as _gzip
import json as _json
import os
import posixpath
import re
import struct
import time

from cowrie.core.config import CowrieConfig
from cowrie.shell import fs as F
from cowrie.commands import binstubs as BS

commands: dict = {}

_DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "r14_dpkgfill.json.gz")
HELP: dict = {}
ADDED: dict = {}          # path as written in the .list -> package
NEW_EXEC: dict = {}       # "/usr/bin/x" or "/usr/sbin/x" -> (package, link target or None)


def _child(d, name):
    for c in d[F.A_CONTENTS] or []:
        if c[F.A_NAME] == name:
            return c
    return None


def _dir(tree, path, t, create=True, depth=0):
    """Directory node for an absolute path, following symlinked components (/sbin -> usr/sbin)."""
    n, cur = tree, ""
    parts = [x for x in path.split("/") if x]
    for i, part in enumerate(parts):
        c = _child(n, part)
        if c is None:
            if not create:
                return None
            c = [part, F.T_DIR, 0, 0, 4096, 0o40755, t, [], None, None]
            n[F.A_CONTENTS].append(c)
        elif c[F.A_TYPE] == F.T_LINK:
            if depth > 8:
                return None
            tgt = c[F.A_TARGET] or ""
            full = tgt if tgt.startswith("/") else posixpath.normpath(posixpath.join(cur or "/", tgt))
            return _dir(tree, posixpath.join(full, *parts[i + 1:]) if parts[i + 1:] else full, t, create, depth + 1)
        elif c[F.A_TYPE] != F.T_DIR:
            return None
        cur += "/" + part
        n = c
    return n


def _real_dir(path: str) -> str:
    for a, b in (("/bin/", "/usr/bin/"), ("/sbin/", "/usr/sbin/"), ("/lib/", "/usr/lib/"), ("/lib64/", "/usr/lib64/")):
        if path.startswith(a):
            return b + path[len(a):]
    return path


def _fill():
    from cowrie.core import honeyfs

    with _gzip.open(_DATA, "rb") as f:
        data = _json.loads(f.read().decode("utf-8"))
    HELP.update(data.pop("_help", {}))
    tree = honeyfs.get_tree()
    info = _dir(tree, "/var/lib/dpkg/info", 0, create=False)
    if info is None:
        return
    dflt = info[F.A_CTIME] or 1742026377.0
    for pkg, rows in data.items():
        ln = _child(info, pkg + ".list")
        t = float(ln[F.A_CTIME]) if ln is not None and ln[F.A_CTIME] else dflt
        for path, typ, mode, uid, gid, size, extra in sorted(rows, key=lambda r: (r[0].count("/"), r[0])):
            parent = _dir(tree, posixpath.dirname(path), t)
            if parent is None:
                continue
            name = posixpath.basename(path)
            if _child(parent, name) is not None:
                continue
            if typ == "d":
                node = [name, F.T_DIR, uid, gid, 4096, mode, t, [], None, None]
            elif typ == "l":
                node = [name, F.T_LINK, uid, gid, len(extra), mode, t, [], extra, None]
            else:
                body = extra.encode("utf-8") if isinstance(extra, str) else None
                node = [name, F.T_FILE, uid, gid, len(body) if body is not None else size, mode, t, body, None, None]
            parent[F.A_CONTENTS].append(node)
            ADDED[path] = pkg
            rp = _real_dir(path)
            if posixpath.dirname(rp) in ("/usr/bin", "/usr/sbin") and (typ == "l" or mode & 0o111):
                NEW_EXEC[rp] = (pkg, extra if typ == "l" else None)


try:
    _fill()
except Exception:
    import traceback
    from twisted.python import log
    log.msg("r14_dpkgfill fill failed: " + traceback.format_exc())


def _kernel() -> str:
    return CowrieConfig.get("shell", "kernel_version", fallback="6.1.0-46-amd64")


def _opts(args, with_value=()):
    """-> (short flag chars, long names, {opt: value}, operands); short options cluster like getopt."""
    sh, lg, val, names = [], [], {}, []
    a = list(args)
    i = 0
    while i < len(a):
        x = a[i]
        if x == "--":
            names += a[i + 1:]
            break
        if x.startswith("--") and len(x) > 2:
            k, _, v = x[2:].partition("=")
            lg.append(k)
            if k in with_value:
                if not _ and i + 1 < len(a):
                    i += 1
                    v = a[i]
                val[k] = v
        elif x.startswith("-") and len(x) > 1:
            j = 1
            while j < len(x):
                ch = x[j]
                if ch in with_value:
                    v = x[j + 1:]
                    if not v and i + 1 < len(a):
                        i += 1
                        v = a[i]
                    val[ch] = v
                    sh.append(ch)
                    break
                sh.append(ch)
                j += 1
        else:
            names.append(x)
        i += 1
    return sh, lg, val, names


# ================================================================================================ zstd 1.5.4
ZSTD_BANNER = "*** Zstandard CLI (64-bit) v1.5.4, by Yann Collet ***\n"
ZSTD_SUFFIXES = (".zst", ".tzst", ".gz", ".tgz", ".lzma", ".xz", ".txz", ".lz4", ".tlz4")


def zstd_frame(data: bytes) -> bytes:
    """A valid zstd frame (single segment, raw blocks, content size, no checksum): real zstd decodes it."""
    n = len(data)
    if n < 256:
        fhd, fcs = 0x20, bytes([n])
    elif n < 65536 + 256:
        fhd, fcs = 0x60, struct.pack("<H", n - 256)
    elif n < 1 << 32:
        fhd, fcs = 0xA0, struct.pack("<I", n)
    else:
        fhd, fcs = 0xE0, struct.pack("<Q", n)
    out = bytearray(b"\x28\xb5\x2f\xfd" + bytes([fhd]) + fcs)
    pos = 0
    while True:
        chunk = data[pos:pos + 131072]
        pos += len(chunk)
        last = pos >= n
        hdr = (len(chunk) << 3) | (1 if last else 0)
        out += struct.pack("<I", hdr)[:3] + chunk
        if last:
            break
    return bytes(out)


def zstd_decode(data: bytes):
    """-> (bytes, None) or (None, error). Raw/RLE blocks only (what zstd_frame writes); gzip input too."""
    if data[:2] == b"\x1f\x8b":
        try:
            return _gzip.decompress(data), None
        except Exception:
            return None, "corrupted"
    out = bytearray()
    p = 0
    if len(data) < 4 or data[:4] != b"\x28\xb5\x2f\xfd":
        return None, "format"
    while p < len(data):
        if data[p:p + 4] != b"\x28\xb5\x2f\xfd":
            if len(data) - p >= 8 and data[p + 1:p + 4] == b"\x2a\x4d\x18" and 0x50 <= data[p] <= 0x5F:
                sz = struct.unpack("<I", data[p + 4:p + 8])[0]
                p += 8 + sz
                continue
            return None, "format"
        p += 4
        if p >= len(data):
            return None, "corrupted"
        fhd = data[p]
        p += 1
        single = fhd & 0x20
        did = (0, 1, 2, 4)[fhd & 3]
        fcsf = fhd >> 6
        if not single:
            p += 1
        p += did
        p += (1 if single else 0, 2, 4, 8)[fcsf] if (fcsf or single) else 0
        while True:
            if p + 3 > len(data):
                return None, "corrupted"
            h = data[p] | (data[p + 1] << 8) | (data[p + 2] << 16)
            p += 3
            last, btype, bsize = h & 1, (h >> 1) & 3, h >> 3
            if btype == 0:
                out += data[p:p + bsize]
                p += bsize
            elif btype == 1:
                out += data[p:p + 1] * bsize
                p += 1
            else:
                return None, "unsupported"
            if last:
                break
        if fhd & 4:
            p += 4
    return bytes(out), None


def _hr(n: int) -> str:
    """zstd UTIL_makeHumanReadableSize as "%6.*f%s"."""
    if n < 1024:
        return f"{n:6d} B"
    v, suf = float(n), ""
    for suf in (" KiB", " MiB", " GiB", " TiB"):
        v /= 1024.0
        if v < 1024:
            break
    prec = 0 if v >= 100 else 1 if v >= 10 else 2
    return f"{v:6.{prec}f}{suf}"


class Command_zstd(BS.Command_stub):
    cmd_name = ""
    pkg = "zstd"

    def run(self):
        n = self.cmd_name
        sh, lg, val, names = _opts(self.args, with_value=("o", "D", "T", "p", "M", "B", "format", "output-dir-flat"))
        quiet = sh.count("q") + (1 if n == "zstdcat" else 0)
        if "V" in sh or "version" in lg:
            self.write("1.5.4\n" if quiet else ZSTD_BANNER)
            return
        if "h" in sh:
            self.write(HELP.get("zstd_h", "").replace("Usage: zstd ", f"Usage: {n} "))
            return
        if "H" in sh or "help" in lg:
            self.write(HELP.get("zstd_H", "").replace("Usage: zstd ", f"Usage: {n} "))
            return
        bad = [x for x in lg if x not in ("decompress", "uncompress", "stdout", "force", "keep", "rm", "quiet",
                                           "verbose", "test", "list", "fast", "ultra", "long", "rsyncable", "no-progress",
                                           "progress", "sparse", "no-sparse", "check", "no-check", "format", "threads",
                                           "output-dir-flat", "adapt", "no-name")]
        if bad:
            self.errorWrite(f"Incorrect parameter: --{bad[0]}\n")
            self.errorWrite(HELP.get("zstd_h", "").replace("Usage: zstd ", f"Usage: {n} ").split("\nOptions:")[0] + "\n")
            self.exit_code = 1
            return
        dec = n in ("unzstd", "zstdcat") or "d" in sh or lg_has(lg, "decompress", "uncompress")
        test = "t" in sh or "test" in lg
        lst = "l" in sh or "list" in lg
        toout = n == "zstdcat" or "c" in sh or "stdout" in lg
        force = n == "zstdcat" or "f" in sh or "force" in lg
        rm = "rm" in lg
        out_name = val.get("o")
        if lst:
            return self.do_list(names)
        if test:
            dec = True
        if not names or names == ["-"]:
            data = self.input_data
            if not data and self.has_pty:
                self.errorWrite("stdin is a console, aborting\n")
                self.exit_code = 1
                return
            data = bytes(data or b"")
            if dec:
                out, err = zstd_decode(data)
                if err:
                    if force and err == "format":
                        self.writeBytes(data)
                        return
                    self.errorWrite(f"zstd: /*stdin*\\: {'unsupported format' if err == 'format' else 'Data corruption detected'} \n")
                    self.exit_code = 1
                    return
                if not test:
                    self._emit(out, out_name, force)
                return
            if not out_name and BS.stdout_tty(self) and not force:
                self.errorWrite("stdout is a console, aborting\n")
                self.exit_code = 1
                return
            self._emit(zstd_frame(data), out_name, force)
            return
        for nm in names:
            p = self.ap(nm)
            node = self.node(p)
            if node is None:
                self.errorWrite(f"zstd: can't stat {nm} : No such file or directory -- ignored \n")
                self.exit_code = 1
                continue
            if node[F.A_TYPE] == F.T_DIR:
                self.errorWrite(f"zstd: {nm} is a directory -- ignored \n")
                self.exit_code = 1
                continue
            data = self.read(p)
            if data is None:
                self.errorWrite(f"zstd: {nm}: Permission denied \n")
                self.exit_code = 1
                continue
            if dec:
                if not toout and not test and not out_name and not nm.endswith(ZSTD_SUFFIXES):
                    self.errorWrite(f"zstd: {nm}: unknown suffix ({'/'.join(ZSTD_SUFFIXES)} expected). Can't derive the "
                                    "output file name. Specify it with -o dstFileName. Ignoring.\n")
                    self.exit_code = 1
                    continue
                out, err = zstd_decode(data)
                if err:
                    if force and toout and err == "format":
                        self.writeBytes(data)
                        continue
                    self.errorWrite(f"zstd: {nm}: {'unsupported format' if err == 'format' else 'Data corruption detected'} \n")
                    self.exit_code = 1
                    continue
                if test:
                    if not quiet:
                        self.errorWrite(f"{nm:<20}: {len(out)} bytes \n")
                    continue
                if toout:
                    self.writeBytes(out)
                    continue
                dst = out_name or (nm[:-4] + ".tar" if nm.endswith((".tzst", ".tgz", ".txz")) else nm.rsplit(".", 1)[0])
                if not self._save(dst, out, node, force):
                    continue
                if not quiet:
                    self.errorWrite(f"{nm:<20}: {len(out)} bytes \n")
            else:
                if nm.endswith(".zst") and not force and not toout:
                    self.errorWrite(f"zstd: {nm} already has .zst suffix -- ignored \n")
                    self.exit_code = 1
                    continue
                out = zstd_frame(data)
                if toout:
                    if BS.stdout_tty(self) and not force:
                        self.errorWrite("stdout is a console, aborting\n")
                        self.exit_code = 1
                        return
                    self.writeBytes(out)
                    continue
                dst = out_name or nm + ".zst"
                if not self._save(dst, out, node, force):
                    continue
                if not quiet:
                    ratio = len(out) * 100.0 / max(len(data), 1)
                    self.errorWrite(f"{nm:<20} :{ratio:6.2f}%   ({_hr(len(data))} => {_hr(len(out))}, {dst}) \n")
            if rm:
                try:
                    self.fs.remove(p)
                except Exception:
                    pass

    def _emit(self, data, out_name, force):
        if out_name:
            self._save(out_name, data, None, force)
        else:
            self.writeBytes(data)

    def _save(self, dst, data, src_node, force) -> bool:
        d = self.ap(dst)
        if self.node(d) is not None and not force:
            self.errorWrite(f"zstd: {dst} already exists; overwrite (y/n) ? Not overwritten  \n")
            self.exit_code = 1
            return False
        if not self.can_create(d):
            self.errorWrite(f"zstd: {dst}: Permission denied \n")
            self.exit_code = 1
            return False
        if self.node(d) is not None:
            try:
                self.fs.remove(d)
            except Exception:
                pass
        mode = src_node[F.A_MODE] if src_node is not None else 0o100644
        if not self.put_file(d, data, mode):
            self.errorWrite(f"zstd: {dst}: Permission denied \n")
            self.exit_code = 1
            return False
        return True

    def do_list(self, names):
        if not names:
            self.errorWrite("zstd: --list does not support reading from standard input \n")
            self.exit_code = 1
            return
        self.write("Frames  Skips  Compressed  Uncompressed  Ratio  Check  Filename\n")
        for nm in names:
            p = self.ap(nm)
            data = self.read(p) if self.node(p) is not None else None
            if data is None:
                self.errorWrite(f"zstd: can't stat {nm} : No such file or directory -- ignored \n")
                self.exit_code = 1
                continue
            out, err = zstd_decode(data) if data[:4] == b"\x28\xb5\x2f\xfd" else (None, "format")
            if err:
                self.errorWrite(f'File "{nm}" not compressed by zstd \n')
                self.exit_code = 1
                continue
            c, u = _hr(len(data)).strip(), _hr(len(out)).strip()
            ratio = len(out) / max(len(data), 1)
            self.write(f"{1:>6} {0:>6} {c:>11} {u:>13} {ratio:6.3f}   None  {nm}\n")


def lg_has(lg, *names) -> bool:
    return any(x in lg for x in names)


class Command_pzstd(Command_zstd):
    cmd_name = "pzstd"

    def run(self):
        sh, lg, val, names = _opts(self.args, with_value=("p", "o"))
        if "V" in sh or "version" in lg:
            self.write("PZSTD version: 1.5.4.\n")
            return
        if "h" in sh or "help" in lg:
            self.errorWrite(HELP.get("pzstd_h", ""))
            return
        a, i = [], 0
        while i < len(self.args):          # -p N / --processes N: thread count, nothing to emulate
            x = self.args[i]
            if x in ("-p", "--processes"):
                i += 2
                continue
            if not (x.startswith("-p") and x[2:].isdigit()):
                a.append(x)
            i += 1
        self.args = a
        return super().run()


# ================================================================================================ pigz 2.6
class Command_pigz(BS.Command_stub):
    cmd_name = ""
    pkg = "pigz"
    SHORT = set("0123456789AbcCdfFhHiIJkKlLmMnNOpqrRStUvVYz")

    def run(self):
        n = self.cmd_name
        sh, lg, val, names = _opts(self.args, with_value=("A", "b", "C", "I", "J", "p", "S"))
        for ch in sh:
            if ch not in self.SHORT:
                self.errorWrite(f"pigz: abort: invalid option: -{ch}\n")
                self.exit_code = 22
                return
        if "V" in sh or "version" in lg:
            self.write("pigz 2.6\n")
            return
        if "h" in sh or "help" in lg or (not self.args and not self.input_data and self.has_pty):
            self.errorWrite(HELP.get("pigz_h", ""))
            return
        if "L" in sh or "license" in lg:
            self.errorWrite("pigz 2.6\nCopyright (C) 2007-2021 Mark Adler\nSubject to the terms of the zlib license.\n"
                            "No warranty is provided or implied.\n")
            return
        dec = n == "unpigz" or "d" in sh or lg_has(lg, "decompress")
        toout = "c" in sh or lg_has(lg, "stdout")
        force = "f" in sh or "force" in lg
        keep = "k" in sh or "keep" in lg
        test = "t" in sh or "test" in lg
        quiet = "q" in sh or "quiet" in lg
        lst = "l" in sh or "list" in lg
        suffix = val.get("S", ".gz")
        lvl = next((int(c) for c in reversed(sh) if c.isdigit()), 6)
        if not names:
            data = self.input_data
            if not data and self.has_pty and not force:
                self.errorWrite("pigz: abort: trying to read compressed data from a terminal (use -f to force)\n" if dec
                                else "pigz: abort: trying to write compressed data to a terminal (use -f to force)\n")
                self.exit_code = 22
                return
            data = bytes(data or b"")
            if dec or test:
                try:
                    out = _gzip.decompress(data)
                except Exception:
                    self.errorWrite("pigz: skipping: <stdin> is not compressed\n" if data[:2] != b"\x1f\x8b"
                                    else "pigz: skipping: <stdin>: corrupted -- invalid deflate data (invalid code lengths set)\n")
                    self.exit_code = 2
                    return
                if not test:
                    self.writeBytes(out)
                return
            if BS.stdout_tty(self) and not force:
                self.errorWrite("pigz: abort: trying to write compressed data to a terminal (use -f to force)\n")
                self.exit_code = 22
                return
            self.writeBytes(_gzip.compress(data, compresslevel=min(max(lvl, 1), 9), mtime=int(time.time())))
            return
        if toout and not dec and not test and not lst and BS.stdout_tty(self) and not force:
            self.errorWrite("pigz: abort: trying to write compressed data to a terminal (use -f to force)\n")
            self.exit_code = 22
            return
        if lst and not quiet:
            self.write("compressed   original reduced  name\n")
        for nm in names:
            p = self.ap(nm)
            node = self.node(p)
            if node is None:
                self.errorWrite(f"pigz: skipping: {nm} does not exist\n")
                self.exit_code = 1
                continue
            if node[F.A_TYPE] == F.T_DIR:
                self.errorWrite(f"pigz: skipping: {nm} is a directory\n")
                self.exit_code = 1
                continue
            data = self.read(p)
            if data is None:
                self.errorWrite(f"pigz: skipping: {nm} unreadable\n")
                self.exit_code = 1
                continue
            if lst or dec or test:
                if dec and not (toout or test or lst) and not nm.endswith((suffix, ".gz", ".tgz", ".z", "-gz", ".zz", ".zip")):
                    self.errorWrite(f"pigz: skipping: {nm} does not have compressed suffix\n")
                    self.exit_code = 1
                    continue
                try:
                    out = _gzip.decompress(data)
                except Exception:
                    self.errorWrite(f"pigz: skipping: {nm} is not compressed\n" if data[:2] != b"\x1f\x8b" else
                                    f"pigz: skipping: {nm}: corrupted -- incomplete deflate data\n")
                    self.exit_code = 2
                    continue
                if lst:
                    red = (1 - len(data) / len(out)) * 100 if out else 0.0
                    base = nm[:-len(suffix)] if nm.endswith(suffix) else nm
                    self.write(f"{len(data):>10} {len(out):>10} {red:6.1f}%  {base}\n")
                    continue
                if test:
                    continue
                if toout:
                    self.writeBytes(out)
                    continue
                dst = nm[:-4] + ".tar" if nm.endswith(".tgz") else nm[:-len(suffix)] if nm.endswith(suffix) else nm.rsplit(".", 1)[0]
            else:
                if nm.endswith(suffix) and not force:
                    self.errorWrite(f"pigz: skipping: {nm} ends with {suffix}\n")
                    self.exit_code = 1
                    continue
                out = _gzip.compress(data, compresslevel=min(max(lvl, 1), 9), mtime=int(node[F.A_CTIME] or 0))
                if toout:
                    self.writeBytes(out)
                    continue
                dst = nm + suffix
            d = self.ap(dst)
            if self.node(d) is not None and not force:
                self.errorWrite(f"{dst} exists -- overwrite (y/n)? pigz: skipping: {dst} exists\n" if self.has_pty
                                else f"pigz: skipping: {dst} exists\n")
                self.exit_code = 1
                continue
            if not self.can_create(d):
                self.errorWrite(f"pigz: abort: write error on {dst} (Permission denied)\n")
                self.exit_code = 13
                return
            if self.node(d) is not None:
                try:
                    self.fs.remove(d)
                except Exception:
                    pass
            self.put_file(d, out, node[F.A_MODE])
            if not keep:
                try:
                    self.fs.remove(p)
                except Exception:
                    pass


# ================================================================================================ parted 3.5
PARTED_VER = ("{n} (GNU parted) 3.5\nCopyright (C) 2022 Free Software Foundation, Inc.\n"
              "License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n"
              "This is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n\n"
              "Written by <http://git.debian.org/?p=parted/parted.git;a=blob_plain;f=AUTHORS>.\n")


def _pfmt(nbytes: int) -> str:
    """libparted ped_unit_format_custom_byte(PED_UNIT_COMPACT)."""
    for size, name in ((10 ** 12, "TB"), (10 ** 9, "GB"), (10 ** 6, "MB"), (10 ** 3, "kB")):
        if nbytes >= 10 * size:
            break
    else:
        return f"{nbytes}B"
    d = nbytes / size
    w = d + (0.005 if d < 10 else 0.05 if d < 100 else 0.5)
    p = 2 if w < 10 else 1 if w < 100 else 0
    return f"{d:.{p}f}{name}"


def _parted_table(disk: str) -> str:
    from cowrie.commands import r14_disktools as DT
    fst = {"sda1": "ext4", "sda15": "fat32", "sdb1": "ext4"}
    flags = {"sda14": "bios_grub", "sda15": "boot, esp"}
    sect = DT.DISK_SECT[disk]
    out = [f"Model: QEMU QEMU HARDDISK (scsi)", f"Disk /dev/{disk}: {_pfmt(sect * 512)}",
           "Sector size (logical/physical): 512B/512B",
           f"Partition Table: {'msdos' if DT.PTTYPE[disk] == 'dos' else 'gpt'}", "Disk Flags: ", ""]
    rows = []
    for part in sorted(DT.DISK_PARTS[disk], key=lambda x: DT.PARTS[x][0]):
        st, n = DT.PARTS[part]
        num = part[len(disk):]
        cells = [num.rjust(2), _pfmt(st * 512), _pfmt((st + n) * 512 - 1), _pfmt(n * 512)]
        if DT.PTTYPE[disk] == "dos":
            cells += ["primary", fst.get(part, ""), flags.get(part, "")]
        else:
            cells += [fst.get(part, ""), "", flags.get(part, "")]
        rows.append(cells)
    hdr = ["Number", "Start", "End", "Size"] + (["Type", "File system", "Flags"] if DT.PTTYPE[disk] == "dos"
                                                 else ["File system", "Name", "Flags"])
    widths = [max(len(hdr[i]), *(len(r[i]) for r in rows)) for i in range(len(hdr))]
    for r in [hdr] + rows:
        out.append(("  ".join(c.ljust(widths[i]) for i, c in enumerate(r[:-1])) + "  " + r[-1]).rstrip())
    return "\n".join(out) + "\n\n"


PARTED_CMDS = ("align-check", "help", "mklabel", "mktable", "mkpart", "name", "print", "quit", "rescue", "resizepart",
               "rm", "select", "disk_set", "disk_toggle", "set", "toggle", "unit", "version")


class Command_parted(BS.Command_stub):
    cmd_name = "parted"
    pkg = "parted"
    sbin = True
    keep_open = True

    def run(self):
        sh, lg, val, names = _opts(self.args, with_value=("a", "align"))
        if "v" in sh or "version" in lg:
            self.write(PARTED_VER.format(n="parted"))
            return
        if "h" in sh or "help" in lg:
            self.write(HELP.get("parted_h", ""))
            return
        bad = [c for c in sh if c not in "hlmjsfva"]
        if bad:
            self.errorWrite(f"parted: invalid option -- '{bad[0]}'\n" + HELP.get("parted_h", "").split("\n")[0] + "\n")
            self.exit_code = 1
            return
        if "l" in sh or "list" in lg:
            if self.is_root:
                from cowrie.commands import r14_disktools as DT
                self.write("".join(_parted_table(d) for d in DT.DISK_SECT))
            return
        dev = names[0] if names else "/dev/sda"
        disk = posixpath.basename(dev)
        from cowrie.commands import r14_disktools as DT
        if not self.is_root:
            if names and self.node(self.ap(dev)) is None:
                self.errorWrite(f"Error: Could not stat device {dev} - No such file or directory.\n")
                self.exit_code = 1
                return
            self.errorWrite(f"Error: Error opening {dev}: Permission denied\n")
            self.exit_code = 1
            return
        if disk not in DT.DISK_SECT:
            if self.node(self.ap(dev)) is None:
                self.errorWrite(f"Error: Could not stat device {dev} - No such file or directory.\n")
            else:
                self.errorWrite(f"Error: {dev}: unrecognised disk label\n")
            self.exit_code = 1
            return
        self.disk = disk
        self.dev = f"/dev/{disk}"
        cmds = names[1:]
        if cmds:
            self.do_line(" ".join(cmds), script=True)
            return
        if "s" in sh or "script" in lg:
            return
        self.write(f"GNU Parted 3.5\nUsing {self.dev}\nWelcome to GNU Parted! Type 'help' to view a list of commands.\n")
        self.write("(parted) ")
        return True

    def _help(self):
        txt = HELP.get("parted_h", "")
        return txt.split("COMMANDs:\n", 1)[-1].split("\nReport bugs")[0].rstrip("\n") + "\n"

    def do_line(self, line, script=False) -> bool:
        words = line.split()
        if not words:
            return False
        w = words[0].lower()
        match = [c for c in PARTED_CMDS if c.startswith(w)]
        if w in PARTED_CMDS:
            match = [w]
        if w in ("p", "print"):
            self.write(_parted_table(self.disk))
        elif w in ("q", "quit") or (match == ["quit"]):
            return True
        elif w in ("v", "version"):
            self.write(PARTED_VER.format(n="parted").split("\n\nWritten")[0].replace("parted (GNU parted)", "GNU Parted") + "\n")
        elif w in ("h", "help") and len(words) == 1:
            self.write(self._help())
        elif match and match[0] == "help":
            self.write("\n".join(l for l in self._help().split("\n") if l.strip().startswith(tuple(words[1:2]))) + "\n")
        elif not match:
            self.write(self._help() * (len(words) if script else 1))
            if script:
                self.exit_code = 1
        return False

    def lineReceived(self, line):
        if self.do_line(line):
            self.exit(0)
            return
        self.write("(parted) ")

    def handle_CTRL_C(self):
        self.write("\n(parted) ")

    def handle_CTRL_D(self):
        self.write("\n")
        self.exit(0)


class Command_partprobe(BS.Command_stub):
    cmd_name = "partprobe"
    pkg = "parted"
    sbin = True

    def run(self):
        sh, lg, val, names = _opts(self.args)
        if "v" in sh or "version" in lg:
            self.write(PARTED_VER.format(n="partprobe"))
            return
        if "h" in sh or "help" in lg:
            self.write(HELP.get("partprobe_h", ""))
            return
        from cowrie.commands import r14_disktools as DT
        devs = names or [f"/dev/{d}" for d in DT.DISK_SECT]
        for dev in devs:
            disk = posixpath.basename(dev)
            if self.node(self.ap(dev)) is None:
                self.errorWrite(f"Error: Could not stat device {dev} - No such file or directory.\n")
                self.exit_code = 1
                continue
            if not self.is_root:
                self.errorWrite(f"Error: Error opening {dev}: Permission denied\n")
                self.exit_code = 1
                continue
            if "s" in sh or "summary" in lg:
                if disk in DT.DISK_SECT:
                    nums = " ".join(p[len(disk):] for p in sorted(DT.DISK_PARTS[disk], key=lambda x: int(x[len(disk):])))
                    self.write(f"{dev}: {'msdos' if DT.PTTYPE[disk] == 'dos' else 'gpt'} partitions {nums}\n")


# ================================================================================================ smartmontools 7.3
def _smart_head(n="smartctl"):
    return (f"{n} 7.3 2022-02-28 r5338 [x86_64-linux-{_kernel()}] (local build)\n"
            "Copyright (C) 2002-22, Bruce Allen, Christian Franke, www.smartmontools.org\n\n")


SMART_VER_TAIL = ("{n} comes with ABSOLUTELY NO WARRANTY. This is free\nsoftware, and you are welcome to redistribute it under\n"
                  "the terms of the GNU General Public License; either\nversion 2, or (at your option) any later version.\n"
                  "See https://www.gnu.org for further details.\n\n"
                  "smartmontools release 7.3 dated 2022-02-28 at 16:33:40 UTC\n"
                  "smartmontools SVN rev 5338 dated 2022-02-28 at 16:34:26\n"
                  "smartmontools build host: x86_64-pc-linux-gnu\nsmartmontools build with: C++11, GCC 12.2.0\n"
                  "smartmontools configure arguments: [hidden in reproducible builds]\n"
                  "reproducible build SOURCE_DATE_EPOCH: 1665910132 (2022-10-16 08:48:52)\n")


class Command_smartctl(BS.Command_stub):
    cmd_name = "smartctl"
    pkg = "smartmontools"
    sbin = True

    def run(self):
        sh, lg, val, names = _opts(self.args, with_value=("d", "T", "b", "r", "n", "s", "o", "S", "l", "v", "F", "P",
                                                          "t", "C", "X", "f", "B", "g", "q", "c", "device", "test",
                                                          "log", "set", "get", "format", "tolerance", "badsum", "report",
                                                          "nocheck", "smart", "offlineauto", "saveauto", "vendorattribute",
                                                          "firmwarebug", "presets", "drivedb", "quietmode"))
        if "V" in sh or lg_has(lg, "version", "copyright", "license"):
            self.write(_smart_head() + SMART_VER_TAIL.format(n="smartctl"))
            return
        if "h" in sh or lg_has(lg, "help", "usage"):
            txt = HELP.get("smartctl_h", "")
            self.write(_smart_head() + txt.split("\n\n", 1)[-1] if txt else "")
            return
        if "scan" in lg or "scan-open" in lg:
            from cowrie.commands import r14_disktools as DT
            for d in DT.DISK_SECT:
                self.write(f"/dev/{d} -d scsi # /dev/{d}, SCSI device\n")
            return
        if not names:
            self.write(_smart_head() + "ERROR: smartctl requires a device name as the final command-line argument.\n\n\n"
                       "Use smartctl -h to get a usage summary\n\n")
            self.exit_code = 1
            return
        dev = names[-1]
        self.write(_smart_head())
        node = self.node(self.ap(dev))
        disk = posixpath.basename(dev)
        from cowrie.commands import r14_disktools as DT
        if node is None or disk not in DT.DISK_SECT and not re.fullmatch(r"sd[ab]\d+", disk):
            self.write(f"Smartctl open device: {dev} failed: No such device\n")
            self.exit_code = 2
            return
        if not self.is_root:
            self.write(f"Smartctl open device: {dev} failed: Permission denied\n")
            self.exit_code = 2
            return
        base = re.sub(r"\d+$", "", disk)
        nbytes = DT.DISK_SECT.get(base, 0) * 512
        want_i = "i" in sh or "a" in sh or "x" in sh or lg_has(lg, "info", "all", "xall")
        want_h = "H" in sh or "a" in sh or "x" in sh or lg_has(lg, "health", "all", "xall")
        want_a = "a" in sh or "x" in sh or lg_has(lg, "all", "xall") or "A" in sh or "attributes" in lg
        if not (want_i or want_h or want_a):
            return
        if want_i:
            gb = f"{nbytes / 1e9:.1f} GB" if nbytes < 1e12 else f"{nbytes / 1e12:.2f} TB"
            self.write("=== START OF INFORMATION SECTION ===\nVendor:               QEMU\nProduct:              QEMU HARDDISK\n"
                       f"Revision:             2.5+\nCompliance:           SPC-3\nUser Capacity:        {nbytes:,} bytes [{gb}]\n"
                       "Logical block size:   512 bytes\nLU is thin provisioned, LBPRZ=0\nDevice type:          disk\n"
                       f"Local Time is:        {time.strftime('%a %b %e %H:%M:%S %Y UTC', time.gmtime())}\n"
                       "SMART support is:     Unavailable - device lacks SMART capability.\n\n")
        if want_h or want_a:
            self.write("=== START OF READ SMART DATA SECTION ===\n")
            if want_h:
                self.write("SMART Health Status: OK\n")
            if want_a:
                self.write("\nCurrent Drive Temperature:     0 C\nDrive Trip Temperature:        0 C\n\n"
                           "Error Counter logging not supported\n\nDevice does not support Self Test logging\n")
                self.exit_code = 4


class Command_smartd(BS.Command_stub):
    cmd_name = "smartd"
    pkg = "smartmontools"
    sbin = True

    def run(self):
        a = list(self.args)
        if a and a[0] in ("-V", "--version", "--license", "--copyright"):
            self.write(_smart_head("smartd") + SMART_VER_TAIL.format(n="smartd"))
            return
        if a and a[0] in ("-h", "--help", "--usage", "-?"):
            self.write(_smart_head("smartd") + "Usage: smartd [options]\n\n")
            return
        if not self.is_root:
            self.write(_smart_head("smartd"))
            self.errorWrite("smartd: Permission denied\n")
            self.exit_code = 1
            return
        self.write(_smart_head("smartd") + "Opened configuration file /etc/smartd.conf\n"
                   "Drive: DEVICESCAN, implied '-a' Directive on line 21 of file /etc/smartd.conf\n"
                   "Configuration file /etc/smartd.conf was parsed, found DEVICESCAN, scanning devices\n"
                   "Device: /dev/sda, opened\nDevice: /dev/sda, [QEMU     QEMU HARDDISK    2.5+], lu id: , 53.6 GB\n"
                   "Device: /dev/sda, IE (SMART) not enabled, skip device\n"
                   "Try 'smartctl -s on /dev/sda' to turn on SMART features\n"
                   "Device: /dev/sdb, opened\nDevice: /dev/sdb, [QEMU     QEMU HARDDISK    2.5+], lu id: , 2.00 TB\n"
                   "Device: /dev/sdb, IE (SMART) not enabled, skip device\n"
                   "Try 'smartctl -s on /dev/sdb' to turn on SMART features\n"
                   "Unable to monitor any SMART enabled devices. Try debug (-d) option. Exiting...\n")
        self.exit_code = 17


# ================================================================================================ needrestart 3.6
class Command_needrestart(BS.Command_stub):
    cmd_name = "needrestart"
    pkg = "needrestart"
    sbin = True

    def run(self):
        sh, lg, val, names = _opts(self.args, with_value=("c", "r", "n", "l", "f", "u"))
        if "h" in sh or "help" in lg:
            self.write(HELP.get("needrestart_h", ""))
            return
        if "V" in sh:
            self.write("\nneedrestart 3.6 - Restart daemons after library updates.\n\nAuthors:\n"
                       "  Thomas Liske <thomas@fiasko-nw.net>\n\nCopyright Holder:\n  2013 - 2022 (C) Thomas Liske [http://fiasko-nw.net/~thomas/]\n\n"
                       "Upstream:\n  https://github.com/liske/needrestart\n\nThis program is free software; you can redistribute it and/or modify\n"
                       "it under the terms of the GNU General Public License as published by\nthe Free Software Foundation; either version 2 of the License, or\n"
                       "(at your option) any later version.\n\n")
            return
        k = _kernel()
        if "b" in sh:
            self.write(f"NEEDRESTART-VER: 3.6\nNEEDRESTART-KCUR: {k}\nNEEDRESTART-KEXP: {k}\nNEEDRESTART-KSTA: 1\n")
            return
        if not self.is_root:
            self.write("Scanning processes...\nScanning linux images...\n\nRunning kernel seems to be up-to-date.\n\n"
                       "No services need to be restarted.\n\nNo containers need to be restarted.\n\n"
                       "No user sessions are running outdated binaries.\n")
            return
        self.write("Scanning processes...\nScanning candidates...\nScanning linux images...\n\n"
                   "Running kernel seems to be up-to-date.\n\nNo services need to be restarted.\n\n"
                   "No containers need to be restarted.\n\nNo user sessions are running outdated binaries.\n\n"
                   "No VM guests are running outdated hypervisor (qemu) binaries on this host.\n")


# ================================================================================================ registration
CUSTOM = {"zstd": Command_zstd, "unzstd": Command_zstd, "zstdcat": Command_zstd, "zstdmt": Command_zstd,
          "pzstd": Command_pzstd, "pigz": Command_pigz, "unpigz": Command_pigz, "parted": Command_parted,
          "partprobe": Command_partprobe, "smartctl": Command_smartctl, "smartd": Command_smartd,
          "needrestart": Command_needrestart}


def _register():
    known = BS._known_commands()
    known.update(BS.commands)
    txt = CowrieConfig.get("honeypot", "txtcmds_path", fallback="share/cowrie/txtcmds")
    for path, (pkg, target) in sorted(NEW_EXEC.items()):
        d, name = posixpath.split(path)
        sbin = d == "/usr/sbin"
        alt = ("/sbin/" if sbin else "/bin/") + name
        keys = [path, alt, name]
        cls = CUSTOM.get(name)
        if cls is None:
            if any(k in known for k in (path, alt)) or name in known or os.path.exists(txt + path) or os.path.exists(txt + alt):
                continue
            if target and posixpath.basename(target) in CUSTOM:
                cls = CUSTOM[posixpath.basename(target)]
            else:
                safe = re.sub(r"[^A-Za-z0-9]", "_", name)
                cls = type(f"Command_stub_{safe}", (BS.Command_stub,), {"cmd_name": name, "pkg": pkg.split(":")[0], "sbin": sbin})
        for k in keys:
            commands[k] = cls
    nc = known.get("/usr/bin/nc") or known.get("nc")
    if nc is not None and "/usr/bin/nc.openbsd" in NEW_EXEC:
        for k in ("/usr/bin/nc.openbsd", "/bin/nc.openbsd", "nc.openbsd"):
            if k not in known:
                commands[k] = nc


try:
    _register()
except Exception:
    import traceback
    from twisted.python import log
    log.msg("r14_dpkgfill register failed: " + traceback.format_exc())
