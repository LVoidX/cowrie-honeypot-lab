# lab realism patch 2026-12-10 (round 8): character devices that behave.
# Blind audit a2: `dd if=/dev/urandom bs=1k count=2 | md5sum` gave the md5 of the EMPTY string, `head -c 16
# /dev/urandom | od -x` and `head -c 8 /dev/zero | od -An -tx1` gave zero bytes, `echo x > /dev/full` succeeded.
#  * fs.file_contents(): /dev/urandom + /dev/random -> random bytes, /dev/zero + /dev/full -> NULs, /dev/null -> b"".
#    Reads of an endless device are capped (DEV_CHUNK) - every pipeline stage is buffered in Cowrie, so a reader
#    like `cat /dev/urandom | head -c 12` or `tr -dc a-z </dev/urandom | head -c 12` just sees a finite stream.
#  * redirections: `> /dev/zero|/dev/urandom|/dev/random` discard, `> /dev/full` -> "write error: No space left on
#    device" + status 1, `> /dev/stdout|/dev/stderr|/dev/fd/N|/proc/self/fd/N` = the shell's fd N, `> /dev/tty` = the
#    terminal (no pty: "No such device or address"). Stock Cowrie replaced the device node with a regular file.
#  * dd: GNU coreutils 9.1 (bs/ibs/obs/count/skip/seek/status/conv/iflag/oflag, real "records in/out" + "bytes (x kB,
#    y KiB) copied, t s, r MB/s" stats, timing from a plausible throughput, endless input runs until Ctrl-C).
# Installed as src/cowrie/commands/devices.py (apply.sh module loop, after binstubs). Monkeypatches only.
from __future__ import annotations

import os
import posixpath
import random
import re
import time

from cowrie.shell import fs as F
from cowrie.shell import pipe as P

commands: dict = {}

DEV_CHUNK = 1 << 20          # bytes one read of an endless device yields
DD_CAP = 8 << 20             # bytes dd really materialises (sizes/stats still report the full amount)
RANDOM_DEVS = ("/dev/urandom", "/dev/random")
ZERO_DEVS = ("/dev/zero", "/dev/full")
SINK_DEVS = ("/dev/zero", "/dev/urandom", "/dev/random")
ENDLESS = RANDOM_DEVS + ZERO_DEVS


def dev_bytes(path: str, n: int = DEV_CHUNK) -> bytes:
    if path in RANDOM_DEVS:
        return os.urandom(n)
    if path in ZERO_DEVS:
        return bytes(n)
    return b""


# ------------------------------------------------------------------ reading devices
if not getattr(F.HoneyPotFilesystem, "_hh_devices", False):
    _orig_contents = F.HoneyPotFilesystem.file_contents

    def _file_contents(self, target: str) -> bytes:
        try:
            path = posixpath.normpath(target) if target.startswith("/") else target
        except Exception:
            path = target
        if path in ENDLESS or path == "/dev/null":
            n = self.getfile(path)
            if n is not None and n[F.A_TYPE] == F.T_CHR:
                return dev_bytes(path)
        return _orig_contents(self, target)

    F.HoneyPotFilesystem.file_contents = _file_contents
    F.HoneyPotFilesystem._hh_devices = True


# ------------------------------------------------------------------ writing devices (redirections)
_FD_PATH = re.compile(r"^/(?:dev/fd|proc/self/fd|proc/thread-self/fd)/(\d+)$")

if not getattr(P.PipeProtocol, "_hh_devices", False):
    _orig_prepare = P.PipeProtocol._prepare_output_file
    _orig_write_file = P.PipeProtocol._write_to_file

    def _prepare_output_file(self, target, append):
        try:
            outfile = self.protocol.fs.resolve_path(target, self.cwd)
        except Exception:
            return _orig_prepare(self, target, append)
        fd = None
        if outfile == "/dev/stdout":
            fd = 1
        elif outfile == "/dev/stderr":
            fd = 2
        else:
            m = _FD_PATH.match(outfile)
            if m:
                fd = int(m.group(1))
        if fd is not None:
            cur = self.targets.get(fd)
            if cur is None:
                self._emit_redirection_error(f"{self.error_prefix}{target}: No such file or directory\n")
                return None
            return {"virtual": outfile, "real": None, "hh_target": cur, "written": 0}
        if outfile == "/dev/tty":
            term = getattr(self.protocol, "terminal", None)
            if term is not None and not getattr(term, "has_pty", True):
                self._emit_redirection_error(f"{self.error_prefix}{target}: No such device or address\n")
                return None
            return {"virtual": outfile, "real": None, "hh_target": P.TERMINAL_STDOUT, "written": 0}
        if outfile in SINK_DEVS:
            n = self.protocol.fs.getfile(outfile)
            if n is not None and n[F.A_TYPE] == F.T_CHR:
                return {"virtual": outfile, "real": None, "append": append, "start_size": 0, "devnull": True}
        if outfile == "/dev/full":
            n = self.protocol.fs.getfile(outfile)
            if n is not None and n[F.A_TYPE] == F.T_CHR:
                return {"virtual": outfile, "real": None, "hh_full": True, "written": 0}
        return _orig_prepare(self, target, append)

    def _hh_write_target(self, target, data):
        t_type, t_val = target
        if t_type == P.FD_TERMINAL:
            self._write_to_terminal(t_val, data)
        elif t_type == P.FD_CAPTURE:
            t_val += data
        elif t_type == P.FD_FILE:
            self._write_to_file(t_val, data)

    def _write_to_file(self, file_info, data):
        if "hh_target" in file_info:
            tgt = file_info["hh_target"]
            if tgt[0] == P.FD_FILE and tgt[1] is file_info:
                return
            return self._hh_write_target(tgt, data)
        if file_info.get("hh_full"):
            if not data:
                return
            if self.targets.get(1) == (P.FD_FILE, file_info) and not self.stdout_write_failed:
                self.stdout_write_failed = True
                name = self.argv0 or ""
                prefix = self.error_prefix if name in P.BASH_BUILTINS else ""
                self._write_to_fd(2, f"{prefix}{name}: write error: No space left on device\n".encode())
            return
        return _orig_write_file(self, file_info, data)

    P.PipeProtocol._prepare_output_file = _prepare_output_file
    P.PipeProtocol._write_to_file = _write_to_file
    P.PipeProtocol._hh_write_target = _hh_write_target
    P.PipeProtocol._hh_devices = True


# ------------------------------------------------------------------ dd (GNU coreutils 9.1)
from cowrie.commands.sysextra import Base  # noqa: E402

_MULT = {"": 1, "c": 1, "w": 2, "b": 512, "kB": 1000, "K": 1024, "KiB": 1024, "MB": 1000 ** 2, "M": 1024 ** 2,
         "MiB": 1024 ** 2, "xM": 1024 ** 2, "GB": 1000 ** 3, "G": 1024 ** 3, "GiB": 1024 ** 3, "TB": 1000 ** 4,
         "T": 1024 ** 4, "TiB": 1024 ** 4, "PB": 1000 ** 5, "P": 1024 ** 5, "EB": 1000 ** 6, "E": 1024 ** 6,
         "k": 1024}
_OPERANDS = ("if", "of", "bs", "ibs", "obs", "cbs", "count", "skip", "seek", "iseek", "oseek", "status", "conv",
             "iflag", "oflag")
_RATE = {"zero": 2.1e9, "random": 3.9e8, "file": 1.1e9, "stdin": 6.0e8}


def _num(s: str):
    """dd number: N[suffix], products like 2x512. None when invalid."""
    tot = 1
    for part in s.split("x"):
        m = re.fullmatch(r"(\d+)(c|w|b|kB|KB|K|k|KiB|MB|M|MiB|xM|GB|G|GiB|TB|T|TiB|PB|P|EB|E)?", part)
        if not m:
            return None
        u = m.group(2) or ""
        if u == "KB":
            u = "kB"
        tot *= int(m.group(1)) * _MULT[u]
    return tot


def _human(n: float, base: int) -> str:
    units = ["", "k", "M", "G", "T", "P", "E"] if base == 1000 else ["", "Ki", "Mi", "Gi", "Ti", "Pi", "Ei"]
    if base == 1000:
        units[1] = "k"
    i = 0
    v = float(n)
    while v >= base and i < len(units) - 1:
        v /= base
        i += 1
    if i == 0:
        return f"{int(n)} B"
    if v < 10:
        s = f"{v:.1f}"
        if s == "10.0":
            s = "10"
    else:
        s = f"{int(round(v))}"
    if base == 1024:
        return f"{s} {units[i]}B"
    return f"{s} {units[i]}B"


def dd_stats(nin_full, nin_part, nout_full, nout_part, nbytes, secs, status="") -> str:
    if status == "none":
        return ""
    out = f"{nin_full}+{nin_part} records in\n{nout_full}+{nout_part} records out\n"
    if status == "noxfer":
        return out
    secs = max(secs, 1e-6)
    rate = nbytes / secs
    if nbytes == 1:
        head = "1 byte copied"
    elif nbytes < 1000:
        head = f"{nbytes} bytes copied"
    else:
        si, iec = _human(nbytes, 1000), _human(nbytes, 1024)
        head = f"{nbytes} bytes ({si}, {iec}) copied" if nbytes >= 1024 else f"{nbytes} bytes ({si}) copied"
    r = _human(rate, 1000).replace(" B", " B") if rate >= 1000 else f"{rate:.0f} B"
    return out + f"{head}, {secs:g} s, {r}/s\n"


class Command_dd(Base):
    cmd_name = "dd"
    consumes_stdin = True

    def run(self):
        ops = {}
        for a in self.args:
            if a == "--help":
                self.write("Usage: dd [OPERAND]...\n  or:  dd OPTION\nCopy a file, converting and formatting according "
                           "to the operands.\n\n  bs=BYTES        read and write up to BYTES bytes at a time (default: 512);\n"
                           "                  overrides ibs and obs\n  cbs=BYTES       convert BYTES bytes at a time\n"
                           "  conv=CONVS      convert the file as per the comma separated symbol list\n"
                           "  count=N         copy only N input blocks\n  ibs=BYTES       read up to BYTES bytes at a time (default: 512)\n"
                           "  if=FILE         read from FILE instead of stdin\n  iflag=FLAGS     read as per the comma separated symbol list\n"
                           "  obs=BYTES       write BYTES bytes at a time (default: 512)\n  of=FILE         write to FILE instead of stdout\n"
                           "  oflag=FLAGS     write as per the comma separated symbol list\n  seek=N          (or oseek=N) skip N obs-sized output blocks\n"
                           "  skip=N          (or iseek=N) skip N ibs-sized input blocks\n  status=LEVEL    The LEVEL of information to print to stderr;\n"
                           "                  'none' suppresses everything but error messages,\n"
                           "                  'noxfer' suppresses the final transfer statistics,\n"
                           "                  'progress' shows periodic transfer statistics\n\n"
                           "GNU coreutils online help: <https://www.gnu.org/software/coreutils/>\n"
                           "Full documentation <https://www.gnu.org/software/coreutils/dd>\n"
                           "or available locally via: info '(coreutils) dd invocation'\n")
                return
            if a == "--version":
                self.write("dd (coreutils) 9.1\nCopyright (C) 2022 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL "
                           "version 3 or later <https://gnu.org/licenses/gpl.html>.\nThis is free software: you are free to "
                           "change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n\n"
                           "Written by Paul Rubin, David MacKenzie, and Stuart Kemp.\n")
                return
            if "=" not in a:
                self.errorWrite(f"dd: unrecognized operand '{a}'\nTry 'dd --help' for more information.\n")
                self.exit_code = 1
                return
            k, v = a.split("=", 1)
            if k not in _OPERANDS:
                self.errorWrite(f"dd: unrecognized operand '{a}'\nTry 'dd --help' for more information.\n")
                self.exit_code = 1
                return
            ops[k] = v
        nums = {}
        for k in ("bs", "ibs", "obs", "cbs", "count", "skip", "seek", "iseek", "oseek"):
            if k in ops:
                n = _num(ops[k])
                if n is None or (k in ("bs", "ibs", "obs", "cbs") and n == 0):
                    self.errorWrite(f"dd: invalid number: '{ops[k]}'\n")
                    self.exit_code = 1
                    return
                nums[k] = n
        status = ops.get("status", "")
        if status and status not in ("none", "noxfer", "progress"):
            self.errorWrite(f"dd: invalid status level: '{status}'\nTry 'dd --help' for more information.\n")
            self.exit_code = 1
            return
        self.status = status
        ibs = nums.get("bs", nums.get("ibs", 512))
        obs = nums.get("bs", nums.get("obs", 512))
        count = nums.get("count")
        skip = nums.get("skip", nums.get("iseek", 0))
        seek = nums.get("seek", nums.get("oseek", 0))
        conv = ops.get("conv", "").split(",") if ops.get("conv") else []
        self.ibs, self.obs = ibs, obs

        # ---- input
        src_kind = "stdin"
        data = None
        endless = False
        if "if" in ops:
            name = ops["if"]
            p = self.ap(name)
            if not self.fs.exists(p):
                self.errorWrite(f"dd: failed to open '{name}': No such file or directory\n")
                self.exit_code = 1
                return
            if self.fs.isdir(p):
                # GNU dd opens a directory fine and fails on read
                self.errorWrite(f"dd: error reading '{name}': Is a directory\n0+0 records in\n0+0 records out\n"
                                f"0 bytes copied, {random.uniform(6e-5, 2e-4):g} s, 0 B/s\n")
                self.exit_code = 1
                return
            real = self.real(name, "e") or p
            if real in ENDLESS:
                endless = True
                src_kind = "random" if real in RANDOM_DEVS else "zero"
                self.dev = real
            else:
                data = self.read(p)
                if data is None:
                    self.errorWrite(f"dd: failed to open '{name}': Permission denied\n")
                    self.exit_code = 1
                    return
                src_kind = "file"
        else:
            if self.input_data is not None and (self.input_data or getattr(self.pp, "stdin_from_pipe", False)
                                                or not self.has_pty):
                data = bytes(self.input_data)
            elif not self.has_pty:
                data = b""
            else:
                # interactive stdin: collect typed lines until ^D
                self.typed = []
                self.pending = dict(ops=ops, count=count, skip=skip, seek=seek, conv=conv)
                return True
        self.ops, self.count, self.skip, self.seek, self.conv = ops, count, skip, seek, conv
        self.src_kind, self.endless = src_kind, endless
        if endless and count is None:
            return self.run_endless()
        return self.finish(data)

    # total input bytes for a finite source
    def finish(self, data):
        ibs, count, skip = self.ibs, self.count, self.skip
        if self.endless:
            total = ibs * count
            full, part = count, 0
        else:
            data = data[skip * ibs:] if skip else data
            if count is not None:
                data = data[:ibs * count]
            total = len(data)
            full, part = divmod(total, ibs)
            part = 1 if part else 0
        return self.emit(total, full, part, data)

    def emit(self, total, full_in, part_in, data, interrupted=False):
        obs = self.obs
        if self.ibs == obs:
            out_full, out_part = full_in, part_in
        else:
            out_full, out_part = divmod(total, obs)
            out_part = 1 if out_part else 0
        rate = _RATE.get(self.src_kind, 1e9) * random.uniform(0.85, 1.15)
        secs = total / rate + random.uniform(6e-5, 3e-4)
        if self.endless and data is None:
            data = dev_bytes(self.dev, min(total, DD_CAP))
        elif data is not None and len(data) > DD_CAP:
            data = data[:DD_CAP]
        ok = self.put_out(data, total)
        if ok is False:
            return
        if ok == "full":
            self.errorWrite(f"dd: error writing '{self.ops['of']}': No space left on device\n" +
                            dd_stats(min(full_in, 1), 0 if full_in else part_in, 0, 0, 0, secs, self.status))
            self.exit_code = 1
            return
        stats = dd_stats(full_in, part_in, out_full, out_part, total, secs, self.status)
        if secs > 0.05 and not interrupted:
            self.callLater(min(secs, 60), self._late, stats)
            return True
        self.errorWrite(stats)
        return

    def _late(self, stats):
        self.errorWrite(stats)
        self.exit()

    def put_out(self, data, total):
        if "of" not in self.ops:
            if data:
                self.writeBytes(data)
            return True
        name = self.ops["of"]
        p = self.ap(name)
        real = self.real(name, "m") or p
        if real == "/dev/null" or real in SINK_DEVS:
            return True
        if real == "/dev/full":
            return "full"
        if real in ("/dev/stdout", "/proc/self/fd/1"):
            if data:
                self.writeBytes(data)
            return True
        if real in ("/dev/stderr", "/proc/self/fd/2"):
            if data:
                self.errorWritefn(data)
            return True
        parent = posixpath.dirname(p) or "/"
        if not self.fs.exists(parent) or not self.fs.isdir(parent):
            self.errorWrite(f"dd: failed to open '{name}': No such file or directory\n")
            self.exit_code = 1
            return False
        if self.fs.isdir(p):
            self.errorWrite(f"dd: failed to open '{name}': Is a directory\n")
            self.exit_code = 1
            return False
        exists = self.fs.exists(p)
        if not self.is_root and not self.fs.perm(p if exists else parent, "w" if exists else "c"):
            self.errorWrite(f"dd: failed to open '{name}': Permission denied\n")
            self.exit_code = 1
            return False
        node = self.node(p) if exists else None
        if node is not None and node[F.A_TYPE] != F.T_FILE:
            if node[F.A_TYPE] in (F.T_CHR, F.T_BLK) and not self.is_root:
                self.errorWrite(f"dd: failed to open '{name}': Permission denied\n")
                self.exit_code = 1
                return False
            return True  # block device as root: pretend it was written (no real disk here)
        seek_b = self.seek * self.obs
        old = b""
        old_size = 0
        if node is not None and "notrunc" in self.conv:
            old = self.read(p) or b""
            old_size = node[F.A_SIZE]
        elif node is not None and seek_b:
            old = (self.read(p) or b"")[:seek_b]
            old_size = min(node[F.A_SIZE], seek_b)
        buf = bytearray(old[:DD_CAP])
        if len(buf) < seek_b:
            buf += bytes(min(seek_b, DD_CAP) - len(buf))
        new = bytes(buf[:seek_b]) + (data or b"") + bytes(buf[seek_b + len(data or b""):])
        size = max(old_size, seek_b + total)
        try:
            self.fs.mkfile(p, self.uid, self.user.get("gid", 0), size, 0o100644) if node is None else None
            nd = self.node(p)
            if node is not None:
                getattr(self.fs, "_ensure_private_fs", lambda: None)()
                nd = self.node(p)
            nd[F.A_CONTENTS] = new[:DD_CAP]
            nd[F.A_SIZE] = size
            nd[F.A_CTIME] = time.time()
            if len(nd) > F.A_REALFILE:
                nd[F.A_REALFILE] = None
        except Exception:
            self.errorWrite(f"dd: failed to open '{name}': Permission denied\n")
            self.exit_code = 1
            return False
        return True

    # endless source without count: runs until ^C (or until a pipe reader would have quit)
    def run_endless(self):
        tgt = None
        try:
            tgt = self.pp.targets.get(1)
        except Exception:
            pass
        if "of" not in self.ops and tgt is not None and tgt[0] == P.FD_CAPTURE:
            # feeding a pipe: the reader takes what it wants, then dd dies of SIGPIPE (no statistics)
            self.writeBytes(dev_bytes(self.dev, DEV_CHUNK))
            self.exit_code = 141
            return
        if "of" not in self.ops and tgt is not None and tgt[0] == P.FD_TERMINAL:
            self.writeBytes(dev_bytes(self.dev, 16384) if self.dev in RANDOM_DEVS else b"")
        self.t0 = time.time()
        return True

    def handle_CTRL_C(self):
        if getattr(self, "pending", None) is not None:
            self.write("^C\n")
            self.errorWrite(dd_stats(0, 0, 0, 0, 0, random.uniform(1, 5), getattr(self, "status", "")))
            self.exit(130)
            return
        if not hasattr(self, "t0"):
            self.write("^C\n")
            self.exit(130)
            return
        el = max(time.time() - self.t0, 0.01)
        rate = _RATE.get(self.src_kind, 1e9) * random.uniform(0.85, 1.15)
        total = int(el * rate) // self.ibs * self.ibs
        n = total // self.ibs
        self.write("^C")
        self.count = n
        data = dev_bytes(self.dev, min(total, DD_CAP)) if "of" in self.ops else b""
        self.put_out(data, total) if "of" in self.ops else None
        o_full, o_part = divmod(total, self.obs)
        self.errorWrite(dd_stats(n, 0, o_full, 1 if o_part else 0, total, el, self.status))
        self.exit(130)

    def lineReceived(self, line):
        self.protocol.events.dispatch("cowrie.session.input", "INPUT (%(realm)s): %(input)s", realm="dd", input=line)
        if getattr(self, "pending", None) is not None:
            self.typed.append(line + "\n")

    def eofReceived(self):
        if getattr(self, "pending", None) is None:
            return
        pd, self.pending = self.pending, None
        self.ops, self.count, self.skip, self.seek, self.conv = pd["ops"], pd["count"], pd["skip"], pd["seek"], pd["conv"]
        self.src_kind, self.endless = "stdin", False
        r = self.finish("".join(self.typed).encode())
        if not r:
            self.exit()

    def handle_CTRL_D(self):
        self.eofReceived()


for _n in ("dd", "/bin/dd", "/usr/bin/dd"):
    commands[_n] = Command_dd
