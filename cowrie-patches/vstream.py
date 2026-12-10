# lab realism patch 2026-12-10 (round 11): virtual byte streams.
# Blind audit 8, tell 1: /dev/zero, /dev/urandom, `yes` and every pipe stopped after 1 MiB (512 KiB for yes), so
# `head -c 50000000 /dev/zero | sha256sum` printed the hash of 1,048,576 zero bytes and `wc -c` said 1048576.
#  * VStream = a bytes object holding only the first PREFIX bytes, plus `segs`, a description of the whole stream:
#      ("lit", data)             literal bytes
#      ("rep", n, pattern)       pattern repeated to n bytes (n None = endless: /dev/zero, yes)
#      ("rnd", n, seed, offset)  pseudo-random bytes from 64 KiB blocks seeded per block (n None = /dev/urandom),
#                                so any slice can be regenerated (tail, hashes, files written from it agree).
#  * Sources: fs.file_contents(/dev/zero|full|urandom|random) -> endless stream, `yes` into a pipe, dd, head -c on
#    them, files written from a stream (fs.hh_vfiles: size + content survive `> file`).
#  * Pipes: a stage's capture sink keeps the segments next to its materialised prefix (_SINKS), and
#    HoneyPotShell.captured hands the next stage a VStream.
#  * Stream-aware consumers (hh_vs_aware): head, tail, wc, cat (no flags), md5/sha*/b2sum, dd. Every other command
#    gets real bytes, at most _mat_budget() of them (memory-bounded), exactly as before for endless sources.
#  * Counts are analytic for repeated patterns; hashes are computed incrementally in a worker thread (1 MiB chunks,
#    results cached); nothing ever holds more than ~2 MiB of a stream.
#  * Timing: these commands are charged plausible CPU (hh_r10 counters) and finish no earlier than the real
#    program would (sha256sum ~380 MB/s, md5 ~620 MB/s, wc -c ~3 GB/s, pipe copies ~2.5 GB/s), so `time` agrees.
# Installed as src/cowrie/commands/vstream.py (apply.sh module loop, LAST before netfw: it wraps classes that
# r8cmds/coreutils_extra/sysextra/binstubs/devices define). Monkeypatches only.
from __future__ import annotations

import collections
import hashlib
import os
import posixpath
import random
import time

from twisted.internet import threads

commands: dict = {}

PREFIX = 1 << 20          # bytes of a stream kept materialised
BLK = 1 << 16             # pseudo-random block size
CHUNK = 1 << 20           # processing chunk
HASH_CAP = 24 << 30       # longer streams: the program "runs" until ^C
SCAN_CAP = 512 << 20      # synchronous scans (wc of random data) beyond this are estimated from a sample
ZERO_DEVS = ("/dev/zero", "/dev/full")
RANDOM_DEVS = ("/dev/urandom", "/dev/random")
ENDLESS = ZERO_DEVS + RANDOM_DEVS


class Hang(Exception):
    """The real program would read forever (tail of /dev/zero, sha256sum /dev/zero): wait for ^C."""


# ================================================================================================ segments
def seg_len(s):
    return len(s[1]) if s[0] == "lit" else s[1]


def total_of(segs):
    t = 0
    for s in segs:
        n = seg_len(s)
        if n is None:
            return None
        t += n
    return t


def norm(segs):
    out = []
    for s in segs:
        n = seg_len(s)
        if n == 0:
            continue
        if s[0] == "lit" and out and out[-1][0] == "lit" and len(out[-1][1]) + len(s[1]) <= PREFIX:
            out[-1] = ("lit", out[-1][1] + s[1])
            continue
        out.append(s)
        if n is None:
            break  # nothing after an endless segment is ever read
    return tuple(out)


_rcache: collections.OrderedDict = collections.OrderedDict()


def _rblock(seed, k):
    key = (seed, k)
    b = _rcache.get(key)
    if b is None:
        b = random.Random((seed << 24) ^ (k * 0x9E3779B1)).randbytes(BLK)
        _rcache[key] = b
        if len(_rcache) > 24:
            _rcache.popitem(last=False)
    return b


def _rnd_bytes(seed, off, n):
    out = bytearray()
    pos = off
    end = off + n
    while pos < end:
        k, o = divmod(pos, BLK)
        take = min(BLK - o, end - pos)
        blk = _rblock(seed, k) if take < BLK else random.Random((seed << 24) ^ (k * 0x9E3779B1)).randbytes(BLK)
        out += blk[o:o + take]
        pos += take
    return bytes(out)


def seg_bytes(s, a, b):
    """Bytes a..b (b - a kept small by callers) of one segment."""
    if b <= a:
        return b""
    if s[0] == "lit":
        return s[1][a:b]
    if s[0] == "rep":
        pat = s[2]
        L = len(pat)
        a0 = a % L
        reps = (b - a + a0) // L + 1
        return (pat * reps)[a0:a0 + (b - a)]
    return _rnd_bytes(s[2], s[3] + a, b - a)


def mat(segs, limit):
    """The first `limit` bytes."""
    out = bytearray()
    for s in segs:
        if len(out) >= limit:
            break
        n = seg_len(s)
        take = limit - len(out) if n is None else min(n, limit - len(out))
        out += seg_bytes(s, 0, take)
    return bytes(out)


def slice_segs(segs, a, b=None):
    """Segments for bytes a..b (b None: to the end)."""
    out = []
    pos = 0
    for s in segs:
        n = seg_len(s)
        s_end = None if n is None else pos + n
        if s_end is not None and s_end <= a:
            pos = s_end
            continue
        if b is not None and pos >= b:
            break
        lo = max(a - pos, 0)
        hi = None if (b is None or (s_end is not None and b >= s_end)) else b - pos
        if hi is None and n is not None:
            hi = n
        if s[0] == "lit":
            out.append(("lit", s[1][lo:hi]))
        elif s[0] == "rep":
            pat = s[2]
            r = lo % len(pat)
            out.append(("rep", None if hi is None else hi - lo, pat[r:] + pat[:r]))
        else:
            out.append(("rnd", None if hi is None else hi - lo, s[2], s[3] + lo))
        if s_end is None:
            break
        pos = s_end
    return norm(out)


def chunks(segs, size=CHUNK):
    """Yield the whole (finite) stream in pieces of about `size` bytes, without materialising it."""
    for s in segs:
        n = seg_len(s)
        if s[0] == "lit":
            for i in range(0, n, size):
                yield s[1][i:i + size]
        elif s[0] == "rep":
            pat = s[2]
            L = len(pat)
            per = max(1, size // L)
            block = pat * per
            full, rest = divmod(n, len(block))
            for _ in range(full):
                yield block
            if rest:
                yield block[:rest]
        else:
            for i in range(0, n, size):
                yield _rnd_bytes(s[2], s[3] + i, min(size, n - i))


class VStream(bytes):
    """bytes value = the first min(total, PREFIX) bytes; .segs describes all of it, .total its length (None =
    endless)."""

    def __new__(cls, segs, prefix=None):
        segs = norm(segs)
        if prefix is None:
            prefix = mat(segs, PREFIX)
        o = bytes.__new__(cls, prefix)
        o.segs = segs
        o.total = total_of(segs)
        return o

    @property
    def gap(self):
        return self.total is None or self.total > len(self)

    def vslice(self, a, b=None):
        if self.total is not None:
            b = self.total if b is None else min(b, self.total)
        if b is not None and b - a <= PREFIX and b <= len(self):
            return bytes(self)[a:b]
        return VStream(slice_segs(self.segs, a, b))


def is_big(d):
    return isinstance(d, VStream) and d.gap


def dev_stream(path):
    if path in ZERO_DEVS:
        return VStream((("rep", None, b"\0" * 4096),))
    return VStream((("rnd", None, random.getrandbits(40), 0),))


def _rss():
    try:
        with open("/proc/self/statm") as f:
            return int(f.read().split()[1]) * 4096
    except Exception:
        return 200 << 20


def mat_budget():
    """How many real bytes a stream-unaware command may get: the service runs under MemoryMax=350M."""
    free = (300 << 20) - _rss()
    return int(max(8 << 20, min(48 << 20, free // 3)))


def materialise(d):
    if not is_big(d):
        return d
    if d.total is None:
        return bytes(d)
    return mat(d.segs, min(d.total, mat_budget()))


# ================================================================================================ timing
def _acct(cmd):
    try:
        from cowrie.shell import hh_r10
        return hh_r10.acct(cmd.protocol)
    except Exception:
        return None


def install_hold(cmd):
    """From now on cmd.exit() books cmd.hh_cost (user, sys) on the session and waits until that much time has
    passed since the command started (the real program could not be faster)."""
    if cmd.__dict__.get("hh_cost") is not None:
        return
    cmd.hh_cost = [0.0, 0.0]
    cmd.hh_t0 = time.perf_counter()
    real_exit = type(cmd).exit

    def ex(code=None):
        if cmd.exited:
            return
        if cmd.__dict__.get("hh_waiting") or cmd.__dict__.get("hh_hanging"):
            if code in (130, 137, 143):  # ^C / kill while the work is still "running"
                cmd.hh_waiting = cmd.hh_hanging = False
                return real_exit(cmd, code)
            return None  # a late eofReceived() etc. must not cut the run short
        u, s = cmd.hh_cost
        cmd.hh_cost = [0.0, 0.0]
        if u + s < 0.002:
            return real_exit(cmd, code)
        a = _acct(cmd)
        if a is not None:
            a["kvu"] += u
            a["kvs"] += s
        rem = (u + s) * random.uniform(1.01, 1.05) + 0.0004 - (time.perf_counter() - cmd.hh_t0)
        if rem <= 0.002:
            return real_exit(cmd, code)
        cmd.hh_waiting = True
        cmd.callLater(min(rem, 600), _late_exit, cmd, real_exit, code)

    cmd.exit = ex
    real_line = type(cmd).lineReceived

    def line(ln):
        # typed-ahead input while the program is only "still running" (held exit, or a hang that does not read the
        # tty) belongs to the shell's next read, like a real tty buffer; it must not be eaten by the command
        if cmd.__dict__.get("hh_waiting") or cmd.__dict__.get("hh_hanging"):
            from cowrie.shell.command import HoneyPotCommand as _HPC
            return _HPC.lineReceived(cmd, ln)
        return real_line(cmd, ln)

    cmd.lineReceived = line


def _late_exit(cmd, real_exit, code):
    cmd.hh_waiting = False
    real_exit(cmd, code)


def charge(cmd, user=0.0, sys_=0.0):
    c = cmd.__dict__.get("hh_cost")
    if c is None:
        install_hold(cmd)
        c = cmd.hh_cost
    c[0] += user
    c[1] += sys_


def charge_pipe(cmd, nbytes, rate=2.6e9):
    """Copying nbytes through a pipe/read(): mostly kernel time."""
    if nbytes and nbytes > (256 << 10):
        sec = nbytes / (rate * random.uniform(0.9, 1.1))
        charge(cmd, sec * 0.06, sec * 0.94)


def hang(cmd):
    """Wait for ^C like the real process (no exit now)."""
    install_hold(cmd)
    cmd.hh_hanging = True


def _busy(cmd):
    d = cmd.__dict__
    return bool(d.get("hh_waiting") or d.get("hh_hanging") or d.get("hh_active"))


def guard_eof(cls):
    """eofReceived() arrives right after start(); ignore it while the command is still (pretending to be) busy."""
    if getattr(cls, "_hh_vs_eof", False):
        return
    orig = cls.eofReceived

    def eofReceived(self, *a, **k):
        if _busy(self):
            return None
        return orig(self, *a, **k)

    cls.eofReceived = eofReceived
    cls._hh_vs_eof = True


# ================================================================================================ counting
_SEPS = b" \t\n\v\f\r"
_NEUTRAL = bytes(c for c in range(256) if not 0x21 <= c <= 0x7E and c not in _SEPS)
_NONPRINT = bytes(c for c in range(256) if not 0x20 <= c <= 0x7E)


def _wsum(b):
    """(words, starts_in_word, ends_in_word, empty) for a block of bytes, C locale like GNU wc."""
    t = b.translate(None, _NEUTRAL)
    if not t:
        return (0, False, False, True)
    return (len(t.split()), t[:1] not in (b" ", b"\t", b"\n", b"\v", b"\f", b"\r"),
            t[-1:] not in (b" ", b"\t", b"\n", b"\v", b"\f", b"\r"), False)


def _wcombine(x, y):
    if x[3]:
        return y
    if y[3]:
        return x
    w = x[0] + y[0] - (1 if (x[2] and y[1]) else 0)
    return (w, x[1], y[2], False)


def _wpow(s, q):
    """summary of q repetitions of a block with summary s."""
    if q <= 0 or s[3]:
        return (0, False, False, True)
    j = 1 if (s[1] and s[2]) else 0
    return (s[0] * q - j * (q - 1), s[1], s[2], False)


def _cstate(b, col=0):
    """(widest line so far, column at the end) for bytes b starting at column col (GNU wc -L)."""
    widest = 0
    for c in b:
        if c in (10, 13, 12):
            widest = max(widest, col)
            col = 0
        elif c == 9:
            col += 8 - col % 8
        elif 0x20 <= c <= 0x7E:
            col += 1
    return max(widest, col), col


def _rep_cols(pat, q, r, col):
    """(widest, end column) for pat*q + pat[:r] starting at column col."""
    widest = col
    if q:
        if any(x in pat for x in (b"\n", b"\r", b"\f")):
            w1, c1 = _cstate(pat, col)
            widest = max(widest, w1)
            if q > 1:
                w2, c1 = _cstate(pat, c1)
                widest = max(widest, w2)
            col = c1
        elif b"\t" not in pat:
            col += len(pat.translate(None, _NONPRINT)) * q
            widest = max(widest, col)
        else:
            done = 0
            while done < q and (done < 16 or (q - done) < 8):
                w, col = _cstate(pat, col)
                widest = max(widest, w)
                done += 1
            if done < q:
                c0 = col
                for _ in range(8):
                    _, col = _cstate(pat, col)
                step = col - c0
                k = (q - done) // 8
                col = c0 + step * k
                done += 8 * k
                while done < q:
                    _, col = _cstate(pat, col)
                    done += 1
                widest = max(widest, col)
    w, col = _cstate(pat[:r], col)
    return max(widest, w), col


def vs_count(d, want=("lines", "words", "bytes", "chars", "max_line_length")):
    """GNU wc counts of a finite VStream."""
    total = d.total
    lines = 0
    ws = (0, False, False, True)
    maxlen = 0
    col = 0
    need_w = "words" in want
    need_l = "max_line_length" in want
    scanned = 0
    for s in d.segs:
        n = seg_len(s)
        if s[0] == "rep":
            pat = s[2]
            L = len(pat)
            q, r = divmod(n, L)
            lines += pat.count(b"\n") * q + pat[:r].count(b"\n")
            if need_w:
                ws = _wcombine(ws, _wcombine(_wpow(_wsum(pat), q), _wsum(pat[:r])))
            if need_l:
                w, col = _rep_cols(pat, q, r, col)
                maxlen = max(maxlen, w)
            continue
        sample = n > SCAN_CAP and s[0] == "rnd"
        part = 0
        sl = 0
        sw = (0, False, False, True)
        for c in chunks((s,) if not sample else (("rnd", 8 << 20, s[2], s[3]),)):
            part += len(c)
            sl += c.count(b"\n")
            if need_w:
                sw = _wcombine(sw, _wsum(c))
            if need_l and s[0] == "lit":
                w, col = _cstate(c, col)
                maxlen = max(maxlen, w)
            elif need_l and scanned < (8 << 20):
                maxlen = max(maxlen, _fast_cols(c))
                col = 0
                scanned += len(c)
        if sample and part:
            f = n / part
            sl = int(sl * f)
            sw = (int(sw[0] * f), sw[1], sw[2], sw[3])
        lines += sl
        if need_w:
            ws = _wcombine(ws, sw)
    return {"lines": lines, "words": ws[0], "chars": total, "bytes": total, "max_line_length": maxlen}


def _fast_cols(b):
    """max line width of a random block without a per-byte loop (tabs counted as 8 columns at most)."""
    widest = 0
    for line in b.replace(b"\r", b"\n").replace(b"\f", b"\n").split(b"\n"):
        if not line:
            continue
        w = len(line.translate(None, _NONPRINT))
        if b"\t" in line:
            w += 7 * line.count(b"\t") // 2
        widest = max(widest, w)
    return widest


def nth_line_end(d, count):
    """Offset just past the count-th newline, or None if the stream has fewer."""
    pos = 0
    left = count
    for s in d.segs:
        n = seg_len(s)
        if s[0] == "rep":
            pat = s[2]
            L = len(pat)
            k = pat.count(b"\n")
            if k:
                have = None if n is None else k * (n // L) + pat[:n % L].count(b"\n")
                if have is None or have >= left:
                    p, j = divmod(left - 1, k)
                    idx = -1
                    for _ in range(j + 1):
                        idx = pat.index(b"\n", idx + 1)
                    return pos + p * L + idx + 1
                left -= have
        else:
            off = 0
            gen = chunks((s,)) if n is not None else _endless_chunks(s)
            for c in gen:
                k = c.count(b"\n")
                if k >= left:
                    idx = -1
                    for _ in range(left):
                        idx = c.index(b"\n", idx + 1)
                    return pos + off + idx + 1
                left -= k
                off += len(c)
                if off > (256 << 20):
                    return None
        if n is None:
            return None
        pos += n
    return None


def _endless_chunks(s):
    i = 0
    while True:
        yield seg_bytes(s, i, i + CHUNK)
        i += CHUNK


def has_newline(d):
    for s in d.segs:
        if s[0] == "lit" and b"\n" in s[1]:
            return True
        if s[0] == "rep" and b"\n" in s[2]:
            return True
        if s[0] == "rnd":
            return True
    return False


# ================================================================================================ hashing
_hcache: collections.OrderedDict = collections.OrderedDict()
RATES = {"md5": 6.2e8, "sha1": 7.4e8, "sha224": 3.8e8, "sha256": 3.8e8, "sha384": 5.6e8, "sha512": 5.6e8,
         "blake2b": 7.0e8}


def _hkey(algo, segs):
    if any(s[0] == "lit" and len(s[1]) > 4096 for s in segs):
        return None
    return (algo, segs)


def digest_sync(algo, segs):
    key = _hkey(algo, segs)
    if key is not None and key in _hcache:
        _hcache.move_to_end(key)
        return _hcache[key]
    h = hashlib.new(algo)
    for c in chunks(segs):
        h.update(c)
    out = h.hexdigest()
    if key is not None:
        _hcache[key] = out
        if len(_hcache) > 48:
            _hcache.popitem(last=False)
    return out


def digest(algo, segs):
    """Deferred hexdigest of a finite stream, computed off the reactor thread."""
    return threads.deferToThread(digest_sync, algo, segs)


# ================================================================================================ fs side table
def _vfiles(fs):
    t = fs.__dict__.get("hh_vfiles")
    if t is None:
        t = fs.__dict__["hh_vfiles"] = collections.OrderedDict()
    return t


def register_file(fs, path, vs):
    """path now holds stream vs (its node size says vs.total)."""
    try:
        from cowrie.shell import fs as F
        node = fs.getfile(path)
        if node is None:
            return
        t = _vfiles(fs)
        t[path] = (vs, node)
        t.move_to_end(path)
        while len(t) > 12:
            t.popitem(last=False)
    except Exception:
        pass


def lookup_file(fs, path):
    t = fs.__dict__.get("hh_vfiles")
    if not t or path not in t:
        return None
    vs, node = t[path]
    try:
        from cowrie.shell import fs as F
        cur = fs.getfile(path)
        if cur is node and node[F.A_SIZE] == vs.total:
            return vs
    except Exception:
        pass
    t.pop(path, None)
    return None


def file_stream(cmdfs, path):
    """The VStream behind a path (endless device or a file written from a stream), else None."""
    real = getattr(cmdfs, "_fs", cmdfs)
    try:
        p = real.resolve_path(path, "/") if path.startswith("/") else path
    except Exception:
        p = path
    if p in ENDLESS:
        return dev_stream(p)
    return lookup_file(real, p)


# ================================================================================================ install
_SINKS: collections.OrderedDict = collections.OrderedDict()


def _install():
    from cowrie.shell import fs as F
    from cowrie.shell import honeypot as HP
    from cowrie.shell import pipe as P
    from cowrie.shell.command import HoneyPotCommand

    if getattr(P.PipeProtocol, "_hh_vstream", False):
        return

    # ---- reading: endless devices and stream-written files
    _orig_fc = F.HoneyPotFilesystem.file_contents

    def file_contents(self, target):
        try:
            path = posixpath.normpath(target) if target.startswith("/") else target
        except Exception:
            path = target
        if path in ENDLESS:
            n = self.getfile(path)
            if n is not None and n[F.A_TYPE] == F.T_CHR:
                return dev_stream(path)
        vs = lookup_file(self, path)
        if vs is not None:
            return vs
        return _orig_fc(self, target)

    F.HoneyPotFilesystem.file_contents = file_contents

    # ---- commands that do not understand streams get real bytes
    _orig_set = HoneyPotCommand.set_input_data

    def set_input_data(self, data):
        if is_big(data) and not getattr(self, "hh_vs_aware", False):
            data = materialise(data)
        return _orig_set(self, data)

    HoneyPotCommand.set_input_data = set_input_data

    # ---- pipes: capture sinks keep the stream description
    _orig_wfd = P.PipeProtocol._write_to_fd

    def _write_to_fd(self, fd, data):
        t = self.targets.get(fd)
        if t is not None and t[0] == P.FD_CAPTURE:
            sink = t[1]
            st = _SINKS.get(id(sink))
            if st is not None and st[0] is not sink:
                _SINKS.pop(id(sink), None)
                st = None
            if st is not None or is_big(data):
                if st is None:
                    st = [sink, [("lit", bytes(sink))] if len(sink) else [], False]
                    _SINKS[id(sink)] = st
                    while len(_SINKS) > 12:
                        _SINKS.popitem(last=False)
                else:
                    _SINKS.move_to_end(id(sink))
                if isinstance(data, VStream):
                    st[1].extend(data.segs)
                elif data:
                    st[1].append(("lit", bytes(data[:8 << 20])))
                if not st[2]:
                    room = PREFIX - len(sink)
                    sink += bytes(data[:max(room, 0)])
                    if is_big(data) or len(data) > room:
                        st[2] = True
                return
            if isinstance(data, VStream):
                data = bytes(data)
        elif t is not None and t[0] == P.FD_FILE and is_big(data) and "hh_target" not in t[1] \
                and not t[1].get("hh_full") and t[1].get("real"):
            return _file_write(self, t[1], data)
        elif isinstance(data, VStream):
            data = bytes(data)
        return _orig_wfd(self, fd, data)

    def _file_write(self, info, data):
        if data.total is None:
            return self._write_to_file(info, bytes(data))  # `cat /dev/zero > f`: as before (1 MiB)
        start = info.get("written", 0)
        old = b""
        if start:
            try:
                with open(info["real"], "rb") as f:
                    old = f.read(8 << 20)
            except OSError:
                old = b""
            if len(old) != start:
                return self._write_to_file(info, materialise(data))
        keep = min(data.total, 4 << 20)
        try:
            with open(info["real"], "ab") as f:
                for c in chunks(slice_segs(data.segs, 0, keep)):
                    f.write(c)
        except OSError:
            return
        info["written"] = start + data.total
        self.protocol.fs.update_size(info["virtual"], info["written"])
        vs = VStream(((("lit", old),) if old else ()) + tuple(data.segs))
        register_file(self.protocol.fs, info["virtual"], vs)

    P.PipeProtocol._write_to_fd = _write_to_fd

    _orig_captured = HP.HoneyPotShell.captured

    def captured(self):
        cap = self._capture
        if cap is not None:
            st = _SINKS.get(id(cap))
            if st is not None and st[0] is cap and st[2]:
                return VStream(tuple(st[1]), prefix=bytes(cap))
        return _orig_captured.fget(self)

    HP.HoneyPotShell.captured = property(captured)
    P.PipeProtocol._hh_vstream = True
    _wrap_commands()


def _cmd_class(name):
    import importlib
    for mod in ("devices", "r8cmds", "coreutils_extra", "sysextra", "binstubs", "headtail", "wc", "textfix"):
        try:
            m = importlib.import_module("cowrie.commands." + mod)
        except Exception:
            continue
        c = getattr(m, "commands", {}).get(name)
        if c is not None:
            yield c


def _wrap_commands():
    import importlib

    # ---- head / tail
    ht = importlib.import_module("cowrie.commands.headtail")
    for cls, kind in ((ht.Command_head, "head"), (ht.Command_tail, "tail")):
        _wrap_headtail(cls, kind)

    # ---- wc
    wcm = importlib.import_module("cowrie.commands.wc")
    _orig_count = wcm.count

    def count(data):
        if is_big(data) and data.total is not None:
            return vs_count(data)
        return _orig_count(data)

    wcm.count = count
    W = wcm.Command_wc
    W.hh_vs_aware = True
    _orig_cp = W.count_pending

    def count_pending(self):
        install_hold(self)
        pend = list(self.pending)
        cut = None
        for i, name in enumerate(pend):
            if name is None or name == "-":
                d = None if self.stdin_read else self.input_data
                if is_big(d):
                    if d.total is None:
                        cut = i
                        break
                    charge_pipe(self, d.total, 3.0e9)
                    if "words" in self.fields or "max_line_length" in self.fields:
                        charge(self, d.total / 2.6e8, 0)
                    elif "lines" in self.fields:
                        charge(self, d.total / 1.9e9, 0)
            else:
                path = self.fs.resolve_path(name, self.cwd)
                vs = file_stream(self.fs, path)
                if vs is not None and vs.total is None:
                    cut = i
                    break
                if vs is not None and ("words" in self.fields or "lines" in self.fields
                                       or "max_line_length" in self.fields):
                    charge(self, vs.total / (2.6e8 if "words" in self.fields else 1.9e9), vs.total / 9e9)
        if cut is None:
            return _orig_cp(self)
        self.pending = pend[:cut]
        self.show_total = False
        real_exit = self.exit
        self.exit = lambda *a, **k: None
        try:
            _orig_cp(self)
        finally:
            self.exit = real_exit
        hang(self)

    W.count_pending = count_pending
    guard_eof(W)

    # ---- cat: streams pass through untouched
    try:
        r8 = importlib.import_module("cowrie.commands.r8cmds")
        C = r8.Command_cat
        C.hh_vs_aware = True
        _orig_out = C.output

        def output(self, inb):
            if is_big(inb):
                if getattr(self, "hh_fl", None):
                    inb = materialise(inb)
                else:
                    if inb.total is not None:
                        charge_pipe(self, inb.total)
                    return self.writeBytes(inb)
            return _orig_out(self, inb)

        C.output = output
        _orig_cs = C.start

        def cat_start(self):
            install_hold(self)
            return _orig_cs(self)

        C.start = cat_start
        guard_eof(C)

        Y = r8.Command_yes
        _orig_ys = Y.start

        def yes_start(self):
            try:
                tty = r8._stdout_tty(self)
            except Exception:
                tty = True
            tgt = None
            try:
                tgt = self.pp.targets.get(1)
            except Exception:
                pass
            if not tty and tgt is not None and tgt[0] == "capture":
                from cowrie.shell import pipe as P  # noqa: F401
                line = ((" ".join(self.args) if self.args else "y") + "\n").encode()
                self.writeBytes(VStream((("rep", None, line * max(1, 4096 // len(line))),)))
                self.exit(0)
                return
            return _orig_ys(self)

        Y.start = yes_start
    except Exception:
        pass

    # ---- hash sums
    algos = {"md5sum": "md5", "sha1sum": "sha1", "sha224sum": "sha224", "sha256sum": "sha256",
             "sha384sum": "sha384", "sha512sum": "sha512", "b2sum": "blake2b"}
    seen = set()
    for name, algo in algos.items():
        for cls in _cmd_class(name):
            if (cls, name) in seen:
                continue
            seen.add((cls, name))
            _wrap_hash(cls)

    # ---- dd in devices.py
    try:
        dv = importlib.import_module("cowrie.commands.devices")
        dv.Command_dd.hh_vs_aware = True
    except Exception:
        pass


def _wrap_headtail(cls, kind):
    cls.hh_vs_aware = True
    _orig_select = cls.select
    _orig_start = cls.start

    def select(self, data):
        if not is_big(data):
            return _orig_select(self, bytes(data) if isinstance(data, VStream) else data)
        out = _vs_select(self, data, kind)
        if out is None:
            return _orig_select(self, bytes(data))
        n = out.total if isinstance(out, VStream) else len(out)
        if n is None:
            n = data.total or 0
        charge_pipe(self, n)
        return out

    def start(self):
        install_hold(self)
        try:
            return _orig_start(self)
        except Hang:
            hang(self)
            return None

    def write_file(self, name):
        path = self.fs.resolve_path(name, self.cwd)
        if kind == "tail" and path in ENDLESS and not self.fs.isdir(path):
            # tail /dev/zero: reads forever (only "+N" byte offsets would too)
            raise Hang()
        return _orig_wf(self, name)

    _orig_wf = cls.write_file
    cls.select = select
    cls.start = start
    cls.write_file = write_file
    guard_eof(cls)


def _vs_select(self, d, kind):
    mode, sign, count = self.mode, self.sign, self.count
    total = d.total
    if kind == "head":
        if mode == "bytes":
            if sign == "-":
                if total is None:
                    raise Hang()
                return d.vslice(0, max(total - count, 0))
            return d.vslice(0, count)
        if sign == "-":
            if total is None:
                raise Hang()
            if not has_newline(d):
                return d if count == 0 else d.vslice(0, 0)
            return _tail_lines(d, count, drop=True)
        pos = nth_line_end(d, count) if count else 0
        if pos is None:
            if total is None:
                raise Hang()
            return d
        return d.vslice(0, pos)
    # tail
    if mode == "bytes":
        if sign == "+":
            return d.vslice(max(count - 1, 0))
        if total is None:
            raise Hang()
        return d.vslice(max(total - count, 0)) if count else b""
    if sign == "+":
        if count <= 1:
            return d
        pos = nth_line_end(d, count - 1)
        if pos is None:
            if total is None:
                raise Hang()
            return b""
        return d.vslice(pos)
    if total is None:
        raise Hang()
    if not count:
        return b""
    if not has_newline(d):
        return d
    return _tail_lines(d, count)


def _tail_lines(d, count, drop=False):
    """last `count` lines (drop=True: everything except them, for head -n -N)."""
    total = d.total
    w = 1 << 20
    while True:
        w = min(w, total)
        start = total - w
        win = mat(slice_segs(d.segs, start), w)
        body = win[:-1] if win.endswith(b"\n") else win
        k = body.count(b"\n")
        if k >= count or start == 0 or w >= (32 << 20):
            if k >= count:
                idx = len(body)
                for _ in range(count):
                    idx = body.rindex(b"\n", 0, idx)
                cut = start + idx + 1
            else:
                cut = start if start else 0
            return d.vslice(0, cut) if drop else d.vslice(cut)
        w *= 4


def _wrap_hash(cls):
    if getattr(cls, "_hh_vs_hash", False):
        return
    cls._hh_vs_hash = True
    cls.hh_vs_aware = True
    _orig_start = cls.start

    def start(self):
        try:
            if _vs_hash(self):
                return True
        except Exception:
            pass
        if is_big(self.input_data):
            self.input_data = materialise(self.input_data)
        return _orig_start(self)

    cls.start = start
    guard_eof(cls)


_HASH_NAMES = {"md5": "MD5", "sha1": "SHA1", "sha224": "SHA224", "sha256": "SHA256", "sha384": "SHA384",
               "sha512": "SHA512", "blake2b": "BLAKE2b"}
_PROG_ALGO = {"md5sum": "md5", "sha1sum": "sha1", "sha224sum": "sha224", "sha256sum": "sha256",
              "sha384sum": "sha384", "sha512sum": "sha512", "b2sum": "blake2b"}


def _vs_hash(self):
    """Handle a hash run that involves a big stream; False = leave it to the normal command."""
    prog = posixpath.basename(getattr(self.pp, "argv0", None) or "") or getattr(self, "cmd_name", "")
    algo = _PROG_ALGO.get(prog) or _PROG_ALGO.get(getattr(self, "cmd_name", ""))
    if algo is None:
        return False
    files, binary, tag = [], False, False
    endopts = False
    for a in self.args:
        if endopts or a == "-" or not a.startswith("-"):
            files.append(a)
        elif a == "--":
            endopts = True
        elif a in ("-b", "--binary"):
            binary = True
        elif a in ("-t", "--text"):
            binary = False
        elif a == "--tag":
            tag = True
        else:
            return False
    if not files:
        files = ["-"]
    srcs = []
    big = False
    for f in files:
        if f == "-":
            d = self.input_data
            if is_big(d):
                big = True
            srcs.append((f, d, None))
            continue
        path = self.fs.resolve_path(f, self.cwd)
        vs = file_stream(self.fs, path) if self.fs.exists(path) and not self.fs.isdir(path) else None
        if vs is not None and vs.gap:
            big = True
            srcs.append((f, vs, None))
        else:
            srcs.append((f, None, path))
    if not big:
        return False
    install_hold(self)
    self.hh_active = True
    self.hh_queue = srcs
    self.hh_algo, self.hh_bin, self.hh_tag = algo, binary, tag
    _hash_next(self)
    return True


def _hash_line(self, name, hexd):
    if self.hh_tag:
        return f"{_HASH_NAMES[self.hh_algo]} ({name}) = {hexd}\n"
    return f"{hexd} {'*' if self.hh_bin else ' '}{name}\n"


def _hash_next(self):
    while self.hh_queue:
        if self.exited:
            return
        name, data, path = self.hh_queue.pop(0)
        if data is None and path is not None:
            if not self.fs.exists(path):
                self.errorWrite(f"{posixpath.basename(self.pp.argv0 or 'sha256sum')}: {name}: No such file or directory\n")
                self.exit_code = 1
                continue
            if self.fs.isdir(path):
                self.errorWrite(f"{posixpath.basename(self.pp.argv0 or 'sha256sum')}: {name}: Is a directory\n")
                self.exit_code = 1
                continue
            try:
                data = self.fs.file_contents(path)
            except Exception:
                data = b""
        if data is None:
            data = b""
        if is_big(data):
            if data.total is None or data.total > HASH_CAP:
                hang(self)
                return
            rate = RATES.get(self.hh_algo, 4e8) * random.uniform(0.93, 1.05)
            charge(self, data.total / rate, data.total / 9e9 if name != "-" else data.total / 3.2e9)
            d = digest(self.hh_algo, data.segs)

            def done(hexd, name=name):
                if self.exited:
                    return
                self.write(_hash_line(self, name, hexd))
                _hash_next(self)

            def fail(_f):
                if not self.exited:
                    self.exit(1)

            d.addCallbacks(done, fail)
            return
        self.write(_hash_line(self, name, hashlib.new(self.hh_algo, bytes(data)).hexdigest()))
    self.hh_active = False
    self.exit()


# ------------------------------------------------------------------ python open() of a stream (round 11)
# pyperl's open() read the whole file into PyFile.buf: /dev/zero gave 1 MiB at most, and a 20 MB file written from a
# stream gave its 1 MiB prefix. A StreamFile serves read(n)/readline()/seek()/tell() from the segments instead; reads
# up to mat_budget() are real bytes (charged as CPU time), bigger ones or read() of an endless device run out of
# memory the way a small VM would (MemoryError after the time the copy would have taken).
_PY_RATE = {"zero": 4.2e9, "rnd": 3.9e8, "file": 3.1e9}


def _stream_file_cls():
    from cowrie.commands import pyeval as PE

    class StreamFile(PE.PyFile):
        def __init__(self, it, name, mode, vs):
            PE.PyFile.__init__(self, it, name, mode, b"", None)
            self.vs = vs
            kinds = {s[0] for s in vs.segs}
            self.rate = _PY_RATE["rnd" if "rnd" in kinds else ("zero" if vs.total is None else "file")]

        def _end(self):
            return self.vs.total

        def _take(self, n):
            budget = mat_budget()
            end = self._end()
            if n is None or n < 0:
                if end is None:
                    self.it.cost(min(budget * 6, 2 << 30) / self.rate)
                    raise PE.mkexc("MemoryError")
                n = end - self.pos
            if end is not None:
                n = max(0, min(n, end - self.pos))
            if n > budget:
                self.it.cost(budget * 4 / self.rate)
                raise PE.mkexc("MemoryError")
            self.it.cost(n / self.rate)
            r = seg_bytes_all(self.vs.segs, self.pos, self.pos + n)
            self.pos += len(r)
            return r

        def m_read(self, n=-1):
            self._chk()
            r = self._take(n)
            if self.binary:
                return r
            try:
                return r.decode("utf-8")
            except UnicodeDecodeError as e:
                raise PE.mkexc("UnicodeDecodeError", f"'utf-8' codec can't decode byte 0x{r[e.start]:02x} in position "
                                                     f"{e.start}: invalid start byte")

        def m_readline(self, *a):
            self._chk()
            lim = a[0] if a and isinstance(a[0], int) and a[0] >= 0 else None
            budget = mat_budget()
            got = bytearray()
            while lim is None or len(got) < lim:
                want = 65536 if lim is None else min(65536, lim - len(got))
                end = self._end()
                if end is not None and self.pos >= end:
                    break
                blk = seg_bytes_all(self.vs.segs, self.pos, self.pos + want if end is None else min(end, self.pos + want))
                if not blk:
                    break
                i = blk.find(b"\n")
                if i >= 0:
                    blk = blk[:i + 1]
                got += blk
                self.pos += len(blk)
                if i >= 0:
                    break
                if len(got) > budget:
                    self.it.cost(len(got) / self.rate)
                    raise PE.mkexc("MemoryError")
            self.it.cost(len(got) / self.rate)
            return self._out(got)

        def m_readlines(self, *a):
            self._chk()
            if self._end() is None:
                return [self.m_readline()]
            return [self._out(x) for x in self._take(-1).splitlines(True)]

        def m_seek(self, off, whence=0):
            end = self._end()
            if whence == 2:
                self.pos = 0 if end is None else max(0, end + off)
            else:
                self.pos = max(0, off if whence == 0 else self.pos + off)
            return self.pos

    return StreamFile


def seg_bytes_all(segs, a, b):
    return mat(slice_segs(segs, a, b), b - a)


def _hook_pyopen():
    try:
        from cowrie.commands import pyperl as PP
    except Exception:
        return
    H = PP.Host
    if getattr(H.open, "_hh_vs", False):
        return
    orig = H.open
    holder = {}

    def open_(self, it, path, mode):
        if not any(c in mode for c in "wax+") and isinstance(path, str):
            try:
                ap = self._abs(path)
                rfs = self.cmd.protocol.fs
                rp = rfs.resolve_path(ap, "/") if hasattr(rfs, "resolve_path") else ap
                vs = None
                if rp in ENDLESS:
                    if not self.r(self._r_reach, rp) and self._perm(rp, "r"):
                        vs = dev_stream(rp)
                else:
                    vs = lookup_file(getattr(rfs, "_fs", rfs), rp)
                    if vs is not None and not vs.gap:
                        vs = None
                if vs is not None:
                    if "cls" not in holder:
                        holder["cls"] = _stream_file_cls()
                    f = holder["cls"](it, path, mode, vs)
                    self.open_files.append(f)
                    return f
            except Exception:
                pass
        return orig(self, it, path, mode)

    open_._hh_vs = True
    H.open = open_


_install()
_hook_pyopen()
