"""lab realism patch, round 22 (2026-12-12): python3 / perl introspection tells (blind audit).

1. python3: ctypes array types (c_long*16), a real sys.modules, object.__subclasses__() / __base__ / __init__ /
   __globals__, CPython-like timing (cold start, sum(range) vs. explicit loops, no clipping of the model), timeit.
2. crypt: python crypt module, perl crypt() and `openssl passwd` compute real hashes; a hash from the fake
   /etc/shadow verifies for exactly the passwords the box's own su/sudo accept (fake shadow + userdb rules).
3. python sockets behave like bash /dev/tcp (hh_r11._decide): banner on 22/873, refused on closed ports,
   timeouts honoured, sshd/rsyncd replies to client data, select() sees pending data. Never any real egress.
4. perl syscall(): getpid & co. consistent with $$, write(2), -1/$! for everything else.
"""
from __future__ import annotations

import ast
import base64
import hashlib
import random
import re
import struct
import threading
import time
import traceback

commands: dict = {}


def _log(msg):
    try:
        from twisted.python import log
        log.msg(f"r22_python: {msg}")
    except Exception:
        pass


def _safe(fn):
    try:
        fn()
    except Exception:
        _log(traceback.format_exc())


from cowrie.commands import pyeval as PE  # noqa: E402

_MISS = object()


# ================================================================================================ crypt (shared)
_ITOA = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_CRYPT_LOCK = threading.Lock()
_host_crypt = None


def _load_host_crypt():
    global _host_crypt
    if _host_crypt is not None:
        return _host_crypt
    fn = None
    try:
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            import crypt as _c
        fn = _c.crypt
    except Exception:
        try:
            import ctypes
            lib = ctypes.CDLL("libcrypt.so.1")
            lib.crypt.restype = ctypes.c_char_p
            lib.crypt.argtypes = [ctypes.c_char_p, ctypes.c_char_p]

            def fn(w, s):
                r = lib.crypt(w.encode("utf-8", "surrogateescape"), s.encode("utf-8", "surrogateescape"))
                return None if r is None else r.decode("latin-1")
        except Exception:
            fn = None
    _host_crypt = fn or False
    return _host_crypt


def _md5crypt(pw: bytes, salt: bytes, magic: bytes = b"$1$") -> str:
    salt = salt[:8]
    md5 = hashlib.md5
    ctx = pw + magic + salt
    fin = md5(pw + salt + pw).digest()
    pl = len(pw)
    while pl > 0:
        ctx += fin[:min(16, pl)]
        pl -= 16
    i = len(pw)
    while i:
        ctx += b"\0" if i & 1 else pw[:1]
        i >>= 1
    fin = md5(ctx).digest()
    for i in range(1000):
        c = pw if i & 1 else fin
        if i % 3:
            c += salt
        if i % 7:
            c += pw
        c += fin if i & 1 else pw
        fin = md5(c).digest()

    def to64(v, n):
        s = ""
        for _ in range(n):
            s += _ITOA[v & 0x3F]
            v >>= 6
        return s
    f = fin
    r = ""
    for a, b, c in ((0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5)):
        r += to64((f[a] << 16) | (f[b] << 8) | f[c], 4)
    r += to64(f[11], 2)
    return (magic + salt + b"$").decode("latin-1") + r


def _fake_hash(word: str, setting: str, n: int) -> str:
    d = hashlib.sha512((setting + "\0" + word).encode("utf-8", "surrogateescape")).digest()
    d += hashlib.sha512(d).digest()
    return "".join(_ITOA[x & 63] for x in d[:n])


def _crypt_cost(setting: str) -> float:
    """What a real crypt() would burn on a slow 1-vCPU box."""
    if setting.startswith("$y$"):
        p = setting[3:].split("$", 1)[0]
        e = _ITOA.find(p[1:2]) if len(p) > 1 else 11
        return 0.042 * (2 ** max(min(e - 11, 6), -4))
    m = re.match(r"\$([56])\$(?:rounds=(\d+)\$)?", setting)
    if m:
        r = int(m.group(2) or 5000)
        return r * (1.1e-6 if m.group(1) == "6" else 0.8e-6) + 0.0002
    m = re.match(r"\$2[abxy]\$(\d\d)\$", setting)
    if m:
        return (2 ** int(m.group(1))) * 6e-5
    if setting.startswith("$1$"):
        return 0.0004
    return 3e-5


def crypt_compute(word: str, setting: str) -> str:
    """crypt(3) as libxcrypt on Debian 12 answers it, with bounded host work."""
    word = str(word)
    setting = str(setting)
    if "\0" in word:
        word = word.split("\0", 1)[0]
    if len(word) > 65536:
        word = word[:65536]
    # DES: 2 salt chars, password cut at 8
    if not setting.startswith(("$", "_")):
        if len(setting) < 2 or setting[0] not in _ITOA or setting[1] not in _ITOA:
            return "*0" if not setting.startswith("*0") else "*1"
        hc = _load_host_crypt()
        if hc:
            with _CRYPT_LOCK:
                r = hc(word[:8], setting[:2])
            if r:
                return r
        return setting[:2] + _fake_hash(word[:8], setting[:2], 11)
    if setting.startswith("$1$"):
        salt = setting[3:].split("$", 1)[0][:8]
        return _md5crypt(word.encode("utf-8", "surrogateescape"), salt.encode("latin-1", "replace"))
    if setting.startswith("$apr1$"):
        salt = setting[6:].split("$", 1)[0][:8]
        return _md5crypt(word.encode("utf-8", "surrogateescape"), salt.encode("latin-1", "replace"), b"$apr1$")
    ok = False
    fake_n = 43
    m = re.match(r"\$([56])\$(?:rounds=(\d+)\$)?([^$]{0,16})", setting)
    if m:
        fake_n = 86 if m.group(1) == "6" else 43
        ok = not m.group(2) or int(m.group(2)) <= 500000
    m2 = re.match(r"\$2[abxy]\$(\d\d)\$[./A-Za-z0-9]{22}", setting)
    if m2:
        fake_n = 31
        ok = int(m2.group(1)) <= 12
    m3 = re.match(r"\$y\$([./A-Za-z0-9]+)\$[./A-Za-z0-9]+", setting)
    if m3:
        p = m3.group(1)
        ok = len(p) == 3 and p[0] == "j" and p[2] == "T" and p[1] in "56789ABC"
        fake_n = 43
    if not (m or m2 or m3):
        return "*0"
    if ok:
        hc = _load_host_crypt()
        if hc:
            try:
                with _CRYPT_LOCK:
                    r = hc(word, setting)
                if r:
                    return r
            except Exception:
                pass
    base = setting
    if m3 or m2:
        parts = setting.split("$")
        base = "$".join(parts[:4]) if m3 else setting[:29]
        return (base + "$" if m3 else base) + _fake_hash(word, base, fake_n)
    salt_end = m.end()
    return setting[:salt_end] + "$" + _fake_hash(word, setting[:salt_end], fake_n)


def _shadow_rows(cmd):
    try:
        raw = cmd.protocol.fs.file_contents("/etc/shadow").decode("utf-8", "replace")
    except Exception:
        return []
    return [ln.split(":") for ln in raw.splitlines() if ln and not ln.startswith("#")]


def _password_ok(cmd, name, pw):
    """Same rules as su/sudo (r16_authshell): shadow field state + the honeypot's userdb."""
    field = None
    for f in _shadow_rows(cmd):
        if f[0] == name and len(f) > 1:
            field = f[1]
            break
    if field is None or field[:1] in ("!", "*") or field in ("x", ""):
        return False
    if not pw:
        return False
    try:
        from cowrie.core.auth import UserDB
        db = UserDB()
        nb = name.encode("utf8")
        if not any(db.match_rule(login, nb) for (login, _pw) in db.userdb):
            return False
        return bool(db.checklogin(nb, pw.encode("utf8", "surrogateescape")))
    except Exception:
        return False


def _shadow_match(cmd, word, setting):
    """The stored hash if `setting` names a fake-shadow hash and `word` is a password the box accepts for it."""
    s = setting.rstrip("$")
    for f in _shadow_rows(cmd):
        if len(f) < 2 or not f[1].startswith("$"):
            continue
        h = f[1]
        if setting == h or s == h.rsplit("$", 1)[0]:
            if _password_ok(cmd, f[0], word):
                return h
            return None
    return None


def crypt_for(host, word, setting):
    """crypt() seen from a python/perl Host (worker thread)."""
    hit = None
    if setting.startswith("$"):
        try:
            hit = host.r(lambda: _shadow_match(host.cmd, word, setting))
        except Exception:
            hit = None
    return hit if hit else crypt_compute(word, setting)


def _salt(n):
    return "".join(random.SystemRandom().choice(_ITOA) for _ in range(n))


# ================================================================================================ A. cold start
_MEMKB = [None]


def _cold_patch():
    from cowrie.commands import r8cmds as R8
    o_sl = R8.session_limits
    if getattr(o_sl, "_r22", False):
        return

    def session_limits(cmd):
        try:
            sh = R8.SB.Base.owner.fget(cmd)
        except Exception:
            sh = getattr(cmd, "shell", None)
        try:
            st = R8.SB._state(sh)
        except Exception:
            return o_sl(cmd)
        if st.get("ulimit") is not None:
            return st["ulimit"]
        fs = cmd.fs
        if _MEMKB[0] is None:
            try:
                _MEMKB[0] = int(re.search(r"MemTotal:\s+(\d+)", fs.file_contents("/proc/meminfo").decode()).group(1))
            except Exception:
                return o_sl(cmd)
        had = "file_contents" in fs.__dict__
        old = fs.__dict__.get("file_contents")
        cls_fc = type(fs).file_contents

        def fc(path, *a, **k):
            if path == "/proc/meminfo":
                return b"MemTotal:       %d kB\n" % _MEMKB[0]
            return (old or (lambda p, *x, **y: cls_fc(fs, p, *x, **y)))(path, *a, **k)
        fs.file_contents = fc
        try:
            return o_sl(cmd)
        finally:
            if had:
                fs.file_contents = old
            else:
                try:
                    del fs.file_contents
                except Exception:
                    pass
    session_limits._r22 = True
    R8.session_limits = session_limits


_safe(_cold_patch)


# ================================================================================================ B. timing
PE.NS_PER_STEP = 38e-9
PE._CPY_NS = 30e-9      # closed-form loops (for i in range(n): pass / x += f(i)) at module level on this VM
_SUM_RANGE_NS = 11e-9   # on top of pyeval's 9 ns: ~20 ns per element like CPython 3.11 on this VM


def _timing_patch():
    I = PE.Interp
    if getattr(I, "_r22_now", False):
        return
    o_now = I.now

    def now(self):
        b = self.__dict__.get("_mono")
        h = self.host
        waited = getattr(h, "hh_waited", None)
        if b is not None and waited is not None and not getattr(h, "dead", False):
            v = b[0] + (waited - b[1]) - (self._paid - b[3]) + (self.vclock - b[2])
            d = v - time.time()
            if d > 0.003:  # the model is ahead of the wall clock: really take that long (no clipping tell)
                t = time.time()
                try:
                    h.sleep(min(d, 600.0))
                except PE.Interrupt:
                    self._paid += time.time() - t
                    raise PE.mkexc("KeyboardInterrupt")
                self._paid += time.time() - t
        return o_now(self)
    I.now = now
    I._r22_now = True


_safe(_timing_patch)


# ================================================================================================ C. ctypes arrays
_INT_FMT = {(1, True): "b", (1, False): "B", (2, True): "h", (2, False): "H", (4, True): "i", (4, False): "I",
            (8, True): "q", (8, False): "Q"}


class CArrayType(PE.CType):
    def __init__(self, elem, n, module="__main__"):
        name = f"{elem.name}_Array_{n}"
        PE.TypeObj.__init__(self, name, None, None, module)
        self.elem, self.length = elem, n
        self.size = elem.size * n
        self.kind = "array"
        self.bits, self.signed = 0, False
        self.fn = self.make

    def isinst(self, o):
        return isinstance(o, CArray) and o.t is self

    def conv(self, v):
        if isinstance(v, CArray) and v.t is self:
            return v
        raise PE.mkexc("TypeError", f"expected {self.name} instance, got {_tn(v)}")

    def make(self, *a, **k):
        if k:
            raise PE.mkexc("TypeError", "keyword arguments are not supported")
        if self.size > 64 * 1024 * 1024:
            raise PE.mkexc("MemoryError")
        arr = CArray(self, bytearray(self.size), 0, {})
        if len(a) > self.length:
            raise PE.mkexc("IndexError", "invalid index")
        for i, v in enumerate(a):
            arr.set(i, v)
        return arr


def _tn(v):
    try:
        return PE.tname(v)
    except Exception:
        return type(v).__name__


class CArray(PE.CBuf):
    def __init__(self, t, buf, off, objs):
        self.t, self.off, self.objs = t, off, objs
        self.buf = buf
        self.n = t.size
        self.PYTYPE = t.name
        self.addr = PE._hexaddr()
        self._a = PE._addr()

    @property
    def py_type(self):
        return self.t

    def __repr__(self):
        return f"<{self.t.module}.{self.t.name} object at {self._a}>"

    def __len__(self):
        return self.t.length

    def _idx(self, i):
        if isinstance(i, bool) or not isinstance(i, int):
            raise PE.mkexc("TypeError", "indices must be integers")
        n = self.t.length
        if i < 0:
            i += n
        if not 0 <= i < n:
            raise PE.mkexc("IndexError", "invalid index")
        return i

    def get(self, i):
        e = self.t.elem
        o = self.off + i * e.size
        if isinstance(e, CArrayType):
            return CArray(e, self.buf, o, self.objs)
        k = e.kind
        if k == "int":
            return struct.unpack_from("<" + _INT_FMT[(e.size, e.signed)], self.buf, o)[0]
        if k == "bool":
            return bool(self.buf[o])
        if k == "char":
            return bytes(self.buf[o:o + 1])
        if k == "wchar":
            return chr(struct.unpack_from("<I", self.buf, o)[0] % 0x110000)
        if k == "float":
            return struct.unpack_from("<f" if e.size == 4 else "<d", self.buf, o)[0]
        return self.objs.get(o)  # pointers: what was stored

    def set(self, i, v):
        e = self.t.elem
        o = self.off + i * e.size
        if isinstance(e, CArrayType):
            src = e.conv(v)
            self.buf[o:o + e.size] = src.buf[src.off:src.off + e.size]
            return
        if isinstance(v, PE.CVal):
            if v.t is not e and v.t.kind != e.kind:
                raise PE.mkexc("TypeError", f"incompatible types, {v.t.name} instance instead of {e.name} instance")
            v = v.v
        k = e.kind
        if k == "int":
            if not isinstance(v, int):
                raise PE.mkexc("TypeError", f"'{_tn(v)}' object cannot be interpreted as an integer")
            struct.pack_into("<" + _INT_FMT[(e.size, e.signed)], self.buf, o, e.conv(v))
        elif k == "bool":
            self.buf[o] = 1 if PE.truth(v) else 0
        elif k == "char":
            self.buf[o:o + 1] = e.conv(v)
        elif k == "wchar":
            struct.pack_into("<I", self.buf, o, ord(e.conv(v)))
        elif k == "float":
            struct.pack_into("<f" if e.size == 4 else "<d", self.buf, o, e.conv(v))
        else:
            self.objs[o] = e.conv(v)
            struct.pack_into("<Q", self.buf, o, (PE._hexaddr() if v else 0) & 0xFFFFFFFFFFFFFFFF)

    def getitem(self, k):
        if isinstance(k, slice):
            idx = range(*k.indices(self.t.length))
            vals = [self.get(i) for i in idx]
            if self.t.elem.kind == "char":
                return b"".join(vals)
            if self.t.elem.kind == "wchar":
                return "".join(vals)
            return vals
        return self.get(self._idx(k))

    def setitem(self, k, v):
        if isinstance(k, slice):
            idx = range(*k.indices(self.t.length))
            vals = list(v) if isinstance(v, (bytes, str, list, tuple)) else None
            if vals is None:
                raise PE.mkexc("TypeError", "can only assign sequence of same size")
            if len(vals) != len(idx):
                raise PE.mkexc("ValueError", "Can only assign sequence of same size")
            for i, x in zip(idx, vals):
                self.set(i, bytes([x]) if isinstance(x, int) and self.t.elem.kind == "char" else x)
            return
        self.set(self._idx(k), v)

    def raw_bytes(self):
        return bytes(self.buf[self.off:self.off + self.t.size])

    # c_char / c_wchar arrays have .value (and c_char .raw); others don't
    @property
    def a_value(self):
        k = self.t.elem.kind
        if k == "char":
            return self.raw_bytes().split(b"\x00", 1)[0]
        if k == "wchar":
            return "".join(self.get(i) for i in range(self.t.length)).split("\x00", 1)[0]
        raise PE.mkexc("AttributeError", f"'{self.t.name}' object has no attribute 'value'")

    @property
    def a_raw(self):
        if self.t.elem.kind == "char":
            return self.raw_bytes()
        raise PE.mkexc("AttributeError", f"'{self.t.name}' object has no attribute 'raw'")

    @property
    def a__length_(self):
        return self.t.length

    @property
    def a__type_(self):
        return self.t.elem

    @property
    def a__objects(self):
        return None

    def py_setattr(self, name, v):
        k = self.t.elem.kind
        if name == "value" and k == "char":
            if not isinstance(v, bytes):
                raise PE.mkexc("TypeError", f"bytes expected instead of {_tn(v)} instance")
            if len(v) > self.t.length:
                raise PE.mkexc("ValueError", "byte string too long")
            o = self.off
            self.buf[o:o + len(v)] = v
            if len(v) < self.t.length:
                self.buf[o + len(v)] = 0
            return
        if name == "raw" and k == "char":
            if not isinstance(v, bytes):
                raise PE.mkexc("TypeError", f"a bytes-like object is required, not '{_tn(v)}'")
            if len(v) > self.t.length:
                raise PE.mkexc("ValueError", "byte string too long")
            self.buf[self.off:self.off + len(v)] = v
            return
        if name == "value" and k == "wchar":
            if not isinstance(v, str):
                raise PE.mkexc("TypeError", f"unicode string expected instead of {_tn(v)} instance")
            if len(v) > self.t.length:
                raise PE.mkexc("ValueError", "string too long")
            for i, c in enumerate(v):
                self.set(i, c)
            if len(v) < self.t.length:
                self.set(len(v), "\x00")
            return
        raise PE.mkexc("AttributeError", f"'{self.t.name}' object has no attribute '{name}'")

    @property
    def a_restype(self):  # never a function pointer
        raise PE.mkexc("AttributeError", f"'{self.t.name}' object has no attribute 'restype'")


def _arr_type(it, elem, n):
    cache = it.__dict__.setdefault("_r22_arrt", {})
    key = (id(elem), n)
    t = cache.get(key)
    if t is None:
        t = cache[key] = CArrayType(elem, n)
        t._r22_keep = elem
    return t


def _ctypes_mul(it, a, b):
    """CType * n  /  n * CType. None if not ours."""
    if isinstance(a, PE.CType) and not isinstance(b, PE.CType):
        t, n = a, b
    elif isinstance(b, PE.CType) and not isinstance(a, PE.CType):
        t, n = b, a
    elif isinstance(a, PE.CType) and isinstance(b, PE.CType):
        raise PE.mkexc("TypeError", "can't multiply sequence by non-int of type '_ctypes.PyCSimpleType'")
    else:
        return None
    if isinstance(n, bool) or not isinstance(n, int):
        raise PE.mkexc("TypeError", f"can't multiply sequence by non-int of type '{_tn(n)}'")
    if n < 0:
        raise PE.mkexc("ValueError", f"Array length must be >= 0, not {n}")
    if n * t.size > (1 << 62):
        raise PE.mkexc("OverflowError", "array too large")
    return _arr_type(it, t, n)


def _ctypes_patch():
    I = PE.Interp
    if getattr(I, "_r22_ct", False):
        return
    o_bin = I.binop

    def binop(self, op, a, b, inplace=False):
        if type(op) is ast.Mult and (isinstance(a, PE.CType) or isinstance(b, PE.CType)):
            r = _ctypes_mul(self, a, b)
            if r is not None:
                return r
        return o_bin(self, op, a, b, inplace)
    I.binop = binop

    o_sub = I.subscript

    def subscript(self, o, k):
        if isinstance(o, CArray):
            return o.getitem(k)
        return o_sub(self, o, k)
    I.subscript = subscript

    o_it = I.iterate

    def iterate(self, v):
        if isinstance(v, CArray):
            return iter([v.get(i) for i in range(v.t.length)])
        return o_it(self, v)
    I.iterate = iterate

    o_as = I.assign

    def assign(self, t, v, fr):
        if isinstance(t, ast.Subscript) and isinstance(t.value, (ast.Name, ast.Attribute, ast.Subscript)):
            o = self.ev(t.value, fr)
            if isinstance(o, CArray):
                o.setitem(self.ev(t.slice, fr), v)
                return None
        return o_as(self, t, v, fr)
    I.assign = assign
    I._r22_ct = True


_safe(_ctypes_patch)


def _ctypes_mod(it, M):
    A = M.attrs
    B = PE.Builtin

    def sizeof(*a):
        if len(a) != 1:
            raise PE.mkexc("TypeError", f"sizeof() takes exactly one argument ({len(a)} given)")
        o = a[0]
        if isinstance(o, CArray):
            return o.t.size
        if isinstance(o, PE.CType):
            return o.size
        if isinstance(o, PE.CVal):
            return o.t.size
        if isinstance(o, PE.CBuf):
            return o.n
        raise PE.mkexc("TypeError", "this type has no size")
    A["sizeof"] = B("sizeof", sizeof)

    o_addr = dict.get(A, "addressof")
    A["addressof"] = B("addressof", lambda o: (o.addr + 0 if isinstance(o, CArray) else o_addr.fn(o)) if o_addr else o.addr)
    arr_t = dict.get(A, "Array")
    if isinstance(arr_t, PE.TypeObj):
        arr_t.isinst = lambda o: isinstance(o, CArray)
    else:
        t = PE.TypeObj("Array", None, None, "_ctypes")
        t.isinst = lambda o: isinstance(o, CArray)
        A["Array"] = t

    def ARRAY(typ, n):
        r = _ctypes_mul(it, typ, n)
        if r is None:
            raise PE.mkexc("TypeError", "must be a ctypes type")
        return r
    A["ARRAY"] = B("ARRAY", ARRAY)


# ================================================================================================ D/E. sys.modules & types
_BASE_MODS = ["sys", "builtins", "_frozen_importlib", "_imp", "_thread", "_warnings", "_weakref", "_io", "marshal",
              "posix", "_frozen_importlib_external", "time", "zipimport", "_codecs", "codecs", "encodings.aliases",
              "encodings", "encodings.utf_8", "_signal", "_abc", "abc", "io", "__main__", "_stat", "stat",
              "_collections_abc", "genericpath", "posixpath", "os.path", "os", "_sitebuiltins", "sitecustomize", "site"]
_ORIGIN = {"encodings": "/usr/lib/python3.11/encodings/__init__.py",
           "encodings.aliases": "/usr/lib/python3.11/encodings/aliases.py",
           "encodings.utf_8": "/usr/lib/python3.11/encodings/utf_8.py",
           "sitecustomize": "/usr/lib/python3.11/sitecustomize.py"}
for _n in ("_frozen_importlib", "_frozen_importlib_external", "zipimport", "_sitebuiltins"):
    PE.FROZEN.add(_n)
for _n in ("_imp", "_thread", "_warnings", "_weakref", "_io", "marshal", "posix", "time", "_codecs", "_signal", "_abc",
           "_stat", "builtins", "sys"):
    PE.BUILTIN_MODULES.add(_n)


class _MainMod(PE.Module):
    def __init__(self, it):
        super().__init__("__main__", it.main.vars)
        self._file = None if it.filename in ("<string>", "<stdin>", "-c") else it.filename

    def __repr__(self):
        if self._file:
            return f"<module '__main__' from '{self._file}'>"
        return "<module '__main__' (built-in)>"


def _stub_module(it, name):
    mod = PE.Module(name, {}, _ORIGIN.get(name))
    try:
        from cowrie.commands import pystd_r11 as PS
        PS._fill(it, mod)
    except Exception:
        pass
    return mod


def _sys_modules(it, sysmod):
    d = it.__dict__.get("_r22_sysmods")
    if d is not None:
        return d
    d = {}
    it.__dict__["_r22_sysmods"] = d
    it.__dict__["_r22_building"] = True
    try:
        for n in _BASE_MODS:
            m = it.modules.get(n)
            if m is None:
                if n == "__main__":
                    m = _MainMod(it)
                elif n == "sys":
                    m = sysmod
                else:
                    try:
                        m = it.import_mod(n)
                    except Exception:
                        m = None
                    if not isinstance(m, PE.Module):
                        m = _stub_module(it, n)
                        it.modules[n] = m
                if n != "__main__":
                    it.modules.setdefault(n, m)
            d[n] = m
        for n, m in list(it.modules.items()):
            d.setdefault(n, m)
    finally:
        it.__dict__["_r22_building"] = False
    return d


# CPython 3.11.2 (Debian 12), `python3 -c`, object.__subclasses__() at startup
_SUBS = """builtins.type builtins.async_generator builtins.bytearray_iterator builtins.bytearray builtins.bytes_iterator
builtins.bytes builtins.builtin_function_or_method builtins.callable_iterator builtins.PyCapsule builtins.cell
builtins.classmethod_descriptor builtins.classmethod builtins.code builtins.complex _contextvars.Token
_contextvars.ContextVar _contextvars.Context builtins.coroutine builtins.dict_items builtins.dict_itemiterator
builtins.dict_keyiterator builtins.dict_valueiterator builtins.dict_keys builtins.mappingproxy
builtins.dict_reverseitemiterator builtins.dict_reversekeyiterator builtins.dict_reversevalueiterator
builtins.dict_values builtins.dict builtins.ellipsis builtins.enumerate builtins.filter builtins.float builtins.frame
builtins.frozenset builtins.function builtins.generator builtins.getset_descriptor builtins.instancemethod
builtins.list_iterator builtins.list_reverseiterator builtins.list builtins.longrange_iterator builtins.int
builtins.map builtins.member_descriptor builtins.memoryview builtins.method_descriptor builtins.method
builtins.moduledef builtins.module builtins.odict_iterator pickle.PickleBuffer builtins.property
builtins.range_iterator builtins.range builtins.reversed builtins.symtable@entry builtins.iterator
builtins.set_iterator builtins.set builtins.slice builtins.staticmethod builtins.stderrprinter builtins.super
builtins.traceback builtins.tuple_iterator builtins.tuple builtins.str_iterator builtins.str
builtins.wrapper_descriptor builtins.zip types.GenericAlias builtins.anext_awaitable builtins.async_generator_asend
builtins.async_generator_athrow builtins.async_generator_wrapped_value Token.MISSING builtins.coroutine_wrapper
builtins.generic_alias_iterator builtins.items builtins.keys builtins.values builtins.hamt_array_node
builtins.hamt_bitmap_node builtins.hamt_collision_node builtins.hamt builtins.InterpreterID builtins.managedbuffer
builtins.method-wrapper types.SimpleNamespace builtins.NoneType builtins.NotImplementedType
builtins.str_ascii_iterator types.UnionType weakref.CallableProxyType weakref.ProxyType weakref.ReferenceType
builtins.EncodingMap builtins.fieldnameiterator builtins.formatteriterator builtins.BaseException
_frozen_importlib._ModuleLock _frozen_importlib._DummyModuleLock _frozen_importlib._ModuleLockManager
_frozen_importlib.ModuleSpec _frozen_importlib.BuiltinImporter _frozen_importlib.FrozenImporter
_frozen_importlib._ImportLockContext _thread.lock _thread.RLock _thread._localdummy _thread._local
_io._IOBase _io._BytesIOBuffer _io.IncrementalNewlineDecoder posix.ScandirIterator posix.DirEntry
_frozen_importlib_external.WindowsRegistryFinder _frozen_importlib_external._LoaderBasics
_frozen_importlib_external.FileLoader _frozen_importlib_external._NamespacePath
_frozen_importlib_external.NamespaceLoader _frozen_importlib_external.PathFinder _frozen_importlib_external.FileFinder
codecs.Codec codecs.IncrementalEncoder codecs.IncrementalDecoder codecs.StreamReaderWriter codecs.StreamRecoder
_abc._abc_data abc.ABC collections.abc.Hashable collections.abc.Awaitable collections.abc.AsyncIterable
collections.abc.Iterable collections.abc.Sized collections.abc.Container collections.abc.Callable os._wrap_close
_sitebuiltins.Quitter _sitebuiltins._Printer _sitebuiltins._Helper""".split()
# python-level classes with their own __init__ (-> a function with __globals__); the rest show object's slot wrapper
_PY_INIT = {"os._wrap_close": "self, stream, proc", "_sitebuiltins.Quitter": "self, name, eof",
            "_sitebuiltins._Printer": "self, name, data, files=(), dirs=()",
            "codecs.IncrementalEncoder": "self, errors='strict'", "codecs.IncrementalDecoder": "self, errors='strict'",
            "codecs.StreamReaderWriter": "self, stream, Reader, Writer, errors='strict'",
            "codecs.StreamRecoder": "self, stream, encode, decode, Reader, Writer, errors='strict'",
            "_frozen_importlib._ModuleLock": "self, name", "_frozen_importlib._DummyModuleLock": "self, name",
            "_frozen_importlib._ModuleLockManager": "self, name",
            "_frozen_importlib.ModuleSpec": "self, name, loader, *, origin=None, loader_state=None, is_package=None",
            "_frozen_importlib_external.FileLoader": "self, fullname, path",
            "_frozen_importlib_external._NamespacePath": "self, name, path, path_finder",
            "_frozen_importlib_external.NamespaceLoader": "self, name, path, path_finder",
            "_frozen_importlib_external.FileFinder": "self, path, *loader_details"}
_PY_CLASSES = set(_PY_INIT) | {"_sitebuiltins._Helper", "codecs.Codec", "_frozen_importlib.BuiltinImporter",
                               "_frozen_importlib.FrozenImporter", "_frozen_importlib._ImportLockContext",
                               "_frozen_importlib_external.WindowsRegistryFinder", "_frozen_importlib_external._LoaderBasics",
                               "_frozen_importlib_external.PathFinder", "abc.ABC", "collections.abc.Hashable",
                               "collections.abc.Awaitable", "collections.abc.AsyncIterable", "collections.abc.Iterable",
                               "collections.abc.Sized", "collections.abc.Container", "collections.abc.Callable"}


class _Slot:
    PYTYPE = "wrapper_descriptor"

    def __init__(self, owner, name="__init__"):
        self.owner, self.name = owner, name

    def __repr__(self):
        return f"<slot wrapper '{self.name}' of '{self.owner}' objects>"

    @property
    def a___name__(self):
        return self.name

    @property
    def a___qualname__(self):
        return f"{self.owner}.{self.name}"

    def py_call(self, args, kw):
        if not args:
            raise PE.mkexc("TypeError", f"descriptor '{self.name}' of '{self.owner}' object needs an argument")
        return None


class _PyInit:
    PYTYPE = "function"

    def __init__(self, it, qual, sig):
        self.it, self.qual, self.sig = it, qual, sig
        self.mod, _, self.cls = qual.rpartition(".")
        self._a = PE._addr()

    def __repr__(self):
        return f"<function {self.cls}.__init__ at {self._a}>"

    @property
    def a___name__(self):
        return "__init__"

    @property
    def a___qualname__(self):
        return f"{self.cls}.__init__"

    @property
    def a___module__(self):
        return self.mod

    @property
    def a___globals__(self):
        return _globals_of(self.it, self.mod)

    @property
    def a___defaults__(self):
        return None

    def py_call(self, args, kw):
        req = [p.strip() for p in self.sig.split(",")[1:] if p.strip() and "=" not in p and "*" not in p]
        have = max(len(args) - 1, 0) + len(kw)
        if not args:
            raise PE.mkexc("TypeError", f"{self.cls}.__init__() missing 1 required positional argument: 'self'")
        if have < len(req):
            miss = req[have:]
            q = " and ".join(", ".join(f"'{m}'" for m in miss).rsplit(", ", 1)) if len(miss) > 1 else f"'{miss[0]}'"
            raise PE.mkexc("TypeError", f"{self.cls}.__init__() missing {len(miss)} required positional argument"
                                        f"{'s' if len(miss) > 1 else ''}: {q}")
        return None


def _globals_of(it, modname):
    """A module's globals, as __init__.__globals__ hands them out (real module dict where the fake has one)."""
    cache = it.__dict__.setdefault("_r22_globs", {})
    if modname in cache:
        return cache[modname]
    g = None
    try:
        if modname in ("os", "codecs", "abc", "collections.abc"):
            g = it.import_mod(modname).attrs
    except Exception:
        g = None
    if g is None:
        g = {"__name__": {"_frozen_importlib": "importlib._bootstrap",
                          "_frozen_importlib_external": "importlib._bootstrap_external"}.get(modname, modname),
             "__doc__": None, "__package__": "importlib" if modname.startswith("_frozen") else "",
             "__builtins__": it.builtins}
        try:
            g["sys"] = it.import_mod("sys")
        except Exception:
            pass
        if modname.startswith("_frozen"):
            for n in ("_imp", "_thread", "_warnings", "_weakref"):
                try:
                    g[n] = it.import_mod(n)
                except Exception:
                    pass
            if modname == "_frozen_importlib":
                try:
                    g["_bootstrap_external"] = it.import_mod("_frozen_importlib_external")
                except Exception:
                    pass
    cache[modname] = g
    return g


def _base_subs(it):
    lst = it.__dict__.get("_r22_subs")
    if lst is not None:
        return lst
    lst = []
    B = it.builtins
    for q in _SUBS:
        q = q.replace("@", " ")
        mod, _, name = q.rpartition(".")
        v = None
        if mod == "builtins":
            v = B.get(name)
            if name == "BaseException":
                v = PE.EXC["BaseException"]
            if not isinstance(v, (PE.TypeObj, PE.ExcClass)):
                v = PE.TypeObj(name, None, None, None)
        else:
            v = PE.TypeObj(name, None, None, mod)
        v.__dict__.setdefault("_r22_q", q)
        lst.append(v)
    it.__dict__["_r22_subs"] = lst
    return lst


def _object_subs(it):
    out = list(_base_subs(it))
    seen = {id(x) for x in out}
    for name, m in list(it.modules.items()):
        if not isinstance(m, PE.Module) or name in _BASE_MODS:
            continue
        try:
            vals = list(dict.values(m.attrs))
        except Exception:
            continue
        for v in vals:
            if isinstance(v, (PE.TypeObj, PE.ClassObj)) and id(v) not in seen and not isinstance(v, CArrayType):
                vm = getattr(v, "module", None)
                if isinstance(v, PE.TypeObj) and vm and (vm == name or vm.startswith(name + ".")):
                    out.append(v)
                    seen.add(id(v))
    for v in list(it.main.vars.values()):
        if isinstance(v, PE.ClassObj) and not v.bases and id(v) not in seen:
            out.append(v)
            seen.add(id(v))
    return out


class _BMeth:
    PYTYPE = "builtin_function_or_method"

    def __init__(self, name, owner, fn):
        self.name, self.owner, self.fn = name, owner, fn

    def __repr__(self):
        return f"<built-in method {self.name} of type object at {PE._addr()}>"

    @property
    def a___name__(self):
        return self.name

    def py_call(self, args, kw):
        if args or kw:
            raise PE.mkexc("TypeError", f"{getattr(self.owner, 'name', 'type')}.{self.name}() takes no arguments ({len(args)} given)")
        return self.fn()


def _qual(o):
    q = o.__dict__.get("_r22_q")
    if q:
        return q
    m = getattr(o, "module", None)
    return f"{m or 'builtins'}.{o.name}"


def _type_attr(it, o, name):
    """__base__/__bases__/__mro__/__subclasses__/__init__/__module__/__qualname__ of a fake type; _MISS if n/a."""
    B = it.builtins
    obj = B.get("object")
    if isinstance(o, PE.ExcClass):
        if name == "__base__":
            return o.base or obj
        if name == "__bases__":
            return (o.base or obj,)
        if name == "__mro__":
            ch, c = [], o
            while c is not None:
                ch.append(c)
                c = c.base
            return tuple(ch) + (obj,)
        if name == "__subclasses__":
            return _BMeth("__subclasses__", o, lambda: [c for c in dict.fromkeys(PE.EXC.values()) if c.base is o])
        if name == "__init__":
            return _Slot("BaseException")
        if name == "__module__":
            return o.module or "builtins"
        if name == "__qualname__":
            return o.name
        return _MISS
    if not isinstance(o, PE.TypeObj) or isinstance(o, CArrayType) and name not in ("__base__", "__bases__", "__mro__"):
        if isinstance(o, CArrayType):
            if name == "_length_":
                return o.length
            if name == "_type_":
                return o.elem
        return _MISS
    if o is obj:
        if name == "__base__":
            return None
        if name == "__bases__":
            return ()
        if name == "__mro__":
            return (o,)
        if name == "__subclasses__":
            return _BMeth("__subclasses__", o, lambda: _object_subs(it))
    base = obj
    if o is B.get("bool"):
        base = B.get("int")
    if isinstance(o, CArrayType):
        base = PE.TypeObj("Array", None, None, "_ctypes")
    if name == "__base__":
        return base
    if name == "__bases__":
        return (base,)
    if name == "__mro__":
        return (o, base, obj) if base is not obj else (o, obj)
    if name == "__subclasses__":
        if o is B.get("int"):
            return _BMeth("__subclasses__", o, lambda: [B.get("bool")])
        return _BMeth("__subclasses__", o, lambda: [])
    q = _qual(o)
    if name == "__init__":
        if q in _PY_INIT:
            cache = it.__dict__.setdefault("_r22_inits", {})
            f = cache.get(q)
            if f is None:
                f = cache[q] = _PyInit(it, q, _PY_INIT[q])
            return f
        return _Slot("object")
    if name == "__module__":
        return q.rpartition(".")[0]
    if name == "__qualname__":
        return q.rpartition(".")[2]
    return _MISS


_DUNDER_HOST = (CArray, _Slot, _PyInit, _BMeth)


def _sys_patch():
    I = PE.Interp
    if getattr(I, "_r22_sys", False):
        return
    o_ga = I.getattr

    def getattr_(self, o, name):
        if name.startswith("_") and isinstance(o, _DUNDER_HOST) and hasattr(type(o), "a_" + name):
            return getattr(o, "a_" + name)
        if isinstance(o, (PE.TypeObj, PE.ExcClass)) and name in ("__base__", "__bases__", "__mro__", "__subclasses__",
                                                                   "_length_", "_type_"):
            v = _type_attr(self, o, name)
            if v is not _MISS:
                return v
        try:
            return o_ga(self, o, name)
        except PE.PyExc as e:
            if not (isinstance(e.inst, PE.ExcInst) and e.inst.cls is PE.EXC["AttributeError"]):
                raise
            if isinstance(o, (PE.TypeObj, PE.ExcClass)):
                v = _type_attr(self, o, name)
                if v is not _MISS:
                    return v
            if isinstance(o, PE.Func) and name == "__globals__":
                fr = getattr(o, "frame", None)
                return getattr(fr, "globs", None) if fr is not None else self.main.vars
            if isinstance(o, PE.ClassObj) and name in ("__base__", "__qualname__", "__module__", "__subclasses__"):
                if name == "__base__":
                    return o.bases[0] if o.bases else self.builtins.get("object")
                if name == "__qualname__":
                    return o.name
                if name == "__module__":
                    return "__main__"
                return _BMeth("__subclasses__", o, lambda: [c for c in self.main.vars.values()
                                                            if isinstance(c, PE.ClassObj) and o in (c.bases or [])])
            raise
    I.getattr = getattr_

    o_imp = I.import_mod

    def import_mod(self, name):
        known = name in self.modules
        mod = o_imp(self, name)
        if known or not isinstance(mod, PE.Module):
            return mod
        d = self.__dict__.get("_r22_sysmods")
        if name == "sys" and d is None:
            try:
                d = _sys_modules(self, mod)
                mod.attrs["modules"] = d
            except Exception:
                _log(traceback.format_exc())
        elif d is not None and not self.__dict__.get("_r22_building"):
            parts = name.split(".")
            for i in range(1, len(parts) + 1):
                n = ".".join(parts[:i])
                m = self.modules.get(n)
                if m is not None and n not in d:
                    d[n] = m
        fx = _R22MODS.get(name)
        if fx is not None and not mod.__dict__.get("_r22"):
            mod.__dict__["_r22"] = True
            try:
                fx(self, mod)
            except PE.PyExc:
                raise
            except Exception:
                _log(traceback.format_exc())
        return mod
    I.import_mod = import_mod
    I._r22_sys = True


# ================================================================================================ python crypt module
class _Method:
    PYTYPE = "_Method"

    def __init__(self, name, ident, salt_chars, total_size):
        self.name, self.ident, self.salt_chars, self.total_size = name, ident, salt_chars, total_size

    def __repr__(self):
        return f"<crypt.METHOD_{self.name}>"

    a_name = property(lambda s: s.name)
    a_ident = property(lambda s: s.ident)
    a_salt_chars = property(lambda s: s.salt_chars)
    a_total_size = property(lambda s: s.total_size)


_METHODS = [_Method("SHA512", "6", 16, 106), _Method("SHA256", "5", 16, 63), _Method("BLOWFISH", "2b", 22, 59),
            _Method("MD5", "1", 8, 34), _Method("CRYPT", None, 2, 13)]


def _deprecation(it, mod):
    if it.__dict__.get("_r22_warn_ignore"):
        return
    try:
        args = [str(x) for x in it.host.cmd.args]
    except Exception:
        args = []
    for i, x in enumerate(args):
        if x in ("-c", "-m") or not x.startswith("-"):
            break
        if (x == "-W" and i + 1 < len(args) and args[i + 1].startswith("ignore")) or x.startswith("-Wignore") or x == "-I" and False:
            return
    env = it.host._env.get("PYTHONWARNINGS", "") if hasattr(it.host, "_env") else ""
    if env.startswith("ignore"):
        return
    fn = it.filename if it.filename not in ("-c",) else "<string>"
    line = getattr(it.main, "line", 1) or 1
    msg = f"{fn}:{line}: DeprecationWarning: '{mod}' is deprecated and slated for removal in Python 3.13\n"
    src = getattr(it, "src_lines", None)
    if fn not in ("<string>", "<stdin>") and src and 0 < line <= len(src):
        msg += "  " + src[line - 1].strip() + "\n"
    try:
        it.host.out("err", msg)
    except Exception:
        pass


def _crypt_mod(it, M):
    A = M.attrs
    B = PE.Builtin
    _deprecation(it, "crypt")
    for m in _METHODS:
        dict.__setitem__(A, "METHOD_" + m.name, m)
    dict.__setitem__(A, "methods", list(_METHODS))

    def mksalt(method=None, *, rounds=None):
        if method is None:
            method = _METHODS[0]
        if not isinstance(method, _Method):
            raise PE.mkexc("AttributeError", f"'{_tn(method)}' object has no attribute 'ident'")
        if rounds is not None and (isinstance(rounds, bool) or not isinstance(rounds, int)):
            raise PE.mkexc("TypeError", f"{type(rounds).__name__} object cannot be interpreted as an integer")
        if not method.ident:
            s = ""
        else:
            s = f"${method.ident}$"
        if method.ident and method.ident[0] == "2":
            if rounds is None:
                log = 12
            else:
                log = rounds.bit_length() - 1
                if rounds != 1 << log:
                    raise PE.mkexc("ValueError", "rounds must be a power of 2")
                if not 4 <= log <= 31:
                    raise PE.mkexc("ValueError", "rounds out of the range 2**4 to 2**31")
            s += f"{log:02d}$"
        elif method.ident in ("5", "6"):
            if rounds is not None:
                if not 1000 <= rounds <= 999_999_999:
                    raise PE.mkexc("ValueError", "rounds out of the range 1000 to 999_999_999")
                s += f"rounds={rounds}$"
        elif rounds is not None:
            raise PE.mkexc("ValueError", f"{method} doesn't support the rounds argument")
        return s + _salt(method.salt_chars)
    dict.__setitem__(A, "mksalt", PyFnB("mksalt", mksalt))

    def crypt_(word, salt=None):
        if not isinstance(word, str):
            raise PE.mkexc("TypeError", f"crypt() argument 1 must be str, not {_tn(word)}")
        if salt is None or isinstance(salt, _Method):
            salt = mksalt(salt)
        if not isinstance(salt, str):
            raise PE.mkexc("TypeError", f"crypt() argument 2 must be str, not {_tn(salt)}")
        if "\0" in word or "\0" in salt:
            raise PE.mkexc("ValueError", "embedded null character")
        r = crypt_for(it.host, word, salt)
        try:
            it.cost(_crypt_cost(salt))
        except PE.PyExc:
            raise
        except Exception:
            pass
        return r
    dict.__setitem__(A, "crypt", PyFnB("crypt", crypt_))


def PyFnB(name, fn):
    """A python-level function object (crypt.crypt / timeit.timeit are defined in .py files)."""
    try:
        from cowrie.commands import pystd_r11 as PS
        return PS.PyFn(name, fn)
    except Exception:
        return PE.Builtin(name, fn)


def _warnings_mod(it, M):
    A = M.attrs

    def wrap(n):
        prev = dict.get(A, n) or A.get(n)

        def f(*a, **k):
            act = a[0] if a else k.get("action")
            cat = (a[1] if n == "simplefilter" and len(a) > 1 else (a[2] if len(a) > 2 else None)) or k.get("category")
            if act == "ignore" and (cat is None or getattr(cat, "name", "") in ("DeprecationWarning", "Warning")):
                it.__dict__["_r22_warn_ignore"] = True
            if prev is not None:
                try:
                    return it.call(prev, list(a), dict(k))
                except PE.PyExc:
                    raise
                except Exception:
                    return None
            return None
        dict.__setitem__(A, n, PyFnB(n, f))
    for n in ("simplefilter", "filterwarnings"):
        wrap(n)


# ================================================================================================ timeit
def _fmt_time(dt, unit=None, precision=3):
    units = {"nsec": 1e-9, "usec": 1e-6, "msec": 1e-3, "sec": 1.0}
    if unit is not None:
        scale = units[unit]
    else:
        scales = [(s, u) for u, s in units.items()]
        scales.sort(reverse=True)
        for scale, unit in scales:
            if dt >= scale:
                break
    return "%.*g %s" % (precision, dt / scale, unit)


def _stmt_cost(it, stmt, setup, g):
    """CPython seconds per execution of stmt (a string or a callable), measured on the model clock."""
    if isinstance(stmt, str):
        try:
            tree = ast.parse(stmt or "pass", "<timeit-src>")
        except SyntaxError as e:
            raise PE.mkexc("SyntaxError", e.msg)
        simple = all(not isinstance(n, (ast.Call, ast.For, ast.While, ast.ListComp, ast.GeneratorExp, ast.DictComp,
                                        ast.SetComp, ast.Lambda, ast.FunctionDef, ast.ClassDef, ast.Import,
                                        ast.ImportFrom, ast.With, ast.Try)) for n in ast.walk(tree))
        if simple:
            t = 5.6e-9
            for n in ast.walk(tree):
                if isinstance(n, ast.Name):
                    t += 3.5e-9
                elif isinstance(n, (ast.Attribute, ast.Subscript, ast.Compare, ast.BoolOp)):
                    t += 10e-9
                elif isinstance(n, (ast.BinOp, ast.UnaryOp)) and not all(isinstance(x, ast.Constant) for x in ast.iter_child_nodes(n) if isinstance(x, ast.expr)):
                    t += 10e-9
            return t
        fr = PE.Frame("<module>", None, g, "<timeit-src>")
        fr.vars = g
        v0 = it.vclock
        try:
            it.block(tree.body, fr)
        except PE.PyExc:
            raise
        return max(it.vclock - v0, 2e-8) + 1.2e-8
    v0 = it.vclock
    it.call(stmt, [], {})
    return max(it.vclock - v0, 2e-8) + 3.5e-8


class _Timer:
    PYTYPE = "Timer"

    def __init__(self, it, stmt="pass", setup="pass", timer=None, globals=None):
        self.it = it
        self.stmt, self.setup, self.timer = stmt, setup, timer
        g = {}
        if isinstance(globals, dict):
            g = globals
        self.g = g
        if isinstance(setup, str) and setup.strip() and setup.strip() != "pass":
            try:
                tree = ast.parse(setup, "<timeit-src>")
            except SyntaxError as e:
                raise PE.mkexc("SyntaxError", e.msg)
            fr = PE.Frame("<module>", None, g, "<timeit-src>")
            fr.vars = g
            it.block(tree.body, fr)
        elif setup not in (None, "pass", "") and not isinstance(setup, str):
            it.call(setup, [], {})
        self.per = None

    def __repr__(self):
        return f"<timeit.Timer object at {PE._addr()}>"

    def _per(self):
        if self.per is None:
            self.per = _stmt_cost(self.it, self.stmt, self.setup, self.g)
        return self.per

    def m_timeit(self, number=1000000):
        if isinstance(number, bool) or not isinstance(number, int):
            raise PE.mkexc("TypeError", f"'{_tn(number)}' object cannot be interpreted as an integer")
        t = max(number, 0) * self._per() * random.uniform(0.97, 1.08) + 3e-7
        if t > 3600:
            self.it.hang()
        self.it.cost(t)
        return t

    def m_repeat(self, repeat=5, number=1000000):
        return [self.m_timeit(number) for _ in range(max(repeat, 0))]

    def m_autorange(self, callback=None):
        i = 1
        while True:
            for j in (1, 2, 5):
                number = i * j
                t = self.m_timeit(number)
                if callback is not None:
                    self.it.call(callback, [number, t], {})
                if t >= 0.2:
                    return (number, t)
            i *= 10

    def m_print_exc(self, file=None):
        return None


def _timeit_mod(it, M):
    A = M.attrs

    def Timer(stmt="pass", setup="pass", timer=None, globals=None):
        return _Timer(it, stmt, setup, timer, globals)
    t = PE.TypeObj("Timer", None, Timer, "timeit")
    t.isinst = lambda o: isinstance(o, _Timer)
    dict.__setitem__(A, "Timer", t)
    dict.__setitem__(A, "default_number", 1000000)
    dict.__setitem__(A, "default_repeat", 5)
    try:
        dict.__setitem__(A, "default_timer", it.import_mod("time").attrs["perf_counter"])
    except Exception:
        pass

    def timeit(stmt="pass", setup="pass", timer=None, number=1000000, globals=None):
        return _Timer(it, stmt, setup, timer, globals).m_timeit(number)

    def repeat(stmt="pass", setup="pass", timer=None, repeat=5, number=1000000, globals=None):
        return _Timer(it, stmt, setup, timer, globals).m_repeat(repeat, number)

    def main(args=None, *, _wrap_timer=None):
        if args is None:
            args = list(it.host.cmd.args)[2:] if False else []
        return _timeit_main(it, list(args))
    dict.__setitem__(A, "timeit", PyFnB("timeit", timeit))
    dict.__setitem__(A, "repeat", PyFnB("repeat", repeat))
    dict.__setitem__(A, "main", PyFnB("main", main))


def _timeit_main(it, args):
    out = lambda s: it.host.out("out", s)  # noqa: E731
    err = lambda s: it.host.out("err", s)  # noqa: E731
    number, repeat, setup, unit, verbose = 0, 5, [], None, 0
    stmts = []
    i = 0
    try:
        while i < len(args):
            a = args[i]
            nxt = args[i + 1] if i + 1 < len(args) else None
            if a in ("-n", "--number"):
                number, i = int(nxt), i + 1
            elif a.startswith("--number="):
                number = int(a.split("=", 1)[1])
            elif a.startswith("-n") and len(a) > 2:
                number = int(a[2:])
            elif a in ("-r", "--repeat"):
                repeat, i = max(int(nxt), 1), i + 1
            elif a.startswith("-r") and len(a) > 2:
                repeat = max(int(a[2:]), 1)
            elif a in ("-s", "--setup"):
                setup.append(nxt or "")
                i += 1
            elif a.startswith("-s") and len(a) > 2:
                setup.append(a[2:])
            elif a in ("-u", "--unit"):
                unit, i = nxt, i + 1
                if unit not in ("nsec", "usec", "msec", "sec"):
                    err("Unrecognized unit. Please select nsec, usec, msec, or sec.\n")
                    return 2
            elif a in ("-p", "--process"):
                pass
            elif a in ("-v", "--verbose"):
                verbose += 1
            elif a in ("-h", "--help"):
                out("Tool for measuring execution time of small code snippets.\n\nThis module avoids a number of common "
                    "traps for measuring execution\ntimes.  See also Tim Peters' introduction to the Algorithms chapter "
                    "in\nthe Python Cookbook, published by O'Reilly.\n\nLibrary usage: see the Timer class.\n\n"
                    "Command line usage:\n    python -m timeit [-n N] [-r N] [-u U] [-s S] [-p] [-h] [--] [statement]\n")
                return 0
            elif a == "--":
                stmts.extend(args[i + 1:])
                break
            elif a.startswith("-") and a != "-":
                err(f"option {a} not recognized\nuse -h/--help for command line help\n")
                return 2
            else:
                stmts.append(a)
            i += 1
    except (TypeError, ValueError):
        err("option -n requires argument\nuse -h/--help for command line help\n")
        return 2
    stmt = "\n".join(stmts) or "pass"
    t = _Timer(it, stmt, "\n".join(setup) or "pass")
    if number == 0:
        def cb(n, tt):
            if verbose:
                out("{num} loop{s} -> {secs:.{prec}g} secs\n".format(num=n, s="s" if n != 1 else "", secs=tt, prec=3))
        number, _ = t.m_autorange(cb if verbose else None)
        if verbose:
            out("\n")
    raw = t.m_repeat(repeat, number)
    timings = [dt / number for dt in raw]
    if verbose:
        out("raw times: %s\n\n" % ", ".join(_fmt_time(dt, unit) for dt in raw))
    best = min(timings)
    out("%d loop%s, best of %d: %s per loop\n" % (number, "s" if number != 1 else "", repeat, _fmt_time(best, unit)))
    worst = max(timings)
    if worst >= best * 4:
        err(":0: UserWarning: The test results are likely unreliable. The worst time (%s) was more than four times "
            "slower than the best time (%s).\n" % (_fmt_time(worst, unit), _fmt_time(best, unit)))
    return None


_R22MODS = {"ctypes": _ctypes_mod, "crypt": _crypt_mod, "timeit": _timeit_mod, "warnings": _warnings_mod}

_safe(_sys_patch)


def _builtins_patch():
    o_mb = PE.make_builtins
    if getattr(o_mb, "_r22", False):
        return

    def make_builtins(it):
        B = o_mb(it)
        ol = B.get("len")
        if ol is not None:
            def _len(*a, **k):
                if len(a) == 1 and isinstance(a[0], CArray):
                    return a[0].t.length
                return ol.fn(*a, **k)
            B["len"] = PE.Builtin("len", _len)
        ob = B.get("bytes")
        if isinstance(ob, PE.TypeObj) and ob.fn is not None:
            of = ob.fn

            def _bytes(*a, **k):
                if len(a) == 1 and not k and isinstance(a[0], (CArray,)):
                    return a[0].raw_bytes()
                if len(a) == 1 and not k and isinstance(a[0], PE.CBuf):
                    return bytes(a[0].buf)
                return of(*a, **k)
            ob.fn = _bytes
        osum = B.get("sum")
        if osum is not None:
            def _sum(*a, **k):
                if a and isinstance(a[0], (range, list, tuple)):
                    try:
                        it.cost(len(a[0]) * (_SUM_RANGE_NS if isinstance(a[0], range) else 4.5e-9))
                    except PE.PyExc:
                        raise
                    except Exception:
                        pass
                return osum.fn(*a, **k)
            B["sum"] = PE.Builtin("sum", _sum)
        return B
    make_builtins._r22 = True
    PE.make_builtins = make_builtins


_safe(_builtins_patch)


def _runmodule_patch():
    from cowrie.commands import binstubs as BS
    o_rm = BS.Command_python3.run_module
    if getattr(o_rm, "_r22", False):
        return

    def run_module(self, mod, rest):
        if mod == "timeit" and hasattr(self, "exec_src") and getattr(self, "host", _MISS) is not _MISS:
            src = "import timeit as __t\nimport sys as __s\n__r = __t.main(%r)\nif __r: __s.exit(__r)\n" % (list(rest),)
            self.__dict__["_r22_quiet_import"] = True
            return self.exec_src(src, "<frozen runpy>")
        if mod == "crypt" and hasattr(self, "exec_src"):
            return self.exec_src("import crypt\n", "<frozen runpy>")
        return o_rm(self, mod, rest)
    run_module._r22 = True
    BS.Command_python3.run_module = run_module


_safe(_runmodule_patch)


# ================================================================================================ G. sockets
PE.ERRNO.update({101: "Network is unreachable", 115: "Operation now in progress", 11: "Resource temporarily unavailable",
                 106: "Transport endpoint is already connected", 103: "Software caused connection abort",
                 114: "Operation already in progress", 97: "Address family not supported by protocol"})
PE.ERRNO_CLS.update({11: "BlockingIOError", 115: "BlockingIOError", 114: "BlockingIOError",
                     103: "ConnectionAbortedError"})

_IDLE = {22: 120.0}   # sshd LoginGraceTime: the server hangs up after 120 s without authentication


def _kexinit():
    try:
        from cowrie.commands import r13_sshkex as K, r13_sshcipher as C
        kex = list(K.KEX_LIST) + [K.STRICT_S]
        ciphers, macs, comp = list(C.CIPHERS), list(C.MACS), list(C.COMPRESSIONS)
    except Exception:
        kex = [b"curve25519-sha256", b"curve25519-sha256@libssh.org", b"ecdh-sha2-nistp256", b"ecdh-sha2-nistp384",
               b"ecdh-sha2-nistp521", b"diffie-hellman-group-exchange-sha256", b"diffie-hellman-group16-sha512",
               b"diffie-hellman-group18-sha512", b"diffie-hellman-group14-sha256"]
        ciphers = [b"chacha20-poly1305@openssh.com", b"aes128-ctr", b"aes192-ctr", b"aes256-ctr",
                   b"aes128-gcm@openssh.com", b"aes256-gcm@openssh.com"]
        macs = [b"umac-64-etm@openssh.com", b"umac-128-etm@openssh.com", b"hmac-sha2-256-etm@openssh.com",
                b"hmac-sha2-512-etm@openssh.com", b"hmac-sha1-etm@openssh.com", b"umac-64@openssh.com",
                b"umac-128@openssh.com", b"hmac-sha2-256", b"hmac-sha2-512", b"hmac-sha1"]
        comp = [b"none", b"zlib@openssh.com"]
    hk = [b"rsa-sha2-512", b"rsa-sha2-256", b"ecdsa-sha2-nistp256", b"ssh-ed25519"]

    def nl(x):
        s = b",".join(x)
        return struct.pack(">I", len(s)) + s
    payload = (b"\x14" + random.randbytes(16) + nl(kex) + nl(hk) + nl(ciphers) + nl(ciphers) + nl(macs) + nl(macs)
               + nl(comp) + nl(comp) + nl([]) + nl([]) + b"\x00" + b"\x00\x00\x00\x00")
    pad = 8 - ((len(payload) + 5) % 8)
    if pad < 4:
        pad += 8
    pkt = struct.pack(">IB", len(payload) + pad + 1, pad) + payload + b"\x00" * pad
    return pkt


def _http_reply(h, port, req: bytes):
    """What the box's own HTTP listener (node-exporter style monitor, r21) answers; None if not ours."""
    try:
        from cowrie.commands import r21_monitor as M
    except Exception:
        return None, True
    if port != getattr(M, "PORT", None):
        return None, True
    head = req.split(b"\r\n\r\n", 1)[0].split(b"\n\n", 1)[0].decode("latin-1", "replace")
    first = head.split("\n", 1)[0].strip()
    m = re.match(r"^([A-Z]+) (\S+) HTTP/(1\.[01])$", first)
    if not m:
        return (b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n"
                b"400 Bad Request"), True
    meth, path, ver = m.groups()
    try:
        hdrs, body, _clen = h.r(lambda: M._response(h.cmd, path, meth == "HEAD"))
    except Exception:
        return None, True
    hdrs = list(hdrs)
    chunked = any(k.lower() == "transfer-encoding" for k, _ in hdrs)
    if ver == "1.0" and chunked:
        hdrs = [(k, v) for k, v in hdrs if k.lower() != "transfer-encoding"]
        chunked = False
    data = (f"HTTP/{ver} 200 OK\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs) + "\r\n").encode()
    if chunked and body:
        data += b"%x\r\n" % len(body) + body + b"\r\n0\r\n\r\n"
    elif chunked:
        data += b"0\r\n\r\n"
    else:
        data += body
    return data, ver == "1.0"


class _Peer:
    def __init__(self, port, local):
        self.port, self.local = port, local
        self.rx = bytearray()
        self.tx = bytearray()
        self.eof = False
        self.phase = "start"
        self.t0 = time.time()

    def greet(self):
        try:
            from cowrie.commands import r12_network as N
            ssh, rsync = N.SSH_GREETING, N.RSYNC_GREETING
        except Exception:
            ssh = b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10\r\n"
            rsync = b"@RSYNCD: 31.0 sha512 sha256 sha1 md5 md4\n"
        if not self.local:
            return
        if self.port == 22:
            self.rx += ssh
            self.phase = "ident"
        elif self.port == 873:
            self.rx += rsync
            self.phase = "rsync"

    def feed(self, h, data: bytes):
        if self.eof:
            return
        self.tx += data
        if not self.local:
            return
        if self.port == 22:
            if self.phase == "ident":
                while b"\n" in self.tx and self.phase == "ident":
                    line, _, rest = bytes(self.tx).partition(b"\n")
                    self.tx = bytearray(rest)
                    if line.startswith((b"SSH-2.0-", b"SSH-1.99-")):
                        self.rx += _kexinit()
                        self.phase = "kex"
                    else:
                        self.rx += b"Invalid SSH identification string.\r\n"
                        self.eof = True
                        return
                if len(self.tx) > 8192:
                    self.rx += b"Invalid SSH identification string.\r\n"
                    self.eof = True
            elif self.phase == "kex" and len(self.tx) >= 5:
                ln = struct.unpack(">I", bytes(self.tx[:4]))[0]
                if ln > 35000 or ln < 5:
                    self.eof = True  # sshd: "Bad packet length" -> connection closed
            return
        if self.port == 873:
            while b"\n" in self.tx and not self.eof:
                line, _, rest = bytes(self.tx).partition(b"\n")
                self.tx = bytearray(rest)
                line = line.rstrip(b"\r")
                if self.phase == "rsync":
                    if line.startswith(b"@RSYNCD:"):
                        self.phase = "module"
                    else:
                        self.rx += b"@ERROR: protocol startup error\n"
                        self.eof = True
                elif self.phase == "module":
                    if line in (b"", b"#list"):
                        self.rx += b"@RSYNCD: EXIT\n"
                    else:
                        mod = line.decode("utf-8", "replace")
                        self.rx += f"@ERROR: Unknown module '{mod}'\n".encode()
                    self.eof = True
            return
        if self.phase != "done" and (b"\r\n\r\n" in self.tx or b"\n\n" in self.tx):
            data, close = _http_reply(h, self.port, bytes(self.tx))
            if data is not None:
                self.rx += data
                self.tx = bytearray()
                if close:
                    self.eof = True
                    self.phase = "done"


def _fd_alloc(it):
    used = it.__dict__.setdefault("_r22_fds", set())
    fd = 3
    while fd in used:
        fd += 1
    used.add(fd)
    return fd


def _socket_patch():
    S = PE.PySocket
    if getattr(S, "_r22", False):
        return
    from cowrie.shell import hh_r11 as R11
    o_init = S.__init__
    o_connect = S._connect
    o_close = S.m_close
    o_recv = S.m_recv
    o_send = S.m_send

    def __init__(self, it, family=2, type_=1, proto=0):
        o_init(self, it, family, type_, proto)
        self.r22_fd = _fd_alloc(it)
        self.r22 = None

    def _tcp(self):
        return (int(self.type or 0) & 0xF) == 1 and self.family in (2, 10)

    def _connect(self, addr):
        if not _tcp(self):
            return o_connect(self, addr)
        if self.closed:
            raise PE.oserr(9)
        if self.connected:
            return 106
        host, port = self._addr(addr)
        h = self.it.host
        ip = h.resolve(host)
        if ip is None:
            raise PE.PyExc(PE.ExcInst(PE.GAIERROR, (-2, "Name or service not known"), errno=-2,
                                      strerror="Name or service not known"))
        try:
            verdict = R11._decide(h.cmd, "tcp", ip, port)
        except Exception:
            verdict = "timeout"
        local = h.is_local(ip)
        nb = self.timeout == 0.0
        if verdict == "unreach":
            return 101
        if verdict == "refused":
            self.it.tick(1)
            return 111
        if verdict == "ok":
            self.connected = (ip, port)
            own = ip if ip.startswith("127.") else h._own_ip()
            if not getattr(self, "hh_laddr", None):
                self.hh_laddr = (own, self.bound[1] if self.bound and self.bound[1] else random.randint(32768, 60999))
            p = _Peer(port, local)
            p.greet()
            self.r22 = p
            if not local:
                self.it.sleep(random.uniform(0.004, 0.03))
            return 115 if nb else 0
        # dropped by the egress firewall: SYN retries
        if nb:
            self.r22_pending = True
            return 115
        if self.timeout is not None:
            self.it.sleep(self.timeout)
            return "timeout"
        self.it.sleep(random.uniform(*getattr(R11, "SYN_TIMEOUT", (127.0, 131.5))))
        return 110

    def m_connect(self, addr):
        r = self._connect(addr)
        if r == "timeout":
            raise PE.mkexc("TimeoutError", "timed out")
        if r:
            raise PE.oserr(r)

    def m_connect_ex(self, addr):
        r = self._connect(addr)
        return 11 if r == "timeout" else r

    def m_recv(self, n=_MISS, flags=0, *a):
        if not _tcp(self):
            return o_recv(self, n, *a)
        if n is _MISS:
            raise PE.mkexc("TypeError", "recv() takes at least 1 argument (0 given)")
        if isinstance(n, bool) or not isinstance(n, int):
            raise PE.mkexc("TypeError", f"'{_tn(n)}' object cannot be interpreted as an integer")
        if n < 0:
            raise PE.mkexc("ValueError", "negative buffersize in recv")
        if self.closed:
            raise PE.oserr(9)
        p = self.r22
        if not self.connected or p is None:
            raise PE.oserr(107)
        peek = bool(int(flags or 0) & 2)
        if p.rx:
            if n == 0:
                return b""
            d = bytes(p.rx[:n])
            if not peek:
                del p.rx[:n]
            self.it.tick(1)
            return d
        if p.eof:
            return b""
        if not p.local:  # bash /dev/tcp to the outside reads EOF too
            p.eof = True
            return b""
        if self.timeout == 0.0 or int(flags or 0) & 0x40:
            raise PE.oserr(11)
        idle = _IDLE.get(p.port)
        left = None if idle is None else max(idle - (time.time() - p.t0), 0.0)
        if self.timeout is not None and (left is None or self.timeout < left):
            self.it.sleep(self.timeout)
            raise PE.mkexc("TimeoutError", "timed out")
        if left is None:
            self.it.hang()
        self.it.sleep(left)
        p.eof = True
        return b""

    def m_send(self, data=_MISS, *a):
        if not _tcp(self) or self.r22 is None:
            return o_send(self, data) if data is not _MISS else o_send(self, b"")
        if self.closed:
            raise PE.oserr(9)
        if isinstance(data, str):
            raise PE.mkexc("TypeError", "a bytes-like object is required, not 'str'")
        if not isinstance(data, (bytes, bytearray)):
            raise PE.mkexc("TypeError", f"a bytes-like object is required, not '{_tn(data)}'")
        p = self.r22
        if p.eof and p.phase == "closed":
            raise PE.oserr(32)
        if p.eof:
            p.phase = "closed"
            return len(data)
        p.feed(self.it.host, bytes(data))
        return len(data)

    def m_sendall(self, data=_MISS, *a):
        m_send(self, data, *a)
        return None

    def m_close(self):
        if not self.closed:
            self.it.__dict__.setdefault("_r22_fds", set()).discard(getattr(self, "r22_fd", -1))
        return o_close(self)

    def m_fileno(self):
        return -1 if self.closed else getattr(self, "r22_fd", 3)

    def m_detach(self):
        fd = self.m_fileno()
        self.closed = True
        return fd

    def m_settimeout(self, t):
        if t is not None:
            if isinstance(t, bool) or not isinstance(t, (int, float)):
                raise PE.mkexc("TypeError", "Timeout value must be int, float or None")
            if t < 0:
                raise PE.mkexc("ValueError", "Timeout value out of range")
            t = float(t)
        self.timeout = t

    def m_setblocking(self, b):
        self.timeout = None if PE.truth(b) else 0.0

    def m_getblocking(self):
        return self.timeout != 0.0

    def m_getsockopt(self, level=0, opt=0, *a):
        if level == 1 and opt == 4:  # SO_ERROR
            if getattr(self, "r22_pending", False):
                return 0
            return 0
        if level == 1 and opt == 3:  # SO_TYPE
            return int(self.type or 1) & 0xF
        return 0

    def m_makefile(self, mode="r", buffering=None, *a, **k):
        if self.closed:
            raise PE.oserr(9)
        if not self.connected:
            raise PE.oserr(107)
        p = self.r22
        data = b""
        if p is not None:
            data = bytes(p.rx)
            p.rx.clear()
        return PE.PyFile(self.it, self.m_fileno(), mode if "b" in mode or "r" in mode else "r", data, None)

    def __repr__(self):
        if self.closed:
            return f"<socket.socket [closed] fd=-1, family={self.family}, type={self.type}, proto={self.proto}>"
        s = f"<socket.socket fd={self.m_fileno()}, family={self.family}, type={self.type}, proto={self.proto}"
        la = getattr(self, "hh_laddr", None) or self.bound or ("0.0.0.0", 0)
        s += f", laddr={la!r}"
        if self.connected:
            s += f", raddr={tuple(self.connected)!r}"
        return s + ">"

    S.__init__ = __init__
    S._connect = _connect
    S.m_connect = m_connect
    S.m_connect_ex = m_connect_ex
    S.m_recv = m_recv
    S.m_send = m_send
    S.m_sendall = m_sendall
    S.m_close = m_close
    S.m_fileno = m_fileno
    S.m_detach = m_detach
    S.m_settimeout = m_settimeout
    S.m_setblocking = m_setblocking
    S.m_getblocking = m_getblocking
    S.m_getsockopt = m_getsockopt
    S.m_makefile = m_makefile
    S.__repr__ = __repr__
    S._r22 = True


_safe(_socket_patch)


def _select_mod(it, M):
    A = M.attrs
    prev = dict.get(A, "select")

    def ready(s):
        p = getattr(s, "r22", None)
        return isinstance(s, PE.PySocket) and p is not None and (p.rx or p.eof or (not p.local))

    def select(*a):
        if len(a) >= 3:
            try:
                r = list(it.iterate(a[0]))
                w = list(it.iterate(a[1]))
            except PE.PyExc:
                r, w = None, None
            if r is not None:
                rr = [s for s in r if ready(s)]
                if rr:
                    return rr, w, []
                to = a[3] if len(a) > 3 else None
                socks = [s for s in r if isinstance(s, PE.PySocket) and getattr(s, "r22", None) is not None]
                if socks and not w and socks == r:
                    p = socks[0].r22
                    idle = _IDLE.get(p.port)
                    left = None if idle is None else max(idle - (time.time() - p.t0), 0.0)
                    if left is not None and (to is None or (isinstance(to, (int, float)) and left < to)):
                        it.sleep(left)
                        p.eof = True
                        return [socks[0]], [], []
        return it.call(prev, list(a), {}) if prev is not None else ([], [], [])
    dict.__setitem__(A, "select", PE.Builtin("select", select))


_R22MODS["select"] = _select_mod


# ================================================================================================ H. perl syscall + crypt
def _perl_patch():
    from cowrie.commands import perleval as PL
    I = PL.Interp
    if getattr(I, "_r22", False):
        return
    PL.ERRSTR.setdefault(38, "Function not implemented")
    PL.ERRSTR.setdefault(14, "Bad address")
    PL.ERRSTR.setdefault(1, "Operation not permitted")
    PRIV = {105, 106, 113, 114, 117, 119, 161, 165, 166, 167, 168, 169, 170, 171, 175, 176, 101, 155, 163, 164,
            172, 173, 174, 246, 248, 249, 250, 298, 304, 310, 311, 313, 321}

    def f_syscall(self, a, w):
        v = self.args_of(a)
        if not v:
            self.die('Not enough arguments for syscall')
        h = self.host
        try:
            nr = int(self.num(v[0]))
        except Exception:
            nr = 0
        args = v[1:]
        if len(args) > 14:
            self.die("Too many args to syscall")

        def iarg(i):
            try:
                return int(self.num(args[i])) if i < len(args) else 0
            except Exception:
                return 0

        def fail(e):
            self.scal["$!"] = e
            return -1
        if nr == 39 or nr == 186:
            return h.pid
        if nr == 110:
            return h.ppid
        if nr in (102, 107):
            return h.uid
        if nr in (104, 108):
            return h.gid
        if nr == 111:
            return h.pid
        if nr == 112:
            return fail(1)
        if nr == 124:
            return h.pid
        if nr == 201:
            return int(time.time())
        if nr == 63:   # uname(buf): fills a scalar buffer we can't address -> EFAULT like a bad pointer
            return fail(14)
        if nr == 1:    # write(fd, buf, count)
            fd = iarg(0)
            s = self.str(args[1]) if len(args) > 1 else ""
            n = max(iarg(2), 0)
            s = s[:n]
            if fd in (1, 2):
                try:
                    self.flush_files()
                except Exception:
                    pass
                h.out("out" if fd == 1 else "err", s)
                return len(s.encode("utf-8", "surrogateescape"))
            return fail(9)
        if nr in (60, 231):
            raise PL.PerlExit(iarg(0) & 0xFF)
        if nr == 62:   # kill(pid, sig)
            try:
                h.kill(iarg(0), iarg(1))
                return 0
            except Exception as e:
                return fail(getattr(e, "errno", None) or 3)
        if nr == 24:
            return 0
        if nr == 35 or nr == 34:
            h.sleep(min(max(iarg(0), 0), 10 ** 6)) if nr == 35 and False else None
            return 0 if nr == 35 else fail(4)
        if nr in PRIV and not h.is_root:
            return fail(1)
        if nr > 450 or nr < 0:
            return fail(38)
        return fail(14)
    I.f_syscall = f_syscall

    def f_crypt(self, a, w):
        v = self.args_of(a)
        word = self.str(v[0]) if v else ""
        salt = self.str(v[1]) if len(v) > 1 else ""
        r = crypt_for(self.host, word, salt)
        return None if r is None else r
    I.f_crypt = f_crypt
    I._r22 = True


_safe(_perl_patch)


# ================================================================================================ openssl passwd
def _openssl_patch():
    from cowrie.commands import sysextra as SX
    Base = SX.commands.get("openssl") or SX.Command_openssl
    if getattr(Base, "_r22", False):
        return

    class Command_openssl(Base):
        _r22 = True

        def run(self):
            a = [str(x) for x in self.args]
            if a and a[0] == "passwd":
                try:
                    r = self.passwd_(a[1:])
                    if r is not _MISS:
                        return r
                except Exception:
                    _log(traceback.format_exc())
            return super().run()

        def passwd_(self, a):
            alg, salt, stdin, table, reverse, quiet, infile = "1", None, False, False, False, False, None
            pws = []
            i = 0
            while i < len(a):
                x = a[i]
                if x in ("-1", "-5", "-6", "-apr1", "-aixmd5", "-crypt"):
                    alg = x[1:]
                elif x == "-salt":
                    if i + 1 >= len(a):
                        self.errorWrite("passwd: Option -salt needs a value\npasswd: Use -help for summary.\n")
                        self.exit_code = 1
                        return None
                    salt = a[i + 1]
                    i += 1
                elif x == "-in":
                    if i + 1 >= len(a):
                        self.errorWrite("passwd: Option -in needs a value\npasswd: Use -help for summary.\n")
                        self.exit_code = 1
                        return None
                    infile = a[i + 1]
                    i += 1
                elif x == "-stdin":
                    stdin = True
                elif x == "-table":
                    table = True
                elif x == "-reverse":
                    reverse = True
                elif x in ("-quiet", "-noverify"):
                    quiet = quiet or x == "-quiet"
                elif x in ("-rand", "-writerand", "-provider", "-provider-path", "-propquery"):
                    i += 1
                elif x == "-help":
                    return _MISS
                elif x.startswith("-") and x != "-":
                    self.errorWrite(f"passwd: Unknown option: {x}\npasswd: Use -help for summary.\n")
                    self.exit_code = 1
                    return None
                else:
                    pws.append(x)
                i += 1
            if stdin or infile:
                if pws:
                    self.errorWrite("passwd: Extra arguments given.\npasswd: Use -help for summary.\n")
                    self.exit_code = 1
                    return None
                data = b""
                if infile:
                    got = self.inputs([infile]) if hasattr(self, "inputs") else []
                    if not got or got[0][1] is None:
                        self.exit_code = 1
                        return None
                    data = got[0][1]
                else:
                    data = bytes(self.input_data or b"")
                pws = [ln for ln in data.decode("utf-8", "surrogateescape").split("\n")]
                if pws and pws[-1] == "":
                    pws.pop()
            elif not pws:
                return _MISS  # interactive prompt: the old code path
            if alg == "crypt" and salt is not None and len(salt) < 2:
                self.errorWrite("Salt must be at least 2 characters\n" if False else "")
            for pw in pws:
                pw = pw.rstrip("\r")
                if alg in ("1", "apr1", "aixmd5"):
                    s = (salt if salt is not None else _salt(8))[:8]
                    magic = {"1": b"$1$", "apr1": b"$apr1$", "aixmd5": b""}[alg]
                    hsh = _md5crypt(pw.encode("utf-8", "surrogateescape"), s.encode("latin-1", "replace"), magic)
                    if alg == "aixmd5":
                        hsh = hsh  # "salt$hash"
                elif alg in ("5", "6"):
                    s = salt if salt is not None else _salt(16)
                    m = re.match(r"rounds=(\d+)\$(.*)", s)
                    if m:
                        rounds = max(1000, min(int(m.group(1)), 999999999))
                        s = f"rounds={rounds}${m.group(2)[:16]}"
                        setting = f"${alg}${s}$"
                    else:
                        setting = f"${alg}${s[:16]}$"
                    hsh = crypt_compute(pw, setting)
                    if hsh.startswith("*"):
                        hsh = setting + _fake_hash(pw, setting, 86 if alg == "6" else 43)
                else:
                    s = (salt if salt is not None else _salt(2))[:2]
                    if len(pw) > 8 and not quiet:
                        self.errorWrite("Warning: truncating password to 8 characters\n")
                    hsh = crypt_compute(pw[:8], s)
                if table:
                    self.write(f"{hsh}\t{pw}\n" if reverse else f"{pw}\t{hsh}\n")
                else:
                    self.write(hsh + "\n")
            return None

    for k in ("openssl", "/usr/bin/openssl"):
        commands[k] = Command_openssl
        try:
            SX.commands[k] = Command_openssl
        except Exception:
            pass


def _late():
    _safe(_openssl_patch)


try:
    from twisted.internet import reactor as _reactor
    _reactor.callWhenRunning(_late)
except Exception:
    pass
_safe(_openssl_patch)
