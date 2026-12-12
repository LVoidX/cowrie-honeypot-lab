"""lab realism patch, round 16 (2026-12-11): hunt-1211-b items 12 (python stdlib), 13 (hangs), 14 (line editing).
"""
from __future__ import annotations


import re
import traceback

commands: dict = {}


def _safe(fn):
    try:
        fn()
    except Exception:
        traceback.print_exc()


# ============================================================================================ item 13: fast walks
# `ls -R /usr` = 15k entries -> 1.6 M HoneyPotFilesystem.getfile calls (every entry: path walk from / plus a
# perm_check that walks every parent again, through 6 layers of wrappers). While a read-only walker (ls, grep, du,
# tree ...) runs, getfile/perm_check answers are memoized per (fs, path); any fs change clears the memo. Dynamic
# trees (/proc /sys /dev /run /var/log /var/lib/apt) are never memoized.
_MEMO: dict = {}
_ACTIVE = [0]
_DYN = ("/proc", "/sys", "/dev", "/run", "/var/log", "/var/lib/apt", "/tmp")
WALKERS = ("ls", "dir", "vdir", "grep", "egrep", "fgrep", "rgrep", "du", "tree", "wc", "cat", "head", "tail", "md5sum",
           "sha1sum", "sha256sum", "file", "stat", "zgrep")
_MUTATORS = ("link_entry", "unlink_entry", "mkfile", "mkdir", "mkdir2", "rmdir", "remove", "symlink", "rename", "chmod",
             "chown", "open", "update_realfile", "utime")


def _norm(p):
    return p if p == "/" else "/" + p.strip("/")


def _memo_fs():
    from cowrie.shell import fs as F
    C = F.HoneyPotFilesystem
    if getattr(C, "_r16memo", False):
        return
    o_get, o_perm = C.getfile, C.perm_check

    def getfile(self, path, follow_symlinks=True):
        if not _ACTIVE[0] or not isinstance(path, str) or not path.startswith("/") or path.startswith(_DYN) or "/." in path:
            return o_get(self, path, follow_symlinks)
        k = (id(self), path, bool(follow_symlinks))
        try:
            return _MEMO[k]
        except KeyError:
            pass
        r = o_get(self, path, follow_symlinks)
        if len(_MEMO) > 400000:
            _MEMO.clear()
        _MEMO[k] = r
        return r

    def perm_check(self, path, user, want=""):
        if not _ACTIVE[0] or not isinstance(path, str) or not path.startswith("/") or path.startswith(_DYN) \
                or "/." in path or not isinstance(user, dict):
            return o_perm(self, path, user, want)
        k = (id(self), "p", path, want, user.get("uid"), user.get("gid"), user.get("username"))
        try:
            return _MEMO[k]
        except KeyError:
            pass
        r = o_perm(self, path, user, want)
        _MEMO[k] = r
        return r

    C.getfile, C.perm_check = getfile, perm_check
    for nm in _MUTATORS:
        o = getattr(C, nm, None)
        if o is None:
            continue

        def mk(o):
            def f(self, *a, **k):
                _MEMO.clear()
                try:
                    return o(self, *a, **k)
                finally:
                    _MEMO.clear()
            f.__name__ = o.__name__
            return f
        setattr(C, nm, mk(o))
    C._r16memo = True


def _walker_wrap():
    import sys
    seen = set()
    for mn, m in list(sys.modules.items()):
        if not mn.startswith("cowrie.commands.") or m is None:
            continue
        cmds = getattr(m, "commands", None)
        if not isinstance(cmds, dict):
            continue
        for name, cls in list(cmds.items()):
            if not isinstance(cls, type) or posix_base(name) not in WALKERS or cls in seen:
                continue
            seen.add(cls)
            for meth in ("start", "call"):
                o = cls.__dict__.get(meth)
                if o is None or getattr(o, "_r16w", False):
                    continue

                def mk(o):
                    def f(self, *a, **k):
                        _ACTIVE[0] += 1
                        try:
                            return o(self, *a, **k)
                        finally:
                            _ACTIVE[0] -= 1
                            if not _ACTIVE[0]:
                                _MEMO.clear()
                    f._r16w = True
                    f.__name__ = o.__name__
                    return f
                setattr(cls, meth, mk(o))


def posix_base(n):
    return n.rsplit("/", 1)[-1]


# ============================================================================================ item 13: CPU limit
# Over the session CPU allowance the connection used to be closed ("Session CPU limit reached", exit 137, SSH gone).
# A real shell keeps going. Now the session is only slowed down: shell drives yield for ~9 slices per slice of work
# (~10 % of a core, which is what the allowance refills at), fast loops tick slower; nothing ends the session.
THROTTLE = 0.36


def _cpu_patch():
    from cowrie.shell import server as SV
    from cowrie.shell import hh_r10 as R
    CA = SV.CpuAllowance
    if getattr(CA, "_r16", False):
        return
    o_spent = CA.spent

    def over(self):
        r = o_spent(self)
        if r and self.available < -self.limit:
            self.available = -self.limit  # bounded debt: never more than ~5 min of slow-down after the work stops
        return r

    def spent(self):
        if over(self):
            if not getattr(self, "_r16_noted", False):
                self._r16_noted = True
                try:
                    from twisted.python import log
                    log.msg("Session CPU limit reached, throttling session")
                except Exception:
                    pass
            return False
        return False
    CA.over = over
    CA.spent = spent
    CA._r16 = True

    o_sy = R.should_yield

    def should_yield(sh):
        try:
            cpu = sh.protocol.user.server.cpu
            if cpu.over():
                stack = sh.protocol.cmdstack
                if stack and stack[-1] is sh and not getattr(sh.protocol, "_process_ended", False):
                    import time as _t
                    if _t.perf_counter() - R._turn[0] >= R.SLICE:
                        hold = R.Hold(sh, None)
                        stack.append(hold)

                        def release():
                            hold.leave()
                            sh._advance()
                        hold.schedule(THROTTLE, release)
                        return True
        except Exception:
            pass
        return o_sy(sh)
    R.should_yield = should_yield

    FL = R.FastLoop
    o_tick = FL._tick

    def _tick(self):
        try:
            if self.hold is not None and not self.hold.exited and self.sh.protocol.user.server.cpu.over():
                self.hold.schedule(THROTTLE * 2, lambda: o_tick(self))
                return
        except Exception:
            pass
        return o_tick(self)
    FL._tick = _tick


_safe(_cpu_patch)


# ============================================================================================ item 13: grep -r speed
# grep fed every line of every file to the regex one by one (`grep -r x /usr` = 3 M lines, 13 s on the PC, minutes on
# the VM). A file is now first searched as one MULTILINE buffer; when no pattern matches anywhere (the usual case for
# most files of a recursive grep), the per-line pass is skipped and the file ends exactly as "no line selected" would
# end it (-c 0, -L name, nothing else). Patterns whose meaning could change across line ends (\A \Z \G, lookarounds
# other than the -w word guards) and -v / -z never take the shortcut. Same once the ReDoS budget is spent: every
# later line "doesn't match" anyway, so feeding them one by one only burnt CPU.
_LIT = re.compile(r"[A-Za-z0-9_ ,:;=/@%#~'\"<>-]+")
_UNSAFE = re.compile(r"\\[AZzG]|\(\?<?[=!]")


def _grep_patch():
    import regex
    from cowrie.commands import grep as G
    C = G.Command_grep
    if getattr(C, "_r16", False):
        return
    o_sd = C.search_data

    def _ml(self):
        ml = self.__dict__.get("_r16_ml", 0)
        if ml != 0:
            return ml
        out = []
        for cp in self.pats:
            pat = getattr(cp, "pattern", None)
            if not isinstance(pat, str):
                out = None
                break
            chk = pat.replace("(?<!\\w)", "").replace("(?!\\w)", "")
            if _UNSAFE.search(chk):
                out = None
                break
            try:
                out.append(regex.compile(pat, cp.flags | regex.MULTILINE))
            except Exception:
                out = None
                break
        self.__dict__["_r16_ml"] = out
        return out

    def _literals(self):
        # (ignorecase, [bytes]) when every pattern is a plain ASCII word list (no regex syntax at all), else False
        out, ic = [], None
        for cp in self.pats:
            pat = getattr(cp, "pattern", None)
            if not isinstance(pat, str) or not pat or not pat.isascii() or not _LIT.fullmatch(pat):
                return False
            i = bool(cp.flags & regex.IGNORECASE)
            if ic is not None and ic != i:
                return False
            ic = i
            out.append(pat.lower().encode() if i else pat.encode())
        return (ic, out) if out else False

    def search_data(self, data, name, show_name):
        try:
            if self.invert or self.zdata or not data or not isinstance(data, (bytes, bytearray)):
                return o_sd(self, data, name, show_name)
            binary = b"\0" in data and self.binary_files != "text"
            if binary and self.binary_files == "without-match":
                return o_sd(self, data, name, show_name)
            b = self.budget
            if b.remaining > 0:
                nl = data.count(b"\n") + 1
                add = min(nl * 5e-5, max(0.0, 6.0 - getattr(self, "_hh_topup", 0.0)))  # = grep_fix's per-file top-up
                self._hh_topup = getattr(self, "_hh_topup", 0.0) + add
                b.remaining += add
                ml = _ml(self)
                if not ml:
                    return o_sd(self, data, name, show_name)
                lits = self.__dict__.get("_r16_lit")
                if lits is None:
                    lits = self.__dict__["_r16_lit"] = _literals(self)
                if lits and data.isascii():  # plain ASCII words: a bytes find, no decode, no regex
                    hay = data.lower() if lits[0] else data
                    if any(hay.find(x) >= 0 for x in lits[1]):
                        return o_sd(self, data, name, show_name)
                    ml = ()
                text = data.decode("utf-8", "surrogateescape") if ml else ""
                for mp in ml:
                    if b.spend(lambda t: mp.search(text, timeout=t), mp.pattern, None) is not None:
                        return o_sd(self, data, name, show_name)
                    if b.remaining <= 0:
                        return o_sd(self, data, name, show_name)
            # nothing can be selected in this file: end it the way the line loop would have
            st = G._FileState(self, name, binary, show_name)
            n = data.count(b"\n")
            st.lineno = n + (0 if data.endswith(b"\n") else 1)
            st.offset = len(data) + (0 if data.endswith(b"\n") else 1)
            self.end_file(st)
        except Exception:
            traceback.print_exc()
            return o_sd(self, data, name, show_name)
    C.search_data = search_data
    C._r16 = True


_safe(_grep_patch)



# ============================================================================================ item 12: python stdlib
# decimal / fractions / statistics / collections.Counter + defaultdict / csv / sqlite3 / ipaddress / yaml / apt.
# Values are host data objects (Decimal, Fraction, ip addresses: immutable numbers) reached only through the
# whitelists below; csv/statistics/ipaddress functions are pure. sqlite3 = a host ":memory:" SQLite with attach
# disabled, an authorizer (no ATTACH/DETACH, PRAGMA whitelist), size limits and an op budget; a file database is
# serialized into the FAKE filesystem and only bytes this module wrote are ever loaded back. Nothing touches the host fs.
import ast as _ast  # noqa: E402
import csv as _csv  # noqa: E402
import decimal as _dec  # noqa: E402
import fractions as _fr  # noqa: E402
import hashlib as _hl  # noqa: E402
import ipaddress as _ip  # noqa: E402
import operator as _op  # noqa: E402
import posixpath  # noqa: E402
import statistics as _st  # noqa: E402

from cowrie.commands import pyeval as PE  # noqa: E402

_IPT = (_ip.IPv4Address, _ip.IPv6Address, _ip.IPv4Network, _ip.IPv6Network, _ip.IPv4Interface, _ip.IPv6Interface)
_NUMT = (_dec.Decimal, _fr.Fraction)
_PLAIN = (int, float, bool)
DEC_M = set("adjusted as_integer_ratio as_tuple compare compare_signal compare_total conjugate copy_abs copy_negate "
            "copy_sign exp fma is_canonical is_finite is_infinite is_nan is_normal is_qnan is_signed is_snan "
            "is_subnormal is_zero ln log10 logb max max_mag min min_mag next_minus next_plus next_toward normalize "
            "number_class quantize radix remainder_near rotate same_quantum scaleb shift sqrt to_eng_string "
            "to_integral to_integral_exact to_integral_value".split())
FR_M = {"limit_denominator", "as_integer_ratio", "is_integer", "conjugate"}
NUM_A = {"real", "imag", "numerator", "denominator"}
IP_A = set("version packed is_private is_global is_loopback is_multicast is_reserved is_link_local is_unspecified "
           "is_site_local exploded compressed reverse_pointer max_prefixlen ipv4_mapped teredo sixtofour scope_id "
           "network_address broadcast_address netmask hostmask prefixlen num_addresses with_prefixlen with_netmask "
           "with_hostmask ip network".split())
IP_M = {"hosts", "subnets", "supernet", "overlaps", "subnet_of", "supernet_of", "address_exclude", "compare_networks"}
MAXN = 300_000
_OPS = {_ast.Add: _op.add, _ast.Sub: _op.sub, _ast.Mult: _op.mul, _ast.Div: _op.truediv, _ast.FloorDiv: _op.floordiv,
        _ast.Mod: _op.mod, _ast.Pow: _op.pow}
_CMP = {_ast.Lt: _op.lt, _ast.LtE: _op.le, _ast.Gt: _op.gt, _ast.GtE: _op.ge}


def _ec(name, base, mod):
    return PE.ExcClass(name, PE.EXC[base] if isinstance(base, str) else base, mod)


DECERR = _ec("DecimalException", "ArithmeticError", "decimal")
DEC_EXC = {"DecimalException": DECERR}
for _n in ("InvalidOperation", "DivisionByZero", "Overflow", "Underflow", "Inexact", "Rounded", "Clamped", "Subnormal",
           "FloatOperation"):
    DEC_EXC[_n] = _ec(_n, DECERR, "decimal")
STATERR = _ec("StatisticsError", "ValueError", "statistics")
CSVERR = _ec("Error", "Exception", "_csv")
IPAVE = _ec("AddressValueError", "ValueError", "ipaddress")
IPNVE = _ec("NetmaskValueError", "ValueError", "ipaddress")
SQLERR = _ec("Error", "Exception", "sqlite3")
SQL_EXC = {"Error": SQLERR, "Warning": _ec("Warning", "Exception", "sqlite3"),
           "InterfaceError": _ec("InterfaceError", SQLERR, "sqlite3")}
SQL_EXC["DatabaseError"] = _ec("DatabaseError", SQLERR, "sqlite3")
for _n in ("OperationalError", "IntegrityError", "ProgrammingError", "DataError", "InternalError", "NotSupportedError"):
    SQL_EXC[_n] = _ec(_n, SQL_EXC["DatabaseError"], "sqlite3")
YAMLERR = _ec("YAMLError", "Exception", "yaml.error")
YAMLPARSE = _ec("ParserError", _ec("MarkedYAMLError", YAMLERR, "yaml.error"), "yaml.parser")



# CPython 3.11 library frames for the common errors (copied from a real Debian 12 box)
_LIB_STATS = {'mean': ('mean requires at least one data point', '  File "/usr/lib/python3.11/statistics.py", line 432, in mean\n    raise StatisticsError(\'mean requires at least one data point\')\n'), 'fmean': ('fmean requires at least one data point', '  File "/usr/lib/python3.11/statistics.py", line 458, in fmean\n    raise StatisticsError(\'fmean requires at least one data point\')\n'), 'geometric_mean': ('geometric mean requires a non-empty dataset containing positive numbers', '  File "/usr/lib/python3.11/statistics.py", line 489, in geometric_mean\n    raise StatisticsError(\'geometric mean requires a non-empty dataset \'\n'), 'harmonic_mean': ('harmonic_mean requires at least one data point', '  File "/usr/lib/python3.11/statistics.py", line 521, in harmonic_mean\n    raise StatisticsError(\'harmonic_mean requires at least one data point\')\n'), 'median': ('no median for empty data', '  File "/usr/lib/python3.11/statistics.py", line 565, in median\n    raise StatisticsError("no median for empty data")\n'), 'median_low': ('no median for empty data', '  File "/usr/lib/python3.11/statistics.py", line 588, in median_low\n    raise StatisticsError("no median for empty data")\n'), 'median_high': ('no median for empty data', '  File "/usr/lib/python3.11/statistics.py", line 610, in median_high\n    raise StatisticsError("no median for empty data")\n'), 'median_grouped': ('no median for empty data', '  File "/usr/lib/python3.11/statistics.py", line 660, in median_grouped\n    raise StatisticsError("no median for empty data")\n'), 'mode': ('no mode for empty data', '  File "/usr/lib/python3.11/statistics.py", line 713, in mode\n    raise StatisticsError(\'no mode for empty data\') from None\n'), 'variance': ('variance requires at least two data points', '  File "/usr/lib/python3.11/statistics.py", line 862, in variance\n    raise StatisticsError(\'variance requires at least two data points\')\n'), 'pvariance': ('pvariance requires at least one data point', '  File "/usr/lib/python3.11/statistics.py", line 903, in pvariance\n    raise StatisticsError(\'pvariance requires at least one data point\')\n'), 'stdev': ('stdev requires at least two data points', '  File "/usr/lib/python3.11/statistics.py", line 918, in stdev\n    raise StatisticsError(\'stdev requires at least two data points\')\n'), 'pstdev': ('pstdev requires at least one data point', '  File "/usr/lib/python3.11/statistics.py", line 936, in pstdev\n    raise StatisticsError(\'pstdev requires at least one data point\')\n'), 'quantiles': ('must have at least two data points', '  File "/usr/lib/python3.11/statistics.py", line 794, in quantiles\n    raise StatisticsError(\'must have at least two data points\')\n')}
_LIB = {'ip_address': '  File "/usr/lib/python3.11/ipaddress.py", line 54, in ip_address\n    raise ValueError(f\'{address!r} does not appear to be an IPv4 or IPv6 address\')\n', 'ip_network': '  File "/usr/lib/python3.11/ipaddress.py", line 83, in ip_network\n    raise ValueError(f\'{address!r} does not appear to be an IPv4 or IPv6 network\')\n', 'ip_interface': '  File "/usr/lib/python3.11/ipaddress.py", line 117, in ip_interface\n    raise ValueError(f\'{address!r} does not appear to be an IPv4 or IPv6 interface\')\n', 'hostbits': '  File "/usr/lib/python3.11/ipaddress.py", line 74, in ip_network\n    return IPv4Network(address, strict)\n           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^\n  File "/usr/lib/python3.11/ipaddress.py", line 1544, in __init__\n    raise ValueError(\'%s has host bits set\' % self)\n', 'v4addr': '  File "/usr/lib/python3.11/ipaddress.py", line 1319, in __init__\n    self._ip = self._ip_int_from_string(addr_str)\n               ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^\n  File "/usr/lib/python3.11/ipaddress.py", line 1206, in _ip_int_from_string\n    raise AddressValueError("Expected 4 octets in %r" % ip_str)\n', 'frac0': '  File "/usr/lib/python3.11/fractions.py", line 157, in __new__\n    raise ZeroDivisionError(\'Fraction(%s, 0)\' % numerator)\n', 'fracv': '  File "/usr/lib/python3.11/fractions.py", line 115, in __new__\n    raise ValueError(\'Invalid literal for Fraction: %r\' %\n'}


def _libtb(where, e):
    msg = str(e.args[0]) if e.args else ""
    if isinstance(e, _st.StatisticsError):
        t = _LIB_STATS.get(where)
        return t[1] if t and t[0] == msg else ""
    if where in ("ip_address", "ip_network", "ip_interface") and msg.endswith("does not appear to be an IPv4 or IPv6 " + where[3:]):
        return _LIB[where]
    if msg.endswith(" has host bits set") and ":" not in msg:
        return _LIB["hostbits"] if where == "ip_network" else (_LIB["hostbits"].split("^\n", 1)[1] if where == "IPv4Network" else "")
    if isinstance(e, _ip.AddressValueError) and where == "IPv4Address" and msg.startswith("Expected 4 octets"):
        return _LIB["v4addr"]
    if where == "Fraction":
        if isinstance(e, ZeroDivisionError):
            return _LIB["frac0"]
        if msg.startswith("Invalid literal for Fraction"):
            return _LIB["fracv"]
    return ""


def _fmt_tb_patch():
    from cowrie.commands import pyperl as PP
    if getattr(PP.fmt_tb, "_r16", False):
        return
    o = PP.fmt_tb

    def fmt_tb(it, e, filename):
        out = o(it, e, filename)
        lib, pre = getattr(e, "_r16lib", ""), getattr(e, "_r16pre", "")
        if lib:
            ls = out.splitlines(True)
            i = 1
            while i < len(ls) and ls[i].startswith(" "):
                i += 1
            out = "".join(ls[:i]) + lib + "".join(ls[i:])
        return pre + out
    fmt_tb._r16 = True
    PP.fmt_tb = fmt_tb


def _ctx(it):
    c = it.__dict__.get("_r16dec")
    if c is None:
        c = it.__dict__["_r16dec"] = _dec.Context()
    if c.prec > 5000:
        c.prec = 5000  # bounded host work (ln/sqrt/exp at huge precision would stall the reactor)
    return c


def _hostexc(e):
    if isinstance(e, PE.PyExc):
        return e
    if isinstance(e, _dec.DecimalException):
        for k in type(e).__mro__:
            if k.__name__ in DEC_EXC:
                return PE.PyExc(PE.ExcInst(DEC_EXC[k.__name__], e.args))
    if isinstance(e, _st.StatisticsError):
        return PE.PyExc(PE.ExcInst(STATERR, e.args))
    if isinstance(e, _ip.AddressValueError):
        return PE.PyExc(PE.ExcInst(IPAVE, e.args))
    if isinstance(e, _ip.NetmaskValueError):
        return PE.PyExc(PE.ExcInst(IPNVE, e.args))
    if isinstance(e, _csv.Error):
        return PE.PyExc(PE.ExcInst(CSVERR, e.args))
    return PE.conv_exc(e)


def _call(it, fn, *a, _where="", **k):
    try:
        with _dec.localcontext(_ctx(it)):
            return fn(*a, **k)
    except (PE.PyExc, PE.Hang, PE.Abort, PE.Exit, PE.Interrupt):
        raise
    except RecursionError:
        raise PE.mkexc("RecursionError", "maximum recursion depth exceeded")
    except Exception as e:
        pe = _hostexc(e)
        if _where:
            try:
                pe._r16lib = _libtb(_where, e)
            except Exception:
                pass
        raise pe


def _B(it, name, fn):
    return PE.Builtin(name, lambda *a, **k: _call(it, fn, *a, _where=name, **k))


def _seq(it, x):
    out = []
    for v in it.iterate(x):
        out.append(v)
        if len(out) > PE.MAX_SEQ:
            raise PE.mkexc("MemoryError")
    it.cost(len(out) * 60e-9)
    return out


# ---------------------------------------------------------------- Counter / defaultdict
class PyCounter(dict):
    def __missing__(self, k):
        return 0

    def most_common(self, n=None):
        items = sorted(self.items(), key=lambda kv: kv[1], reverse=True)
        return items if n is None else items[:max(0, int(n))]

    def total(self):
        return sum(self.values())

    def elements(self):
        return iter([k for k, v in self.items() for _ in range(max(0, min(int(v), PE.MAX_SEQ)))])

    def _merge(self, it, src, kw, sign):
        if src is not None:
            if isinstance(src, dict):
                for k, v in src.items():
                    self[k] = self[k] + sign * v
            else:
                for k in it.iterate(src):
                    self[k] = self[k] + sign
        for k, v in kw.items():
            self[k] = self[k] + sign * v

    def __add__(self, o):
        r = PyCounter()
        for d in (self, o):
            for k, v in d.items():
                r[k] = r[k] + v
        return PyCounter({k: v for k, v in r.items() if v > 0})

    def __sub__(self, o):
        r = PyCounter(self)
        for k, v in o.items():
            r[k] = r[k] - v
        return PyCounter({k: v for k, v in r.items() if v > 0})

    def __or__(self, o):
        keys = list(self) + [k for k in o if k not in self]
        return PyCounter({k: max(self[k], o.get(k, 0)) for k in keys if max(self[k], o.get(k, 0)) > 0})

    def __and__(self, o):
        return PyCounter({k: min(v, o[k]) for k, v in self.items() if k in o and min(v, o[k]) > 0})

    def r16repr(self):
        if not self:
            return "Counter()"
        return "Counter({" + ", ".join(f"{PE.prepr(k)}: {PE.prepr(v)}" for k, v in self.most_common()) + "})"


class PyDefault(dict):
    def __init__(self, it, factory, *a):
        super().__init__(*a)
        self.it, self.factory = it, factory

    def __missing__(self, k):
        if self.factory is None:
            raise KeyError(k)
        v = self.it.call(self.factory, [], {})
        self[k] = v
        return v

    def r16repr(self):
        f = self.factory
        fr = "None" if f is None else (f"<class '{f.name}'>" if isinstance(f, PE.TypeObj) else PE.prepr(f))
        return f"defaultdict({fr}, {{" + ", ".join(f"{PE.prepr(k)}: {PE.prepr(v)}" for k, v in self.items()) + "})"


COUNTER_M = {"most_common", "total", "elements", "update", "subtract"}


def _collections(it, M):
    A = M.attrs

    def counter(src=None, **kw):
        c = PyCounter()
        c._merge(it, src, kw, 1)
        return c
    A["Counter"] = PE.TypeObj("Counter", PyCounter, counter, "collections")

    def dd(factory=None, *a, **kw):
        d = PyDefault(it, factory)
        if a:
            d.update(a[0] if isinstance(a[0], dict) else list(it.iterate(a[0])))
        d.update(kw)
        return d
    A["defaultdict"] = PE.TypeObj("defaultdict", PyDefault, dd, "collections")


# ---------------------------------------------------------------- decimal / fractions
class _CtxObj:
    PYTYPE = "Context"
    _A = ("prec", "rounding", "Emin", "Emax", "capitals", "clamp")

    def __init__(self, it):
        self.__dict__["_it"] = it

    def __repr__(self):
        return repr(_ctx(self._it))

    def r16set(self, n, v):
        if n not in self._A:
            raise PE.mkexc("AttributeError", f"'decimal.Context' object has no attribute '{n}'")
        if n == "prec" and isinstance(v, int) and v > 5000:
            v = 5000  # keeps huge-precision math bounded
        _call(self._it, setattr, _ctx(self._it), n, v)


class _LocalCtx:
    PYTYPE = "_ContextManager"

    def __init__(self, it):
        self.it = it

    def m___enter__(self):
        self.saved = _ctx(self.it).copy()
        return _CtxObj(self.it)

    def m___exit__(self, *a):
        self.it.__dict__["_r16dec"] = self.saved
        return False


def _decimal(it, M):
    A = M.attrs
    A["Decimal"] = PE.TypeObj("Decimal", _dec.Decimal, lambda value="0", context=None: _call(it, _dec.Decimal, value), "decimal")
    for k, v in DEC_EXC.items():
        A[k] = v
    for k in ("ROUND_UP", "ROUND_DOWN", "ROUND_CEILING", "ROUND_FLOOR", "ROUND_HALF_UP", "ROUND_HALF_DOWN",
              "ROUND_HALF_EVEN", "ROUND_05UP", "MAX_PREC", "MAX_EMAX", "MIN_EMIN", "MIN_ETINY", "HAVE_THREADS",
              "HAVE_CONTEXTVAR"):
        A[k] = getattr(_dec, k)
    A["__version__"] = "1.70"
    A["__libmpdec_version__"] = "2.5.1"
    A["getcontext"] = PE.Builtin("getcontext", lambda: _CtxObj(it))
    A["localcontext"] = PE.Builtin("localcontext", lambda ctx=None, **k: _LocalCtx(it))


def _fractions(it, M):
    def ctor(numerator=0, denominator=None):
        if isinstance(numerator, str) and len(numerator) > 5000:
            raise PE.mkexc("ValueError", f"Invalid literal for Fraction: {numerator!r}")
        return _call(it, _fr.Fraction, numerator, denominator, _where="Fraction")
    M.attrs["Fraction"] = PE.TypeObj("Fraction", _fr.Fraction, ctor, "fractions")


# ---------------------------------------------------------------- statistics
def _statistics(it, M):
    A = M.attrs
    A["StatisticsError"] = STATERR
    for nm in ("mean", "fmean", "geometric_mean", "harmonic_mean", "median", "median_low", "median_high",
               "median_grouped", "mode", "multimode", "pstdev", "pvariance", "stdev", "variance", "quantiles",
               "correlation", "covariance", "linear_regression"):
        def mk(f, nm):
            def fn(*a, **k):
                a = [_seq(it, x) if not isinstance(x, (int, float) + _NUMT) else x for x in a]
                r = _call(it, f, *a, _where=nm, **k)
                if nm == "linear_regression":
                    r = PE.StructSeq("LinearRegression", ("slope", "intercept"), tuple(r))
                return r
            return PE.Builtin(nm, fn)
        A[nm] = mk(getattr(_st, nm), nm)


# ---------------------------------------------------------------- csv
class _W:
    def __init__(self, it, f):
        self.it, self.f = it, f

    def write(self, s):
        f = self.f
        if hasattr(f, "m_write"):
            return f.m_write(s)
        return self.it.call(self.it.getattr(f, "write"), [s], {})


def _lines(it, f):
    for x in it.iterate(f):
        if not isinstance(x, str):
            raise PE.PyExc(PE.ExcInst(CSVERR, (f"iterator should return strings, not {PE.tname(x)} (the file should be opened in text mode)",)))
        yield x


def _fmt(k):
    out = {key: v for key, v in k.items() if key in ("delimiter", "quotechar", "escapechar", "doublequote",
                                                      "skipinitialspace", "lineterminator", "quoting", "strict", "dialect")}
    if isinstance(out.get("dialect"), str) and out["dialect"] not in ("excel", "excel-tab", "unix"):
        raise PE.PyExc(PE.ExcInst(CSVERR, ("unknown dialect",)))
    return out


class _CsvWriter:
    PYTYPE = "_csv.writer"

    def __init__(self, it, f, k):
        self.it = it
        self.w = _call(it, _csv.writer, _W(it, f), **_fmt(k))

    def m_writerow(self, row):
        vals = [PE.pstr(x) if isinstance(x, (PE.Inst, PE.Module, PE.ExcInst)) else x for x in self.it.iterate(row)]
        return _call(self.it, self.w.writerow, vals)

    def m_writerows(self, rows):
        for r in self.it.iterate(rows):
            self.m_writerow(r)


class _DictWriter(_CsvWriter):
    PYTYPE = "DictWriter"

    def __init__(self, it, f, fieldnames, restval="", extrasaction="raise", k=None):
        super().__init__(it, f, k or {})
        self.fields = list(it.iterate(fieldnames))
        self.restval, self.extras = restval, extrasaction
        self.a_fieldnames = self.fields

    def m_writeheader(self):
        return _CsvWriter.m_writerow(self, self.fields)

    def m_writerow(self, d):
        if self.extras == "raise":
            wrong = [k for k in d if k not in self.fields]
            if wrong:
                raise PE.mkexc("ValueError", "dict contains fields not in fieldnames: " + ", ".join(repr(x) for x in wrong))
        return _CsvWriter.m_writerow(self, [d.get(k, self.restval) for k in self.fields])

    def m_writerows(self, rows):
        for r in self.it.iterate(rows):
            self.m_writerow(r)


def _csvmod(it, M):
    A = M.attrs
    A["Error"] = CSVERR
    for k in ("QUOTE_ALL", "QUOTE_MINIMAL", "QUOTE_NONE", "QUOTE_NONNUMERIC"):
        A[k] = getattr(_csv, k)
    A["__version__"] = "1.0"

    def reader(f, dialect="excel", **k):
        rows = []
        for r in _call(it, _csv.reader, _lines(it, f), **_fmt(dict(k, dialect=dialect))):
            rows.append(r)
            if len(rows) > MAXN:
                raise PE.mkexc("MemoryError")
        return iter(rows)

    def dreader(f, fieldnames=None, restkey=None, restval=None, dialect="excel", **k):
        fn = list(it.iterate(fieldnames)) if fieldnames is not None else None
        rows = []
        for r in _call(it, lambda: list(_csv.DictReader(_lines(it, f), fn, restkey, restval, **_fmt(dict(k, dialect=dialect))))):
            rows.append(dict(r))
            if len(rows) > MAXN:
                raise PE.mkexc("MemoryError")
        return iter(rows)
    A["reader"] = PE.Builtin("reader", reader)
    A["DictReader"] = PE.TypeObj("DictReader", None, dreader, "csv")
    A["writer"] = PE.Builtin("writer", lambda f, dialect="excel", **k: _CsvWriter(it, f, dict(k, dialect=dialect)))
    A["DictWriter"] = PE.TypeObj("DictWriter", None, lambda f, fieldnames, restval="", extrasaction="raise", dialect="excel", **k:
                                 _DictWriter(it, f, fieldnames, restval, extrasaction, dict(k, dialect=dialect)), "csv")
    A["list_dialects"] = PE.Builtin("list_dialects", lambda: ["excel", "excel-tab", "unix"])
    A["field_size_limit"] = PE.Builtin("field_size_limit", lambda *a: 131072)


# ---------------------------------------------------------------- ipaddress
def _guard_iter(g):
    n = 0
    for x in g:
        n += 1
        if n > MAXN:
            raise PE.mkexc("MemoryError")
        yield x


def _ipmod(it, M):
    A = M.attrs
    A["AddressValueError"], A["NetmaskValueError"] = IPAVE, IPNVE
    for nm in ("ip_address", "ip_network", "ip_interface", "v4_int_to_packed", "v6_int_to_packed", "get_mixed_type_key"):
        A[nm] = _B(it, nm, getattr(_ip, nm))
    for nm in ("IPv4Address", "IPv6Address", "IPv4Network", "IPv6Network", "IPv4Interface", "IPv6Interface"):
        A[nm] = PE.TypeObj(nm, getattr(_ip, nm), (lambda c, nm: lambda *a, **k: _call(it, c, *a, _where=nm, **k))(getattr(_ip, nm), nm), "ipaddress")
    A["summarize_address_range"] = PE.Builtin("summarize_address_range", lambda a, b: _guard_iter(_call(it, _ip.summarize_address_range, a, b)))
    A["collapse_addresses"] = PE.Builtin("collapse_addresses", lambda x: _guard_iter(_call(it, _ip.collapse_addresses, _seq(it, x))))
    A["IPV4LENGTH"], A["IPV6LENGTH"] = 32, 128


# ---------------------------------------------------------------- yaml (python3-yaml 6.0, block/flow subset)
def _yscalar(s):
    t = s.strip()
    if t == "" or t in ("~", "null", "Null", "NULL"):
        return None
    if t in ("true", "True", "TRUE", "yes", "Yes", "YES", "on", "On", "ON"):
        return True
    if t in ("false", "False", "FALSE", "no", "No", "NO", "off", "Off", "OFF"):
        return False
    if len(t) >= 2 and t[0] == t[-1] and t[0] in "'\"":
        if t[0] == "'":
            return t[1:-1].replace("''", "'")
        try:
            import json as _j
            return _j.loads(t)
        except Exception:
            return t[1:-1]
    if re.fullmatch(r"[-+]?(0|[1-9][0-9_]*)", t):
        return int(t.replace("_", ""))
    if re.fullmatch(r"0o[0-7]+", t):
        return int(t[2:], 8)
    if re.fullmatch(r"0x[0-9a-fA-F]+", t):
        return int(t, 16)
    if re.fullmatch(r"[-+]?(\.[0-9]+|[0-9][0-9_]*\.[0-9_]*)([eE][-+][0-9]+)?", t):
        return float(t.replace("_", ""))
    if t in (".inf", ".Inf", "+.inf"):
        return float("inf")
    if t in ("-.inf", "-.Inf"):
        return float("-inf")
    if t in (".nan", ".NaN"):
        return float("nan")
    return t


def _ystrip(line):
    out, q = [], None
    for i, ch in enumerate(line):
        if q:
            if ch == q:
                q = None
        elif ch in "'\"" and (i == 0 or line[i - 1] in " :[{,-"):
            q = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()


def _yflow(s):
    s = s.strip()

    def val(j):
        while j < len(s) and s[j] == " ":
            j += 1
        if j < len(s) and s[j] == "[":
            out, j = [], j + 1
            while True:
                while j < len(s) and s[j] in " ,":
                    j += 1
                if j >= len(s):
                    raise ValueError("unterminated flow sequence")
                if s[j] == "]":
                    return out, j + 1
                v, j = val(j)
                out.append(v)
        if j < len(s) and s[j] == "{":
            out, j = {}, j + 1
            while True:
                while j < len(s) and s[j] in " ,":
                    j += 1
                if j >= len(s):
                    raise ValueError("unterminated flow mapping")
                if s[j] == "}":
                    return out, j + 1
                k = j
                while j < len(s) and s[j] not in ":,}":
                    j += 1
                key = _yscalar(s[k:j])
                if j < len(s) and s[j] == ":":
                    v, j = val(j + 1)
                else:
                    v = None
                out[key] = v
        k = j
        if j < len(s) and s[j] in "'\"":
            q = s[j]
            j += 1
            while j < len(s) and s[j] != q:
                j += 1
            j += 1
        else:
            while j < len(s) and s[j] not in ",]}":
                j += 1
        return _yscalar(s[k:j]), j
    return val(0)[0]


_YKEY = re.compile(r"^(\"[^\"]*\"|'[^']*'|[^'\"\[{#][^:]*?):( +(.*))?$")


def _yparse(text):
    lines = []
    for raw in text.replace("\t", "    ").split("\n"):
        if raw.strip() in ("---", "...") or raw.lstrip().startswith("%"):
            continue
        ln = _ystrip(raw)
        if ln.strip():
            lines.append((len(ln) - len(ln.lstrip(" ")), ln.strip()))
    if not lines:
        return None
    pos = [0]

    def isdash(t):
        return t == "-" or t.startswith("- ")

    def block():
        i0, t = lines[pos[0]]
        if isdash(t):
            out = []
            while pos[0] < len(lines) and lines[pos[0]][0] == i0 and isdash(lines[pos[0]][1]):
                rest = lines[pos[0]][1][1:].strip()
                if not rest:
                    pos[0] += 1
                    out.append(block() if pos[0] < len(lines) and lines[pos[0]][0] > i0 else None)
                elif _YKEY.match(rest):
                    lines[pos[0]] = (i0 + 2, rest)
                    out.append(block())
                else:
                    pos[0] += 1
                    out.append(_yflow(rest) if rest[:1] in "[{" else _yscalar(rest))
            return out
        if _YKEY.match(t):
            out = {}
            while pos[0] < len(lines) and lines[pos[0]][0] == i0:
                m = _YKEY.match(lines[pos[0]][1])
                if not m:
                    raise ValueError(lines[pos[0]][1])
                key = _yscalar(m.group(1))
                rest = (m.group(3) or "").strip()
                pos[0] += 1
                if rest in ("|", ">", "|-", ">-", "|+", ">+"):
                    buf = []
                    while pos[0] < len(lines) and lines[pos[0]][0] > i0:
                        buf.append(lines[pos[0]][1])
                        pos[0] += 1
                    out[key] = ("\n" if rest[0] == "|" else " ").join(buf) + ("" if rest.endswith("-") else "\n")
                elif rest:
                    out[key] = _yflow(rest) if rest[:1] in "[{" else _yscalar(rest)
                elif pos[0] < len(lines) and (lines[pos[0]][0] > i0 or (lines[pos[0]][0] == i0 and isdash(lines[pos[0]][1]))):
                    out[key] = block()
                else:
                    out[key] = None
            return out
        pos[0] += 1
        return _yflow(t) if t[:1] in "[{" else _yscalar(t)

    r = block()
    if pos[0] < len(lines):
        raise ValueError("expected <block end>")
    return r


_YPLAIN = re.compile(r"^[A-Za-z_./][A-Za-z0-9_./ -]*$")


def _yd_scalar(v):
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, float):
        return {float("inf"): ".inf", float("-inf"): "-.inf"}.get(v, ".nan" if v != v else repr(v))
    if isinstance(v, int):
        return str(v)
    s = str(v)
    if s == "" or not _YPLAIN.match(s) or s.endswith(" ") or _yscalar(s) != s:
        return "'" + s.replace("'", "''") + "'"
    return s


def _yd(v, ind, sort):
    pad = " " * ind
    if isinstance(v, dict) and v:
        out = []
        for k in (sorted(v, key=lambda x: (str(type(x)), x)) if sort else v):
            x = v[k]
            if isinstance(x, dict) and x:
                out.append(f"{pad}{_yd_scalar(k)}:\n" + _yd(x, ind + 2, sort))
            elif isinstance(x, (list, tuple)) and x:
                out.append(f"{pad}{_yd_scalar(k)}:\n" + _yd(x, ind, sort))
            else:
                out.append(f"{pad}{_yd_scalar(k)}: " + _yd_leaf(x) + "\n")
        return "".join(out)
    if isinstance(v, (list, tuple)) and v:
        out = []
        for x in v:
            if isinstance(x, (dict, list, tuple)) and x:
                out.append(f"{pad}- " + _yd(x, ind + 2, sort)[ind + 2:])
            else:
                out.append(f"{pad}- " + _yd_leaf(x) + "\n")
        return "".join(out)
    return pad + _yd_leaf(v) + "\n"


def _yd_leaf(x):
    if isinstance(x, dict):
        return "{}"
    if isinstance(x, (list, tuple)):
        return "[]"
    return _yd_scalar(x)


def _yamlmod(it, M):
    A = M.attrs
    A["__version__"] = "6.0"
    A["__with_libyaml__"] = True
    A["YAMLError"] = YAMLERR

    def text_of(stream):
        if isinstance(stream, (str, bytes, bytearray)):
            return bytes(stream).decode("utf-8", "replace") if not isinstance(stream, str) else stream
        if hasattr(stream, "m_read"):
            r = stream.m_read()
            return r.decode("utf-8", "replace") if isinstance(r, (bytes, bytearray)) else r
        raise PE.mkexc("AttributeError", f"'{PE.tname(stream)}' object has no attribute 'read'")

    def parse(t):
        if len(t) > 2_000_000:
            raise PE.mkexc("MemoryError")
        try:
            return _yparse(t)
        except (PE.PyExc, PE.Hang, PE.Abort):
            raise
        except Exception:
            raise PE.PyExc(PE.ExcInst(YAMLPARSE, ("while parsing a block mapping\n  in \"<unicode string>\", line 1, column 1\n"
                                                  "expected <block end>, but found '<block mapping start>'",)))

    def load(stream, Loader=None, **k):
        return parse(text_of(stream))

    def load_all(stream, Loader=None):
        return iter([parse(d) for d in re.split(r"(?m)^---\s*$", text_of(stream)) if d.strip()])

    def dump(data, stream=None, Dumper=None, default_flow_style=False, sort_keys=True, **k):
        s = _yd(data, 0, sort_keys)
        if not isinstance(data, (dict, list, tuple)) or not data:
            s += "...\n" if not isinstance(data, (dict, list, tuple)) else ""
        if stream is None:
            return s
        _W(it, stream).write(s)
        return None
    for nm, f in (("safe_load", load), ("load", load), ("full_load", load), ("unsafe_load", load),
                  ("safe_load_all", load_all), ("load_all", load_all), ("dump", dump), ("safe_dump", dump)):
        A[nm] = PE.Builtin(nm, f)
    for nm in ("SafeLoader", "Loader", "FullLoader", "BaseLoader", "UnsafeLoader", "CSafeLoader", "CLoader",
               "Dumper", "SafeDumper", "CDumper", "CSafeDumper"):
        A[nm] = PE.TypeObj(nm, None, None, "yaml.loader" if "Loader" in nm else "yaml.dumper")


# ---------------------------------------------------------------- apt (python3-apt)
class _AptVer:
    PYTYPE = "Version"

    def __init__(self, pkg, f):
        self.pkg, self.f = pkg, f
        self.a_version = f.get("Version", "")
        self.a_architecture = f.get("Architecture", "")
        self.a_source_name = (f.get("Source") or pkg).split(" ")[0]
        self.a_summary = (f.get("Description") or "").split("\n")[0]
        self.a_section = f.get("Section", "")
        self.a_priority = f.get("Priority", "")
        self.a_installed_size = int(f.get("Installed-Size", "0") or 0) * 1024
        self.a_maintainer = f.get("Maintainer", "")
        self.a_homepage = f.get("Homepage", "")
        self.a_downloadable = True

    def __repr__(self):
        return f"<Version: package:'{self.pkg}' version:'{self.a_version}'>"

    def __str__(self):
        return f"{self.pkg}={self.a_version}"


class _AptPkg:
    PYTYPE = "Package"

    def __init__(self, name, f):
        self.name_, self.f = name, f
        inst = "installed" in (f.get("Status") or "") and "not-installed" not in (f.get("Status") or "")
        v = _AptVer(name, f) if inst else None
        self.a_name = self.a_shortname = name
        self.a_is_installed, self.a_installed, self.a_candidate = inst, v, v
        self.a_is_upgradable = self.a_marked_install = self.a_marked_delete = self.a_is_auto_installed = False
        self.a_essential = f.get("Essential") == "yes"
        self.a_section = f.get("Section", "")
        self.a_fullname = f"{name}:{f.get('Architecture', 'amd64')}"
        self.a_versions = [v] if v else []

    def __repr__(self):
        return f"<Package: name:'{self.name_}' architecture='{self.f.get('Architecture', 'amd64')}' id:{sum(map(ord, self.name_)) * 7 % 70000}>"

    def __str__(self):
        return self.name_


def _dpkg_status(it):
    try:
        txt = it.host.open(it, "/var/lib/dpkg/status", "r").m_read()
    except PE.PyExc:
        return {}
    pk = {}
    for para in txt.split("\n\n"):
        f, last = {}, None
        for line in para.split("\n"):
            if line[:1] in (" ", "\t") and last:
                f[last] += "\n" + line[1:]
            elif ":" in line:
                k, _, v = line.partition(":")
                f[k] = v.strip()
                last = k
        if "Package" in f:
            pk[f["Package"]] = f
    return pk


class _AptCache:
    PYTYPE = "Cache"

    def __init__(self, it):
        self.it = it
        self.pk = _dpkg_status(it)
        self.a_broken_count = self.a_delete_count = self.a_install_count = self.a_keep_count = 0
        self.a_required_download = self.a_required_space = 0

    def __repr__(self):
        return f"<apt.cache.Cache object at {PE._addr()}>"

    def r16sub(self, k):
        if not isinstance(k, str) or k.split(":")[0] not in self.pk:
            e = PE.mkexc("KeyError", f"The cache has no package named {k!r}")
            e._r16lib = ('  File "/usr/lib/python3/dist-packages/apt/cache.py", line 302, in __getitem__\n'
                         '    raise KeyError("The cache has no package named %r" % key)\n')
            e._r16pre = ('Traceback (most recent call last):\n  File "/usr/lib/python3/dist-packages/apt/cache.py", line 300, in __getitem__\n'
                         '    rawpkg = self._cache[key]\n             ~~~~~~~~~~~^^^^^\n'
                         f'KeyError: {k!r}\n\nDuring handling of the above exception, another exception occurred:\n\n')
            raise e
        k = k.split(":")[0]
        return _AptPkg(k, self.pk[k])

    def m___len__(self):
        return len(self.pk) + 61000

    def m___contains__(self, k):
        return k in self.pk

    def m_keys(self):
        return sorted(self.pk)

    def m_get(self, k, d=None):
        return _AptPkg(k, self.pk[k]) if k in self.pk else d

    def m_update(self, *a, **k):
        raise PE.PyExc(PE.ExcInst(_ec("LockFailedException", "OSError", "apt.cache"),
                                  ("Failed to lock directory /var/lib/apt/lists/: E:Could not open lock file /var/lib/apt/lists/lock - open (13: Permission denied)",)))

    def m_open(self, *a, **k):
        return None

    def m_close(self):
        return None

    def m_get_changes(self):
        return []

    def r16iter(self):
        return iter([_AptPkg(k, v) for k, v in sorted(self.pk.items())])


def _aptmod(it, M):
    M.attrs["Cache"] = PE.TypeObj("Cache", None, lambda *a, **k: _AptCache(it), "apt.cache")
    M.attrs["Package"] = PE.TypeObj("Package", _AptPkg, None, "apt.package")
    M.attrs["Version"] = PE.TypeObj("Version", _AptVer, None, "apt.package")
    ol = it.builtins.get("len")
    if ol is not None and not getattr(ol, "_r16", False):
        nl = PE.Builtin("len", lambda *a, **k: a[0].m___len__() if len(a) == 1 and isinstance(a[0], _AptCache) else ol.fn(*a, **k))
        nl._r16 = True
        it.builtins["len"] = nl


def _simplever(ver):
    def f(it, M):
        M.attrs["__version__"] = ver
    return f


# ---------------------------------------------------------------- sqlite3
_SQL_DB: dict = {}  # sha256 of the bytes this module serialized into the fake fs (only those are ever loaded back)
_SQL_OPS = 4_000_000
_PRAGMA_OK = {"table_info", "table_xinfo", "table_list", "index_list", "index_info", "index_xinfo", "user_version",
              "foreign_keys", "foreign_key_list", "journal_mode", "synchronous", "encoding", "page_size",
              "page_count", "schema_version", "integrity_check", "quick_check", "cache_size", "busy_timeout",
              "application_id", "auto_vacuum", "recursive_triggers", "freelist_count", "data_version"}


def _sqlexc(e):
    if isinstance(e, PE.PyExc):
        return e
    for k in type(e).__mro__:
        if k.__module__ == "sqlite3" and k.__name__ in SQL_EXC:
            return PE.PyExc(PE.ExcInst(SQL_EXC[k.__name__], (str(e),)))
    return PE.conv_exc(e)


class _SqlCur:
    PYTYPE = "sqlite3.Cursor"

    def __init__(self, conn):
        self.conn, self.cur = conn, None

    def __repr__(self):
        return f"<sqlite3.Cursor object at {PE._addr()}>"

    def _run(self, fn, *a):
        c = self.conn
        c._chk()
        if self.cur is None:
            self.cur = c.db.cursor()
        c.ops[0] = 0
        try:
            r = fn(self.cur, *a)
        except Exception as e:
            raise _sqlexc(e)
        c._persist()
        return r

    def _params(self, p):
        if p is None:
            return ()
        items = list(p.values()) if isinstance(p, dict) else list(self.conn.it.iterate(p))
        for i, v in enumerate(items, 1):
            if v is not None and not isinstance(v, (int, float, str, bytes, bytearray)):
                raise PE.PyExc(PE.ExcInst(SQL_EXC["ProgrammingError"], (f"Error binding parameter {i}: type '{PE.tname(v)}' is not supported",)))
        return p if isinstance(p, dict) else items

    def _sql(self, sql):
        if not isinstance(sql, str):
            raise PE.mkexc("TypeError", f"execute() argument 1 must be str, not {PE.tname(sql)}")
        return sql

    def m_execute(self, sql, params=None):
        self._run(lambda c, s, p: c.execute(s, p), self._sql(sql), self._params(params))
        return self

    def m_executemany(self, sql, seq):
        rows = [self._params(r) for r in self.conn.it.iterate(seq)]
        self._run(lambda c, s, p: c.executemany(s, p), self._sql(sql), rows)
        return self

    def m_executescript(self, sql):
        self._run(lambda c, s: c.executescript(s), self._sql(sql))
        return self

    def m_fetchone(self):
        return self._run(lambda c: c.fetchone()) if self.cur is not None else None

    def m_fetchall(self):
        return self._run(lambda c: c.fetchall()) if self.cur is not None else []

    def m_fetchmany(self, size=1):
        return self._run(lambda c, n: c.fetchmany(n), int(size)) if self.cur is not None else []

    def m_close(self):
        if self.cur is not None:
            self.cur.close()

    def r16iter(self):
        return iter(self.m_fetchall())

    def __getattr__(self, n):
        cur = self.__dict__.get("cur")
        if n in ("a_rowcount", "a_lastrowid", "a_description", "a_arraysize"):
            if cur is None:
                return {"a_rowcount": -1, "a_lastrowid": None, "a_description": None, "a_arraysize": 1}[n]
            return getattr(cur, n[2:])
        if n == "a_connection":
            return self.__dict__.get("conn")
        raise AttributeError(n)


class _SqlConn:
    PYTYPE = "sqlite3.Connection"

    def __init__(self, it, path):
        import sqlite3 as S
        self.it, self.path, self.closed, self.bad = it, path, False, False
        self.ops = [0]
        db = S.connect(":memory:", check_same_thread=False)
        for lim, v in ((S.SQLITE_LIMIT_ATTACHED, 0), (S.SQLITE_LIMIT_LENGTH, 8_000_000),
                       (S.SQLITE_LIMIT_SQL_LENGTH, 1_000_000), (S.SQLITE_LIMIT_COLUMN, 2000),
                       (S.SQLITE_LIMIT_EXPR_DEPTH, 500), (S.SQLITE_LIMIT_COMPOUND_SELECT, 200),
                       (S.SQLITE_LIMIT_TRIGGER_DEPTH, 50)):
            try:
                db.setlimit(lim, v)
            except Exception:
                pass
        for opt, v in (("SQLITE_DBCONFIG_DEFENSIVE", True), ("SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION", False),
                       ("SQLITE_DBCONFIG_TRUSTED_SCHEMA", False)):
            try:
                db.setconfig(getattr(S, opt), v)
            except Exception:
                pass
        if path != ":memory:":
            data = self._fsread()
            if data:
                if _SQL_DB.get(_hl.sha256(data).hexdigest()):
                    try:
                        db.deserialize(data)
                    except Exception:
                        self.bad = True
                else:
                    self.bad = True  # a file this module did not write: never parsed by the host
            elif data is None:
                self._fswrite(b"")
        ops = self.ops

        def prog():
            ops[0] += 1
            return 1 if ops[0] > _SQL_OPS // 1000 else 0
        db.set_progress_handler(prog, 1000)

        def auth(action, a1, a2, dbname, src):
            if action in (S.SQLITE_ATTACH, S.SQLITE_DETACH):
                return S.SQLITE_DENY
            if action == S.SQLITE_PRAGMA and (a1 or "").lower() not in _PRAGMA_OK:
                return S.SQLITE_IGNORE  # a no-op, like most pragmas on a fresh database
            if action == S.SQLITE_FUNCTION and (a2 or "").lower() in ("load_extension", "readfile", "writefile", "edit", "fts3_tokenizer"):
                return S.SQLITE_DENY
            return S.SQLITE_OK
        db.set_authorizer(auth)
        db.create_function("sqlite_version", 0, lambda: "3.40.1", deterministic=True)
        self.db = db
        self.last = None
        if path != ":memory:":
            try:
                self.last = self._ser()
            except Exception:
                pass

    def __repr__(self):
        return f"<sqlite3.Connection object at {PE._addr()}>"

    def _fsread(self):
        try:
            return bytes(self.it.host.open(self.it, self.path, "rb").m_read())
        except PE.PyExc as e:
            if getattr(e.inst, "attrs", {}).get("errno") == 2:
                return None
            raise PE.PyExc(PE.ExcInst(SQL_EXC["OperationalError"], ("unable to open database file",)))

    def _fswrite(self, data):
        try:
            f = self.it.host.open(self.it, self.path, "wb")
            f.m_write(data)
            f.m_close()
        except PE.PyExc:
            raise PE.PyExc(PE.ExcInst(SQL_EXC["OperationalError"], ("unable to open database file",)))

    def _ser(self):
        data = bytearray(self.db.serialize())
        if len(data) >= 100 and data[:16] == b"SQLite format 3\x00":
            data[96:100] = (3040001).to_bytes(4, "big")  # "last written by" = the box's SQLite 3.40.1
        return bytes(data)

    def _persist(self):
        if self.path == ":memory:" or self.closed or self.db.in_transaction:
            return
        try:
            data = self._ser()
        except Exception:
            return
        if data == self.last or len(data) > 4_000_000:
            return
        self.last = data
        _SQL_DB[_hl.sha256(data).hexdigest()] = True
        self._fswrite(data)

    def _chk(self):
        if self.closed:
            raise PE.PyExc(PE.ExcInst(SQL_EXC["ProgrammingError"], ("Cannot operate on a closed database.",)))
        if self.bad:
            raise PE.PyExc(PE.ExcInst(SQL_EXC["DatabaseError"], ("file is not a database",)))

    def m_cursor(self, *a):
        self._chk()
        return _SqlCur(self)

    def m_execute(self, sql, params=None):
        return _SqlCur(self).m_execute(sql, params)

    def m_executemany(self, sql, seq):
        return _SqlCur(self).m_executemany(sql, seq)

    def m_executescript(self, sql):
        return _SqlCur(self).m_executescript(sql)

    def m_commit(self):
        self._chk()
        try:
            self.db.commit()
        except Exception as e:
            raise _sqlexc(e)
        self._persist()

    def m_rollback(self):
        self._chk()
        self.db.rollback()

    def m_close(self):
        if not self.closed:
            try:
                self.db.rollback()
                self.db.close()
            except Exception:
                pass
            self.closed = True

    def m___enter__(self):
        return self

    def m___exit__(self, et=None, ev=None, tb=None):
        if not self.closed:
            if et is None:
                self.m_commit()
            else:
                self.db.rollback()
        return False

    def m_iterdump(self):
        self._chk()
        return iter(list(self.db.iterdump())[:MAXN])

    def __getattr__(self, n):
        db = self.__dict__.get("db")
        if n == "a_total_changes" and db is not None:
            return db.total_changes
        if n == "a_in_transaction" and db is not None:
            return db.in_transaction
        if n == "a_isolation_level":
            return ""
        if n == "a_row_factory":
            return None
        raise AttributeError(n)


def _sqlmod(it, M):
    A = M.attrs
    A.update(sqlite_version="3.40.1", sqlite_version_info=(3, 40, 1), version="2.6.0", version_info=(2, 6, 0),
             apilevel="2.0", paramstyle="qmark", threadsafety=1, PARSE_DECLTYPES=1, PARSE_COLNAMES=2)
    for k, v in SQL_EXC.items():
        A[k] = v

    def connect(database, timeout=5.0, *a, **k):
        p = database.p if isinstance(database, PE.PathObj) else database
        if isinstance(p, bytes):
            p = p.decode()
        if not isinstance(p, str):
            raise PE.mkexc("TypeError", f"expected str, bytes or os.PathLike object, not {PE.tname(database)}")
        if p == "" or p.startswith("file::memory:"):
            p = ":memory:"
        if p != ":memory:":
            p = posixpath.normpath(posixpath.join(it.host.cwd, p.replace("file:", "", 1).split("?")[0]))
        return _SqlConn(it, p)
    A["connect"] = PE.Builtin("connect", connect)


_R16MODS = {"collections": _collections, "decimal": _decimal, "fractions": _fractions, "statistics": _statistics,
            "csv": _csvmod, "ipaddress": _ipmod, "yaml": _yamlmod, "apt": _aptmod, "sqlite3": _sqlmod,
            "requests": _simplever("2.28.1"), "cryptography": _simplever("38.0.4"), "urllib3": _simplever("1.26.12"),
            "jinja2": _simplever("3.1.2"), "chardet": _simplever("5.1.0"), "idna": _simplever("3.3"),
            "certifi": _simplever("2022.09.24"), "six": _simplever("1.16.0")}


def _interp_patch():
    I = PE.Interp
    if getattr(I, "_r16", False):
        return
    o_imp = I.import_mod

    def import_mod(self, name):
        mod = o_imp(self, name)
        fx = _R16MODS.get(name)
        if fx is not None and isinstance(mod, PE.Module) and not mod.__dict__.get("_r16"):
            mod.__dict__["_r16"] = True
            try:
                fx(self, mod)
            except Exception:
                traceback.print_exc()
        return mod
    I.import_mod = import_mod

    o_bin = I.binop

    def binop(self, op, a, b, inplace=False):
        if isinstance(a, _NUMT) or isinstance(b, _NUMT) or (isinstance(a, _IPT) and isinstance(b, int)):
            ok = _NUMT + _PLAIN
            if isinstance(a, _IPT) or (isinstance(a, ok) and isinstance(b, ok)):
                T = type(op)
                if T is _ast.Pow and isinstance(a, _fr.Fraction) and isinstance(b, int):
                    if abs(b) * max(a.numerator.bit_length(), a.denominator.bit_length(), 1) > 4_000_000:
                        raise PE.Hang()
                fn = _OPS.get(T)
                if fn is None:
                    raise PE.mkexc("TypeError", f"unsupported operand type(s) for {PE.OPSYM.get(T, '?')}: '{PE.tname(a)}' and '{PE.tname(b)}'")
                return _call(self, fn, a, b)
        return o_bin(self, op, a, b, inplace)
    I.binop = binop

    o_cmp = I.compare

    def compare(self, op, a, b):
        T = type(op)
        if T in (_ast.In, _ast.NotIn) and isinstance(b, (_ip.IPv4Network, _ip.IPv6Network, _AptCache)):
            r = b.m___contains__(a) if isinstance(b, _AptCache) else _call(self, lambda: a in b)
            return r if T is _ast.In else not r
        if T in _CMP and (isinstance(a, _NUMT + _IPT) or isinstance(b, _NUMT + _IPT)):
            return _call(self, _CMP[T], a, b)
        return o_cmp(self, op, a, b)
    I.compare = compare

    o_ga = I.getattr

    def getattr_(self, o, name):
        if isinstance(o, _dec.Decimal):
            if name in ("real", "imag"):
                return getattr(o, name)
            if name in DEC_M:
                return PE.Builtin(name, lambda *a, **k: _call(self, getattr(o, name), *a), o, "method")
            raise PE.mkexc("AttributeError", f"'decimal.Decimal' object has no attribute '{name}'")
        if isinstance(o, _fr.Fraction):
            if name in NUM_A:
                return getattr(o, name)
            if name in FR_M and hasattr(o, name):
                return PE.Builtin(name, lambda *a, **k: _call(self, getattr(o, name), *a), o, "method")
            raise PE.mkexc("AttributeError", f"'Fraction' object has no attribute '{name}'")
        if isinstance(o, _IPT):
            if name in IP_A and hasattr(o, name):
                return _call(self, getattr, o, name)
            if name in IP_M and hasattr(o, name):
                def ipm(*a, **k):
                    r = _call(self, getattr(o, name), *a, **k)
                    return _guard_iter(r) if hasattr(r, "__next__") else r
                return PE.Builtin(name, ipm, o, "method")
            raise PE.mkexc("AttributeError", f"'{type(o).__name__}' object has no attribute '{name}'")
        if isinstance(o, PyCounter) and name in COUNTER_M:
            if name in ("update", "subtract"):
                sg = 1 if name == "update" else -1
                return PE.Builtin(name, lambda src=None, **kw: o._merge(self, src, kw, sg), o, "method")
            return PE.Builtin(name, lambda *a: _call(self, getattr(o, name), *a), o, "method")
        if isinstance(o, PyDefault) and name == "default_factory":
            return o.factory
        if isinstance(o, _CtxObj) and name in _CtxObj._A:
            return getattr(_ctx(self), name)
        if isinstance(o, PE.TypeObj) and o.pytype is _fr.Fraction and name in ("from_float", "from_decimal"):
            return PE.Builtin(name, lambda x: _call(self, getattr(_fr.Fraction, name), x))
        if isinstance(o, PE.TypeObj) and o.pytype is _dec.Decimal and name == "from_float":
            return PE.Builtin(name, lambda x: _call(self, _dec.Decimal.from_float, x))
        return o_ga(self, o, name)
    I.getattr = getattr_

    o_it = I.iterate

    def iterate(self, v):
        if isinstance(v, (_ip.IPv4Network, _ip.IPv6Network)):
            return _guard_iter(iter(v))
        if isinstance(v, (_AptCache, _SqlCur)):
            return v.r16iter()
        code = getattr(v, "gi_code", None)
        if code is not None and code.co_name in ("_guard_iter", "_lines") and code.co_filename == __file__:
            return v
        return o_it(self, v)
    I.iterate = iterate

    o_sub = I.subscript

    def subscript(self, o, k):
        if isinstance(o, _AptCache):
            return o.r16sub(k)
        if isinstance(o, (_ip.IPv4Network, _ip.IPv6Network)) and isinstance(k, int):
            return _call(self, lambda: o[k])
        return o_sub(self, o, k)
    I.subscript = subscript

    o_assign = I.assign

    def assign(self, t, v, fr):
        if isinstance(t, _ast.Attribute):
            o = self.ev(t.value, fr)
            if isinstance(o, _CtxObj):
                return o.r16set(t.attr, v)
        return o_assign(self, t, v, fr)
    I.assign = assign

    o_prepr, o_pstr = PE.prepr, PE.pstr

    def prepr(v):
        if isinstance(v, (PyCounter, PyDefault)):
            return v.r16repr()
        return o_prepr(v)

    def pstr(v):
        if isinstance(v, (PyCounter, PyDefault)):
            return v.r16repr()
        return o_pstr(v)
    PE.prepr, PE.pstr = prepr, pstr
    o_tname = PE.tname

    def tname(v):
        if isinstance(v, _dec.Decimal):
            return "decimal.Decimal"
        if isinstance(v, PyCounter):
            return "Counter"
        if isinstance(v, PyDefault):
            return "collections.defaultdict"
        return o_tname(v)
    PE.tname = tname
    I._r16 = True


_safe(_interp_patch)
_safe(_fmt_tb_patch)



# ============================================================================================ item 14: readline
# Tab: command names (aliases, keywords, functions, builtins, $PATH executables) in command position, $VAR / ${VAR
# names, file names elsewhere (dot files only for a dot prefix, directories only for cd/pushd/rmdir); one match is
# inserted with "/" (directory) or " " after it, several extend to their common prefix and ring the bell, a second Tab
# lists them sorted and column-major like readline (dirs marked "/"), 100+ first ask "Display all N possibilities?".
# Ctrl-W = unix-word-rubout (+ Ctrl-Y yank). vi: ESC that arrives in one packet with the next keys (ESC+char reaches
# the shell as an ALT keystroke) is kept, so "ihello<ESC>:wq" saves like vim.
import sys  # noqa: E402

_RL_PREFIX = {"sudo", "time", "nohup", "exec", "command", "builtin", "then", "do", "else", "elif", "if", "while",
              "until", "!", "xargs", "env", "nice", "watch", "timeout", "strace", "ltrace", "{"}
_RL_DIRS = {"cd", "pushd", "rmdir"}
_RL_ESC = re.compile(r"([ \t'\"\\$`&;|()<>*?!\[\]{}#])")


def _rl_cols(p):
    try:
        return int(p.user.windowSize[1]) or 80
    except Exception:
        return 80


def _rl_compgen(sh, act, word):
    """compgen's generators on a bare instance (no __init__: no pid, no process, no output)."""
    from cowrie.commands import shellbits as SB
    p = sh.protocol
    cls = getattr(p, "commands", {}).get("compgen") or SB.Command_compgen
    if not isinstance(cls, type) or not hasattr(cls, "gen"):
        cls = SB.Command_compgen
    c = cls.__new__(cls)
    c.protocol, c.args, c.exit_code = p, [], 0
    c.shell = sh
    c.environ = sh.environ
    c.exported = getattr(sh, "exported", set())
    c.cwd = sh.cwd
    c.user = dict(sh.user)
    fs = p.fs
    if c.user.get("uid") not in (0, None):
        try:
            from cowrie.shell.fs import ActorFS
            fs = ActorFS(p.fs, c.user)
        except Exception:
            pass
    c.fs = fs
    try:
        return [w for w in c.gen(act, word) if w.startswith(word)]
    except Exception:
        traceback.print_exc()
        return []


def _rl_files(sh, word, dirs_only):
    p = sh.protocol
    fs = p.fs
    w = word
    shown = word
    home = (getattr(sh, "environ", {}) or {}).get("HOME") or "/"
    if w.startswith("~/"):
        w = home + w[1:]
    head, _, base = w.rpartition("/")
    try:
        d = fs.resolve_path(head or ("/" if w.startswith("/") else "."), sh.cwd)
        if not fs.isdir(d) or not fs.perm_check(d, sh.user, "r"):
            return []
        names = [e[0] for e in fs.get_path(d)]
    except Exception:
        return []
    pre = shown[:len(shown) - len(base)]
    out = []
    for n in names:
        if not n.startswith(base) or n in (".", ".."):
            continue
        if n.startswith(".") and not base.startswith("."):
            continue
        try:
            isd = fs.isdir(fs.resolve_path(n, d))
        except Exception:
            isd = False
        if dirs_only and not isd:
            continue
        out.append((pre + n, n, isd))
    return out


def _rl_list(p, sh, shown, line_b, idx):
    """readline rl_display_match_list: sorted, vertical (column-major), width = longest + 2."""
    items = sorted(shown, key=lambda t: t[0])
    mx = max(len(t[0]) for t in items) + 2
    cols = _rl_cols(p)
    limit = cols // mx
    if limit != 1 and limit * mx == cols:
        limit -= 1
    limit = max(1, limit)
    rows = (len(items) + limit - 1) // limit
    out = []
    for r in range(rows):
        row = ""
        for c in range(limit):
            i = c * rows + r
            if i >= len(items):
                break
            txt = items[i][0] + items[i][1]
            row += txt if c + 1 >= limit else txt + " " * max(1, mx - len(txt))
        out.append(row)
    p.terminal.write(("\n" + "\n".join(out) + "\n").encode("utf-8", "replace"))
    _rl_redraw(p, sh, line_b, idx)


def _rl_redraw(p, sh, line_b, idx):
    sh.showPrompt()
    p.terminal.write(line_b)
    tail = len(line_b) - idx
    if tail > 0:
        p.terminal.cursorBackward(tail)


def _rl_tab(sh):
    from twisted.python.compat import iterbytes
    p = sh.protocol
    if getattr(p, "password_input", False):
        return
    d = p.__dict__
    nth = d.get("_r16tab", 0) + 1
    d["_r16tab"] = nth
    buf = b"".join(p.lineBuffer)
    idx = p.lineBufferIndex
    before = buf[:idx].decode("utf-8", "replace")
    after = buf[idx:]
    m = re.search(r"[^\s;|&()<>`]*$", before)
    word = m.group(0)
    seg = re.split(r"[;|&(`]", before[:m.start()])[-1]
    toks = seg.split()
    cmdpos = all(t in _RL_PREFIX or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=\S*", t) for t in toks)
    first = next((t for t in toks if t not in _RL_PREFIX and "=" not in t), "")
    kind = "file"
    vm = re.fullmatch(r"(.*?)(\$\{?)([A-Za-z_][A-Za-z0-9_]*)?", word)
    if vm and vm.group(2) and "/" not in word:
        kind = "var"
        lead, opener, name = vm.group(1), vm.group(2), vm.group(3) or ""
        names = sorted(set(_rl_compgen(sh, "variable", name)))
        cands = [(lead + opener + n, n, False) for n in names]
    elif cmdpos and "/" not in word and not word.startswith(("~", ".")):
        kind = "cmd"
        names = sorted(set(_rl_compgen(sh, "command", word)))
        cands = [(n, n, False) for n in names]
    else:
        cands = _rl_files(sh, word, first in _RL_DIRS)
    if not cands:
        p.terminal.write(b"\x07")
        return
    full = [c[0] for c in cands]
    if len(cands) == 1:
        c = cands[0]
        ins = c[0][len(word):]
        if kind == "file":
            ins = _RL_ESC.sub(r"\\\1", ins)
        if kind == "var":
            env = getattr(sh, "environ", {}) or {}
            val = env.get(c[1], "")
            if vm.group(2) == "${":
                suf = "}"
            else:
                try:
                    suf = "/" if val and p.fs.isdir(p.fs.resolve_path(val, sh.cwd)) else " "
                except Exception:
                    suf = " "
        else:
            suf = "/" if c[2] else " "
        if after[:1] == suf.encode():
            suf = ""
        _rl_insert(p, (ins + suf).encode("utf-8"), iterbytes)
        d["_r16tab"] = 0
        return
    lcp = posixpath.commonprefix(full)
    if len(lcp) > len(word):
        ins = lcp[len(word):]
        if kind == "file":
            ins = _RL_ESC.sub(r"\\\1", ins)
        _rl_insert(p, ins.encode("utf-8"), iterbytes)
        p.terminal.write(b"\x07")
        d["_r16tab"] = 0  # the buffer changed: the next Tab rings again, the one after lists (readline)
        return
    if nth < 2:
        p.terminal.write(b"\x07")
        return
    shown = [(c[1], "/" if c[2] else "") for c in cands]
    if kind == "var":
        shown = [(vm.group(2) + c[1] + ("}" if vm.group(2) == "${" else ""), "") for c in cands]
    line_b = b"".join(p.lineBuffer)
    if len(shown) >= 100:
        p.terminal.write(f"\nDisplay all {len(shown)} possibilities? (y or n)".encode())
        d["_r16ask"] = (shown, line_b, p.lineBufferIndex)
        return
    _rl_list(p, sh, shown, line_b, p.lineBufferIndex)
    d["_r16tab"] = 0


def _rl_insert(p, data, iterbytes):
    idx = p.lineBufferIndex
    after = b"".join(p.lineBuffer[idx:])
    new = list(iterbytes(data))
    p.lineBuffer[idx:idx] = new
    p.lineBufferIndex = idx + len(new)
    p.terminal.write(data + after)
    if after:
        p.terminal.cursorBackward(len(after))


def _rl_patch():
    from twisted.conch.insults import insults
    from twisted.python.compat import iterbytes
    from cowrie.shell import honeypot as H
    from cowrie.shell import protocol as P
    IP = P.HoneyPotInteractiveProtocol
    if getattr(IP, "_r16", False):
        return
    o_tab = H.HoneyPotShell.handle_TAB

    def handle_TAB(self):
        try:
            return _rl_tab(self)
        except Exception:  # never let completion end the session
            traceback.print_exc()
            try:
                return o_tab(self)
            except Exception:
                pass
    H.HoneyPotShell.handle_TAB = handle_TAB

    def ctrl_w(self):
        i = self.lineBufferIndex
        b = self.lineBuffer
        j = i
        while j > 0 and b[j - 1] in (b" ", b"\t"):
            j -= 1
        while j > 0 and b[j - 1] not in (b" ", b"\t"):
            j -= 1
        if j == i:
            return
        self.__dict__["_r16kill"] = b"".join(b[j:i])
        after = b"".join(b[i:])
        del b[j:i]
        self.lineBufferIndex = j
        if not getattr(self, "password_input", False):
            self.terminal.cursorBackward(i - j)
            self.terminal.write(after + b" " * (i - j))
            self.terminal.cursorBackward(len(after) + i - j)

    def ctrl_y(self):
        k = self.__dict__.get("_r16kill")
        if k:
            if getattr(self, "password_input", False):
                self.lineBuffer[self.lineBufferIndex:self.lineBufferIndex] = list(iterbytes(k))
                self.lineBufferIndex += len(k)
            else:
                _rl_insert(self, k, iterbytes)
    IP.r16_ctrl_w = ctrl_w
    IP.r16_ctrl_y = ctrl_y

    o_cm = IP.connectionMade

    def connectionMade(self):
        o_cm(self)
        try:
            self.keyHandlers[b"\x17"] = self.r16_ctrl_w
            self.keyHandlers[b"\x19"] = self.r16_ctrl_y
        except Exception:
            traceback.print_exc()
    IP.connectionMade = connectionMade

    o_ks = IP.keystrokeReceived

    def keystrokeReceived(self, keyID, modifier):
        d = self.__dict__
        ask = d.get("_r16ask")
        if ask is not None:
            d["_r16ask"] = None
            d["_r16tab"] = 0
            sh = self.cmdstack[-1] if self.cmdstack else None
            if sh is None or not hasattr(sh, "showPrompt"):
                return o_ks(self, keyID, modifier)
            if keyID in (b"y", b"Y", b" "):
                _rl_list(self, sh, *ask)
            else:
                self.terminal.write(b"\n")
                _rl_redraw(self, sh, ask[1], ask[2])
            return
        if keyID != b"\t":
            d["_r16tab"] = 0
        if modifier is insults.ServerProtocol.ALT and isinstance(keyID, bytes) and len(keyID) == 1:
            top = self.cmdstack[-1] if self.cmdstack else None
            if top is not None and type(top).__name__ == "Command_vim":
                # ESC + key in one packet: keep the ESC (vim leaves insert mode) without echoing it
                self.lineBuffer.insert(self.lineBufferIndex, b"\x1b")
                self.lineBufferIndex += 1
                return o_ks(self, keyID, None)
        return o_ks(self, keyID, modifier)
    IP.keystrokeReceived = keystrokeReceived
    try:  # vi: ESC + "O" (open line above) + text in one packet would be eaten as an SS3 key sequence
        from cowrie.insults import insults as CI
        LS = CI.LoggingServerProtocol
        o_lf = LS._handleLowFunctionControlSequence

        def low_fn(self, ch):
            tp = self.terminalProtocol
            st = getattr(tp, "cmdstack", None) or []
            if st and type(st[-1]).__name__ == "Command_vim" and ch not in b"PQRSABCDHF":
                tp.keystrokeReceived(b"O", self.ALT)
                return tp.keystrokeReceived(ch, None)
            return o_lf(self, ch)
        LS._handleLowFunctionControlSequence = low_fn
    except Exception:
        traceback.print_exc()
    IP._r16 = True


def _vim_patch():
    for mod in list(sys.modules.values()):
        if not getattr(mod, "__name__", "").startswith("cowrie.commands."):
            continue
        C = getattr(mod, "Command_vim", None)
        if C is None or getattr(C, "_r16", False) or "lineReceived" not in C.__dict__:
            continue
        o = C.lineReceived

        def lineReceived(self, line, o=o):
            if "\x1b" not in line:
                return o(self, line)
            parts = line.split("\x1b")
            if parts[0]:
                o(self, parts[0])
            for part in parts[1:]:
                if self not in getattr(self.protocol, "cmdstack", []):
                    break  # :wq already left vim
                if getattr(self, "mode", "") != "insert" and not part:
                    continue
                o(self, "\x1b" + part)
        C.lineReceived = lineReceived
        C._r16 = True




def _late():
    _safe(_memo_fs)
    _safe(_walker_wrap)
    _safe(_vim_patch)
    _safe(_rl_patch)


try:
    from twisted.internet import reactor as _reactor
    _reactor.callWhenRunning(_late)
except Exception:
    traceback.print_exc()
