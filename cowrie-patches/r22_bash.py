# lab realism patch r22 (2026-12-12): bash 5.2 details a blind auditor used to call the shell "not GNU bash".
#  1. namerefs: declare/typeset/local -n (also +n), reads and writes through the reference ($r, ${r[i]}, r=, r+=,
#     r[i]=, read, printf -v, (( )), let), ${!r} = the target name, unset (-n), "invalid variable name for name
#     reference" / "self references not allowed", local -n undone when the function returns. Lazy: a shell's
#     environ only becomes a NrefEnv (dict subclass) once it declares a nameref; copies keep the class.
#  2. printf builtin: %(fmt)T (strftime, -1 = now, -2 = shell start, no argument = now, width/precision, empty
#     format = %X, bad spec warnings), printf -v checks (identifier, a[i] / m[k] targets, missing argument),
#     invalid options. /usr/bin/printf (coreutils) keeps the stock class.
#  3. BASH_ALIASES (associative, from the alias table incl. the ~/.bashrc ls alias) and BASH_CMDS.
#  4. bash's list grammar: an empty compound list (if then fi, while do done, { }, if true; then fi) and a ";"
#     / "&&" / "||" with no command before it (if; then, ; echo, echo a; ;, echo a && && b) are syntax errors
#     near that token, nested ones included (the whole input line is rejected, as in bash).
# Installed as src/cowrie/commands/r22_bash.py (a command module, loaded after the shell modules, before netfw).
from __future__ import annotations

import copy as _copy
import re
import time
from typing import Any

from twisted.logger import Logger

commands: dict[str, Any] = {}
_log = Logger()

_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_AREF = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\[(.+)\]\Z", re.S)
_ASSIGN = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(\+?)=(.*)\Z", re.S)


def _warn(what: str, exc: Exception) -> None:
    try:
        _log.warn("r22_bash: {what} not installed: {exc!r}", what=what, exc=exc)
    except Exception:
        pass


def _valid_ref(v: str) -> bool:
    return bool(_IDENT.match(v) or _AREF.match(v))


# ====================================================================================== 1. namerefs
class NrefEnv(dict):
    """A shell environment that follows bash name references. The nameref itself is stored raw (its value is the
    target name); _nref holds the names that carry the -n attribute. Lookups, `in` and item assignment go through
    the reference; pop / del / update / iteration stay raw (the shell's own bookkeeping uses those)."""

    def __init__(self, *a, **k):
        dict.__init__(self, *a, **k)
        self._nref: set = set()

    def __copy__(self):
        n = NrefEnv()
        dict.update(n, self)
        n._nref = set(self._nref)
        return n

    def copy(self):
        return self.__copy__()

    def __deepcopy__(self, memo):
        n = NrefEnv()
        for k, v in dict.items(self):
            dict.__setitem__(n, k, _copy.deepcopy(v, memo))
        n._nref = set(self._nref)
        return n

    def __reduce__(self):
        return (dict, (dict(self),))

    def _res(self, key):
        """The final target name (maybe 'a[i]'), or None for an empty / circular reference."""
        seen = set()
        k = key
        while k in self._nref:
            if k in seen:
                return None
            seen.add(k)
            t = dict.get(self, k)
            if not t:
                return None
            k = t
        return k

    def _elem(self, target):
        m = _AREF.match(target)
        base, sub = m.group(1), m.group(2)
        raw = dict.get(self, base)
        if raw is None:
            raise KeyError(target)
        from cowrie.shell import hh_shell as HH
        h = HH.h_decode(raw)
        if h is not None:
            key = sub[1:-1] if len(sub) > 1 and sub[0] == sub[-1] and sub[0] in "'\"" else sub
            if key in h:
                return h[key]
            raise KeyError(target)
        try:
            from cowrie.shell import hh_r9
            idx = int(hh_r9.evaluate(sub, self.get))
        except Exception:
            idx = 0
        full = HH.arr_full(raw)
        if idx < 0:
            idx += len(full)
        if 0 <= idx < len(full) and full[idx] != HH.HOLE:
            return full[idx]
        raise KeyError(target)

    def __getitem__(self, key):
        if not self._nref or key not in self._nref:
            return dict.__getitem__(self, key)
        t = self._res(key)
        if t is None:
            raise KeyError(key)
        if "[" in t:
            return self._elem(t)
        return dict.__getitem__(self, t)

    def get(self, key, default=None):
        if not self._nref or key not in self._nref:
            return dict.get(self, key, default)
        try:
            return self[key]
        except KeyError:
            return default

    def __contains__(self, key):
        if not self._nref or key not in self._nref:
            return dict.__contains__(self, key)
        try:
            self[key]
            return True
        except KeyError:
            return False

    def __setitem__(self, key, value):
        if not self._nref or key not in self._nref:
            return dict.__setitem__(self, key, value)
        t = self._res(key)
        if t is None:
            if not dict.get(self, key):
                # an unset nameref: assigning to it sets the reference itself (bash: declare -n r; r=x)
                return dict.__setitem__(self, key, value)
            return None  # circular: bash warns and assigns nothing
        if "[" in t:
            from cowrie.shell import hh_shell as HH
            m = _AREF.match(t)
            try:
                k2, v2 = HH._split_assign_raw(f"{m.group(1)}[{m.group(2)}]={value}", self, None)
                return dict.__setitem__(self, k2, v2)
            except Exception:
                return None
        return dict.__setitem__(self, t, value)

    def setdefault(self, key, default=None):
        if key in self:
            return self[key]
        self[key] = default
        return default


def _ensure_env(cmd) -> NrefEnv:
    env = cmd.environ
    if isinstance(env, NrefEnv):
        return env
    new = NrefEnv(env)
    sh = getattr(cmd, "shell", None)
    if sh is not None and getattr(sh, "environ", None) is env:
        sh.environ = new
    cmd.environ = new
    return new


class _NFrame(dict):
    """A function's local frame that also undoes local namerefs: honeypot's restore() iterates frame.items() and
    assigns the saved values back through the environment, so the reference must be dropped first (otherwise the
    old value would be written into the target) and the caller's nameref state put back afterwards."""

    def __init__(self, base, shell, attrs):
        dict.__init__(self, base)
        self._sh = shell
        self._attrs = attrs
        self._info: dict = {}

    def items(self):
        env = getattr(self._sh, "environ", None)
        if isinstance(env, NrefEnv):
            for k in self._info:
                env._nref.discard(k)
        for kv in list(dict.items(self)):
            yield kv
        env = getattr(self._sh, "environ", None)
        for k, (was, old_attrs) in self._info.items():
            if isinstance(env, NrefEnv):
                if was:
                    env._nref.add(k)
                else:
                    env._nref.discard(k)
            if old_attrs is None:
                self._attrs.pop(k, None)
            else:
                self._attrs[k] = set(old_attrs)


def _parse_decl_opts(args):
    on, off, other = set(), set(), set()
    rest = list(args)
    while rest and rest[0][:1] in ("-", "+") and len(rest[0]) > 1:
        a = rest[0]
        if a == "--":
            rest.pop(0)
            break
        for ch in a[1:]:
            if ch in "aAilnrtux":
                (on if a[0] == "-" else off).add(ch)
            else:
                other.add(ch)
        rest.pop(0)
    return on, off, other, rest


try:
    from cowrie.commands import shellbits as _SB

    _orig_declare_call = _SB.Command_declare.call

    def _declare_call(self) -> None:
        if getattr(self, "cmdname", "") not in ("declare", "typeset", "local"):
            return _orig_declare_call(self)
        on, off, other, rest = _parse_decl_opts(self.args)
        if "n" not in on and "n" not in off:
            # declare r=9 through a nameref: NrefEnv sends the value to the target (bash), the -n stays on r
            return _orig_declare_call(self)
        if other - {"g"} or on & {"a", "A"}:
            if "p" in other or "f" in other or "F" in other:
                return _orig_declare_call(self)
            if on & {"a", "A"}:
                for a in rest:
                    m = _ASSIGN.match(a)
                    self.err(f"{self.cmdname}: {m.group(1) if m else a}: reference variable cannot be an array", 1)
                return
            return _orig_declare_call(self)
        name = self.cmdname
        if self.force_local and not self.in_function():
            self.err("local: can only be used in a function", 1)
            return
        if not rest:
            return _orig_declare_call(self)
        env = _ensure_env(self)
        attrs = self.st["attrs"]
        local = self.force_local or (self.in_function() and "g" not in other)
        for a in rest:
            m = _ASSIGN.match(a)
            nm = m.group(1) if m else a
            if not _IDENT.match(nm):
                self.err(f"{name}: `{a}': not a valid identifier", 1)
                continue
            fl0 = attrs.get(nm)
            if fl0 and "r" in fl0:
                self.err(f"{name}: {nm}: readonly variable", 1)
                continue
            if "n" in off:  # declare +n r: r becomes a plain variable holding the old target name
                env._nref.discard(nm)
                fl = attrs.setdefault(nm, set())
                fl |= on
                fl -= off
                if not fl:
                    attrs.pop(nm, None)
                if m:
                    env[nm] = (dict.get(env, nm) or "") + m.group(3) if m.group(2) else m.group(3)
                continue
            if m:
                val = ((dict.get(env, nm) or "") + m.group(3)) if m.group(2) else m.group(3)
            else:
                val = dict.get(env, nm)
            if val is not None and val != "":
                if not _valid_ref(val):
                    self.err(f"{name}: `{val}': invalid variable name for name reference", 1)
                    continue
                if (_AREF.match(val).group(1) if "[" in val else val) == nm:
                    self.err(f"{name}: {nm}: nameref variable self references not allowed", 1)
                    continue
            if local:
                frames = getattr(self.shell, "_local_frames", None)
                if frames:
                    fr = frames[-1]
                    if not isinstance(fr, _NFrame):
                        fr = frames[-1] = _NFrame(fr, self.shell, attrs)
                    if nm not in fr:
                        dict.__setitem__(fr, nm, dict.get(env, nm))
                    if nm not in fr._info:
                        fr._info[nm] = (nm in env._nref, set(fl0) if fl0 is not None else None)
            env._nref.add(nm)
            if val is None:
                dict.pop(env, nm, None)
            else:
                dict.__setitem__(env, nm, val)
            fl = attrs.setdefault(nm, set())
            fl |= on
            fl -= off
            try:
                getattr(self.shell, "hh_unset", set()).discard(nm)
            except Exception:
                pass

    _SB.Command_declare.call = _declare_call
except Exception as e:  # pragma: no cover
    _warn("declare -n", e)

try:
    from cowrie.commands import r8cmds as _R8

    _orig_unset_call = _R8.Command_unset.call

    def _unset_call(self) -> None:
        env = getattr(self.shell, "environ", None)
        if not isinstance(env, NrefEnv) or not env._nref:
            return _orig_unset_call(self)
        args = list(self.args)
        opts = []
        while args and args[0].startswith("-") and len(args[0]) > 1:
            a = args.pop(0)
            opts.append(a)
            if a == "--":
                break
        flags = "".join(o[1:] for o in opts if o != "--")
        if "f" in flags or any(ch not in "fvn" for ch in flags):
            return _orig_unset_call(self)
        attrs = _SB._state(self.owner)["attrs"]
        names = []
        for nm in args:
            if nm in env._nref:
                tgt = env._res(nm)
                if "n" in flags or tgt is None:
                    if "r" in attrs.get(nm, ()):
                        self.err(f"unset: {nm}: cannot unset: readonly variable", 1)
                        continue
                    dict.pop(env, nm, None)
                    env._nref.discard(nm)
                    attrs.pop(nm, None)
                    continue
                names.append(tgt)
            else:
                names.append(nm)
        if not names:
            return
        self.args = [o for o in opts if o != "--" and "n" not in o] + (["--"] if "--" in opts else []) + names
        return _orig_unset_call(self)

    _R8.Command_unset.call = _unset_call

    _orig_db_unary = _R8.Command_dbracket.unary

    def _db_unary(self, op, a):
        if op == "-R":  # [[ -R name ]]: set and a nameref
            env = getattr(self.shell, "environ", None)
            return isinstance(env, NrefEnv) and a in env._nref and bool(dict.get(env, a))
        return _orig_db_unary(self, op, a)

    _R8.Command_dbracket.unary = _db_unary

    # [[ ]] parse errors with bash 5.2's own wording (parse.y cond_term), checked before r8's evaluator runs
    _UNOPS = set("-a -b -c -d -e -f -g -h -k -p -r -s -t -u -w -x -G -L -N -O -S -o -v -R -z -n".split())
    _BINOPS = {"==", "=", "!=", "=~", "<", ">", "-eq", "-ne", "-lt", "-le", "-gt", "-ge", "-nt", "-ot", "-ef"}
    _CTL = {"&&", "||", "(", ")"}

    class _CondErr(Exception):
        pass

    class _CondDefer(Exception):
        pass

    def _cond_check(toks):
        """Returns the token list with operand words unmarked (so `[[ -q ]]` = [[ -n -q ]]), or raises."""
        out = list(toks)
        i = 0

        def kind(j):
            if j >= len(toks):
                return "end", "]]"
            t = toks[j]
            if t.startswith("\x00O"):
                w = t[2:]
                if w in _CTL:
                    return "ctl", w
                if w == "!":
                    return "bang", w
                return "opw", w
            return "w", (t[2:] if t.startswith("\x00") else t)

        def operand(j):
            if toks[j].startswith("\x00O"):
                out[j] = toks[j][2:]

        def expr():
            nonlocal i
            term()
            while kind(i) == ("ctl", "&&") or kind(i) == ("ctl", "||"):
                i += 1
                term()

        def term():
            nonlocal i
            k, w = kind(i)
            if k == "end":
                raise _CondDefer()
            if k == "ctl" and w == "(":
                i += 1
                if kind(i)[0] == "end":
                    raise _CondErr("expected `)'")
                expr()
                k2, w2 = kind(i)
                if (k2, w2) != ("ctl", ")"):
                    raise _CondErr(f"unexpected token `{w2}', expected `)'")
                i += 1
                return
            if k == "bang":
                i += 1
                term()
                return
            if k == "ctl":
                raise _CondErr(f"unexpected token `{w}' in conditional command")
            if k == "opw" and w in _UNOPS:
                k2, w2 = kind(i + 1)
                if k2 in ("end", "ctl"):
                    raise _CondErr(f"unexpected argument `{w2}' to conditional unary operator")
                operand(i + 1)
                i += 2
                return
            operand(i)
            k2, w2 = kind(i + 1)
            if k2 == "opw" and w2 in _BINOPS:
                k3, w3 = kind(i + 2)
                if k3 in ("end", "ctl"):
                    raise _CondErr(f"unexpected argument `{w3}' to conditional binary operator")
                operand(i + 2)
                i += 3
                return
            if k2 == "end" or (k2 == "ctl" and w2 in ("&&", "||", ")")):
                i += 1
                return
            if k2 == "ctl":
                raise _CondErr(f"unexpected token `{w2}', conditional binary operator expected")
            raise _CondErr("conditional binary operator expected")

        expr()
        if i < len(toks):
            k, w = kind(i)
            if k in ("ctl", "bang"):
                raise _CondErr(f"syntax error in conditional expression: unexpected token `{w}'")
            raise _CondErr("syntax error in conditional expression")
        return out

    _orig_db_call = _R8.Command_dbracket.call

    def _db_call(self) -> None:
        args = list(self.args)
        if args and args[-1] == "]]" and len(args) > 1:
            try:
                self.args = _cond_check(args[:-1]) + ["]]"]
            except _CondErr as e:
                self.err(str(e), 2)
                return
            except (_CondDefer, Exception):
                self.args = args
        return _orig_db_call(self)

    _R8.Command_dbracket.call = _db_call
except Exception as e:  # pragma: no cover
    _warn("unset -n", e)

try:
    from cowrie.shell import hh_shell as _HH

    _orig_param = _HH.param

    async def param(bp, body: str):
        if body == _EMPTY_MARK:
            raise _HH._err("${}: bad substitution")
        if re.fullmatch(r"(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]+|[-@*#?$!])(?:\[[^\]]*\])?:", body):
            raise _HH._err(f"${{{body}}}: bad substitution")  # ${a:} (stock printed nothing)
        if body[:1] == "!" and _IDENT.match(body[1:]):
            env = getattr(getattr(bp, "context", None), "environ", None)
            if isinstance(env, NrefEnv) and body[1:] in env._nref:
                v = dict.get(env, body[1:])
                if not v:
                    raise _HH._err(f"{body[1:]}: invalid indirect expansion")
                return v
        return await _orig_param(bp, body)

    _HH.param = param
except Exception as e:  # pragma: no cover
    _warn("${!ref}", e)


# ====================================================================================== 2. printf
_TSPEC = re.compile(r"%([-+ #0']*)(\*|\d+)?(?:\.(\*|\d*))?\(")
_INTMAX = (1 << 63) - 1

try:
    from cowrie.commands import printf as _PF

    class Command_printf(_PF.Command_printf):
        """bash's printf builtin: the stock one + %(fmt)T and bash's option / -v handling."""

        def call(self) -> None:
            args = list(self.args)
            var = None
            pre = self.shell.error_prefix()
            if args[:1] == ["-v"]:
                if len(args) < 2:
                    self.errorWrite(f"{pre}printf: -v: option requires an argument\n" + _PF.USAGE)
                    self.exit_code = 2
                    return
                var = args[1]
                args = args[2:]
                if not _valid_ref(var):
                    self.errorWrite(f"{pre}printf: `{var}': not a valid identifier\n")
                    self.exit_code = 2
                    return
            if args[:1] == ["--"]:
                args = args[1:]
            elif args and args[0][:1] == "-" and len(args[0]) > 1:
                self.errorWrite(f"{pre}printf: {args[0][:2]}: invalid option\n" + _PF.USAGE)
                self.exit_code = 2
                return
            if not args:
                self.errorWrite(_PF.USAGE)
                self.exit_code = 2
                return
            self.status = 0
            out = bytearray()
            try:
                self._format(args[0], args[1:], out)
            except _PF._Stop:
                pass
            if var is not None:
                val = out.decode("utf-8", errors="replace")
                if "[" in var:
                    from cowrie.shell import hh_shell as HH
                    try:
                        k, v = HH.split_assign(f"{var}={val}", self.environ, self.shell)
                        self.environ[k] = v
                    except Exception:
                        self.environ[var] = val
                else:
                    self.environ[var] = val
            else:
                self.writeBytes(bytes(out))
            self.exit_code = self.status

        def _strftime(self, tfmt: str, arg) -> str:
            if arg is None:
                secs = -1
            else:
                text = arg.strip()
                m = re.fullmatch(r"[-+]?\d+", text)
                if m and abs(int(text)) > _INTMAX:
                    self.errorWrite(f"{self.shell.error_prefix()}printf: warning: {arg}: Numerical result out of range\n")
                    secs = _INTMAX
                else:
                    secs = self._integer(arg)
            if secs == -1:
                secs = int(time.time())
            elif secs == -2:
                try:
                    from cowrie.shell import hh_shell as HH
                    secs = int(getattr(HH.owner(self.shell), "start_time", time.time()))
                except Exception:
                    secs = int(time.time())
            try:
                tm = time.localtime(secs)
            except (OverflowError, OSError, ValueError):
                tm = time.localtime(0)
            try:
                s = time.strftime(tfmt or "%X", tm)
            except Exception:
                s = ""
            return s if len(s.encode()) < 128 else ""

        def _format_once(self, fmt: str, args: list, out: bytearray) -> int:
            if "(" not in fmt:
                return super()._format_once(fmt, args, out)
            taken = 0

            def next_arg():
                nonlocal taken
                if taken < len(args):
                    taken += 1
                    return args[taken - 1]
                return None

            pos = 0
            n = len(fmt)
            while True:
                match = _PF._SPEC.search(fmt, pos)
                if not match:
                    break
                tm = _TSPEC.match(fmt, match.start())
                if tm:
                    out += _PF.expand_escapes(fmt[pos:tm.start()])[0]
                    j, depth = tm.end(), 1
                    while j < n:
                        if fmt[j] == "(":
                            depth += 1
                        elif fmt[j] == ")":
                            depth -= 1
                            if depth == 0:
                                break
                        j += 1
                    if j < n and j + 1 < n and fmt[j + 1] == "T":
                        flags, width, precision = tm.group(1), tm.group(2), tm.group(3)
                        if width == "*":
                            width = str(self._field(next_arg()))
                        if precision == "*":
                            precision = str(self._field(next_arg()))
                        spec = "%" + flags.replace("'", "").replace("0", "").replace("+", "").replace(" ", "").replace("#", "") + (width or "")
                        if precision is not None:
                            spec += "." + (precision or "0")
                        text = self._strftime(fmt[tm.end():j], next_arg())
                        out += ((spec + "s") % text).encode("utf-8", errors="surrogateescape")
                        pos = j + 2
                        if len(out) > _PF.MAX_OUTPUT:
                            self._overflow()
                        continue
                    bad = fmt[j + 1] if j + 1 < n else " "
                    self.errorWrite(f"{self.shell.error_prefix()}printf: warning: `{bad}': invalid time format specification\n")
                    out += b"%"
                    pos = match.start() + 1
                    # the "(" and what follows are plain format text again, as in bash
                    nxt = fmt.find("%", tm.end() - 1)
                    if nxt < 0:
                        break
                    out += _PF.expand_escapes(fmt[pos:nxt])[0]
                    pos = nxt
                    continue
                out += _PF.expand_escapes(fmt[pos:match.start()])[0]
                pos = match.end()
                flags, width, precision, conv = match.groups()
                if conv == "":
                    self._error("`%': missing format character")
                    raise _PF._Stop
                if conv == "%":
                    if flags or width or precision is not None:
                        self._error("`%': invalid format character")
                        raise _PF._Stop
                    out += b"%"
                    continue
                if width == "*":
                    width = str(self._field(next_arg()))
                elif width and int(width) > _PF.MAX_OUTPUT:
                    self._overflow()
                if precision == "*":
                    precision = str(self._field(next_arg()))
                elif precision and int(precision) > _PF.MAX_OUTPUT:
                    self._overflow()
                spec = "%" + flags.replace("'", "") + (width or "")
                if precision is not None:
                    spec += "." + (precision or "0")
                self._convert(spec, conv, next_arg(), out)
                if len(out) > _PF.MAX_OUTPUT:
                    self._overflow()
            out += _PF.expand_escapes(fmt[pos:])[0]
            return taken

    commands["printf"] = Command_printf
except Exception as e:  # pragma: no cover
    _warn("printf", e)


# ====================================================================================== 3. BASH_ALIASES / BASH_CMDS
def _alias_table(shell) -> dict:
    from cowrie.shell import hh_shell as HH
    o = HH.owner(shell)
    st = _SB._state(o)
    if st.get("aliases") is None:
        al = {}
        user = getattr(o, "user", None) or {}
        if getattr(o, "interactive", False) and user.get("uid", 0) != 0:
            al = dict(getattr(_SB, "DEFAULT_ALIASES", {}) or {})
            try:
                home = (getattr(o, "environ", {}) or {}).get("HOME") or user.get("home") or "/"
                rc = o.protocol.fs.file_contents(f"{home}/.bashrc").decode(errors="replace")
                found = {}
                for mm in re.finditer(r"^[ \t]*alias[ \t]+([^=\s]+)='([^']*)'", rc, re.M):
                    found[mm.group(1)] = mm.group(2)
                if found:
                    al = found
            except Exception:
                pass
        st["aliases"] = al
    return st["aliases"]


_EMPTY_MARK = "\x01r22\x01"  # stands in for the body of an empty ${} (see _parse)


def _fnv32(s: str) -> int:
    h = 2166136261
    for c in s.encode("utf-8", "surrogateescape"):
        h = (h * 16777619) & 0xFFFFFFFF
        h ^= c
    return h


def _alias_rows(shell) -> list:
    """BASH_ALIASES as bash builds it: all_aliases() (sorted) inserted into a 64-bucket table."""
    al = _alias_table(shell)
    keys = sorted(al, key=lambda k: k.encode("utf-8", "surrogateescape"))
    order = sorted(range(len(keys)), key=lambda i: (_fnv32(keys[i]) & 63, -i))
    return [(keys[i], al[keys[i]]) for i in order]


def _cmds_rows(shell) -> list:
    """BASH_CMDS: the hash table's entries copied bucket by bucket into a same-size (256) table."""
    from cowrie.shell import hh_shell as HH
    o = HH.owner(shell)
    hh = getattr(o, "hh_hash", None) or {}
    rows = []
    path = ((getattr(o, "environ", {}) or {}).get("PATH") or "").split(":")
    fs = o.protocol.fs
    for i, cmd in enumerate(hh):
        for d in path:
            p = (d.rstrip("/") or "") + "/" + cmd
            try:
                if fs.isfile(fs.resolve_path(p, "/")):
                    rows.append((cmd, p, i))
                    break
            except Exception:
                continue
    rows.sort(key=lambda r: (_fnv32(r[0]) & 255, -r[2]))
    # walking the old buckets newest-first and inserting at the front of the new ones flips each bucket
    out, k = [], 0
    while k < len(rows):
        j = k
        while j < len(rows) and (_fnv32(rows[j][0]) & 255) == (_fnv32(rows[k][0]) & 255):
            j += 1
        out += [(n, p) for n, p, _ in reversed(rows[k:j])]
        k = j
    return out


_FIXED_ORDER: list = []  # item tuples of the last dynamic BASH_ALIASES / BASH_CMDS values (own bucket sizes)


def _fixed(rows) -> dict:
    t = tuple(rows)
    if t and t not in _FIXED_ORDER:
        _FIXED_ORDER.append(t)
        del _FIXED_ORDER[:-8]
    return dict(rows)


try:
    from cowrie.shell import hh_shell as _HH4

    _orig_h_order = _HH4.h_order

    def h_order(d):
        if _FIXED_ORDER and d and tuple(d.items()) in _FIXED_ORDER:
            return list(d)
        return _orig_h_order(d)

    _HH4.h_order = h_order

    _orig_special = _SB.Command_declare.special_vars

    def special_vars(self) -> dict:
        sp = _orig_special(self)
        try:
            for name, rows in (("BASH_ALIASES", _alias_rows(self.shell)), ("BASH_CMDS", _cmds_rows(self.shell))):
                if name in sp:
                    sp[name] = (sp[name][0], "(" + "".join(f"[{_SB._akey(k)}]={_SB._dq(v)} " for k, v in rows) + ")", True)
        except Exception:
            pass
        return sp

    _SB.Command_declare.special_vars = special_vars

    _orig_dyn_array = _HH4.dynamic_array

    def dynamic_array(shell, name):
        if name in ("BASH_ALIASES", "BASH_CMDS") and name not in getattr(shell, "hh_unset", ()):
            try:
                rows = _alias_rows(shell) if name == "BASH_ALIASES" else _cmds_rows(shell)
                return _HH4.h_encode(_fixed(rows))
            except Exception:
                return _HH4.h_encode({})
        return _orig_dyn_array(shell, name)

    _HH4.dynamic_array = dynamic_array
except Exception as e:  # pragma: no cover
    _warn("BASH_ALIASES", e)


# ====================================================================================== 4. list syntax errors
try:
    from cowrie.shell import bashparse as _BP

    def _parse_list(self, line: str, cursor, stop):
        """bashparse.BashParser._parse_list (with the r8 `&` and r9 nested-error patches) + bash's rules that a
        compound list is never empty and that `;` / `&&` / `||` / `&` need a command before them."""
        SE = _BP.SyntaxError_
        statements: list = []
        pending_op = None
        seen = False
        line_start = 0
        last = "start"
        while True:
            while self._is_separator(cursor.peek()):
                separator = cursor.next()
                ttype = self._token_type(separator)
                if ttype == "NEWLINE":
                    line_start = len(statements)
                    if last not in ("&&", "||"):
                        last = "nl"
                if ttype == "AMP":
                    if not seen or pending_op is not None or not statements or last != "cmd":
                        del statements[line_start:]
                        statements.append(SE(token="&", lineno=self._node_line(separator)))
                        return statements
                    try:
                        statements[-1].hh_bg = True
                    except Exception:
                        pass
                    last = ";"
                value = self._separator_op(separator)
                if ttype == "SEP":
                    if value in ("&&", "||") and not seen:
                        statements.append(SE(token=value, lineno=self._node_line(separator)))
                        return statements
                    if last != "cmd":
                        del statements[line_start:]
                        statements.append(SE(token=value, lineno=self._node_line(separator)))
                        return statements
                    last = value if value in ("&&", "||") else ";"
                if value in ("&&", "||"):
                    pending_op = value
                elif pending_op not in ("&&", "||"):
                    pending_op = ";"

            node = cursor.peek()
            if node is None:
                if seen and pending_op in ("&&", "||"):
                    statements.append(SE(token="", lineno=self._end_line(line), incomplete=True))
                break
            keyword = self._keyword(node)
            if keyword in stop:
                if not seen and stop:
                    statements.append(SE(token=keyword, lineno=self._node_line(node)))
                break
            if keyword in _BP._CLOSERS:
                del statements[line_start:]
                statements.append(SE(token=keyword, lineno=self._node_line(node)))
                return statements

            statement = self._parse_statement(line, cursor, pending_op if seen else None)
            statements.append(statement)
            seen = True
            last = "cmd"
            pending_op = None
            err = statement if isinstance(statement, SE) else self._hh9_nested_error(statement)
            if err is not None and not err.incomplete:
                del statements[line_start:]
                statements.append(err)
                statement = err
            if isinstance(statement, SE):
                if statement.incomplete:
                    statement.lineno = self._end_line(line)
                elif not statement.lineno:
                    statement.lineno = (
                        self._node_line(cursor.peek())
                        or self._node_line(cursor.peek(-1))
                        or self._end_line(line)
                    )
                return statements
        return statements

    _orig_nested = _BP.BashParser._hh9_nested_error

    def _hh9_nested_error(self, statement):
        e = _orig_nested(self, statement)
        if e is not None:
            return e
        lists: list = []
        if isinstance(statement, _BP.IfClause):
            for cond, body in statement.branches:
                lists += [cond, body]
            if statement.else_body:
                lists.append(statement.else_body)
        elif isinstance(statement, _BP.WhileClause):
            lists += [statement.condition, statement.body]
        elif isinstance(statement, _BP.ForClause):
            lists.append(statement.body)
        elif isinstance(statement, _BP.BraceGroup):
            lists.append(statement.statements)
        elif isinstance(statement, _BP.FunctionDef):
            lists.append(statement.body)
        elif isinstance(statement, _BP.CaseClause):
            lists += [b for _p, b in (statement.items or [])]
        for lst in lists:
            for s in lst or []:
                if isinstance(s, _BP.SyntaxError_):
                    if s.incomplete:
                        continue
                    return s
                e = self._hh9_nested_error(s)
                if e is not None:
                    return e
        return None

    _orig_parse_command = _BP.BashParser._parse_command
    _COMPOUND = tuple(getattr(_BP, n) for n in ("IfClause", "WhileClause", "ForClause", "BraceGroup",
                                                 "FunctionDef", "CaseClause", "SelectClause")
                      if isinstance(getattr(_BP, n, None), type))

    def _parse_command(self, line: str, cursor, op):
        """A command never starts with a separator: `echo a | ; b` is an error near `;` (stock waited for more)."""
        node = cursor.peek()
        tt = self._token_type(node)
        if tt in ("SEP", "AMP"):
            return _BP.SyntaxError_(token=str(node.value), lineno=self._node_line(node))
        err = _db_parse_error(self, node, line, cursor)
        if err is not None:
            return err
        if self._keyword(node) == "case" and not getattr(self.context, "hh_dash", False):
            # `case x esac`, `case x foo`: bash wants `in` right after the word (stock blamed the word)
            w, after = cursor.peek(1), cursor.peek(2)
            if isinstance(w, _BP.Tree) and w.data == "word" and after is not None \
                    and self._token_type(after) != "NEWLINE" and self._keyword(after) != "in":
                if isinstance(after, _BP.Tree) and after.data == "word":
                    tok = self._word_source(line, after) or "newline"
                elif isinstance(after, _BP.Tree):
                    tok = "(" if after.data in ("subshell", "arith_cmd") else "newline"
                else:
                    tok = str(after.value)
                return _BP.SyntaxError_(token=tok, lineno=self._node_line(after))
        res = _orig_parse_command(self, line, cursor, op)
        if not getattr(self.context, "hh_dash", False) and (
                isinstance(res, _COMPOUND) or (isinstance(node, _BP.Tree) and node.data == "arith_cmd"
                                               and not isinstance(res, _BP.SyntaxError_))):
            nxt = cursor.peek()
            if isinstance(nxt, _BP.Tree) and nxt.data in ("word", "subshell", "arith_cmd", "case_clause"):
                # `fi b`, `} b`, `done b`, `esac b`, `((1)) b`: a word right after a compound command
                tok = self._word_source(line, nxt) if nxt.data == "word" else (
                    "case" if nxt.data == "case_clause" else "(")
                return _BP.SyntaxError_(token=tok or "newline", lineno=self._node_line(nxt))
        return res

    def _db_parse_error(self, node, line="", cursor=None):
        """[[ ]] grammar errors are parse errors in bash: the whole line is dropped (`echo hi; [[ -f ]]` prints no hi)."""
        try:
            if not (isinstance(node, _BP.Tree) and node.data == "word" and len(node.children) == 1
                    and getattr(node.children[0], "type", None) == "DBRACKET"):
                return None
            from cowrie.shell import hh_shell as HH
            text = str(node.children[0])
            toks = HH._db_tokens(text[2:-2])
            fields = []
            for kind, w in toks:
                if kind == "op" or (kind == "w" and not HH._quoted(w) and (
                        w == "!" or w in HH.PAT_OPS or w in ("<", ">") or re.fullmatch(r"-[a-zA-Z]{1,2}", w))):
                    fields.append("\x00O" + w)
                else:
                    fields.append(w)
            if not fields:
                raise _CondDefer()
            _cond_check(fields)
            nxt = cursor.peek(1) if cursor is not None else None
            if isinstance(nxt, _BP.Tree) and nxt.data in ("word", "subshell", "arith_cmd"):
                # `[[ a ]] b`: words after ]] (redirections are fine)
                tok = self._word_source(line, nxt) if nxt.data == "word" else ("(" if nxt.data == "subshell" else "((")
                return _BP.SyntaxError_(token=tok or "newline", lineno=self._node_line(nxt))
            return None
        except _CondErr as e:
            err = _BP.SyntaxError_(token="]]", lineno=self._node_line(node))
            err.r22_msg = str(e)
            err.r22_rc = 2
            return err
        except _CondDefer:
            err = _BP.SyntaxError_(token="]]", lineno=self._node_line(node))
            err.r22_msg = ""
            err.r22_silent = True  # bash 5.2: `[[ ]]`, `[[ ! ]]`, `[[ a || ]]` fail silently, $? unchanged
            return err
        except Exception:
            return None

    _orig_parse_for = _BP.BashParser._parse_for

    def _parse_for(self, line: str, cursor, op):
        """for 1 in a: bash 5.2 parses it and fails when it runs ("`1': not a valid identifier", status 1)."""
        if not getattr(self.context, "hh_dash", False):
            nxt = cursor.peek(1)
            name = self._word_literal(nxt)
            if name is not None and not _IDENT.match(name) and self._keyword(nxt) is None \
                    and not (isinstance(nxt, _BP.Tree) and nxt.data == "arith_cmd"):
                saved = _BP._NAME_RE
                _BP._NAME_RE = re.compile(r"^[^\s]+$")
                try:
                    lineno = self._node_line(cursor.peek())
                    res = _orig_parse_for(self, line, cursor, op)
                    if isinstance(res, _BP.ForClause):
                        res.r22_lineno = lineno
                    return res
                finally:
                    _BP._NAME_RE = saved
        return _orig_parse_for(self, line, cursor, op)

    from cowrie.shell.honeypot import HoneyPotShell as _ShellR

    _orig_run_for = _ShellR._run_for

    def _run_for(self, node) -> None:
        if node.var and not _IDENT.match(node.var):
            if getattr(node, "r22_lineno", 0):
                self.current_line = self.line_base + node.r22_lineno
            self._write_shell_error(f"{self.error_prefix()}`{node.var}': not a valid identifier\n".encode())
            self.last_exit_code = 1
            self._advance()
            return
        return _orig_run_for(self, node)

    _orig_report = _ShellR._report_syntax_error

    def _report_syntax_error(self, statement) -> None:
        msg = getattr(statement, "r22_msg", None)
        if getattr(statement, "r22_silent", False):
            return
        if not msg or getattr(self, "hh_dash", False):
            return _orig_report(self, statement)
        label = f"{self.name}: "
        if self.line_numbers:
            self.current_line = self.line_base + (statement.lineno or 1)
            if self.syntax_label:
                label += f"{self.syntax_label}: "
            label += f"line {self.current_line}: "
        self._write_shell_error(f"{label}{msg}\n".encode())
        self.last_exit_code = getattr(statement, "r22_rc", 1)

    _orig_finish_function = _BP.BashParser._finish_function

    def _finish_function(self, line: str, cursor, name: str, op):
        """f() [[ -n x ]]: a [[ ]] command is a valid function body (bash wraps it in { })."""
        self._skip_separators(cursor)
        n = cursor.peek()
        if isinstance(n, _BP.Tree) and n.data == "word" and len(n.children) == 1 \
                and getattr(n.children[0], "type", None) == "DBRACKET":
            b = self._parse_statement(line, cursor, None)
            if isinstance(b, _BP.SyntaxError_):
                return b
            return _BP.FunctionDef(name=name, body=[b], op=op)
        return _orig_finish_function(self, line, cursor, name, op)

    def _mark_empty_braces(text: str) -> str:
        out, q, i = [], None, 0
        while i < len(text):
            c = text[i]
            if q == "'":
                out.append(c)
                if c == "'":
                    q = None
            elif c == "\\":
                out.append(text[i:i + 2])
                i += 2
                continue
            elif c == "'" and q is None:
                q = "'"
                out.append(c)
            elif c == '"':
                q = None if q == '"' else ('"' if q is None else q)
                out.append(c)
            elif text.startswith("${}", i):
                out.append("${" + _EMPTY_MARK + "}")
                i += 3
                continue
            else:
                out.append(c)
            i += 1
        return "".join(out)

    _DBR = re.compile(r"""\[\[(?=[ \t])(?:[^\]'"\\\n]|\\.|'[^']*'|"(?:[^"\\]|\\.)*"|\](?!\]))*\]\](?![^ \t\r\n;&|)])""")
    _orig_parse = _BP.BashParser.parse

    def _parse(self, text: str, *, first_line: int = 1):
        """`[[ ( ]]`, `[[ a ) ]]`: the paren pre-scan took these as unfinished (PS2 prompt); bash reports them."""
        res = _orig_parse(self, text, first_line=first_line)
        if (len(res) == 1 and isinstance(res[0], _BP.SyntaxError_) and not res[0].incomplete
                and not res[0].token and "${}" in text and not getattr(self.context, "hh_dash", False)):
            # `echo ${}`: the grammar rejects an empty ${}, bash parses it and fails at expansion time with
            # "${}: bad substitution". Re-parse with a marker body that param() turns into that error.
            t2 = _mark_empty_braces(text)
            if t2 != text:
                res2 = _orig_parse(self, t2, first_line=first_line)
                if not (len(res2) == 1 and isinstance(res2[0], _BP.SyntaxError_)):
                    return res2
        try:
            if (len(res) == 1 and isinstance(res[0], _BP.SyntaxError_) and res[0].incomplete
                    and res[0].opener in ("", ")") and "[[" in text
                    and not getattr(self.context, "hh_dash", False)):
                from cowrie.shell import hh_shell as HH
                for m in _DBR.finditer(text):
                    toks = HH._db_tokens(m.group(0)[2:-2])
                    depth = 0
                    for kind, w in toks:
                        if kind == "op" and w == "(":
                            depth += 1
                        elif kind == "op" and w == ")":
                            depth -= 1
                    if depth == 0:
                        continue
                    lineno = first_line + text.count("\n", 0, m.start())
                    fields = ["\x00O" + w if kind == "op" else w for kind, w in toks]
                    try:
                        _cond_check(fields)
                        msg = "syntax error in conditional expression"
                    except _CondErr as e:
                        msg = str(e)
                    except _CondDefer:
                        msg = "syntax error in conditional expression"
                    err = _BP.SyntaxError_(token="]]", lineno=lineno)
                    err.r22_msg = msg
                    err.r22_rc = 2
                    return [err]
        except Exception:
            pass
        return res

    from cowrie.shell import hh_r9 as _R9

    _orig_dangling = _R9.dangling_paren
    _ARR_OPEN = re.compile(r"(?:^|[\s;&|(])[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=\(")

    def dangling_paren(text: str):
        """`x=( ; echo`: an operator inside an unclosed compound assignment is an error near it (stock waited)."""
        t = text.rstrip()
        m = None
        for m in _ARR_OPEN.finditer(t):
            pass
        if m is not None and ")" not in t[m.end():]:
            rest = t[m.end():]
            q = None
            for j, c in enumerate(rest):
                if q:
                    if c == q:
                        q = None
                    continue
                if c in "'\"":
                    q = c
                elif c == "\\":
                    q = None
                elif c in ";&|":
                    op = rest[j:j + 2] if rest[j:j + 2] in (";;", "&&", "||", ";&", "|&") else c
                    if rest[j:j + 3] == ";;&":
                        op = ";;&"
                    return op
        return _orig_dangling(text)

    _orig_eval = _SB.Command_eval.call

    def _eval_call(self) -> None:
        """eval's syntax errors: typed-input wording in an interactive shell, `NAME: eval: line N:` (N = the
        caller's line + the error's line - 1) in a script or bash -c."""
        sh = self.shell
        if getattr(sh, "hh_dash", False):
            return _orig_eval(self)
        text = " ".join(self.args)
        if not text.strip():
            return
        err = sh._find_syntax_error(sh.bashparser.parse(text))
        if err is None:
            return _orig_eval(self)
        if getattr(err, "r22_silent", False):
            return
        if getattr(sh, "line_numbers", False):
            cur = getattr(sh, "current_line", 1) or 1
            pre = f"{sh.name}: eval: line {cur + (err.lineno or 1) - 1}: "
            if err.incomplete and not (err.opener and err.opener not in ("heredoc", "\\")):
                pre = f"{sh.name}: eval: line {cur + text.count(chr(10)) + 1}: "
            src = True
        else:
            pre, src = self.pre(), False
        if getattr(err, "r22_msg", None):
            self.errorWrite(f"{pre}{err.r22_msg}\n")
            self.exit_code = getattr(err, "r22_rc", 1)
            return
        if err.incomplete and err.opener and err.opener not in ("heredoc", "\\"):
            self.errorWrite(f"{pre}unexpected EOF while looking for matching `{err.opener}'\n")
        elif err.incomplete or not err.token:
            self.errorWrite(f"{pre}syntax error: unexpected end of file\n")
        else:
            self.errorWrite(f"{pre}syntax error near unexpected token `{err.token}'\n")
            if src:
                lines = text.split("\n") or [""]
                self.errorWrite(f"{pre}`{lines[min(max((err.lineno or 1) - 1, 0), len(lines) - 1)]}'\n")
        self.exit_code = 2

    if hasattr(_BP, "_CLOSERS") and hasattr(_BP.BashParser, "_hh9_nested_error"):
        _SB.Command_eval.call = _eval_call
        _R9.dangling_paren = dangling_paren
        _BP.BashParser.parse = _parse
        _BP.BashParser._finish_function = _finish_function
        _BP.BashParser._parse_for = _parse_for
        _ShellR._run_for = _run_for
        _ShellR._report_syntax_error = _report_syntax_error
        _BP.BashParser._parse_list = _parse_list
        _BP.BashParser._hh9_nested_error = _hh9_nested_error
        _BP.BashParser._parse_command = _parse_command
except Exception as e:  # pragma: no cover
    _warn("list syntax", e)
