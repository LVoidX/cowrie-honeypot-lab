"""lab realism patch: shell r10 (round 10, 2026-12-10).

Runtime helpers (installed as src/cowrie/shell/hh_r10.py) and, run as a script from /home/cowrie/cowrie, the
idempotent edits that hook them into honeypot.py / command.py / protocol.py / bashparse.py / script.py.

* time slicing: a shell drive yields to the reactor after ~40 ms, so one session's long loop never stalls others
* fast loops: for / while / until / for (( )) whose bodies are only :, true, false, assignments, [ / test, (( )),
  let, break, continue run compiled and are paced to bash's speed (virtual time), off the reactor's back
* CPU accounting for `time` / `times`: session counters fed by the work the emulator actually does
* environment: non-builtin commands see only exported variables + their own prefix assignments (env -i, A=1 cmd)
* hash: only names the shell itself looked up via PATH are recorded
* dash: /bin/sh behaves like dash 0.5.12 (no bash variables/builtins/syntax, dash error wording, dash echo)
* session_state(protocol): fds opened with exec and background jobs, for /proc and ps (see round10-shell.md)
"""
from __future__ import annotations

import posixpath
import random
import re
import time

from cowrie.shell.command import HoneyPotCommand

SLICE = 0.04  # seconds of reactor time one turn of shell work may take before yielding
DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"  # bash + dash built-in default
EXTRA_BUILTINS = frozenset({"[[", "]]", "coproc", "select", "function", "mapfile", "readarray", "compopt"})


# ====================================================================================== CPU accounting
# One attribution stack for the whole reactor thread: drives of a session's root shell ("s"), of other shells
# ("k": bash -c, scripts, subshells, $(..), pipeline stages) and command start() calls ("c"). The thread CPU
# time between two stack events goes to the frame on top. Times are scaled from Python cost to C bash cost.
_stack: list = []
_turn = [0.0]  # perf_counter when the current reactor turn of shell work started

K = {"s": (0.010, 0.0030), "k": (0.012, 0.0040), "c": (0.060, 0.0150)}


def acct(proto) -> dict:
    a = proto.__dict__.get("hh_acct")
    if a is None:
        r = random.Random()
        a = proto.__dict__["hh_acct"] = {
            "s": 0.0, "k": 0.0, "c": 0.0,  # raw Python seconds per bucket
            "bu": r.uniform(0.004, 0.011), "bs": r.uniform(0.002, 0.007),  # login shell: .bashrc etc.
            "cbu": r.uniform(0.000, 0.002), "cbs": r.uniform(0.000, 0.003),  # lesspipe, dircolors
            "vu": 0.0, "vs": 0.0, "kvu": 0.0, "kvs": 0.0,  # virtual cost of fast loops (root / other shells)
            "spu": 0.0, "sps": 0.0,  # fork+exec of external commands
        }
    return a


def _charge(f, now) -> None:
    d = now - f[2]
    f[2] = now
    if d > 0:
        try:
            acct(f[1])[f[0]] += d
        except Exception:
            pass


def push(kind: str, proto) -> None:
    now = time.thread_time()
    if not _stack:
        _turn[0] = time.perf_counter()
    elif len(_stack) > 400:  # never let a lost frame grow this forever
        del _stack[:]
    else:
        _charge(_stack[-1], now)
    _stack.append([kind, proto, now])


def pop() -> None:
    now = time.thread_time()
    if not _stack:
        return
    _charge(_stack.pop(), now)
    if _stack:
        _stack[-1][2] = now


class _Drive:
    __slots__ = ("sh",)

    def __init__(self, sh):
        self.sh = sh

    def __enter__(self):
        sh = self.sh
        try:
            root = sh.protocol.cmdstack[0] is sh
        except Exception:
            root = False
        push("s" if root else "k", sh.protocol)
        return self

    def __exit__(self, *exc):
        pop()
        return False


def drive(sh) -> _Drive:
    return _Drive(sh)


def on_spawn(cmd) -> None:
    """A non-builtin command started: fork + exec + the program's own startup."""
    try:
        a = acct(cmd.protocol)
        a["spu"] += random.uniform(0.00035, 0.0006)
        a["sps"] += random.uniform(0.0005, 0.0009)
        a["bs"] += 0.00008  # fork in the parent
    except Exception:
        pass


def totals(proto) -> tuple:
    """(shell user, shell sys, children user, children sys) in seconds, like times(2)."""
    a = acct(proto)
    if _stack:
        now = time.thread_time()
        for f in _stack:
            if f[1] is proto:
                _charge(f, now)
    su = a["bu"] + a["s"] * K["s"][0] + a["vu"]
    ss = a["bs"] + a["s"] * K["s"][1] + a["vs"]
    cu = a["cbu"] + a["k"] * K["k"][0] + a["c"] * K["c"][0] + a["spu"] + a["kvu"]
    cs = a["cbs"] + a["k"] * K["k"][1] + a["c"] * K["c"][1] + a["sps"] + a["kvs"]
    # 5th value: raw host CPU this session burnt (Python time), used by `time` as a floor
    return su, ss, cu, cs, a["s"] + a["k"] + a["c"]


def time_values(sh, real: float, t0) -> tuple:
    """real/user/sys for the `time` keyword: the session counters' growth while the pipeline ran."""
    t1 = totals(sh.protocol)
    user = max(0.0, (t1[0] - t0[0]) + (t1[2] - t0[2]))
    sys_ = max(0.0, (t1[1] - t0[1]) + (t1[3] - t0[3]))
    if len(t0) > 4:
        # wall time spent computing (expanding $(seq ..), big pipelines) is CPU time in bash too
        busy = max(0.0, t1[4] - t0[4]) * random.uniform(0.86, 0.93)
        if busy > user + sys_:
            ex = busy - user - sys_
            a = acct(sh.protocol)  # book it so `times` agrees with `time`
            a["kvu"] += ex * 0.96
            a["kvs"] += ex * 0.04
            user += ex * 0.96
            sys_ += ex * 0.04
    cap = real * random.uniform(0.93, 0.99)
    if user + sys_ > cap and user + sys_ > 0:
        f = cap / (user + sys_)
        user, sys_ = user * f, sys_ * f
    return real, user, sys_


def times_values(sh) -> tuple:
    """What the `times` builtin prints for shell `sh`: its own and its children's user/sys."""
    t = totals(sh.protocol)
    base = sh.__dict__.get("hh_cpu0")
    if base is None:
        return t[:4]
    # a shell some command started (bash -c, a script): its own counters began at zero
    d = [max(0.0, a - b) for a, b in zip(t, base)]
    own_u = 0.0008 + (d[2] - (d[2] * 0.0)) * 0.02
    return own_u, 0.0006 + d[3] * 0.02, d[2] * 0.9, d[3] * 0.9


def fmt_times(v: float) -> str:
    return f"{int(v // 60)}m{v % 60:.3f}s"


# ====================================================================================== time slicing / Hold
class Hold(HoneyPotCommand):
    """Placeholder on top of the cmdstack while a shell is paused between reactor turns (a yielded drive, or a
    paced fast loop). Typed lines queue on the shell as for any running command; ^C interrupts."""

    def __init__(self, sh, release, on_intr=None):  # noqa: D401 - deliberately not HoneyPotCommand.__init__
        self.protocol = sh.protocol
        self.sh = sh
        self.shell = sh
        self.args = []
        self.exit_code = 0
        self.exited = False
        self.pp = None
        self.input_data = None
        self.environ = sh.environ
        self.exported = sh.exported
        self.cwd = sh.cwd
        self.user = dict(sh.user)
        self.pid = sh.pid
        self.ppid = sh.ppid
        self.comm = sh.comm
        self.start_time = getattr(sh, "start_time", time.time())
        self.fs = sh.protocol.fs
        self._release = release
        self._on_intr = on_intr
        self._dc = None
        self.hh_hold = True

    def schedule(self, delay: float, fn) -> None:
        from twisted.internet import reactor
        self.cancel()

        def run():
            self._dc = None
            if self.exited:
                return
            try:
                fn()
            except Exception:
                import traceback
                traceback.print_exc()
                self.leave()
                try:
                    self.sh.last_exit_code = 1
                    self.sh._advance()
                except Exception:
                    pass
        self._dc = reactor.callLater(max(0.0, delay), run)

    def cancel(self) -> None:
        if self._dc is not None:
            try:
                if self._dc.active():
                    self._dc.cancel()
            except Exception:
                pass
            self._dc = None

    def leave(self) -> None:
        self.exited = True
        self.cancel()
        try:
            self.protocol.cmdstack.remove(self)
        except ValueError:
            pass

    def resume(self) -> None:
        pass

    def call(self) -> None:
        pass

    def start(self) -> None:
        pass

    def eofReceived(self) -> None:
        for x in self.protocol.cmdstack:
            if getattr(x, "reads_stdin", False):
                x.stdin_eof = True

    def connectionLost(self) -> None:
        self.exited = True
        self.cancel()

    def handle_CTRL_C(self) -> None:
        self.leave()
        if self._on_intr is not None:
            try:
                self._on_intr()
            except Exception:
                pass
        interrupt(self.sh)

    def write(self, data: str) -> None:
        pass

    def errorWrite(self, data: str) -> None:
        pass


def interrupt(sh) -> None:
    """^C while sh's statement runs: drop the rest of the input line; a non-interactive shell dies of SIGINT."""
    from cowrie.shell import hh_r9
    try:
        sh.protocol.terminal.write(b"^C\n")
    except Exception:
        pass
    hh_r9.abort_line(sh)
    sh._loop_depth = 0
    sh.last_exit_code = 130
    if sh.interactive or getattr(sh, "reads_stdin", False):
        sh._advance()
    else:
        sh._terminate(130)


def should_yield(sh) -> bool:
    """Called before each statement a drive runs: past the slice, park the shell and let the reactor breathe."""
    if time.perf_counter() - _turn[0] < SLICE:
        return False
    try:
        stack = sh.protocol.cmdstack
        if not stack or stack[-1] is not sh or getattr(sh.protocol, "_process_ended", False):
            return False
    except Exception:
        return False
    hold = Hold(sh, None)
    sh.protocol.cmdstack.append(hold)

    def release():
        hold.leave()
        sh._advance()
    hold.schedule(0.0, release)
    return True


# ====================================================================================== environment / hash
def _is_builtin(cmd: str) -> bool:
    from cowrie.shell.pipe import BASH_BUILTINS
    return cmd in BASH_BUILTINS or cmd in EXTRA_BUILTINS


def exported_env(sh, assignments=None) -> dict:
    env = {}
    exp = sh.exported
    for k, v in sh.environ.items():
        if k in exp and isinstance(v, str) and not v.startswith("\x1e\x1f"):
            env[k] = v
    if assignments:
        for k, v in assignments.items():
            if isinstance(v, str) and not v.startswith("\x1e\x1f"):
                env[k] = v
    return env


def prepare_exec(sh, pp, cmd: str, cmdclass, environ, assignments) -> None:
    """Before a simple command starts: what environment it sees and whether bash hashed its name."""
    try:
        if _is_builtin(cmd):
            return
        if "/" not in cmd and not cmd.startswith(("./", "../")):
            pp.hh_lookup = True
        env = exported_env(sh, assignments)
        pp.hh_env = (env, set(env))
    except Exception:
        pass


# ====================================================================================== launched shells
def init_launched(sh, launcher) -> None:
    """A shell some command started (bash -c, sh script, env -i bash, su ...): dash or bash, default PATH,
    SHLVL, PWD, and its own CPU counters."""
    try:
        argv0 = ""
        pp = getattr(launcher, "pp", None)
        if pp is not None:
            argv0 = getattr(pp, "argv0", "") or ""
        if not argv0:
            argv0 = getattr(launcher, "argv0", "") or ""
        base = posixpath.basename(argv0)
        if base in ("sh", "dash"):
            sh.hh_dash = True
        elif base in ("bash", "rbash", "su", "sudo"):
            sh.hh_dash = False
        if launcher is not None:
            if "PATH" not in sh.environ:
                sh.environ["PATH"] = DEFAULT_PATH  # a shell variable, not exported (bash and dash alike)
            if not getattr(sh, "hh_dash", False) and base in ("bash", "rbash"):
                try:
                    lvl = int(sh.environ.get("SHLVL", "0") or 0) if "SHLVL" in sh.exported else 0
                except ValueError:
                    lvl = 0
                if "PWD" not in sh.environ:  # bash puts PWD first, then SHLVL (env -i bash -c env)
                    sh.environ["PWD"] = sh.cwd
                    sh.exported.add("PWD")
                sh.environ.pop("SHLVL", None)
                sh.environ["SHLVL"] = str(lvl + 1)
                sh.exported.add("SHLVL")
            sh.hh_cpu0 = totals(sh.protocol)
    except Exception:
        pass


def script_shell(shell, text: str, command) -> None:
    """run_script_file: a `#!/bin/sh` script runs under dash, `#!/bin/bash` under bash."""
    try:
        if text.startswith("#!"):
            first = text[2:].split("\n", 1)[0].strip().split()
            if first:
                interp = posixpath.basename(first[0])
                if interp == "env" and len(first) > 1:
                    interp = posixpath.basename(first[1])
                if interp in ("sh", "dash"):
                    shell.hh_dash = True
                elif interp in ("bash", "rbash"):
                    shell.hh_dash = False
    except Exception:
        pass


# ====================================================================================== dash
DASH_HIDDEN = frozenset((
    "BASH BASHOPTS BASHPID BASH_ALIASES BASH_ARGC BASH_ARGV BASH_ARGV0 BASH_CMDS BASH_COMMAND BASH_LINENO "
    "BASH_LOADABLES_PATH BASH_SOURCE BASH_SUBSHELL BASH_VERSINFO BASH_VERSION COMP_WORDBREAKS DIRSTACK "
    "EPOCHREALTIME EPOCHSECONDS EUID FUNCNAME GROUPS HISTCMD HISTFILE HISTFILESIZE HISTSIZE HOSTNAME HOSTTYPE "
    "MACHTYPE OSTYPE PIPESTATUS RANDOM SECONDS SHELLOPTS SRANDOM UID COLUMNS LINES").split())

DASH_MISSING = frozenset((
    "[[ ]] declare typeset source let shopt mapfile readarray pushd popd dirs disown suspend compgen complete "
    "compopt bind caller enable help history logout coproc select builtin").split())

BADSUB = "__HH10_BADSUB"


def dash_var(sh, name):
    """get_variable for a dash shell: bash's own variables do not exist. Returns (handled, value)."""
    if name == BADSUB:
        from cowrie.shell import hh_r9
        sh._hh10_badsub = True
        raise hh_r9._err("Bad substitution")
    if name in DASH_HIDDEN and name not in sh.environ:
        return True, None
    if name == "PS1" and "PS1" not in sh.environ:
        return True, ("# " if (sh.user or {}).get("uid") == 0 else "$ ")
    if name == "PS2" and "PS2" not in sh.environ:
        return True, "> "
    return False, None


_POSIX_SUB = re.compile(r"(?s)^(?:#?(?:[A-Za-z_]\w*|\d|[@*#?$!-])|(?:[A-Za-z_]\w*|\d+|[@*#?$!-])(?::?[-=?+]|%%?|##?).*)$")
_ARR_ASSIGN = re.compile(r"[A-Za-z_]\w*\+?=\(")
_FOR_ARITH = re.compile(r"for\s*\(\(")
_WORD_END = set(" \t\n;&|()<>")


def _skip_dollar_paren(text: str, i: int) -> int:
    """i at '$(' -> index after the matching ')' (quotes inside respected roughly)."""
    depth = 0
    n = len(text)
    j = i + 1
    q = None
    while j < n:
        c = text[j]
        if q:
            if c == "\\" and q == '"':
                j += 2
                continue
            if c == q:
                q = None
        elif c in "'\"":
            q = c
        elif c == "\\":
            j += 2
            continue
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    return n


def _brace_sub(text: str, i: int):
    """i at '${' -> (end index, replacement or None if POSIX)."""
    j = text.find("}", i + 2)
    if j < 0:
        return len(text), None
    inner = text[i + 2:j]
    if "$" in inner or "`" in inner:  # ${x:-$y} etc: leave nested forms alone
        if _POSIX_SUB.match(inner.split("$", 1)[0] + "x") or re.match(r"^[A-Za-z_]\w*:?[-=?+]", inner):
            return j + 1, None
    if _POSIX_SUB.match(inner):
        return j + 1, None
    return j + 1, "${" + BADSUB + "}"


def dash_prescan(text: str):
    """Rewrite bash-only syntax for a dash shell: [[ / $'..' become plain words, bad ${..} forms a runtime
    "Bad substitution"; a construct dash rejects outright gives (line index, message)."""
    out = []
    i = 0
    n = len(text)
    line = 0
    word_start = True
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            out.append(c)
            i += 1
            word_start = True
            continue
        if c == "'":
            j = text.find("'", i + 1)
            j = n if j < 0 else j + 1
            seg = text[i:j]
            line += seg.count("\n")
            out.append(seg)
            i = j
            word_start = False
            continue
        if c == "\\":
            seg = text[i:i + 2]
            line += seg.count("\n")
            out.append(seg)
            i += 2
            word_start = False
            continue
        if c == "#" and word_start:
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(text[i:j])
            i = j
            continue
        if c == '"':
            out.append(c)
            i += 1
            while i < n and text[i] != '"':
                d = text[i]
                if d == "\\":
                    out.append(text[i:i + 2])
                    i += 2
                    continue
                if d == "\n":
                    line += 1
                if text.startswith("${", i):
                    j, rep = _brace_sub(text, i)
                    out.append(rep if rep is not None else text[i:j])
                    line += text[i:j].count("\n") if rep is None else 0
                    i = j
                    continue
                if text.startswith("$(", i):
                    j = _skip_dollar_paren(text, i)
                    out.append(text[i:j])
                    line += text[i:j].count("\n")
                    i = j
                    continue
                out.append(d)
                i += 1
            if i < n:
                out.append('"')
                i += 1
            word_start = False
            continue
        if word_start:
            if text.startswith("[[", i) and (i + 2 >= n or text[i + 2] in " \t\n"):
                out.append("\\[[")
                i += 2
                word_start = False
                continue
            m = _ARR_ASSIGN.match(text, i)
            if m:
                return "".join(out), (line, '"(" unexpected')
            m = _FOR_ARITH.match(text, i)
            if m:
                return "".join(out), (line, "Bad for loop variable")
            if text.startswith("((", i):
                pass  # (( expr )): dash nests two subshells; hh_r9.on_statement reports "expr: not found"
        if text.startswith("$'", i):
            out.append("\\$")
            i += 1
            word_start = False
            continue
        if text.startswith("${", i):
            j, rep = _brace_sub(text, i)
            out.append(rep if rep is not None else text[i:j])
            i = j
            word_start = False
            continue
        if text.startswith("$((", i) or text.startswith("$(", i):
            j = _skip_dollar_paren(text, i)
            out.append(text[i:j])
            line += text[i:j].count("\n")
            i = j
            word_start = False
            continue
        if text.startswith("<<<", i):
            return "".join(out), (line, "redirection unexpected")
        if c in "<>" and i + 1 < n and text[i + 1] == "(":
            return "".join(out), (line, '"(" unexpected')
        if text.startswith("<<", i):  # here-document: copy the rest verbatim (bodies are data)
            out.append(text[i:])
            break
        out.append(c)
        i += 1
        word_start = c in _WORD_END
    return "".join(out), None


def dash_parse(bp, text: str, first_line: int):
    from cowrie.shell.bashparse import SyntaxError_
    bp._hh10_in = True
    try:
        new, err = dash_prescan(text)
        try:
            bp.context._hh10_text = text
        except Exception:
            pass
        if err is None:
            return bp.parse(new, first_line=first_line)
        idx, msg = err
        lines = new.split("\n")
        head = "\n".join(lines[:idx])
        stmts = []
        if head.strip():
            stmts = bp.parse(head + "\n", first_line=first_line)
            if stmts and isinstance(stmts[-1], SyntaxError_):
                stmts = []
        e = SyntaxError_(token="", lineno=first_line + idx)
        e.hh_dash_msg = msg
        return [*stmts, e]
    finally:
        bp._hh10_in = False


_OPENERS = {"if": "fi", "case": "esac", "do": "done", "{": "}", "(": ")"}
_CLOSERS = {"fi", "esac", "done", "}", ")"}


def _expecting(text: str) -> str:
    stack = []
    for w in re.findall(r"'[^']*'|\"(?:\\.|[^\"])*\"|[^\s;&|]+|[;&|]", text or ""):
        if w in _OPENERS:
            stack.append(_OPENERS[w])
        elif w in _CLOSERS and stack:
            if stack[-1] == w:
                stack.pop()
    return f' (expecting "{stack[-1]}")' if stack else ""


def dash_syntax_error(sh, st) -> bool:
    """Report a syntax error the way dash does; True when handled."""
    try:
        sh.current_line = sh.line_base + (st.lineno or 1)
        msg = getattr(st, "hh_dash_msg", None)
        if msg is None:
            op = getattr(st, "opener", None)
            if st.token:
                msg = "newline unexpected" if st.token == "newline" else f'"{st.token}" unexpected'
            elif op in ('"', "'"):
                msg = "Unterminated quoted string"
            elif op == "`":
                msg = "EOF in backquote substitution"
            elif op == "}":
                msg = "Missing '}'"
            elif op in (")", "("):
                msg = 'end of file unexpected (expecting ")")'
            else:
                msg = "end of file unexpected" + _expecting(getattr(sh, "_hh10_text", ""))
        sh._write_shell_error(f"{sh.name}: {sh.current_line}: Syntax error: {msg}\n".encode())
        sh.last_exit_code = 2
        return True
    except Exception:
        return False


class DashEcho(HoneyPotCommand):
    """dash's echo: only -n (first argument), always interprets \\c \\n \\t \\0nnn ... (-e is printed)."""

    def call(self) -> None:
        args = list(self.args)
        nl = True
        if args and args[0] == "-n":
            nl = False
            args.pop(0)
        s = " ".join(args)
        out = []
        i = 0
        n = len(s)
        esc = {"a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\"}
        while i < n:
            c = s[i]
            if c == "\\" and i + 1 < n:
                d = s[i + 1]
                if d in esc:
                    out.append(esc[d])
                    i += 2
                    continue
                if d == "c":
                    self.write("".join(out))
                    return
                if d == "0":
                    j = i + 2
                    v = 0
                    while j < n and j < i + 5 and s[j] in "01234567":
                        v = v * 8 + int(s[j])
                        j += 1
                    out.append(chr(v & 0xFF))
                    i = j
                    continue
            out.append(c)
            i += 1
        self.write("".join(out) + ("\n" if nl else ""))


_DASH_WRAP: dict = {}
_DASH_SET_O = set("errexit noglob ignoreeof interactive monitor noexec stdin xtrace verbose vi emacs noclobber "
                  "allexport notify nounset privileged nolog debug".split())


def _dash_wrap(name: str, orig):
    key = (name, orig)
    cls = _DASH_WRAP.get(key)
    if cls is not None:
        return cls

    def start(self):
        a = list(self.args)
        pre = self.shell.error_prefix()
        if name in ("[", "test"):
            b = a[:-1] if (name == "[" and a and a[-1] == "]") else a
            if "==" in b and len(b) >= 3 and b.index("==") >= 1:
                self.errorWrite(f"{pre}{name}: {b[b.index('==') - 1]}: unexpected operator\n")
                self.exit(2)
                return
        elif name == "read":
            for x in a:
                if not x.startswith("-") or x == "-":
                    break
                for ch in x[1:]:
                    if ch not in "pr":
                        self.errorWrite(f"{pre}read: Illegal option -{ch}\n")
                        self.exit(2)
                        return
                if "p" in x:
                    break
        elif name == "set":
            for i, x in enumerate(a):
                if x in ("-o", "+o") and i + 1 < len(a) and a[i + 1] not in _DASH_SET_O:
                    self.errorWrite(f"{pre}set: Illegal option {x} {a[i + 1]}\n")
                    self.exit(2)
                    return
                if x.startswith(("-", "+")) and len(x) > 1 and x not in ("--", "-o", "+o"):
                    for ch in x[1:]:
                        if ch not in "abCefhImnpsuvxEo":
                            self.errorWrite(f"{pre}set: Illegal option {x[0]}{ch}\n")
                            self.exit(2)
                            return
        return orig.start(self)

    cls = type(f"Dash_{orig.__name__}", (orig,), {"start": start})
    _DASH_WRAP[key] = cls
    return cls


def dash_command(sh, cmd: str, cmdclass):
    """Command lookup in a dash shell: bash-only builtins are not found; echo/test/read/set behave like dash's."""
    if cmd in DASH_MISSING:
        return None
    if cmd == "time":
        try:
            if not sh.protocol.fs.exists("/usr/bin/time"):
                return None
        except Exception:
            return None
    if cmdclass is None:
        return None
    if cmd == "echo":
        return DashEcho
    if cmd in ("[", "test", "read", "set"):
        try:
            return _dash_wrap(cmd, cmdclass)
        except Exception:
            return cmdclass
    return cmdclass


# ====================================================================================== session registry
def _fd_entry(fd: int, ent) -> dict | None:
    try:
        kind, info = ent
    except Exception:
        return None
    if kind == "file":
        info = info or {}
        return {"fd": fd, "path": info.get("virtual"), "mode": "a" if info.get("append") else "w"}
    if kind == "devnull":
        return {"fd": fd, "path": "/dev/null", "mode": "w"}
    if kind == "file_input":
        p = info.get("virtual") if isinstance(info, dict) else info
        return {"fd": fd, "path": p, "mode": "r"}
    if kind == "terminal":
        return {"fd": fd, "path": None, "tty": True, "mode": "w"}
    if kind == "capture":
        return {"fd": fd, "path": None, "pipe": True, "mode": "w"}
    return {"fd": fd, "path": None, "mode": "?"}


def session_state(protocol) -> dict:
    """Per-session shell state for /proc and ps (filesystem/proc agent): see round10-shell.md.

    {"shell_pid": int|None,
     "fds":  [{"fd": 3, "path": "/tmp/x", "mode": "w"|"a"|"r", ["tty": True] ["pipe": True]}],   # fds >= 3
     "jobs": [{"n", "pid", "ppid", "cmd", "argv", "start", "end", "state": "running"|"done", "status", "done"}]}
    """
    out = {"shell_pid": None, "fds": [], "jobs": []}
    try:
        stack = list(protocol.cmdstack)
    except Exception:
        return out
    shells = [x for x in stack if hasattr(x, "queue_line")]
    if not shells:
        return out
    root = shells[0]
    out["shell_pid"] = getattr(root, "pid", None)
    try:
        for fd, ent in sorted((getattr(root, "fds", None) or {}).items()):
            if fd >= 3:
                e = _fd_entry(fd, ent)
                if e:
                    out["fds"].append(e)
    except Exception:
        pass
    now = time.time()
    seen = set()
    for sh in shells:
        for j in (sh.__dict__.get("hh_jobs") or []):
            if id(j) in seen:
                continue
            seen.add(id(j))
            done = j.get("end") is not None and j["end"] <= now
            out["jobs"].append({
                "n": j.get("n"), "pid": j.get("pid"), "ppid": getattr(sh, "pid", None), "cmd": j.get("cmd", ""),
                "argv": (j.get("cmd") or "").split(), "start": j.get("start"), "end": j.get("end"),
                "state": "done" if done else "running", "status": j.get("status") if done else None, "done": done,
            })
    return out


def session_fds(protocol) -> list:
    return session_state(protocol)["fds"]


def session_jobs(protocol) -> list:
    return session_state(protocol)["jobs"]


# ====================================================================================== fast loops
class _Bail(Exception):
    """This statement cannot run compiled with these values: finish the loop on the normal path from here."""


class _Fallback(Exception):
    """A compiled arithmetic needs the full evaluator (non-integer value, division by zero ...)."""


class _Brk(Exception):
    pass


class _Cnt(Exception):
    pass


_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_LIT = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./:,+%@=-]!")
_GLOBWS = frozenset(" \t\n*?[")
_ASSIGN_RX = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=")
_W = 1 << 64


def _wrap(v: int) -> int:
    v &= _W - 1
    return v - _W if v >= (1 << 63) else v


# ---------------------------------------------------------------- arithmetic compiler
_ATOK = re.compile(r"\s*(?:(\d+)|\$?([A-Za-z_][A-Za-z0-9_]*)|\$\{([A-Za-z_][A-Za-z0-9_]*)\}|"
                   r"(\+\+|--|\*\*|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%<>()!~&|^]))")
_BIN = {
    "||": 1, "&&": 2, "|": 3, "^": 4, "&": 5, "==": 6, "!=": 6, "<": 7, ">": 7, "<=": 7, ">=": 7,
    "<<": 8, ">>": 8, "+": 9, "-": 9, "*": 10, "/": 10, "%": 10, "**": 11,
}


def _tokenize_arith(s: str):
    toks = []
    i = 0
    s = s.rstrip()
    while i < len(s):
        m = _ATOK.match(s, i)
        if not m or m.end() == i:
            return None
        if m.group(1) is not None:
            t = m.group(1)
            if len(t) > 1 and t[0] == "0":
                return None  # octal / 0x: full evaluator
            toks.append(("n", int(t)))
        elif m.group(2) is not None or m.group(3) is not None:
            toks.append(("v", m.group(2) or m.group(3)))
        else:
            toks.append(("o", m.group(4)))
        i = m.end()
    return toks


def _tdiv(a, b):
    if b == 0:
        raise _Fallback()
    q = abs(a) // abs(b)
    return q if (a >= 0) == (b >= 0) else -q


def _tmod(a, b):
    if b == 0:
        raise _Fallback()
    return a - _tdiv(a, b) * b


_OPS = {
    "+": lambda a, b: a + b, "-": lambda a, b: a - b, "*": lambda a, b: a * b, "/": _tdiv, "%": _tmod,
    "<": lambda a, b: int(a < b), ">": lambda a, b: int(a > b), "<=": lambda a, b: int(a <= b),
    ">=": lambda a, b: int(a >= b), "==": lambda a, b: int(a == b), "!=": lambda a, b: int(a != b),
    "&": lambda a, b: a & b, "|": lambda a, b: a | b, "^": lambda a, b: a ^ b,
    "<<": lambda a, b: _wrap(a << (b & 63)), ">>": lambda a, b: a >> (b & 63),
}


class _AP:
    """Pratt parser for side-effect-free integer expressions -> closure(getint)."""

    def __init__(self, toks):
        self.t = toks
        self.i = 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self):
        tk = self.t[self.i]
        self.i += 1
        return tk

    def expr(self, minp=1):
        left = self.unary()
        while True:
            tk = self.peek()
            if tk is None or tk[0] != "o" or tk[1] not in _BIN:
                return left
            op = tk[1]
            p = _BIN[op]
            if p < minp:
                return left
            self.take()
            right = self.expr(p if op == "**" else p + 1)
            left = self._bin(op, left, right)

    @staticmethod
    def _bin(op, l, r):
        if op == "&&":
            return lambda g: int(bool(l(g)) and bool(r(g)))
        if op == "||":
            return lambda g: int(bool(l(g)) or bool(r(g)))
        if op == "**":
            def pw(g):
                b = r(g)
                if b < 0:
                    raise _Fallback()
                return _wrap(pow(l(g), b, _W))
            return pw
        f = _OPS[op]
        return lambda g: f(l(g), r(g))

    def unary(self):
        tk = self.peek()
        if tk is None:
            raise ValueError
        if tk[0] == "o" and tk[1] in ("-", "+", "!", "~"):
            self.take()
            inner = self.unary()
            op = tk[1]
            if op == "-":
                return lambda g: -inner(g)
            if op == "+":
                return inner
            if op == "!":
                return lambda g: int(not inner(g))
            return lambda g: ~inner(g)
        if tk[0] == "o" and tk[1] == "(":
            self.take()
            e = self.expr()
            if self.peek() != ("o", ")"):
                raise ValueError
            self.take()
            return e
        if tk[0] == "n":
            self.take()
            v = tk[1]
            return lambda g: v
        if tk[0] == "v":
            self.take()
            name = tk[1]
            return lambda g: g(name)
        raise ValueError


def _compile_pure(s: str):
    toks = _tokenize_arith(s)
    if not toks:
        return None
    p = _AP(toks)
    try:
        f = p.expr()
    except (ValueError, IndexError, KeyError):
        return None
    if p.i != len(toks):
        return None
    return f


_AASSIGN = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(\+\+|--|([-+*/%]?)=(?!=))\s*(.*)$", re.S)
_APRE = re.compile(r"^\s*(\+\+|--)\s*([A-Za-z_][A-Za-z0-9_]*)\s*$")


def compile_arith(sh, expr: str, names_ok):
    """((expr)) / $((expr)) -> fn() -> int, or None when it is not simple enough. Runtime surprises go to the
    full evaluator (same result, slower)."""
    from cowrie.shell import hh_r9
    getv = sh.get_variable

    def getint(name):
        v = getv(name)
        if not v:
            return 0
        try:
            if "_" in v:
                raise ValueError
            r = int(v)
        except ValueError:
            raise _Fallback()
        t = v.strip().lstrip("+-")
        if len(t) > 1 and t[0] == "0":
            raise _Fallback()
        return r

    def full():
        try:
            return hh_r9._arith_now(sh, expr)
        except Exception:
            raise _Bail()

    env = sh.environ
    m = _APRE.match(expr)
    if m:
        name = m.group(2)
        if not names_ok(name):
            return None
        d = 1 if m.group(1) == "++" else -1

        def pre():
            try:
                v = _wrap(getint(name) + d)
            except _Fallback:
                return full()
            env[name] = str(v)
            return v
        return pre
    m = _AASSIGN.match(expr)
    if m:
        name, op, aop, rest = m.group(1), m.group(2), m.group(3), m.group(4)
        if not names_ok(name):
            return None
        if op in ("++", "--"):
            if rest.strip():
                return None
            d = 1 if op == "++" else -1

            def post():
                try:
                    v = getint(name)
                except _Fallback:
                    return full()
                env[name] = str(_wrap(v + d))
                return v
            return post
        rf = _compile_pure(rest)
        if rf is None:
            return None
        bop = _OPS.get(aop) if aop else None

        def asg():
            try:
                r = rf(getint)
                v = _wrap(bop(getint(name), r) if bop else r)
            except _Fallback:
                return full()
            env[name] = str(v)
            return v
        return asg
    pf = _compile_pure(expr)
    if pf is None:
        return None

    def pure():
        try:
            return _wrap(pf(getint))
        except _Fallback:
            return full()
    return pure


# ---------------------------------------------------------------- words
def _parse_dollar(raw: str, i: int):
    """raw[i] == '$' -> (end, part) | None."""
    if raw.startswith("$((", i):
        depth = 0
        j = i + 3
        n = len(raw)
        while j < n:
            c = raw[j]
            if c == "(":
                depth += 1
            elif c == ")":
                if depth == 0:
                    if j + 1 < n and raw[j + 1] == ")":
                        expr = raw[i + 3:j]
                        if "$(" in expr or "`" in expr or "'" in expr or '"' in expr:
                            return None
                        return j + 2, ("arith", expr)
                    return None
                depth -= 1
            j += 1
        return None
    if raw.startswith("${", i):
        j = raw.find("}", i)
        if j < 0:
            return None
        name = raw[i + 2:j]
        if not _NAME.fullmatch(name):
            return None
        return j + 1, ("var", name)
    m = _NAME.match(raw, i + 1)
    if not m:
        return None
    return m.end(), ("var", m.group(0))


def _parse_word(raw: str):
    """-> list of (kind, value, quoted) with kind lit/var/arith, or None if not a simple word."""
    parts = []
    i = 0
    n = len(raw)
    while i < n:
        c = raw[i]
        if c == "'":
            j = raw.find("'", i + 1)
            if j < 0:
                return None
            parts.append(("lit", raw[i + 1:j], True))
            i = j + 1
        elif c == '"':
            i += 1
            parts.append(("lit", "", True))
            while True:
                if i >= n:
                    return None
                d = raw[i]
                if d == '"':
                    i += 1
                    break
                if d == "\\":
                    if i + 1 < n and raw[i + 1] in '$"\\`':
                        parts.append(("lit", raw[i + 1], True))
                        i += 2
                        continue
                    parts.append(("lit", "\\", True))
                    i += 1
                    continue
                if d == "$":
                    r = _parse_dollar(raw, i)
                    if r is None:
                        return None
                    i, part = r
                    parts.append((part[0], part[1], True))
                    continue
                if d == "`":
                    return None
                parts.append(("lit", d, True))
                i += 1
        elif c == "\\":
            if i + 1 >= n or raw[i + 1] == "\n":
                return None
            parts.append(("lit", raw[i + 1], True))
            i += 2
        elif c == "$":
            r = _parse_dollar(raw, i)
            if r is None:
                return None
            i, part = r
            parts.append((part[0], part[1], False))
        elif c in _LIT:
            j = i
            while j < n and raw[j] in _LIT:
                j += 1
            parts.append(("lit", raw[i:j], False))
            i = j
        else:
            return None
    return parts


def _compile_word(sh, raw: str, assign: bool, names_ok):
    """-> fn() returning a str (assign) or a list of fields (argument), or None."""
    parts = _parse_word(raw)
    if parts is None:
        return None
    getv = sh.get_variable
    fns = []
    unq_var = False
    only_unquoted_exp = True
    for kind, val, quoted in parts:
        if kind == "lit":
            fns.append((False, (lambda v=val: v)))
            if val or quoted:
                only_unquoted_exp = False
        elif kind == "var":
            name = val
            fns.append((not quoted, (lambda name=name: getv(name) or "")))
            if not quoted:
                unq_var = True
            else:
                only_unquoted_exp = False
        else:
            af = compile_arith(sh, val, names_ok)
            if af is None:
                return None
            fns.append((False, (lambda af=af: str(af()))))
            only_unquoted_exp = only_unquoted_exp and not quoted
    if assign:
        if len(fns) == 1:
            f0 = fns[0][1]
            return f0
        return lambda: "".join(f() for _, f in fns)
    if not unq_var:
        if len(fns) == 1:
            f0 = fns[0][1]
            return lambda: [f0()]
        return lambda: ["".join(f() for _, f in fns)]

    def fields():
        pieces = []
        for unq, f in fns:
            v = f()
            if unq and v:
                for ch in v:
                    if ch in _GLOBWS:
                        if ch in "*?[":
                            raise _Bail()
                pieces.append((v, True))
            else:
                pieces.append((v, False))
        if all(not u for _, u in pieces) or not any(any(ch in " \t\n" for ch in v) for v, u in pieces if u):
            s = "".join(v for v, _ in pieces)
            if not s and only_unquoted_exp:
                return []
            return [s]
        out = []
        cur = ""
        started = False
        for v, u in pieces:
            if not u:
                cur += v
                started = True
                continue
            for part in re.split(r"([ \t\n]+)", v):
                if not part:
                    continue
                if part[0] in " \t\n":
                    if started:
                        out.append(cur)
                        cur = ""
                        started = False
                else:
                    cur += part
                    started = True
        if started:
            out.append(cur)
        return out
    if len(fns) == 1 and fns[0][0]:
        f1 = fns[0][1]
        srch = _WSGLOB_RE.search
        emp = [] if only_unquoted_exp else None

        def fields1():  # common case: one unquoted $var without blanks or glob characters
            v = f1()
            if not v:
                return [] if emp is not None else [""]
            if srch(v) is None:
                return [v]
            return fields()
        return fields1
    return fields


# ---------------------------------------------------------------- [ / test
_WSGLOB_RE = re.compile(r"[ \t\n*?\[]")
_INT_RE = re.compile(r"[+-]?\d+")


def _int_arg(s: str):
    if s.isdigit() and s.isascii():
        return int(s)
    t = s.strip()
    if _INT_RE.fullmatch(t) and t.isascii():
        return int(t)
    raise _Bail()


_CMP = {"-eq": lambda x, y: x == y, "-ne": lambda x, y: x != y, "-lt": lambda x, y: x < y,
        "-le": lambda x, y: x <= y, "-gt": lambda x, y: x > y, "-ge": lambda x, y: x >= y}


def _test(args, dash: bool) -> int:
    n = len(args)
    if n == 0:
        return 1
    if n == 1:
        return 0 if args[0] else 1
    if n == 2:
        op, a = args
        if op == "!":
            return 1 if a else 0
        if op == "-n":
            return 0 if a else 1
        if op == "-z":
            return 0 if not a else 1
        raise _Bail()
    if n == 3:
        a, op, b = args
        if op == "=" or (op == "==" and not dash):
            return 0 if a == b else 1
        if op == "!=":
            return 0 if a != b else 1
        c = _CMP.get(op)
        if c is not None:
            return 0 if c(_int_arg(a), _int_arg(b)) else 1
        if a == "!":
            raise _Bail()
        raise _Bail()
    raise _Bail()


# ---------------------------------------------------------------- statements
COST = {":": 0.9e-6, "true": 0.9e-6, "false": 0.9e-6, "assign": 1.0e-6, "arith": 1.5e-6, "test": 2.4e-6,
        "dparen": 1.8e-6, "let": 2.0e-6, "brk": 0.6e-6}


def _names_ok_factory(sh):
    from cowrie.shell import hh_shell as HH
    own = HH.BASH_OWN_VARS

    def ok(name):
        if name in own or name in ("IFS", "PATH", "HOME", "OPTIND"):
            return False
        try:
            if HH._var_attrs(sh, name):
                return False
            if ((sh.__dict__.get("hh_bits") or {}).get("attrs") or {}).get(name):
                return False
        except Exception:
            return False
        v = sh.environ.get(name)
        if v is not None and v.startswith("\x1e\x1f"):
            return False
        return True
    return ok


def _compile_stmt(sh, st, names_ok):
    """-> (op, fn, cost, const) ; fn() -> status ; const=True when fn has no side effects and fixed status."""
    from cowrie.shell import hh_r9
    from cowrie.shell.bashparse import Command
    if getattr(st, "hh_bg", False) or getattr(st, "redirections", None) is not None:
        return None
    op = getattr(st, "op", None)
    if op not in (None, ";", "&&", "||", "\n"):
        return None
    if isinstance(st, hh_r9.ArithCmd):
        if getattr(sh, "hh_dash", False):
            return None
        af = compile_arith(sh, st.expr, names_ok)
        if af is None:
            return None
        return op, (lambda: 0 if af() else 1), COST["dparen"], False
    if type(st) is not Command:
        return None
    words = []
    for it in st.items:
        if isinstance(it, str) or not hasattr(it, "children"):
            return None
        raw = sh.bashparser._word_source(st.line, it)
        if not raw:
            return None
        words.append(raw)
    if not words:
        return None
    assigns = []
    k = 0
    while k < len(words):
        m = _ASSIGN_RX.match(words[k])
        if not m:
            break
        name = m.group(1)
        if not names_ok(name):
            return None
        vf = _compile_word(sh, words[k][m.end():], True, names_ok)
        if vf is None:
            return None
        assigns.append((name, vf))
        k += 1
    rest = words[k:]
    env = sh.environ
    if not rest:
        if not assigns:
            return None
        n_ar = sum(w.count("$((") for w in words)
        cost = COST["assign"] * len(assigns) + COST["arith"] * n_ar
        if len(assigns) == 1:
            name, vf = assigns[0]

            def one():
                env[name] = vf()
                return 0
            return op, one, cost, False

        def many():
            vals = [(nm, f()) for nm, f in assigns]
            for nm, v in vals:
                env[nm] = v
            return 0
        return op, many, cost, False
    if assigns:
        return None  # prefix assignments on a command: temporary environment, leave it to the shell
    name = rest[0]
    if name in sh.functions or name in getattr(sh.protocol, "hh_aliases", {}):
        return None
    try:
        from cowrie.shell import hh_shell as HH
        if name in (HH.owner(sh).__dict__.get("hh_bits") or {}).get("aliases", {}):
            return None
    except Exception:
        pass
    argfs = []
    for w in rest[1:]:
        f = _compile_word(sh, w, False, names_ok)
        if f is None:
            return None
        argfs.append(f)
    dash = bool(getattr(sh, "hh_dash", False))

    def expand():
        out = []
        for f in argfs:
            out.extend(f())
        return out
    if name in (":", "true", "false"):
        st_ = 1 if name == "false" else 0
        if not argfs:
            return op, (lambda: st_), COST[name], True

        def noop():
            expand()
            return st_
        return op, noop, COST[name], False
    if name in ("[", "test"):
        br = name == "["

        def tst():
            a = expand()
            if br:
                if not a or a[-1] != "]":
                    raise _Bail()
                a = a[:-1]
            return _test(a, dash)
        return op, tst, COST["test"], False
    if name == "let" and not dash:
        afs = []
        for w in rest[1:]:
            p = _parse_word(w)
            if p is None or any(kd != "lit" for kd, _, _ in p):
                return None
            af = compile_arith(sh, "".join(v for _, v, _ in p), names_ok)
            if af is None:
                return None
            afs.append(af)
        if not afs:
            return None

        def let():
            v = 0
            for af in afs:
                v = af()
            return 0 if v else 1
        return op, let, COST["let"], False
    if name in ("break", "continue") and (not rest[1:] or rest[1:] == ["1"]):
        exc = _Brk if name == "break" else _Cnt

        def bc():
            raise exc()
        return op, bc, COST["brk"], False
    return None


def _compile_list(sh, stmts, names_ok):
    out = []
    for st in stmts:
        c = _compile_stmt(sh, st, names_ok)
        if c is None:
            return None
        out.append(c)
    return out if out else None


def _eligible(sh) -> bool:
    try:
        from cowrie.shell import hh_shell as HH
        o = HH.setopts(sh)
        if o.get("xtrace") or o.get("errexit") or o.get("nounset") or o.get("verbose"):
            return False
        if sh.environ.get("IFS", " \t\n") != " \t\n":
            return False
        if sh.__dict__.get("hh_traps") or HH.owner(sh).__dict__.get("hh_traps"):
            if any(k in ("DEBUG", "ERR", "RETURN") for k in (HH.owner(sh).__dict__.get("hh_traps") or {})):
                return False
    except Exception:
        return False
    return True


def _run_list(sh, clist, start=0):
    """Run compiled statements from index start; -> status. _Bail carries the index in .args[0]."""
    st = sh.last_exit_code
    vt = 0.0
    for idx in range(start, len(clist)):
        op, fn, cost, _ = clist[idx]
        if (op == "&&" and st != 0) or (op == "||" and st == 0):
            continue
        try:
            st = fn()
        except _Bail:
            sh.last_exit_code = st
            raise _Bail(idx, vt)
        except (_Brk, _Cnt) as e:
            sh.last_exit_code = st
            e.vt = vt + cost
            raise
        sh.last_exit_code = st
        vt += cost
    return st, vt


class FastLoop:
    """Runs a compiled loop paced to bash's speed: bursts of Python work between reactor turns, wall-clock end
    at start + virtual duration."""

    BURST = 0.015

    def __init__(self, sh, kind, step, slow, iter_cost, const_body=False):
        self.sh = sh
        self.kind = kind
        self.step = step  # step() -> False when the loop is over; raises _Bail -> slow(index-info)
        self.slow = slow  # slow(bail) continues on the normal shell path
        self.iter_cost = iter_cost
        self.t0 = time.monotonic()
        self.vt = 0.0
        self.jit = random.uniform(0.95, 1.08)
        self.hold = None
        self.done = False
        self.status = 0
        try:
            self.root = sh.protocol.cmdstack[0] is sh
        except Exception:
            self.root = True

    def _account(self, dv):
        acc = getattr(self, "acc", 0.0)
        dv = min(dv, max(0.0, time.monotonic() - self.t0 + 0.02 - acc))  # never more CPU than wall time
        self.acc = acc + dv
        try:
            a = acct(self.sh.protocol)
            if self.root:
                a["vu"] += dv * 0.97
                a["vs"] += dv * 0.03
            else:
                a["kvu"] += dv * 0.97
                a["kvs"] += dv * 0.03
        except Exception:
            pass

    def _burst(self, budget):
        """-> 'done' | 'more' | 'bail'"""
        end = time.perf_counter() + budget
        before = self.vt
        lag_limit = time.monotonic() - self.t0 + 0.05
        try:
            while True:
                for _ in range(64):
                    if not self.step(self):
                        self._account(self.vt - before)
                        return "done"
                if time.perf_counter() > end or self.vt * self.jit > lag_limit + budget:
                    break
        except _Bail as b:
            self._account(self.vt - before)
            self.bail = b
            return "bail"
        self._account(self.vt - before)
        return "more"

    def start(self):
        with self.sh.protocol.user.server.cpu.charged():
            r = self._burst(0.004)
        if r == "bail":
            self._to_slow()
            return
        wait = self.t0 + self.vt * self.jit - time.monotonic()
        if r == "done" and wait <= 0.002:
            self._finish()
            return
        self.hold = Hold(self.sh, None, on_intr=self._intr)
        self.sh.protocol.cmdstack.append(self.hold)
        if r == "done":
            self.done = True
            self.hold.schedule(wait, self._finish)
        else:
            self.hold.schedule(max(0.0, min(wait, 0.05)), self._tick)

    def _intr(self):
        self.done = True
        self._topup()

    def _tick(self):
        if self.hold is None or self.hold.exited:
            return
        cpu = self.sh.protocol.user.server.cpu
        if cpu.spent():
            self.hold.leave()
            self.sh.protocol.end_process(137)
            return
        push("s" if self.root else "k", self.sh.protocol)
        try:
            with cpu.charged():
                r = self._burst(self.BURST)
        finally:
            pop()
        if r == "bail":
            self.hold.leave()
            self._to_slow()
            return
        wait = self.t0 + self.vt * self.jit - time.monotonic()
        if r == "done":
            self.done = True
            if wait > 0.002:
                self.hold.schedule(wait, self._finish)
            else:
                self._finish()
            return
        # long loops: never more than ~60 % of a core for one session
        self.hold.schedule(max(wait, self.BURST * 0.6), self._tick)

    def _topup(self):
        # a CPU-bound loop keeps the CPU busy for as long as it runs: user time follows wall time when the
        # host is slower than the virtual estimate
        if getattr(self, "_topped", False):
            return
        self._topped = True
        el = (time.monotonic() - self.t0) * random.uniform(0.93, 0.98)
        extra = el - getattr(self, "acc", 0.0)
        if extra > 0:
            self._account(extra)

    def _finish(self):
        self._topup()
        if self.hold is not None:
            self.hold.leave()
        self.sh.last_exit_code = self.status
        self.sh._end_loop()

    def _to_slow(self):
        self._topup()
        try:
            self.slow(self.bail)
        except Exception:
            import traceback
            traceback.print_exc()
            self.sh.last_exit_code = 1
            self.sh._end_loop()


def _const_status(clist):
    if clist and all(c[3] for c in clist):
        st = None
        for op, fn, _, _ in clist:
            if st is not None and ((op == "&&" and st != 0) or (op == "||" and st == 0)):
                continue
            st = fn()
        return st
    return None


def fast_for(sh, values, node) -> bool:
    """honeypot._run_for_expanded hook: True when the loop was taken over."""
    try:
        if not values or len(values) < 3 or not _eligible(sh):
            return False
        names_ok = _names_ok_factory(sh)
        if not names_ok(node.var):
            return False
        body = _compile_list(sh, node.body, names_ok)
        if body is None:
            return False
    except Exception:
        return False
    from cowrie.shell.honeypot import _Continuation  # noqa: F401
    env = sh.environ
    var = node.var
    n = len(values)
    per = 1.2e-6
    sh._loop_depth += 1
    cst = _const_status(body)
    state = {"i": 0, "st": 0}
    if cst is not None:
        bcost = sum(c[2] for c in body)

        def step_const(fl):
            # nothing in the body has an effect: the outcome is known, only the time passes
            env[var] = values[-1]
            fl.vt = n * (per + bcost)
            fl.status = cst
            sh.last_exit_code = cst
            return False
        fl = FastLoop(sh, "for", step_const, None, per)
        fl.start()
        return True

    def step(fl):
        i = state["i"]
        if i >= n:
            fl.status = state["st"]
            return False
        env[var] = values[i]
        state["i"] = i + 1
        fl.vt += per
        try:
            st, vt = _run_list(sh, body)
        except _Bail as b:
            fl.vt += b.args[1]
            raise _Bail("body", b.args[0])
        except _Brk as e:
            fl.vt += e.vt
            fl.status = sh.last_exit_code
            state["i"] = n
            return False
        except _Cnt as e:
            fl.vt += e.vt
            state["st"] = sh.last_exit_code
            return True
        fl.vt += vt
        state["st"] = st
        return True

    def slow(b):
        _slow_for(sh, values, state["i"], node, b.args[1])

    FastLoop(sh, "for", step, slow, per).start()
    return True


def _slow_for(sh, values, index, node, body_from):
    """Continue a for loop on the shell's own path: the rest of the current pass from statement body_from,
    then the remaining words."""
    def step():
        nonlocal index
        if index >= len(values):
            sh._end_loop()
            return
        sh.environ[node.var] = values[index]
        index += 1
        sh.cmdpending[0:0] = [*node.body, sh._loop_body_end(step)]
        sh._advance()

    sh.cmdpending[0:0] = [*node.body[body_from:], sh._loop_body_end(step)]
    sh._advance()


def fast_while(sh, node) -> bool:
    try:
        if not _eligible(sh):
            return False
        names_ok = _names_ok_factory(sh)
        cond = _compile_list(sh, node.condition, names_ok)
        body = _compile_list(sh, node.body, names_ok)
        if cond is None or body is None:
            return False
    except Exception:
        return False
    until = node.until
    sh._loop_depth += 1
    per = 1.0e-6
    ccst = _const_status(cond)
    bcst = _const_status(body)
    if ccst is not None and bcst is not None:
        run = (ccst != 0) if until else (ccst == 0)
        if not run:
            sh.last_exit_code = 0
            sh._end_loop()
            return True
        # while :; do :; done -- spins until ^C; costs only virtual time

        def spin(fl):
            fl.vt = time.monotonic() - fl.t0 + 3600.0
            return True
        fl = FastLoop(sh, "while", spin, None, per)
        fl.BURST = 0.001
        fl.start()
        return True
    state = {"body_status": 0, "iters": 0}

    def step(fl):
        fl.vt += per
        try:
            st, vt = _run_list(sh, cond)
        except _Bail as b:
            fl.vt += b.args[1]
            raise _Bail("cond", b.args[0])
        except (_Brk, _Cnt):
            raise _Bail("cond", 0)
        fl.vt += vt
        run = (st != 0) if until else (st == 0)
        if not run:
            fl.status = state["body_status"]
            return False
        state["iters"] += 1
        try:
            st, vt = _run_list(sh, body)
        except _Bail as b:
            fl.vt += b.args[1]
            raise _Bail("body", b.args[0])
        except _Brk as e:
            fl.vt += e.vt
            fl.status = sh.last_exit_code
            return False
        except _Cnt as e:
            fl.vt += e.vt
            state["body_status"] = sh.last_exit_code
            return True
        fl.vt += vt
        state["body_status"] = st
        return True

    def slow(b):
        _slow_while(sh, node, b.args[0], b.args[1], state)

    FastLoop(sh, "while", step, slow, per).start()
    return True


def _slow_while(sh, node, where, idx, state):
    from cowrie.shell.honeypot import _Continuation
    body_status = state["body_status"]
    started = [where == "body"]

    def test() -> None:
        nonlocal body_status
        if started[0]:
            body_status = sh.last_exit_code
        started[0] = True
        sh.cmdpending[0:0] = [*node.condition, _Continuation(decide)]
        sh._advance()

    def decide() -> None:
        succeeded = sh.last_exit_code == 0
        run_body = (not succeeded) if node.until else succeeded
        if not run_body:
            sh.last_exit_code = body_status
            sh._end_loop()
            return
        sh.cmdpending[0:0] = [*node.body, sh._loop_body_end(test)]
        sh._advance()

    if where == "cond":
        started[0] = state["iters"] > 0
        sh.cmdpending[0:0] = [*node.condition[idx:], _Continuation(decide)]
    else:
        sh.cmdpending[0:0] = [*node.body[idx:], sh._loop_body_end(test)]
    sh._advance()


def fast_for_arith(sh, node, slow_from) -> bool:
    """hh_r9.run_for_arith hook (init already done). slow_from(where, idx, status) continues on hh_r9's path."""
    try:
        if not _eligible(sh):
            return False
        names_ok = _names_ok_factory(sh)
        cf = compile_arith(sh, node.cond, names_ok) if node.cond.strip() else (lambda: 1)
        sf = compile_arith(sh, node.step, names_ok) if node.step.strip() else (lambda: 0)
        body = _compile_list(sh, node.body, names_ok)
        if cf is None or sf is None or body is None:
            return False
    except Exception:
        return False
    sh._loop_depth += 1
    per = 1.0e-6 + COST["arith"] * 2
    state = {"status": 0}

    def step(fl):
        fl.vt += per
        try:
            c = cf()
        except _Bail:
            raise _Bail("cond", 0)
        if not c:
            fl.status = state["status"]
            return False
        try:
            st, vt = _run_list(sh, body)
        except _Bail as b:
            fl.vt += b.args[1]
            raise _Bail("body", b.args[0])
        except _Brk as e:
            fl.vt += e.vt
            fl.status = sh.last_exit_code
            return False
        except _Cnt as e:
            fl.vt += e.vt
            st, vt = sh.last_exit_code, 0.0
        fl.vt += vt
        state["status"] = st
        try:
            sf()
        except _Bail:
            raise _Bail("step", 0)
        return True

    def slow(b):
        slow_from(b.args[0], b.args[1], state["status"])

    FastLoop(sh, "for((", step, slow, per).start()
    return True


# ====================================================================================== patch script
if __name__ == "__main__":
    import hashlib
    import pathlib
    import sys

    MARK = "# lab realism patch: shell r10"
    VER = hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest()[:10]
    failed = False

    def patch(path, edits):
        global failed
        p = pathlib.Path(path)
        s = p.read_text()
        bak = p.with_name(p.name + ".orig-r10")
        stamp = f"{MARK} v={VER}"
        if stamp in s:
            print(f"{path}: already patched (r10)")
            return
        if MARK in s:
            s = bak.read_text()
        else:
            bak.write_text(s)
        for old, new, count in edits:
            n = s.count(old)
            if n != count:
                print(f"{path}: anchor found {n}x (want {count}): {old[:80]!r}")
                failed = True
                return
            s = s.replace(old, new)
        s += f"\n{stamp}\n"
        p.write_text(s)
        print(f"{path}: patched (r10)")

    R = "from cowrie.shell import hh_r10 as _r10  # lab realism patch: shell r10"

    patch("src/cowrie/shell/honeypot.py", [
        ("MAX_WHILE_ITERATIONS = 1000\n", "MAX_WHILE_ITERATIONS = 1000000000  # r10: the time slicer keeps loops fair\n", 1),
        ("MAX_FOR_ITEMS = 10000\n", "MAX_FOR_ITEMS = 10000000\n" + R + "\n", 1),
        # time slicing + CPU accounting around every drive
        ("""            with self.protocol.user.server.cpu.charged():
                running = True
                while running:
                    self._advance_pending = False
                    if self.cmdpending:
                        self.runCommand()
""", """            with self.protocol.user.server.cpu.charged(), _r10.drive(self):
                running = True
                while running:
                    self._advance_pending = False
                    if self.cmdpending:
                        if _r10.should_yield(self):
                            return
                        self.runCommand()
""", 1),
        # a nested -c / script shell that finished after its launcher returned hands its status down
        ("""            self.protocol.cmdstack.remove(self)
            if self.protocol.cmdstack:
                self.protocol.cmdstack[-1].resume()

    def _statement_failed""", """            self.protocol.cmdstack.remove(self)
            if self.protocol.cmdstack:
                if isinstance(self.protocol.cmdstack[-1], HoneyPotShell):  # r10
                    self.protocol.cmdstack[-1].last_exit_code = self.last_exit_code
                self.protocol.cmdstack[-1].resume()

    def _statement_failed""", 1),
        # dash: bash's own variables do not exist
        ("""        if value is None:
            if name in getattr(self, "hh_unset", ()):  # lab realism patch: shell r8: unset
                return None
""", """        if value is None:
            if name in getattr(self, "hh_unset", ()):  # lab realism patch: shell r8: unset
                return None
            if getattr(self, "hh_dash", False):
                _d = _r10.dash_var(self, name)
                if _d[0]:
                    return _d[1]
""", 1),
        ("""        non-interactive shell, the line being run.\"\"\"
        if self.line_numbers:""", """        non-interactive shell, the line being run.\"\"\"
        if getattr(self, "hh_dash", False):
            return f"{self.name}: {self.current_line}: "
        if self.line_numbers:""", 1),
        ("""        self.current_line = self.line_base + (statement.lineno or 1)
        if statement.token:""", """        if getattr(self, "hh_dash", False) and _r10.dash_syntax_error(self, statement):
            return
        self.current_line = self.line_base + (statement.lineno or 1)
        if statement.token:""", 1),
        # a shell some command started: dash/bash, default PATH, SHLVL, own CPU counters
        ("""            self.syntax_label = None if interactive else "-c"
            self.line_base = 0
""", """            self.syntax_label = None if interactive else "-c"
            self.line_base = 0
            if launcher is not None:
                _r10.init_launched(self, launcher)
""", 1),
        # fast loops
        ("""        values = values[:MAX_FOR_ITEMS]
""", """        values = values[:MAX_FOR_ITEMS]
        if _r10.fast_for(self, values, node):
            return
""", 1),
        ("""        \"\"\"``while COND; do BODY; done`` (``until`` inverts the test).\"\"\"
""", """        \"\"\"``while COND; do BODY; done`` (``until`` inverts the test).\"\"\"
        if _r10.fast_while(self, node):
            return
""", 1),
        # dash command lookup; environment + hash for the command about to start
        ("""        cmdclass = self.protocol.getCommand(
            cmd, environ.get("PATH", "").split(":"), self.cwd
        )
""", """        cmdclass = self.protocol.getCommand(
            cmd, environ.get("PATH", "").split(":"), self.cwd
        )
        if getattr(self, "hh_dash", False):
            cmdclass = _r10.dash_command(self, cmd, cmdclass)
""", 1),
        ("""        pp.argv0 = cmd
        pp.assignments = assignments
""", """        pp.argv0 = cmd
        pp.assignments = assignments
        _r10.prepare_exec(self, pp, cmd, cmdclass, environ, assignments)
""", 1),
    ])

    patch("src/cowrie/shell/command.py", [
        ("""        pp: Any = getattr(self.protocol, "pp", None)
        argv0: str = getattr(pp, "argv0", None) or ""
        if argv0 in BASH_BUILTINS:
""", """        pp: Any = getattr(self.protocol, "pp", None)
        _hhe = getattr(pp, "hh_env", None)  # r10: a non-builtin sees only the exported environment
        if _hhe is not None:
            self.environ, self.exported = _hhe
            pp.hh_env = None
        argv0: str = getattr(pp, "argv0", None) or ""
        if argv0 in BASH_BUILTINS and not getattr(pp, "hh_exec", False):
""", 1),
        ("""            if argv0 and "/" not in argv0:  # lab realism patch: shell basics: bash's hash table
""", """            from cowrie.shell import hh_r10 as _r10
            _r10.on_spawn(self)
            if argv0 and "/" not in argv0 and getattr(pp, "hh_lookup", False):  # lab realism patch: shell basics: bash's hash table (r10: PATH lookups only)
                pp.hh_lookup = False
""", 1),
    ])

    patch("src/cowrie/shell/protocol.py", [
        ("""        self.cmdstack.append(obj)
        obj.start()
""", """        self.cmdstack.append(obj)
        from cowrie.shell import hh_r10 as _r10
        _r10.push("c", self)
        try:
            obj.start()
        finally:
            _r10.pop()
""", 1),
    ])

    patch("src/cowrie/shell/bashparse.py", [
        ("""            for char in text:
                if char in _IFS_WHITESPACE:
                    if started:
                        fields.append(current)
                        current = ""
                        started = False
                else:
                    current += char
                    started = True
""", """            if not text:
                continue
            parts = _HH10_WS.split(text)  # r10: split runs of IFS whitespace at C speed
            if len(parts) == 1:
                current += text
                started = True
                continue
            if parts[0]:
                current += parts[0]
                started = True
            if started:
                fields.append(current)
            fields.extend(parts[1:-1])
            current = parts[-1]
            started = bool(current)
""", 1),
        ("_IFS_WHITESPACE = \" \\t\\n\"\n", "_IFS_WHITESPACE = \" \\t\\n\"\n_HH10_WS = __import__(\"re\").compile(\"[ \\t\\n]+\")\n", 1),
        ("            tokens.extend(Field(value) for value in fields)\n",
         "            tokens.extend(map(Field, fields))\n", 1),
        ("""        self._line_offset = first_line - 1
        scanned = scan(text, max_heredoc=max_heredoc_size())
""", """        if getattr(self.context, "hh_dash", False) and not getattr(self, "_hh10_in", False):
            from cowrie.shell import hh_r10 as _r10  # r10: dash syntax
            return _r10.dash_parse(self, text, first_line)
        self._line_offset = first_line - 1
        scanned = scan(text, max_heredoc=max_heredoc_size())
""", 1),
        ("""        if split:
            _bw = _hh.brace_words(word)
""", """        if split and not getattr(self.context, "hh_dash", False):  # r10: dash has no brace expansion
            _bw = _hh.brace_words(word)
""", 1),
        ("""        if self._word_literal(cursor.peek()) == "time":
""", """        if self._word_literal(cursor.peek()) == "time" and not getattr(self.context, "hh_dash", False):
""", 1),
    ])

    patch("src/cowrie/shell/script.py", [
        ("""        shell.replace_positional_params(args)
        protocol.cmdstack.append(shell)
""", """        shell.replace_positional_params(args)
        from cowrie.shell import hh_r10 as _r10  # r10: #!/bin/sh -> dash
        _r10.script_shell(shell, text, command)
        protocol.cmdstack.append(shell)
""", 1),
    ])
    sys.exit(1 if failed else 0)
