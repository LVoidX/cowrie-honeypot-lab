# lab realism patch: round 8 shell builtins (2026-12-10)
# set (-o/+o tables, flags), unset (readonly + computed vars), history (persistent file), jobs/wait/fg/bg/disown for
# `cmd &`, time, ulimit, [[ ]], bash/sh (--version, -c NAME ARGS, option clusters, dash errors), yes (SIGPIPE-ish).
# Loaded after binstubs (see apply.sh), so these win over stock/base/shellbits versions.
from __future__ import annotations

import fnmatch
import posixpath
import random
import re
import time

from cowrie.commands import shellbits as SB
from cowrie.commands.bash import Command_sh
from cowrie.shell import fs as F
from cowrie.shell import hh_shell as HH
from cowrie.shell.command import HoneyPotCommand

commands: dict = {}

RO_BUILTIN = ("BASHOPTS", "BASH_VERSINFO", "EUID", "PPID", "SHELLOPTS", "UID")
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _stdout_tty(cmd) -> bool:
    term = getattr(cmd.protocol, "terminal", None)
    if not getattr(term, "has_pty", True):
        return False
    targets = getattr(cmd.pp, "targets", None)
    if isinstance(targets, dict):
        t = targets.get(1)
        return bool(t) and t[0] == "terminal"
    return True


# ---------------------------------------------------------------- set
class Command_set(SB.Command_declare):
    cmdname = "set"
    USAGE = "set [-abefhkmnptuvxBCEHPT] [-o option-name] [--] [-] [arg ...]"

    def call(self) -> None:
        args = list(self.args)
        if not args:
            return self.list_all()
        tab = HH.setopts(self.shell)
        letters = {v: k for k, v in HH.FLAG_OF.items()}
        positional = None
        while args:
            a = args[0]
            if a == "--":
                args.pop(0)
                positional = args
                break
            if a == "-":
                args.pop(0)
                tab["xtrace"] = tab["verbose"] = False
                positional = args
                break
            if a[:1] not in "-+" or len(a) < 2:
                positional = args
                break
            args.pop(0)
            on = a[0] == "-"
            for i, ch in enumerate(a[1:]):
                if ch == "o":
                    if args and i == len(a) - 2:
                        name = args.pop(0)
                        if name not in tab:
                            self.err(f"set: {name}: invalid option name", 1)
                            return
                        tab[name] = on
                        if name in ("vi", "emacs") and on:
                            tab["emacs" if name == "vi" else "vi"] = False
                    else:
                        self.table(tab, on)
                    continue
                opt = letters.get(ch)
                if opt is None:
                    self.err(f"set: {a[0]}{ch}: invalid option")
                    self.usage("set", self.USAGE)
                    self.exit_code = 2
                    return
                tab[opt] = on
        if positional is not None:
            try:
                self.shell.replace_positional_params(list(positional))
            except Exception:
                pass

    def table(self, tab, dash: bool) -> None:
        for n in HH.SET_O_OPTS:
            v = tab.get(n, False)
            if dash:
                self.write(f"{n:<15}\t{'on' if v else 'off'}\n")
            else:
                self.write(f"set {'-' if v else '+'}o {n}\n")

    def list_all(self) -> None:
        vs = self.all_vars()
        for k in sorted(vs, key=lambda x: (x.encode())):
            fl, v, arr = vs[k]
            if v is None:
                continue
            self.write(f"{k}={v}\n" if arr else f"{k}={SB._dq(v) if SB._dq(v) != chr(34) * 2 else chr(39) * 2}\n")
        try:
            for name in sorted(getattr(self.shell, "functions", {}) or {}):
                self.write(f"{name} () \n{{ \n    :\n}}\n")
        except Exception:
            pass


# ---------------------------------------------------------------- unset
class Command_unset(SB.Base):
    USAGE = "unset [-f] [-v] [-n] [name ...]"

    def call(self) -> None:
        args = list(self.args)
        mode = "v?"
        while args and args[0].startswith("-") and len(args[0]) > 1:
            a = args.pop(0)
            if a == "--":
                break
            for ch in a[1:]:
                if ch == "f":
                    mode = "f"
                elif ch == "v":
                    mode = "v"
                elif ch == "n":
                    pass
                else:
                    self.err(f"unset: -{ch}: invalid option")
                    self.usage("unset", self.USAGE)
                    self.exit_code = 2
                    return
        sh = self.shell
        attrs = SB._state(self.owner)["attrs"]
        for name in args:
            m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\[(.*)\]$", name)
            if mode == "f":
                if not _IDENT.match(name) and not re.match(r"^[^\s$`'\"|&;<>()]+$", name):
                    self.err(f"unset: `{name}': not a valid identifier", 1)
                    continue
                (getattr(sh, "functions", None) or {}).pop(name, None)
                continue
            if m:
                base, key = m.group(1), m.group(2)
                if base in RO_BUILTIN or "r" in attrs.get(base, ""):
                    self.err(f"unset: {base}: cannot unset: readonly variable", 1)
                    continue
                raw = sh.environ.get(base)
                items = HH.arr_decode(raw) if raw is not None else None
                if key in ("@", "*"):
                    sh.environ.pop(base, None)
                    continue
                try:
                    idx = int(key)
                except ValueError:
                    try:  # r14: unset 'a[i]' / 'a[n-1]' -- the subscript is arithmetic
                        from cowrie.shell import hh_r9 as _r9
                        idx = int(_r9.evaluate(key, sh.get_variable)) if key.strip() else 0
                    except Exception:
                        idx = 0
                if items is None:
                    if raw is not None and idx == 0:
                        sh.environ.pop(base, None)
                    continue
                if idx < 0:  # r14: a[-1] counts from the highest index
                    idx += len(items)
                if 0 <= idx < len(items):
                    items = list(items)
                    items[idx] = HH.HOLE  # r14: bash keeps the other indexes (sparse array)
                    sh.environ[base] = HH.arr_encode(items)
                continue
            if not _IDENT.match(name):
                self.err(f"unset: `{name}': not a valid identifier", 1)
                continue
            if name in RO_BUILTIN or "r" in attrs.get(name, ""):
                self.err(f"unset: {name}: cannot unset: readonly variable", 1)
                continue
            had = name in sh.environ
            sh.environ.pop(name, None)
            try:
                sh.exported.discard(name)
            except Exception:
                pass
            attrs.pop(name, None)
            if not had and mode == "v?" and name in (getattr(sh, "functions", None) or {}):
                sh.functions.pop(name, None)
                continue
            if not hasattr(sh, "hh_unset"):
                sh.hh_unset = set()
            sh.hh_unset.add(name)


# ---------------------------------------------------------------- history
class Command_history(SB.Base):
    USAGE = "history [-c] [-d offset] [n] or history -anrw [filename] or history -ps arg [arg...]"

    def call(self) -> None:
        proto = self.protocol
        hl = getattr(proto, "historyLines", None)
        if hl is None:
            hl = proto.historyLines = []
        args = list(self.args)
        if args and args[0] == "--":
            args.pop(0)
        if args and args[0].startswith("-") and len(args[0]) > 1 and not args[0][1:].isdigit():
            a = args.pop(0)
            for ch in a[1:]:
                if ch not in "cdanrwps":
                    self.err(f"history: -{ch}: invalid option")
                    self.usage("history", self.USAGE)
                    self.exit_code = 2
                    return
            if "c" in a:
                del hl[:]
                proto.hh_hist_start = 0
                proto.historyPosition = 0
                return
            if "d" in a:
                if not args:
                    self.err("history: -d: option requires an argument")
                    self.usage("history", self.USAGE)
                    self.exit_code = 2
                    return
                v = args[0]
                try:
                    off = int(v)
                except ValueError:
                    self.err(f"history: {v}: history position out of range", 1)
                    return
                if off < 0:
                    off = len(hl) + off + 1
                if off < 1 or off > len(hl):
                    self.err(f"history: {v}: history position out of range", 1)
                    return
                del hl[off - 1]
                if off - 1 < getattr(proto, "hh_hist_start", 0):
                    proto.hh_hist_start = max(0, proto.hh_hist_start - 1)
                proto.historyPosition = len(hl)
                return
            if "s" in a:
                if hl:
                    hl[-1] = " ".join(args).encode()
                return
            if "p" in a:
                for x in args:
                    self.write(x + "\n")
                return
            return  # -a -n -r -w: the file is written when the shell exits
        n = None
        if args:
            v = args[0]
            if len(args) > 1:
                self.err("history: too many arguments", 1)
                return
            if not re.fullmatch(r"-?\d+", v):
                self.err(f"history: {v}: numeric argument required", 1)
                return
            n = abs(int(v))
        start = 0 if n is None else max(0, len(hl) - n)
        out = []
        for i in range(start, len(hl)):
            line = hl[i].decode("utf-8", "replace") if isinstance(hl[i], bytes) else str(hl[i])
            out.append(f"{i + 1:5d}  {line}\n")
        self.write("".join(out))


# ---------------------------------------------------------------- jobs
def _find_job(jobs, spec):
    if spec in ("%%", "%+", "%"):
        return jobs[-1] if jobs else None
    if spec == "%-":
        return jobs[-2] if len(jobs) > 1 else None
    if spec.startswith("%"):
        s = spec[1:]
        if s.isdigit():
            return next((j for j in jobs if j["n"] == int(s)), None)
        if s.startswith("?"):
            return next((j for j in jobs if s[1:] in j["cmd"]), None)
        return next((j for j in jobs if j["cmd"].startswith(s)), None)
    return None


class Command_jobs(SB.Base):
    def call(self) -> None:
        jobs = HH.jobs_of(self.shell)
        opts = set()
        args = []
        for a in self.args:
            if a.startswith("-") and len(a) > 1 and not args:
                for ch in a[1:]:
                    if ch not in "lnprsx":
                        self.err(f"jobs: -{ch}: invalid option")
                        self.usage("jobs", "jobs [-lnprs] [jobspec ...] or jobs -x command [args]")
                        self.exit_code = 2
                        return
                    opts.add(ch)
            else:
                args.append(a)
        now = time.time()
        marks = HH.job_marks(jobs)
        sel = jobs
        if args:
            sel = []
            for a in args:
                j = _find_job(jobs, a)
                if j is None:
                    self.err(f"jobs: {a}: no such job", 1)
                else:
                    sel.append(j)
        done = []
        for j in sel:
            st = HH.job_state(j, now)
            if "r" in opts and st != "Running":
                continue
            if "s" in opts and not st.startswith("Stopped"):
                continue
            if "p" in opts:
                self.write(f"{j['pid']}\n")
            else:
                self.write(HH.job_line(j, marks.get(j["n"], " "), st, "l" in opts))
            if st.startswith("Stopped"):
                j["stop_told"] = True
            elif st != "Running":
                done.append(j)
        for j in done:
            if j in jobs:
                jobs.remove(j)


class Command_wait(SB.Base):
    def start(self) -> None:
        jobs = HH.jobs_of(self.shell)
        args = [a for a in self.args if a not in ("-n", "-f", "--")]
        targets = []
        for a in args:
            if a.startswith("%"):
                j = _find_job(jobs, a)
                if j is None:
                    self.err(f"wait: {a}: no such job", 127)
                    self.exit()
                    return
                targets.append(j)
            elif a.isdigit():
                j = next((x for x in jobs if str(x["pid"]) == a), None)
                if j is None:
                    self.err(f"wait: pid {a} is not a child of this shell", 127)
                    self.exit()
                    return
                targets.append(j)
            else:
                self.err(f"wait: `{a}': not a pid or valid job spec", 1)
                self.exit()
                return
        if not args:
            targets = list(jobs)
        self.hh_targets = targets

        def fin():
            self.exit_code = targets[-1]["status"] if (args and targets) else 0
            for j in targets:  # a waited-for job is reaped: no "[1]+  Done" notice afterwards
                if j in jobs:
                    jobs.remove(j)
            self.exit()

        def poll():
            now = time.time()
            # round 10b: an emulated job without an end time runs until it is killed (wait blocks until ^C)
            left = [0.5 if j["end"] is None else j["end"] - now for j in targets
                    if j["end"] is None or j["end"] > now]
            if not left:
                fin()
                return
            nxt = min(left)
            self.callLater(max(0.05, min(nxt, 0.5)), poll)
        poll()

    def handle_CTRL_C(self) -> None:
        self.write("^C\n")
        self.exit(130)


class Command_fg(SB.Command_fg):
    def start(self) -> None:
        jobs = HH.jobs_of(self.shell)
        if not jobs or not self.interactive:
            return super().start()
        spec = self.args[0] if self.args else "%+"
        j = _find_job(jobs, spec)
        if j is None:
            self.err(f"fg: {spec}: no such job", 1)
            self.exit()
            return
        self.write(j["cmd"] + "\n")
        jobs.remove(j)
        j.pop("stopped", None)
        self.hh_job = j

        def poll():
            if j["end"] is not None and j["end"] <= time.time():
                self.exit_code = j["status"]
                self.exit()
                return
            rem = 0.5 if j["end"] is None else j["end"] - time.time()
            self.callLater(max(0.05, min(rem, 0.5)), poll)
        poll()

    def handle_CTRL_C(self) -> None:
        j = getattr(self, "hh_job", None)
        if j is None:
            return super().handle_CTRL_C()
        HH.kill_job(j, 2)
        self.write("^C\n")
        self.exit(130)


class Command_bg(SB.Command_bg):
    def start(self) -> None:
        jobs = HH.jobs_of(self.shell)
        if not jobs or not self.interactive:
            return super().start()
        spec = self.args[0] if self.args else "%+"
        j = _find_job(jobs, spec)
        if j is None:
            self.err(f"bg: {spec}: no such job", 1)
        else:
            self.err(f"bg: job {j['n']} already in background")
        self.exit()


class Command_disown(SB.Command_disown):
    def start(self) -> None:
        jobs = HH.jobs_of(self.shell)
        if not jobs or not self.interactive:
            return super().start()
        args = [a for a in self.args if a not in ("-h", "-r", "--")]
        if "-a" in args or not args:
            if "-a" in args:
                jobs[:] = []
            else:
                jobs.pop()
            self.exit()
            return
        for a in args:
            j = _find_job(jobs, a) or next((x for x in jobs if str(x["pid"]) == a), None)
            if j is None:
                self.err(f"disown: {a}: no such job", 1)
            else:
                jobs.remove(j)
        self.exit()


# ---------------------------------------------------------------- time
def _tfmt(v: float) -> str:
    return f"{int(v // 60)}m{v % 60:.3f}s"


class Command_time(HoneyPotCommand):
    def start(self) -> None:
        args = list(self.args)
        posix = False
        while args and args[0] in ("-p", "--"):
            posix = posix or args[0] == "-p"
            args.pop(0)
        shell = self.shell
        t0 = time.time()

        def text():
            real = time.time() - t0
            user = min(real, 0.001 + random.random() * 0.002 + real * 0.01)
            sys_ = min(real, 0.001 + random.random() * 0.003 + real * 0.01)
            if posix:
                return f"real {real:.2f}\nuser {user:.2f}\nsys {sys_:.2f}\n"
            return f"\nreal\t{_tfmt(real)}\nuser\t{_tfmt(user)}\nsys\t{_tfmt(sys_)}\n"
        if not args:
            self.errorWrite(text().replace("real\t0m", "real\t0m", 1))
            self.exit()
            return
        from cowrie.shell.honeypot import _Continuation

        def done():
            try:
                shell._write_shell_error(text().encode())
            except Exception:
                pass
            shell._advance()
        shell.cmdpending.insert(0, _Continuation(done))
        name = args[0]
        cls = self.protocol.getCommand(name, (self.environ.get("PATH") or "").split(":"), self.cwd)
        if cls is None:
            self.errorWrite(f"{shell.error_prefix()}{name}: command not found\n")
            self.exit(127)
            return
        try:
            self.pp.argv0 = name
        except Exception:
            pass
        self.exec_command(self.pp, cls, *args[1:])


# ---------------------------------------------------------------- ulimit
ULIM = [  # flag, label, unit, key
    ("R", "real-time non-blocking time", "microseconds", "rttime"),
    ("c", "core file size", "blocks", "core"),
    ("d", "data seg size", "kbytes", "data"),
    ("e", "scheduling priority", "", "nice"),
    ("f", "file size", "blocks", "fsize"),
    ("i", "pending signals", "", "sigpending"),
    ("l", "max locked memory", "kbytes", "memlock"),
    ("m", "max memory size", "kbytes", "rss"),
    ("n", "open files", "", "nofile"),
    ("p", "pipe size", "512 bytes", "pipe"),
    ("q", "POSIX message queues", "bytes", "msgqueue"),
    ("r", "real-time priority", "", "rtprio"),
    ("s", "stack size", "kbytes", "stack"),
    ("t", "cpu time", "seconds", "cpu"),
    ("u", "max user processes", "", "nproc"),
    ("v", "virtual memory", "kbytes", "as"),
    ("x", "file locks", "", "locks"),
]
INF = -1


def session_limits(cmd):
    """The resource limits of the shell `cmd` runs in, in ulimit's units ({"S": soft, "H": hard}, -1 = unlimited),
    created with this box's login defaults on first use. Shared by ulimit, prlimit and /proc/<pid>/limits."""
    try:
        sh = SB.Base.owner.fget(cmd)
    except Exception:
        sh = getattr(cmd, "shell", None)
    st = SB._state(sh)
    lim = st.get("ulimit")
    if lim is None:
        try:
            kb = int(re.search(r"MemTotal:\s+(\d+)", cmd.fs.file_contents("/proc/meminfo").decode()).group(1))
        except Exception:
            kb = 4054744
        th = max(kb // 4 // 32 // 2, 100)  # kernel fork_init: max_threads / 2
        soft = {"rttime": INF, "core": 0, "data": INF, "nice": 0, "fsize": INF, "sigpending": th,
                "memlock": 8192, "rss": INF, "nofile": 1024, "pipe": 8, "msgqueue": 819200, "rtprio": 0,
                "stack": 8192, "cpu": INF, "nproc": th, "as": INF, "locks": INF}
        hard = dict(soft, core=INF, nofile=524288, stack=INF)
        lim = st["ulimit"] = {"S": soft, "H": hard}
    return lim


class Command_ulimit(SB.Base):
    USAGE = "ulimit [-SHabcdefiklmnpqrstuvxPRT] [limit]"

    def limits(self):
        return session_limits(self)

    def call(self) -> None:
        args = list(self.args)
        which = None
        flags = []
        show_all = False
        while args and args[0].startswith("-") and len(args[0]) > 1 and not args[0][1:].isdigit():
            a = args.pop(0)
            if a == "--":
                break
            for ch in a[1:]:
                if ch in "SH":
                    which = (which or "") + ch
                elif ch == "a":
                    show_all = True
                elif ch in [x[0] for x in ULIM]:
                    flags.append(ch)
                elif ch in "bkPT":
                    flags.append(ch)
                else:
                    self.err(f"ulimit: -{ch}: invalid option")
                    self.usage("ulimit", self.USAGE)
                    self.exit_code = 2
                    return
        lim = self.limits()
        side = "H" if which == "H" else "S"
        table = {x[0]: x for x in ULIM}
        if show_all:
            for f, label, unit, key in ULIM:
                self.write(self.line(f, label, unit, lim[side][key]))
            return
        if not flags:
            flags = ["f"]
        if args:
            val = args[0]
            for f in flags:
                if f not in table:
                    continue
                _f, label, unit, key = table[f]
                if val == "unlimited":
                    nv = INF
                elif val in ("hard", "soft"):
                    nv = lim["H" if val == "hard" else "S"][key]
                elif val.isdigit():
                    nv = int(val)
                else:
                    self.err(f"ulimit: {val}: invalid number", 1)
                    return
                hard = lim["H"][key]
                sides = which or "SH"
                if not self.is_root:
                    over = (hard != INF and (nv == INF or nv > hard))
                    if over or ("H" in sides and nv != INF and hard != INF and nv > hard) or \
                            ("H" in sides and hard != INF and nv == INF):
                        self.err(f"ulimit: {label}: cannot modify limit: Operation not permitted", 1)
                        return
                for sd in sides:
                    lim[sd][key] = nv
                if "S" not in sides and lim["S"][key] != INF and nv != INF and lim["S"][key] > nv:
                    lim["S"][key] = nv
            return
        multi = len(flags) > 1
        for f in flags:
            if f not in table:
                continue
            _f, label, unit, key = table[f]
            v = lim[side][key]
            if multi:
                self.write(self.line(f, label, unit, v))
            else:
                self.write(("unlimited" if v == INF else str(v)) + "\n")

    @staticmethod
    def line(f, label, unit, v) -> str:
        unitstr = f"({unit}, -{f}) " if unit else f"(-{f}) "
        return f"{label:<20} {unitstr:>20}{'unlimited' if v == INF else v}\n"


# ---------------------------------------------------------------- [[ ]]
_PCLASS = {"alpha": "a-zA-Z", "digit": "0-9", "alnum": "a-zA-Z0-9", "upper": "A-Z", "lower": "a-z",
           "space": " \\t\\n\\r\\f\\v", "blank": " \\t", "xdigit": "0-9A-Fa-f", "punct": "!-/:-@\\[-`{-~",
           "word": "\\w", "cntrl": "\\x00-\\x1f\\x7f", "print": " -~", "graph": "!-~"}


def _ere(rx: str) -> str:
    return re.sub(r"\[:([a-z]+):\]", lambda m: _PCLASS.get(m.group(1), m.group(0)), rx)


class Command_dbracket(SB.Base):
    def call(self) -> None:
        toks = list(self.args)
        if toks and toks[-1] == "]]":
            toks.pop()
        else:
            self.err("syntax error in conditional expression", 2)
            return
        self.toks = toks
        self.i = 0
        try:
            r = self.or_()
            if self.i != len(self.toks):
                raise ValueError(self.tok_text(self.i))
            self.exit_code = 0 if r else 1
        except _RxErr:
            self.exit_code = 2
        except ValueError as e:
            t = str(e)
            self.err(f"syntax error in conditional expression{': unexpected token `' + t + chr(39) if t else ''}")
            self.err(f"syntax error near `{t or ']]'}'")
            self.exit_code = 2

    # token helpers
    def peek(self, k=0):
        j = self.i + k
        return self.toks[j] if j < len(self.toks) else None

    def tok_text(self, j):
        t = self.toks[j] if j < len(self.toks) else "]]"
        return t[2:] if t.startswith("\x00") else t

    def is_op(self, t, *ops):
        return t is not None and t.startswith("\x00O") and t[2:] in ops

    def val(self, t):
        if t is None:
            raise ValueError("]]")
        return t[2:] if t.startswith("\x00") else t

    def or_(self):
        r = self.and_()
        while self.is_op(self.peek(), "||"):
            self.i += 1
            r2 = self.and_()
            r = r or r2
        return r

    def and_(self):
        r = self.not_()
        while self.is_op(self.peek(), "&&"):
            self.i += 1
            r2 = self.not_()
            r = r and r2
        return r

    def not_(self):
        if self.is_op(self.peek(), "!"):
            self.i += 1
            return not self.not_()
        return self.prim()

    def prim(self):
        t = self.peek()
        if t is None:
            raise ValueError("]]")
        if self.is_op(t, "("):
            self.i += 1
            r = self.or_()
            if not self.is_op(self.peek(), ")"):
                raise ValueError(self.tok_text(self.i))
            self.i += 1
            return r
        nxt = self.peek(1)
        if nxt is not None and nxt.startswith("\x00O") and nxt[2:] in (
                "==", "=", "!=", "=~", "<", ">", "-eq", "-ne", "-lt", "-le", "-gt", "-ge", "-nt", "-ot", "-ef"):
            left = self.val(t)
            op = nxt[2:]
            right = self.peek(2)
            if right is None:
                raise ValueError("]]")
            self.i += 3
            return self.binary(left, op, right)
        if t.startswith("\x00O-") and len(t) <= 5:
            op = t[2:]
            arg = self.peek(1)
            if arg is None:
                raise ValueError("]]")
            self.i += 2
            return self.unary(op, self.val(arg))
        self.i += 1
        return self.val(t) != ""

    def binary(self, a, op, rt):
        if op in ("==", "=", "!="):
            pat = rt[2:] if rt.startswith("\x00G") else SB_glob_escape(self.val(rt))
            r = fnmatch.fnmatchcase(a, pat) if not any(c in pat for c in "*?[") else _bash_fnmatch(a, pat)
            return r if op != "!=" else not r
        if op == "=~":
            rx = rt[2:] if rt.startswith("\x00R") else self.val(rt)
            try:
                m = re.search(_ere(rx), a)
            except re.error:
                raise _RxErr() from None
            if m:
                self.shell.environ["BASH_REMATCH"] = HH.arr_encode([m.group(0)] + [g or "" for g in m.groups()])
            else:
                self.shell.environ["BASH_REMATCH"] = HH.arr_encode([])
            return bool(m)
        b = self.val(rt)
        if op == "<":
            return a < b
        if op == ">":
            return a > b
        if op in ("-eq", "-ne", "-lt", "-le", "-gt", "-ge"):
            x, y = self.num(a), self.num(b)
            return {"-eq": x == y, "-ne": x != y, "-lt": x < y, "-le": x <= y, "-gt": x > y, "-ge": x >= y}[op]
        na, nb = self.node(a), self.node(b)
        if op == "-ef":
            return na is not None and nb is not None and self.fs.resolve_path(a, self.cwd) == self.fs.resolve_path(b, self.cwd)
        ta = na[F.A_CTIME] if na else None
        tb = nb[F.A_CTIME] if nb else None
        if op == "-nt":
            return ta is not None and (tb is None or ta > tb)
        return tb is not None and (ta is None or ta < tb)

    def num(self, s):
        from cowrie.shell import arithmetic
        try:
            return int(arithmetic.evaluate(s or "0", self.shell.get_variable))
        except Exception:
            return 0

    def node(self, p, follow=True):
        if not p:
            return None
        try:
            return self.fs.getfile(self.fs.resolve_path(p, self.cwd), follow_symlinks=follow)
        except Exception:
            return None

    def access(self, n, bit):
        uid = self.user.get("uid", 0)
        mode = n[F.A_MODE]
        if uid == 0:
            return bit != 1 or bool(mode & 0o111)
        if n[F.A_UID] == uid:
            return bool(mode & (bit << 6))
        gid = self.user.get("gid", 0)
        if n[F.A_GID] == gid:
            return bool(mode & (bit << 3))
        return bool(mode & bit)

    def unary(self, op, a):
        if op == "-z":
            return a == ""
        if op == "-n":
            return a != ""
        if op == "-v":
            return self.shell.get_variable(a) is not None
        if op == "-o":
            return bool(HH.setopts(self.shell).get(a))
        if op == "-t":
            return a == "0" or a == "1" or a == "2"
        if op == "-R":
            return False
        if op in ("-L", "-h"):
            n = self.node(a, follow=False)
            return n is not None and n[F.A_TYPE] == F.T_LINK
        n = self.node(a)
        if n is None:
            return False
        t = n[F.A_TYPE]
        mode = n[F.A_MODE]
        if op in ("-e", "-a"):
            return True
        if op == "-f":
            return t == F.T_FILE
        if op == "-d":
            return t == F.T_DIR
        if op == "-b":
            return t == F.T_BLK
        if op == "-c":
            return t == F.T_CHR
        if op == "-p":
            return t == F.T_FIFO
        if op == "-S":
            return t == F.T_SOCK
        if op == "-s":
            return (n[F.A_SIZE] or 0) > 0 or t == F.T_DIR
        if op == "-r":
            return self.access(n, 4)
        if op == "-w":
            return self.access(n, 2)
        if op == "-x":
            return self.access(n, 1)
        if op == "-u":
            return bool(mode & 0o4000)
        if op == "-g":
            return bool(mode & 0o2000)
        if op == "-k":
            return bool(mode & 0o1000)
        if op == "-O":
            return n[F.A_UID] == self.user.get("uid", 0)
        if op == "-G":
            return n[F.A_GID] == self.user.get("gid", 0)
        if op == "-N":
            return False
        raise ValueError(op)


class _RxErr(Exception):
    pass


def SB_glob_escape(s: str) -> str:
    return "".join("[" + c + "]" if c in "*?[" else c for c in s)


def _bash_fnmatch(s, pat):
    # fnmatch treats [!x] like bash; bash also accepts [^x]
    return fnmatch.fnmatchcase(s, re.sub(r"\[\^", "[!", pat))


# ---------------------------------------------------------------- bash / sh
BASH_VERSION_TEXT = """GNU bash, version 5.2.15(1)-release (x86_64-pc-linux-gnu)
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <http://gnu.org/licenses/gpl.html>

This is free software; you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.
"""
BASH_HELP = """GNU bash, version 5.2.15(1)-release-(x86_64-pc-linux-gnu)
Usage:\t{n} [GNU long option] [option] ...
\t{n} [GNU long option] [option] script-file ...
GNU long options:
\t--debug
\t--debugger
\t--dump-po-strings
\t--dump-strings
\t--help
\t--init-file
\t--login
\t--noediting
\t--noprofile
\t--norc
\t--posix
\t--pretty-print
\t--rcfile
\t--restricted
\t--verbose
\t--version
Shell options:
\t-ilrsD or -c command or -O shopt_option\t\t(invocation only)
\t-abefhkmnptuvxBCEHPT or -o option
Type `{n} -c "help set"' for more information about shell options.
Type `{n} -c help' for more information about shell builtin commands.
Use the `bashbug' command to report bugs.

bash home page: <http://www.gnu.org/software/bash>
General help using GNU software: <http://www.gnu.org/gethelp/>
"""
BASH_LONG = {"--login", "--noprofile", "--norc", "--posix", "--noediting", "--restricted", "--verbose",
             "--debugger", "--debug", "--dump-strings", "--dump-po-strings", "--pretty-print"}


class Command_bash(Command_sh):
    def start(self) -> None:
        argv0 = self.argv0
        base = posixpath.basename(argv0)
        dash = base in ("sh", "dash")
        args = list(self.args)
        opt_c = False
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("--", "-"):
                i += 1
                break
            if a.startswith("--"):
                if dash:
                    self.errorWrite(f"{argv0}: 0: Illegal option --\n")
                    self.exit(2)
                    return
                if a == "--version":
                    self.write(BASH_VERSION_TEXT)
                    self.exit(0)
                    return
                if a == "--help":
                    self.write(BASH_HELP.format(n=argv0))
                    self.exit(0)
                    return
                if a in BASH_LONG:
                    i += 1
                    continue
                if a in ("--rcfile", "--init-file"):
                    i += 2
                    continue
                self.errorWrite(f"{argv0}: {a}: invalid option\n")
                self.errorWrite(BASH_HELP.format(n=argv0).split("\n", 1)[1].split("GNU long options")[0]
                                if False else f"Usage:\t{argv0} [GNU long option] [option] ...\n"
                                f"\t{argv0} [GNU long option] [option] script-file ...\n")
                self.exit(2)
                return
            if a[:1] in "-+" and len(a) > 1:
                ok = "aCefnuvxIimqVEbpslc" if dash else "ilrsDabefhkmnptuvxBCEHPTc"
                for ch in a[1:]:
                    if ch == "c":
                        opt_c = True
                    elif ch in "oO":
                        i += 1
                    elif ch not in ok:
                        if dash:
                            self.errorWrite(f"{argv0}: 0: Illegal option -{ch}\n")
                        else:
                            self.errorWrite(f"{argv0}: -{ch}: invalid option\n"
                                            f"Usage:\t{argv0} [GNU long option] [option] ...\n"
                                            f"\t{argv0} [GNU long option] [option] script-file ...\n")
                        self.exit(2)
                        return
                i += 1
                continue
            break
        rest = args[i:]
        if opt_c:
            if not rest:
                self.errorWrite(f"{argv0}: -c: option requires an argument\n" if not dash
                                else f"{argv0}: 0: -c requires an argument\n")
                self.exit(2)
                return
            name = rest[1] if len(rest) > 1 else argv0
            self.hh_run(rest[0], name, rest[2:], dash)
            self.exit()
            return
        if rest:
            self.args = rest
            self.execute_script_file(rest[0])
            self.exit()
            return
        if self.input_data:
            self.hh_run(self.input_data.decode("utf8", errors="replace"), argv0, [], dash)
            self.exit()
            return
        self.interactive_shell()

    def hh_run(self, cmds: str, name: str, params, dash: bool) -> None:
        from cowrie.shell.honeypot import HoneyPotShell
        shell = HoneyPotShell(self.protocol, interactive=False, pid=self.pid, ppid=self.ppid, comm=self.comm)
        shell.name = name
        shell.hh_dash = dash
        if params:
            shell.replace_positional_params(list(params))
        self.protocol.cmdstack.append(shell)
        shell.lineReceived(cmds)
        self.exit_code = shell.last_exit_code


# ---------------------------------------------------------------- yes
class Command_yes(HoneyPotCommand):
    """Streams to a terminal until ^C; into a pipe or file it stops after 512 KiB (the reader in a fake pipeline
    runs after the writer, so this stands in for SIGPIPE: `yes | head -3` ends)."""

    def start(self) -> None:
        self.line = ((" ".join(self.args) if self.args else "y") + "\n")
        if not _stdout_tty(self):
            n = max(1, (512 * 1024) // len(self.line.encode()))
            self.write(self.line * n)
            self.exit(0)
            return
        self.tick()

    def tick(self) -> None:
        self.write(self.line * 200)
        self.callLater(0.02, self.tick)


from cowrie.commands.sleep import Command_sleep as _StockSleep  # noqa: E402

_SLEEP_RX = re.compile(r"^(?:(\d+\.?\d*|\.\d+)|(inf(?:inity)?))([smhd]?)$", re.I)


class Command_sleep(_StockSleep):
    """GNU sleep 9.1: fractional and suffixed intervals (`sleep 0.1`, `sleep 1.5m`), summed."""

    def start(self) -> None:
        if not self.args or any(a.startswith("-") and a != "-" for a in self.args):
            return super().start()
        total = 0.0
        for a in self.args:
            m = _SLEEP_RX.match(a)
            if not m:
                self.errorWrite(f"sleep: invalid time interval ‘{a}’\nTry 'sleep --help' for more information.\n")
                self.exit(1)
                return
            v = float("inf") if m.group(2) else float(m.group(1))
            total += v * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(3).lower()]
        self.callLater(min(total, 86400 * 365), self.exit)


import gzip as _gzm  # noqa: E402
import zlib as _zlib  # noqa: E402

from cowrie.commands import sysextra as _SX  # noqa: E402


def _gz_header_len(d: bytes) -> int:
    """Bytes of gzip header + 8-byte trailer, as gzip -l subtracts them."""
    if len(d) < 10:
        return 18
    flg = d[3]
    i = 10
    if flg & 4 and len(d) >= i + 2:
        i += 2 + int.from_bytes(d[i:i + 2], "little")
    for bit in (8, 16):
        if flg & bit:
            j = d.find(b"\0", i)
            i = (j + 1) if j >= 0 else len(d)
    if flg & 2:
        i += 2
    return i + 8


def _gz_ratio(comp: int, raw: int, hdr: int) -> str:
    """gzip 1.12 display_ratio(): "%5.1f%%" of the bytes saved, header and trailer not counted."""
    num = raw - (comp - hdr)
    return f"{(100.0 * num / raw) if raw else 0.0:5.1f}%"


def _gz_decode(d: bytes):
    """-> (data, error) ; error is 'format' | 'eof' | 'crc' | None."""
    if d[:2] != b"\x1f\x8b":
        return None, "format"
    try:
        return _gzm.decompress(d), None
    except EOFError:
        return None, "eof"
    except (_gzm.BadGzipFile, _zlib.error, OSError) as e:
        return None, "crc" if "CRC" in str(e) or "length" in str(e) else "format"


class Command_gzip(_SX.Command_gzip):
    """sysextra's gzip plus: -t (implies -d, silent on success), -l with gzip's real ratio, -f passthrough of
    non-gzip input when decompressing to stdout (`zcat -f`, `gzip -cdf`)."""

    def _flags(self):
        sh, lg, names, i = set(), set(), [], 0
        a = list(self.args)
        while i < len(a):
            x = a[i]
            if x == "--":
                names += a[i + 1:]
                break
            if x.startswith("--"):
                lg.add(x[2:].split("=", 1)[0])
            elif x.startswith("-") and len(x) > 1:
                sh |= set(x[1:])
            else:
                names.append(x)
            i += 1
        return sh, lg, names

    def run(self):
        sh, lg, names = self._flags()
        if "V" in sh or "h" in sh or lg & {"version", "help"} or sh - set("cdfhklLnNqrStvV123456789"):
            return super().run()
        dec = self.mode in ("d", "zc") or "d" in sh or lg & {"decompress", "uncompress"}
        toout = self.mode == "zc" or "c" in sh or lg & {"stdout", "to-stdout"}
        force = "f" in sh or "force" in lg
        quiet = "q" in sh or "quiet" in lg
        if "l" in sh or "list" in lg:
            return self.do_list(names, "v" in sh or "verbose" in lg)
        if "t" in sh or "test" in lg:
            return self.do_test(names, quiet)
        if dec and toout and force:
            return self.do_cat(names, quiet)
        return super().run()

    def _inputs(self, names):
        if not names:
            names = ["-"]
        for nm in names:
            if nm == "-":
                yield "stdin", bytes(self.input_data or b"")
                continue
            p = self.ap(nm)
            if not self.fs.exists(p):
                if not nm.endswith(".gz") and self.fs.exists(p + ".gz"):
                    yield nm + ".gz", self.read(p + ".gz") or b""
                    continue
                self.errorWrite(f"{self.cmd_name}: {nm}: No such file or directory\n")
                self.exit_code = 1
                continue
            if self.fs.isdir(p):
                self.errorWrite(f"{self.cmd_name}: {nm} is a directory -- ignored\n")
                self.exit_code = max(self.exit_code or 0, 2)
                continue
            yield nm, self.read(p) or b""

    def _err(self, nm, kind, quiet=False):
        msg = {"format": "not in gzip format", "eof": "unexpected end of file",
               "crc": "invalid compressed data--crc error"}[kind]
        if kind == "format" and quiet:
            pass
        self.errorWrite(f"{self.cmd_name}: {nm}: {msg}\n")
        self.exit_code = 1

    def do_test(self, names, quiet):
        for nm, d in self._inputs(names):
            out, err = _gz_decode(d)
            if err:
                self._err(nm, err, quiet)
        return None

    def do_cat(self, names, quiet):
        for nm, d in self._inputs(names):
            if d[:2] != b"\x1f\x8b":
                self.writeBytes(d)
                continue
            out, err = _gz_decode(d)
            if err:
                self._err(nm, err, quiet)
                continue
            self.writeBytes(out)
        return None

    def do_list(self, names, verbose):
        hdr_done = False
        tot_c = tot_u = n = 0
        for nm, d in self._inputs(names):
            out, err = _gz_decode(d)
            if err:
                self._err(nm, err)
                continue
            if not hdr_done:
                self.write("         compressed        uncompressed  ratio uncompressed_name\n")
                hdr_done = True
            hl = _gz_header_len(d)
            uname = "stdout" if nm == "stdin" else nm[:-3] if nm.endswith(".gz") else nm[:-4] + ".tar" if nm.endswith(".tgz") else nm
            self.write(f"{len(d):>19} {len(out):>19} {_gz_ratio(len(d), len(out), hl)} {uname}\n")
            tot_c += len(d)
            tot_u += len(out)
            n += 1
        if n > 1:
            self.write(f"{tot_c:>19} {tot_u:>19} {_gz_ratio(tot_c, tot_u, 18 * n)} (totals)\n")
        return None


class Command_gunzip(Command_gzip):
    cmd_name = "gunzip"
    mode = "d"


class Command_zcat(Command_gzip):
    cmd_name = "zcat"
    mode = "zc"


import lzma as _lzma  # noqa: E402


def _xz_nice(n: int) -> str:
    """xz -l size column: '1,234 B' / '23.3 KiB' / '101.6 MiB'."""
    if n < 10000:
        return f"{n:,} B"
    v, u = float(n), 0
    for u, name in enumerate(("KiB", "MiB", "GiB", "TiB"), 1):
        v = n / 1024 ** u
        if v < 10000 or name == "TiB":
            return f"{v:,.1f} {name}"
    return f"{n:,} B"


class Command_xz(_SX.Base):
    """round 9: xz-utils 5.4.1 (now in dpkg -l): xz / unxz / xzcat / lzma / unlzma / lzcat on real lzma data."""
    cmd_name = "xz"
    mode = "z"

    def run(self):
        sh, lg, names, a, i = set(), set(), [], list(self.args), 0
        while i < len(a):
            x = a[i]
            if x == "--":
                names += a[i + 1:]
                break
            if x.startswith("--"):
                lg.add(x[2:].split("=", 1)[0])
            elif x.startswith("-") and len(x) > 1:
                sh |= set(x[1:])
                if x[-1] == "T" and i + 1 < len(a):
                    i += 1
            else:
                names.append(x)
            i += 1
        sh -= set("0123456789eT")
        if "V" in sh or "version" in lg:
            self.write("xz (XZ Utils) 5.4.1\nliblzma 5.4.1\n")
            return
        if "h" in sh or "H" in sh or "help" in lg:
            self.write("Usage: xz [OPTION]... [FILE]...\nCompress or decompress FILEs in the .xz format.\n\n"
                       "  -z, --compress      force compression\n  -d, --decompress    force decompression\n"
                       "  -t, --test          test compressed file integrity\n  -l, --list          list information about .xz files\n"
                       "  -k, --keep          keep (don't delete) input files\n  -f, --force         force overwrite of output file and (de)compress links\n"
                       "  -c, --stdout        write to standard output and don't delete input files\n"
                       "  -0 ... -9           compression preset; default is 6; take compressor *and*\n"
                       "                      decompressor memory usage into account before using 7-9!\n"
                       "  -e, --extreme       try to improve compression ratio by using more CPU time;\n"
                       "                      does not affect decompressor memory requirements\n"
                       "  -T, --threads=NUM   use at most NUM threads; the default is 1; set to 0\n"
                       "                      to use as many threads as there are processor cores\n"
                       "  -q, --quiet         suppress warnings; specify twice to suppress errors too\n"
                       "  -v, --verbose       be verbose; specify twice for even more verbose\n"
                       "  -h, --help          display this short help and exit\n  -H, --long-help     display the long help (lists also the advanced options)\n"
                       "  -V, --version       display the version number and exit\n\n"
                       "With no FILE, or when FILE is -, read standard input.\n\n"
                       "Report bugs to <xz@tukaani.org> (in English or Finnish).\nXZ Utils home page: <https://tukaani.org/xz/>\n")
            return
        bad = sh - set("zdtlkfcqvS")
        if bad:
            self.errorWrite(f"{self.cmd_name}: invalid option -- '{sorted(bad)[0]}'\n{self.cmd_name}: Try `{self.cmd_name} --help' for more information.\n")
            self.exit_code = 1
            return
        dec = self.mode in ("d", "c") or "d" in sh or lg & {"decompress", "uncompress"}
        if "z" in sh or "compress" in lg:
            dec = False
        toout = self.mode == "c" or "c" in sh or lg & {"stdout", "to-stdout"}
        keep = "k" in sh or "keep" in lg
        force = "f" in sh or "force" in lg
        if "l" in sh or "list" in lg:
            return self.do_list(names)
        test = "t" in sh or "test" in lg
        if not names or names == ["-"]:
            data = bytes(self.input_data or b"")
            if getattr(self, "has_pty", False) and not self.input_data and not force:
                self.errorWrite(f"{self.cmd_name}: Compressed data cannot be {'read from' if dec or test else 'written to'} a terminal\n")
                self.exit_code = 1
                return
            if dec or test:
                try:
                    out = _lzma.decompress(data)
                except _lzma.LZMAError:
                    self.errorWrite(f"{self.cmd_name}: (stdin): File format not recognized\n")
                    self.exit_code = 1
                    return
                if not test:
                    self.writeBytes(out)
            else:
                self.writeBytes(_lzma.compress(data, format=_lzma.FORMAT_ALONE if self.cmd_name == "lzma" else _lzma.FORMAT_XZ))
            return
        for nm in names:
            p = self.ap(nm)
            if not self.fs.exists(p):
                self.errorWrite(f"{self.cmd_name}: {nm}: No such file or directory\n")
                self.exit_code = 1
                continue
            if self.fs.isdir(p):
                self.errorWrite(f"{self.cmd_name}: {nm}: Is a directory, skipping\n")
                self.exit_code = max(self.exit_code or 0, 2)
                continue
            data = self.read(p) or b""
            node = self.node(p)
            if dec or test:
                if not test and not toout and not nm.endswith((".xz", ".txz", ".lzma", ".tlz")):
                    self.errorWrite(f"{self.cmd_name}: {nm}: Filename has an unknown suffix, skipping\n")
                    self.exit_code = max(self.exit_code or 0, 2)
                    continue
                try:
                    out = _lzma.decompress(data)
                except _lzma.LZMAError as e:
                    msg = "Unexpected end of input" if data[:6] == b"\xfd7zXZ\x00" and "end" in str(e).lower() else \
                        "Compressed data is corrupt" if data[:6] == b"\xfd7zXZ\x00" else "File format not recognized"
                    self.errorWrite(f"{self.cmd_name}: {nm}: {msg}\n")
                    self.exit_code = 1
                    continue
                if test:
                    continue
                if toout:
                    self.writeBytes(out)
                    continue
                dst = nm[:-3] if nm.endswith(".xz") else nm[:-5] if nm.endswith(".lzma") else nm[:-4] + ".tar"
                if not self._may_write(p):
                    self.errorWrite(f"{self.cmd_name}: {dst}: Permission denied\n")
                    self.exit_code = 1
                    continue
                self.put_file(self.ap(dst), out, node[F.A_MODE])
                if not keep:
                    self.fs.remove(p)
            else:
                if nm.endswith((".xz", ".txz")) and not force and not toout:
                    self.errorWrite(f"{self.cmd_name}: {nm}: File already has `.xz' suffix, skipping\n")
                    self.exit_code = max(self.exit_code or 0, 2)
                    continue
                out = _lzma.compress(data, format=_lzma.FORMAT_XZ, check=_lzma.CHECK_CRC64)
                if toout:
                    self.writeBytes(out)
                    continue
                if not self._may_write(p):
                    self.errorWrite(f"{self.cmd_name}: {nm}.xz: Permission denied\n")
                    self.exit_code = 1
                    continue
                self.put_file(self.ap(nm + ".xz"), out, node[F.A_MODE])
                if not keep:
                    self.fs.remove(p)

    def _may_write(self, p):
        perm = getattr(self.fs, "perm", None)
        if perm is None:
            return True
        try:
            return perm(p.rsplit("/", 1)[0] or "/", "w")
        except Exception:
            return True

    def do_list(self, names):
        if not names:
            self.errorWrite(f"{self.cmd_name}: --list does not support reading from standard input\n")
            self.exit_code = 1
            return
        rows, tc, tu = [], 0, 0
        for nm in names:
            p = self.ap(nm)
            d = self.read(p) if self.fs.exists(p) and not self.fs.isdir(p) else None
            if d is None:
                self.errorWrite(f"{self.cmd_name}: {nm}: No such file or directory\n")
                self.exit_code = 1
                continue
            try:
                out = _lzma.decompress(d, format=_lzma.FORMAT_XZ)
            except _lzma.LZMAError:
                self.errorWrite(f"{self.cmd_name}: {nm}: File format not recognized\n")
                self.exit_code = 1
                continue
            chk = {0: "None", 1: "CRC32", 4: "CRC64", 10: "SHA-256"}.get(d[7] & 0x0f if len(d) > 7 else 4, "Unknown-" + str(d[7] & 0x0f))
            rows.append((nm, len(d), len(out), chk))
            tc += len(d)
            tu += len(out)
        if not rows:
            return
        self.write("Strms  Blocks   Compressed Uncompressed  Ratio  Check   Filename\n")
        for nm, c, u, chk in rows:
            ratio = f"{c / u:.3f}" if u else "---"
            self.write(f"{1:>5} {1:>7} {_xz_nice(c):>12} {_xz_nice(u):>12}  {ratio:>5}  {chk:<7} {nm}\n")
        if len(rows) > 1:
            ratio = f"{tc / tu:.3f}" if tu else "---"
            self.write("-" * 79 + "\n")
            self.write(f"{len(rows):>5} {len(rows):>7} {_xz_nice(tc):>12} {_xz_nice(tu):>12}  {ratio:>5}  {rows[0][3]:<7} {len(rows):>5} files\n")


class Command_unxz(Command_xz):
    cmd_name = "unxz"
    mode = "d"


class Command_xzcat(Command_xz):
    cmd_name = "xzcat"
    mode = "c"


class Command_lzma(Command_xz):
    cmd_name = "lzma"


class Command_unlzma(Command_xz):
    cmd_name = "unlzma"
    mode = "d"


class Command_lzcat(Command_xz):
    cmd_name = "lzcat"
    mode = "c"


from cowrie.commands.cat import Command_cat as _StockCat  # noqa: E402

_CAT_LONG = {"show-all": "A", "number-nonblank": "b", "show-ends": "E", "number": "n", "squeeze-blank": "s",
             "show-tabs": "T", "show-nonprinting": "v", "help": "help", "version": "version"}
CAT_VERSION = """cat (GNU coreutils) 9.1
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Torbjorn Granlund and Richard M. Stallman.
"""


def _vis(b: int, tabs: bool) -> bytes:
    if b == 9:
        return b"^I" if tabs else b"\t"
    if b == 10:
        return b"\n"
    out = b""
    if b >= 128:
        out = b"M-"
        b -= 128
    if b < 32:
        return out + b"^" + bytes([b + 64])
    if b == 127:
        return out + b"^?"
    return out + bytes([b])


_VIS_T = [_vis(i, True) for i in range(256)]
_VIS_N = [_vis(i, False) for i in range(256)]


class Command_cat(_StockCat):
    """GNU cat 9.1 options: -A -b -e -E -n -s -t -T -u -v and the long forms (stock only did -n)."""

    def start(self) -> None:
        fl = set()
        files = []
        args = list(self.args)
        i = 0
        while i < len(args):
            a = args[i]
            i += 1
            if a == "--":
                files += args[i:]
                break
            if a.startswith("--") and len(a) > 2:
                key = a[2:]
                hits = [k for k in _CAT_LONG if k.startswith(key)]
                if key in _CAT_LONG:
                    hits = [key]
                if len(hits) != 1:
                    if hits:
                        self.errorWrite(f"cat: option '{a}' is ambiguous; possibilities:" +
                                        "".join(f" '--{h}'" for h in hits) + "\n")
                    else:
                        self.errorWrite(f"cat: unrecognized option '{a}'\n")
                    self.errorWrite("Try 'cat --help' for more information.\n")
                    self.exit(1)
                    return
                fl.add(_CAT_LONG[hits[0]])
                continue
            if a.startswith("-") and len(a) > 1:
                for ch in a[1:]:
                    if ch not in "AbeEnstTuv":
                        self.errorWrite(f"cat: invalid option -- '{ch}'\nTry 'cat --help' for more information.\n")
                        self.exit(1)
                        return
                    fl.add(ch)
                continue
            files.append(a)
        if "help" in fl:
            self.help()
            self.exit()
            return
        if "version" in fl:
            self.write(CAT_VERSION)
            self.exit()
            return
        if "A" in fl:
            fl |= set("vET")
        if "e" in fl:
            fl |= set("vE")
        if "t" in fl:
            fl |= set("vT")
        self.hh_fl = fl & set("bEnsTv")
        if "b" in self.hh_fl:
            self.hh_fl.discard("n")
        self.hh_prev_blank = False
        self.hh_at_bol = True
        self.number = bool(self.hh_fl)
        self.args = ("--", *files) if files else ()
        super().start()

    def output(self, inb: bytes | None) -> None:
        fl = getattr(self, "hh_fl", None)
        if inb is None:
            return
        if not fl:
            return self.writeBytes(inb)
        tab = _VIS_T if "T" in fl else _VIS_N
        out = []
        for line in inb.splitlines(keepends=True):
            nl = line.endswith(b"\n")
            body = line[:-1] if nl else line
            if self.hh_at_bol:
                blank = nl and not body
                if "s" in fl and blank and self.hh_prev_blank:
                    continue
                self.hh_prev_blank = blank
                if "n" in fl or ("b" in fl and not blank):
                    out.append(f"{self.linenumber:>6}\t".encode())
                    self.linenumber += 1
            if "v" in fl:
                body = b"".join(tab[c] for c in body)
            elif "T" in fl:
                body = body.replace(b"\t", b"^I")
            out.append(body)
            if nl:
                out.append(b"$\n" if "E" in fl else b"\n")
            self.hh_at_bol = nl
        self.writeBytes(b"".join(out))


_DD_MULT = {"c": 1, "w": 2, "b": 512, "": 1, "K": 1024, "kB": 1000, "KB": 1000, "KiB": 1024, "k": 1024}
for _i, _l in enumerate("MGTPEZY", start=2):
    _DD_MULT[_l] = 1024 ** _i
    _DD_MULT[_l + "B"] = 1000 ** _i
    _DD_MULT[_l + "iB"] = 1024 ** _i
_DD_INFINITE = {"/dev/zero": 1.4e9, "/dev/full": 1.4e9, "/dev/urandom": 3.1e8, "/dev/random": 3.1e8}
_DD_SINKS = {"/dev/null", "/dev/zero", "/dev/full"}


def _dd_num(s: str) -> int | None:
    total = 1
    for part in s.split("x"):
        m = re.fullmatch(r"(\d+)([a-zA-Z]*)", part)
        if not m or m.group(2) not in _DD_MULT:
            return None
        total *= int(m.group(1)) * _DD_MULT[m.group(2)]
    return total


def _human(n: float, base: int) -> str:
    """coreutils human_readable(autoscale|round_to_nearest|SI|B): one decimal below 10, else whole."""
    units = ["", "k", "M", "G", "T", "P", "E"] if base == 1000 else ["", "Ki", "Mi", "Gi", "Ti", "Pi", "Ei"]
    if base == 1024:
        units[1] = "Ki"
    i = 0
    while n >= base and i < len(units) - 1:
        n /= base
        i += 1
    if i == 0:
        return f"{int(round(n))} B"
    if base == 1000 and i == 1:
        u = "kB"
    else:
        u = units[i] + "B"
    if round(n, 1) < 10:
        return f"{round(n, 1):.1f} {u}"
    return f"{int(round(n))} {u}"


class Command_dd(_SX.Base):
    """GNU dd 9.1: copies real bytes (if/of/bs/ibs/obs/count/skip/seek/conv/iflag/oflag/status) and prints the three
    statistics lines; endless sources without count= run until ^C."""
    cmd_name = "dd"

    def run(self):
        o = {"ibs": 512, "obs": 512}
        conv, iflag, oflag = set(), set(), set()
        self.status = ""
        for a in self.args:
            if a in ("--help", "--version"):
                if a == "--version":
                    self.write("dd (GNU coreutils) 9.1\nCopyright (C) 2022 Free Software Foundation, Inc.\n"
                               "License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n"
                               "This is free software: you are free to change and redistribute it.\n"
                               "There is NO WARRANTY, to the extent permitted by law.\n\n"
                               "Written by Paul Rubin, David MacKenzie, and Stuart Kemp.\n")
                else:
                    self.write("Usage: dd [OPERAND]...\n  or:  dd OPTION\nCopy a file, converting and formatting "
                               "according to the operands.\n\n  bs=BYTES        read and write up to BYTES bytes at a time "
                               "(default: 512);\n                  overrides ibs and obs\n  cbs=BYTES       convert BYTES "
                               "bytes at a time\n  conv=CONVS      convert the file as per the comma separated symbol list\n"
                               "  count=N         copy only N input blocks\n  ibs=BYTES       read up to BYTES bytes at a time "
                               "(default: 512)\n  if=FILE         read from FILE instead of stdin\n  iflag=FLAGS     read as "
                               "per the comma separated symbol list\n  obs=BYTES       write BYTES bytes at a time (default: "
                               "512)\n  of=FILE         write to FILE instead of stdout\n  oflag=FLAGS     write as per the "
                               "comma separated symbol list\n  seek=N          (or oseek=N) skip N obs-sized output blocks\n"
                               "  skip=N          (or iseek=N) skip N ibs-sized input blocks\n  status=LEVEL    The LEVEL of "
                               "information to print to stderr;\n                  'none' suppresses everything but error "
                               "messages,\n                  'noxfer' suppresses the final transfer statistics,\n"
                               "                  'progress' shows periodic transfer statistics\n\n"
                               "Full documentation <https://www.gnu.org/software/coreutils/dd>\n"
                               "or available locally via: info '(coreutils) dd invocation'\n")
                return None
            if "=" not in a:
                self.errorWrite(f"dd: unrecognized operand ‘{a}’\nTry 'dd --help' for more information.\n")
                self.exit_code = 1
                return None
            k, v = a.split("=", 1)
            if k in ("bs", "ibs", "obs", "cbs", "count", "skip", "seek", "iseek", "oseek"):
                n = _dd_num(v)
                if n is None or (k in ("bs", "ibs", "obs", "cbs") and n == 0):
                    self.errorWrite(f"dd: invalid number: ‘{v}’\n")
                    self.exit_code = 1
                    return None
                if k == "bs":
                    o["ibs"] = o["obs"] = n
                else:
                    o[{"iseek": "skip", "oseek": "seek"}.get(k, k)] = n
            elif k in ("if", "of"):
                o[k] = v
            elif k in ("conv", "iflag", "oflag"):
                ok = {"conv": {"ascii", "ebcdic", "ibm", "block", "unblock", "lcase", "ucase", "sparse", "swab", "sync",
                               "excl", "nocreat", "notrunc", "noerror", "fdatasync", "fsync"},
                      "iflag": {"append", "direct", "directory", "dsync", "sync", "fullblock", "nonblock", "noatime",
                                "nocache", "noctty", "nofollow", "count_bytes", "skip_bytes", "binary", "text"},
                      "oflag": {"append", "direct", "directory", "dsync", "sync", "nonblock", "noatime", "nocache",
                                "noctty", "nofollow", "seek_bytes", "binary", "text"}}[k]
                for x in v.split(","):
                    if x not in ok:
                        what = "conversion" if k == "conv" else "input flag" if k == "iflag" else "output flag"
                        self.errorWrite(f"dd: invalid {what}: ‘{x}’\nTry 'dd --help' for more information.\n")
                        self.exit_code = 1
                        return None
                {"conv": conv, "iflag": iflag, "oflag": oflag}[k].update(v.split(","))
            elif k == "status":
                if v not in ("none", "noxfer", "progress"):
                    self.errorWrite(f"dd: invalid status level: ‘{v}’\nTry 'dd --help' for more information.\n")
                    self.exit_code = 1
                    return None
                self.status = v
            else:
                self.errorWrite(f"dd: unrecognized operand ‘{a}’\nTry 'dd --help' for more information.\n")
                self.exit_code = 1
                return None
        ibs, obs = o["ibs"], o["obs"]
        self.t0 = time.time()
        src = o.get("if")
        rate = 2.0e9
        endless = False
        if src is None:
            data = bytes(self.input_data or b"")
            rate = 4.0e8
        else:
            p = self.ap(src)
            if p in _DD_INFINITE:
                endless = True
                rate = _DD_INFINITE[p]
                data = None
            else:
                if self.fs.exists(p) and self.fs.isdir(p):
                    data = b""
                else:
                    try:
                        data = bytes(self.fs.file_contents(p) or b"")
                    except Exception:
                        why = "Permission denied" if getattr(self.fs, "denied", None) else "No such file or directory"
                        self.errorWrite(f"dd: failed to open ‘{src}’: {why}\n")
                        self.exit_code = 1
                        return None
        dst = o.get("of")
        dpath = self.ap(dst) if dst else None
        if dpath and dpath not in _DD_SINKS and dpath not in ("/dev/stdout", "/dev/stderr"):
            parent = posixpath.dirname(dpath) or "/"
            if self.fs.exists(dpath) and self.fs.isdir(dpath):
                self.errorWrite(f"dd: failed to open ‘{dst}’: Is a directory\n")
                self.exit_code = 1
                return None
            if dpath.startswith(("/dev/", "/proc/", "/sys/")) and not self.is_root:
                self.errorWrite(f"dd: failed to open ‘{dst}’: Permission denied\n")
                self.exit_code = 1
                return None
            if not self.fs.exists(parent) or not self.fs.isdir(parent):
                self.errorWrite(f"dd: failed to open ‘{dst}’: No such file or directory\n")
                self.exit_code = 1
                return None
            target = dpath if self.fs.exists(dpath) else parent
            perm = getattr(self.fs, "perm", None)
            if perm is not None and not perm(target, "w"):
                self.errorWrite(f"dd: failed to open ‘{dst}’: Permission denied\n")
                self.exit_code = 1
                return None
        count = o.get("count")
        skip = o.get("skip", 0) * (1 if "skip_bytes" in iflag else ibs)
        if count is not None and "count_bytes" in iflag:
            cbytes = count
        elif count is not None:
            cbytes = count * ibs
        else:
            cbytes = None
        if endless and cbytes is None:
            # runs until interrupted, like the real thing
            self.hh_endless = (rate, ibs, obs, dpath)
            return True
        if endless:
            data = bytes(cbytes) if self.ap(src) in ("/dev/zero", "/dev/full") else random.randbytes(min(cbytes, 64 << 20))
            if len(data) < cbytes:
                data = (data * (cbytes // max(len(data), 1) + 1))[:cbytes]
        else:
            data = data[skip:]
            if cbytes is not None:
                data = data[:cbytes]
        n_full_in, part_in = divmod(len(data), ibs)
        part_in = 1 if part_in else 0
        if "sync" in conv and part_in:
            data += b"\0" * (ibs - len(data) % ibs)
            n_full_in, part_in = n_full_in + 1, 0
        if "ucase" in conv:
            data = data.upper()
        if "lcase" in conv:
            data = data.lower()
        if "swab" in conv:
            ba = bytearray(data)
            ba[0:len(ba) - 1:2], ba[1::2] = ba[1::2], ba[0:len(ba) - 1:2]
            data = bytes(ba)
        n_full_out, part_out = divmod(len(data), obs)
        part_out = 1 if part_out else 0
        if dpath is None or dpath == "/dev/stdout":
            self.writeBytes(data)
        elif dpath == "/dev/stderr":
            self.errorWrite(data.decode("utf-8", "replace"))
        elif dpath not in _DD_SINKS:
            seek = o.get("seek", 0) * (1 if "seek_bytes" in oflag else obs)
            old = (self.read(dpath) or b"") if self.fs.exists(dpath) else b""
            if "append" in oflag:
                new = old + data
            else:
                base = old[:seek] + b"\0" * max(0, seek - len(old))
                new = base + data
                if "notrunc" in conv:
                    new += old[len(new):]
            nd = self.node(dpath)
            mode = nd[F.A_MODE] if nd else 0o100644
            self.put_file(dpath, new[:64 << 20], mode)
            nd = self.node(dpath)
            if nd is not None:
                nd[F.A_SIZE] = len(new)
                nd[F.A_CTIME] = time.time()
        total = len(data)
        delay = total / rate
        self.hh_stats = (n_full_in, part_in, n_full_out, part_out, total, delay)
        if delay > 0.05:
            self.callLater(min(delay, 120), self.finish)
            return True
        self.finish()
        return True

    def stats_text(self, fin, pin, fout, pout, total, secs) -> str:
        if self.status == "none":
            return ""
        s = f"{fin}+{pin} records in\n{fout}+{pout} records out\n"
        if self.status == "noxfer":
            return s
        secs = max(secs, 0.000004 + random.random() * 0.00004)
        if total == 1:
            head = "1 byte copied"
        elif total < 1000:
            head = f"{total} bytes copied"
        elif total < 1024:
            head = f"{total} bytes ({_human(total, 1000)}) copied"
        else:
            head = f"{total} bytes ({_human(total, 1000)}, {_human(total, 1024)}) copied"
        return s + f"{head}, {secs:g} s, {_human(total / secs, 1000)}/s\n"

    def finish(self) -> None:
        fin, pin, fout, pout, total, delay = self.hh_stats
        el = delay + 0.00003 + random.random() * 0.00012
        self.errorWrite(self.stats_text(fin, pin, fout, pout, total, el))
        self.exit()

    def handle_CTRL_C(self) -> None:
        e = getattr(self, "hh_endless", None)
        if e is None:
            return super().handle_CTRL_C()
        rate, ibs, obs, dpath = e
        el = max(time.time() - self.t0, 0.01)
        total = int(el * rate * (0.97 + random.random() * 0.05))
        total -= total % ibs
        self.write("^C")
        self.errorWrite(self.stats_text(total // ibs, 0, total // obs, 1 if total % obs else 0, total, el))
        self.exit(130)


from cowrie.commands import curl as _curlmod  # noqa: E402
from cowrie.commands import wget as _wgetmod  # noqa: E402

CURL_VERSION = (
    "curl 7.88.1 (x86_64-pc-linux-gnu) libcurl/7.88.1 OpenSSL/3.0.11 zlib/1.2.13 brotli/1.0.9 zstd/1.5.4 "
    "libidn2/2.3.3 libpsl/0.21.2 (+libidn2/2.3.3) libssh2/1.10.0 nghttp2/1.52.0 librtmp/2.3 OpenLDAP/2.5.13\n"
    "Release-Date: 2023-02-20, security patched: 7.88.1-10+deb12u5\n"
    "Protocols: dict file ftp ftps gopher gophers http https imap imaps ldap ldaps mqtt pop3 pop3s rtmp rtsp scp sftp "
    "smb smbs smtp smtps telnet tftp\n"
    "Features: alt-svc AsynchDNS brotli GSS-API HSTS HTTP2 HTTPS-proxy IDN IPv6 Kerberos Largefile libz NTLM NTLM_WB "
    "PSL SPNEGO SSL threadsafe TLS-SRP UnixSockets zstd\n")
CURL_HELP = """Usage: curl [options...] <url>
 -d, --data <data>          HTTP POST data
 -f, --fail                 Fail fast with no output on HTTP errors
 -h, --help <category>      Get help for commands
 -i, --include              Include protocol response headers in the output
 -o, --output <file>        Write to file instead of stdout
 -O, --remote-name          Write output to a file named as the remote file
 -s, --silent               Silent mode
 -T, --upload-file <file>   Transfer local FILE to destination
 -u, --user <user:password> Server user and password
 -A, --user-agent <name>    Send User-Agent <name> to server
 -v, --verbose              Make the operation more talkative
 -V, --version              Show version number and quit

This is not the full help, this menu is stripped into categories.
Use "--help category" to get an overview of all categories.
For all options use the manual or "--help all".
"""
_CURL_SHORT_ARG = set("AbcdDeEFHKmoPQrtTuUwxXyYzC")
_CURL_SHORT_FLAG = set("LsSfkvVIOiq#gGN46jlnRZ0123aBMpJ")
_CURL_LONG_ARG = {
    "data", "data-raw", "data-binary", "data-urlencode", "data-ascii", "user-agent", "header", "request", "output",
    "url", "max-time", "connect-timeout", "user", "referer", "cookie", "cookie-jar", "proxy", "retry", "write-out",
    "upload-file", "form", "form-string", "range", "continue-at", "cacert", "capath", "cert", "key", "interface",
    "dns-servers", "resolve", "limit-rate", "max-filesize", "output-dir", "retry-delay", "retry-max-time",
    "speed-limit", "speed-time", "config", "proxy-user", "max-redirs", "connect-to", "ciphers", "oauth2-bearer",
    "unix-socket", "local-port", "keepalive-time", "expect100-timeout", "dump-header", "trace", "trace-ascii",
    "stderr", "socks5", "socks5-hostname", "socks4", "socks4a", "preproxy", "noproxy", "proto", "proto-redir"}
_CURL_LONG_FLAG = {
    "location", "silent", "show-error", "fail", "insecure", "verbose", "head", "include", "remote-name", "compressed",
    "progress-bar", "no-progress-meter", "ipv4", "ipv6", "globoff", "http1.0", "http1.1", "http2", "http2-prior-knowledge",
    "tcp-nodelay", "create-dirs", "remote-name-all", "location-trusted", "fail-with-body", "raw", "no-buffer",
    "no-keepalive", "ssl", "ssl-reqd", "tlsv1", "tlsv1.0", "tlsv1.1", "tlsv1.2", "tlsv1.3", "get", "path-as-is",
    "digest", "basic", "anyauth", "ntlm", "negotiate", "version", "help", "manual", "remote-time", "junk-session-cookies",
    "disable", "no-sessionid", "retry-connrefused", "retry-all-errors", "fail-early", "styled-output", "no-styled-output",
    "list-only", "append", "ftp-pasv", "proxytunnel", "suppress-connect-headers", "xattr", "remote-header-name"}


# ================================================================== OCI instance metadata (round 10b)
# curl/wget to 169.254.169.254 never leave the box: the answers are built here from the persona (fake fs
# /var/lib/cloud/data/instance-id, hostname, mark's authorized_keys). Shapes follow the real OCI IMDS: /opc/v2/*
# needs `Authorization: Bearer Oracle` (else nginx-style 403), v1 is disabled on this tenancy (404), leaves are
# application/octet-stream without a newline, dicts/lists are JSON (indent 2, sorted keys, no newline).
import base64 as _b64  # noqa: E402
import datetime as _dt  # noqa: E402
import hashlib as _hl  # noqa: E402
import json as _json  # noqa: E402
import uuid as _uuid  # noqa: E402
from email.utils import formatdate as _httpdate  # noqa: E402

IMDS_IP = "169.254.169.254"
_IMDS_CERTS: dict = {}
_IMDS_CACHE: dict = {}


def _imds_url(url: str):
    """(scheme, port, path, query) when `url` points at the metadata address, else None."""
    m = re.match(r"^(?:([A-Za-z][A-Za-z0-9+.-]*)://)?(?:[^@/]*@)?(\[[^\]]*\]|[^/:?#]*)(?::(\d*))?([^?#]*)(\?[^#]*)?", url)
    if not m:
        return None
    host = m.group(2).strip("[]").lower().rstrip(".")
    if host != IMDS_IP:
        return None
    scheme = (m.group(1) or "http").lower()
    port = int(m.group(3)) if m.group(3) else (443 if scheme == "https" else 80)
    return scheme, port, m.group(4) or "/", m.group(5) or ""


def _imds_b32(tag: str, host: str, n: int) -> str:
    return _b64.b32encode(_hl.sha256((tag + host).encode()).digest() * 2).decode().lower()[:n]


def _imds_fsread(cmd, path: str) -> str:
    try:
        d = cmd.fs.file_contents(path)
        return (d.decode("utf-8", "replace") if isinstance(d, bytes) else str(d or "")).strip()
    except Exception:
        return ""


def _imds_data(cmd) -> dict:
    host = str(getattr(cmd.protocol, "hostname", "") or "bkp-node-04")
    iid = _imds_fsread(cmd, "/var/lib/cloud/data/instance-id")
    if not iid.startswith("ocid1.instance."):
        iid = "ocid1.instance.oc1.eu-amsterdam-1.an" + _imds_b32("ocid", host, 58)
    tenancy = "ocid1.tenancy.oc1..aaaaaaaa" + _imds_b32("tenancy", host, 52)
    image = "ocid1.image.oc1.eu-amsterdam-1.aaaaaaaa" + _imds_b32("image", host, 52)
    vnic = "ocid1.vnic.oc1.eu-amsterdam-1.ab" + _imds_b32("vnic", host, 58)
    key = ""
    for ln in _imds_fsread(cmd, "/home/mark/.ssh/authorized_keys").splitlines():
        if ln.strip() and not ln.lstrip().startswith("#"):
            key = ln.strip()
            break
    ip = str(getattr(cmd.protocol, "kippoIP", "") or "10.0.3.81")
    ck = (host, iid, key, ip)
    if _IMDS_CACHE.get("k") == ck:
        return _IMDS_CACHE["v"]
    created = _dt.datetime(2025, 3, 17, 9, 38, 52, 417000, tzinfo=_dt.timezone.utc)
    ad = "".join(c for c in _imds_b32("ad", host, 12) if c.isalpha())[:4].capitalize() or "Qhzs"
    mac = "02:00:17:" + ":".join(_hl.md5(("mac" + host).encode()).hexdigest()[i:i + 2] for i in (0, 2, 4))
    ip = str(getattr(cmd.protocol, "kippoIP", "") or "10.0.3.81")
    if not ip.startswith("10.0.3."):
        ip = "10.0.3.81"
    inst = {
        "agentConfig": {"allPluginsDisabled": False, "managementDisabled": False, "monitoringDisabled": False},
        "availabilityDomain": f"{ad}:eu-amsterdam-1-AD-1",
        "canonicalRegionName": "eu-amsterdam-1",
        "compartmentId": tenancy,
        "definedTags": {"Oracle-Tags": {"CreatedBy": "default/infra-ops",
                                        "CreatedOn": created.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (created.microsecond // 1000)}},
        "displayName": host,
        "faultDomain": "FAULT-DOMAIN-2",
        "hostname": host,
        "id": iid,
        "image": image,
        "metadata": {"ssh_authorized_keys": key} if key else {},
        "ociAdName": "eu-amsterdam-1-ad-1",
        "region": "eu-amsterdam-1",
        "regionInfo": {"realmDomainComponent": "oraclecloud.com", "realmKey": "oc1",
                       "regionIdentifier": "eu-amsterdam-1", "regionKey": "AMS"},
        "shape": "VM.Standard.E2.1.Micro",
        "shapeConfig": {"maxVnicAttachments": 1, "memoryInGBs": 1.0, "networkingBandwidthInGbps": 0.48, "ocpus": 1.0},
        "state": "Running",
        "tenantId": tenancy,
        "timeCreated": int(created.timestamp() * 1000),
    }
    # cloud-init.log on this box logged the instance document as 2312 bytes: a small user_data (the base64
    # cloud-config the instance was launched with) makes the document that size.
    want = 2312
    done = False
    for pad in range(0, 900):
        ud = _IMDS_UD + ("final_message: \"bkp-node provisioned\"" + " " * pad + "\n" if pad else "")
        for who in ("default/opsadmin", "default/infra-ops", "default/netops-bot", "default/infra-admin"):
            trial = dict(inst, metadata=dict(inst["metadata"], user_data=_b64.b64encode(ud.encode()).decode()),
                         definedTags={"Oracle-Tags": dict(inst["definedTags"]["Oracle-Tags"], CreatedBy=who)})
            if len(_imds_dump(trial)) == want:
                inst, done = trial, True
                break
        if done or len(_imds_dump(trial)) > want:
            break
    vnics = [{"macAddr": mac.upper(), "privateIp": ip, "subnetCidrBlock": "10.0.3.0/24",
              "virtualRouterIp": "10.0.3.1", "vlanTag": 3117, "vnicId": vnic}]
    res = {"instance": inst, "vnics": vnics, "host": host, "iid": iid, "tenancy": tenancy}
    _IMDS_CACHE.update(k=ck, v=res)
    return res


_IMDS_UD = """#cloud-config
package_update: true
package_upgrade: true
timezone: Etc/UTC
packages:
  - rsync
  - borgbackup
  - nfs-common
  - unattended-upgrades
users:
  - default
  - name: mark
    groups: [sudo]
    shell: /bin/bash
    sudo: ["ALL=(ALL) NOPASSWD:ALL"]
write_files:
  - path: /etc/sysctl.d/90-backup.conf
    content: |
      vm.swappiness = 10
      fs.inotify.max_user_watches = 524288
runcmd:
  - [ systemctl, enable, --now, unattended-upgrades ]
  - [ mkdir, -p, /srv/backup ]
  - [ chown, "mark:mark", /srv/backup ]
"""


def _imds_dump(v) -> str:
    return _json.dumps(v, indent=2, sort_keys=True, separators=(",", ": "))


def _imds_certs(d: dict) -> dict:
    """identity/: a leaf cert (CN = instance OCID, valid 2 h) under a fake 'PKISVC' intermediate. Generated once
    per process (the 4096-bit key takes a moment), the leaf is renewed when it gets stale."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    now = _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)
    c = _IMDS_CERTS

    def _cn(oid, val):  # OCI's identity certs carry the full OCIDs (longer than X.520's 64-char upper bound)
        import warnings
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                return x509.NameAttribute(oid, val, _validate=False)
        except TypeError:
            return x509.NameAttribute(oid, val[:64])
    if "ikey" not in c:
        c["rootkey"] = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        c["ikey"] = rsa.generate_private_key(public_exponent=65537, key_size=4096)
        ib = now - _dt.timedelta(days=97, hours=5, minutes=13)
        root = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,
                                             f"OCI Instance Identity Root - eu-amsterdam-1 - {int(ib.timestamp()) - 86400 * 400}")])
        c["iname"] = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PKISVC Identity Intermediate eu-amsterdam-1")])
        icert = (x509.CertificateBuilder().subject_name(c["iname"]).issuer_name(root).public_key(c["ikey"].public_key())
                 .serial_number(x509.random_serial_number()).not_valid_before(ib)
                 .not_valid_after(ib + _dt.timedelta(days=365))
                 .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                 .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
                 .sign(c["rootkey"], hashes.SHA256()))
        c["ipem"] = icert.public_bytes(serialization.Encoding.PEM).decode()
    if c.get("leaf_until", now) <= now + _dt.timedelta(minutes=50) or c.get("iid") != d["iid"]:
        lkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        nb = now - _dt.timedelta(minutes=random.randint(3, 40), seconds=random.randint(0, 59))
        subj = x509.Name([_cn(NameOID.COMMON_NAME, d["iid"]),
                          _cn(NameOID.ORGANIZATIONAL_UNIT_NAME, "opc-certtype:instance"),
                          _cn(NameOID.ORGANIZATIONAL_UNIT_NAME, "opc-compartment:" + d["tenancy"]),
                          _cn(NameOID.ORGANIZATIONAL_UNIT_NAME, "opc-instance:" + d["iid"]),
                          _cn(NameOID.ORGANIZATIONAL_UNIT_NAME, "opc-tenant:" + d["tenancy"])])
        leaf = (x509.CertificateBuilder().subject_name(subj).issuer_name(c["iname"]).public_key(lkey.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(nb)
                .not_valid_after(nb + _dt.timedelta(hours=2))
                .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), critical=True)
                .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
                .sign(c["ikey"], hashes.SHA256()))
        c["leaf"] = leaf.public_bytes(serialization.Encoding.PEM).decode()
        c["key"] = lkey.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                      serialization.NoEncryption()).decode()
        c["leaf_until"] = nb + _dt.timedelta(hours=2)
        c["iid"] = d["iid"]
        c["mod"] = nb.timestamp()
    return {"cert.pem": c["leaf"], "intermediate.pem": c["ipem"], "key.pem": c["key"]}


_IMDS_HTML = "<html>\n<head><title>{0}</title></head>\n<body bgcolor=\"white\">\n<center><h1>{0}</h1></center>\n</body>\n</html>\n"


def imds_response(cmd, path: str, headers: dict, need_certs: bool = True):
    """(code, reason, [(header, value)], body bytes) for one request to the emulated metadata service."""
    now = time.time()
    hdr = [("Server", "server"), ("Date", _httpdate(now, usegmt=True))]
    rid = str(_uuid.uuid4())

    def html(code, reason):
        body = _IMDS_HTML.format(f"{code} {reason}").encode()
        return code, reason, hdr + [("Content-Type", "text/html"), ("Content-Length", str(len(body))),
                                    ("Connection", "keep-alive"), ("X-Request-Id", rid)], body
    p = re.sub(r"/{2,}", "/", path or "/")
    if not p.startswith("/opc/v2/") and p != "/opc/v2":
        return html(404, "Not Found")  # /, /opc/, and all of /opc/v1/ (v1 endpoints are disabled here)
    auth = next((v for k, v in headers.items() if k.lower() == "authorization"), None)
    if auth is None or auth.strip() != "Bearer Oracle":
        return html(403, "Forbidden")
    if p == "/opc/v2":
        return html(404, "Not Found")
    if p == "/opc/v2/":
        body = b'<a href="/opc/v2">Moved Permanently</a>.\n\n'
        return 301, "Moved Permanently", hdr + [("Content-Type", "text/html; charset=utf-8"),
                                                ("Content-Length", str(len(body))), ("Connection", "keep-alive"),
                                                ("Location", "/opc/v2"), ("X-Request-Id", rid)], body
    d = _imds_data(cmd)
    parts = [x for x in p[len("/opc/v2/"):].split("/")]
    top, rest = parts[0], [x for x in parts[1:] if x != ""]
    chunked = False
    if top == "instance":
        node = d["instance"]
    elif top == "vnics":
        node = d["vnics"]
    elif top == "identity" and need_certs:
        node = _imds_certs(d)
        chunked = not rest
    else:
        return html(404, "Not Found")
    for k in rest:
        if isinstance(node, dict) and k in node:
            node = node[k]
        elif isinstance(node, list) and k.isdigit() and int(k) < len(node):
            node = node[int(k)]
        else:
            return html(404, "Not Found")
    if isinstance(node, (dict, list)):
        body, ctype = _imds_dump(node).encode(), "application/json"
    else:
        body = (("true" if node else "false") if isinstance(node, bool) else str(node)).encode()
        ctype = "application/octet-stream"
    mod = _IMDS_CERTS.get("mod") if top == "identity" else None
    if mod is None:
        mod = now - (now % 3600) + 1467 if now % 3600 > 1467 else now - (now % 3600) - 2133
    etag = "%x-%d" % (int(_hl.md5(body).hexdigest()[:8], 16), len(body))
    h = hdr + [("Content-Type", ctype)]
    h += [("Transfer-Encoding", "chunked")] if chunked else [("Content-Length", str(len(body)))]
    h += [("Connection", "keep-alive"), ("Etag", etag), ("Last-Modified", _httpdate(mod, usegmt=True)),
          ("X-Request-Id", rid)]
    return 200, "OK", h, body


def _imds_ids(cmd):
    try:
        uid = int(cmd.uid)
    except Exception:
        uid = int(getattr(getattr(cmd.protocol.user, "avatar", None), "uid", 1000) or 0)
    try:
        gid = int(getattr(getattr(cmd.protocol.user, "avatar", None), "gid", uid))
    except Exception:
        gid = uid
    return uid, gid


def _imds_save(cmd, path: str, data: bytes):
    """Write a downloaded file into the fake fs; returns None or an errno text."""
    from cowrie.commands import textfix as _TF
    full = cmd.fs.resolve_path(path, cmd.cwd)
    uid, gid = _imds_ids(cmd)
    parent = posixpath.dirname(full) or "/"
    if not cmd.fs.exists(parent):
        return "No such file or directory"
    if cmd.fs.isdir(full):
        return "Is a directory"
    if uid != 0:
        try:
            ok = cmd.fs.perm(full, "w") if cmd.fs.exists(full) else cmd.fs.perm(full, "c")
        except Exception:
            ok = True
        if not ok:
            return "Permission denied"
    return None if _TF._write_file(cmd.fs, full, data, uid, gid) else "Permission denied"


def _imds_need_thread(path: str) -> bool:
    return bool(re.match(r"^/opc/v2/+identity", path or "")) and "leaf" not in _IMDS_CERTS


def _human_k(n: int) -> str:
    if n < 1024:
        return str(n)
    return f"{n / 1024:.2f}K" if n < 10240 else (f"{n / 1024:.1f}K" if n < 102400 else f"{n // 1024}K")

class Command_curl(_curlmod.Command_curl):
    """curl 7.88.1 front end over the stock downloader: -V/--version, short --help, unknown-option errors,
    -s hides errors unless -S, -f/--fail (22), -w/--write-out, and every common option accepted."""

    def start(self):
        args = list(self.args)
        keep, urls = [], []
        self.hh_silent = self.hh_show = self.hh_fail = False
        self.hh_w = None
        self.hh_code = 0
        self.hh_t0 = time.time()
        self.hh_hdrs, self.hh_flags, self.hh_o = [], set(), None

        def unknown(opt):
            self.hh_silent = False
            self.errorWrite(f"curl: option {opt}: is unknown\n"
                            "curl: try 'curl --help' or 'curl --manual' for more information\n")
            HoneyPotCommand.exit(self, 2)
        i = 0
        while i < len(args):
            a = args[i]
            i += 1
            if a.startswith("--") and len(a) > 2:
                name = a[2:]
                if name.startswith("no-") and name[3:] in _CURL_LONG_FLAG:
                    continue
                if name in _CURL_LONG_ARG:
                    if i >= len(args):
                        self.errorWrite(f"curl: option {a}: requires parameter\n"
                                        "curl: try 'curl --help' or 'curl --manual' for more information\n")
                        HoneyPotCommand.exit(self, 2)
                        return None
                    v = args[i]
                    i += 1
                    if name == "header":
                        self.hh_hdrs.append(v)
                    if name == "output":
                        keep += ["-o", v]
                        self.hh_o = v
                    elif name == "url":
                        urls.append(v)
                    elif name == "write-out":
                        self.hh_w = v
                    continue
                if name not in _CURL_LONG_FLAG:
                    unknown(a)
                    return None
                if name == "version":
                    self.write(CURL_VERSION)
                    HoneyPotCommand.exit(self, 0)
                    return None
                if name in ("help", "manual"):
                    self.write(CURL_HELP)
                    HoneyPotCommand.exit(self, 0)
                    return None
                m = {"location": "-L", "silent": "-s", "head": "-I", "remote-name": "-O"}.get(name)
                if m:
                    keep.append(m)
                m = {"include": "i", "verbose": "v", "no-progress-meter": "N"}.get(name)
                self.hh_flags.add((m or (keep[-1][1:] if keep and keep[-1] in ("-L", "-I", "-O") and
                                         name in ("location", "head", "remote-name") else "")))
                if name == "silent":
                    self.hh_silent = True
                elif name == "show-error":
                    self.hh_show = True
                elif name in ("fail", "fail-with-body"):
                    self.hh_fail = True
                continue
            if a.startswith("-") and len(a) > 1:
                j = 1
                while j < len(a):
                    ch = a[j]
                    j += 1
                    if ch in _CURL_SHORT_ARG:
                        v = a[j:]
                        if not v:
                            if i >= len(args):
                                self.errorWrite(f"curl: option -{ch}: requires parameter\n"
                                                "curl: try 'curl --help' or 'curl --manual' for more information\n")
                                HoneyPotCommand.exit(self, 2)
                                return None
                            v = args[i]
                            i += 1
                        if ch == "H":
                            self.hh_hdrs.append(v)
                        if ch == "o":
                            keep += ["-o", v]
                            self.hh_o = v
                        elif ch == "w":
                            self.hh_w = v
                        break
                    if ch not in _CURL_SHORT_FLAG:
                        unknown(f"-{ch}")
                        return None
                    if ch == "V":
                        self.write(CURL_VERSION)
                        HoneyPotCommand.exit(self, 0)
                        return None
                    if ch in "LsIO":
                        keep.append("-" + ch)
                    if ch in "LIOiv":
                        self.hh_flags.add(ch)
                    if ch == "s":
                        self.hh_silent = True
                    elif ch == "S":
                        self.hh_show = True
                    elif ch == "f":
                        self.hh_fail = True
                continue
            urls.append(a)
        if not urls:
            self.errorWrite("curl: no URL specified!\ncurl: try 'curl --help' or 'curl --manual' for more information\n")
            HoneyPotCommand.exit(self, 2)
            return None
        imds = _imds_url(urls[0])
        if imds is not None:  # round 10b: never leaves the box (and never reaches the real metadata service)
            return self._imds(urls[0], imds)
        self.args = tuple(keep + [urls[0]])
        return super().start()

    # ---- emulated OCI metadata service
    def _imds(self, url, info):
        scheme, port, path, query = info
        self.url = url.encode()
        self.currentlength = 0
        if scheme != "http" or port != 80:
            ms = random.randint(0, 2)
            self.errorWrite(f"curl: (7) Failed to connect to {IMDS_IP} port {port} after {ms} ms: Couldn't connect to server\n")
            self.exit(7)
            return None
        hdrs = {}
        for h in self.hh_hdrs:
            k, _, v = h.partition(":")
            if k.strip() and v.strip():
                hdrs[k.strip()] = v.strip()
        if _imds_need_thread(path):
            from twisted.internet import threads as _thr
            d = _thr.deferToThread(_imds_certs, _imds_data(self))
            d.addBoth(lambda _r: self._imds_go(url, path + query, path, hdrs, 0))
            return None
        self._imds_go(url, path + query, path, hdrs, 0)
        return None

    def _imds_go(self, url, target, path, hdrs, hops):
        if self.exited:
            return
        try:
            code, reason, rh, body = imds_response(self, path, hdrs)
        except Exception:
            code, reason, rh, body = 500, "Internal Server Error", [("Content-Length", "0")], b""
        fl = self.hh_flags
        head = "I" in fl
        quiet = getattr(self, "hh_silent", False)
        if "v" in fl:
            ua = next((v for k, v in hdrs.items() if k.lower() == "user-agent"), "curl/7.88.1")
            out = [f"*   Trying {IMDS_IP}:80...", f"* Connected to {IMDS_IP} ({IMDS_IP}) port 80 (#0)",
                   f"> {'HEAD' if head else 'GET'} {target} HTTP/1.1", f"> Host: {IMDS_IP}", f"> User-Agent: {ua}",
                   "> Accept: */*"] + [f"> {k}: {v}" for k, v in hdrs.items() if k.lower() not in ("user-agent", "host")]
            out += ["> ", f"< HTTP/1.1 {code} {reason}"] + [f"< {k}: {v}" for k, v in rh] + ["< "]
            self.errorWrite("\n".join(out) + "\n")
        loc = dict(rh).get("Location")
        if loc and "L" in fl and hops < 50:
            if "i" in fl or head:
                self.write(f"HTTP/1.1 {code} {reason}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in rh) + "\r\n")
            if "v" in fl:
                self.errorWrite(f"* Connection #0 to host {IMDS_IP} left intact\n* Issue another request to this URL: "
                                f"'http://{IMDS_IP}{loc}'\n* Found bundle for host: 0x55d1c3a8e2b0 [serially accepted]\n"
                                f"* Re-using existing connection #0 with host {IMDS_IP}\n")
            return self._imds_go(url, loc, loc, hdrs, hops + 1)
        self.hh_code = code
        if getattr(self, "hh_fail", False) and code >= 400:
            self.errorWrite(f"curl: (22) The requested URL returned error: {code}\n")
            self.exit(22)
            return
        data = b""
        if "i" in fl or head:
            data += (f"HTTP/1.1 {code} {reason}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in rh) + "\r\n").encode()
        if not head:
            data += body
        self.currentlength = len(body) if not head else 0
        dest = self.hh_o
        if dest is None and "O" in fl:
            dest = path.rstrip("?").split("/")[-1]
            if not dest:
                self.errorWrite("curl: Remote file name has no length!\ncurl: (23) Failure writing output to destination\n")
                self.exit(23)
                return
        meter = not quiet and "N" not in fl and (dest not in (None, "-") or not _stdout_tty(self))
        if meter:
            n = self.currentlength
            sp = lambda: (lambda v: f"{v // 1024}k" if v >= 10240 else str(v))(random.randint(n * 120, n * 260) if n else 0)  # noqa: E731
            self.errorWrite("  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n"
                            "                                 Dload  Upload   Total   Spent    Left  Speed\n"
                            f"100 {n:>5}  100 {n:>5}    0     0  {sp():>5}      0 --:--:-- --:--:-- --:--:-- {sp():>5}\n")
        if dest not in (None, "-"):
            err = _imds_save(self, dest, data)
            if err:
                self.errorWrite(f"Warning: Failed to open the file {dest}: {err}\n"
                                "curl: (23) Failure writing output to destination\n")
                self.exit(23)
                return
        else:
            self.writeBytes(data)
        if "v" in fl:
            self.errorWrite(f"* Connection #0 to host {IMDS_IP} left intact\n")
        self.exit(0)

    def errorWrite(self, data: str) -> None:
        m = re.match(r"curl: \((\d+)\) ", data)
        if m:
            host, port = getattr(self, "host", ""), getattr(self, "port", 80)
            ms = random.randint(0, 3)
            if m.group(1) == "6" and re.fullmatch(r"[\d.]+|[0-9a-fA-F:]+", host or "-"):
                data = f"curl: (7) Failed to connect to {host} port {port} after {ms} ms: Couldn't connect to server\n"
            elif m.group(1) == "7" and ("Connection refused" in data or "unreachable" in data):
                data = f"curl: (7) Failed to connect to {host} port {port} after {ms} ms: Couldn't connect to server\n"
            self.hh_rc = int(re.match(r"curl: \((\d+)\)", data).group(1))
            if getattr(self, "hh_silent", False) and not getattr(self, "hh_show", False):
                return
        super().errorWrite(data)

    def success(self, response):
        self.hh_code = response.code
        if getattr(self, "hh_fail", False) and response.code >= 400:
            try:
                _curlmod.abort_body(response)
            except Exception:
                pass
            self.errorWrite(f"curl: (22) The requested URL returned error: {response.code}\n")
            self.exit(22)
            return None
        return super().success(response)

    def exit(self, code: int | None = None) -> None:
        w = getattr(self, "hh_w", None)
        if w is not None and not self.exited:
            self.hh_w = None
            url = getattr(self, "url", b"")
            vals = {
                "http_code": f"{self.hh_code:03d}", "response_code": f"{self.hh_code:03d}",
                "size_download": str(self.currentlength), "url_effective": url.decode("utf-8", "replace") if url else "",
                "time_total": f"{time.time() - self.hh_t0:.6f}", "exitcode": str(code if code is not None else self.exit_code),
                "content_type": "", "remote_ip": "", "num_redirects": "0", "speed_download": "0", "size_header": "0",
                "time_connect": "0.000000", "time_namelookup": "0.000000", "redirect_url": "", "scheme": "HTTP"}
            text = w.replace("\\n", "\n").replace("\\t", "\t").replace("\\r", "\r")
            text = re.sub(r"%\{([a-z_]+)\}", lambda m: vals.get(m.group(1), ""), text).replace("%%", "%")
            try:
                self.write(text)
            except Exception:
                pass
        if getattr(self, "hh_rc", None) and (code in (None, 1, 6)) and (code is not None or self.exit_code in (0, 1, 6)):
            code = self.hh_rc
        super().exit(code)


WGET_VERSION = """GNU Wget 1.21.3 built on linux-gnu.

-cares +digest -gpgme +https +ipv6 +iri +large-file -metalink +nls
+ntlm +opie +psl +ssl/gnutls

Wgetrc:
    /etc/wgetrc (system)
Locale:
    /usr/share/locale
Compile:
    gcc -DHAVE_CONFIG_H -DSYSTEM_WGETRC="/etc/wgetrc"
    -DLOCALEDIR="/usr/share/locale" -I. -I../../src -I../lib
    -I../../lib -Wdate-time -D_FORTIFY_SOURCE=2 -DHAVE_LIBGNUTLS
    -DNDEBUG -g -O2 -ffile-prefix-map=/build/wget-ZgfYgk/wget-1.21.3=.
    -fstack-protector-strong -Wformat -Werror=format-security
    -DNO_SSLv2 -D_FILE_OFFSET_BITS=64 -g -Wall
Link:
    gcc -DHAVE_LIBGNUTLS -DNDEBUG -g -O2
    -ffile-prefix-map=/build/wget-ZgfYgk/wget-1.21.3=.
    -fstack-protector-strong -Wformat -Werror=format-security
    -DNO_SSLv2 -D_FILE_OFFSET_BITS=64 -g -Wall -Wl,-z,relro -Wl,-z,now
    -lpcre2-8 -luuid -lidn2 -lnettle -lgnutls -lz -lpsl ../lib/libgnu.a

Copyright (C) 2015 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later
<http://www.gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Originally written by Hrvoje Niksic <hniksic@xemacs.org>.
Please send bug reports and questions to <bug-wget@gnu.org>.
"""
_WGET_SHORT_ARG = set("oaOPUtTweiBQlARDXIy")
_WGET_SHORT_FLAG = set("VhbqvdcNSrkmpHLxEK46F")
_WGET_LONG_ARG = {
    "output-file", "append-output", "output-document", "directory-prefix", "user-agent", "tries", "timeout",
    "wait", "execute", "input-file", "base", "quota", "level", "accept", "reject", "domains", "exclude-directories",
    "include-directories", "header", "post-data", "post-file", "method", "body-data", "body-file", "user", "password",
    "http-user", "http-password", "ftp-user", "ftp-password", "referer", "load-cookies", "save-cookies",
    "max-redirect", "limit-rate", "dns-timeout", "connect-timeout", "read-timeout", "waitretry", "bind-address",
    "ca-certificate", "certificate", "private-key", "secure-protocol", "restrict-file-names", "progress",
    "report-speed", "default-page", "cut-dirs", "proxy-user", "proxy-password", "local-encoding", "remote-encoding",
    "accept-regex", "reject-regex", "regex-type", "e", "ca-directory", "config", "rejected-log", "compression"}
_WGET_LONG_FLAG = {
    "version", "help", "background", "quiet", "verbose", "no-verbose", "debug", "force-html", "continue",
    "timestamping", "server-response", "spider", "no-clobber", "no-directories", "force-directories",
    "no-host-directories", "protocol-directories", "recursive", "convert-links", "mirror", "page-requisites",
    "span-hosts", "relative", "no-parent", "no-check-certificate", "check-certificate", "inet4-only", "inet6-only",
    "no-cache", "no-cookies", "keep-session-cookies", "ignore-length", "no-dns-cache", "retry-connrefused",
    "content-disposition", "content-on-error", "trust-server-names", "auth-no-challenge", "no-proxy", "adjust-extension",
    "backup-converted", "delete-after", "show-progress", "no-hsts", "https-only", "unlink", "ignore-case",
    "no-netrc", "no-config", "random-wait", "no-http-keep-alive", "save-headers", "strict-comments",
    "no-glob", "no-passive-ftp", "preserve-permissions", "retr-symlinks", "no-remove-listing", "xattr", "no-iri",
    "iri", "follow-ftp", "no-check-hostname", "warc-cdx", "no-warc-compression", "no-warc-digests", "no-warc-keep-log"}


class Command_wget(_wgetmod.Command_wget):
    """wget 1.21.3 front end over the stock downloader: --version, GNU option errors (exit 2 / 1), every common
    option accepted anywhere on the line (stock getopt stopped at the URL)."""

    def start(self):
        args = list(self.args)
        keep, urls = [], []

        def bad(msg, code=2):
            self.errorWrite(f"wget: {msg}\nUsage: wget [OPTION]... [URL]...\n\nTry `wget --help' for more options.\n")
            HoneyPotCommand.exit(self, code)
        i = 0
        while i < len(args):
            a = args[i]
            i += 1
            if a == "--":
                urls += args[i:]
                break
            if a.startswith("--") and len(a) > 2:
                name, eq, val = a[2:].partition("=")
                if name in _WGET_LONG_ARG:
                    if not eq:
                        if i >= len(args):
                            bad(f"option '--{name}' requires an argument")
                            return None
                        val = args[i]
                        i += 1
                    if name == "output-document":
                        keep += ["-O", val]
                    elif name == "directory-prefix":
                        keep += ["-P", val]
                    elif name in ("output-file", "append-output"):
                        keep.append("-q")
                    elif name == "header":
                        keep.append(f"--header={val}")
                    continue
                if name not in _WGET_LONG_FLAG or eq:
                    bad(f"unrecognized option '{a}'")
                    return None
                if name == "version":
                    self.write(WGET_VERSION)
                    HoneyPotCommand.exit(self, 0)
                    return None
                if name == "help":
                    keep.append("--help")
                elif name == "quiet":
                    keep.append("-q")
                elif name == "continue":
                    keep.append("-c")
                continue
            if a.startswith("-") and len(a) > 1:
                j = 1
                while j < len(a):
                    ch = a[j]
                    j += 1
                    if ch == "n":  # -nv -nc -nd -nH -np
                        if j >= len(a) or a[j] not in "vcdHp":
                            bad(f"invalid option -- 'n'")
                            return None
                        j += 1
                        continue
                    if ch in _WGET_SHORT_ARG:
                        v = a[j:]
                        if not v:
                            if i >= len(args):
                                bad(f"option requires an argument -- '{ch}'")
                                return None
                            v = args[i]
                            i += 1
                        if ch == "O":
                            keep += ["-O", v]
                        elif ch == "P":
                            keep += ["-P", v]
                        elif ch in ("o", "a"):
                            keep.append("-q")
                        break
                    if ch not in _WGET_SHORT_FLAG:
                        bad(f"invalid option -- '{ch}'")
                        return None
                    if ch == "V":
                        self.write(WGET_VERSION)
                        HoneyPotCommand.exit(self, 0)
                        return None
                    if ch in "hqc":
                        keep.append("-" + ch)
                continue
            urls.append(a)
        if not urls and "-h" not in keep and "--help" not in keep:
            bad("missing URL", 1)
            return None
        if urls and "-h" not in keep and "--help" not in keep and _imds_url(urls[0]) is not None:
            return self._imds(keep, urls)  # round 10b: emulated metadata service, nothing leaves the box
        self.args = tuple(keep + urls[:1])
        self.hh_quiet = "-q" in keep
        return super().start()

    def errorWrite(self, data: str) -> None:
        """Real wget wording/exit codes: -q prints nothing, an IP literal is never "resolved", network errors exit 4,
        server errors (ERROR 404) exit 8."""
        host = str(getattr(self, "host", "") or "")
        is_ip = bool(re.fullmatch(r"[\d.]+|[0-9a-fA-F:]+", host))
        if data.startswith("Resolving no.such ("):
            data = data.replace("Resolving no.such (", f"Resolving {host} (", 1)
        if is_ip and data.startswith(f"Resolving {host} "):
            return
        if is_ip and data.startswith("wget: unable to resolve host address"):
            data = f"Connecting to {host}:{getattr(self, 'port', 80)}... failed: Connection refused.\n"
        if "unable to resolve" in data or "failed:" in data or "No data received" in data:
            self.hh_rc = 4
        elif re.search(r"ERROR \d{3}", data):
            self.hh_rc = 8
        if getattr(self, "hh_quiet", False):
            return
        super().errorWrite(data)

    def exit(self, code: int | None = None) -> None:
        if getattr(self, "hh_rc", None) and code in (None, 1) and (code is not None or self.exit_code in (0, 1)):
            code = self.hh_rc
        super().exit(code)

    # ---- emulated OCI metadata service (round 10b)
    def _imds(self, keep, urls):
        url = urls[0]
        scheme, port, path, query = _imds_url(url)
        o = dict(quiet="-q" in keep, out=None, pfx=None, hdrs={})
        i = 0
        while i < len(keep):
            a = keep[i]
            if a in ("-O", "-P") and i + 1 < len(keep):
                o["out" if a == "-O" else "pfx"] = keep[i + 1]
                i += 2
                continue
            if a.startswith("--header="):
                k, _, v = a[9:].partition(":")
                if k.strip() and v.strip():
                    o["hdrs"][k.strip()] = v.strip()
            i += 1
        full = url if "://" in url else "http://" + url
        if "://" in full and full.split("://", 1)[1].find("/") < 0:
            full += "/"
        self.hh_quiet = o["quiet"]
        say = (lambda s: None) if o["quiet"] else (lambda s: HoneyPotCommand.errorWrite(self, s))
        stamp = lambda: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())  # noqa: E731
        say(f"--{stamp()}--  {full}\n")
        if scheme != "http" or port != 80:
            say(f"Connecting to {IMDS_IP}:{port}... failed: Connection refused.\n")
            HoneyPotCommand.exit(self, 4)
            return None
        say(f"Connecting to {IMDS_IP}:80... connected.\n")

        def go(_r=None):
            if self.exited:
                return
            self._imds_get(o, say, stamp, path, path, 0)
        if _imds_need_thread(path):
            from twisted.internet import threads as _thr
            _thr.deferToThread(_imds_certs, _imds_data(self)).addBoth(go)
        else:
            go()
        return None

    def _imds_get(self, o, say, stamp, path, shown, hops):
        try:
            code, reason, rh, body = imds_response(self, path, o["hdrs"])
        except Exception:
            code, reason, rh, body = 500, "Internal Server Error", [], b""
        say(f"HTTP request sent, awaiting response... {code} {reason}\n")
        h = dict(rh)
        if code == 301 and h.get("Location") and hops < 20:
            loc = h["Location"]
            say(f"Location: {loc} [following]\n--{stamp()}--  http://{IMDS_IP}{loc}\n"
                f"Reusing existing connection to {IMDS_IP}:80.\n")
            return self._imds_get(o, say, stamp, loc, loc, hops + 1)
        if code >= 400:
            say(f"{stamp()} ERROR {code}: {reason}.\n\n")
            HoneyPotCommand.exit(self, 8)
            return
        n = len(body)
        ctype = h.get("Content-Type", "")
        if "Content-Length" in h:
            hk = (f"{n / 1024:.1f}K" if n < 10240 else f"{n // 1024}K") if n >= 1024 else ""
            say(f"Length: {n}" + (f" ({hk})" if hk else "") + f" [{ctype}]\n")
        else:
            say(f"Length: unspecified [{ctype}]\n")
        dest = o["out"]
        if dest is None:
            name = path.split("/")[-1] or "index.html"
            dest = name if not o["pfx"] else posixpath.join(o["pfx"], name)
            base, k = dest, 0
            while self.fs.exists(self.fs.resolve_path(dest, self.cwd)):
                k += 1
                dest = f"{base}.{k}"
        shown_name = "STDOUT" if dest == "-" else dest
        say(f"Saving to: \u2018{shown_name}\u2019\n\n")
        if dest == "-":
            self.writeBytes(body)
        else:
            err = _imds_save(self, dest, body)
            if err:
                HoneyPotCommand.errorWrite(self, f"{dest}: {err}\n")
                HoneyPotCommand.exit(self, 3)
                return
        bar = (posixpath.basename(dest) if dest != "-" else "-")
        bar = (bar[:15] + "...") if len(bar) > 18 else bar
        say(f"{bar:<19} 100%[===================>] {_human_k(n):>7}  --.-KB/s    in 0s      \n\n")
        rate = f"{random.uniform(80, 400):.0f} MB/s" if n >= 1024 else f"{random.uniform(1.5, 9.9):.2f} MB/s"
        if dest == "-":
            say(f"{stamp()} ({rate}) - written to stdout [{n}" + (f"/{n}]\n\n" if "Content-Length" in h else "]\n\n"))
        else:
            say(f"{stamp()} ({rate}) - \u2018{dest}\u2019 saved [{n}" + (f"/{n}]\n\n" if "Content-Length" in h else "]\n\n"))
        HoneyPotCommand.exit(self, 0)


# ---------------------------------------------------------------- find (GNU findutils 4.9.0)
from cowrie.commands import fmtcmds as _FM  # noqa: E402

FIND_VERSION = """find (GNU findutils) 4.9.0
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Eric B. Decker, James Youngman, and Kevin Dalley.
Features enabled: D_TYPE O_NOFOLLOW(enabled) LEAF_OPTIMISATION FTS(FTS_CWDFD) CBO(level=2)
"""
FIND_HELP = """Usage: find [-H] [-L] [-P] [-Olevel] [-D debugopts] [path...] [expression]

default path is the current directory; default expression is -print
expression may consist of: operators, options, tests, and actions:

operators (decreasing precedence; -and is implicit where no others are given):
      ( EXPR )   ! EXPR   -not EXPR   EXPR1 -a EXPR2   EXPR1 -and EXPR2
      EXPR1 -o EXPR2   EXPR1 -or EXPR2   EXPR1 , EXPR2

positional options (always true):
      -daystart -follow -nowarn -regextype -warn

normal options (always true, specified before other expressions):
      -depth -files0-from FILE -maxdepth LEVELS -mindepth LEVELS
       -mount -noleaf -xdev -ignore_readdir_race -noignore_readdir_race

tests (N can be +N or -N or N):
      -amin N -anewer FILE -atime N -cmin N -cnewer FILE -context CONTEXT
      -ctime N -empty -false -fstype TYPE -gid N -group NAME -ilname PATTERN
      -iname PATTERN -inum N -iwholename PATTERN -iregex PATTERN
      -links N -lname PATTERN -mmin N -mtime N -name PATTERN -newer FILE
      -nouser -nogroup -path PATTERN -perm [-/]MODE -regex PATTERN
      -readable -writable -executable
      -wholename PATTERN -size N[bcwkMG] -true -type [bcdpflsD] -uid N
      -used N -user NAME -xtype [bcdpfls]

actions:
      -delete -print0 -printf FORMAT -fprintf FILE FORMAT -print
      -fprint0 FILE -fprint FILE -ls -fls FILE -prune -quit
      -exec COMMAND ; -exec COMMAND {} + -ok COMMAND ;
      -execdir COMMAND ; -execdir COMMAND {} + -okdir COMMAND ;

other common options:
      --help                   display this help and exit
      --version                output version information and exit

Valid arguments for -D:
exec, opt, rates, search, stat, time, tree, all, help
Use '-D help' for a description of the options, or see find(1)

Please see also the documentation at https://www.gnu.org/software/findutils/.
You can report (and track progress on fixing) bugs in the "find"
bug-reporting page at https://savannah.gnu.org/ or, if
you have no web access, by sending email to <bug-findutils@gnu.org>.
"""
_F_OPTS_NUM = {"-maxdepth", "-mindepth"}
_F_OPTS = {"-depth", "-d", "-xdev", "-mount", "-follow", "-noleaf", "-daystart", "-ignore_readdir_race",
           "-noignore_readdir_race", "-warn", "-nowarn"}
_F_TESTS_ARG = {"-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename", "-regex", "-iregex", "-type",
                "-xtype", "-user", "-group", "-uid", "-gid", "-perm", "-size", "-newer", "-anewer", "-cnewer",
                "-mtime", "-atime", "-ctime", "-mmin", "-amin", "-cmin", "-links", "-inum", "-samefile", "-lname",
                "-ilname", "-fstype", "-used", "-context", "-regextype", "-fprint", "-fprint0", "-fls"}
_F_TESTS = {"-empty", "-true", "-false", "-nouser", "-nogroup", "-readable", "-writable", "-executable", "-print",
            "-print0", "-ls", "-delete", "-prune", "-quit"}
_F_TYPES = {"f": F.T_FILE, "d": F.T_DIR, "l": F.T_LINK, "b": F.T_BLK, "c": F.T_CHR, "p": F.T_FIFO, "s": F.T_SOCK}
_F_ACTIONS = {"-print", "-print0", "-printf", "-ls", "-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint",
              "-fprint0", "-fls", "-fprintf", "-quit"}


class _FindErr(Exception):
    pass


def _perm_parse(s: str):
    """-> (kind, mode) ; kind in '', '-', '/'. Numeric or symbolic (u+s, g=w, a+x,u-w is not allowed in find)."""
    kind = ""
    if s[:1] in "-/+":
        kind = "/" if s[0] == "+" else s[0]
        s = s[1:]
    if re.fullmatch(r"[0-7]{1,4}", s):
        return kind, int(s, 8)
    mode = 0
    for clause in s.split(","):
        m = re.fullmatch(r"([ugoa]*)([=+-])([rwxXst]*)", clause)
        if not m:
            return None
        who = m.group(1) or "a"
        bits = 0
        for ch in m.group(3):
            for w in ("ugo" if "a" in who else who):
                sh = {"u": 6, "g": 3, "o": 0}[w]
                if ch == "r":
                    bits |= 4 << sh
                elif ch == "w":
                    bits |= 2 << sh
                elif ch in "xX":
                    bits |= 1 << sh
                elif ch == "s" and w in "ug":
                    bits |= 0o4000 if w == "u" else 0o2000
                elif ch == "t":
                    bits |= 0o1000
        if m.group(2) == "-":
            mode &= ~bits
        else:
            mode |= bits
    return kind, mode


def _glob_rx(pat: str, icase=False):
    i, out = 0, ""
    while i < len(pat):
        c = pat[i]
        if c == "\\" and i + 1 < len(pat):
            out += re.escape(pat[i + 1])
            i += 2
            continue
        if c == "*":
            out += ".*"
        elif c == "?":
            out += "."
        elif c == "[":
            j = i + 1
            if j < len(pat) and pat[j] in "!^":
                j += 1
            if j < len(pat) and pat[j] == "]":
                j += 1
            while j < len(pat) and pat[j] != "]":
                j += 1
            if j >= len(pat):
                out += "\\["
            else:
                body = pat[i + 1:j]
                if body[:1] in "!^":
                    body = "^" + body[1:]
                body = re.sub(r"\[:([a-z]+):\]", lambda m: _PCLASS.get(m.group(1), m.group(0)), body)
                out += "[" + body.replace("\\", "\\\\") + "]"
                i = j
        else:
            out += re.escape(c)
        i += 1
    return re.compile(out + r"\Z", re.S | (re.I if icase else 0))


class Command_find(_SX.Base):
    cmd_name = "find"

    # ---------------------------------------------------------------- parsing
    def run(self):
        args = list(self.args)
        if args and args[0] in ("--version", "--help"):
            self.write(FIND_VERSION if args[0] == "--version" else FIND_HELP)
            return None
        while args and args[0] in ("-H", "-L", "-P"):
            self.follow = args.pop(0) == "-L"
        self.follow = getattr(self, "follow", False)
        if args and args[0] == "-D" and len(args) > 1:
            args = args[2:]
        while args and re.fullmatch(r"-O\d", args[0]):
            args.pop(0)
        starts = []
        while args and not (args[0].startswith("-") and len(args[0]) > 1) and args[0] not in ("(", "!", ")", ","):
            starts.append(args.pop(0))
        if not starts:
            starts = ["."]
        self.maxdepth, self.mindepth = None, 0
        self.depth_first = self.xdev = self.daystart = False
        self.toks = args
        self.pos = 0
        self.has_action = False
        self.seen_nonopt = None
        self.exec_jobs = []
        self.plus_jobs = {}
        self.quit = False
        self.rc = 0
        self.now = time.time()
        try:
            expr = self.p_or() if self.toks else ("true",)
            if self.pos < len(self.toks):
                t = self.toks[self.pos]
                if t == ")":
                    raise _FindErr("find: invalid expression; you have too many ')'")
                raise _FindErr(f"find: paths must precede expression: `{t}'")
        except _FindErr as e:
            self.errorWrite(str(e) + "\n")
            self.exit_code = 1
            return None
        if not self.has_action:
            expr = ("and", expr, ("print",))
        self.expr = expr
        self.out = []
        for s in starts:
            if self.quit:
                break
            self.walk_start(s)
        self.flush()
        for argv in self.plus_jobs.values():
            if len(argv) > 0:
                self.exec_jobs.append(argv)
        self.exit_code = self.rc
        if self.exec_jobs:
            self.run_execs()
        return None

    def peek(self):
        return self.toks[self.pos] if self.pos < len(self.toks) else None

    def p_or(self):
        left = self.p_and()
        while self.peek() in ("-o", "-or"):
            self.pos += 1
            if self.peek() is None:
                raise _FindErr("find: invalid expression; you have used a binary operator '-o' with nothing after it.")
            left = ("or", left, self.p_and())
        if self.peek() == ",":
            self.pos += 1
            left = ("comma", left, self.p_or())
        return left

    def p_and(self):
        left = self.p_not()
        while True:
            t = self.peek()
            if t in ("-a", "-and"):
                self.pos += 1
                if self.peek() is None:
                    raise _FindErr("find: invalid expression; you have used a binary operator '-a' with nothing after it.")
                left = ("and", left, self.p_not())
            elif t is None or t in ("-o", "-or", ")", ","):
                return left
            else:
                left = ("and", left, self.p_not())

    def p_not(self):
        t = self.peek()
        if t in ("!", "-not"):
            self.pos += 1
            if self.peek() is None:
                raise _FindErr("find: invalid expression; '!' or '-not' must be followed by an expression")
            return ("not", self.p_not())
        return self.p_prim()

    def arg(self, t):
        if self.pos >= len(self.toks):
            raise _FindErr(f"find: missing argument to `{t}'")
        v = self.toks[self.pos]
        self.pos += 1
        return v

    def num_cmp(self, t, v, allow_suffix=False):
        m = re.fullmatch(r"([+-]?)(\d+)" + (r"([bcwkMG]?)" if allow_suffix else ""), v)
        if not m:
            raise _FindErr(f"find: invalid argument `{v}' to `{t}'")
        return m.groups()

    def ref_node(self, t, v):
        n = self.node(self.ap(v), follow=True)
        if n is None:
            raise _FindErr(f"find: ‘{v}’: No such file or directory")
        return n

    def p_prim(self):
        t = self.peek()
        if t is None:
            raise _FindErr("find: invalid expression")
        self.pos += 1
        if t == "(":
            if self.peek() == ")":
                raise _FindErr("find: invalid expression; empty parentheses are not allowed.")
            e = self.p_or()
            if self.peek() != ")":
                raise _FindErr("find: invalid expression; I was expecting to find a ')' somewhere but did not see one.")
            self.pos += 1
            return e
        if t == ")":
            raise _FindErr("find: invalid expression; you have too many ')'")
        if t in _F_OPTS or t in _F_OPTS_NUM or t == "-regextype":
            if self.seen_nonopt and t not in ("-daystart", "-follow", "-warn", "-nowarn", "-regextype"):
                self.errorWrite(f"find: warning: you have specified the global option {t} after the argument "
                                f"{self.seen_nonopt}, but global options are not positional, i.e., {t} affects tests "
                                f"specified before it as well as those specified after it.  Please specify global "
                                f"options before other arguments.\n")
            if t in _F_OPTS_NUM:
                v = self.arg(t)
                if not v.isdigit():
                    raise _FindErr(f"find: Expected a positive decimal integer argument to {t}, but got ‘{v}’")
                if t == "-maxdepth":
                    self.maxdepth = int(v)
                else:
                    self.mindepth = int(v)
            elif t in ("-depth", "-d"):
                self.depth_first = True
            elif t in ("-xdev", "-mount"):
                self.xdev = True
            elif t == "-follow":
                self.follow = True
            elif t == "-daystart":
                self.daystart = True
            elif t == "-regextype":
                self.arg(t)
            return ("true",)
        if self.seen_nonopt is None:
            self.seen_nonopt = t
        if t in ("-exec", "-execdir", "-ok", "-okdir"):
            self.has_action = True
            cmd = []
            while True:
                if self.pos >= len(self.toks):
                    raise _FindErr(f"find: missing argument to `{t}'")
                x = self.toks[self.pos]
                self.pos += 1
                if x == ";":
                    plus = False
                    break
                if x == "+" and cmd and cmd[-1] == "{}":
                    plus = True
                    cmd.pop()
                    break
                cmd.append(x)
            if not cmd:
                raise _FindErr(f"find: missing argument to `{t}'")
            if plus and any("{}" in c for c in cmd):
                raise _FindErr(f"find: In ‘{t} ... {{}} +’ the ‘{{}}’ must appear by itself, but you specified ‘{cmd[-1]}’")
            return ("exec", t, tuple(cmd), plus, id(cmd))
        if t == "-printf" or t == "-fprintf":
            self.has_action = True
            if t == "-fprintf":
                self.arg(t)
            return ("printf", self.arg(t))
        if t in _F_TESTS:
            if t in _F_ACTIONS:
                self.has_action = True
            if t == "-delete":
                self.depth_first = True
            return (t[1:],)
        if t in _F_TESTS_ARG:
            v = self.arg(t)
            if t in ("-fprint", "-fprint0", "-fls"):
                self.has_action = True
                return ("true",)
            if t in ("-name", "-iname", "-lname", "-ilname"):
                return (t[1:], _glob_rx(v, t in ("-iname", "-ilname")))
            if t in ("-path", "-ipath", "-wholename", "-iwholename"):
                return ("path", _glob_rx(v, t[1] == "i"))
            if t in ("-regex", "-iregex"):
                try:
                    return ("regex", re.compile(_ere(v) + r"\Z", re.S | (re.I if t == "-iregex" else 0)))
                except re.error:
                    raise _FindErr(f"find: Invalid regular expression ‘{v}’") from None
            if t in ("-type", "-xtype"):
                kinds = v.split(",")
                for k in kinds:
                    if k not in _F_TYPES and k != "D":
                        if len(k) > 1:
                            raise _FindErr(f"find: Must separate multiple arguments to {t} using: ','")
                        raise _FindErr(f"find: Unknown argument to {t}: {k}")
                return (t[1:], {_F_TYPES.get(k) for k in kinds})
            if t == "-user":
                uid = int(v) if v.isdigit() else _FM._name_uid(v)
                if uid is None:
                    raise _FindErr(f"find: ‘{v}’ is not the name of a known user")
                return ("uid", ("", str(uid), ""))
            if t == "-group":
                gid = int(v) if v.isdigit() else self.name_gid(v)
                if gid is None:
                    raise _FindErr(f"find: ‘{v}’ is not the name of an existing group")
                return ("gid", ("", str(gid), ""))
            if t in ("-uid", "-gid", "-links", "-inum", "-used"):
                return (t[1:], self.num_cmp(t, v))
            if t == "-perm":
                pm = _perm_parse(v)
                if pm is None:
                    raise _FindErr(f"find: invalid mode ‘{v}’")
                return ("perm", pm)
            if t == "-size":
                return ("size", self.num_cmp(t, v, True))
            if t in ("-mtime", "-atime", "-ctime", "-mmin", "-amin", "-cmin"):
                g = self.num_cmp(t, v)
                return ("time", 60 if t.endswith("min") else 86400, g)
            if t in ("-newer", "-anewer", "-cnewer"):
                return ("newer", self.ref_node(t, v)[F.A_CTIME])
            if t == "-samefile":
                self.ref_node(t, v)
                return ("samefile", _SX._ino(self.ap(v), self.fs, True))
            if t == "-fstype":
                return ("fstype", v)
            if t == "-context":
                return ("false",)
        m = re.fullmatch(r"-newer([aBcmt])([aBcmt])", t)
        if m:
            v = self.arg(t)
            if m.group(2) == "t":
                ts = self.parse_date(v)
                if ts is None:
                    raise _FindErr(f"find: I cannot figure out how to interpret ‘{v}’ as a date or time")
            else:
                ts = self.ref_node(t, v)[F.A_CTIME]
            return ("newer", ts)
        if t.startswith("-"):
            raise _FindErr(f"find: unknown predicate `{t}'")
        raise _FindErr(f"find: paths must precede expression: `{t}'")

    @staticmethod
    def parse_date(v):
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d", "%Y-%m-%dT%H:%M:%S", "%d %b %Y", "%b %d %Y",
                    "%Y/%m/%d"):
            try:
                return time.mktime(time.strptime(v, fmt))
            except ValueError:
                pass
        if v in ("yesterday", "today", "now"):
            lt = time.localtime()
            mid = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))
            return {"yesterday": mid - 86400, "today": mid, "now": time.time()}[v]
        m = re.fullmatch(r"(\d+) (minute|hour|day|week)s? ago", v)
        if m:
            return time.time() - int(m.group(1)) * {"minute": 60, "hour": 3600, "day": 86400, "week": 604800}[m.group(2)]
        if v.startswith("@") and v[1:].isdigit():
            return float(v[1:])
        return None

    @staticmethod
    def name_gid(name):
        try:
            return int(_FM.Group().getgrnam(name)["gr_gid"])
        except Exception:
            return None

    # ---------------------------------------------------------------- walking
    def mounts(self):
        ms = getattr(self, "_mounts", None)
        if ms is None:
            uid = self.user.get("uid", 0)
            ms = self._mounts = {m[0].replace("{uid}", str(uid)) for m in _SX.MOUNTS if m[0] != "/"}
        return ms

    def can_list(self, path):
        perm = getattr(self.fs, "perm", None)
        if perm is None:
            return True
        try:
            return perm(path, "r") and perm(path, "x")
        except Exception:
            return True

    def walk_start(self, s):
        p = self.ap(s)
        n = self.node(p, follow=True)
        if n is None:
            why = "Permission denied" if getattr(self.fs, "denied", None) else "No such file or directory"
            self.errorWrite(f"find: ‘{s}’: {why}\n")
            self.rc = 1
            return
        if not self.follow:
            ln = self.node(p, follow=False)
            if ln is not None and ln[F.A_TYPE] == F.T_LINK and not s.endswith("/"):
                n = ln
        self.visit(s, p, n, 0, s)

    def visit(self, disp, real, n, depth, start):
        if self.quit:
            return
        self.prune = False
        isdir = n[F.A_TYPE] == F.T_DIR
        if not self.depth_first and depth >= self.mindepth:
            self.ev(self.expr, disp, real, n, depth, start)
        pruned = self.prune
        if isdir and not pruned and (self.maxdepth is None or depth < self.maxdepth) and not self.quit:
            if self.xdev and depth > 0 and real in self.mounts():
                pass
            elif not self.can_list(real):
                self.flush()
                self.errorWrite(f"find: ‘{disp}’: Permission denied\n")
                self.rc = 1
            else:
                kids = n[F.A_CONTENTS] if isinstance(n[F.A_CONTENTS], list) else []
                base_d = disp if disp.endswith("/") else disp + "/"
                base_r = real if real.endswith("/") else real + "/"
                for k in list(kids):
                    name = k[F.A_NAME]
                    if name in (".", ".."):
                        continue
                    kn = k
                    if self.follow and k[F.A_TYPE] == F.T_LINK:
                        kn = self.node(base_r + name, follow=True) or k
                    self.visit(base_d + name, base_r + name, kn, depth + 1, start)
                    if self.quit:
                        break
        if self.depth_first and depth >= self.mindepth and not self.quit:
            self.ev(self.expr, disp, real, n, depth, start)

    # ---------------------------------------------------------------- evaluation
    @staticmethod
    def cmp(g, val):
        sign, num, *_ = g
        num = int(num)
        if sign == "+":
            return val > num
        if sign == "-":
            return val < num
        return val == num

    def ev(self, e, disp, real, n, depth, start):
        k = e[0]
        if k == "and":  # r13: -quit stops at once, nothing after it runs (`-quit -print` prints nothing)
            return self.ev(e[1], disp, real, n, depth, start) and not self.quit and self.ev(e[2], disp, real, n, depth, start)
        if k == "or":
            return (self.ev(e[1], disp, real, n, depth, start) or (not self.quit and self.ev(e[2], disp, real, n, depth, start)))
        if k == "comma":
            self.ev(e[1], disp, real, n, depth, start)
            return False if self.quit else self.ev(e[2], disp, real, n, depth, start)
        if k == "not":
            return not self.ev(e[1], disp, real, n, depth, start)
        if k == "true":
            return True
        if k == "false":
            return False
        t = n[F.A_TYPE]
        if k == "name":
            nm = posixpath.basename(disp.rstrip("/")) or "/"
            return bool(e[1].match(nm))
        if k == "iname":
            nm = posixpath.basename(disp.rstrip("/")) or "/"
            return bool(e[1].match(nm))
        if k in ("lname", "ilname"):
            return t == F.T_LINK and bool(e[1].match(str(n[F.A_TARGET] or "")))
        if k == "path":
            return bool(e[1].match(disp))
        if k == "regex":
            return bool(e[1].match(disp))
        if k == "type":
            return t in e[1]
        if k == "xtype":
            if t == F.T_LINK:
                tn = self.node(real, follow=True)
                return (tn[F.A_TYPE] if tn else F.T_LINK) in e[1]
            return t in e[1]
        if k == "uid":
            return self.cmp(e[1], n[F.A_UID])
        if k == "gid":
            return self.cmp(e[1], n[F.A_GID])
        if k == "nouser":
            return _FM._uid_name(n[F.A_UID]) == str(n[F.A_UID])
        if k == "nogroup":
            return _FM._gid_name(n[F.A_GID]) == str(n[F.A_GID])
        if k == "links":
            return self.cmp(e[1], self.nlink(n))
        if k == "inum":
            return self.cmp(e[1], _SX._ino(real, self.fs))
        if k == "samefile":
            return _SX._ino(real, self.fs, True) == e[1]
        if k == "perm":
            kind, m = e[1]
            mode = n[F.A_MODE] & 0o7777
            if kind == "-":
                return mode & m == m
            if kind == "/":
                return m == 0 or bool(mode & m)
            return mode == m
        if k == "size":
            sign, num, unit = e[1]
            size = n[F.A_SIZE] or 0
            if t == F.T_DIR:
                size = 4096
            mult = {"": 512, "b": 512, "c": 1, "w": 2, "k": 1024, "M": 1 << 20, "G": 1 << 30}[unit]
            val = -(-size // mult)
            return self.cmp((sign, num), val)
        if k == "empty":
            if t == F.T_DIR:
                if not self.can_list(real):
                    return False
                kids = n[F.A_CONTENTS] if isinstance(n[F.A_CONTENTS], list) else []
                return not [c for c in kids if c[F.A_NAME] not in (".", "..")]
            return t == F.T_FILE and not (n[F.A_SIZE] or 0)
        if k == "time":
            unit, g = e[1], e[2]
            ref = self.now
            if self.daystart:
                lt = time.localtime(ref)
                ref = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 23, 59, 59, 0, 0, -1)) + 1
            age = (ref - (n[F.A_CTIME] or 0)) / unit
            sign, num = g[0], int(g[1])
            if unit == 86400:
                a = int(age // 1)
                return a > num if sign == "+" else a < num if sign == "-" else a == num
            import math as _m
            a = _m.ceil(age)
            return a > num if sign == "+" else a < num if sign == "-" else a == num
        if k == "newer":
            return (n[F.A_CTIME] or 0) > e[1]
        if k == "used":
            return False
        if k == "fstype":
            return e[1] == self.fstype(real)
        if k in ("readable", "writable", "executable"):
            perm = getattr(self.fs, "perm", None)
            want = {"readable": "r", "writable": "w", "executable": "x"}[k]
            if perm is None:
                return want != "x" or bool(n[F.A_MODE] & 0o111) or t == F.T_DIR
            try:
                return bool(perm(real, want))
            except Exception:
                return False
        if k == "prune":
            self.prune = True
            return True
        if k == "quit":
            self.quit = True
            return True
        if k == "print":
            self.out.append(disp + "\n")
            self.maybe_flush()
            return True
        if k == "print0":
            self.out.append(disp + "\0")
            self.maybe_flush()
            return True
        if k == "printf":
            self.out.append(self.fmt(e[1], disp, real, n, depth, start))
            self.maybe_flush()
            return True
        if k == "ls":
            self.out.append(self.ls_line(disp, real, n))
            self.maybe_flush()
            return True
        if k == "delete":
            return self.delete(disp, real, n)
        if k == "exec":
            _t, cmd, plus, key = e[1], e[2], e[3], e[4]
            path = disp
            if _t in ("-execdir", "-okdir"):
                path = "./" + posixpath.basename(disp.rstrip("/"))
            if plus:
                self.plus_jobs.setdefault(key, list(cmd)).append(path)
                return True
            if _t in ("-ok", "-okdir"):
                return False
            self.flush()
            self.exec_jobs.append([c.replace("{}", path) for c in cmd])
            return True
        return False

    def maybe_flush(self):
        if len(self.out) > 400:
            self.flush()

    def flush(self):
        if self.out:
            self.write("".join(self.out))
            self.out = []

    def nlink(self, n):
        if n[F.A_TYPE] == F.T_DIR:
            kids = n[F.A_CONTENTS] if isinstance(n[F.A_CONTENTS], list) else []
            return 2 + sum(1 for c in kids if c[F.A_TYPE] == F.T_DIR and c[F.A_NAME] not in (".", ".."))
        return 1

    def fstype(self, real):
        best, typ = "/", "ext4"
        for m in _SX.MOUNTS:
            mp = m[0]
            if (real == mp or real.startswith(mp.rstrip("/") + "/")) and len(mp) > len(best):
                best, typ = mp, m[2]
        return typ

    def delete(self, disp, real, n):
        if real == "/" or disp in (".", "./"):
            return True
        perm = getattr(self.fs, "perm", None)
        parent = posixpath.dirname(real) or "/"
        if perm is not None and not perm(parent, "w"):
            self.flush()
            self.errorWrite(f"find: cannot delete ‘{disp}’: Permission denied\n")
            self.rc = 1
            return False
        try:
            if n[F.A_TYPE] == F.T_DIR:
                kids = [c for c in (n[F.A_CONTENTS] or []) if c[F.A_NAME] not in (".", "..")]
                if kids:
                    self.flush()
                    self.errorWrite(f"find: cannot delete ‘{disp}’: Directory not empty\n")
                    self.rc = 1
                    return False
                self.fs.rmdir(real)
            else:
                self.fs.remove(real)
        except Exception:
            self.flush()
            self.errorWrite(f"find: cannot delete ‘{disp}’: Operation not permitted\n")
            self.rc = 1
            return False
        return True

    @staticmethod
    def mode_str(n):
        t = n[F.A_TYPE]
        m = n[F.A_MODE]
        c = {F.T_DIR: "d", F.T_LINK: "l", F.T_BLK: "b", F.T_CHR: "c", F.T_FIFO: "p", F.T_SOCK: "s"}.get(t, "-")
        s = ""
        for sh, sp, ch in ((6, 0o4000, "s"), (3, 0o2000, "s"), (0, 0o1000, "t")):
            r = "r" if m & (4 << sh) else "-"
            w = "w" if m & (2 << sh) else "-"
            x = bool(m & (1 << sh))
            if m & sp:
                xc = ch if x else ch.upper()
            else:
                xc = "x" if x else "-"
            s += r + w + xc
        return c + s

    def ls_date(self, ts):
        lt = time.localtime(ts)
        mon = time.strftime("%b", lt)
        if abs(self.now - ts) < 182 * 86400:
            return f"{mon} {lt.tm_mday:>2} {lt.tm_hour:02d}:{lt.tm_min:02d}"
        return f"{mon} {lt.tm_mday:>2}  {lt.tm_year}"

    def blocks_k(self, n):
        if n[F.A_TYPE] == F.T_DIR:
            return max(4, -(-int(n[F.A_SIZE] or 4096) // 4096) * 4)
        if n[F.A_TYPE] == F.T_LINK:
            return 0
        sz = n[F.A_SIZE] or 0
        return -(-sz // 4096) * 4

    def ls_line(self, disp, real, n):
        ino = _SX._ino(real, self.fs)
        size = 4096 if n[F.A_TYPE] == F.T_DIR else (n[F.A_SIZE] or 0)
        line = (f"{ino:>9} {self.blocks_k(n):>6} {self.mode_str(n)} {self.nlink(n):>3} "
                f"{_FM._uid_name(n[F.A_UID]):<8} {_FM._gid_name(n[F.A_GID]):<8} {size:>8} "
                f"{self.ls_date(n[F.A_CTIME] or 0)} {disp}")
        if n[F.A_TYPE] == F.T_LINK:
            line += f" -> {n[F.A_TARGET]}"
        return line + "\n"

    def fmt(self, f, disp, real, n, depth, start):
        out = []
        i = 0
        ts = n[F.A_CTIME] or 0
        TT = None

        def tsel(which):  # round 9: the same atime/mtime/ctime/birth (+ns) as stat, ls and python
            nonlocal TT
            if TT is None:
                try:
                    from cowrie.commands import fsview
                    TT = fsview.times(self.fs, real, n)
                except Exception:
                    TT = {k: (int(ts), 0) for k in "amcb"}
            return TT[which]
        while i < len(f):
            c = f[i]
            if c == "\\" and i + 1 < len(f):
                nx = f[i + 1]
                i += 2
                if nx in "01234567":
                    m = re.match(r"[0-7]{1,3}", f[i - 1:])
                    out.append(chr(int(m.group(0), 8)))
                    i += len(m.group(0)) - 1
                    continue
                if nx == "c":
                    self.quit = True
                    break
                out.append({"n": "\n", "t": "\t", "\\": "\\", "a": "\a", "b": "\b", "f": "\f", "r": "\r",
                            "v": "\v"}.get(nx, "\\" + nx))
                continue
            if c != "%" or i + 1 >= len(f):
                out.append(c)
                i += 1
                continue
            m = re.match(r"%([-+ #0]*\d*(?:\.\d+)?)([%pfhPHmMugUGskbtacdilnyYDFS]|[TACB].)", f[i:])
            if not m:
                out.append(f[i + 1] if f[i + 1] != "%" else "%")
                i += 2
                continue
            flags, d = m.group(1), m.group(2)
            i += len(m.group(0))
            t = n[F.A_TYPE]
            size = (int(n[F.A_SIZE] or 4096) or 4096) if t == F.T_DIR else (n[F.A_SIZE] or 0)
            v = ""
            if d == "%":
                v = "%"
            elif d == "p":
                v = disp
            elif d == "f":
                v = posixpath.basename(disp.rstrip("/")) or "/"
            elif d == "h":
                v = posixpath.dirname(disp.rstrip("/")) or ("." if "/" not in disp.rstrip("/") else "/")
            elif d == "P":
                v = disp[len(start):].lstrip("/") if disp.startswith(start) else disp
            elif d == "H":
                v = start
            elif d == "m":
                v = f"{n[F.A_MODE] & 0o7777:o}"
            elif d == "M":
                v = self.mode_str(n)
            elif d == "u":
                v = _FM._uid_name(n[F.A_UID])
            elif d == "g":
                v = _FM._gid_name(n[F.A_GID])
            elif d == "U":
                v = str(n[F.A_UID])
            elif d == "G":
                v = str(n[F.A_GID])
            elif d == "s":
                v = str(size)
            elif d == "k":
                v = str(self.blocks_k(n))
            elif d == "b":
                v = str(self.blocks_k(n) * 2)
            elif d in ("t", "a", "c"):
                sec, ns = tsel({"t": "m", "a": "a", "c": "c"}[d])
                v = time.strftime("%a %b %e %H:%M:%S.", time.localtime(sec)) + f"{ns:09d}0" + time.strftime(" %Y", time.localtime(sec))
            elif d == "d":
                v = str(depth)
            elif d == "i":
                v = str(_SX._ino(real, self.fs))
            elif d == "l":
                v = str(n[F.A_TARGET] or "") if t == F.T_LINK else ""
            elif d == "n":
                v = str(self.nlink(n))
            elif d in ("y", "Y"):
                v = {F.T_DIR: "d", F.T_LINK: "l", F.T_BLK: "b", F.T_CHR: "c", F.T_FIFO: "p", F.T_SOCK: "s"}.get(t, "f")
            elif d == "D":
                try:
                    from cowrie.commands import fsview
                    ma, mi = fsview.dev(real, self.user if isinstance(getattr(self, "user", None), dict) else {})
                    v = str(ma * 256 + mi)
                except Exception:
                    v = "2049"
            elif d == "F":
                v = self.fstype(real)
            elif d == "S":
                v = "1.0" if size else "1.0"
            elif d[0] in "TACB":
                k = d[1]
                sec, ns = tsel({"T": "m", "A": "a", "C": "c", "B": "b"}[d[0]])
                lt = time.localtime(sec)
                if k == "@":
                    v = f"{sec}.{ns:09d}0"
                elif k == "+":
                    v = time.strftime("%Y-%m-%d+%H:%M:%S", lt) + f".{ns:09d}0"
                elif k in "aAbBcdDeFhHIjklmMnpRrsStTuUVwWxXyYZz":
                    v = time.strftime("%" + k, lt)
                    if k == "T":
                        v += f".{ns:09d}0"
                    elif k == "S":
                        v += f".{ns:09d}0"
                    elif k == "s":
                        v = str(sec)
                else:
                    v = ""
            if flags:
                try:
                    v = ("%" + flags + "s") % v
                except (ValueError, TypeError):
                    pass
            out.append(v)
        return "".join(out)

    # ---------------------------------------------------------------- -exec
    def run_execs(self):
        from shlex import quote as _q
        script = "\n".join(" ".join(_q(a) for a in argv) for argv in self.exec_jobs[:2000])
        self.flush()
        try:
            from cowrie.shell.honeypot import HoneyPotShell
            sh = HoneyPotShell(self.protocol, interactive=False, pid=self.pid, ppid=self.ppid, comm="find")
            sh.name = "find"
            self.protocol.cmdstack.append(sh)
            sh.lineReceived(script)
        except Exception:
            pass


def _reg(cls, *names):
    for n in names:
        commands[n] = cls


_reg(Command_set, "set")
_reg(Command_unset, "unset")
_reg(Command_history, "history")
_reg(Command_jobs, "jobs")
_reg(Command_wait, "wait")
_reg(Command_fg, "fg")
_reg(Command_bg, "bg")
_reg(Command_disown, "disown")
_reg(Command_time, "time")
_reg(Command_ulimit, "ulimit")
_reg(Command_dbracket, "[[")
_reg(Command_bash, "bash", "/bin/bash", "/usr/bin/bash", "sh", "/bin/sh", "/usr/bin/sh", "dash", "/bin/dash",
     "/usr/bin/dash", "rbash", "/bin/rbash", "/usr/bin/rbash")
_reg(Command_yes, "yes", "/usr/bin/yes", "/bin/yes")
_reg(Command_sleep, "sleep", "/bin/sleep", "/usr/bin/sleep")
for _c, _n in ((Command_gzip, "gzip"), (Command_gunzip, "gunzip"), (Command_zcat, "zcat")):
    _reg(_c, _n, f"/usr/bin/{_n}", f"/bin/{_n}")
for _c, _n in ((Command_xz, "xz"), (Command_unxz, "unxz"), (Command_xzcat, "xzcat"), (Command_lzma, "lzma"),
               (Command_unlzma, "unlzma"), (Command_lzcat, "lzcat")):
    _reg(_c, _n, f"/usr/bin/{_n}", f"/bin/{_n}")
_reg(Command_cat, "cat", "/bin/cat", "/usr/bin/cat")
_reg(Command_dd, "dd", "/bin/dd", "/usr/bin/dd")
_reg(Command_curl, "curl", "/usr/bin/curl")
_reg(Command_wget, "wget", "/usr/bin/wget")
_reg(Command_find, "find", "/bin/find", "/usr/bin/find")


# ---------------------------------------------------------------- chmod -R (stock parses -R but never recurses)
from cowrie.commands.chmod import Command_chmod as _StockChmod  # noqa: E402


class Command_chmod(_StockChmod):
    def call(self) -> None:
        self.hh_rec = False
        for a in self.args:
            if a == "--":
                break
            if a == "--recursive" or (a.startswith("-") and not a.startswith("--") and "R" in a
                                      and re.fullmatch(r"-[cfvR]+", a)):
                self.hh_rec = True
        return super().call()

    def change_mode(self, file: str, mode: str) -> None:
        super().change_mode(file, mode)
        if not getattr(self, "hh_rec", False):
            return
        path = self.fs.resolve_path(file, self.cwd)
        try:
            if not self.fs.isdir(path) or self.fs.islink(path):
                return
            entries = self.fs.get_path(path)
        except Exception:
            return
        for e in list(entries):
            name = e[F.A_NAME]
            if name in (".", ".."):
                continue
            self.change_mode(posixpath.join(file, name), mode)


_reg(Command_chmod, "chmod", "/bin/chmod", "/usr/bin/chmod")


# ---------------------------------------------------------------- round 10 (2026-12-10): ldd / ld.so / tty
# ldd: one ASLR layout per run like the kernel's top-down mmap: ld.so highest, each library right below the previous
# one (load order), vdso near the stack. ld.so: the program interpreter runs programs, --list = ldd, --verify, errors.
from cowrie.commands import binstubs as _BS  # noqa: E402
from cowrie.commands import sysextra as _SXM  # noqa: E402

LIB_SIZE = {
    "libc.so.6": 0x1e1000, "libselinux.so.1": 0x2c000, "libpcre2-8.so.0": 0x9a000, "libm.so.6": 0xdd000,
    "libz.so.1": 0x1c000, "libcrypto.so.3": 0x45b000, "libssl.so.3": 0x9c000, "libtinfo.so.6": 0x30000,
    "libacl.so.1": 0xa000, "libsystemd.so.0": 0xd8000, "libgcrypt.so.20": 0x127000, "liblzma.so.5": 0x2c000,
    "libzstd.so.1": 0xc4000, "liblz4.so.1": 0x22000, "libgpg-error.so.0": 0x2a000, "libpam.so.0": 0x12000,
    "libaudit.so.1": 0x2a000, "libcap-ng.so.0": 0x7000, "libcrypt.so.1": 0x3b000, "libexpat.so.1": 0x2c000,
    "libgssapi_krb5.so.2": 0x55000, "libkrb5.so.3": 0xd6000, "libk5crypto.so.3": 0x32000, "libcom_err.so.2": 0x6000,
    "libkrb5support.so.0": 0x11000, "libkeyutils.so.1": 0x7000, "libresolv.so.2": 0x13000, "libwrap.so.0": 0xc000,
    "libpopt.so.0": 0xe000, "libxxhash.so.0": 0x16000, "libsystemd-shared-252.so": 0x230000, "libblkid.so.1": 0x4a000,
    "libcap.so.2": 0x9000, "libip4tc.so.2": 0x9000, "libkmod.so.2": 0x1b000, "libmount.so.1": 0x50000,
    "libseccomp.so.2": 0x13000, "libpthread.so.0": 0x6000, "libdl.so.2": 0x6000, "librt.so.1": 0x6000,
}
LD_SO = "/lib64/ld-linux-x86-64.so.2"
LD_NAMES = (LD_SO, "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
            "/usr/lib64/ld-linux-x86-64.so.2")


def _lib_size(lib: str) -> int:
    if lib in LIB_SIZE:
        return LIB_SIZE[lib]
    h = sum(lib.encode()) * 2654435761 % 0x30
    return 0x10000 + h * 0x1000


def ldd_lines(prog_base: str) -> list:
    libs = _BS.LDD_LIBS.get(prog_base, ["libc.so.6"])
    r = random.SystemRandom()
    ld = (0x7f << 40) | (r.randrange(0x0100000, 0xfffffff) << 12)
    vdso = (0x7ffc << 32) + (r.randrange(0, 0x3fffe0) << 12)  # 0x7ffc00000000-0x7fffffe00000, above the stack gap
    cur = ld - 0x2000 - r.choice((0x0, 0x2000, 0x4000))  # ld.so.cache / rtld data mapped below ld.so first
    out = [f"\tlinux-vdso.so.1 (0x{vdso:016x})"]
    for lib in libs:
        cur -= _lib_size(lib)
        out.append(f"\t{lib} => /lib/x86_64-linux-gnu/{lib} (0x{cur:016x})")
    out.append(f"\t/lib64/ld-linux-x86-64.so.2 (0x{ld:016x})")
    return out


def _elf_kind(cmd, path: str):
    """'dir' | 'missing' | 'elf' | 'noelf' (cmd = a binstubs B command)."""
    if not cmd.fs.exists(path):
        return "missing"
    if cmd.fs.isdir(path):
        return "dir"
    real = cmd.real(path, "e") or path
    data = (cmd.read(real) or b"")[:4]
    nd = cmd.node(real)
    if data == b"\x7fELF" or (not data and nd is not None and nd[F.A_MODE] & 0o111
                              and real.startswith(("/usr/bin/", "/usr/sbin/", "/usr/lib", "/bin/", "/sbin/"))):
        return "elf"
    return "noelf"


class Command_ldd10(_BS.Command_ldd):
    cmd_name = "ldd"

    def run(self):
        if "--help" in self.args:
            self.write("Usage: ldd [OPTION]... FILE...\n      --help              print this help and exit\n"
                       "      --version           print version information and exit\n"
                       "  -d, --data-relocs       process data relocations\n"
                       "  -r, --function-relocs   process data and function relocations\n"
                       "  -u, --unused            print unused direct dependencies\n"
                       "  -v, --verbose           print all information\n\n"
                       "For bug reporting instructions, please see:\n<http://www.debian.org/Bugs/>.\n")
            return
        if "--version" in self.args:
            return super().run()
        bad = [x for x in self.args if x.startswith("-") and x not in ("-d", "-r", "-u", "-v", "--data-relocs",
                                                                      "--function-relocs", "--unused", "--verbose", "--")]
        if bad:
            o = bad[0]
            msg = f"unrecognized option '{o}'" if o.startswith("--") else f"invalid option -- '{o[1:2]}'"
            self.errorWrite(f"ldd: {msg}\nTry `ldd --help' for more information.\n")
            self.exit_code = 1
            return
        a = [x for x in self.args if not x.startswith("-")]
        if not a:
            self.errorWrite("ldd: missing file arguments\nTry `ldd --help' for more information.\n")
            self.exit_code = 1
            return
        for f in a:
            p = self.ap(f)
            if len(a) > 1:
                self.write(f"{f}:\n")
            k = _elf_kind(self, p)
            if k == "missing":
                self.errorWrite(f"ldd: {f}: No such file or directory\n")
                self.exit_code = 1
            elif k == "dir":
                self.errorWrite(f"ldd: {f}: not regular file\n")
                self.exit_code = 1
            elif k == "noelf":
                self.write("\tnot a dynamic executable\n")
                self.exit_code = 1
            else:
                real = self.real(p, "e") or p
                self.write("\n".join(ldd_lines(posixpath.basename(real))) + "\n")


LDSO_HELP = """Usage: {argv0} [OPTION]... EXECUTABLE-FILE [ARGS-FOR-PROGRAM...]
You have invoked 'ld.so', the program interpreter for dynamically-linked
ELF programs.  Usually, the program interpreter is invoked automatically
when a dynamically-linked executable is started.

You may invoke the program interpreter program directly from the command
line to load and run an ELF executable file; this is like executing that
file itself, but always uses the program interpreter you invoked,
instead of the program interpreter specified in the executable file you
run.  Invoking the program interpreter directly provides access to
additional diagnostics, and changing the dynamic linker behavior without
setting environment variables (which would be inherited by subprocesses).

  --list                list all dependencies and how they are resolved
  --verify              verify that given object really is a dynamically linked
                        object we can handle
  --inhibit-cache       Do not use /etc/ld.so.cache
  --library-path PATH   use given PATH instead of content of the environment
                        variable LD_LIBRARY_PATH
  --glibc-hwcaps-prefix PREFIX
                        set the prefix of the glibc-hwcaps subdirectories
  --glibc-hwcaps-mask MASK
                        only search glibc-hwcaps subdirectories matching MASK
  --inhibit-rpath LIST  ignore RUNPATH and RPATH information in object names
                        in LIST
  --audit LIST          use objects named in LIST as auditors
  --preload LIST        preload objects named in LIST
  --argv0 STRING        set argv[0] to STRING before running
  --list-tunables       list all tunables with minimum and maximum values
  --list-diagnostics    list diagnostics information
  --help                display this help and exit
  --version             output version information and exit

This program interpreter self-identifies as: /lib64/ld-linux-x86-64.so.2

Shared library search path:
  (libraries located via /etc/ld.so.cache)
  /lib/x86_64-linux-gnu (system search path)
  /usr/lib/x86_64-linux-gnu (system search path)
  /lib (system search path)
  /usr/lib (system search path)

Subdirectories of glibc-hwcaps directories, in priority order:
  x86-64-v4
  x86-64-v3 (supported, searched)
  x86-64-v2 (supported, searched)

Legacy HWCAP subdirectories under library search path directories:
  haswell (AT_PLATFORM; supported, searched)
  tls (supported, searched)
  avx512_1
  x86_64 (supported, searched)
"""
LDSO_VERSION = ("ld.so (Debian GLIBC 2.36-9+deb12u14) stable release version 2.36.\n"
                "Copyright (C) 2022 Free Software Foundation, Inc.\n"
                "This is free software; see the source for copying conditions.  There is NO\n"
                "warranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR\nPURPOSE.\n")


class Command_ldso(_BS.B):
    cmd_name = "ld-linux-x86-64.so.2"

    def run(self):
        argv0 = getattr(self.pp, "argv0", None) or LD_SO
        args = list(self.args)
        mode = "run"
        new_argv0 = None
        while args and args[0].startswith("--"):
            o = args.pop(0)
            if o == "--":
                break
            if o in ("--list", "--verify"):
                mode = o[2:]
            elif o in ("--inhibit-cache",):
                pass
            elif o in ("--library-path", "--glibc-hwcaps-prefix", "--glibc-hwcaps-mask", "--inhibit-rpath",
                       "--audit", "--preload", "--argv0"):
                if not args:
                    self.errorWrite(f"{argv0}: option '{o}' requires an argument\n"
                                    f"Try '{argv0} --help' for more information.\n")
                    self.exit_code = 1
                    return
                v = args.pop(0)
                if o == "--argv0":
                    new_argv0 = v
            elif o == "--help":
                self.write(LDSO_HELP.format(argv0=argv0))
                return
            elif o == "--version":
                self.write(LDSO_VERSION)
                return
            elif o in ("--list-tunables", "--list-diagnostics"):
                self.write("glibc.rtld.nns: 0x4 (min: 0x1, max: 0x10)\n" if o == "--list-tunables" else
                           "dl_pagesize=0x1000\ndl_platform=\"haswell\"\n")
                return
            else:
                self.errorWrite(f"{argv0}: unrecognized option '{o}'\nTry '{argv0} --help' for more information.\n")
                self.exit_code = 1
                return
        if not args:
            self.errorWrite(f"{argv0}: missing program name\nTry '{argv0} --help' for more information.\n")
            self.exit_code = 1
            return
        prog = args[0]
        p = self.ap(prog) if "/" in prog else None
        k = _elf_kind(self, p) if p else "missing"
        if mode == "verify":
            self.exit_code = 0 if k == "elf" else (2 if k == "noelf" else 1)
            return
        if k != "elf":
            why = {"missing": "cannot open shared object file: No such file or directory",
                   "dir": "cannot read file data: Is a directory",
                   "noelf": "invalid ELF header"}[k]
            self.errorWrite(f"{prog}: error while loading shared libraries: {prog}: {why}\n")
            self.exit_code = 127
            return
        real = self.real(p, "e") or p
        try:  # r13: the loader mmap()s the file PROT_EXEC -> EPERM on a noexec mount
            from cowrie.commands import r13_noexec as _NX
            if _NX.noexec_file(self.protocol.fs, p):
                self.errorWrite(f"{prog}: error while loading shared libraries: {prog}: "
                                "failed to map segment from shared object\n")
                self.exit_code = 127
                return
        except ImportError:
            pass
        if mode == "list":
            self.write("\n".join(ldd_lines(posixpath.basename(real))) + "\n")
            return
        cls = self.protocol.getCommand(real, (self.environ.get("PATH") or "/usr/bin:/bin").split(":"), self.cwd)
        if cls is None:
            cls = self.protocol.getCommand(posixpath.basename(real), (self.environ.get("PATH") or "/usr/bin:/bin").split(":"),
                                           self.cwd)
        if cls is None or cls is Command_ldso:
            self.exit_code = 0
            return
        try:
            self.pp.argv0 = new_argv0 or prog
        except Exception:
            pass
        self.exec_command(self.pp, cls, *args[1:])
        return True


class Command_tty10(_SXM.Command_tty):
    """tty: this login's own pts (round 10: procdyn registry; sysextra's says /dev/pts/0 for everyone)."""

    def run(self):
        if "-s" in self.args or "--silent" in self.args or "--quiet" in self.args:
            self.exit_code = 0 if self.has_pty else 1
            return
        if "--help" in self.args:
            self.write("Usage: tty [OPTION]...\nPrint the file name of the terminal connected to standard input.\n\n"
                       "  -s, --silent, --quiet   print nothing, only return an exit status\n"
                       "      --help        display this help and exit\n"
                       "      --version     output version information and exit\n\n"
                       "GNU coreutils online help: <https://www.gnu.org/software/coreutils/>\n"
                       "Report any translation bugs to <https://translationproject.org/team/>\n"
                       "Full documentation <https://www.gnu.org/software/coreutils/tty>\n"
                       "or available locally via: info '(coreutils) tty invocation'\n")
            return
        if "--version" in self.args:
            self.write("tty (GNU coreutils) 9.1\nCopyright (C) 2022 Free Software Foundation, Inc.\n"
                       "License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n"
                       "This is free software: you are free to change and redistribute it.\n"
                       "There is NO WARRANTY, to the extent permitted by law.\n\nWritten by David MacKenzie.\n")
            return
        extra = [x for x in self.args if not x.startswith("-") or x == "-"]
        if extra:
            self.errorWrite(f"tty: extra operand '{extra[0]}'\nTry 'tty --help' for more information.\n")
            self.exit_code = 2
            return
        if not self.has_pty:
            self.write("not a tty\n")
            self.exit_code = 1
            return
        path = None
        try:
            from cowrie.shell import procdyn
            path = procdyn.tty_path(self.protocol)
        except Exception:
            pass
        self.write((path or self.environ.get("SSH_TTY") or "/dev/pts/0") + "\n")


_reg(Command_ldd10, "ldd", "/usr/bin/ldd", "/bin/ldd")
_reg(Command_ldso, *LD_NAMES)
_reg(Command_tty10, "tty", "/usr/bin/tty", "/bin/tty")
