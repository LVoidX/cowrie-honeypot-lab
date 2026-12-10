# lab realism patch 2026-12-10 (round 8): `kill` like bash 5.2 / procps-ng 4.0.2.
# Blind audit a2: as mark `kill -0 1`, `kill -0 999999`, `kill -9 1`, `kill 397` all returned 0 (stock Cowrie's kill
# was a no-op). Now: permission + existence checks against the same process table ps/top/pgrep use
# (fmtcmds._build_procs), the bash error texts, `kill -l/-L` tables, signal name/number conversion, jobspecs, and
# killing your own shell / sshd / everything (-1) really ends the session. /usr/bin/kill = procps wording.
# /bin/killall (psmisc is not installed on this box) -> "No such file or directory" (stock mapped it to a no-op).
# Installed as src/cowrie/commands/killfix.py (apply.sh module loop, after binstubs).
from __future__ import annotations

from cowrie.commands.sysextra import Base

commands: dict = {}

SIGS = {1: "HUP", 2: "INT", 3: "QUIT", 4: "ILL", 5: "TRAP", 6: "ABRT", 7: "BUS", 8: "FPE", 9: "KILL", 10: "USR1",
        11: "SEGV", 12: "USR2", 13: "PIPE", 14: "ALRM", 15: "TERM", 16: "STKFLT", 17: "CHLD", 18: "CONT", 19: "STOP",
        20: "TSTP", 21: "TTIN", 22: "TTOU", 23: "URG", 24: "XCPU", 25: "XFSZ", 26: "VTALRM", 27: "PROF", 28: "WINCH",
        29: "IO", 30: "PWR", 31: "SYS"}
for _i in range(34, 65):
    SIGS[_i] = "RTMIN" if _i == 34 else ("RTMAX" if _i == 64 else (f"RTMIN+{_i - 34}" if _i <= 49 else f"RTMAX-{64 - _i}"))
BYNAME = {v: k for k, v in SIGS.items()}
BYNAME.update({"IOT": 6, "POLL": 29, "CLD": 17})


def sig_num(spec: str):
    s = spec.upper()
    if s.isdigit():
        n = int(s)
        return n if 0 <= n <= 64 else None
    if s.startswith("SIG"):
        s = s[3:]
    return BYNAME.get(s)


def bash_table() -> str:
    out, col = [], 0
    for n in sorted(SIGS):
        out.append(f"{n:2d}) SIG{SIGS[n]}")
        col += 1
        out.append("\t" if col < 5 else "\n")
        if col == 5:
            col = 0
    if col:
        out.append("\n")
    return "".join(out)


def procps_table() -> str:
    # procps kill -L: 7 per row, "%2d %-8s"
    out, col = [], 0
    for n in sorted(SIGS):
        out.append(f"{n:2d} {SIGS[n]:<8s}")
        col += 1
        if col == 7:
            out.append("\n")
            col = 0
        else:
            out.append(" ")
    if col:
        out[-1] = "\n"
    return "".join(out)


class Command_kill(Base):
    """bash builtin kill (bare name) and procps /usr/bin/kill (full path)."""
    cmd_name = "kill"

    @property
    def builtin(self) -> bool:
        a0 = getattr(self.pp, "argv0", None) or "kill"
        return "/" not in a0

    def pre(self) -> str:
        if self.builtin:
            return getattr(self.shell, "error_prefix", lambda: "-bash: ")() + "kill: "
        return "kill: "

    def usage(self):
        if self.builtin:
            self.errorWrite(f"{self.pre()}usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]\n")
            self.exit_code = 2
        else:
            self.errorWrite("\nUsage:\n kill [options] <pid> [...]\n\nOptions:\n <pid> [...]            send signal to every <pid> listed\n"
                            " -<signal>, -s, --signal <signal>\n                        specify the <signal> to be sent\n"
                            " -q, --queue <value>    integer value to be sent with the signal\n"
                            " -l, --list=[<signal>]  list all signal names, or convert one to a name\n"
                            " -L, --table            list all signal names in a nice table\n\n"
                            " -h, --help     display this help and exit\n -V, --version  output version information and exit\n\n"
                            "For more details see kill(1).\n")
            self.exit_code = 1

    def run(self):
        args = list(self.args)
        sig = 15
        if not args:
            return self.usage()
        if args[0] in ("-l", "-L", "--list", "--table") or args[0].startswith("--list="):
            rest = args[1:] if not args[0].startswith("--list=") else [args[0].split("=", 1)[1]]
            if not rest:
                if args[0] in ("-L", "--table") and not self.builtin:
                    self.write(procps_table())
                elif self.builtin:
                    self.write(bash_table())
                else:
                    self.write(" ".join(SIGS[n] for n in sorted(SIGS) if n <= 31) + "\n")
                return
            for r in rest:
                if r.isdigit():
                    n = int(r)
                    if n > 128:
                        n -= 128
                    if n in SIGS:
                        self.write(SIGS[n] + "\n")
                    else:
                        self.errorWrite(f"{self.pre()}{r}: invalid signal specification\n" if self.builtin
                                        else f"kill: unknown signal: {r}\n")
                        self.exit_code = 1
                else:
                    n = sig_num(r)
                    if n is None:
                        self.errorWrite(f"{self.pre()}{r}: invalid signal specification\n" if self.builtin
                                        else f"kill: unknown signal name {r}\n")
                        self.exit_code = 1
                    else:
                        self.write(f"{n}\n")
            return
        if args[0] in ("-V", "--version") and not self.builtin:
            self.write("kill from procps-ng 4.0.2\n")
            return
        if args[0] in ("-h", "--help") and not self.builtin:
            self.usage()
            self.exit_code = 0
            return
        if len(args) == 1 and args[0].startswith("-") and args[0] != "-1" and len(args[0]) > 1:
            if sig_num(args[0][1:]) is None and not args[0][1:].isdigit():
                self.errorWrite(f"{self.pre()}{args[0][1:]}: invalid signal specification\n" if self.builtin
                                else f"kill: unknown signal name {args[0][1:]}\n")
                self.exit_code = 1
                return
            return self.usage()
        if args[0] in ("-s", "-n", "--signal"):
            if len(args) < 2:
                self.errorWrite(f"{self.pre()}{args[0]}: option requires an argument\n")
                return self.usage()
            n = sig_num(args[1])
            if n is None:
                self.errorWrite(f"{self.pre()}{args[1]}: invalid signal specification\n" if self.builtin
                                else f"kill: unknown signal name {args[1]}\n")
                self.exit_code = 1
                return
            sig = n
            args = args[2:]
        elif args[0].startswith("-") and len(args[0]) > 1 and args[0] != "--" and not args[0][1:].isdigit() or \
                args[0].startswith("-") and args[0][1:].isdigit() and len(args) > 1:
            n = sig_num(args[0][1:])
            if n is None:
                self.errorWrite(f"{self.pre()}{args[0][1:]}: invalid signal specification\n" if self.builtin
                                else f"kill: unknown signal name {args[0][1:]}\n")
                self.exit_code = 1
                return
            sig = n
            args = args[1:]
        if args and args[0] == "--":
            args = args[1:]
        if not args:
            return self.usage()
        try:
            from cowrie.commands.fmtcmds import _build_procs
            procs, _me = _build_procs(self, "kill")
        except Exception:
            procs = []
        table = {int(p["pid"]): p for p in procs}
        # pids handed out to this session's commands / background jobs (shell job tables, if any)
        jobs = self._jobs()
        shells = [s for s in getattr(self.protocol, "cmdstack", []) if hasattr(s, "queue_line")]
        my_uid = int(self.user.get("uid", 0))
        login_pid = int(getattr(self.protocol, "login_pid", 0) or 0)
        rc = 0
        die = None
        for a in args:
            if a.startswith("%"):
                j = self._job(jobs, a)
                if j is None:
                    if self.builtin:
                        self.errorWrite(f"{self.pre()}{a}: no such job\n")
                    else:
                        self.errorWrite(f"kill: cannot find process \"{a}\"\n")
                    rc = 1
                    continue
                v = j[1]
                if isinstance(v, dict) and v.get("end") is not None and v["end"] <= __import__("time").time() and sig:
                    self._err(v.get("pid"), "No such process")  # already finished, only not reported yet
                    rc = 1
                    continue
                self._kill_job(j, sig)
                continue
            try:
                pid = int(a)
            except ValueError:
                if self.builtin:
                    self.errorWrite(f"{self.pre()}{a}: arguments must be process or job IDs\n")
                else:
                    self.errorWrite(f"kill: cannot find process \"{a}\"\n")
                rc = 1
                continue
            if pid == -1:
                if sig != 0 and my_uid != 0 and sig in (1, 9):
                    die = 128 + sig
                continue
            target = abs(pid) if pid < 0 else pid
            jp = self._job_by_pid(jobs, target)  # round 10b: one of this shell's background jobs
            if jp is not None and isinstance(jp[1], dict) and (jp[1].get("end") is None or jp[1]["end"] > __import__("time").time()):
                self._kill_job(jp, sig)
                continue
            p = table.get(target)
            if p is None and target == 0:
                continue
            if p is None:
                jp = self._job_by_pid(jobs, target)
                if jp is not None:
                    self._kill_job(jp, sig)
                    continue
                self._err(a, "No such process")
                rc = 1
                continue
            if my_uid != 0 and int(p.get("uid", 0)) != my_uid:
                self._err(a, "Operation not permitted")
                rc = 1
                continue
            if sig == 0:
                continue
            # our own processes: the login shell / sshd session end the connection on fatal signals
            shell_pids = {s.pid for s in shells}
            fatal_to_shell = sig not in (2, 3, 15, 17, 18, 19, 20, 21, 22, 23, 28)
            if target in shell_pids and fatal_to_shell:
                die = 128 + sig
            elif target == login_pid and sig in (1, 2, 9, 15):
                die = 128 + sig
            elif target == login_pid - 6 and my_uid == 0 and sig in (1, 9, 15):
                die = 128 + sig
        self.exit_code = rc
        if die is not None:
            self._die(die)
            return True
        return

    def _err(self, a, msg):
        if self.builtin:
            self.errorWrite(f"{self.pre()}({a}) - {msg}\n")
        else:
            self.errorWrite(f"kill: ({a}): {msg}\n" if False else f"kill: sending signal to {a} failed: {msg}\n")

    def _jobs(self):
        out = []
        for s in getattr(self.protocol, "cmdstack", []):
            for attr in ("jobs", "hh_jobs", "bg_jobs"):
                j = getattr(s, attr, None)
                if isinstance(j, dict):
                    out += [(k, v) for k, v in j.items()]
                elif isinstance(j, list):
                    for i, v in enumerate(j, 1):
                        if isinstance(v, dict) and "n" in v:  # hh_shell job: its own job number
                            if not any(w is v for _k, w in out):
                                out.append((v["n"], v))
                        else:
                            out.append((i, v))
        return out

    @staticmethod
    def _jpid(v):
        if isinstance(v, dict):
            return v.get("pid")
        return getattr(v, "pid", None)

    def _job(self, jobs, spec):
        if not jobs:
            return None
        s = spec[1:]
        if s in ("", "%", "+"):
            return jobs[-1]
        if s == "-":
            return jobs[-2] if len(jobs) > 1 else jobs[-1]
        if s.isdigit():
            for k, v in jobs:
                if str(k) == s or str(getattr(v, "num", v.get("num") if isinstance(v, dict) else "")) == s:
                    return (k, v)
            return None
        hits = []
        for k, v in jobs:  # %name (command starts with) / %?text (contains)
            c = str(v.get("cmd", "") if isinstance(v, dict) else getattr(v, "cmd", ""))
            if (s.startswith("?") and s[1:] in c) or (not s.startswith("?") and c.startswith(s)):
                hits.append((k, v))
        return hits[0] if len(hits) == 1 else None

    def _job_by_pid(self, jobs, pid):
        for k, v in jobs:
            if self._jpid(v) == pid:
                return (k, v)
        return None

    def _kill_job(self, job, sig):
        if sig == 0:
            return
        k, v = job
        if isinstance(v, dict) and "pid" in v:  # round 10b: hh_shell job table entry
            try:
                from cowrie.shell import hh_shell as _HH
                _HH.kill_job(v, sig)
            except Exception:
                pass
            return
        for meth in ("kill", "terminate", "cancel"):
            fn = getattr(v, meth, None)
            if callable(fn):
                try:
                    fn(sig) if meth == "kill" else fn()
                except TypeError:
                    try:
                        fn()
                    except Exception:
                        pass
                except Exception:
                    pass
                return

    def _die(self, code):
        """A fatal signal to our own shell (or sshd / everything): the shell goes away like `exit`."""
        def go():
            try:
                sh = self.shell
                if sh in self.protocol.cmdstack and hasattr(sh, "exit_shell"):
                    self.exited = True
                    if self in self.protocol.cmdstack:
                        self.protocol.cmdstack.remove(self)
                    sh.exit_shell(code)
                    if self.protocol.cmdstack:
                        self.protocol.cmdstack[-1].resume()
                    else:
                        self.protocol.end_process(code)
                    return
            except Exception:
                pass
            self.exit(code)
        self.callLater(0.05, go)


class Command_nofile(Base):
    def run(self):
        a0 = getattr(self.pp, "argv0", None) or self.cmd_name
        pre = getattr(self.shell, "error_prefix", lambda: "-bash: ")()
        self.errorWrite(f"{pre}{a0}: No such file or directory\n")
        self.exit_code = 127


for _n in ("kill",):
    commands[_n] = Command_kill
for _n in ("/bin/kill", "/usr/bin/kill"):
    commands[_n] = Command_kill
for _n in ("/bin/killall", "/usr/bin/killall", "/bin/killall5"):
    commands[_n] = Command_nofile
try:
    from cowrie.commands.binstubs import Command_pgrep as _Pg
    commands["/bin/pkill"] = _Pg
except Exception:
    pass
