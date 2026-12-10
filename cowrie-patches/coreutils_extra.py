"""lab realism patch (2026-12-08): coreutils that stock Cowrie lacks (they answered exit 126 =
"Permission denied", a honeypot tell; a Go-based scanner's "do sort/head/... work?" check failed on sort).
Installed as src/cowrie/commands/coreutils_extra.py + listed in commands/__init__.py by apply.sh."""

from __future__ import annotations

import hashlib
import posixpath
import shlex

from cowrie.shell.command import HoneyPotCommand

commands = {}


class _StdinCollector(HoneyPotCommand):
    """Collect file operands (from the fake fs) or stdin, then call finish(chunks)."""

    consumes_stdin = True
    takes_files = True

    def start(self) -> None:
        try:
            self._start()
        except Exception:  # never leave the session hanging on a bug in this patch
            self.exit_code = 1
            self.exit()

    def _start(self) -> None:
        self._buf = bytearray()
        self.opts = [a for a in self.args if a.startswith("-") and a != "-"]
        files = [a for a in self.args if not (a.startswith("-") and a != "-")] if self.takes_files else []
        if files:
            chunks = []
            for f in files:
                if f == "-":
                    chunks.append((f, bytes(self.input_data or b"")))
                    continue
                path = self.fs.resolve_path(f, self.cwd)
                if not self.fs.exists(path):
                    self.errorWrite(f"{self.cmd_name}: {f}: No such file or directory\n")
                    self.exit_code = 1
                    continue
                if self.fs.isdir(path):
                    self.errorWrite(f"{self.cmd_name}: {f}: Is a directory\n")
                    self.exit_code = 1
                    continue
                try:
                    chunks.append((f, self.fs.file_contents(path) or b""))
                except Exception:
                    chunks.append((f, b""))
            self.finish(chunks)
            self.exit()
        elif self.input_data:
            self.finish([("-", bytes(self.input_data))])
            self.exit()

    def lineReceived(self, line: str) -> None:
        self._buf += line.encode() + b"\n"

    def eofReceived(self) -> None:
        self.finish([("-", bytes(self._buf))])
        self.exit()

    def finish(self, chunks) -> None:
        raise NotImplementedError


class Command_sort(_StdinCollector):
    cmd_name = "sort"

    def finish(self, chunks) -> None:
        data = b"".join(c if c.endswith(b"\n") or not c else c + b"\n" for _, c in chunks)
        lines = data.split(b"\n")
        if lines and lines[-1] == b"":
            lines.pop()
        flags = "".join(o.lstrip("-") for o in self.opts if not o.startswith("--"))
        if "n" in flags:
            def key(line: bytes):
                head = line.strip().split(b" ")[0] if line.strip() else b""
                try:
                    return (0, float(head))
                except ValueError:
                    return (0, 0.0)
            lines.sort(key=key)
        else:
            lines.sort(key=(lambda b: b.lower()) if "f" in flags else None)
        if "r" in flags:
            lines.reverse()
        if "u" in flags:
            seen, out = set(), []
            for line in lines:
                if line not in seen:
                    seen.add(line)
                    out.append(line)
            lines = out
        if lines:
            self.writeBytes(b"\n".join(lines) + b"\n")


class _HashSum(_StdinCollector):
    algo = "md5"

    def finish(self, chunks) -> None:
        for name, data in chunks:
            self.write(f"{hashlib.new(self.algo, data).hexdigest()}  {name}\n")


class Command_md5sum(_HashSum):
    cmd_name = "md5sum"
    algo = "md5"


class Command_sha1sum(_HashSum):
    cmd_name = "sha1sum"
    algo = "sha1"


class Command_sha256sum(_HashSum):
    cmd_name = "sha256sum"
    algo = "sha256"


class Command_basename(HoneyPotCommand):
    def call(self) -> None:
        args = [a for a in self.args if a != "--"]
        if not args:
            self.errorWrite("basename: missing operand\nTry 'basename --help' for more information.\n")
            self.exit_code = 1
            return
        name = args[0].rstrip("/") or "/"
        base = posixpath.basename(name) or name
        if len(args) > 1 and base.endswith(args[1]) and base != args[1]:
            base = base[: -len(args[1])]
        self.write(base + "\n")


class Command_dirname(HoneyPotCommand):
    def call(self) -> None:
        args = [a for a in self.args if a != "--"]
        if not args:
            self.errorWrite("dirname: missing operand\nTry 'dirname --help' for more information.\n")
            self.exit_code = 1
            return
        for a in args:
            stripped = a.rstrip("/")
            if not stripped:
                self.write("/\n")
                continue
            d = posixpath.dirname(stripped).rstrip("/")
            self.write((d or ("/" if stripped.startswith("/") else ".")) + "\n")


class Command_xargs(_StdinCollector):
    """`xargs [cmd args...]`: run cmd (default echo) once with all stdin words appended, by queueing
    the command line on the shell (it runs right after xargs exits). Options are ignored."""

    cmd_name = "xargs"
    takes_files = False

    def finish(self, chunks) -> None:
        words = b"".join(c for _, c in chunks).decode(errors="replace").split()
        argv = [a for a in self.args if not a.startswith("-")] or ["echo"]
        if not words and argv != ["echo"]:
            return  # GNU xargs still runs once; for bots `| xargs kill -9` with nothing is a no-op anyway
        line = " ".join(shlex.quote(w) for w in argv + words)
        try:
            stmts = self.shell.bashparser.parse(line)
        except Exception:
            return
        self.shell.cmdpending[0:0] = list(stmts)


class Command_top(HoneyPotCommand):
    """procps-ng 4.0.2 style `top` snapshot (stock Cowrie printed a vim "E82" error = a tell a Go scanner
    flagged as "top-failed"). Uses the same process list as `ps` ([shell] processes) and the shared uptime.
    Prints one frame and exits, with or without -b/-n."""

    MEM_TOTAL_KIB = 4054744

    def call(self) -> None:
        try:
            self._call()
        except Exception:
            self.write("top: failed tty get\n")
            self.exit_code = 1

    def _call(self) -> None:
        flags = "".join(a.lstrip("-") for a in self.args if a.startswith("-"))
        if "v" in flags or "V" in flags:
            self.write("top from procps-ng 4.0.2\n")
            return
        if "h" in flags:
            self.write("\nUsage:\n top -hv | -bcEeHiOSs1 -d secs -n max -u|U user -p pid(s) -o field -w [cols]\n")
            return
        import time

        from cowrie.core import utils

        try:
            user = str(self.user["username"])
        except Exception:
            user = "root"
        procs = [dict(p) for p in (self.protocol.user.server.process or [])]
        now = time.time()
        import random

        base = random.Random(id(self.protocol)).randint(32000, 33000)  # = the sshd PID patched ps shows
        sess = [
            {"USER": "root", "PID": base, "STAT": "Ss", "VSZ": 17708, "RSS": 10880, "TIME": "0:00",
             "COMM": "sshd"},
            {"USER": user, "PID": base + 5, "STAT": "Ss", "VSZ": 8188, "RSS": 4864, "TIME": "0:00",
             "COMM": "bash"},
            {"USER": user, "PID": base + 9, "STAT": "R+", "VSZ": 11668, "RSS": 4992, "TIME": "0:00",
             "COMM": "top", "CPU": 6.2},
        ]
        rows = sorted(procs + sess, key=lambda p: (-float(p.get("CPU") or 0), int(p["PID"])))
        # same numbers as `free` / cat /proc/meminfo (realism/fs/proc/meminfo), procps 4.0.2 formulas
        m = {}
        try:
            for line in (self.fs.file_contents("/proc/meminfo") or b"").decode(errors="replace").splitlines():
                k, _, v = line.partition(":")
                if v.split():
                    m[k.strip()] = int(v.split()[0])
        except Exception:
            pass
        mt = m.get("MemTotal", self.MEM_TOTAL_KIB)
        self.MEM_TOTAL_KIB = mt
        av = m.get("MemAvailable", mt * 9 // 10)
        total = mt / 1024
        used = (mt - av) / 1024
        cache = (m.get("Buffers", 0) + m.get("Cached", 0) + m.get("SReclaimable", 0)) / 1024
        free = m.get("MemFree", mt // 2) / 1024
        avail = av / 1024
        out = [
            f"top - {time.strftime('%H:%M:%S')} up {utils.uptime(self.protocol.uptime())},  1 user,  "
            "load average: 0.00, 0.00, 0.00",
            f"Tasks: {len(rows):>3} total,   1 running, {len(rows) - 1:>3} sleeping,   0 stopped,   0 zombie",
            "%Cpu(s):  0.0 us,  3.1 sy,  0.0 ni, 96.9 id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st ",
            f"MiB Mem : {total:8.1f} total, {free:8.1f} free, {used:8.1f} used, {cache:8.1f} buff/cache     ",
            f"MiB Swap: {0:8.1f} total, {0:8.1f} free, {0:8.1f} used. {avail:8.1f} avail Mem ",
            "",
            "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND",
        ]
        for p in rows:
            stat = str(p.get("STAT", "S"))
            name = str(p.get("COMM") or str(p.get("COMMAND", "?")).strip("[]").split()[0].rsplit("/", 1)[-1])
            if "<" in stat:
                pr, ni = "0", "-20"
            elif "N" in stat:
                pr, ni = ("39", "19") if name == "khugepaged" else ("25", "5")
            elif name.startswith("migration/"):
                pr, ni = "rt", "0"
            else:
                pr, ni = "20", "0"
            rss = int(p.get("RSS") or 0)
            shr = int(rss * 0.68) if rss else 0
            u = str(p["USER"])
            u = u if len(u) <= 8 else u[:7] + "+"
            t = str(p.get("TIME", "0:00"))
            t = f"{t}.{int(p['PID']) * 37 % 100:02d}" if "." not in t else t
            mem = rss * 100 / self.MEM_TOTAL_KIB
            out.append(f"{int(p['PID']):>7} {u:<8} {pr:>3} {ni:>3} {int(p.get('VSZ') or 0):>7} {rss:>6} {shr:>6} "
                       f"{stat[0]} {float(p.get('CPU') or 0):>5.1f} {mem:>5.1f} {t:>9} {name}")
        self.write("\n".join(out) + "\n\n")


for name, cls in {
    "sort": Command_sort, "md5sum": Command_md5sum, "sha1sum": Command_sha1sum, "sha256sum": Command_sha256sum,
    "basename": Command_basename, "dirname": Command_dirname, "xargs": Command_xargs, "top": Command_top,
}.items():
    commands[name] = cls
    commands[f"/usr/bin/{name}"] = cls
    commands[f"/bin/{name}"] = cls

# dash is /bin/sh on Debian 12; stock Cowrie had no command for it -> "cannot execute binary file: Exec format error"
from cowrie.commands.bash import Command_sh  # noqa: E402

for name in ("dash", "/bin/dash", "/usr/bin/dash"):
    commands[name] = Command_sh
