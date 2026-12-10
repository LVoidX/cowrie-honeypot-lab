# lab realism patch 2026-12-09: procps-style top (the bundled txtcmd printed "E82: Cannot allocate any buffer")
from __future__ import annotations
import random, time
from cowrie.shell.command import HoneyPotCommand

commands = {}
MEM_KB = (4054744, 2166112, 1328460, 3652120)  # total, free, cache, avail: same as the fake /proc/meminfo


class Command_top(HoneyPotCommand):
    def snapshot(self) -> str:
        up = int(self.protocol.uptime())
        d, r = divmod(up, 86400); h, m = divmod(r // 60, 60)
        upstr = (f"{d} days, " if d else "") + (f"{h:2d}:{m:02d}" if h else f"{m} min")
        procs = list(getattr(self.protocol.user.server, "process", None) or [])
        tot, free, cache, avail = (x / 1024 for x in MEM_KB)
        used = tot - free - cache
        from cowrie.commands.fmtcmds import _loadavg
        la = list(_loadavg(time.time()))  # = uptime, w, /proc/loadavg
        sy = round(random.uniform(0.0, 3.2), 1)
        out = [f"top - {time.strftime('%H:%M:%S')} up {upstr},  1 user,  load average: {la[0]:.2f}, {la[1]:.2f}, {la[2]:.2f}",
               f"Tasks: {len(procs):3d} total,   1 running, {len(procs) - 1:3d} sleeping,   0 stopped,   0 zombie",
               f"%Cpu(s):  0.0 us, {sy:4.1f} sy,  0.0 ni, {100 - sy:4.1f} id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st",
               f"MiB Mem : {tot:8.1f} total, {free:8.1f} free, {used:8.1f} used, {cache:8.1f} buff/cache",
               f"MiB Swap:      0.0 total,      0.0 free,      0.0 used. {avail:8.1f} avail Mem", "",
               "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND"]
        for p in procs[:40]:
            vsz, rss = int(p.get("VSZ") or 0), int(p.get("RSS") or 0)
            shr = int(rss * 0.7)
            t = str(p.get("TIME") or "0:00")
            ni = "-20" if "<" in str(p.get("STAT")) else "0"
            pr = "0" if ni == "-20" else "20"
            out.append(f"{p.get('PID'):>7} {str(p.get('USER'))[:8]:<8} {pr:>3} {ni:>3} {vsz:>7} {rss:>6} {shr:>6} "
                       f"{str(p.get('STAT') or 'S')[0]} {float(p.get('CPU') or 0):5.1f} {float(p.get('MEM') or 0):5.1f} "
                       f"{t + '.' + str(random.randint(10, 99)):>9} {p.get('COMM') or p.get('COMMAND')}")
        return "\n".join(out) + "\n"

    def call(self) -> None:
        batch = any(a.startswith("-") and "b" in a for a in self.args) or not self.protocol.terminal \
            or not getattr(self.protocol, "interactive", True)
        if batch:
            self.write(self.snapshot())
            return
        self.write("\x1b[H\x1b[2J" + self.snapshot())
        self.interactive_top = True

    def start(self) -> None:  # stay open like real top until q / Ctrl-C
        self.interactive_top = False
        self.call()
        if not self.interactive_top:
            self.exit()

    def lineReceived(self, line: str) -> None:
        if line.strip().lower().startswith("q"):
            self.write("\n"); self.exit()
        else:
            self.write("\x1b[H\x1b[2J" + self.snapshot())

    def handle_CTRL_C(self) -> None:
        self.write("\n"); self.exit()


commands["top"] = Command_top
commands["/usr/bin/top"] = Command_top
