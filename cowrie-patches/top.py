# lab realism patch 2026-12-09: procps-style top (the bundled txtcmd printed "E82: Cannot allocate any buffer")
from __future__ import annotations
import random, time
from cowrie.shell.command import HoneyPotCommand

commands = {}
MEM_KB = (4054744, 2166112, 1328460, 3652120)  # total, free, cache, avail: same as the fake /proc/meminfo


class Command_top(HoneyPotCommand):
    def _table(self):
        """round 10: the same rows as `ps -e` (fmtcmds._build_procs: processes.json + backup jobs + this session's
        chain + other logins + bg jobs), so Tasks: total = `ps -e | wc -l` - 1."""
        try:
            from cowrie.commands.fmtcmds import _build_procs
            procs, _me = _build_procs(self, "top")
            rows = []
            for p in procs:
                if p is _me:  # fmtcmds builds the caller's row as ps; top is bigger and busier
                    rows.append(dict(PID=p["pid"], USER=p["user"], STAT=p["stat"], VSZ=11720, RSS=5376, CPU=0.3,
                                     MEM=round(5376 / MEM_KB[0] * 100, 1), T=0.03, COMM="top", NI=0))
                    continue
                t = float(p["time"] or 0)
                rows.append(dict(PID=p["pid"], USER=p["user"], STAT=p["stat"], VSZ=p["vsz"], RSS=p["rss"],
                                 CPU=p["cpu"], MEM=p["mem"], T=t + (int(p["pid"]) * 37 % 100) / 100 if t else 0.0,
                                 COMM=p["comm"] or p["args"], NI=p["ni"]))
            return rows
        except Exception:
            rows = []
            for p in list(getattr(self.protocol.user.server, "process", None) or []):
                st = str(p.get("STAT") or "S")
                rows.append(dict(PID=p.get("PID"), USER=p.get("USER"), STAT=st, VSZ=int(p.get("VSZ") or 0),
                                 RSS=int(p.get("RSS") or 0), CPU=float(p.get("CPU") or 0), MEM=float(p.get("MEM") or 0),
                                 T=0.0, COMM=p.get("COMM") or p.get("COMMAND"), NI=-20 if "<" in st else 0))
            return rows

    def _users(self) -> int:
        try:
            from cowrie.shell import procdyn as _pd
            return max(1, sum(1 for s in _pd.sessions() if s["pts"] is not None and _pd.visible(s, self.protocol)))
        except Exception:
            return 1

    def snapshot(self) -> str:
        up = int(self.protocol.uptime())
        d, r = divmod(up, 86400); h, m = divmod(r // 60, 60)
        upstr = (f"{d} days, " if d else "") + (f"{h:2d}:{m:02d}" if h else f"{m} min")
        procs = self._table()
        tot, free, cache, avail = (x / 1024 for x in MEM_KB)
        used = tot - free - cache
        from cowrie.commands.fmtcmds import _loadavg
        la = list(_loadavg(time.time()))  # = uptime, w, /proc/loadavg
        sy = round(random.uniform(0.0, 3.2), 1)
        nu = self._users()
        run = max(1, sum(1 for p in procs if str(p["STAT"]).startswith("R")))
        procs.sort(key=lambda p: (-float(p["CPU"] or 0), int(p["PID"] or 0)))
        out = [f"top - {time.strftime('%H:%M:%S')} up {upstr},  {nu} user{'s' if nu != 1 else ''},  load average: "
               f"{la[0]:.2f}, {la[1]:.2f}, {la[2]:.2f}",
               f"Tasks: {len(procs):3d} total, {run:3d} running, {len(procs) - run:3d} sleeping,   0 stopped,   0 zombie",
               f"%Cpu(s):  0.0 us, {sy:4.1f} sy,  0.0 ni, {100 - sy:4.1f} id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st",
               f"MiB Mem : {tot:8.1f} total, {free:8.1f} free, {used:8.1f} used, {cache:8.1f} buff/cache",
               f"MiB Swap:      0.0 total,      0.0 free,      0.0 used. {avail:8.1f} avail Mem", "",
               "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND"]
        for p in procs[:40]:
            vsz, rss = int(p["VSZ"] or 0), int(p["RSS"] or 0)
            shr = int(rss * 0.7)
            ni = int(p["NI"] or 0)
            pr = str(20 + ni)
            cs = int(round(float(p["T"]) * 100))
            tplus = f"{cs // 6000}:{cs // 100 % 60:02d}.{cs % 100:02d}"
            out.append(f"{p['PID']:>7} {str(p['USER'])[:8]:<8} {pr:>3} {ni:>3} {vsz:>7} {rss:>6} {shr:>6} "
                       f"{str(p['STAT'] or 'S')[0]} {float(p['CPU'] or 0):5.1f} {float(p['MEM'] or 0):5.1f} "
                       f"{tplus:>9} {p['COMM']}")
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
