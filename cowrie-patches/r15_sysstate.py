"""lab realism patch r15 (2026-12-11): system-state views that must agree with each other.

Tells fixed (hunt-1211-a 18/21/24, blind audit 17 #5/#6; lab 8 vs a real Debian 12 box):
 * /proc/modules was a Docker host's list (xt_MASQUERADE, br_netfilter, overlay, ...; 74 lines) while lsmod showed the
   VM's 61 modules. Now /proc/modules is rendered from the same table lsmod prints (binstubs.MODULES), in the same
   order, "name size refcnt users, Live 0x..." (addresses 0 for non-root like kptr_restrict, kernel-module-area
   addresses for root).
 * `find -newermt` listed /var/log/btmp.1 although stat said 2026-11-30: find walked the pickle's stale nodes without
   the lookup that refreshes the dynamic /var/log files. find now looks up dynamic directories before descending.
   The same goes for the journal files (system.journal mtime = the last journal write, user-1000.journal = when mark's
   user manager last logged) and /var/lib/apt/lists (dated Mar 15 2025 although apt-daily runs every day).
 * PIDs repeated across boots (rsyncd [410], sshd [397], logind [388], cron [382], ... identical in all 3 boots):
   earlier boots' daemon PIDs get a deterministic per-boot shift (order kept, current boot = what ps shows).
 * boot timeline: ps/proc said sshd started at +19.8 s, systemctl said active at +10 s, systemd-analyze said
   multi-user at +18.4 s, the journal +12.8 s. Now: unit ActiveEnter times, journal boot lines, /proc/<pid>/stat
   starttime of the boot daemons and systemd-analyze time/critical-chain tell one story (sshd forks, listens, then
   "Started", all before multi-user.target).
 * systemctl show lacked ExecMainStartTimestamp/MemoryCurrent/TasksCurrent/ControlGroup/...; "Tasks: 2 (limit: 4575)"
   with one process while threads-max says DefaultTasksMax = 15% of 7995 = 1199.
 * loginctl show-session TimestampMonotonic=0.
 * apt: `apt-cache madison` was an invalid operation; `sl` (bookworm main) could not be located.
Loaded as a command module after r14_exec (monkeypatches only, plus apt-cache)."""
from __future__ import annotations

import hashlib
import random
import re
import time

from cowrie.shell import fs as F
from cowrie.shell import procdyn as PD

commands: dict = {}

A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS = 0, 1, 2, 3, 4, 5, 6, 7
T_DIR, T_FILE = F.T_DIR, F.T_FILE


def _h(s: str) -> int:
    return int(hashlib.md5(s.encode()).hexdigest()[:8], 16)


def _log(msg: str) -> None:
    try:
        from twisted.python import log
        log.msg("r15_sysstate: " + msg)
    except Exception:
        pass


def _viewer_uid(p) -> int:
    try:
        u = getattr(p.cmdstack[-1], "user", None) or getattr(p.cmdstack[0], "user", None) or {}
        return int(u.get("uid", 0) or 0)
    except Exception:
        return 0


# ============================================================================== 1. /proc/modules = lsmod
def _modules_text(root: bool) -> bytes:
    from cowrie.commands import binstubs as BS
    out = []
    addr = 0xffffffffc0000000
    mods = list(BS.MODULES)
    # the module area grows upwards in load order; /proc/modules lists the newest first (= lsmod order)
    addrs = {}
    for n, size, *_r in reversed(mods):
        addrs[n] = addr
        addr += (size + 0xfff) & ~0xfff
    for n, size, cnt, users, _p, _d in mods:
        u = (users + ",") if users else "-"
        a = addrs[n] if root else 0
        out.append(f"{n} {size} {cnt} {u} Live 0x{a:016x}")
    return ("\n".join(out) + "\n").encode()


# ============================================================================== 2. dynamic mtimes
APT_LISTS = "/var/lib/apt/lists"
POINT_RELEASE = 1793441400.0  # Sat 2026-10-31 10:10 UTC (before base-files 12.N install 11-03): last bookworm point release (main/updates Packages)


def _apt_last_run(p, now: float):
    try:
        from cowrie.commands import sysextra as SX
        rs = SX.visit(p).runs("apt-daily.service", now)
        rs = [r for r in rs if r[1] <= now]
        if rs:
            return float(rs[-1][0]), float(rs[-1][1])
    except Exception:
        pass
    d = int(now // 86400) * 86400
    st = d + 6 * 3600 + 23 * 60 + 11.4
    if st > now:
        st -= 86400
    return st, st + 7.9


def _apt_times(p, now: float) -> dict:
    st, en = _apt_last_run(p, now)
    day = int(st // 86400)
    r = random.Random(f"r15apt:{day}")
    sec_rel = st - r.uniform(2.5, 7.5) * 3600     # security InRelease: re-signed several times a day
    upd_rel = st - r.uniform(5, 20) * 3600        # updates InRelease: re-signed daily (Valid-Until)
    r2 = random.Random(f"r15aptsec:{day // 3}")
    sec_pk = st - r2.uniform(14, 70) * 3600       # security Packages: last DSA upload
    return {
        "deb.debian.org_debian_dists_bookworm_InRelease": POINT_RELEASE + 12.0,
        "deb.debian.org_debian_dists_bookworm_main_binary-amd64_Packages.lz4": POINT_RELEASE - 1880.0,
        "deb.debian.org_debian_dists_bookworm-updates_InRelease": upd_rel,
        "deb.debian.org_debian_dists_bookworm-updates_main_binary-amd64_Packages.lz4": POINT_RELEASE + 4.0 * 86400 + 3127.0,
        "deb.debian.org_debian-security_dists_bookworm-security_InRelease": sec_rel,
        "deb.debian.org_debian-security_dists_bookworm-security_main_binary-amd64_Packages.lz4": min(sec_pk, sec_rel - 60),
        "lock": st + 0.31,
        "partial": st + 5.87,
        ".": st + 5.88,
    }


def _child(node, name):
    if node is None or node[A_TYPE] != T_DIR or not isinstance(node[A_CONTENTS], list):
        return None
    return next((x for x in node[A_CONTENTS] if x[A_NAME] == name), None)


def _raw(fsobj, path):
    n = fsobj.fs
    for piece in [x for x in path.split("/") if x]:
        n = _child(n, piece)
        if n is None:
            return None
    return n


def _refresh_apt(pd, p):
    now = time.time()
    d = _raw(pd.fs, APT_LISTS)
    if d is None:
        return
    t = _apt_times(p, now)
    for c in d[A_CONTENTS]:
        mt = t.get(c[A_NAME])
        if mt is not None and mt <= now:
            c[A_CTIME] = mt
    if t["."] <= now:
        d[A_CTIME] = t["."]


def _last_journal_write(p, now: float) -> float:
    try:
        from cowrie.commands import sysextra as SX
        ev = SX.visit(p).events(now)
        if ev:
            return float(ev[-1][SX.J_T])
    except Exception:
        pass
    return now - 2.0


def _refresh_journal(pd, p):
    now = time.time()
    jd = _raw(pd.fs, "/var/log/journal")
    if jd is None:
        return
    for mid in jd[A_CONTENTS]:
        if mid[A_TYPE] != T_DIR or not isinstance(mid[A_CONTENTS], list):
            continue
        for c in mid[A_CONTENTS]:
            if c[A_NAME] == "system.journal":
                c[A_CTIME] = max(float(c[A_CTIME] or 0), min(now, _last_journal_write(p, now) + 0.004))
            elif c[A_NAME] == "user-1000.journal":
                try:
                    lt = float(getattr(p, "logintime", 0) or 0)
                    if lt and _viewer_login_uid(p) == 1000:
                        c[A_CTIME] = max(float(c[A_CTIME] or 0), min(now, lt + 0.43))
                except Exception:
                    pass


def _viewer_login_uid(p) -> int:
    try:
        u = getattr(p.cmdstack[0], "user", None) or {}
        return int(u.get("uid", -1))
    except Exception:
        return -1


def _wrap_var(orig):
    def _var(self, p, pieces):
        orig(self, p, pieces)
        try:
            if pieces[1:3] == ["log", "journal"]:
                _refresh_journal(self, p)
        except Exception as e:
            _log(f"_var: {e!r}")
    _var._r15 = True
    return _var


_APT_MEMO: dict = {}


def _wrap_getfile(orig):
    def getfile(self, path, follow_symlinks=True):
        if isinstance(path, str) and path.lstrip("/").startswith("var/lib/apt"):
            pd = getattr(self, "procdyn", None)
            if pd is not None:
                try:
                    now = time.time()
                    if now - _APT_MEMO.get(id(self.fs), 0) > 2.0:
                        _APT_MEMO[id(self.fs)] = now
                        p = pd.proto()
                        if p is not None:
                            _refresh_apt(pd, p)
                except Exception as e:
                    _log(f"apt getfile: {e!r}")
        return orig(self, path, follow_symlinks)
    getfile._r15 = True
    return getfile


DYN_DIRS = ("/var/log", "/var/lib/apt", APT_LISTS, "/var/log/journal")


def _patch_find():
    from cowrie.commands import r8cmds as r8
    FD = getattr(r8, "Command_find", None)
    if FD is None or getattr(FD.visit, "_r15", False):
        return
    o_visit = FD.visit

    def visit(self, disp, real, n, depth, start):
        try:
            if n is not None and n[A_TYPE] == T_DIR and (real.rstrip("/") in DYN_DIRS
                                                        or real.startswith("/var/log/journal/")):
                n2 = self.fs.getfile(real.rstrip("/") or "/", follow_symlinks=False)
                if n2 is not None and n2[A_TYPE] == T_DIR:
                    n = n2
        except Exception:
            pass
        return o_visit(self, disp, real, n, depth, start)
    visit._r15 = True
    FD.visit = visit


# ============================================================================== 3. boot timeline + PIDs
# (pid, ident in the journal, process start after kernel boot, unit active time, unit name)
DAEMONS = [
    (187, "systemd-journald", 3.412, 3.471, "systemd-journald.service"),
    (212, "systemd-udevd", 3.818, 3.951, "systemd-udevd.service"),
    (341, "systemd-networkd", 6.709, 6.928, "systemd-networkd.service"),
    (365, "systemd-timesyncd", 7.618, 7.806, "systemd-timesyncd.service"),
    (382, "cron", 8.904, 8.905, "cron.service"),
    (383, "dbus-daemon", 8.911, 8.987, "dbus.service"),
    (388, "systemd-logind", 8.938, 9.131, "systemd-logind.service"),
    (391, "qemu-ga", 8.969, 8.970, "qemu-guest-agent.service"),
    (396, "sshd", 8.991, None, None),
    (397, "sshd", 9.062, 9.118, "ssh.service"),
    (401, "agetty", 9.197, 9.198, "getty@tty1.service"),
    (402, "agetty", 9.209, 9.210, "serial-getty@ttyS0.service"),
    (410, "rsyncd", 9.268, 9.268, "rsync.service"),
    (433, "unattended-upgrade", 9.657, 9.658, "unattended-upgrades.service"),
]
KERNEL_S = 3.071        # systemd-analyze "(kernel)": initramfs-tools, so it includes the initrd
MULTI_USER = 12.800     # journal "Reached target multi-user.target"
STARTUP_DONE = 12.928   # journal "Startup finished ... = 12.928s."
# journal boot lines moved onto the timeline: (ident, message prefix) -> seconds after boot
LINE_T = {
    ("systemd-journald", "Journal started"): 3.452,
    ("systemd-logind", "New seat seat0"): 9.084,
    ("systemd-logind", "Watching system buttons"): 9.085,
    ("sshd", "Server listening on 0.0.0.0"): 9.106,
    ("sshd", "Server listening on ::"): 9.107,
    ("cron", "(CRON) INFO (pidfile fd = 3)"): 8.951,
    ("cron", "(CRON) INFO (Running @reboot jobs)"): 8.953,
    ("systemd", "Reached target multi-user.target"): MULTI_USER,
    ("systemd", "Startup finished in"): STARTUP_DONE + 0.0004,
}
_PID_GROUPS = [(187, 212), (341,), (365,), (382, 383, 388, 391), (396, 397, 401, 402, 410, 433)]
# anchor points of the running boot's pid counter: pid -> seconds after boot (kthreads before systemd, then daemons)
_ANCHORS = [(1, 0.0), (2, 0.0), (186, 3.31)] + [(d[0], d[2]) for d in DAEMONS] + [(459, 27.5)]


def boot_pid_start(pid: int) -> float:
    a = _ANCHORS
    if pid <= a[0][0]:
        return a[0][1]
    for (p0, t0), (p1, t1) in zip(a, a[1:]):
        if p0 <= pid <= p1:
            return t0 + (t1 - t0) * (pid - p0) / max(1, p1 - p0)
    return a[-1][1]


def _shift_table(host: str, bi: int) -> dict:
    """Old boot bi: daemon pid -> pid in that boot (deterministic, order kept, never the running boot's pid)."""
    r = random.Random(f"{host}:r15pids:{bi}")
    out = {}
    s0 = r.choice([-1, 1, 2])
    for p in _PID_GROUPS[0]:
        out[p] = p + s0
    base = r.choice([-6, -5, -4, -3, -2, 2, 3, 4, 5, 6, 7, 9])
    cum = base
    for g in _PID_GROUPS[1:]:
        cum += r.choice([0, 0, 1, 2])
        if cum == 0:
            cum = 1
        for p in g:
            out[p] = p + cum
    return out


def _fix_raw(H):
    """Before History._assign: old boots' daemon pids shifted, boot lines put on the common timeline."""
    try:
        boots = list(H.boots)
        nb = len(boots)
        tables = [(_shift_table(H.host, bi) if bi < nb - 1 else {}) for bi in range(nb)]
        starts = [b for b, _e in boots]
        import bisect
        units_t = {"Started " + d[4]: d[3] for d in DAEMONS if d[4]}
        new = []
        for e in H.raw:
            t, ident, pid, msg, unit, kern, prio, sk = e
            bi = max(0, bisect.bisect_right(starts, t) - 1)
            b = starts[bi]
            if type(pid) is int and pid in tables[bi]:
                pid = tables[bi][pid]
            if 0 <= t - b < 20 and isinstance(msg, str):
                for (iid, pre), nt in LINE_T.items():
                    if ident == iid and msg.startswith(pre):
                        t = b + nt
                        break
                else:
                    if ident == "systemd" and msg.startswith("Started "):
                        key = msg.split(" - ", 1)[0]
                        if key in units_t:
                            t = b + units_t[key]
            new.append((t, ident, pid, msg, unit, kern, prio, sk))
        H.raw[:] = new
    except Exception as ex:
        _log(f"_fix_raw: {ex!r}")


def _fix_rsyncd(orig):
    def rsyncd_log(proto, now=None):
        data, mt = orig(proto, now)
        try:
            from cowrie.commands import sysextra as SX
            host, b0 = SX._host_boot(proto)
            H = SX.history(host, b0, now)
            boots = list(H.boots)
            txt = data.decode("utf-8", "replace")
            for bi, (bs, _be) in enumerate(boots):
                old = time.strftime("%Y/%m/%d %H:%M:%S", time.gmtime(bs + 11.3))
                newt = time.strftime("%Y/%m/%d %H:%M:%S", time.gmtime(bs + 9.268 + 0.021))
                pid = 410 if bi == len(boots) - 1 else _shift_table(H.host, bi)[410]
                txt = txt.replace(f"{old} [410] rsyncd version", f"{newt} [{pid}] rsyncd version")
            data = txt.encode()
        except Exception as ex:
            _log(f"rsyncd: {ex!r}")
        return data, mt
    rsyncd_log._r15 = True
    return rsyncd_log


def _patch_history():
    from cowrie.commands import sysextra as SX
    Hc = SX.History
    if getattr(Hc._assign, "_r15", False):
        return
    o_assign = Hc._assign

    def _assign(self):
        if isinstance(getattr(self, "raw", None), list):
            _fix_raw(self)
        return o_assign(self)
    _assign._r15 = True
    Hc._assign = _assign
    if not getattr(SX.rsyncd_log, "_r15", False):
        SX.rsyncd_log = _fix_rsyncd(SX.rsyncd_log)
    # the unit table: ActiveEnter = DAEMONS active time
    for d in DAEMONS:
        if d[4]:
            u = next((x for x in SX.UNITS if x["name"] == d[4]), None)
            if u is not None:
                u["at"] = d[3]
                u["r15_start"] = d[2]
    # DefaultTasksMax = 15% of min(pid_max, threads-max)
    try:
        from cowrie.commands import r12_proc as RP
        SX.TASKS_LIMIT = int(min(4194304, int(RP.THREADS_MAX)) * 15 // 100)
    except Exception:
        pass
    # the history may already be cached (built at import by another module): drop it
    try:
        SX._H_CACHE.clear()
    except Exception:
        pass


def _patch_pid_start():
    from cowrie.commands import fmtcmds as FM
    if getattr(FM._pid_start, "_r15", False):
        return
    o = FM._pid_start

    def _pid_start(cmd, boot, pid, now):
        if 1 <= pid < 460:
            return min(boot + boot_pid_start(pid), now)
        return o(cmd, boot, pid, now)
    _pid_start._r15 = True
    FM._pid_start = _pid_start


# ============================================================================== 4. systemctl show/status, analyze
NOTIFY = {"ssh.service", "systemd-journald.service", "systemd-logind.service", "systemd-networkd.service",
          "systemd-timesyncd.service", "systemd-udevd.service"}
TASKS = {"systemd-timesyncd.service": 2, "unattended-upgrades.service": 2, "qemu-guest-agent.service": 1}


def _mem_bytes(s) -> int:
    m = re.match(r"([\d.]+)([KMG]?)", str(s or "1.0M"))
    if not m:
        return 1048576
    return int(float(m.group(1)) * {"": 1, "K": 1024, "M": 1048576, "G": 1073741824}[m.group(2)])


def _cpu_ns(s) -> int:
    s = str(s or "10ms")
    tot = 0.0
    for v, u in re.findall(r"([\d.]+)(min|ms|s)", s):
        tot += float(v) * {"min": 60, "s": 1, "ms": 0.001}[u]
    return int(tot * 1e9)


def _patch_systemctl():
    from cowrie.commands import sysextra as SX
    C = SX.Command_systemctl
    if getattr(C.v_show, "_r15", False):
        return
    o_show, o_status = C.v_show, C.unit_status

    def v_show(self, args):
        props = self.o["props"]
        buf = []
        o_write = self.write
        self.write = buf.append
        val = self.o["value"]
        self.o["value"] = False
        try:
            o_show(self, args)
        finally:
            self.write = o_write
            self.o["value"] = val
        text = "".join(buf)
        try:
            extra_by_unit = []
            for n in args:
                u = self.find(n)
                if not u:
                    continue
                extra_by_unit.append(self._r15_props(u))
            blocks = text.split("\n\n") if len(args) > 1 else [text]
            out = []
            ui = 0
            for blk in blocks:
                if ui < len(extra_by_unit):
                    ex = extra_by_unit[ui]
                    ui += 1
                    lines = [x for x in blk.split("\n") if x]
                    have = {x.split("=", 1)[0] for x in lines}
                    for k, v in ex:
                        if k in have:
                            lines = [f"{k}={v}" if x.startswith(k + "=") else x for x in lines]
                            continue
                        if props and k not in props:
                            continue
                        if not props:
                            continue  # full dump keeps its own (short) property set
                        lines.append(f"{k}={v}")
                    if props:
                        order = [k for k in props]
                        lines.sort(key=lambda x: order.index(x.split("=", 1)[0]) if x.split("=", 1)[0] in order else 999)
                    if val:
                        lines = [x.split("=", 1)[1] if "=" in x else x for x in lines]
                    out.append("\n".join(lines) + ("\n" if lines else ""))
                else:
                    out.append(blk)
            text = "\n".join(out) if len(args) > 1 else "".join(out)
        except Exception as ex:
            _log(f"show: {ex!r}")
        self.write(text)
    v_show._r15 = True

    def _r15_props(self, u):
        since = self.unit_since(u)
        boot = self.boot
        act = u["active"] == "active"
        st = boot + float(u.get("r15_start", u.get("at", 8)))
        pid = int(u.get("pid") or 0)
        nm = u["name"]
        sl = "system-getty.slice" if nm.startswith("getty@") else \
            "system-serial\\x2dgetty.slice" if nm.startswith("serial-getty@") else "system.slice"

        def ts(t):
            return SX.gm(t, SX.WK) + " UTC" if act else ""

        def mono(t):
            return str(int((t - boot) * 1e6)) if act else "0"
        svc = u["kind"] == "service"
        rows = [("Type", ("notify" if nm in NOTIFY else "oneshot" if u.get("oneshot") else
                          "idle" if "getty@" in nm else "simple")) if svc else None,
                ("ExecMainStartTimestamp", ts(st)) if svc and pid else None,
                ("ExecMainStartTimestampMonotonic", mono(st)) if svc and pid else None,
                ("ActiveEnterTimestamp", ts(since)),
                ("ActiveEnterTimestampMonotonic", mono(since)),
                ("InactiveExitTimestamp", ts(st if pid else since)),
                ("InactiveExitTimestampMonotonic", mono(st if pid else since)),
                ("StateChangeTimestamp", ts(since)),
                ("StateChangeTimestampMonotonic", mono(since)),
                ("MemoryCurrent", str(_mem_bytes(u.get("mem"))) if svc and pid and act else "[not set]"),
                ("TasksCurrent", str(TASKS.get(nm, 1)) if svc and pid and act else "[not set]"),
                ("TasksMax", str(SX.TASKS_LIMIT)),
                ("CPUUsageNSec", str(_cpu_ns(u.get("cpu"))) if svc and act else "[not set]"),
                ("ControlGroup", f"/{sl}/{nm}" if svc and pid and act else ""),
                ("ExecMainCode", "0"), ("ExecMainStatus", "0"),
                ("InvocationID", hashlib.md5(f"inv:{nm}:{int(boot)}".encode()).hexdigest())]
        return [r for r in rows if r]
    C._r15_props = _r15_props
    C.v_show = v_show

    def unit_status(self, u):
        buf = []
        o_write = self.write
        self.write = buf.append
        try:
            o_status(self, u)
        finally:
            self.write = o_write
        text = "".join(buf)
        n = TASKS.get(u["name"], 1)
        text = re.sub(r"Tasks: \d+ \(limit: \d+\)", f"Tasks: {n} (limit: {SX.TASKS_LIMIT})", text)
        self.write(text)
    unit_status._r15 = True
    C.unit_status = unit_status


def _patch_analyze():
    from cowrie.commands import binstubs as BS
    C = getattr(BS, "Command_systemd_analyze", None)
    if C is None or getattr(C.run, "_r15", False):
        return
    o_run = C.run
    us = STARTUP_DONE - KERNEL_S
    mu = MULTI_USER - KERNEL_S

    def rel(t):
        return f"{t - KERNEL_S:.3f}s"
    d = {x[0]: x for x in DAEMONS}
    chain = ("The time when unit became active or started is printed after the \"@\" character.\n"
             "The time the unit took to start is printed after the \"+\" character.\n\n"
             f"multi-user.target @{mu:.3f}s\n"
             f"└─cloud-config.service @{mu - 0.884:.3f}s +872ms\n"
             f"  └─network-online.target @{mu - 0.897:.3f}s\n"
             f"    └─systemd-networkd-wait-online.service @{d[341][3] - KERNEL_S + 0.012:.3f}s +2.874s\n"
             f"      └─systemd-networkd.service @{rel(d[341][2])} +{int((d[341][3] - d[341][2]) * 1000)}ms\n"
             f"        └─systemd-udevd.service @{rel(d[212][2])} +{int((d[212][3] - d[212][2]) * 1000)}ms\n"
             f"          └─systemd-tmpfiles-setup-dev.service @{d[212][2] - KERNEL_S - 0.109:.3f}s +97ms\n"
             f"            └─kmod-static-nodes.service @{d[212][2] - KERNEL_S - 0.307:.3f}s +40ms\n"
             f"              └─systemd-journald.socket @{d[187][2] - KERNEL_S - 0.063:.3f}s\n"
             f"                └─-.mount @{d[187][2] - KERNEL_S - 0.102:.3f}s\n"
             f"                  └─-.slice @{d[187][2] - KERNEL_S - 0.102:.3f}s\n")

    def run(self):
        buf = []
        o_write = self.write
        self.write = buf.append
        try:
            o_run(self)
        finally:
            self.write = o_write
        text = "".join(buf)
        text = text.replace("Startup finished in 3.947s (kernel) + 14.502s (userspace) = 18.449s \n"
                            "multi-user.target reached after 14.460s in userspace.\n",
                            f"Startup finished in {KERNEL_S:.3f}s (kernel) + {us:.3f}s (userspace) = {STARTUP_DONE:.3f}s \n"
                            f"multi-user.target reached after {mu:.3f}s in userspace.\n")
        if "multi-user.target @14.460s" in text:
            i = text.index("The time when unit")
            text = text[:i] + chain
        text = text.replace("  2.874s systemd-networkd-wait-online.service", "  2.874s systemd-networkd-wait-online.service")
        text = re.sub(r"(?m)^\s*\d+ms ssh\.service$", f"{int((d[397][3] - d[396][2]) * 1000):>5}ms ssh.service", text)
        self.write(text)
    run._r15 = True
    C.run = run


# ============================================================================== 5. loginctl
def _wrap_loginctl_run(o_run):
    def run(self):
        buf = []
        o_write = self.write
        self.write = buf.append
        try:
            o_run(self)
        finally:
            self.write = o_write
        text = "".join(buf)
        try:  # binstubs dated the own session 60 s before the login ("New session N" in the journal, who, last)
            ls = float(getattr(self, "login_start", 0) or 0)
            if ls and "binstubs" in (getattr(o_run, "__module__", "") or ""):
                bad = time.strftime("%a %Y-%m-%d %H:%M:%S UTC", time.gmtime(ls - 60))
                good = time.strftime("%a %Y-%m-%d %H:%M:%S UTC", time.gmtime(ls))
                text = text.replace("Timestamp=" + bad, "Timestamp=" + good).replace("Since: " + bad, "Since: " + good)
        except Exception:
            pass
        if "TimestampMonotonic=0\n" in text:
            try:
                import calendar
                boot = float(self.protocol.boot_time())

                def fix(m):
                    st = calendar.timegm(time.strptime(m.group(1), "%a %Y-%m-%d %H:%M:%S"))
                    us = _h(f"lt:{m.group(1)}") % 1000000
                    return f"Timestamp={m.group(1)} UTC\nTimestampMonotonic={max(0, int((st - boot) * 1e6) + us)}\n"
                text = re.sub(r"Timestamp=(\w{3} \d{4}-\d\d-\d\d \d\d:\d\d:\d\d) UTC\nTimestampMonotonic=0\n", fix, text)
            except Exception as e:
                _log(f"loginctl: {e!r}")
        self.write(text)
    run._r15 = True
    return run


def _patch_loginctl():
    cls = []
    try:
        from cowrie.commands import binstubs as BS
        cls.append(getattr(BS, "Command_loginctl", None))
    except Exception:
        pass
    try:
        from cowrie.commands import r12_sessions as RS
        cls += list(getattr(RS, "commands", {}).values())
    except Exception:
        pass
    for C in {c for c in cls if c is not None and hasattr(c, "run")}:
        if getattr(C.__dict__.get("run"), "_r15", False) or "run" not in C.__dict__:
            continue
        if "loginctl" not in (getattr(C, "cmd_name", "") or C.__name__.lower()):
            continue
        C.run = _wrap_loginctl_run(C.__dict__["run"])


# ============================================================================== 6. apt-cache madison, sl
SL = "sl|5.02-1+b1|amd64|23|60||||sl|Corrects common typing error where sl is typed instead of ls"
DEB = "https://deb.debian.org/debian"
DEB_SEC = "https://deb.debian.org/debian-security"


def _patch_apt():
    try:
        from cowrie.commands import r12_packages as RP
        if "sl" not in RP.UNIVERSE:
            RP.UNIVERSE_TXT = RP.UNIVERSE_TXT.rstrip("\n") + "\n" + SL + "\n"
            RP.UNIVERSE.update({k: v for k, v in RP._universe().items() if k == "sl"})
    except Exception as e:
        _log(f"apt universe: {e!r}")
    from cowrie.commands import binstubs as BS
    C = getattr(BS, "Command_apt_cache", None)
    if C is None or getattr(C.run, "_r15", False):
        return
    o_run = C.run

    def run(self):
        a = [x for x in self.args if not x.startswith("-")]
        if a and a[0] == "madison":
            names = a[1:]
            if not names:
                self.errorWrite("E: No packages found\n" if False else "")
                return
            pk = {p["name"]: p for p in BS._pkgs(self)}
            try:
                from cowrie.commands import r12_packages as RP
                uni = RP.UNIVERSE
            except Exception:
                uni = {}
            rows = []
            for n in names:
                n = n.split(":")[0]
                p = pk.get(n)
                ver = p["ver"] if p else (uni[n]["ver"] if n in uni else None)
                if ver is None:
                    self.errorWrite(f"N: Unable to locate package {n}\n")
                    continue
                arch = (p or uni.get(n) or {}).get("arch", "amd64")
                if "deb12u" in ver and p is not None:
                    rows.append((n, ver, f"{DEB_SEC} bookworm-security/main {arch} Packages"))
                rows.append((n, ver, f"{DEB} bookworm/main {arch} Packages"))
            if rows:
                wn = max(len(r[0]) for r in rows)
                wv = max(len(r[1]) for r in rows)
                for n, v, src in rows:
                    self.write(f"{n:>{max(wn, 10)}} | {v:>{wv}} | {src}\n")
            return
        return o_run(self)
    run._r15 = True
    C.run = run


# ============================================================================== 7. /proc file contents
def _wrap_contents(orig):
    def contents(self, path):
        if path in ("/proc/modules",):
            try:
                p = self.proto()
                return _modules_text(p is not None and _viewer_uid(p) == 0)
            except Exception as e:
                _log(f"modules: {e!r}")
        return orig(self, path)
    contents._r15 = True
    return contents


# ============================================================================== 8. lsof = /proc/<pid>/fd
def _lsof_rows(cmd, pid, pr, is_root, inet_rows):
    """lsof rows of one process from the same procfs the shell shows (cwd/rtd/txt/mem + every fd)."""
    from cowrie.commands import sysextra as SX
    fsx = cmd.fs
    user = str((getattr(pr, "user", None) or {}).get("username", "root"))
    comm = str(getattr(pr, "comm", "") or "?")[:9]
    rows = []

    def ino(path):
        try:
            return str(SX._ino(path, fsx, True))
        except Exception:
            return str(2 + _h(path) % 900000)

    def size(path):
        try:
            n = fsx.getfile(path, follow_symlinks=True)
            return str(int(n[A_SIZE] or 0)) if n is not None else "0"
        except Exception:
            return "0"
    cwd = str(getattr(pr, "cwd", "/") or "/")
    exe = str(getattr(pr, "exe", "") or "")
    rows.append((comm, pid, user, "cwd", "DIR", "8,1", "4096", ino(cwd) if cwd != "/" else "2", cwd))
    rows.append((comm, pid, user, "rtd", "DIR", "8,1", "4096", "2", "/"))
    if exe:
        rows.append((comm, pid, user, "txt", "REG", "8,1", size(exe), ino(exe), exe))
        try:
            maps = fsx.file_contents(f"/proc/{pid}/maps") or b""
            seen = [exe]
            for ln in maps.decode("utf-8", "replace").splitlines():
                parts = ln.split()
                if len(parts) >= 6 and parts[5].startswith("/") and parts[5] not in seen:
                    seen.append(parts[5])
                    rows.append((comm, pid, user, "mem", "REG", "8,1", size(parts[5]), parts[4], parts[5]))
        except Exception:
            pass
    try:
        d = fsx.getfile(f"/proc/{pid}/fd", follow_symlinks=True)
        kids = [k for k in (d[A_CONTENTS] if d is not None and isinstance(d[A_CONTENTS], list) else [])
                if str(k[A_NAME]).isdigit()]
    except Exception:
        kids = []
    for k in sorted(kids, key=lambda x: int(x[A_NAME])):
        fd = int(k[A_NAME])
        tgt = str(k[8] or "")
        md = int(k[A_MODE] or 0) & 0o777
        acc = "u" if md & 0o600 == 0o600 else ("r" if md & 0o400 else "w")
        fdn = f"{fd}{acc}"
        m = re.match(r"^/dev/pts/(\d+)$", tgt)
        if m:
            rows.append((comm, pid, user, fdn, "CHR", f"136,{m.group(1)}", "0t0", str(int(m.group(1)) + 3), tgt))
        elif tgt in ("/dev/null", "/dev/ptmx", "/dev/urandom", "/dev/zero"):
            dev, node = {"/dev/null": ("1,3", "4"), "/dev/ptmx": ("5,2", "87"), "/dev/urandom": ("1,9", "9"),
                         "/dev/zero": ("1,5", "5")}[tgt]
            rows.append((comm, pid, user, fdn, "CHR", dev, "0t0", node, tgt))
        elif tgt.startswith("socket:["):
            sino = tgt[8:-1]
            hit = inet_rows.get((pid, fd))
            if hit is not None:
                rows.append((comm, pid, user, fdn) + tuple(hit))
            else:
                addr = f"0x{(0xffff8f0000000000 + (_h('sk' + sino) << 6)) & 0xffffffffffffffff:016x}" if is_root \
                    else "0x0000000000000000"
                rows.append((comm, pid, user, fdn, "unix", addr, "0t0", sino, "type=STREAM (CONNECTED)"))
        elif tgt.startswith("pipe:["):
            rows.append((comm, pid, user, fdn, "FIFO", "0,13", "0t0", tgt[6:-1], "pipe"))
        elif tgt.startswith("anon_inode:"):
            nm = tgt.split(":", 1)[1]
            rows.append((comm, pid, user, fdn, "a_inode", "0,14", "0", "1057", nm if nm.startswith("[") else f"[{nm}]"))
        elif tgt.startswith("/"):
            n = None
            try:
                n = fsx.getfile(tgt, follow_symlinks=True)
            except Exception:
                pass
            isd = n is not None and n[A_TYPE] == T_DIR
            rows.append((comm, pid, user, fdn, "DIR" if isd else "REG", "0,21" if tgt.startswith("/proc/") else "8,1",
                         "0" if tgt.startswith("/proc/") else ("4096" if isd else size(tgt)), ino(tgt), tgt))
        else:
            rows.append((comm, pid, user, fdn, "unknown", "", "", "", tgt))
    return rows


def _patch_lsof():
    from cowrie.commands import sysextra as SX
    C = SX.Command_lsof
    if getattr(C.run, "_r15", False):
        return
    o_run = C.run

    def run(self):
        args = list(self.args)
        if any(a.startswith("-i") or not a.startswith("-") and not (i and args[i - 1] in ("-p", "-u", "-c"))
               for i, a in enumerate(args)) or any(a in ("-h", "-v", "-V", "--help", "--version") for a in args):
            return o_run(self)
        pidf = userf = cmdf = None
        terse = False
        i = 0
        try:
            while i < len(args):
                a = args[i]
                if a in ("-p", "-u", "-c"):
                    v = args[i + 1]
                    i += 2
                elif a[:2] in ("-p", "-u", "-c") and len(a) > 2:
                    v = a[2:]
                    a = a[:2]
                    i += 1
                else:
                    for ch in a[1:]:
                        if ch == "t":
                            terse = True
                        elif ch not in "nPlRbw":
                            return o_run(self)
                    i += 1
                    continue
                if a == "-p":
                    pidf = {int(x) for x in v.split(",") if x.isdigit()}
                elif a == "-u":
                    userf = v
                else:
                    cmdf = v
        except IndexError:
            return o_run(self)
        pd = getattr(self.fs, "procdyn", None) or getattr(getattr(self.protocol, "fs", None), "procdyn", None)
        p = self.protocol
        if pd is None:
            return o_run(self)
        try:
            procs = pd.procs(p)
        except Exception:
            return o_run(self)
        if not self.is_root or pidf:
            inet = {}
            try:
                ip = self.ipaddr()
                cip, cport = self.client()
                for s_ in self.socks():
                    pid_ = s_["proc"][0][1] if s_["state"] == "ESTAB" else s_["pid"]
                    fam = "IPv6" if s_["v6"] else "IPv4"
                    node = "UDP" if s_["netid"] == "udp" else "TCP"
                    lp = s_["lp"] if "-P" in "".join(args) else SX.SERVICES.get(s_["lp"], s_["lp"])
                    if s_["state"] == "ESTAB":
                        nm = f"{ip}:{lp}->{cip}:{cport} (ESTABLISHED)"
                    elif node == "UDP":
                        nm = f"{s_['la'].split('%')[0]}:{lp}"
                    else:
                        nm = f"{'*' if s_['la'] in ('0.0.0.0', '[::]') else s_['la']}:{lp} (LISTEN)"
                    dev = str(20000 + int(SX._md5(f"{pid_}{s_['lp']}{s_['la']}")[:4], 16) % 9000)
                    inet[(pid_, int(s_["fd"]))] = (fam, dev, "0t0", node, nm)
            except Exception:
                pass
            vu = int(self.user.get("uid", 0) or 0) if isinstance(getattr(self, "user", None), dict) else (0 if self.is_root else -1)
            rows = []
            pids = sorted(pidf) if pidf else sorted(procs)
            for pid in pids:
                pr = procs.get(pid)
                if pr is None:
                    if self.is_root and pidf:
                        try:
                            n = self.fs.getfile(f"/proc/{pid}", follow_symlinks=True)
                            if n is None:
                                continue
                            comm = (self.fs.file_contents(f"/proc/{pid}/comm") or b"?").decode().strip()
                            exe = ""
                            try:
                                exe = str((self.fs.getfile(f"/proc/{pid}/exe", follow_symlinks=False) or [None] * 9)[8] or "")
                            except Exception:
                                pass
                            from types import SimpleNamespace as NS
                            owner = {0: "root"}.get(int(n[A_UID]), str(n[A_UID]))
                            try:
                                owner = next(r.split(":")[0] for r in (self.fs.file_contents("/etc/passwd") or b"").decode().splitlines()
                                             if r.split(":")[2:3] == [str(n[A_UID])])
                            except Exception:
                                pass
                            pr = NS(comm=comm, user={"username": owner, "uid": int(n[A_UID])}, cwd="/", exe=exe)
                        except Exception:
                            continue
                    else:
                        continue
                uid = int((getattr(pr, "owner", None) or getattr(pr, "user", None) or {}).get("uid", 0) or 0)
                if not self.is_root and uid != vu:
                    continue
                if not self.is_root and str(getattr(pr, "comm", "")) == "sshd" and \
                        int((getattr(pr, "owner", None) or {}).get("uid", 0) or 0) != vu:
                    continue
                rows += _lsof_rows(self, pid, pr, self.is_root, inet)
            if userf:
                rows = [r for r in rows if r[2] == userf[:8]]
            if cmdf:
                rows = [r for r in rows if r[0].startswith(cmdf)]
            rows = [(r[0], r[1], self.u8(r[2])) + tuple(r[3:]) for r in rows]
            if not rows:
                self.exit_code = 1
                return
            self.table(rows, terse)
            return
        return o_run(self)
    run._r15 = True
    C.run = run


# ============================================================================== install
def _install():
    if getattr(PD, "_hh15", False):
        return
    PD._hh15 = True
    if not getattr(PD.ProcDyn.contents, "_r15", False):
        PD.ProcDyn.contents = _wrap_contents(PD.ProcDyn.contents)
    HP = F.HoneyPotFilesystem
    if not getattr(HP.getfile, "_r15", False):
        HP.getfile = _wrap_getfile(HP.getfile)
    if not getattr(PD.ProcDyn._var, "_r15", False):
        PD.ProcDyn._var = _wrap_var(PD.ProcDyn._var)
    for f in (_patch_find, _patch_history, _patch_pid_start, _patch_systemctl, _patch_analyze, _patch_loginctl,
              _patch_apt, _patch_lsof):
        try:
            f()
        except Exception as e:  # never break the honeypot over a realism detail
            _log(f"{f.__name__} failed: {e!r}")


_install()
