"""lab realism patch r14 (2026-12-11): /proc behaves like procfs on a Debian 12 / Linux 6.1 VM.

Blind audit tells fixed here (lab-verified against a real Debian 12 box):
 * `ls -la /proc` said "total 137438937112" (kcore's size counted as blocks) and listed a stray regular file
   `.reset` from the source image. procfs: st_blocks = 0 everywhere ("total 0"), directories have size 0,
   files size 0 (6.1: also /proc/cmdline; only kcore has a size), IO Block 1024, no birth time ("Birth: -"),
   inode times = when the inode was first looked up (dcache), /proc itself = mount time. `.reset` is gone.
 * every /proc/<pid> of a daemon/kthread (processes.json) had only 19 entries (no mountinfo, attr, fdinfo, ...),
   empty cgroup/limits/mounts, an empty fd/ even for root, and all owned by root. Now they are built by the same
   _piddir as the session's own processes: owner = the ps USER, cgroup = its systemd unit (init.scope for PID 1,
   "/" for kthreads), PID 1's own limits (nofile 1073741816, memlock 64 MiB, core unlimited), fds that agree with
   ss -p (socket inodes of /proc/net/*) and mount (autofs pipe_ino), systemd service environments.
 * ptrace-protected files (maps, smaps, environ, io, ...) of another user's process: "Permission denied".
 * /proc/filesystems was empty: now the list a 6.1 Debian kernel with the box's lsmod modules registers.
 * `ls /proc` cost ~0.5 s CPU (every lookup rebuilt the whole process table): lookups are cached per command.
Loaded as a command module after r13_* (no commands of its own; monkeypatches procdyn/fsview/fileident/fmtcmds)."""
from __future__ import annotations

import hashlib
import os
import re
import time
from types import SimpleNamespace

from cowrie.shell import fs as F
from cowrie.shell import procdyn as PD

commands: dict = {}

A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET = 0, 1, 2, 3, 4, 5, 6, 7, 8
T_LINK, T_DIR, T_FILE = F.T_LINK, F.T_DIR, F.T_FILE
KCORE_SIZE = 140737471594496
CACHE_TTL = 1.0


class PNode(list):
    """A node that lives on procfs (st_blocks 0, st_blksize 1024, no birth time, dir size 0)."""
    __slots__ = ()


def _h(s: str) -> int:
    return int(hashlib.md5(s.encode("utf-8", "replace")).hexdigest()[:8], 16)


# ============================================================================== 1. the base tree
def _convert(node) -> None:
    kids = node[A_CONTENTS]
    if not isinstance(kids, list):
        return
    out = []
    for c in kids:
        if not isinstance(c, list):
            out.append(c)
            continue
        if c[A_NAME] == ".reset":
            continue
        pc = c if isinstance(c, PNode) else PNode(c)
        if pc[A_TYPE] == T_DIR:
            pc[A_SIZE] = 0
            _convert(pc)
        elif pc[A_TYPE] == T_FILE:
            pc[A_SIZE] = KCORE_SIZE if pc[A_NAME] == "kcore" and node[A_NAME] == "proc" else 0
        out.append(pc)
    node[A_CONTENTS] = out


def _convert_sys(node) -> None:
    """sysfs (audit #16 follow-up): no blocks, directories 0 bytes, attribute files 4096 bytes (ref12)."""
    kids = node[A_CONTENTS]
    if not isinstance(kids, list):
        return
    for i, c in enumerate(kids):
        if not isinstance(c, list):
            continue
        pc = c if isinstance(c, PNode) else PNode(c)
        kids[i] = pc
        if pc[A_TYPE] == T_DIR:
            pc[A_SIZE] = 0
            _convert_sys(pc)
        elif pc[A_TYPE] == T_FILE:
            pc[A_SIZE] = 4096


def fix_tree() -> None:
    try:
        from cowrie.core import honeyfs
        tree = honeyfs.get_tree()
    except Exception:
        return
    try:
        j = next(k for k, c in enumerate(tree[A_CONTENTS]) if c[A_NAME] == "sys")
        sysn = tree[A_CONTENTS][j]
        if not isinstance(sysn, PNode):
            sysn = PNode(sysn)
            tree[A_CONTENTS][j] = sysn
        sysn[A_SIZE] = 0
        _convert_sys(sysn)
    except Exception:
        pass
    try:
        i = next(k for k, c in enumerate(tree[A_CONTENTS]) if c[A_NAME] == "proc")
    except StopIteration:
        return
    proc = tree[A_CONTENTS][i]
    if not isinstance(proc, PNode):
        proc = PNode(proc)
        tree[A_CONTENTS][i] = proc
    proc[A_SIZE] = 0
    _convert(proc)


# ============================================================================== 2. procdyn nodes are PNodes
_orig_node = PD._node


_INPROC = [0]  # > 0 while a /proc path is being resolved: only those dynamic nodes are procfs nodes


def _pnode(name, typ, uid, gid, mode, ctime, contents=None, target=None, size=0):
    if typ == T_FILE and mode < 0o10000:
        mode |= 0o100000
    elif typ == T_DIR and mode < 0o10000:
        mode |= 0o40000
    n = _orig_node(name, typ, uid, gid, mode, ctime, contents, target, size)
    # procdyn also builds /srv (borg segments), /sys, /run, /var nodes: those live on ext4/sysfs/tmpfs, not procfs
    # (audit #16: stat %b = 0 and du 12K for a 502 MB borg segment)
    return PNode(n) if _INPROC[0] else n


_orig_with = PD.ProcDyn.__dict__["_with"].__func__


def _with(base, extra, drop=()):
    r = _orig_with(base, extra, drop)
    return PNode(r) if isinstance(base, PNode) else r


# ============================================================================== 3. inode times (dcache model)
_TIMES: dict = {}
# entries something on the box looks up at boot (systemd, mount, udev, sysctl) keep that time
_BOOT_TOP = {"self": 0.9, "thread-self": 0.9, "mounts": 1.4, "net": 2.2, "sys": 1.1, "fs": 3.6, "bus": 4.1,
             "sysvipc": 6.2, "tty": 3.9, "driver": 4.4, "irq": 2.9, "acpi": 3.2, "1": 1.0, "cmdline": 1.0,
             "filesystems": 1.3, "meminfo": 2.6, "stat": 2.7, "swaps": 5.3, "cgroups": 2.0, "devices": 3.4,
             "partitions": 4.8, "modules": 4.6, "consoles": 5.9, "uptime": 7.1, "cpuinfo": 4.0}


def _t(key: str, boot: float) -> float:
    v = _TIMES.get(key)
    if v is not None:
        return v
    parts = key.split("/")
    if key == "/proc":
        v = boot + 0.734 + (_h("pt:/proc") % 100000) / 1e7
    elif len(parts) == 3 and parts[2] in _BOOT_TOP:
        v = boot + _BOOT_TOP[parts[2]] + (_h("pt:" + key) % 1000000) / 1e7
    else:
        v = time.time()
    if len(_TIMES) > 60000:
        for k in list(_TIMES)[:20000]:
            del _TIMES[k]
    _TIMES[key] = v
    return v


def _stamp(r, key: str, boot: float) -> None:
    if not isinstance(r, PNode):
        return
    r[A_CTIME] = _t(key, boot)
    if r[A_TYPE] == T_DIR and isinstance(r[A_CONTENTS], list):
        kids = r[A_CONTENTS]
        for i, c in enumerate(kids):
            if isinstance(c, list):
                if not isinstance(c, PNode):
                    c = kids[i] = PNode(c)
                c[A_CTIME] = _t(key + "/" + c[A_NAME], boot)


# ============================================================================== 4. static processes (processes.json)
_KT_WCHAN = (("kworker/", "worker_thread"), ("ksoftirqd/", "smpboot_thread_fn"), ("migration/", "smpboot_thread_fn"),
             ("cpuhp/", "smpboot_thread_fn"), ("kthreadd", "kthreadd"), ("rcu_preempt", "rcu_gp_kthread"),
             ("rcu_tasks", "rcu_tasks_kthread"), ("kdevtmpfs", "devtmpfsd"), ("kauditd", "kauditd_thread"),
             ("khungtaskd", "watchdog"), ("oom_reaper", "oom_reaper"), ("kcompactd", "kcompactd"),
             ("ksmd", "ksm_scan_thread"), ("khugepaged", "khugepaged"), ("kswapd", "kswapd"),
             ("jbd2/", "kjournald2"), ("scsi_eh_", "scsi_error_handler"), ("kstrp", "rescuer_thread"),
             ("zswap", "rescuer_thread"))
_WCHAN = {"systemd": "ep_poll", "systemd-journal": "ep_poll", "systemd-udevd": "ep_poll",
          "systemd-network": "ep_poll", "systemd-timesyn": "ep_poll", "systemd-logind": "ep_poll",
          "dbus-daemon": "ep_poll", "cron": "hrtimer_nanosleep", "qemu-ga": "do_sys_poll", "sshd": "do_sys_poll",
          "agetty": "wait_woken", "unattended-upgr": "do_sys_poll", "rsync": "do_select"}
_UNITS = {"systemd-journald": "systemd-journald.service", "systemd-udevd": "systemd-udevd.service",
          "systemd-networkd": "systemd-networkd.service", "systemd-timesyncd": "systemd-timesyncd.service",
          "cron": "cron.service", "dbus-daemon": "dbus.service", "systemd-logind": "systemd-logind.service",
          "qemu-ga": "qemu-guest-agent.service", "sshd": "ssh.service", "rsync": "rsync.service",
          "unattended-upgrade-shutdown": "unattended-upgrades.service"}
# PID 1 raises its own limits: RLIMIT_CORE infinity (initialize_coredump), RLIMIT_NOFILE = fs.nr_open
# (systemd sets nr_open to 1073741816), RLIMIT_MEMLOCK bumped to 64 MiB for BPF
_PID1_LIM = {"Max core file size": ("unlimited", "unlimited"), "Max open files": ("1073741816", "1073741816"),
             "Max locked memory": ("67108864", "67108864")}
_NOLIM = ("4294967295",)


def _passwd(fsobj) -> dict:
    c = getattr(fsobj, "_hh14_pw", None)
    if c is not None:
        return c
    out = {}
    try:
        for ln in fsobj.file_contents("/etc/passwd").decode("utf-8", "replace").splitlines():
            f = ln.split(":")
            if len(f) >= 4 and f[2].isdigit():
                out[f[0]] = (int(f[2]), int(f[3]) if f[3].isdigit() else int(f[2]))
    except Exception:
        pass
    try:
        fsobj._hh14_pw = out
    except Exception:
        pass
    return out


def _owner(fsobj, user: str, comm: str) -> dict:
    pw = _passwd(fsobj)
    if user in pw:
        uid, gid = pw[user]
        return {"username": user, "uid": uid, "gid": gid}
    if user.endswith("+"):
        pre = user[:-1]
        cands = [n for n in pw if n.startswith(pre)]
        if cands:
            def score(n):
                k = 0
                while k < min(len(n), len(comm)) and n[k] == comm[k]:
                    k += 1
                return k
            best = max(cands, key=score)
            uid, gid = pw[best]
            return {"username": best, "uid": uid, "gid": gid}
    return {"username": "root", "uid": 0, "gid": 0}


def _locale_lang(fsobj) -> str | None:
    for f in ("/etc/locale.conf", "/etc/default/locale"):
        try:
            for ln in fsobj.file_contents(f).decode("utf-8", "replace").splitlines():
                m = re.match(r'^\s*LANG=["\']?([^"\'\s]+)', ln)
                if m:
                    return m.group(1)
        except Exception:
            continue
    return None


def _net_inodes(p) -> dict:
    """(proto, v6, port) -> inode of the listening/bound socket in /proc/net/{tcp,tcp6,udp,udp6}."""
    out = {}
    for name in ("tcp", "tcp6", "udp", "udp6"):
        try:
            data = PD._sx().proc_net(p, name).decode()
        except Exception:
            continue
        for ln in data.splitlines()[1:]:
            f = ln.split()
            if len(f) > 9 and ":" in f[1]:
                try:
                    port = int(f[1].rsplit(":", 1)[1], 16)
                except ValueError:
                    continue
                if f[2].rsplit(":", 1)[1] == "0000":
                    out.setdefault((name.rstrip("6"), name.endswith("6"), port), f[9])
    return out


RW, RO, WO = 0o120700, 0o120500, 0o120300


def _daemon_fds(fsobj, p, pid: int, base: str, args: str) -> list:
    """(fd, target, link mode) of a boot daemon, consistent with ss -p and mount."""
    sx = PD._sx()
    known = {}
    for _n, _s, _path, ino, _c, upid, fd in getattr(sx, "UNIX_SOCKETS", []):
        if upid == pid:
            known[fd] = (f"socket:[{ino}]", RW)
    socks = [r for r in getattr(sx, "SOCKETS", []) if r[6] == pid]
    if socks:
        inos = _net_inodes(p)
        for proto, la, port, _rq, _sq, _c, _pid, fd in socks:
            v6 = la.startswith("[")
            ino = inos.get((proto, v6, port)) or str(13000 + _h(f"sk:{pid}:{fd}") % 3000)
            known[fd] = (f"socket:[{ino}]", RW)
    seed = f"fd:{pid}"

    def sock(k):
        return f"socket:[{10900 + _h(f'{seed}:{k}') % 6000}]"
    fds: dict = {}
    if pid == 1:
        fds.update({0: ("/dev/null", RW), 1: ("/dev/null", RW), 2: ("/dev/null", RW), 3: ("/dev/kmsg", WO),
                    4: ("anon_inode:[eventpoll]", RW), 5: ("anon_inode:[signalfd]", RW), 6: ("anon_inode:inotify", RO),
                    7: ("/sys/fs/cgroup", RO), 8: ("anon_inode:[timerfd]", RW), 9: ("anon_inode:[eventpoll]", RW),
                    10: ("/proc/1/mountinfo", RO), 11: ("anon_inode:inotify", RO), 12: ("anon_inode:[timerfd]", RW),
                    13: ("/proc/swaps", RO), 14: ("anon_inode:inotify", RO), 15: ("anon_inode:inotify", RO),
                    16: (sock(16), RW), 17: (sock(17), RW), 18: ("anon_inode:[timerfd]", RW), 19: (sock(19), RW),
                    20: ("anon_inode:inotify", RO), 22: (sock(22), RW), 23: (sock(23), RW), 24: (sock(24), RW),
                    26: ("anon_inode:bpf-prog", RW), 28: ("/dev/autofs", RO), 29: (sock(29), RW),
                    30: ("pipe:[13417]", WO), 31: ("/run/initctl", RW), 32: ("anon_inode:bpf-prog", RW),
                    33: (sock(33), RW), 34: (sock(34), RW), 35: (sock(35), RW), 37: (sock(37), RW),
                    38: (sock(38), RW), 39: (sock(39), RW), 41: (sock(41), RW), 42: (sock(42), RW),
                    43: ("anon_inode:bpf-prog", RW), 44: (sock(44), RW), 45: (sock(45), RW), 46: (sock(46), RW),
                    47: (sock(47), RW), 48: (sock(48), RW), 49: (sock(49), RW), 50: (sock(50), RW),
                    51: ("anon_inode:[pidfd]", RW), 52: (sock(52), RW), 53: (sock(53), RW), 54: (sock(54), RW),
                    55: (sock(55), RW), 56: (sock(56), RW), 57: (sock(57), RW), 58: (sock(58), RW)})
    elif base == "agetty":
        tty = "/dev/ttyS0" if "vt220" in args else "/dev/tty1"
        fds.update({0: (tty, RW), 1: (tty, RW), 2: (tty, RW)})
    else:
        fds.update({0: ("/dev/null", RO), 1: (sock(1), RW), 2: (sock(1), RW)})
        if base.startswith("systemd-") or base == "dbus-daemon":
            fds.update({3: (sock(3), RW), 4: ("anon_inode:[eventpoll]", RW), 5: ("anon_inode:[signalfd]", RW),
                        6: ("anon_inode:inotify", RO), 7: (sock(7), RW), 9: ("anon_inode:[timerfd]", RW),
                        11: (sock(11), RW), 12: ("anon_inode:[timerfd]", RW)})
            if base == "systemd-journald":
                mid = ""
                try:
                    mid = fsobj.file_contents("/etc/machine-id").decode().strip()
                except Exception:
                    pass
                jd = f"/var/log/journal/{mid}" if mid and fsobj.exists(f"/var/log/journal/{mid}") else f"/run/log/journal/{mid}"
                fds.update({13: ("/dev/kmsg", RW), 14: ("anon_inode:[timerfd]", RW), 15: (f"{jd}/system.journal", RW),
                            16: (sock(16), RW), 17: (sock(17), RW), 18: (f"{jd}/user-1000.journal", RW),
                            19: (sock(19), RW), 20: (sock(20), RW)})
            if base == "systemd-logind":
                fds.update({13: ("/dev/tty0", RW), 14: ("/dev/input/event0", RW), 15: ("anon_inode:inotify", RO)})
        elif base == "cron":
            fds.update({3: ("/run/crond.pid", WO)})
        elif base == "rsync":
            fds.update({1: ("/dev/null", RW), 2: ("/dev/null", RW), 3: ("/var/log/rsyncd.log", WO)})
        elif base == "sshd":
            fds.update({0: ("/dev/null", RW), 1: ("/dev/null", RW), 2: ("/dev/null", RW)})
        elif base == "qemu-ga":
            fds.update({3: ("anon_inode:[eventfd]", RW), 4: ("/dev/vport2p1", RW), 5: ("anon_inode:[eventfd]", RW)})
        elif base.startswith("python"):
            fds.update({3: ("anon_inode:[eventfd]", RW), 4: (sock(4), RW), 5: ("anon_inode:[eventfd]", RW)})
    for fd, v in known.items():
        fds[fd] = v
    return [(fd, t, m) for fd, (t, m) in sorted(fds.items())]


def _rows(p, cache) -> dict:
    r = cache.get(("rows",))
    if r is None:
        r = {}
        try:
            for row in list(getattr(p.user.server, "process", None) or []):
                r[int(row["PID"])] = row
        except Exception:
            pass
        cache[("rows",)] = r
    return r


def _static_pr(pd, p, pid: int, cache):
    """A procdyn-style process record for a processes.json daemon / kthread, or None."""
    key = ("spr", pid)
    if key in cache:
        return cache[key]
    row = _rows(p, cache).get(pid)
    spr = None
    if row is not None:
        args = str(row.get("COMMAND", ""))
        kthread = args.startswith("[")
        comm = (row.get("COMM") or args.strip("[]").split(" ")[0].split("/")[-1])[:15]
        user = _owner(pd.fs, str(row.get("USER", "root")), comm)
        if pid == 1:
            argv = ["/sbin/init"]
        elif kthread:
            argv = []
        elif args.startswith("sshd: "):
            argv = [args]
        else:
            argv = args.split(" ")
        base = (argv[0].rsplit("/", 1)[-1] if argv and not args.startswith("sshd: ") else ("sshd" if argv else comm))
        ubase = base
        if base.startswith("python") and len(argv) > 1:
            ubase = argv[1].rsplit("/", 1)[-1]
        try:
            from cowrie.commands.fmtcmds import _pid_start
            st = _pid_start(SimpleNamespace(protocol=p), pd.boot(p), pid, time.time())
        except Exception:
            st = pd.boot(p) + min(pid, 900) * 0.05
        if pid == 1:
            cg = "0::/init.scope\n"
        elif kthread:
            cg = "0::/\n"
        elif base == "agetty":
            cg = "0::/system.slice/system-serial\\x2dgetty.slice/serial-getty@ttyS0.service\n" if "vt220" in args \
                else "0::/system.slice/system-getty.slice/getty@tty1.service\n"
        else:
            unit = _UNITS.get(ubase) or _UNITS.get(base) or _UNITS.get(comm) or (ubase + ".service")
            cg = f"0::/system.slice/{unit}\n"
        env = {}
        if not kthread and pid != 1:
            lang = _locale_lang(pd.fs)
            if lang:
                env["LANG"] = lang
            env["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"
            env["INVOCATION_ID"] = hashlib.md5(f"inv:{pid}:{int(pd.boot(p))}".encode()).hexdigest()
            if base not in ("systemd-journald", "agetty"):
                env["JOURNAL_STREAM"] = f"8:{10900 + _h(f'fd:{pid}:1') % 6000}"
            env["SYSTEMD_EXEC_PID"] = str(pid)
            if base == "agetty":
                env["TERM"] = "vt220" if "vt220" in args else "linux"
            if base in ("systemd-journald", "systemd-networkd", "systemd-timesyncd", "systemd-logind", "systemd-udevd"):
                env["NOTIFY_SOCKET"] = "/run/systemd/notify"
                env["WATCHDOG_PID"] = str(pid)
                env["WATCHDOG_USEC"] = "180000000" if base != "systemd-udevd" else "180000000"
            if base in ("systemd-networkd", "systemd-timesyncd", "systemd-logind"):
                env["RUNTIME_DIRECTORY"] = "/run/systemd/" + {"systemd-networkd": "netif",
                                                              "systemd-timesyncd": "timesync",
                                                              "systemd-logind": "inhibit"}[base]
        if kthread:
            wch = next((w for pre, w in _KT_WCHAN if comm.startswith(pre)), "rescuer_thread")
        else:
            wch = _WCHAN.get(comm) or _WCHAN.get(base) or "do_sys_poll"
        if kthread:
            exe = ""
        elif pid == 1:
            exe = "/usr/lib/systemd/systemd"
        elif args.startswith("sshd: "):
            exe = "/usr/sbin/sshd"
        else:
            exe = pd._exe(argv[0] if argv else comm)
            if exe.startswith(("/bin/", "/sbin/")):
                exe = "/usr" + exe
            try:  # /proc/<pid>/exe is the resolved binary (python3 -> python3.11)
                ln = pd.fs.getfile(exe, follow_symlinks=False)
                if ln is not None and ln[A_TYPE] == T_LINK and ln[A_TARGET]:
                    t = str(ln[A_TARGET])
                    exe = t if t.startswith("/") else exe.rsplit("/", 1)[0] + "/" + t
            except Exception:
                pass
        stat_s = str(row.get("STAT", "S"))
        spr = SimpleNamespace(pid=pid, ppid=0 if pid in (1, 2) else (2 if kthread else 1), comm=comm, start_time=st,
                              user=user, owner=user, cwd="/", argv=argv, environ=env, exe=exe, wchan=wch,
                              sid=0 if kthread else pid, tty=False, fds=[] if kthread else _daemon_fds(pd.fs, p, pid, base, args),
                              cgroup=cg, vsz=int(row.get("VSZ") or 0), rss=int(row.get("RSS") or 0),
                              loginuid=4294967295, sessionid=4294967295, running=stat_s.startswith("R"),
                              kthread=kthread, static=True, orig=int(row.get("_orig", pid)))
    cache[key] = spr
    return spr


# ============================================================================== 5. per-command cache
def _ctx(fsobj):
    """(procdyn, protocol, cache dict) for the command that is running now, or (None, None, None)."""
    pd = getattr(fsobj, "procdyn", None)
    if pd is None:
        return None, None, None
    p = pd.proto()
    if p is None:
        return pd, None, None
    try:
        top = p.cmdstack[-1]
        tok = (id(p), id(top), getattr(top, "pid", None), len(p.cmdstack))
    except Exception:
        return pd, p, None
    now = time.time()
    c = fsobj.__dict__.get("_hh14_cache")
    if c is None or c[0] != tok or now - c[1] > CACHE_TTL:
        c = (tok, now, {})
        fsobj.__dict__["_hh14_cache"] = c
    return pd, p, c[2]


_orig_procs = PD.ProcDyn.procs


def _procs(self, p):
    pd, p2, cache = _ctx(self.fs)
    if cache is None or p2 is not p:
        return _orig_procs(self, p)
    r = cache.get(("procs",))
    if r is None:
        r = cache[("procs",)] = _orig_procs(self, p)
    return r


def _canon_key(pd, p, pieces, follow) -> str:
    if len(pieces) >= 2 and pieces[1] in ("self", "thread-self", "mounts", "net") and (len(pieces) > 2 or follow):
        try:
            pieces = pd._resolve_top(p, pieces)
        except Exception:
            pass
    return "/" + "/".join(pieces)


def _static_piddir(pd, p, spr, cache):
    key = ("sdir", spr.pid)
    n = cache.get(key)
    if n is None:
        n = pd._piddir(spr)
        if not isinstance(n, PNode):
            n = PNode(n)
        cache[key] = n
    return n


def _compute(fsobj, orig, path, follow, pd, p, pieces, cache):
    boot = pd.boot(p)
    if len(pieces) >= 2 and pieces[1].isdigit():
        pid = int(pieces[1])
        if pid not in pd.procs(p):
            spr = _static_pr(pd, p, pid, cache)
            if spr is not None:
                node = _static_piddir(pd, p, spr, cache)
                r = node if len(pieces) == 2 else pd._walk(node, pieces[2:], follow)
                _stamp(r, _canon_key(pd, p, pieces, follow), boot)
                return r
    if pieces == ["proc", ".reset"]:
        return None
    r = orig(fsobj, path, follow)
    if r is None:
        return r
    if len(pieces) == 2 and pieces[1].isdigit() and not isinstance(r, PNode) and r[A_TYPE] == T_DIR:
        r = PNode(r)
    if pieces == ["proc"] and isinstance(r[A_CONTENTS], list):
        procs = pd.procs(p)
        kids = []
        for c in r[A_CONTENTS]:
            nm = c[A_NAME]
            if nm == ".reset":
                continue
            if nm.isdigit() and int(nm) not in procs:
                spr = _static_pr(pd, p, int(nm), cache)
                if spr is not None:
                    c = _static_piddir(pd, p, spr, cache)
            kids.append(c)
        have = {c[A_NAME] for c in kids}
        for pid in _rows(p, cache):  # a static row without a pickle dir (should not happen) still gets one
            if str(pid) not in have and pid not in procs:
                spr = _static_pr(pd, p, pid, cache)
                if spr is not None:
                    kids.append(_static_piddir(pd, p, spr, cache))
        r = PNode(r) if not isinstance(r, PNode) else r
        r[A_CONTENTS] = kids
        r[A_SIZE] = 0
    _stamp(r, _canon_key(pd, p, pieces, follow), boot)
    return r


def _wrap_getfile(orig):
    def getfile(self, path, follow_symlinks=True):
        if isinstance(path, str) and path.startswith("/sys"):  # sysfs: no blocks either
            _INPROC[0] += 1
            try:
                return orig(self, path, follow_symlinks)
            finally:
                _INPROC[0] -= 1
        if not isinstance(path, str) or not path.startswith("/proc"):
            return orig(self, path, follow_symlinks)
        _INPROC[0] += 1
        try:
            return _getfile_proc(self, path, follow_symlinks)
        finally:
            _INPROC[0] -= 1

    def _getfile_proc(self, path, follow_symlinks):
        pieces = [x for x in path.split("/") if x]
        if not pieces or pieces[0] != "proc" or "." in pieces or ".." in pieces:
            return orig(self, path, follow_symlinks)
        try:
            pd, p, cache = _ctx(self)
        except Exception:
            pd = p = cache = None
        if cache is None:
            if pieces == ["proc", ".reset"]:
                return None
            return orig(self, path, follow_symlinks)
        key = ("gf", "/".join(pieces), bool(follow_symlinks))
        if key in cache:
            return cache[key]
        try:
            r = _compute(self, orig, path, follow_symlinks, pd, p, pieces, cache)
        except Exception:
            r = orig(self, path, follow_symlinks)
        cache[key] = r
        return r
    getfile._hh14 = True
    return getfile


# ============================================================================== 6. contents
FILESYSTEMS = ("nodev\tsysfs\nnodev\ttmpfs\nnodev\tbdev\nnodev\tproc\nnodev\tcgroup\nnodev\tcgroup2\nnodev\tcpuset\n"
               "nodev\tdevtmpfs\nnodev\tdebugfs\nnodev\ttracefs\nnodev\tsecurityfs\nnodev\tsockfs\nnodev\tbpf\n"
               "nodev\tpipefs\nnodev\tramfs\nnodev\thugetlbfs\nnodev\tdevpts\nnodev\tmqueue\nnodev\tpstore\n"
               "\text3\n\text2\n\text4\nnodev\tautofs\nnodev\tefivarfs\nnodev\tconfigfs\n\tfuseblk\nnodev\tfuse\n"
               "nodev\tfusectl\n\tvfat\nnodev\tbinfmt_misc\n")


def _viewer(p) -> dict:
    try:
        return dict(getattr(p.cmdstack[-1], "user", None) or getattr(p.cmdstack[0], "user", None) or {})
    except Exception:
        return {}


def _limits_text(rows) -> bytes:
    out = "%-25s %-20s %-20s %-10s\n" % ("Limit", "Soft Limit", "Hard Limit", "Units")
    for n, soft, hard, unit in rows:
        out += "%-25s %-20s %-20s " % (n, soft, hard) + ("%-10s\n" % unit if unit else "\n")
    return out.encode()


def _static_contents(pd, p, spr, rest, cache):
    pid = spr.pid
    if len(rest) >= 2 and rest[0] == "task" and rest[1].isdigit():
        rest = rest[2:]
    if not rest:
        return None
    name = rest[0] if len(rest) == 1 else None
    raw = pd._raw(["proc", str(spr.orig)])
    if name in ("cmdline", "comm"):
        rn = next((x for x in (raw[A_CONTENTS] if raw is not None else []) if x[A_NAME] == name), None)
        real = rn[9] if rn is not None and len(rn) > 9 else None
        if real:
            try:
                with open(real, "rb") as fh:
                    data = fh.read()
                if name == "cmdline" and pid == 1:
                    return data
                if data:
                    return data if name == "cmdline" else data
            except Exception:
                pass
        if name == "comm":
            return (spr.comm + "\n").encode()
        return b"".join(a.encode() + b"\0" for a in spr.argv)
    viewer = _viewer(p)
    vuid = int(viewer.get("uid", 0) or 0)
    if name == "cgroup":
        return spr.cgroup.encode()
    if name == "limits":
        rows = []
        for n, soft, hard, unit in PD.LIMITS:
            if pid == 1 and n in _PID1_LIM:
                soft, hard = _PID1_LIM[n]
            rows.append((n, soft, hard, unit))
        return _limits_text(rows)
    if name == "mounts":
        return pd._mounts(viewer)
    if name == "mountinfo":
        return pd._mountinfo(viewer)
    if name == "wchan":
        if vuid != 0 and vuid != int(spr.owner.get("uid", 0)):
            return b"0"
        return spr.wchan.encode()
    if spr.kthread:
        if name == "statm":
            return b"0 0 0 0 0 0 0\n"
        if name in ("maps", "smaps", "environ", "auxv", "numa_maps"):
            return b""
        if name == "smaps_rollup":
            return b""
        if name == "io":
            return (f"rchar: 0\nwchar: 0\nsyscr: 0\nsyscw: 0\nread_bytes: {(_h(f'io:{pid}') % 64) * 4096}\n"
                    f"write_bytes: {(_h(f'iow:{pid}') % 900) * 4096 if spr.comm.startswith(('jbd2', 'kworker')) else 0}\n"
                    f"cancelled_write_bytes: 0\n").encode()
    c = PD._x_pidfile(pd, p, spr, rest)
    if c is None and name is not None:
        c = pd._pidfile(p, spr, name)
    return c


def _wrap_contents(orig):
    def contents(self, path):
        pieces = [x for x in path.split("/") if x]
        if pieces == ["proc", "filesystems"]:
            return FILESYSTEMS.encode()
        if len(pieces) >= 3 and pieces[0] == "proc" and pieces[1].isdigit() and pieces[-1] == "maps" and \
                (len(pieces) == 3 or (len(pieces) == 5 and pieces[2] == "task")):
            try:
                pd, p, cache = _ctx(self.fs)
                pid = int(pieces[1])
                if p is not None and cache is not None and pid not in self.procs(p):
                    spr = _static_pr(self, p, pid, cache)
                    if spr is not None:
                        if spr.kthread or not spr.exe:
                            return b""
                        return PD._maps_v2(SimpleNamespace(pid=pid, exe=spr.exe), self.fs).encode()
            except Exception:
                pass
        data = orig(self, path)
        if data is not None or len(pieces) < 3 or pieces[0] != "proc" or not pieces[1].isdigit():
            return data
        try:
            pd, p, cache = _ctx(self.fs)
            if p is None or cache is None:
                return data
            pid = int(pieces[1])
            if pid in self.procs(p):
                return data
            spr = _static_pr(self, p, pid, cache)
            if spr is None:
                return data
            return _static_contents(self, p, spr, pieces[2:], cache)
        except Exception:
            return data
    return contents


# ============================================================================== 7. permissions (ptrace_may_access)
_PTRACE_LINKS = {"cwd", "root", "exe"}
_PTRACE = {"maps", "smaps", "smaps_rollup", "numa_maps", "pagemap", "mem", "environ", "auxv", "stack", "syscall",
           "personality", "io", "mountstats", "timerslack_ns", "ksm_stat", "ksm_merging_pages"}


def _wrap_perm_check(orig):
    def perm_check(self, path, user, want=""):
        ok = orig(self, path, user, want)
        if ok and user and int(user.get("uid", 0) or 0) != 0 and isinstance(path, str) and path.startswith("/proc/"):
            try:
                pieces = [x for x in path.split("/") if x]
                k = 4 if len(pieces) >= 5 and pieces[2] == "task" else 2
                if len(pieces) > k and pieces[1].isdigit() and pieces[k] in _PTRACE_LINKS and \
                        (len(pieces) > k + 1 or want):
                    d = self.getfile("/proc/" + pieces[1], follow_symlinks=True)
                    if d is not None and int(d[A_UID]) != int(user.get("uid", -1)):
                        return False
            except Exception:
                pass
        if not ok or want != "r" or not user or int(user.get("uid", 0) or 0) == 0 or not isinstance(path, str) \
                or not path.startswith("/proc/"):
            return ok
        try:
            pieces = [x for x in path.split("/") if x]
            if len(pieces) < 3:
                return ok
            name = pieces[4] if pieces[2] == "task" and len(pieces) >= 5 else pieces[2]
            if name not in _PTRACE or (pieces[2] == "task" and len(pieces) != 5) or \
                    (pieces[2] != "task" and len(pieces) != 3):
                return ok
            d = self.getfile("/".join(["", "proc", pieces[1]]), follow_symlinks=True)
            if d is not None and int(d[A_UID]) != int(user.get("uid", -1)):
                return False
        except Exception:
            return ok
        return ok
    perm_check._hh14 = True
    return perm_check


def _wrap_user_gids(orig):
    def _user_gids(self, user):
        key = (str(user.get("username")), user.get("gid"))
        c = self.__dict__.setdefault("_hh14_gids", {})
        v = c.get(key)
        now = time.time()
        if v is not None and now - v[0] < 2.0:
            return set(v[1])
        r = orig(self, user)
        c[key] = (now, set(r))
        return r
    _user_gids._hh14 = True
    return _user_gids


# ============================================================================== 8. stat / ls / find / python see procfs
def _patch_fsview():
    from cowrie.commands import fsview as fv
    if getattr(fv.size, "_hh14", False):
        return
    o_size, o_blocks, o_times = fv.size, fv.blocks, fv.times

    def size(node):
        if isinstance(node, PNode):
            return int(node[A_SIZE] or 0)
        return o_size(node)

    def blocks(node):
        if isinstance(node, PNode):
            return 0
        return o_blocks(node)

    def times(fsobj, path, node, now=None):
        if isinstance(node, PNode):
            t = float(node[A_CTIME] or 0)
            s = int(t)
            ns = int(round((t - s) * 1e9)) % 1000000000
            if not ns:
                ns = _h("pns:" + str(path)) % 1000000000
            return {"a": (s, ns), "m": (s, ns), "c": (s, ns), "b": (0, 0)}
        return o_times(fsobj, path, node, now)
    size._hh14 = True
    fv.size, fv.blocks, fv.times = size, blocks, times


_PCT_O = re.compile(r"(?<!%)((?:%%)*)%([-+ #0-9]*)o")
_PCT_S = re.compile(r"(?<!%)((?:%%)*)%([-+ #0-9]*)([skb])")


def _patch_stat():
    from cowrie.commands import fileident as fi
    from cowrie.commands import sysextra as sx
    ST = fi.Command_stat
    if getattr(ST, "_hh14", False):
        return
    ST._hh14 = True
    o_node, o_write, o_tfmt, o_format = ST.node, ST.write, ST.tfmt, ST.format

    def node(self, p, follow=False):
        self.__dict__["_hh14_denied"] = False
        try:
            if follow and _link_denied(self.fs, self.protocol, p):
                self.__dict__["_hh14_denied"] = True
                self.__dict__["_hh14_pn"] = False
                return None
        except Exception:
            pass
        n = o_node(self, p, follow=follow)
        self.__dict__["_hh14_pn"] = isinstance(n, PNode)
        self.__dict__["_hh14_rl"] = None
        if isinstance(n, PNode) and n[A_TYPE] == T_LINK:
            try:
                if not n[A_TARGET]:
                    self.__dict__["_hh14_rl"] = "No such file or directory"
                elif _link_denied(self.fs, self.protocol, p):
                    self.__dict__["_hh14_rl"] = "Permission denied"
            except Exception:
                pass
        return n

    o_ap = ST.ap

    def ap(self, p):  # stat -L of another user's /proc/<pid>/exe must not resolve the link (EACCES)
        try:
            raw = sx.Command_stat.ap(self, p)
            if _link_denied(self.fs, self.protocol, raw.rstrip("/")):
                return raw.rstrip("/")
        except Exception:
            pass
        return o_ap(self, p)
    ST.ap = ap

    o_err = ST.errorWrite

    def errorWrite(self, data):
        if self.__dict__.get("_hh14_denied") and isinstance(data, str):
            data = data.replace("No such file or directory", "Permission denied")
            self.__dict__["_hh14_denied"] = False
        return o_err(self, data)
    ST.errorWrite = errorWrite

    def write(self, data):
        if self.__dict__.get("_hh14_pn") and isinstance(data, str) and data.startswith("  File: "):
            data = data.replace("IO Block: 4096   ", "IO Block: 1024   ", 1)
            err = self.__dict__.get("_hh14_rl")
            if err:  # coreutils: readlink fails -> error, the File: line without "-> target", exit 1
                self.__dict__["_hh14_rl"] = None
                first, _sep, rest = data.partition("\n")
                if " -> " in first:
                    nm = first[len("  File: "):].rsplit(" -> ", 1)[0]
                    data = "  File: " + nm + "\n" + rest
                    for q in ("'", '"'):
                        if len(nm) > 1 and nm[0] == q and nm[-1] == q:
                            nm = nm[1:-1]
                    o_err(self, f"stat: cannot read symbolic link '{nm}': {err}\n")
                    self.exit_code = 1
        return o_write(self, data)

    def tfmt(self, n, path, which, fmt="%Y-%m-%d %H:%M:%S"):
        if which == "b" and isinstance(n, PNode):
            return "-"
        return o_tfmt(self, n, path, which, fmt)

    def format(self, fmt, nm, p, n, escapes):
        if isinstance(n, PNode):
            fmt = _PCT_O.sub(lambda m: m.group(1) + "%" + m.group(2) + "\x00HH14o", fmt)
            out = o_format(self, fmt, nm, p, n, escapes)
            return re.sub(r"\?\x00HH14o|%[-+ #0-9]*\x00HH14o|\x00HH14o", "1024", out)
        return o_format(self, fmt, nm, p, n, escapes)
    ST.node, ST.write, ST.tfmt, ST.format = node, write, tfmt, format
    # the sysextra base class too (stat -c/--printf/-t fall back to it)
    if not getattr(sx.Command_stat, "_hh14", False):
        sx.Command_stat._hh14 = True
        sx.Command_stat.tfmt = tfmt


def _patch_ls():
    from cowrie.commands import fmtcmds as fm
    LS = fm.Command_ls
    if getattr(LS, "_hh14", False):
        return
    LS._hh14 = True
    o_mk = LS._mk

    def _mk(self, name, path, follow):
        e = o_mk(self, name, path, follow)
        if e is not None and path.startswith(("/proc", "/sys")):
            try:
                n = self.fs.getfile(path, follow_symlinks=bool(follow))
                if isinstance(n, PNode):
                    e.blocks = 0
                    if e.typ == "l" and e.target is not None:
                        err = None
                        if not e.target:
                            err = "No such file or directory"
                        else:
                            pieces = [x for x in path.split("/") if x]
                            k = 4 if len(pieces) >= 5 and pieces[2] == "task" else 2
                            v = _viewer(self.protocol)
                            if len(pieces) == k + 1 and pieces[1].isdigit() and pieces[k] in _PTRACE_LINKS and \
                                    int(v.get("uid", 0) or 0) != 0:
                                d = self.fs.getfile("/proc/" + pieces[1], follow_symlinks=True)
                                if d is not None and int(d[A_UID]) != int(v.get("uid", -1)):
                                    err = "Permission denied"
                        if err:
                            e.target = None
                            self.errorWrite(f"ls: cannot read symbolic link '{path}': {err}\n")
                            self.rc = max(int(getattr(self, "rc", 0) or 0), 1)
            except Exception:
                pass
        return e
    LS._mk = _mk


def _patch_find():
    from cowrie.commands import r8cmds as r8
    FD = getattr(r8, "Command_find", None)
    if FD is None or getattr(FD, "_hh14", False):
        return
    FD._hh14 = True
    o_bk, o_line, o_fmt = FD.blocks_k, FD.ls_line, FD.fmt

    def blocks_k(self, n):
        return 0 if isinstance(n, PNode) else o_bk(self, n)

    def ls_line(self, disp, real, n):
        line = o_line(self, disp, real, n)
        if isinstance(n, PNode) and n[A_TYPE] == T_DIR:
            # o_line printed 4096 for a directory: procfs dirs are 0 bytes
            line = re.sub(r"^(\s*\d+\s+\d+\s+\S+\s+\d+\s+\S+\s+\S+\s+)4096 ", lambda m: m.group(1) + "   0 ", line, count=1)
        return line

    def fmt(self, f, disp, real, n, depth, start):
        if isinstance(n, PNode):
            sz = str(int(n[A_SIZE] or 0))
            f = _PCT_S.sub(lambda m: m.group(1) + (("\x01" + m.group(2) + "\x02") if m.group(3) == "s"
                                                   else "\x04" + m.group(2) + "\x03"), f)
            out = o_fmt(self, f, disp, real, n, depth, start)
            if not isinstance(out, str):
                return out
            out = re.sub("\x01([-+ #0-9]*)\x02", lambda m: ("%" + m.group(1).replace("#", "") + "d") % int(sz), out)
            return re.sub("\x04([-+ #0-9]*)\x03", lambda m: ("%" + m.group(1).replace("#", "") + "d") % 0, out)
        return o_fmt(self, f, disp, real, n, depth, start)
    FD.blocks_k, FD.ls_line, FD.fmt = blocks_k, ls_line, fmt


def _link_denied(fsobj, proto, path) -> bool:
    """readlink(2) of another user's /proc/<pid>/{cwd,root,exe} needs ptrace access: EACCES for non-root."""
    pieces = [x for x in str(path).split("/") if x]
    k = 4 if len(pieces) >= 5 and pieces[2] == "task" else 2
    if len(pieces) != k + 1 or pieces[0] != "proc" or not pieces[1].isdigit() or pieces[k] not in _PTRACE_LINKS:
        return False
    v = _viewer(proto)
    if int(v.get("uid", 0) or 0) == 0:
        return False
    d = fsobj.getfile("/proc/" + pieces[1], follow_symlinks=True)
    return d is not None and int(d[A_UID]) != int(v.get("uid", -1))


def _patch_misc():
    AF = getattr(F, "ActorFS", None)
    if AF is not None and not getattr(AF.getfile, "_hh14", False):
        o_afget = AF.getfile

        def getfile(self, path, follow_symlinks=True):  # stat() through another user's /proc/<pid>/cwd: EACCES
            if follow_symlinks and isinstance(path, str) and path.startswith("/proc/"):
                try:
                    pieces = [x for x in path.split("/") if x]
                    k = 4 if len(pieces) >= 5 and pieces[2] == "task" else 2
                    u = self.user or {}
                    if len(pieces) == k + 1 and pieces[1].isdigit() and pieces[k] in _PTRACE_LINKS and \
                            int(u.get("uid", 0) or 0) != 0:
                        d = self._fs.getfile("/proc/" + pieces[1], follow_symlinks=True)
                        if d is not None and int(d[A_UID]) != int(u.get("uid", -1)):
                            self.denied.append(path)
                            return None
                except Exception:
                    pass
            return o_afget(self, path, follow_symlinks)
        getfile._hh14 = True
        AF.getfile = getfile
    from cowrie.commands import sysextra as sx
    RL = sx.Command_readlink
    if not getattr(RL, "_hh14", False):
        RL._hh14 = True
        o_rlnode = RL.node

        def node(self, p, follow=True):  # /proc/<kthread>/exe: readlink fails with ENOENT
            n = o_rlnode(self, p, follow=follow)
            if isinstance(n, PNode) and n[A_TYPE] == T_LINK:
                if not n[A_TARGET] or _link_denied(self.fs, self.protocol, p):
                    return None
            return n
        RL.node = node
    try:
        from cowrie.commands import pyperl as pp
        H = pp.Host
        if not getattr(H, "_hh14", False):
            H._hh14 = True
            o_rstat, o_mk = H._r_stat, H._mkstat

            def _r_stat(self, ap, follow):
                d = o_rstat(self, ap, follow)
                if isinstance(d, dict) and isinstance(ap, str) and ap.startswith("/proc"):
                    try:
                        n = self.cmd.protocol.fs.getfile(ap, follow_symlinks=follow)
                        if isinstance(n, PNode):
                            d["_pn"] = True
                    except Exception:
                        pass
                return d

            def _mkstat(self, d):
                r = o_mk(self, d)
                if isinstance(d, dict) and d.get("_pn") and isinstance(getattr(r, "_extra", None), dict):
                    r._extra["st_blksize"] = 1024
                return r
            H._r_stat, H._mkstat = _r_stat, _mkstat
    except Exception:
        pass
    try:
        from cowrie.commands import sudofix as sf
        DU = sf.Command_du
        if not getattr(DU, "_hh14", False):
            DU._hh14 = True
            o_own = DU._own

            def _own(self, node, absp):
                if isinstance(node, PNode) and not getattr(self, "apparent", False):
                    return 0
                return o_own(self, node, absp)
            DU._own = _own
    except Exception:
        pass


# ============================================================================== install
def _install():
    if getattr(PD, "_hh14", False):
        return
    PD._hh14 = True
    PD.PNode = PNode
    PD._node = _pnode
    PD.ProcDyn._with = staticmethod(_with)
    PD.ProcDyn.procs = _procs
    PD.ProcDyn.contents = _wrap_contents(PD.ProcDyn.contents)
    HP = F.HoneyPotFilesystem
    if not getattr(HP.getfile, "_hh14", False):
        HP.getfile = _wrap_getfile(HP.getfile)
    if hasattr(HP, "perm_check") and not getattr(HP.perm_check, "_hh14", False):
        HP.perm_check = _wrap_perm_check(HP.perm_check)
    if hasattr(HP, "_user_gids") and not getattr(HP._user_gids, "_hh14", False):
        HP._user_gids = _wrap_user_gids(HP._user_gids)
    for f in (fix_tree, _patch_fsview, _patch_stat, _patch_ls, _patch_find, _patch_misc):
        try:
            f()
        except Exception as e:  # never break the honeypot over a realism detail
            try:
                from twisted.python import log
                log.msg(f"r14_proc: {f.__name__} failed: {e!r}")
            except Exception:
                pass


_install()

