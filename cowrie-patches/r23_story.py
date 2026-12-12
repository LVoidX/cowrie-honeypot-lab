"""lab round 23, module C: story / timeline consistency (lab instance 8).

Everything here is monkeypatching on top of r12..r22:
  C1  one reboot on 2026-10-21 (the "short boot" of the old model is gone: boots() = [10-26 boot, 11-04 boot])
  C2  root's logins are key logins from 10.0.3.14 (root's authorized_keys has from="10.0.3.14", no password)
  C3  mark's key logins stop at his last day (r21_history.DEPART); nothing else of his is touched
  wtmp: no duplicate October block, chronological, microseconds that are not ms-aligned, sshd pids monotonic
"""
import calendar
import hashlib
import random
import threading
import time

DAY = 86400.0
commands = {}


def _log(msg):
    try:
        from twisted.python import log
        log.msg("r23_story: " + msg)
    except Exception:
        pass


def _sx():
    from cowrie.commands import sysextra
    return sysextra


def _h(s: str) -> int:
    return int(hashlib.md5(s.encode()).hexdigest()[:8], 16)


# =============================================================================== C1: one reboot
def _boots(b0: float):
    b0 = float(b0)
    return [(b0 - 9 * DAY + 118, b0 - 47), (b0, None)]


def _old_boots(b0: float):
    """the old three-boot shape; only fed to the older _gen_admin chain, which is written against it"""
    b0 = float(b0)
    return [(b0 - 9 * DAY + 118, b0 - 545), (b0 - 492, b0 - 47), (b0, None)]


_FAKE2REAL = {0: 0, 1: 0, 2: 1}


def _install_history():
    sx = _sx()
    H = sx.History
    if getattr(H._gen_admin, "_r23", False):
        return
    sx.boots = _boots
    orig = H._gen_admin

    def _gen_admin(self):
        real = self.boots
        fake = _old_boots(self.b0)
        fake[0] = (real[0][0], fake[0][1])
        n0 = len(self.sessions)
        procs = self.procs
        tmp = []
        self.boots = fake
        self.procs = [procs[0], tmp, procs[1]]
        try:
            orig(self)
        finally:
            self.boots = real
            self.procs = procs
        depart = _depart()
        root_fp = sx._ed_fp("root@bastion-01")
        b0 = self.b0
        keep = self.sessions[:n0]
        for s in self.sessions[n0:]:
            if s.get("kind") != "admin":
                keep.append(s)
                continue
            s["bi"] = _FAKE2REAL.get(s.get("bi", 1), 1)
            if s["user"] == "root":
                s["auth"], s["fp"] = "publickey", root_fp
            elif s["user"] == "mark" and s["st"] >= depart:
                continue                                   # C3: he left on 2026-11-06
            elif s["user"] == "mark" and s.get("down") and abs(s["en"] - fake[0][1]) < 1:
                # the old model had mark `sudo reboot` here; the one reboot belongs to root's apt upgrade session now
                s["down"] = False
                s["sudo"] = [x for x in s.get("sudo", []) if "reboot" not in x[1]]
            keep.append(s)
        self.sessions[:] = keep
        self.procs_fixed = True

    o_assign = H._assign

    def _assign(self):
        try:
            raw = []
            for e in self.raw:
                t = e[0]
                us = int(round(t * 1e6))
                if us % 1000 == 0 and t > 1e9:
                    t = (us + 1 + _h(f"r23j:{us}:{e[3]}") % 998) / 1e6
                    e = (t,) + tuple(e[1:])
                raw.append(e)
            self.raw = raw
        except Exception as ex:
            _log(f"jitter: {ex!r}")
        return o_assign(self)

    _assign._r23 = True
    H._assign = _assign
    _gen_admin._r23 = True
    _gen_admin.__dict__.setdefault("_chain", orig)
    H._gen_admin = _gen_admin


def _depart():
    try:
        from cowrie.commands import r21_history
        return float(r21_history.DEPART)
    except Exception:
        return float(calendar.timegm((2026, 11, 7, 0, 0, 0)))


# =============================================================================== wtmp
def _fix_pids(sessions, bounds):
    """sessions [(st, en, tty, pid)] sorted by st: a later login never gets a lower pid than an earlier one of the same boot."""
    out, prev, cur = [], 0, None
    for st, en, tty, pid in sorted(sessions, key=lambda x: x[0]):
        b = None
        for bs, be in bounds:
            if bs <= st and (be is None or st < be):
                b = bs
        if b != cur:
            cur, prev = b, 0
        if pid <= prev:
            pid = prev + 2 + _h(f"r23pid:{st}") % 5
        prev = pid
        out.append((st, en, tty, pid))
    return out


def _install_wtmp():
    from cowrie.shell import procdyn as PD
    from cowrie.commands import r16_times as R16, r18_times as R18
    if getattr(PD.var_log, "_r23", False):
        return
    # (a) microseconds: round, never truncate; give the sub-millisecond digits a deterministic value
    def _ut(typ, pid, line, uid_, user, host, t, addr="0.0.0.0"):
        import socket as _so
        import struct as _st
        try:
            a = _so.inet_aton(addr) + bytes(12)
        except OSError:
            a = bytes(16)
        sec = int(t // 1)
        us = int(round((t - sec) * 1e6))
        if us % 1000 == 0:
            us += 1 + _h(f"r23us:{typ}:{pid}:{line}:{user}:{sec}:{us}") % 998
        if us >= 1000000:
            us = 999999
        return _st.pack("<hhi32s4s32s256shhiii16s20s", typ, 0, pid, line.encode()[:32], uid_.encode()[:4],
                        user.encode()[:32], host.encode()[:256], 0, 0, 0, sec, us, a, bytes(20))
    PD._ut = _ut

    # (b) monotonic sshd pids in the generated early/october sessions
    o_early, o_oct = R16.early_sessions, R18.october_sessions

    def early_sessions():
        if "s" not in R16._W1:
            R16._W1["s"] = _fix_pids(o_early(), R16.EARLY_BOOTS)
        return R16._W1["s"]

    def october_sessions():
        if "s" not in R18._OCT:
            R18._OCT["s"] = _fix_pids(o_oct(), [R16.EARLY_BOOTS[-1]])
        return R18._OCT["s"]
    R16.early_sessions, R18.october_sessions = early_sessions, october_sessions
    for k in ("s", "b", "mt"):
        R16._W1.pop(k, None)
    R18._OCT.pop("s", None)

    # (c) the file: one chronological pass, the October block exactly once
    orig = PD.var_log

    def var_log(p, name, now):
        r = orig(p, name, now)
        if name != "wtmp" or r[0] is None:
            return r
        try:
            recs = PD.wtmp_records(p, now)
            if now >= R16.SHUTDOWN_1026:
                recs = [(R16.SHUTDOWN_1026, PD._ut(1, 48, "~", "~~", "shutdown", R16.KOLD, R16.SHUTDOWN_1026))] + recs
            seen, out = set(), []
            for t, b in sorted(recs, key=lambda x: x[0]):
                if b in seen:
                    continue
                seen.add(b)
                out.append((t, b))
            data = b"".join(b for _t, b in out)
            return data, len(data), (out[-1][0] if out else r[2])
        except Exception as ex:
            _log(f"wtmp: {ex!r}")
            return r

    var_log.__dict__.update(getattr(orig, "__dict__", {}))
    var_log._r23 = True
    PD.var_log = var_log


# =============================================================================== C4: borg client start jitter
def _install_borg():
    from cowrie.commands import r22_storage as R22
    if getattr(R22._start, "_r23", False):
        return
    orig = R22._start

    def _start(host, name, day):
        st = orig(host, name, day)
        if (name, day) in R22.LOCK_NIGHTS or day <= R22.INIT_DAY:
            return st
        D = day * DAY
        if st - D >= 9000:            # a late_shift night already
            return st
        r = random.Random(f"{host}:r23st:{name}:{day}")
        x = 0.0
        if name == "nas01":         # snapshot + mount: seconds to a few minutes, now and then long
            x += min(r.expovariate(1 / 240.0), 1500.0) + (r.uniform(500, 1500) if r.random() < 0.10 else 0.0)
        elif name == "smtp01":        # doveadm backup of the mailboxes first
            x += min(r.expovariate(1 / 110.0), 900.0) + (r.uniform(600, 1800) if r.random() < 0.08 else 0.0)
        elif name == "sql01":          # pg_dumpall size varies with the day
            x += min(r.expovariate(1 / 45.0), 400.0) + (r.uniform(400, 1500) if r.random() < 0.06 else 0.0)
        else:                         # www01: the timer's own random delay is already wide
            x += r.uniform(0, 40) + (r.uniform(300, 1200) if r.random() < 0.05 else 0.0)
        return min(st + x, D + 9300 + r.uniform(0, 120)) if st + x > D + 9300 else st + x

    _start._r23 = True
    R22._start = _start


# =============================================================================== C5: the scraper's connections
def _install_scraper():
    from cowrie.commands import r21_monitor as R21M
    if getattr(R21M._estab, "_r23", False):
        return

    def _estab(proto, now):
        """(port, since): node_exporter's side keeps the connection for a while; prometheus reconnects at its own
        pace (idle timeouts, target reloads), so a visitor looking twice an hour apart often sees a new source port."""
        host, b0 = R21M._boot(proto)
        first = b0 + 41.6 + (R21M._h(f"{host}:r21first:{int(b0)}") % 29000) / 1000.0
        since = first
        h = int(now // 3600)
        lo = int(first // 3600)
        while h >= lo:
            k = R21M._h(f"{host}:r23scr:{h}")
            if k % 3 == 0:
                t = h * 3600 + (k >> 4) % 3600 + ((k >> 20) % 1000) / 1000.0
                if first < t <= now:
                    since = t
                    break
            h -= 1
        port = 32768 + R21M._h(f"{host}:r21port:{int(since)}:{int((since % 1) * 1000)}") % 28232
        return port, since

    _estab._r23 = True
    R21M._estab = _estab


# =============================================================================== C6: /boot/config-*
_NEW_OPTS = ("CONFIG_MITIGATION_ITS=", "CONFIG_MITIGATION_TSA=", "CONFIG_MITIGATION_VMSCAPE=")


def _install_config():
    from cowrie.commands import r16_filecontent as R16F
    if getattr(R16F._config, "_r23", False):
        return
    orig = R16F._config

    def _config(abi):
        data = orig(abi)
        if abi == "6.1.0-32-amd64":      # Debian 6.1.129-1 (Feb 2025): built with plain gcc-12 12.2.0-14, no ITS/TSA/VMSCAPE yet
            txt = data.decode()
            txt = txt.replace('CONFIG_CC_VERSION_TEXT="gcc-12 (Debian 12.2.0-14+deb12u1) 12.2.0"',
                              'CONFIG_CC_VERSION_TEXT="gcc-12 (Debian 12.2.0-14) 12.2.0"')
            txt = "".join(ln for ln in txt.splitlines(True) if not ln.startswith(_NEW_OPTS))
            data = txt.encode()
        return data

    _config._r23 = True
    R16F._config = _config


# =============================================================================== C9 + a26: tune2fs numbers
def _install_ext():
    from cowrie.commands import r14_disktools as DT
    # mount counts: sdb1 = mkfs test mounts + the boots since (10-18 2025 .. now = 6) ; sda1 = image builds + 7 boots
    DT.EXT["sda1"]["mounts"] = 10
    DT.EXT["sdb1"]["mounts"] = 8
    # r22 byte model: 2.70 TB stored by the pushes (574 GB of it the seeding night) + 1.30 TB compaction rewrites
    # + ~6% index/hints/manifest/ext4 journal + rsync ~ 4.35 TB at the 2026-10-21 boot; ~4.8 GB/day since (= /proc/diskstats)
    DT.EXT["sdb1"]["kbw"] = (4_243_000_000, 4_650_000)


# =============================================================================== runtime fs nodes
def _fix_nodes():
    from cowrie.shell import fs as F
    from cowrie.commands import r12_packages as RP, r16_times as R16
    sx = _sx()
    tree = RP._tree()
    _log(f'tree {tree is not None}')
    if tree is None:
        return
    b0 = R16._b0()
    n = RP._walk(tree, "/tmp")
    if n is not None and n[F.A_CONTENTS]:
        # tmpfs: its mtime is the last entry created in it (systemd-private dirs at boot)
        n[F.A_CTIME] = max(float(c[F.A_CTIME] or 0) for c in n[F.A_CONTENTS])
    ul = RP._walk(tree, "/var/log/unattended-upgrades/unattended-upgrades-shutdown.log")
    bs = sx.boots(b0)
    if ul is not None:
        ul[F.A_CTIME] = bs[0][1] - 2.15                # written when the unattended-upgrades shutdown hook ran
    # mark's .lesshst: written when he quit `less` inside his last session before he left
    try:
        host = R16.HOST
        H = sx.history(host, b0, time.time())
        dep = _depart()
        last = [s for s in H.sessions if s.get("user") == "mark" and s.get("kind") == "admin" and s["st"] < dep
                and s.get("host", "").startswith("10.0.3.")]
        _log(f'lesshst cands {len(last)} of {len(H.sessions)}')
        if last:
            s = max(last, key=lambda x: x["st"])
            t = s["st"] + (s["en"] - s["st"]) * 0.62 + 0.4137
            _log(f'lesshst t={t}')
            for path in ("/home/mark/.lesshst",):
                x = RP._walk(tree, path)
                if x is not None:
                    x[F.A_CTIME] = t
            d = RP._walk(tree, "/home/mark")
            if d is not None:
                d[F.A_CTIME] = t                      # less rewrites the file through a temp name
    except Exception as ex:
        _log(f"lesshst: {ex!r}")
    # /boot/config-*: sizes follow the content
    from cowrie.commands import r16_filecontent as R16F
    for abi in ("6.1.0-32-amd64", "6.1.0-46-amd64"):
        x = RP._walk(tree, f"/boot/config-{abi}")
        if x is not None and x[F.A_TYPE] == F.T_FILE:
            R16F._set_real(x, f"/boot/config-{abi}", (lambda a=abi: R16F._config(a)))


# =============================================================================== install
def _install():
    try:
        from cowrie.commands import r22_storage as R22
    except Exception:
        R22 = None
    if R22 is not None:
        R22._join_prewarm()
    for f in (_install_history, _install_wtmp, _install_borg, _install_scraper, _install_config, _install_ext):
        try:
            f()
        except Exception:
            import traceback
            _log(f"{f.__name__}: " + traceback.format_exc().replace("\n", " | "))
    if R22 is not None:
        R22._clear()


def _dbg():
    from cowrie.shell import fs as F
    from cowrie.commands import r12_packages as RP
    tree = RP._tree()
    for p in ("/tmp", "/home/mark", "/home/mark/.lesshst", "/var/log/unattended-upgrades/unattended-upgrades-shutdown.log"):
        n = RP._walk(tree, p)
        _log(f"dbg {p} {n[F.A_CTIME] if n else None} id={id(n)}")


def _running():
    _log('running')
    try:
        from cowrie.commands import r22_storage as R22
        try:
            _fix_nodes()
        except Exception:
            import traceback
            _log("fix_nodes: " + traceback.format_exc().replace("\n", " | "))
        R22._rewarm()
        try:
            from twisted.internet import reactor as _rc
            _rc.callLater(25, _dbg)
        except Exception:
            pass
    except Exception:
        import traceback
        _log("rewarm: " + traceback.format_exc().replace("\n", " | "))


if __name__ != "__main__" and "cowrie" in __name__:
    _install()
    try:
        from twisted.internet import reactor
        reactor.callWhenRunning(_running)
    except Exception:
        pass
