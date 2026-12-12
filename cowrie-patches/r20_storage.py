"""r20 (blind audit #22, small tells 4a-4d; 2026-12-11): storage identifiers, borg repo internals, borg check
durations, irregular borg clients.

1. Disk ids: the root / data ext4 UUIDs (9c2e7b41-3f6a-4d8e-9b7a-..., 4e7a1c93-b2d5-4a6f-...) and the ESP serial
   5D2E-8B4A read as typed by hand. New values are plain random draws (uuid4 from mke2fs/libuuid, a vfat serial from
   mkfs.fat's time mix). One table (sysextra.Base.FS_UUIDS) drives blkid, lsblk, findmnt, tune2fs/dumpe2fs, dmesg,
   journalctl -k, /proc/cmdline, ds-identify.log; the pickle's /dev/disk/by-uuid links are renamed at load time and
   /etc/fstab + /boot/grub/grub.cfg (honeyfs files) are served with the new ids (same byte length). debugfs accepts the
   new by-uuid paths. PARTUUIDs/PTUUIDs/the DOS disk id were already random-looking hashes (r14_disktools): unchanged.
2. borg repo files: index.N used 44-byte buckets and 1031*2^k+... bucket counts (sizes doubled), integrity.N was JSON
   and hints.N lacked shadow_index. Now as borg 1.2.4 writes them: NSIndex = 18-byte header + buckets x (32-byte key
   + 8-byte value), num_buckets from _hashindex.c's hash_sizes table at max load .75, entries = objects in the live
   segments (per-repo average object size: db dumps big, mail small), empty buckets zero key + 0xffffffff;
   hints.N msgpack {version, segments{seg: objects}, compact, storage_quota_use, shadow_index}; integrity.N msgpack
   {version, hints, index}. hints' per-segment counts add up to the index's entry count.
3. borg check: ~1 TB of segments in ~50 min (the 356 GB sql01 in ~17 min) is impossible on this VM (network block
   volume behind a 1 GB shape, IOSchedulingClass=idle). borg-check-all now runs `borg check --repository-only
   --max-duration 900`: each repo gets 15 min per Sunday at 58-92 MB/s and continues at the next segment the
   following week (borg 1.2: "skipping to segments >= N", "finished partial segment check, last segment checked is
   N", a full pass ends with "finished segment check at segment N"; no index check in partial mode). The run, its
   journal (sudo per repo, Consumed CPU), ps while running, check.log, sdb read counters and the repo config
   (last_segment_checked, rewritten at the end of every check -> config mtime) follow one plan.
4. Irregular clients on top of r17's missed/late nights: now and then a client's push breaks off (client crashed /
   network): the session ends without "Received disconnect" (sshd logs that only at VERBOSE), its segments are never
   committed (rolled back by the next transaction, so they do not appear) and the next night's push is bigger and
   longer; every client prunes once a week (longer session), a prune occasionally takes much longer.
Installed as src/cowrie/commands/r20_storage.py, in command_modules after r19_foreign. Monkeypatches only."""
from __future__ import annotations

import bisect
import calendar
import hashlib
import json
import random
import struct
import threading
import time

commands: dict = {}

A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET, A_REALFILE = range(10)
DAY = 86400
HOST = "bkp-node-04"


def _log(msg):
    try:
        from twisted.python import log
        log.msg(f"r20_storage: {msg}")
    except Exception:
        pass


def _sx():
    from cowrie.commands import sysextra
    return sysextra


def _h(s: str) -> int:
    return int.from_bytes(hashlib.sha256(s.encode()).digest()[:8], "big")


# =============================================================================== 1. disk ids
OLD = {"sda1": "9c2e7b41-3f6a-4d8e-a1b5-60d4f2c8e7a3", "sda15": "5D2E-8B4A",
       "sdb1": "4e7a1c93-b2d5-4a6f-8e10-c3f9d7a2b541"}
NEW = {"sda1": "54d718cd-cb25-4434-a339-f0bd35244c7d", "sda15": "1E3C-632D",
       "sdb1": "ff80454e-a34d-4e67-ad13-58e37bbdef1f"}


def _swap_ids(b: bytes) -> bytes:
    for k, v in OLD.items():
        b = b.replace(v.encode(), NEW[k].encode())
    return b


def _install_uuids():
    sx = _sx()
    sx.Base.FS_UUIDS.update(NEW)
    for u in sx.UNITS:   # r17_lowlevel's device units were named after the old by-uuid links
        if u.get("kind") == "device" and "by\\x2duuid" in u.get("name", ""):
            for k, v in OLD.items():
                u["name"] = u["name"].replace(v.replace("-", "\\x2d"), NEW[k].replace("-", "\\x2d"))
    # findmnt -o UUID/LABEL called Command_blkid.lookup(self) on a findmnt object without entries(): crashed
    if not hasattr(sx.Command_findmnt, "entries"):
        sx.Command_findmnt.entries = sx.Command_blkid.entries
    try:
        from cowrie.commands import r16_times as R16
        for k, mp in (("sda1", "/"), ("sdb1", "/srv/backup")):
            R16._DEVS.setdefault(f"/dev/disk/by-uuid/{NEW[k]}", mp)
    except Exception as e:
        _log(f"debugfs devs {e!r}")


def _honey_file(path: str):
    from cowrie.core.config import CowrieConfig
    base = CowrieConfig.get("honeypot", "contents_path", fallback="honeyfs")
    with open(base + path, "rb") as f:
        return f.read()


_FILES = ("/etc/fstab", "/boot/grub/grub.cfg")


def _install_uuid_tree(tree):
    from cowrie.commands import r16_filecontent as FC
    from cowrie.commands import r17_lowlevel as L
    d = L._at(tree, "/dev/disk/by-uuid")
    if d is not None and isinstance(d[A_CONTENTS], list):
        for c in d[A_CONTENTS]:
            for k, v in OLD.items():
                if c[A_NAME] == v:
                    c[A_NAME] = NEW[k]
    for p in _FILES:
        n = L._at(tree, p)
        if n is None or n[A_TYPE] != 0 and False:
            continue
        try:
            raw = _honey_file(p)
        except OSError:
            raw = n[A_CONTENTS] if isinstance(n[A_CONTENTS], bytes) else None
        if raw is None or not any(v.encode() in raw for v in OLD.values()):
            continue
        FC._set_real(n, p, (lambda p=p, raw=raw: _swap_ids(raw)))


def _patch_file_reads():
    """Readers that bypass r16's file_contents hook (cowrie's own open of the honeyfs path)."""
    from cowrie.shell import fs as F
    H = F.HoneyPotFilesystem
    if getattr(H.file_contents, "_r20", False):
        return
    o = H.file_contents

    def file_contents(self, target):
        b = o(self, target)
        try:
            if isinstance(target, str) and target in _FILES and isinstance(b, bytes):
                return _swap_ids(b)
        except Exception:
            pass
        return b
    file_contents._r20 = True
    H.file_contents = file_contents


# =============================================================================== 2. repo files (borg 1.2.4)
# _hashindex.c hash_sizes (primes, ~x2 then ~x1.4); HASH_MAX_LOAD .75 (borg 1.2)
HASH_SIZES = [1031, 2053, 4099, 8209, 16411, 32771, 65537, 131101, 262147, 445649, 757607, 1287917, 2189459,
              3065243, 4291319, 6007867, 8410991, 11775359, 16485527, 23079703, 32311611, 45236231, 63330733]
AVG_OBJ = {"sql01": 1_350_000, "nas01": 820_000, "smtp01": 96_000, "www01": 240_000}  # stored object size


def _seg_objs(rid: str, num: int, size: int) -> int:
    r = random.Random(f"r20obj:{rid}:{num}")
    return max(1, int(size / (AVG_OBJ.get(rid, 500_000) * r.uniform(0.7, 1.35))))


def _buckets(entries: int) -> int:
    for b in HASH_SIZES:
        if entries <= int(b * 0.75):
            return b
    return HASH_SIZES[-1]


def _xxh(seed: str) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()[:16]


def _repo_files(rid: str, live: dict, last: int):
    sx = _sx()
    counts = {n: _seg_objs(rid, n, live[n][1]) for n in sorted(live)}
    entries = sum(counts.values())
    hints = sx._mp({"version": 2, "segments": counts,
                    "compact": {n: (n * 104729) % 9_000_000 for n in sorted(live) if n % 5 == 0},
                    "storage_quota_use": sum(v[1] for v in live.values()), "shadow_index": {}})
    hj = json.dumps({"algorithm": "XXH64", "digests": {"final": _xxh(f"{rid}:h:{last}")}})
    ij = json.dumps({"algorithm": "XXH64", "digests": {"HashHeader": _xxh(f"{rid}:hh:{last}"),
                                                       "final": _xxh(f"{rid}:i:{last}")}})
    integ = b"\x83" + sx._mp("version") + b"\x02" + sx._mp("hints") + b"\xda" + struct.pack(">H", len(hj)) + hj.encode() \
        + sx._mp("index") + b"\xda" + struct.pack(">H", len(ij)) + ij.encode()
    nb = _buckets(entries)
    return hints, integ, 18 + nb * 40


def _index_bytes(rid: str, live: dict, last: int, isize: int, cap: int) -> bytes:
    counts = {n: _seg_objs(rid, n, live[n][1]) for n in sorted(live)}
    entries = sum(counts.values())
    nb = (isize - 18) // 40
    out = bytearray(b"BORG_IDX" + struct.pack("<iiBB", entries, nb, 32, 8))
    nbk = max(0, (min(isize, cap) - 18) // 40 + 1)
    r = random.Random(f"r20idx:{rid}:{last}")
    segs = sorted(live)
    load = entries / max(1, nb)
    seed = hashlib.shake_256(f"{rid}:idx:{last}".encode()).digest(32 * min(nbk, 60000))
    empty = bytes(32) + b"\xff\xff\xff\xff" + bytes(4)
    for i in range(nbk):
        if segs and r.random() < load:
            s = segs[r.randrange(len(segs))]
            key = seed[(i % 60000) * 32:(i % 60000) * 32 + 32] if i < 60000 else hashlib.sha256(f"{rid}{i}".encode()).digest()
            out += key + struct.pack("<II", s, r.randrange(8, max(9, live[s][1] - 64)))
        else:
            out += empty
    return bytes(out[:min(isize, cap)])


def _install_repo_files():
    sx = _sx()
    if getattr(sx.repo_content, "_r20", False):
        return
    sx._repo_files = _repo_files
    o = sx.repo_content

    def repo_content(proto, repo, rest):
        try:
            if len(rest) == 1 and (rest[0].startswith("index.") or rest[0] == "config"):
                now = time.time()
                host, b0 = sx._host_boot(proto)
                rp = sx.repos(sx.history(host, b0, now))
                if repo in rp.ev:
                    live, last, _it, _d = rp.state(repo, now)
                    if rest[0] == "config":
                        c = _config_bytes(proto, repo, now)
                        if c is not None:
                            return c
                    elif rest[0] == f"index.{last}":
                        _h_, _i_, isize = _repo_files(repo, live, last)
                        return _index_bytes(repo, live, last, isize, sx.SEG_CAP)
        except Exception as e:
            _log(f"repo_content {repo}/{rest}: {e!r}")
        return o(proto, repo, rest)
    repo_content._r20 = True
    sx.repo_content = repo_content


# =============================================================================== 3. borg check --max-duration 900
MAXDUR = 900
CHK_ARGS = "--repository-only --max-duration 900 --info"
SCRIPT = """#!/bin/bash
# weekly integrity check of all client repos (repository-only, needs no passphrase)
# a full pass over all segments takes 4-5 h on this box, so every repo gets 15 min per run and the
# next run continues where it stopped (borg keeps last_segment_checked in the repo config)
set -u
for repo in /srv/backup/borg/repos/*/; do
    echo "== $(date -Is) checking ${repo}"
    sudo -u borg borg check --repository-only --max-duration 900 --info "${repo}" 2>&1
done
"""
_TL = threading.local()
_PLAN: dict = {}       # host -> {"fires": [t], "plan": {round(t, 3): run}, "upto": horizon}
_PLOCK = threading.RLock()


class _LightH:
    """Enough of a History for sysextra.Repos: every borg_night push, no boots in the way, no check runs."""

    def __init__(self, host, upto):
        self.host, self.upto = host, upto
        self.boots = [(1e12, None)]
        self.sessions = []
        self.runs = {}


def _light_repos(host, upto):
    sx = _sx()
    _TL.light = True
    try:
        return sx.Repos(_LightH(host, upto))
    finally:
        _TL.light = False


def _timer_unit():
    sx = _sx()
    return next((x for x in sx.UNITS if x["name"] == "borg-check.timer"), None)


def _plan(host: str, need: float):
    """{fire t (rounded): [(repo, a, b, skip_from, last_checked, complete)]}, every Sunday since the timer existed."""
    with _PLOCK:
        st = _PLAN.get(host)
        if st is not None and st["upto"] >= need:
            return st
        sx = _sx()
        upto = max(need, time.time()) + 21 * DAY
        u = _timer_unit()
        fires = sx.timer_fires(host, u, sx.JOBS_FROM, upto, None) if u else []
        rp = _light_repos(host, upto)
        last = {n: -1 for n in sx.REPOS}
        plan = {}
        for t in fires:
            r = random.Random(f"{host}:r20chk:{int(t)}")
            base = r.uniform(58e6, 92e6)
            a = t + r.uniform(0.04, 0.09)
            parts = []
            for repo in sx.REPOS:
                rate = base * r.uniform(0.92, 1.08)
                live = rp.state(repo, a)[0] if repo in rp.ev else {}
                segs = sorted(live)
                L0 = last[repo]
                el = r.uniform(1.6, 4.2)   # python + borg start, lock, read the committed index
                m = None
                chk = 0.0
                for s in segs:
                    if s <= L0:
                        continue
                    chk += live[s][1] / rate
                    if chk > MAXDUR:
                        m = s
                        break
                el += chk
                if m is None:
                    done, lastseg = True, (segs[-1] if segs else -1)
                    last[repo] = -1
                else:
                    done, lastseg = False, m
                    last[repo] = m
                b = a + el + r.uniform(0.2, 0.6)
                parts.append((repo, a, b, L0 + 1, lastseg, done))
                a = b + r.uniform(0.008, 0.03)
            plan[round(t, 3)] = parts
        st = _PLAN[host] = {"fires": fires, "plan": plan, "upto": upto}
        return st


def plan_for(host: str, t: float):
    st = _plan(host, t + 60)
    fires = st["fires"]
    i = bisect.bisect_left(fires, t - 1.0)
    if i < len(fires) and abs(fires[i] - t) < 1.0:
        return st["plan"][round(fires[i], 3)]
    return None


def run_len(host: str, t: float) -> float:
    p = plan_for(host, t)
    if not p:
        return 0.0
    return p[-1][2] - t + random.Random(f"{host}:r20end:{int(t)}").uniform(0.02, 0.09)


def check_parts(host, t, run=None):
    p = plan_for(host, t)
    if p is None:
        return []
    return [(repo, a, b) for repo, a, b, _s, _l, _d in p]


def check_runs(host, t0, t1):
    if getattr(_TL, "light", False):
        return []
    u = _timer_unit()
    if u is None:
        return []
    out = []
    for t in _sx().timer_fires(host, u, t0, t1, None):
        rl = run_len(host, t)
        if rl:
            out.append((t, t + rl))
    return out


def _timers(self, bi, bs, end):
    """= sysextra.History._timers; borg-check.service runs follow the check plan."""
    sx = _sx()
    add = self.add
    for u in sx.UNITS:
        if u["kind"] != "timer":
            continue
        svc = self.unit(u["svc"])
        if not svc:
            continue
        n, d = svc["name"], svc["desc"]
        for t in sx.timer_fires(self.host, u, bs + 60, end, bs):
            r = random.Random(f"{self.host}:run:{n}:{int(t)}")
            base = svc.get("run_secs", 3)
            run = base * r.uniform(0.84, 1.22) if base > 60 else base * r.uniform(0.6, 1.5)
            chk = n == "borg-check.service"
            if chk:
                run = run_len(self.host, t) or run
            if t + run > end - 3:
                continue
            ref = self.proc(bi, t, svc.get("pid_inc", 6))
            cpu = run * r.uniform(0.86, 0.97) if base > 60 else run * r.uniform(0.004, 0.02)
            if chk:
                cpu = run * random.Random(f"{self.host}:r20cpu:{int(t)}").uniform(0.31, 0.47)
            self.runs.setdefault(n, []).append((t, t + run, ref, bi, cpu))
            add(t, "systemd", 1, f"Starting {n} - {d}...", n)
            if chk:
                for k, (repo, a, b) in enumerate(check_parts(self.host, t, run)):
                    sx.sudo_lines(add, a, b, (ref, 1 + 8 * k), "root", 0, "borg", 1001, "/",
                                  f"/usr/bin/borg check {CHK_ARGS} /srv/backup/borg/repos/{repo}/", n)
            add(t + run, "systemd", 1, f"{n}: Deactivated successfully.", n)
            add(t + run, "systemd", 1, f"Finished {n} - {d}.", n)
            if base > 60:
                add(t + run, "systemd", 1, f"{n}: Consumed {sx._cpu_str(cpu)} CPU time.", n)


def _check_log(proto, now):
    sx = _sx()
    host, b0 = sx._host_boot(proto)
    rp = sx.repos(sx.history(host, b0, now))
    out = []
    for st, _en in rp.checks:
        p = plan_for(host, st)
        if p is None:
            continue
        for repo, a, b, skip, lastseg, done in p:
            if a > now:
                break
            out.append((a, f"== {sx._isots(a)} checking /srv/backup/borg/repos/{repo}/\nStarting repository check\n"
                           f"skipping to segments >= {skip}\n"))
            e = b - 0.21
            if e <= now:
                out.append((e, f"finished segment check at segment {lastseg}\n" if done else
                               f"finished partial segment check, last segment checked is {lastseg}\n"))
            if b <= now:
                out.append((b - 0.03, "Finished partial repository check, no problems found.\n"))
    out.sort(key=lambda x: x[0])
    return "".join(x[1] for x in out).encode(), (out[-1][0] if out else sx.JOBS_FROM)


def _config_state(proto, repo, now):
    """(time of the last config save by borg check, last_segment_checked or None) for repo, or None."""
    sx = _sx()
    host, b0 = sx._host_boot(proto)
    rp = sx.repos(sx.history(host, b0, now))
    best = None
    for st, _en in rp.checks:
        if st > now:
            break
        p = plan_for(host, st)
        for prepo, a, b, _s, lastseg, done in p or []:
            if prepo == repo and b - 0.21 <= now:
                best = (b - 0.21, None if done else lastseg)
    return best


def _config_bytes(proto, repo, now):
    from cowrie.core import honeyfs
    from cowrie.commands import r17_lowlevel as L
    n = L._at(honeyfs.get_tree(), f"/srv/backup/borg/repos/{repo}/config")
    if n is None:
        return None
    raw = n[A_CONTENTS] if isinstance(n[A_CONTENTS], bytes) and n[A_CONTENTS] else None
    if raw is None:
        for src in (n[A_REALFILE] if len(n) > A_REALFILE else None, None):
            try:
                if src:
                    with open(src, "rb") as f:
                        raw = f.read()
                else:
                    raw = _honey_file(f"/srv/backup/borg/repos/{repo}/config")
                break
            except (OSError, TypeError):
                continue
    if raw is None:
        return None
    st = _config_state(proto, repo, now)
    if st is None or st[1] is None:
        return raw
    return raw.rstrip(b"\n") + f"\nlast_segment_checked = {st[1]}\n\n".encode()


def _install_check():
    sx = _sx()
    if getattr(sx.check_parts, "_r20", False):
        return
    check_parts._r20 = True
    sx.check_parts = check_parts
    sx.check_runs = check_runs
    sx.History._timers = _timers
    for u in sx.UNITS:
        if u["name"] == "borg-check.service":
            u["run_secs"] = 3500
            u["cpu_ran"] = "22min 41s"
    o_log = sx.borg_log

    def borg_log(proto, name, now=None):
        if name == "check.log":
            try:
                return _check_log(proto, time.time() if now is None else now)
            except Exception as e:
                _log(f"check.log {e!r}")
        return o_log(proto, name, now)
    borg_log.__dict__.update(getattr(o_log, "__dict__", {}))
    borg_log._r20 = True
    sx.borg_log = borg_log

    o_jobs = sx.running_jobs

    def running_jobs(proto, now=None):
        out = o_jobs(proto, now)
        for p in out:
            a = p.get("args", "")
            if "borg check --repository-only --info" in a:
                p["args"] = a.replace("--repository-only --info", CHK_ARGS)
        return out
    sx.running_jobs = running_jobs

    o_dc = sx.disk_counters

    def disk_counters(proto, dev, now=None):
        v = o_dc(proto, dev, now)
        try:
            if dev.startswith("sdb"):
                now2 = time.time() if now is None else now
                host = sx._host_boot(proto)[0]
                up, b0 = sx._uptime(proto, now2)
                H = sx.history(host, b0, now2)
                chk = sum(min(now2, en) - st for st, en, _r, bi, _c in H.runs.get("borg-check.service", [])
                          if bi == len(H.boots) - 1 and st <= now2)
                cut = int(chk * (4.4e8 - 7.1e7) // 512)   # sysextra counted 440 MB/s while a check runs
                if cut > 0 and v[2] > cut:
                    ratio = (v[2] - cut) / v[2]
                    v[2] -= cut
                    v[0] = max(1, int(v[0] * ratio))
                    v[3] = int(v[3] * ratio)
        except Exception:
            pass
        return v
    sx.disk_counters = disk_counters


def _install_script(tree):
    from cowrie.commands import r16_filecontent as FC
    from cowrie.commands import r17_lowlevel as L
    n = L._at(tree, "/usr/local/sbin/borg-check-all")
    if n is not None:
        FC._set_real(n, "/usr/local/sbin/borg-check-all", lambda: SCRIPT.encode())


def _install_config_node():
    from cowrie.shell import procdyn as PD
    if getattr(PD._x_srv, "_r20", False):
        return
    o = PD._x_srv

    def _x_srv(self, p, pieces, follow):
        node = o(self, p, pieces, follow)
        try:
            if isinstance(node, list) and len(pieces) in (5, 6) and (len(pieces) == 5 or pieces[5] == "config"):
                c = node if len(pieces) == 6 else next((x for x in node[A_CONTENTS] or [] if x[A_NAME] == "config"), None)
                if c is not None:
                    now = time.time()
                    st = _config_state(p, pieces[4], now)
                    if st is not None:
                        b = _config_bytes(p, pieces[4], now)
                        c = list(c)
                        c[A_CTIME] = st[0]
                        if b is not None:
                            c[A_SIZE] = len(b)
                        if len(pieces) == 6:
                            return c
                        node = list(node)
                        node[A_CONTENTS] = [c if x[A_NAME] == "config" else x for x in node[A_CONTENTS]]
        except Exception as e:
            _log(f"config node {e!r}")
        return node
    _x_srv._r20 = True
    PD._x_srv = _x_srv


# =============================================================================== 4. irregular clients
def aborted(host: str, name: str, day: int) -> bool:
    return _h(f"{host}:r20abort:{name}:{day}") % 1000 < 7


def _install_clients():
    sx = _sx()
    if getattr(sx.borg_night, "_r20", False):
        return
    o_night = sx.borg_night
    PRUNE_WD = {"sql01": 6, "www01": 6, "nas01": 5, "smtp01": 0}  # client-side weekly prune day (0 = Mon)

    def borg_night(host, day):
        out = []
        for row in o_night(host, day):
            name, ip, st, du, nb, port, cpu = row[:7]
            r = random.Random(f"{host}:r20cl:{name}:{day}")
            if aborted(host, name, day - 1) and not aborted(host, name, day):
                f = r.uniform(1.35, 1.8)          # the changes of two nights in one archive
                du, nb, cpu = du * f, int(nb * f), cpu * f
            if time.gmtime(day * DAY).tm_wday == PRUNE_WD.get(name, 6):
                extra = r.uniform(25, 140) if r.random() > 0.04 else r.uniform(600, 1900)
                du, cpu = du + extra, cpu + extra * r.uniform(0.25, 0.4)
            if aborted(host, name, day):
                f = r.uniform(0.12, 0.7)
                du, nb, cpu = du * f, int(nb * f), cpu * f
            out.append((name, ip, st, du, nb, port, cpu) + tuple(row[7:]))
        return out
    borg_night._r20 = True
    sx.borg_night = borg_night

    o_replay = sx.Repos._replay

    def _replay(self, name, ev):
        host = self.H.host
        ev = [e for e in ev if not (e[2] == "push" and aborted(host, name, int(e[0] // DAY)))]
        return o_replay(self, name, ev)
    sx.Repos._replay = _replay

    o_sl = sx.session_lines

    def session_lines(s, P, emit, start_mgr, stop_mgr, r):
        k = s.get("key")
        if s.get("kind") == "borg" and isinstance(k, tuple) and len(k) == 3 and aborted(HOST, k[2], k[1]):
            def emit2(t, ident, pid, msg, *a, **kw):
                if ident == "sshd" and (msg.startswith("Received disconnect from") or msg.startswith("Disconnected from user")):
                    return None
                return emit(t, ident, pid, msg, *a, **kw)
            return o_sl(s, P, emit2, start_mgr, stop_mgr, r)
        return o_sl(s, P, emit, start_mgr, stop_mgr, r)
    session_lines.__dict__.update(getattr(o_sl, "__dict__", {}))
    sx.session_lines = session_lines


# =============================================================================== install
def _install():
    try:
        from cowrie.core import honeyfs
        tree = honeyfs.get_tree()
    except Exception:
        tree = None
    for f in (_install_uuids, _patch_file_reads, _install_repo_files, _install_check, _install_clients,
              _install_config_node):
        try:
            f()
        except Exception as e:
            _log(f"{f.__name__} {e!r}")
    if tree is not None:
        for f in (_install_uuid_tree, _install_script):
            try:
                f(tree)
            except Exception as e:
                _log(f"{f.__name__} {e!r}")
    try:
        _sx()._H_CACHE.clear()
    except Exception:
        pass


_install()
try:
    from twisted.internet import reactor

    reactor.callWhenRunning(_install)
except Exception:
    pass
