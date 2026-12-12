"""r21 (blind audit #23, storage numbers; 2026-12-11). One byte model for the repos drives check, compact, offsite.

1. borg check rate: every run reads the existing segments from where the last one stopped at 58-92 MB/s plus a fixed
   cost per segment file (open, header, fadvise), so a 15-minute run reads ~100-190 segments wherever it is. The
   repo layout follows borg's prune/compact cycle: data of pruned dailies is freed 1-6 weeks after it was written
   (high hazard), what survives that sits in weekly/monthly archives and in segments compaction rewrote (low
   hazard), so old ranges are thinned evenly instead of being emptied oldest-first; a run after a full pass covers
   a few hundred segment numbers, not 2,400.
2. compaction: victims hold 45-80 % still-live data (borg rewrites a segment once >= 10 % is freeable), so freeing
   N GB rewrites 1-4x N GB. A repo's compaction takes start + index load + rewritten bytes at 60-90 MB/s + the
   dropped bytes read at 300-450 MB/s + index write. compact.log "freed", the cron/sudo journal, ps and the new
   segments' mtimes all come from the same numbers (the whole Sunday 06:30 job now takes ~10-20 min).
3. offsite-sync: `aws s3 sync` uploads only what changed since the last run (new push segments, segments written
   by compaction, the new index/hints/integrity of every repo that changed); duration = start + ListObjectsV2 pages
   of a bucket that keeps every object (no --delete) + bytes at 20-60 MB/s (slow nights 8-16 MB/s). ~3.4 % of the
   nights a multipart upload gives up after the CLI's retries ("upload failed: ... Read timeout on endpoint URL",
   RequestTimeout, ...): set -e -> no "done" line, the file goes up the next night. AccessDenied since 11-04 unchanged.
4. www01 is the biggest repo (notes.txt: "static files, ask them to exclude /var/cache"): www01 sends 4-9.5 GB a
   night (cache churn), its repo keeps ~785 segments (~375 GB); sql01 478, nas01 370, smtp01 254 (same df as before: ~900 GB, 52 %).
5. www01-static keeps growing: WordPress uploads keep arriving after the tree was built (2-3 a weekday, fewer at
   the weekend). A file shows up in uploads/YYYY/MM when the push that carried it has finished; rsyncd.log's
   "total size"/"received" of every night include them.
Also: r20's borg_night wrapper dropped r17's install mark, so at reactor start r17 wrapped borg_night/offsite_run
a second time (double missed/late nights); the mark is restored at import.
Installed as src/cowrie/commands/r21_storage.py after r20_storage. Monkeypatches only."""
from __future__ import annotations

import bisect
import calendar
import hashlib
import math
import random
import re
import stat
import threading
import time

commands: dict = {}

A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET, A_REALFILE = range(10)
DAY = 86400
HOST = "bkp-node-04"


def _log(msg):
    try:
        from twisted.python import log
        log.msg(f"r21_storage: {msg}")
    except Exception:
        pass


def _sx():
    from cowrie.commands import sysextra
    return sysextra


def _r20():
    from cowrie.commands import r20_storage
    return r20_storage


def _h(s: str) -> int:
    return int.from_bytes(hashlib.sha256(s.encode()).digest()[:8], "big")


_TL = threading.local()
_LOCK = threading.RLock()


# =============================================================================== 4. www01 = the biggest repo
TARGET = {"sql01": 478, "nas01": 370, "smtp01": 254, "www01": 785}   # live segments on 2026-12-10
WEB01 = ("www01", "10.40.7.12", 81, (420, 1150), (4.2, 9.5))       # /var/cache is in the backup set


def _install_sizes():
    sx = _sx()
    sx.REPO_TARGET.update(TARGET)
    for i, row in enumerate(sx.BORG_CLIENTS):
        if row[0] == "www01":
            sx.BORG_CLIENTS[i] = WEB01
    # r20's borg_night wrapper lost r17's install mark, so r17's callWhenRunning wrapped borg_night (miss/late twice)
    # and offsite_run (its own durations over these) a second time
    if getattr(sx.borg_night, "_r20", False):
        sx.borg_night._r17 = True


# =============================================================================== 1+2. repo replay
def _weight(age_days: int, rewritten: bool) -> float:
    if age_days < 6:
        return 0.0
    w = 1.0 if age_days < 49 else (0.06 if age_days < 200 else 0.015)
    return w * (0.3 if rewritten else 1.0)


def _replay(self, name, ev):
    """= sysextra.Repos._replay (+ r20's dropped aborted pushes); compaction victims by prune hazard, its byte counts
    kept in self._r21c[(repo, day)] = (victim bytes, rewritten bytes, victims, live bytes before)."""
    sx = _sx()
    host = self.H.host
    try:
        ab = _r20().aborted
        ev = [e for e in ev if not (e[2] == "push" and ab(host, name, int(e[0] // DAY)))]
    except Exception:
        pass
    r = random.Random(f"{host}:repo:{name}")
    rc = random.Random(f"{host}:r21cmp:{name}")
    live: dict = {}
    rew: set = set()
    nxt = 1
    steps = []
    span = max(1.0, calendar.timegm((2026, 12, 10, 0, 0, 0)) - sx.REPO_INIT)
    info = self.__dict__.setdefault("_r21c", {})
    SEG = sx.SEG_MAX
    for st, en, kind, nb in ev:
        if kind == "push":
            stored = nb * sx.REPO_STORE[name] * r.uniform(0.6, 1.4)
            k = max(1, int(stored // SEG) + 1)
            add = []
            for i in range(k):
                size = r.randint(500_000_000, SEG + 1200) if i < k - 1 else r.randint(3_000_000, 380_000_000)
                mt = st + 4 + (en - st - 6) * (i + 1) / k + r.uniform(-1, 0)
                add.append((nxt, size, mt))
                nxt += 1
            for a in add:
                live[a[0]] = a
            steps.append((en - r.uniform(0.3, 1.8), add, [], en - r.uniform(0.2, 0.9), 0))
            continue
        day = int(st // DAY)
        tc = day * DAY + 23400
        target = sx.REPO_TARGET[name] * (0.12 + 0.88 * (tc - sx.REPO_INIT) / span)
        nums = sorted(live)
        pool = nums[:-12] if len(nums) > 12 else []
        keep = rc.uniform(0.45, 0.8)
        m = int(max(0.0, len(live) - target) / (1 - keep)) + rc.randint(1, 6)
        keyed = []
        for v in pool:
            u = rc.random()
            w = _weight(day - int(live[v][2] // DAY), v in rew)
            if w > 0:
                keyed.append((u ** (1.0 / w), v))
        keyed.sort(reverse=True)
        victims = sorted(v for _k, v in keyed[:m])
        vbytes = sum(live[v][1] for v in victims)
        newb = int(vbytes * keep)
        before = sum(x[1] for x in live.values())
        add = []
        k = max(1, -(-newb // SEG)) if victims else 0
        for i in range(k):
            size = min(SEG + 900, newb - i * 500_000_000) if i == k - 1 else rc.randint(500_000_000, SEG)
            add.append((nxt, max(size, 1_200_000), st + (en - st) * (i + 1) / (k + 1)))
            nxt += 1
        wb = sum(a[1] for a in add)
        for v in victims:
            live.pop(v, None)
            rew.discard(v)
        for a in add:
            live[a[0]] = a
            rew.add(a[0])
        info[(name, day)] = (vbytes, wb, len(victims), before)
        steps.append((en - 0.2, add, victims, en - 0.1, max(0, vbytes - wb)))
    return steps


# =============================================================================== 2. compaction plan
_CP: dict = {}


def _light(host: str, upto: float):
    """A Repos over every borg_night push with provisional compaction times (byte counts do not depend on them)."""
    sx, R20 = _sx(), _r20()
    old_p, old_l = getattr(_TL, "prov", False), getattr(R20._TL, "light", False)
    _TL.prov, R20._TL.light = True, True
    try:
        return sx.Repos(R20._LightH(host, upto))
    finally:
        _TL.prov, R20._TL.light = old_p, old_l


def _cplan(host: str, need: float):
    with _LOCK:
        st = _CP.get(host)
        if st is None or st["upto"] < need:
            upto = max(need, time.time()) + 21 * DAY
            rp = _light(host, upto)
            st = _CP[host] = {"upto": upto, "info": dict(rp.__dict__.get("_r21c", {})), "rp": rp}
        return st


def _idx_size(name: str, live_b: float) -> int:
    R20 = _r20()
    return 18 + R20._buckets(int(live_b / R20.AVG_OBJ.get(name, 500_000))) * 40


def compact_runs(host: str, day: int):
    """[(start, end, repo)] of the Sunday 06:30 compaction: duration from the bytes each repo rewrites."""
    sx = _sx()
    r = random.Random(f"{host}:compact:{day}")
    t = day * DAY + 6 * 3600 + 30 * 60 + 1 + r.uniform(0.02, 0.09)
    if getattr(_TL, "prov", False):
        return [(t + 0.004 + k * 0.02, t + 0.014 + k * 0.02, n) for k, n in enumerate(sx.REPOS)]
    info = _cplan(host, (day + 1) * DAY)["info"]
    out = []
    for name in sx.REPOS:
        vb, wb, nv, lb = info.get((name, day), (0, 0, 0, 0))
        idx = _idx_size(name, lb)
        d = (r.uniform(1.4, 2.9) + idx / r.uniform(260e6, 420e6)          # start, lock, read index + hints
             + wb / r.uniform(60e6, 90e6) + max(0, vb - wb) / r.uniform(300e6, 450e6)
             + nv * r.uniform(0.004, 0.015)                                 # unlink the old segments
             + idx / r.uniform(150e6, 240e6) + r.uniform(0.4, 1.3))         # write + fsync index/hints/integrity
        out.append((t + 0.004, t + d, name))
        t += d + r.uniform(0.01, 0.05)
    return out


# =============================================================================== 3. offsite plan
_OP: dict = {}
_OFF_FAIL = 34      # per mille of the nights a multipart upload gives up
_OFF_SLOW = 48


def _offplan(host: str, day: int):
    need = (day + 2) * DAY
    with _LOCK:
        st = _OP.get(host)
        if st is None or st["upto"] < need:
            cp = _cplan(host, need)
            st = _OP[host] = {"upto": cp["upto"] - DAY, "plan": _build_off(host, cp["rp"], cp["upto"] - DAY)}
        return st["plan"].get(day)


def _build_off(host: str, rp, upto: float) -> dict:
    sx, R20 = _sx(), _r20()
    events = []
    for name in sx.REPOS:
        for t, add, rem, _it, _f in rp.ev.get(name, []):
            events.append((t, name, add, rem))
    events.sort(key=lambda e: e[0])
    sizes = {n: {} for n in sx.REPOS}
    live_b = {n: 0 for n in sx.REPOS}
    pending, carry, dirty = [], [], set()
    remote = 0
    plan = {}
    i = 0
    for day in range(int(sx.OFFSITE_FROM // DAY), int(upto // DAY)):
        t = day * DAY + 3 * 3600 + 15 * 60 + 1 + random.Random(f"{host}:offsite:{day}").uniform(0.003, 0.08)
        if t >= sx.OFFSITE_BROKEN:
            break
        while i < len(events) and events[i][0] <= t + 2.0:   # aws walks the local tree ~2 s after the start
            _et, name, add, rem = events[i]
            i += 1
            for a in add:
                sizes[name][a[0]] = a[1]
                live_b[name] += a[1]
                pending.append((name, a[0], a[1]))
            for v in rem:
                live_b[name] -= sizes[name].pop(v, 0)
            dirty.add(name)
        files = [f for f in carry + pending if f[1] in sizes[f[0]]]   # compacted away before it went up: gone
        carry, pending = [], []
        small = sum(_idx_size(n, live_b[n]) + 40 + 14 * len(sizes[n]) + 260 for n in dirty)  # index/hints/integrity
        nbytes = sum(f[2] for f in files) + small
        rr = random.Random(f"{host}:r21off:{day}")
        x = _h(f"{host}:r21offk:{day}") % 1000
        kind = "fail" if (x < _OFF_FAIL and files) else ("slow" if x < _OFF_FAIL + _OFF_SLOW else "ok")
        rate = rr.uniform(8e6, 16e6) if kind == "slow" else rr.uniform(20e6, 60e6)
        pages = 1 + remote // 1000
        d = (rr.uniform(1.05, 1.4) + pages * rr.uniform(0.22, 0.45) + rr.uniform(0.15, 0.5)
             + nbytes / rate + len(files) * rr.uniform(0.04, 0.09))
        failed = []
        if kind == "fail":
            big = [f for f in files if f[2] > 8_388_608] or files
            failed = rr.sample(big, 1 if rr.random() < 0.8 or len(big) < 2 else 2)
            lost = sum(f[2] for f in failed) * rr.uniform(0.25, 0.85)   # parts that never completed
            d += rr.uniform(75, 260) - lost / rate                         # read timeouts x retries
            nbytes -= lost
            carry = failed
        remote += len(files) - len(failed) + 3 * len(dirty)
        dirty = set()
        plan[day] = (t, max(2.0, d), int(max(0, nbytes)), kind, [(f[0], f[1], f[2]) for f in failed])
    return plan


_UPID = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"


def _upload_id(seed: str) -> str:
    b = hashlib.sha512(seed.encode()).digest() + hashlib.sha512(seed.encode() + b"2").digest()
    return "".join(_UPID[x & 63] for x in b[:86])


def _fail_lines(day: int, failed) -> str:
    from cowrie.commands import r16_times as R16
    r = random.Random(f"{HOST}:r21offerr:{day}")
    out = []
    for repo, seg, size in failed:
        k = f"bkp-node-04/{repo}/data/{seg // 1000}/{seg}"
        err = r.choice(R16._OFF_ERR)
        err = err.replace("uploadId={uid}", "uploadId=" + _upload_id(f"{day}:{repo}:{seg}"))
        err = err.format(key=k, part=r.randint(2, max(2, -(-size // 8_388_608))))
        out.append(f"upload failed: ../srv/backup/borg/repos/{repo}/data/{seg // 1000}/{seg} to "
                   f"s3://hbx-backup-offsite/{k} {err}\n")
    return "".join(out)


_RX_OFF = re.compile(r"^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)\+00:00 offsite-sync (start|done)$")
_OFF_CACHE: dict = {}


def _fix_offsite(text: str, jb: float, H=None) -> str:
    """replaces r16's random fail/slow: the failures of the offsite plan, before and inside the journal."""
    key = (len(text), hash(text[-200:]))
    hit = _OFF_CACHE.get(key)
    if hit is not None:
        return hit
    sx = _sx()
    out = []
    cur = None
    for ln in text.splitlines(True):
        m = _RX_OFF.match(ln.rstrip("\n"))
        if not m:
            out.append(ln)
            continue
        t = calendar.timegm(tuple(int(x) for x in m.groups()[:6]) + (0, 0, 0))
        if m.group(7) == "start":
            cur = t
            out.append(ln)
            continue
        st = cur if cur is not None else t
        cur = None
        p = _offplan(HOST, int(st // DAY)) if st < sx.OFFSITE_BROKEN else None
        if p is not None and p[3] == "fail" and abs(p[0] - st) < 5:
            out.append(_fail_lines(int(st // DAY), p[4]))
            continue
        out.append(ln)
    res = "".join(out)
    if len(_OFF_CACHE) > 16:
        _OFF_CACHE.clear()
    _OFF_CACHE[key] = res
    return res


def _install_jobs():
    sx = _sx()
    if not getattr(sx.Repos._replay, "_r21", False):
        _replay._r21 = True
        sx.Repos._replay = _replay
    if not getattr(sx.compact_runs, "_r21", False):
        compact_runs._r21 = True
        sx.compact_runs = compact_runs
    if not getattr(sx.offsite_run, "_r21", False):
        o_off = sx.offsite_run

        def offsite_run(host, day, nightly=None):
            t, d, nb = o_off(host, day, nightly)
            try:
                if t < sx.OFFSITE_BROKEN:
                    p = _offplan(host, day)
                    if p is not None:
                        return t, p[1], p[2]
            except Exception as e:
                _log(f"offsite_run {e!r}")
            return t, d, nb
        offsite_run._r21 = True
        sx.offsite_run = offsite_run
    try:
        from cowrie.commands import r16_times as R16
        R16._fix_offsite = _fix_offsite
    except Exception as e:
        _log(f"r16 offsite {e!r}")


# =============================================================================== 1. check plan: per-segment cost
def _plan(host: str, need: float):
    """= r20_storage._plan with a per-segment-file cost (open, header, fadvise) on top of the bytes."""
    R20, sx = _r20(), _sx()
    with R20._PLOCK:
        st = R20._PLAN.get(host)
        if st is not None and st["upto"] >= need:
            return st
        upto = max(need, time.time()) + 21 * DAY
        u = R20._timer_unit()
        fires = sx.timer_fires(host, u, sx.JOBS_FROM, upto, None) if u else []
        rp = R20._light_repos(host, upto)
        last = {n: -1 for n in sx.REPOS}
        plan = {}
        for t in fires:
            r = random.Random(f"{host}:r20chk:{int(t)}")
            base = r.uniform(58e6, 92e6)
            a = t + r.uniform(0.04, 0.09)
            parts = []
            for repo in sx.REPOS:
                rate = base * r.uniform(0.92, 1.08)
                per = r.uniform(0.3, 0.55)
                live = rp.state(repo, a)[0] if repo in rp.ev else {}
                segs = sorted(live)
                L0 = last[repo]
                el = r.uniform(1.6, 4.2)
                m = None
                chk = 0.0
                for s in segs:
                    if s <= L0:
                        continue
                    chk += live[s][1] / rate + per
                    if chk > R20.MAXDUR:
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
        st = R20._PLAN[host] = {"fires": fires, "plan": plan, "upto": upto}
        return st


def _install_check():
    R20 = _r20()
    if R20._plan is not _plan:
        R20._plan = _plan
        R20._PLAN.clear()


# =============================================================================== 2. sdb counters during compaction
def _install_disk():
    sx = _sx()
    if getattr(sx.disk_counters, "_r21", False):
        return
    o_dc = sx.disk_counters

    def disk_counters(proto, dev, now=None):
        v = o_dc(proto, dev, now)
        try:
            if dev.startswith("sdb"):
                now2 = time.time() if now is None else now
                host = sx._host_boot(proto)[0]
                _up, b0 = sx._uptime(proto, now2)
                H = sx.history(host, b0, now2)
                bs = H.boots[-1][0]
                info = _cplan(host, now2)["info"]
                rd = wr = 0.0
                for st, en, name in sx.repos(H).compacts:
                    if st < bs or st > now2:
                        continue
                    vb, wb, _nv, _lb = info.get((name, int(st // DAY)), (0, 0, 0, 0))
                    f = min(1.0, (now2 - st) / max(1.0, en - st))
                    rd += vb * f
                    wr += wb * f
                if rd or wr:
                    rs, ws = int(rd // 512), int(wr // 512)
                    v[0] += max(1, rs // 1024)
                    v[2] += rs
                    v[3] += int(rs // 1024 * 1.3)
                    v[4] += max(1, ws // 1024)
                    v[6] += ws
                    v[7] += int(ws // 1024 * 2.4)
                    v[9] += int(rs // 1024 * 0.9 + ws // 1024 * 1.8)
                    v[10] += int(rs // 1024 * 1.3 + ws // 1024 * 2.4)
        except Exception:
            pass
        return v
    disk_counters._r21 = True
    sx.disk_counters = disk_counters


# =============================================================================== 5. www01-static keeps growing
UP = "/srv/backup/rsync/www01-static/uploads"
_KINDS = [("jpg", 180_000, 4_800_000), ("png", 40_000, 1_900_000), ("webp", 30_000, 600_000), ("pdf", 90_000, 14_000_000)]
_PREF = ["product", "banner", "img", "IMG", "catalogus", "factuur-voorbeeld", "hero", "thumb"]
_GROW: dict = {"init": False, "gen": [], "next": 0.0}
GEN_DAYS = 500


def _day_groups(d: int):
    """[(mtime, [(name, size)])] uploaded to the web shop on day d (UTC)."""
    r = random.Random(f"{HOST}:r21up:{d}")
    lam = 2.7 if time.gmtime(d * DAY).tm_wday < 5 else 1.0
    n, p, lim = 0, r.random(), math.exp(-lam)
    while p > lim:
        n += 1
        p *= r.random()
    out = []
    for _ in range(n):
        ext, lo, hi = r.choice(_KINDS)
        sz = int(r.triangular(lo, hi, lo * 3))
        t = int(d * DAY + r.uniform(6.2 * 3600, 22.8 * 3600))
        name = f"{r.choice(_PREF)}-{r.randint(1000, 99999)}"
        files = []
        if ext == "jpg" and r.random() < 0.5:
            for w in (150, 300, 768):
                files.append((f"{name}-{w}x{w * 2 // 3}.{ext}", sz // (12 if w < 300 else 5)))
        files.append((f"{name}.{ext}", sz))
        out.append((t, files))
    return sorted(out)


def _sd():
    """r15_sampledata (WordPress-style names) if the tree uses them."""
    try:
        import importlib.util as ilu
        import os
        p = os.path.join(os.getcwd(), "patches", "r15_sampledata.py")
        if not os.path.exists(p):
            return None
        spec = ilu.spec_from_file_location("r21_r15_sampledata", p)
        m = ilu.module_from_spec(spec)
        spec.loader.exec_module(m)
        return m
    except Exception:
        return None


def _init_grow(tree):
    from cowrie.commands import fsview as FV
    from cowrie.commands import r17_lowlevel as LL
    from cowrie.shell import fs as F
    FV._patch_sysextra()
    up = LL._at(tree, UP)
    if up is None:
        return
    newest, old_style, seen = 0.0, False, set()
    stack = [(up, UP)]
    while stack:
        d, p = stack.pop()
        for c in d[A_CONTENTS] if isinstance(d[A_CONTENTS], list) else []:
            if c[A_TYPE] == F.T_DIR:
                stack.append((c, p + "/" + c[A_NAME]))
            elif c[A_TYPE] == F.T_FILE:
                newest = max(newest, float(c[A_CTIME] or 0))
                seen.add(p + "/" + c[A_NAME])
                if re.match(r"^(product|banner|img|IMG|catalogus|factuur-voorbeeld|hero|thumb)-\d+", c[A_NAME]):
                    old_style = True
    d0 = int(newest // DAY) + 1
    gen = []
    for d in range(d0, d0 + GEN_DAYS):
        for t, files in _day_groups(d):
            g = time.gmtime(t)
            dirp = f"{UP}/{g.tm_year}/{g.tm_mon:02d}"
            if any(f"{dirp}/{n}" in seen for n, _s in files):
                continue
            for n, _s in files:
                seen.add(f"{dirp}/{n}")
            gen.append((t, dirp, files))
    base = FV._rsync_files(tree) or ([], [])
    allf = list(zip(base[0], [base[1][0]] + [base[1][k] - base[1][k - 1] for k in range(1, len(base[1]))])) if base[0] else []
    allf += [(float(t), s) for t, _dp, files in gen for _n, s in files]
    allf.sort()
    times_, cum, s = [], [], 0
    for t, sz in allf:
        s += sz
        times_.append(t)
        cum.append(s)
    FV._RS["tab"] = (times_, cum)
    _GROW.update(init=True, gen=gen, old_style=old_style, done=set(), sd=None if old_style else _sd())


def _mkdir(parent, name, t):
    from cowrie.shell import fs as F
    n = [name, F.T_DIR, 1001, 1001, 4096, stat.S_IFDIR | 0o755, t, [], None, None]
    parent[A_CONTENTS].append(n)
    parent[A_CTIME] = max(float(parent[A_CTIME] or 0), t)
    return n


def _grow(now=None):
    now = time.time() if now is None else now
    if not _GROW["init"] or now < _GROW["next"]:
        return
    from cowrie.commands import fsview as FV
    from cowrie.commands import r17_lowlevel as LL
    from cowrie.core import honeyfs
    from cowrie.shell import fs as F
    tree = honeyfs.get_tree()
    up = LL._at(tree, UP)
    if up is None:
        return
    nxt, added = None, False
    for k, (t, dirp, files) in enumerate(_GROW["gen"]):
        if k in _GROW["done"]:
            continue
        st, du = FV._sync_night_after(t)
        if st is None:
            continue
        if st + du > now:
            nxt = st + du if nxt is None else min(nxt, st + du)
            if t > now + 3 * DAY:
                break
            continue
        y, mo = dirp.rsplit("/", 2)[1:]
        yd = LL._child(up, y) or _mkdir(up, y, t)
        md = LL._child(yd, mo) or _mkdir(yd, mo, t)
        for n, s in files:
            md[A_CONTENTS].append([n, F.T_FILE, 1001, 1001, s, stat.S_IFREG | 0o644, t, None, None, None])
        md[A_CTIME] = max(float(md[A_CTIME] or 0), t)
        sd = _GROW.get("sd")
        if sd is not None:
            try:
                sd.rename_upload_dir(md[A_CONTENTS], dirp)
            except Exception:
                pass
        _GROW["done"].add(k)
        added = True
    _GROW["next"] = nxt if nxt is not None else now + 3600
    if added:
        try:
            FV._OLDEST.clear()
            FV._USAGE["t"] = 0.0
        except Exception:
            pass


def _install_rsync(tree):
    sx = _sx()
    if not _GROW["init"]:
        _init_grow(tree)
    _grow()
    if getattr(sx.rsyncd_log, "_r21", False):
        return
    o_log = sx.rsyncd_log

    def rsyncd_log(proto, now=None):
        try:
            _grow(now)
        except Exception as e:
            _log(f"grow {e!r}")
        return o_log(proto, now)
    rsyncd_log.__dict__.update(getattr(o_log, "__dict__", {}))
    rsyncd_log._r21 = True
    sx.rsyncd_log = rsyncd_log
    try:
        from twisted.internet import task
        if not _GROW.get("loop"):
            lc = task.LoopingCall(lambda: _grow())
            lc.start(300, now=False)
            _GROW["loop"] = lc
    except Exception:
        pass


# =============================================================================== install
def _install():
    try:
        from cowrie.core import honeyfs
        tree = honeyfs.get_tree()
    except Exception:
        tree = None
    for f in (_install_sizes, _install_jobs, _install_check, _install_disk):
        try:
            f()
        except Exception as e:
            _log(f"{f.__name__} {e!r}")
    if tree is not None:
        try:
            _install_rsync(tree)
        except Exception as e:
            _log(f"_install_rsync {e!r}")
    with _LOCK:
        _CP.clear()
        _OP.clear()
        _OFF_CACHE.clear()
    try:
        _r20()._PLAN.clear()
    except Exception:
        pass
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
