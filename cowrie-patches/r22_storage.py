"""r22 (blind audit #24, "the numbers don't add up"; 2026-12-12). One byte model for what the clients send, what the
repos keep, what compaction frees, what goes to S3 and what borg check reads. Every draw is deterministic per
host/client/night; the replay below drives segments, df, du, compact.log, offsite (log, journal, rx/tx counters) and
the check plan, so they cannot disagree.

Numbers model (decimal GB = what borg prints; du/df show GiB)
  disk     notes.txt (2025-06-02) "38% used": repos 681 GB then (+ rsync tree, ext4) = 37.5 % of the 1.8T sdb1.
           2026-12-10: 969 GB (sql01 249, nas01 186, smtp01 125, www01 409 = biggest, /var/cache in its set),
           df 914G / 53 %. +288 GB in 18 months = ~0.5 GB/day, ~3.7 GB/week, ~16 GB/month.
           The repos were seeded by the clients' first nightly run (2025-03-20: sql01 168, www01 267, nas01 101,
           smtp01 60 GB = 596 GB sent, 1-4 h per client at 17-23 MB/s); retained churn filled up over the first
           ~6 months (keep-monthly 6), the rest is slowly growing permanent data.
  ingest   per successful push = borg's "deduplicated size" (new chunks, compressed), from 4 parts:
                    transient  medium (deleted on the client after L days)  permanent  -> typical night
             sql01     1.15        0.15 (L 20-240)                              0.06        1.2-1.5 (dump .zst + WAL)
             www01    1.30        0.22 (L 10-150)                              0.145       1.5-2.6
             nas01  0.32        0.20 (L 45-320)                              0.066       0.3-0.8 (school shares)
             smtp01   0.17        0.12 (L 60-400)                              0.043       0.2-0.7
           weekends + school holidays lower (sql01/nas01/smtp01 most) -> ~3.7 GB/night, ~26 GB/week. A missed or
           broken-off (rolled back) night's medium+permanent changes come with the next push.
           Bytes on the wire (sshd session -> rx counters / node exporter) = stored x 1.02-1.05 + 3-20 MB.
  retention clients prune weekly (r20 days; keep-daily 7 / weekly 4 / monthly 6 = borg list), simulated exactly:
           a chunk becomes garbage when the last archive that holds it is pruned. Compaction (Sun 06:30, borg 1.2,
           threshold 10 %) rewrites only segments with >= 10 % garbage (garbage below that stays and counts in du).
           -> freed 17-25 GB/week (35-40 GB in weeks a monthly archive drops out), rewritten 1-8 GB (20-30 GB then);
           ingest - freed = the growth above. Compaction reads victims at 40-60 MB/s, writes at 35-55 MB/s:
           10-25 min per Sunday, ~1 h in the big weeks.
  speeds   (1 vCPU VM, block volume) push = client file scan (2.5-19 min) + stored / 14-26 MB/s -> sql01 4-8 min,
           www01 7-11, nas01 9-20, smtp01 4-10. borg check --repository-only: 31-44 MB/s + 0.3-0.55 s/segment
           -> ~30-38 GB (60-80 live segments) per 15-min slice; all repos = ~1 TB = 7-8 h, so a round takes
           8 (sql01) to 13 (www01) weekly runs (the script's comment says so). aws s3 sync uploads new files only
           (push segments, Sunday's rewritten segments, index/hints/integrity) at 9-24 MB/s (slow nights 4-8):
           2-6 min a night (2-5 GB), Mondays 8-15 min (~10 GB); 2025-03-20 40 min (smtp01's full), 2025-03-21
           03:15 -> 11:36 (520 GB seeding at ~17 MB/s). No run reaches the next 03:15 or a Sunday 06:30 compaction.
  variation clients start from their own schedulers (sql01 cron 01:00 + pg_dump 4-29 min, www01 timer 01:10 +
           RandomizedDelaySec 30 min, nas01 01:35 + snapshot (now and then 10-28 min slow), smtp01 01:55 +
           0.5-15 min): sql01/www01 swap, nas01 overtakes www01 now and then (~40 % of nights not in the usual
           order). r17's missed/late and r20's broken-off nights are kept (story: sql01 missed 2026-12-05, nas01
           2026-11-26). Rare warnings, all causal: a hung pg_dump made sql01's push run into the Sunday check
           (2025-09-14, 2026-05-17: "Failed to create/acquire the lock ... (timeout).", rc 2); two checks found a
           checksum error (smtp01 2025-11-16, nas01 2026-04-05: rc 1), mark ran borg check --repair at his next
           login (a full pass: the next weekly run starts at segment 0 again; the recovered segment was compacted
           away later, so no file in the tree has to carry the repair); upload failures (r21) and "Skipping file
           .../index.N" when a late push commits during the sync, with byte-sized manual re-runs.
Also: a few brute-force bots use "Zomer2024" as the user name (~6 in the journal, never mark); mark's history keeps
fewer, plainer typos (a dropped letter in a long path, then the fixed line; never on sudo lines).
Installed as src/cowrie/commands/r22_storage.py after r21_monitor. Monkeypatches only."""
from __future__ import annotations

import bisect
import calendar
import hashlib
import math
import random
import re
import threading
import time

commands: dict = {}

A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET, A_REALFILE = range(10)
DAY = 86400
HOST = "bkp-node-04"
INF = float("inf")
REPO_INIT = calendar.timegm((2025, 3, 19, 13, 58, 54))      # = sysextra.REPO_INIT
INIT_DAY = int(REPO_INIT // DAY) + 1                          # 2025-03-20: the clients' first (full) run
REPOS = ("sql01", "nas01", "smtp01", "www01")
SEG_MAX = 524_288_000
GB = 1e9


def _log(msg):
    try:
        from twisted.python import log
        log.msg(f"r22_storage: {msg}")
    except Exception:
        pass


def _sx():
    from cowrie.commands import sysextra
    return sysextra


def _h(s: str) -> int:
    return int.from_bytes(hashlib.sha256(s.encode()).digest()[:8], "big")


def _day(y, m, d) -> int:
    return calendar.timegm((y, m, d, 0, 0, 0)) // DAY


_LOCK = threading.RLock()

# =============================================================================== 1. the clients' nights
IPS = {"sql01": "10.40.7.11", "www01": "10.40.7.12", "nas01": "10.40.7.14", "smtp01": "10.40.7.15"}
#            transient  medium   (L days)    permanent  initial full   file scan s (lo, hi)
MODEL = {"sql01": (1.15e9, 0.15e9, (20, 240), 0.060e9, 162e9, (150, 330)),
         "www01": (1.30e9, 0.22e9, (10, 150), 0.145e9, 258e9, (260, 560)),
         "nas01": (0.32e9, 0.20e9, (45, 320), 0.066e9, 97e9, (520, 1150)),
         "smtp01": (0.17e9, 0.12e9, (60, 400), 0.043e9, 57e9, (220, 520))}
ACTIVITY = {"sql01": (0.80, 0.55), "www01": (0.95, 0.9), "nas01": (0.35, 0.4), "smtp01": (0.6, 0.55)}  # weekend, holiday
# school holidays (region midden; approximate, UTC days)
HOLIDAYS = [((2025, 4, 26), (2025, 5, 4)), ((2025, 7, 19), (2025, 8, 31)), ((2025, 10, 18), (2025, 10, 26)),
            ((2025, 12, 20), (2026, 1, 4)), ((2026, 2, 14), (2026, 2, 22)), ((2026, 4, 25), (2026, 5, 3)),
            ((2026, 7, 4), (2026, 8, 16)), ((2026, 10, 17), (2026, 10, 25)), ((2026, 12, 19), (2027, 1, 3))]
_HOL = [(_day(*a), _day(*b)) for a, b in HOLIDAYS]
PROF17 = {"sql01": (0.016, 0.022), "www01": (0.021, 0.018), "nas01": (0.034, 0.045), "smtp01": (0.024, 0.02)}
PRUNE_WD = {"sql01": 6, "www01": 6, "nas01": 5, "smtp01": 0}   # = r20 (client-side weekly prune, 0 = Mon)
# pg_dump on sql01 hung, the push only started ~04:40 and still held the repo lock at the Sunday 05:00 check
LOCK_NIGHTS = {("sql01", _day(2025, 9, 14)): 241.7, ("sql01", _day(2026, 5, 17)): 388.2}   # push start = fire - this
CRC_RUNS = {("smtp01", _day(2025, 11, 16)), ("nas01", _day(2026, 4, 5))}   # first run from then on that reads a
# segment that was compacted away later (so the repaired file is gone again by now)


def check_fire(host: str, day: int) -> float:
    """= sysextra.timer_fires for borg-check.timer (OnCalendar Sun 05:00, RandomizedDelaySec 900) on that day."""
    t = day * DAY + 5 * 3600
    d = random.Random(f"{host}:borg-check.timer:{int(t)}").uniform(0, 900)
    return t + d + random.Random(f"{host}:borg-check.timer:ms:{int(t)}").uniform(0.001, 0.09)


def holiday(day: int) -> bool:
    return any(a <= day <= b for a, b in _HOL)


def activity(name: str, day: int) -> float:
    we, ho = ACTIVITY[name]
    f = 1.0
    if time.gmtime(day * DAY).tm_wday >= 5:
        f *= we
    if holiday(day):
        f *= ho
    return f


def missed(host: str, name: str, day: int) -> bool:
    if day <= INIT_DAY:
        return False
    x = (_h(f"{host}:r17borg:{name}:{day}") % 100000) / 100000.0
    return x < PROF17[name][0]


def late_shift(host: str, name: str, day: int) -> float:
    if day <= INIT_DAY:
        return 0.0
    miss, late = PROF17[name]
    x = (_h(f"{host}:r17borg:{name}:{day}") % 100000) / 100000.0
    if miss <= x < miss + late:
        return random.Random(f"{host}:r17late:{name}:{day}").uniform(2400, 9000)
    return 0.0


def aborted(host: str, name: str, day: int) -> bool:
    """= r20_storage.aborted (a push that broke off; its transaction is rolled back), never the seeding night."""
    if day <= INIT_DAY or (name, day) in LOCK_NIGHTS:
        return False
    return _h(f"{host}:r20abort:{name}:{day}") % 1000 < 7


def _changes(host: str, name: str, day: int):
    """what changed on the client since the previous night: (transient, [(medium bytes, L days)], permanent)."""
    T, M, (l0, l1), P, _b0, _scan = MODEL[name]
    r = random.Random(f"{host}:r22chg:{name}:{day}")
    a = activity(name, day)
    t = T * a * r.lognormvariate(0, 0.22)
    if name == "sql01":                     # the nightly dump is there every night, only WAL/data churn follows activity
        t = T * (0.55 + 0.45 * a) * r.lognormvariate(0, 0.12)
    meds = []
    for _k in range(r.choice((2, 3, 3, 4))):
        meds.append((M * a * r.lognormvariate(0, 0.45) / 3.0, int(l0 + (l1 - l0) * r.random() ** 1.6)))
    p = P * (0.4 + 0.6 * a) * r.lognormvariate(0, 0.3)
    return t, meds, p


def pushed(host: str, name: str, day: int) -> bool:
    return day >= INIT_DAY and not missed(host, name, day) and not aborted(host, name, day)


def night_parts(host: str, name: str, day: int):
    """[(cls, bytes, created day, deleted-on-client day)] a successful push on day stores (dedup'd + compressed)."""
    if day == INIT_DAY:
        r = random.Random(f"{host}:r22init:{name}")
        B0 = MODEL[name][4]
        l0, l1 = MODEL[name][2]
        parts = [("P", B0 * 0.88, day, None)]
        for k in range(14):              # old data the client deletes over the next months/years
            parts.append(("M", B0 * 0.12 / 14 * r.uniform(0.6, 1.4), day, day + int(r.uniform(l0, l1 * 2.2))))
        return parts
    parts = []
    t, meds, p = _changes(host, name, day)
    parts.append(("T", t, day, day + 1))
    for b, L in meds:
        parts.append(("M", b, day, day + max(1, L)))
    parts.append(("P", p, day, None))
    d = day - 1          # nights that did not make it: their lasting changes come with this push
    while d > INIT_DAY and d >= day - 6 and not pushed(host, name, d):
        _t, meds2, p2 = _changes(host, name, d)
        for b, L in meds2:
            if d + L > day:
                parts.append(("M", b, day, d + L))
        parts.append(("P", p2, day, None))
        d -= 1
    return parts


def _start(host: str, name: str, day: int) -> float:
    r = random.Random(f"{host}:r22st:{name}:{day}")
    D = day * DAY
    if (name, day) in LOCK_NIGHTS:      # still running when borg-check.timer fires (05:00 + RandomizedDelaySec 15m)
        return check_fire(host, day) - LOCK_NIGHTS[(name, day)]
    if name == "sql01":       # cron 01:00, pg_dumpall | zstd first
        st = D + 3600 + r.uniform(1.2, 2.4) + 240 + 1500 * r.random() ** 1.5
    elif name == "www01":    # borgmatic.timer OnCalendar=01:10 RandomizedDelaySec=30min
        st = D + 3600 + 600 + r.uniform(0, 1800) + r.uniform(2.0, 5.5)
    elif name == "nas01":  # cron 01:35, LVM snapshot + mount first (now and then slow)
        st = D + 5700 + r.uniform(25, 240) + (r.uniform(600, 1700) if r.random() < 0.07 else 0)
    else:                    # cron 01:55, doveadm backup of the mailboxes first
        st = D + 6900 + 30 + 840 * r.random() ** 1.5
    return st + late_shift(host, name, day)


def night(host: str, name: str, day: int):
    """(st, du, nb, port, cpu, stored) of the client's push that night (also for a push that broke off), or None."""
    if day < INIT_DAY or missed(host, name, day):
        return None
    r = random.Random(f"{host}:r22du:{name}:{day}")
    st = _start(host, name, day)
    stored = sum(p[1] for p in night_parts(host, name, day))
    scan = r.uniform(*MODEL[name][5])
    if day == INIT_DAY:
        st = day * DAY + {"sql01": 3700, "www01": 4210, "nas01": 5760, "smtp01": 6960}[name] + r.uniform(0, 300)
        du = 4 + scan * 2.5 + stored / r.uniform(17e6, 23e6)
    else:
        du = r.uniform(2.5, 6.0) + scan * r.uniform(0.85, 1.2) + stored / r.uniform(14e6, 26e6)
    nb = int(stored * r.uniform(1.02, 1.05) + r.uniform(3e6, 2e7))
    cpu = r.uniform(1.2, 3.0) + stored / r.uniform(55e6, 90e6) + du * r.uniform(0.004, 0.012)
    if time.gmtime(day * DAY).tm_wday == PRUNE_WD[name] and day > INIT_DAY:
        rp = random.Random(f"{host}:r22prune:{name}:{day}")
        extra = rp.uniform(25, 140) if rp.random() > 0.04 else rp.uniform(600, 1900)
        du, cpu = du + extra, cpu + extra * rp.uniform(0.08, 0.16)
    if (name, day) in LOCK_NIGHTS:
        du = max(du, LOCK_NIGHTS[(name, day)] + r.uniform(260, 640))
    if aborted(host, name, day):
        f = random.Random(f"{host}:r20cl:{name}:{day}").uniform(0.12, 0.7)
        du, nb, cpu = du * f, int(nb * f), cpu * f
    port = random.Random(f"{host}:borg:{day}:{name}").randint(32768, 60999)
    return st, du, nb, port, cpu, stored


def borg_night(host: str, day: int):
    """= sysextra.borg_night: [(client, ip, start, duration, bytes sent, port, cpu s)], by start time."""
    out = []
    for name in ("sql01", "www01", "nas01", "smtp01"):
        n = night(host, name, day)
        if n is not None:
            st, du, nb, port, cpu, _s = n
            out.append((name, IPS[name], st, du, nb, port, cpu))
    out.sort(key=lambda x: x[2])
    return out


# =============================================================================== 2. repo replay
_KEEP = (("%Y-%m-%d", 7), ("%G-%V", 4), ("%Y-%m", 6))   # borg prune --keep-daily 7 --keep-weekly 4 --keep-monthly 6


def _prune_times(archives, prunes):
    """archives [(ts, day)] sorted, prunes [t] sorted -> deletion time per archive (INF = still there)."""
    dele = [INF] * len(archives)
    alive = []
    j = 0
    for P in prunes:
        while j < len(archives) and archives[j][0] <= P:
            alive.append(j)
            j += 1
        keep = set()
        for pat, n in _KEEP:
            last, cnt = None, 0
            for i in reversed(alive):
                per = time.strftime(pat, time.gmtime(archives[i][0]))
                if per != last:
                    last = per
                    if i not in keep:
                        keep.add(i)
                        cnt += 1
                        if cnt >= n:
                            break
        for i in alive:
            if i not in keep:
                dele[i] = P
        alive = [i for i in alive if i in keep]
    return dele


class _RMQ:
    """max over archive ranges (sparse table)."""

    def __init__(self, vals):
        self.t = [list(vals)]
        k = 1
        while (1 << k) <= len(vals):
            p = self.t[-1]
            h = 1 << (k - 1)
            self.t.append([max(p[i], p[i + h]) for i in range(len(vals) - (1 << k) + 1)])
            k += 1

    def q(self, i, j):   # max of vals[i:j], j > i
        k = (j - i).bit_length() - 1
        return max(self.t[k][i], self.t[k][j - (1 << k)])


class _Seg:
    __slots__ = ("num", "size", "mt", "fts", "cum")

    def __init__(self, num, parts, mt):
        agg = {}
        for ft, b in parts:
            agg[ft] = agg.get(ft, 0) + b
        self.fts = sorted(agg)
        c, s = [], 0
        for f in self.fts:
            s += agg[f]
            c.append(s)
        self.cum = c
        self.num, self.size, self.mt = num, int(s), mt

    def garbage(self, t):
        i = bisect.bisect_right(self.fts, t)
        return self.cum[i - 1] if i else 0

    def live_parts(self, t):
        i = bisect.bisect_right(self.fts, t)
        prev = self.cum[i - 1] if i else 0
        out = []
        for k in range(i, len(self.fts)):
            out.append((self.fts[k], self.cum[k] - prev))
            prev = self.cum[k]
        return out


def _pack(runs, r, first_num, t0, t1):
    """cut a stream of (ft, bytes) runs into segments of 500-524 MB (the last one partial)."""
    total = sum(b for _f, b in runs) or 1
    segs, cur, cb, done = [], [], 0, 0
    tgt = r.randint(500_000_000, SEG_MAX + 1200)
    num = first_num
    for ft, b in runs:
        b = int(b)
        while b > 0:
            take = min(b, tgt - cb)
            cur.append((ft, take))
            cb += take
            b -= take
            done += take
            if cb >= tgt:
                segs.append(_Seg(num, cur, t0 + (t1 - t0) * done / total + r.uniform(-0.6, 0)))
                num += 1
                cur, cb = [], 0
                tgt = r.randint(500_000_000, SEG_MAX + 1200)
    if cur and cb > 0:
        segs.append(_Seg(num, cur, t1 + r.uniform(-0.6, 0)))
    return segs


RUN_MEAN = {"T": 180e6, "M": 60e6, "P": 350e6}
_MEMO: dict = {}


def replay_core(host, name, ev):
    """ev [(st, en, kind, nb)] sorted -> (steps, info) like sysextra.Repos._replay (+ r21's compaction byte info)."""
    pushes = [(st, en, int(st // DAY)) for st, en, kind, _nb in ev if kind == "push"]
    archives = [(st, d) for st, _en, d in pushes]
    prunes = [en for st, en, d in pushes if time.gmtime(d * DAY).tm_wday == PRUNE_WD[name] and d > INIT_DAY]
    dele = _prune_times(archives, prunes)
    adays = [d for _st, d in archives]
    rmq = _RMQ(dele) if dele else None

    def free_time(c, e, t_created):
        if e is None:
            return INF
        i = bisect.bisect_left(adays, c)
        j = bisect.bisect_left(adays, e)
        if j <= i:
            return t_created
        return rmq.q(i, j)

    info = {}
    steps = []
    live: dict = {}
    nxt = 1
    for st, en, kind, _nb in ev:
        if kind == "push":
            d = int(st // DAY)
            r = random.Random(f"{host}:r22seg:{name}:{d}")
            runs = []
            for cls, b, c, e in night_parts(host, name, d):
                ft = free_time(c, e, en)
                mean = RUN_MEAN[cls]
                left = b
                while left > 1:
                    x = min(left, max(4e6, r.expovariate(1.0 / mean)))
                    runs.append((ft, x))
                    left -= x
            r.shuffle(runs)
            segs = _pack(runs, r, nxt, st + 4, en - 2)
            nxt += len(segs)
            add = []
            for s in segs:
                live[s.num] = s
                add.append((s.num, s.size, s.mt))
            steps.append((en - r.uniform(0.3, 1.8), add, [], en - r.uniform(0.2, 0.9), 0))
            continue
        day = int(st // DAY)
        r = random.Random(f"{host}:r22cmp:{name}:{day}")
        before = sum(s.size for s in live.values())
        victims = []
        for num in sorted(live):
            s = live[num]
            g = s.garbage(st)
            if g > 0 and g >= 0.10 * s.size:
                victims.append(s)
        vbytes = sum(s.size for s in victims)
        runs = []
        for s in victims:
            runs += s.live_parts(st)
        segs = _pack(runs, r, nxt, st + 2, en - 1) if runs else []
        nxt += len(segs)
        wb = sum(s.size for s in segs)
        for s in victims:
            live.pop(s.num, None)
        add = []
        for s in segs:
            live[s.num] = s
            add.append((s.num, s.size, s.mt))
        info[(name, day)] = (vbytes, wb, len(victims), before)
        steps.append((en - 0.2, add, [s.num for s in victims], en - 0.1, max(0, vbytes - wb)))
    return steps, info


def replay(host, name, ev):
    key = (host, name, len(ev), hash(tuple((round(a, 1), round(b, 1), k) for a, b, k, _n in ev)))
    with _LOCK:
        hit = _MEMO.get(key)
    if hit is not None:
        return hit
    res = replay_core(host, name, ev)
    with _LOCK:
        if len(_MEMO) > 24:
            _MEMO.clear()
        _MEMO[key] = res
    return res


# =============================================================================== 3. sysextra / r20 / r21 glue
def _r20():
    from cowrie.commands import r20_storage
    return r20_storage


def _r21():
    from cowrie.commands import r21_storage
    return r21_storage


def _sx_replay(self, name, ev):
    """= sysextra.Repos._replay: broken-off pushes leave nothing (rolled back), the rest per the byte model."""
    host = self.H.host
    ev = [e for e in ev if not (e[2] == "push" and aborted(host, name, int(e[0] // DAY)))]
    steps, info = replay(host, name, ev)
    self.__dict__.setdefault("_r21c", {}).update(info)
    return steps


def compact_runs(host: str, day: int):
    """[(start, end, repo)] of the Sunday 06:30 compaction: read every victim segment, write the live part again."""
    sx, R21 = _sx(), _r21()
    r = random.Random(f"{host}:compact:{day}")
    t = day * DAY + 6 * 3600 + 30 * 60 + 1 + r.uniform(0.02, 0.09)
    if getattr(R21._TL, "prov", False):
        return [(t + 0.004 + k * 0.02, t + 0.014 + k * 0.02, n) for k, n in enumerate(sx.REPOS)]
    info = R21._cplan(host, (day + 1) * DAY)["info"]
    out = []
    for name in sx.REPOS:
        vb, wb, nv, lb = info.get((name, day), (0, 0, 0, 0))
        idx = R21._idx_size(name, lb)
        d = (r.uniform(1.4, 2.9) + idx / r.uniform(260e6, 420e6)          # start, lock, read index + hints
             + vb / r.uniform(40e6, 60e6) + wb / r.uniform(35e6, 55e6)     # read the victims, write the live objects
             + nv * r.uniform(0.004, 0.015)                                 # fsync + unlink the old segments
             + idx / r.uniform(150e6, 240e6) + r.uniform(0.4, 1.3))         # write + fsync index/hints/integrity
        out.append((t + 0.004, t + d, name))
        t += d + r.uniform(0.01, 0.05)
    return out


OFF_RATE = (9e6, 24e6)       # aws s3 sync to eu-central-1 from this VM, multipart, 10 concurrent requests
OFF_SLOW = (4e6, 8e6)
OFF_SEED = (16e6, 21e6)      # the first (seeding) run, steady for hours


def _build_off(host: str, rp, upto: float) -> dict:
    """= r21_storage._build_off at this box's speed: new files since the last run (push segments, Sunday's
    rewritten segments, index/hints/integrity of the repos that changed); failed files go again the next night."""
    sx, R21 = _sx(), _r21()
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
        while i < len(events) and events[i][0] <= t + 2.0:
            _et, name, add, rem = events[i]
            i += 1
            for a in add:
                sizes[name][a[0]] = a[1]
                live_b[name] += a[1]
                pending.append((name, a[0], a[1]))
            for v in rem:
                live_b[name] -= sizes[name].pop(v, 0)
            dirty.add(name)
        files = [f for f in carry + pending if f[1] in sizes[f[0]]]
        carry, pending = [], []
        small = sum(R21._idx_size(n, live_b[n]) + 40 + 14 * len(sizes[n]) + 260 for n in dirty)
        nbytes = sum(f[2] for f in files) + small
        rr = random.Random(f"{host}:r21off:{day}")
        x = _h(f"{host}:r21offk:{day}") % 1000
        kind = "fail" if (x < R21._OFF_FAIL and files) else ("slow" if x < R21._OFF_FAIL + R21._OFF_SLOW else "ok")
        rr2 = random.Random(f"{host}:r22off:{day}")
        if nbytes > 60e9:
            rate = rr2.uniform(*OFF_SEED)
        elif kind == "slow":
            rate = rr2.uniform(*OFF_SLOW)
        else:
            rate = rr2.uniform(*OFF_RATE)
        pages = 1 + remote // 1000
        d = (rr.uniform(1.05, 1.4) + pages * rr.uniform(0.22, 0.45) + rr.uniform(0.15, 0.5)
             + nbytes / rate + len(files) * rr.uniform(0.04, 0.09))
        failed = []
        if kind == "fail":
            big = [f for f in files if f[2] > 8_388_608] or files
            failed = rr.sample(big, 1 if rr.random() < 0.8 or len(big) < 2 else 2)
            lost = sum(f[2] for f in failed) * rr.uniform(0.25, 0.85)
            d += rr.uniform(75, 260) - lost / rate
            nbytes -= lost
            carry = failed
        remote += len(files) - len(failed) + 3 * len(dirty)
        dirty = set()
        plan[day] = (t, max(2.0, d), int(max(0, nbytes)), kind, [(f[0], f[1], f[2]) for f in failed])
    return plan


class _NoCache(dict):
    """r18/r21 keyed their log caches on (length, last 200 chars): the pre-journal times change without changing
    either, so a text built before this module was in place came back. The full-text caches below replace them."""

    def __setitem__(self, k, v):
        pass

    def get(self, k, default=None):
        return default


_TXT_CACHE: dict = {}


def _cached(tag, fn, text, *a):
    key = (tag, hashlib.sha1(text.encode("utf-8", "replace")).digest(), a[:1])
    hit = _TXT_CACHE.get(key)
    if hit is None:
        hit = fn(text, *a)
        if len(_TXT_CACHE) > 24:
            _TXT_CACHE.clear()
        _TXT_CACHE[key] = hit
    return hit


def _fix_offsite16(text, jb, H=None):
    return _cached("r21off", _r21()._fix_offsite_r21, text, jb, H)


def _fix_offsite18c(text, jb):
    return _cached("r18off", _fix_offsite18, text, jb)


def _fix_offsite18(text: str, jb: float) -> str:
    """= r18_times._fix_offsite from the byte model: a client still pushing when aws walks the tree commits during
    the sync, borg deletes the old index.N it had listed ("Skipping file ... does not exist", exit 2, no "done");
    mark re-runs it by hand the next time he is logged in, and that run takes what has to go up by then."""
    from cowrie.commands import r18_times as R18
    sx, R21 = _sx(), _r21()
    lines = text.splitlines(True)
    out: list = []
    manual = []
    rp = None
    i = 0
    while i < len(lines):
        ln = lines[i]
        m = R18._RX_OFF.match(ln.rstrip("\n"))
        if not m or m.group(2) != "start":
            out.append(ln)
            i += 1
            continue
        t = R18._p(m.group(1))
        nxt = lines[i + 1] if i + 1 < len(lines) else ""
        if t >= jb:
            out.append(ln)
            i += 1
            continue
        day = int(t // DAY)
        failed = nxt.startswith("upload failed")
        mn = R18._RX_OFF.match(nxt.rstrip("\n"))
        late = []
        if day > INIT_DAY and not failed and mn and mn.group(2) == "done":
            te = R18._p(mn.group(1))
            late = [row for row in sx.borg_night(HOST, day)
                    if row[2] < t + 1 and t + 2 < row[2] + row[3] < te - 1 and pushed(HOST, row[0], day)]
        if late:
            if rp is None:
                rp = R21._cplan(HOST, jb)["rp"]
            row = late[0]
            n_idx = rp.state(row[0], t)[1]
            out.append(ln)
            out.append(f"warning: Skipping file /srv/backup/borg/repos/{row[0]}/index.{n_idx}. File does not exist.\n")
            failed = True
            i += 2
        else:
            out.append(ln)
            i += 1
        if failed:
            ses = [x for x in R18._sessions_on(day) if x[0] > t + 3 * 3600] or list(R18._sessions_on(day + 1))
            if ses and _h(f"rerun:{day}") % 100 < 75:
                st, en = ses[0]
                r = random.Random(f"{HOST}:r18rerun:{day}")
                a = st + r.uniform(90, min(400, (en - st) / 2))
                if rp is None:
                    rp = R21._cplan(HOST, jb)["rp"]
                nb = 0
                for name in sx.REPOS:
                    for ts, add, _rem, _it, _f in rp.ev.get(name, []):
                        if t < ts <= a:
                            nb += sum(x[1] for x in add)
                try:
                    op = R21._offplan(HOST, day)
                    if op is not None and op[3] == "fail":
                        nb += sum(f[2] for f in op[4])
                except Exception:
                    pass
                rr = random.Random(f"{HOST}:r22rerun:{day}")
                d = rr.uniform(2.5, 4.5) + nb / rr.uniform(*OFF_RATE) + rr.uniform(1.0, 6.0)
                if a + d < en and a + d < jb:
                    manual.append((a, f"{R18._iso(a)} offsite-sync start\n"))
                    manual.append((a + d, f"{R18._iso(a + d)} offsite-sync done\n"))
    if not manual:
        return "".join(out)
    keyed = []
    last = 0.0
    for ln in out:
        m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\+00:00", ln)
        if m:
            last = R18._p(m.group(1))
        keyed.append((last, 0, ln))
    keyed += [(t, 1, x) for t, x in manual]
    keyed.sort(key=lambda x: (x[0], x[1]))
    return "".join(x[2] for x in keyed)


# =============================================================================== 4. borg check
CHK_RATE = (31e6, 44e6)     # sequential read of the segment files + crc32 of every entry, 1 vCPU
CHK_SEG = (0.3, 0.55)       # per segment file: open, header, fadvise, the index lookups
SCRIPT = """#!/bin/bash
# weekly integrity check of all client repos (repository-only, needs no passphrase)
# borg check reads every segment at ~35 MB/s here: a full pass over all repos is ~1 TB = 7-8 h, too long for one
# night, so every repo gets --max-duration 900 (15 min, ~30 GB) per run and the next run continues where it stopped
# (borg keeps last_segment_checked in the repo config). One round = 8 weeks (sql01) to 13 weeks (www01).
set -u
for repo in /srv/backup/borg/repos/*/; do
    echo "== $(date -Is) checking ${repo}"
    sudo -u borg borg check --repository-only --max-duration 900 --info "${repo}" 2>&1
done
"""


CRC_CUT = calendar.timegm((2026, 12, 10, 0, 0, 0))


def _removed_after(rp, repo, t):
    """segments compacted away between t and CRC_CUT: a recovered segment (new mtime, a few KB smaller) that is
    gone by now leaves nothing in the tree that would have to show the repair."""
    out = set()
    for st, _add, rem, _i, _f in rp.ev.get(repo, []):
        if t < st <= CRC_CUT:
            out.update(rem)
    return out


def _repair_at(host, repo, day):
    """mark's next login after the check (wtmp.1 sessions), a few minutes in; else the next morning."""
    r = random.Random(f"{host}:r22repair:{repo}:{day}")
    try:
        from cowrie.commands import r18_times as R18
        for d in range(day, day + 4):
            ses = [x for x in R18._sessions_on(d) if x[0] > day * DAY + 7 * 3600]
            if ses:
                st, en = ses[0]
                return st + r.uniform(70, min(420, (en - st) / 2))
    except Exception:
        pass
    return (day + 1) * DAY + 8 * 3600 + r.uniform(1200, 4800)


def _plan(host: str, need: float):
    """= r21_storage._plan at this box's check speed; incidents in st["inc"][(fire, repo)]."""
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
        plan, inc = {}, {}
        crc_done = set()
        for t in fires:
            day = int(t // DAY)
            r = random.Random(f"{host}:r20chk:{int(t)}")
            r2 = random.Random(f"{host}:r22chk:{int(t)}")
            base = r2.uniform(*CHK_RATE)
            a = t + r.uniform(0.04, 0.09)
            parts = []
            for repo in sx.REPOS:
                rate = base * r.uniform(0.92, 1.08)
                per = r2.uniform(*CHK_SEG)
                L0 = last[repo]
                if (repo, day) in LOCK_NIGHTS:
                    n = night(host, repo, day)
                    if n is not None and n[0] < a < n[0] + n[1]:
                        b = a + r2.uniform(1.6, 3.4) + 1.0          # borg start + --lock-wait 1
                        parts.append((repo, a, b, L0 + 1, L0, False))
                        inc[(round(t, 3), repo)] = ("lock",)
                        a = b + r.uniform(0.008, 0.03)
                        continue
                live = rp.state(repo, a)[0] if repo in rp.ev else {}
                segs = sorted(live)
                el = r.uniform(1.6, 4.2)
                m = None
                chk = 0.0
                seen = []
                for s in segs:
                    if s <= L0:
                        continue
                    chk += live[s][1] / rate + per
                    seen.append(s)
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
                due = [d0 for (n0, d0) in CRC_RUNS if n0 == repo and d0 <= day < d0 + 63 and (repo, d0) not in crc_done]
                ra = _repair_at(host, repo, day)
                gone = _removed_after(rp, repo, ra + 4 * 3600) if due and seen else set()   # not by today's compact
                pick = [s for s in seen[len(seen) // 4:] if s in gone]
                if not pick and due and day >= due[0] + 56:
                    pick = seen[len(seen) // 4:] or seen
                if pick:
                    crc_done.add((repo, due[0]))
                    seg = pick[r2.randrange(len(pick))]
                    off = r2.randrange(9, max(10, live[seg][1] - 4096))
                    rl = rp.state(repo, ra)[0]
                    rd = (r2.uniform(2.0, 4.5) + sum(v[1] for v in rl.values()) / (base * r2.uniform(0.95, 1.1))
                          + len(rl) * per + r2.uniform(1.5, 6.0))
                    inc[(round(t, 3), repo)] = ("crc", seg, off, ra, ra + rd, max(rl) if rl else -1)
                    last[repo] = -1                     # the repair is a full check: last_segment_checked removed
                parts.append((repo, a, b, L0 + 1, lastseg, done))
                a = b + r.uniform(0.008, 0.03)
            plan[round(t, 3)] = parts
        st = R20._PLAN[host] = {"fires": fires, "plan": plan, "upto": upto, "inc": inc}
        return st


def incident(host, t, repo):
    R20 = _r20()
    st = R20._PLAN.get(host) or R20._plan(host, t + 60)
    return (st.get("inc") or {}).get((round(t, 3), repo))


def _fire_of(host, t):
    R20 = _r20()
    st = R20._plan(host, t + 60)
    fires = st["fires"]
    i = bisect.bisect_left(fires, t - 1.0)
    if i < len(fires) and abs(fires[i] - t) < 1.0:
        return fires[i]
    return None


def _check_log(proto, now):
    sx, R20 = _sx(), _r20()
    host, b0 = sx._host_boot(proto)
    rp = sx.repos(sx.history(host, b0, now))
    out = []
    for st, _en in rp.checks:
        p = R20.plan_for(host, st)
        if p is None:
            continue
        ft = _fire_of(host, st)
        for repo, a, b, skip, lastseg, done in p:
            if a > now:
                break
            head = f"== {sx._isots(a)} checking /srv/backup/borg/repos/{repo}/\n"
            ic = incident(host, ft, repo) if ft is not None else None
            if ic and ic[0] == "lock":
                if b - 0.05 <= now:
                    out.append((a, head))
                    out.append((b - 0.05, f"Failed to create/acquire the lock /srv/backup/borg/repos/{repo}/"
                                          "lock.exclusive (timeout).\n"))
                else:
                    out.append((a, head))
                continue
            out.append((a, head + f"Starting repository check\nskipping to segments >= {skip}\n"))
            if ic and ic[0] == "crc":
                _k, seg, off, ra, rb, endseg = ic
                te = a + (b - a) * 0.37
                if te <= now:
                    out.append((te, f"Data integrity error: Segment entry checksum mismatch [segment {seg}, offset {off}]\n"))
            e = b - 0.21
            if e <= now:
                out.append((e, f"finished segment check at segment {lastseg}\n" if done else
                               f"finished partial segment check, last segment checked is {lastseg}\n"))
            if b <= now:
                if ic and ic[0] == "crc":
                    out.append((b - 0.03, "Finished partial repository check, errors found.\n"))
                else:
                    out.append((b - 0.03, "Finished partial repository check, no problems found.\n"))
            if ic and ic[0] == "crc" and ic[3] <= now:
                _k, seg, off, ra, rb, endseg = ic
                path = f"/srv/backup/borg/repos/{repo}/"
                out.append((ra, f"== {sx._isots(ra)} repair {path} (manual, after the {sx._isots(a)[:10]} check)\n"
                                "Starting repository check\n"))
                t1 = ra + (rb - ra) * (seg / max(1, endseg))
                if t1 <= now:
                    out.append((t1, f"Data integrity error: Segment entry checksum mismatch [segment {seg}, offset {off}]\n"
                                    f"attempting to recover {path}data/{seg // 1000}/{seg}\n"))
                if rb - 0.2 <= now:
                    out.append((rb - 0.2, f"finished segment check at segment {endseg}\n"))
                if rb <= now:
                    out.append((rb - 0.02, "Finished full repository check, errors found and repaired.\n"))
    out.sort(key=lambda x: x[0])
    return "".join(x[1] for x in out).encode(), (out[-1][0] if out else sx.JOBS_FROM)


def _config_state(proto, repo, now):
    """(time of the last config save by borg check, last_segment_checked or None) for repo, or None."""
    sx, R20 = _sx(), _r20()
    host, b0 = sx._host_boot(proto)
    rp = sx.repos(sx.history(host, b0, now))
    best = None
    for st, _en in rp.checks:
        if st > now:
            break
        p = R20.plan_for(host, st)
        ft = _fire_of(host, st)
        for prepo, a, b, _s, lastseg, done in p or []:
            if prepo != repo:
                continue
            ic = incident(host, ft, repo) if ft is not None else None
            if ic and ic[0] == "lock":
                continue
            if b - 0.21 <= now:
                best = (b - 0.21, None if done else lastseg)
            if ic and ic[0] == "crc" and ic[4] - 0.2 <= now:
                best = (ic[4] - 0.2, None)
    return best


def _check_prom(proto, now):
    """= r21_monitor._check_prom with the real exit codes (1 = errors found, 2 = lock timeout)."""
    sx = _sx()
    try:
        from cowrie.commands import r21_monitor as RM
        R20 = _r20()
        host, b0 = RM._boot(proto)
        rp = sx.repos(sx.history(host, b0, now))
        best, bft = None, None
        for st, _en in rp.checks:
            p = R20.plan_for(host, st)
            if not p or st < RM.T_CHECK_EDIT:
                continue
            if p[-1][2] + 0.01 <= now:
                best, bft = p, _fire_of(host, st)
        if best:
            rcs = ""
            for repo, *_x in best:
                ic = incident(host, bft, repo) if bft is not None else None
                rc = 0 if not ic else (2 if ic[0] == "lock" else 1)
                rcs += f'borg_check_exit_code{{repo="{repo}"}} {rc}\n'
            ts = "".join(f'borg_check_last_run_timestamp_seconds{{repo="{repo}"}} {int(b + 0.002)}\n'
                         for repo, _a, b, *_x in best)
            return (rcs + ts).encode(), best[-1][2] + 0.011
    except Exception as e:
        _log(f"borg_check.prom {e!r}")
    return b"", calendar.timegm((2025, 3, 19, 14, 12, 7)) + 700.284


# =============================================================================== 5. brute-force noise: passwords typed as user names
W1_USERS = ("Zomer2024", "Zomer2024", "Zomer2024", "zomer2024", "Zomer202423")
W1_RATE = 800           # 1 in N of the invalid-user attempts


def _install_noise():
    sx = _sx()
    H = sx.History
    if getattr(H._attempt, "_r22", False):
        return
    o = H._attempt

    def _attempt(self, bi, t, ip, r, rootbot):
        n0, f0 = len(self.raw), len(self.fails)
        o(self, bi, t, ip, r, rootbot)
        try:
            if len(self.fails) != f0 + 1 or self.fails[-1][1] == "root":
                return
            if _h(f"{self.host}:r22w1:{t:.4f}:{ip}") % W1_RATE:
                return
            old = self.fails[-1][1]
            new = W1_USERS[_h(f"{self.host}:r22w1u:{t:.4f}") % len(W1_USERS)]
            if new.lower() == "mark" or old == new:
                return
            pats = [(f"Invalid user {old} from", f"Invalid user {new} from"),
                    (f"invalid user {old} from", f"invalid user {new} from"),
                    (f"invalid user {old} {ip}", f"invalid user {new} {ip}")]
            for k in range(n0, len(self.raw)):
                e = self.raw[k]
                msg = e[3]
                for a, b in pats:
                    if a in msg:
                        msg = msg.replace(a, b)
                if msg != e[3]:
                    self.raw[k] = e[:3] + (msg,) + e[4:]
            ft = self.fails[-1]
            self.fails[-1] = (ft[0], new) + tuple(ft[2:])
        except Exception as ex:
            _log(f"_attempt {ex!r}")

    _attempt._r22 = True
    H._attempt = _attempt


# =============================================================================== 6. mark's typos
_LONG_CMDS = ("systemctl", "journalctl", "borgmatic", "crontab", "less", "tail", "grep")


def _typo22(r, cmd):
    """a dropped letter in a long path (or the fixed-up command name), as fast typing does it; None = no typo here."""
    w = cmd.split(" ")
    paths = [i for i, x in enumerate(w) if i > 0 and x.count("/") >= 2 and len(x) >= 14]
    if paths and r.random() < 0.75:
        i = r.choice(paths)
        comps = w[i].split("/")
        cand = [k for k, c in enumerate(comps) if len(c) >= 4 and k >= 2]
        if not cand:
            return None
        k = r.choice(cand)
        c = comps[k]
        j = r.randrange(1, len(c) - 1)
        comps[k] = c[:j] + c[j + 1:]
        w[i] = "/".join(comps)
        return " ".join(w)
    if w[0] in _LONG_CMDS and len(w[0]) >= 7:
        c = w[0]
        j = r.randrange(2, len(c) - 2)
        w[0] = c[:j] + c[j + 1] + c[j] + c[j + 2:]
        return " ".join(w)
    return None


def _finish(r, s, steps):
    """= r21_history._finish: typos only on plain commands (a sudo typo would be in the journal):
    ~9 % of the plain lines that have a long path or a long command name."""
    from cowrie.commands import r21_history as R21H
    out = []
    cwd = R21H.HOME
    for k, (c, su) in enumerate(steps):
        if su and cwd != R21H.HOME:
            out.append(r.choice(["cd", "cd", "cd ~"]))
            cwd = R21H.HOME
        if c.startswith("cd"):
            parts = c.split(None, 1)
            cwd = R21H.HOME if len(parts) == 1 or parts[1] in ("~", "-") else parts[1]
        if not su:
            rt = random.Random(f"r22typo:{int(s.get('st', 0))}:{k}")
            if rt.random() < 0.09:
                t = _typo22(rt, c)
                if t and t != c:
                    out.append(t)
        out.append(c)
        if not su and r.random() < 0.05 and not c.startswith("cd"):
            out.append(c)
    if s.get("down"):
        return out
    if r.random() < 0.28:
        out.append("exit")
    return out


# =============================================================================== install
def _set_script(tree):
    from cowrie.commands import r16_filecontent as FC
    from cowrie.commands import r17_lowlevel as L
    R20 = _r20()
    R20.SCRIPT = SCRIPT
    try:
        from cowrie.commands import r21_monitor as RM
        body = RM._check_script().encode()
    except Exception:
        body = SCRIPT.encode()
    n = L._at(tree, "/usr/local/sbin/borg-check-all")
    if n is not None:
        FC._set_real(n, "/usr/local/sbin/borg-check-all", (lambda b=body: b))
        n[A_SIZE] = len(body)
    try:
        from cowrie.commands import r21_monitor as RM
        path = f"{RM.TEXTFILE_DIR}/borg_check.prom"
        n = L._at(tree, path)
        if n is not None:
            FC._set_real(n, path, (lambda: _check_prom(RM._proto(), time.time())[0]))
    except Exception as e:
        _log(f"prom node {e!r}")


def _install_model():
    sx = _sx()
    R20, R21 = _r20(), _r21()
    if not getattr(sx.borg_night, "_r22", False):
        borg_night._r17 = borg_night._r20 = borg_night._r22 = True
        sx.borg_night = borg_night
    sx.Repos._replay = _sx_replay
    compact_runs._r21 = compact_runs._r22 = True
    sx.compact_runs = compact_runs
    R21._build_off = _build_off
    R21._plan = _plan
    R20._plan = _plan
    R20.SCRIPT = SCRIPT
    R20._check_log = _check_log
    R20._config_state = _config_state
    try:
        from cowrie.commands import r21_monitor as RM
        RM._check_prom = _check_prom
    except Exception as e:
        _log(f"r21_monitor {e!r}")
    try:
        from cowrie.commands import r18_times as R18
        R18._fix_compact = lambda text, jb: text      # compact.log = the replay (no random lock lines / manual runs)
        R18._fix_offsite = _fix_offsite18c
        R18._LOGC = _NoCache()
        R18._LOGC.clear()
    except Exception as e:
        _log(f"r18 {e!r}")
    try:
        from cowrie.commands import r16_times as R16
        if not hasattr(R21, "_fix_offsite_r21"):
            R21._fix_offsite_r21 = R21._fix_offsite
        R21._OFF_CACHE = _NoCache()
        R16._fix_offsite = _fix_offsite16
    except Exception as e:
        _log(f"r16 {e!r}")
    try:
        from cowrie.commands import r21_history as R21H
        R21H._finish = _finish
        R21H._CACHE.clear()
    except Exception as e:
        _log(f"r21_history {e!r}")


def _clear():
    sx, R20, R21 = _sx(), _r20(), _r21()
    with _LOCK:
        _MEMO.clear()
        _TXT_CACHE.clear()
    with R21._LOCK:
        R21._CP.clear()
        R21._OP.clear()
        R21._OFF_CACHE.clear()
    for mod, attr in (("r12_network", "_BL_CACHE"), ("r16_times", "_OFF_CACHE"), ("r18_times", "_LOGC"),
                      ("r21_monitor", "_ML_CACHE"), ("r21_history", "_CACHE")):
        try:
            import importlib
            c = getattr(importlib.import_module("cowrie.commands." + mod), attr, None)
            if isinstance(c, dict):
                c.clear()
        except Exception:
            pass
    with R20._PLOCK:
        R20._PLAN.clear()
    sx._H_CACHE.clear()
    try:
        from cowrie.commands import fsview
        if isinstance(getattr(fsview, "_USAGE", None), dict):
            fsview._USAGE["v"] = None
    except Exception:
        pass


def _join_prewarm(timeout=120.0):
    """sysextra starts building the history in a thread at its import, before r17..r22 are in place; whatever that
    build caches (history, r21's compaction/offsite plans, r20's check plan) would outlive the clears below."""
    for th in threading.enumerate():
        if th.name == "sysextra-history" and th is not threading.current_thread():
            th.join(timeout)


def _rewarm():
    _join_prewarm()
    _clear()
    try:
        _sx()._prewarm()
    except Exception:
        pass


def _install():
    _join_prewarm()
    for f in (_install_model, _install_noise, _clear):
        try:
            f()
        except Exception:
            import traceback
            _log(f"{f.__name__}: " + traceback.format_exc().replace("\n", " | "))


def _running():
    _install()
    try:
        from cowrie.commands import r12_packages as RP
        tree = RP._tree()
        if tree is not None:
            _set_script(tree)
    except Exception:
        import traceback
        _log("_set_script: " + traceback.format_exc().replace("\n", " | "))
    try:
        from cowrie.core import honeyfs
        _set_script(honeyfs.get_tree())
    except Exception:
        pass
    _clear()
    threading.Thread(target=_rewarm, name="sysextra-history", daemon=True).start()


if __name__ != "__main__" and "cowrie" in __name__:
    _install()
    try:
        from twisted.internet import reactor

        reactor.callWhenRunning(_running)
    except Exception:
        pass
