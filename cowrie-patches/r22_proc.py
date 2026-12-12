"""lab realism patch r22 (2026-12-12): kernel/memory views that a careful visitor cross-checks.

 1. Memory: /proc/meminfo was a per-minute bucket (two logins in the same minute saw identical files) with values
    that were not page multiples. Now one machine-wide model: a mean-reverting random walk (page cache, anon, slab)
    around the old baseline + the live load of the visitors' own sessions (sshd/bash/systemd --user, the command that
    runs) + per-read noise on MemFree. Every page counter is a multiple of 4 kB, KernelStack = 16 kB per task
    (= loadavg's task count), MemAvailable follows si_mem_available() with the zone watermarks, CommitLimit is
    exactly half the RAM in pages. free / vmstat / top / htop / getconf _AVPHYS_PAGES / /proc/vmstat /
    /proc/buddyinfo / new /proc/zoneinfo / new /proc/slabinfo / slabtop all read the same snapshot.
 2. /proc/kallsyms was empty (also as root) and /proc/slabinfo empty: kallsyms now streams the real symbol table of
    Debian's 6.1 amd64 kernel (decoded from the vmlinuz kallsyms tables) + the core symbols of the 61 loaded modules
    (from their .ko symtabs) + systemd's BPF programs, KASLR-shifted per boot; non-root sees zero addresses
    (kptr_restrict=1). /proc/modules uses the same module base addresses. slabinfo: ~185 caches of a 6.1 SLUB box
    whose slab pages add up exactly to SReclaimable / SUnreclaim.
 3. ps had no thread view: -L / -T / -m / m / H, LWP/SPID/TID/THCNT columns, -Lf/-LF/-Ll/-Lj/-ly column sets, the
    procps 4.0.2 conflict errors; /proc/<pid>/task/<tid>/{status,stat,comm} now describe the thread, not the leader.
 5. last: --time-format notime|short|full|iso, -p/--present, relative -s/-t ("-10days", "-2weeks", "+1h", "x ago");
    historical admin logins no longer start/end on whole seconds (journal short-precise / utmpdump showed .000000).
Installed as src/cowrie/commands/r22_proc.py (+ r22_kallsyms.gz) right after r21_monitor. Monkeypatches only."""
from __future__ import annotations

import gzip
import hashlib
import math
import os
import random
import re
import threading
import time

commands: dict = {}

_HERE = os.path.dirname(os.path.abspath(__file__))
_KSYMS = os.path.join(_HERE, "r22_kallsyms.gz")


def _log(msg: str) -> None:
    try:
        from twisted.python import log
        log.msg("r22_proc: " + msg)
    except Exception:
        pass


def _h(s: str) -> int:
    return int(hashlib.md5(s.encode()).hexdigest()[:8], 16)


def _pd():
    from cowrie.shell import procdyn
    return procdyn


def _r12():
    from cowrie.commands import r12_proc
    return r12_proc


def _sx():
    from cowrie.commands import sysextra
    return sysextra


def _viewer_uid(p) -> int:
    try:
        u = getattr(p.cmdstack[-1], "user", None) or getattr(p.cmdstack[0], "user", None) or {}
        return int(u.get("uid", 0) or 0)
    except Exception:
        return 0


def _any_proto():
    try:
        for s in _pd().sessions():
            q = s["ref"]()
            if q is not None:
                return q
    except Exception:
        pass
    return None


# ============================================================================== 1. memory model
MEMTOTAL = 1023484                     # kB = 255871 pages (totalram)
TOTAL_PG = MEMTOTAL // 4
# zones (1 GiB KVM guest, e820 usable 0x100000-0x3ffdbfff): DMA pfn 1..4095, DMA32 from 4096
Z_DMA = dict(spanned=4095, present=3998, managed=3840, start=1, min=169, low=211, high=253, prot=(0, 984, 984, 984, 984),
             batch=1, pcp_high=105, thresh=4)
Z_DMA32 = dict(spanned=258012, present=257893, managed=252031, start=4096, min=11095, low=13868, high=16641,
               prot=(0, 0, 0, 0, 0), batch=63, pcp_high=6934, thresh=16)
TOTALRESERVE = (984 + 253) + 16641     # calculate_totalreserve_pages()
WMARK_LOW = 211 + 13868
COMMIT_LIMIT = (TOTAL_PG * 50 // 100) * 4   # overcommit_ratio 50, no swap = 511740 kB
# baseline (pages) = the r12 numbers rounded to pages
B = dict(free=37230, buf=9535, cache=104559, anon=35266, shmem=258, srec=12468, sunr=9476, mapped=17847, pt=709,
         committed=149678)
BASE_TASKS = 91
_TAU = (420.0, 300.0, 900.0, 700.0)    # s: page cache, anon, reclaimable slab, unreclaimable slab
_SIG = (520.0, 160.0, 40.0, 7.0)       # pages (stationary std dev)
_ML = threading.Lock()
_MS = {"t": None, "x": [0.0, 0.0, 0.0, 0.0], "snap": None, "st": 0.0, "ex": None, "nt": (0.0, BASE_TASKS)}
_RNG = random.Random(int.from_bytes(os.urandom(8), "little"))


def _evolve(now: float) -> None:
    last = _MS["t"]
    x = _MS["x"]
    if last is None:
        for i in range(4):
            x[i] = _RNG.gauss(0, _SIG[i] * 0.6)
    else:
        dt = max(0.0, now - last)
        for i in range(4):
            a = math.exp(-dt / _TAU[i])
            x[i] = x[i] * a + _SIG[i] * math.sqrt(max(0.0, 1 - a * a)) * _RNG.gauss(0, 1)
    _MS["t"] = now


def _tasks(now: float) -> int:
    t0, n = _MS["nt"]
    if now - t0 < 2.0:
        return n
    p = _any_proto()
    if p is not None:
        try:
            n = int(_pd().nr_threads(p, now))
        except Exception:
            pass
    _MS["nt"] = (now, n)
    return n


def _visitors():
    """(sessions, distinct uids, sessions with a command running) of the live logins."""
    n = busy = 0
    uids = set()
    try:
        for s in _pd().sessions():
            q = s["ref"]()
            if q is None:
                continue
            n += 1
            uids.add(s.get("uid"))
            if len(getattr(q, "cmdstack", None) or []) > 1:
                busy += 1
    except Exception:
        pass
    return n, len(uids), busy


def _snapshot(now: float) -> dict:
    _evolve(now)
    x = _MS["x"]
    tm = now / 60.0
    d = 2600 * math.sin(tm / 37.0) / 4          # pages, slow page-cache breathing (old r12 curve)
    a = 900 * math.sin(tm / 11.0) / 4
    n, nu, busy = _visitors()
    # a login = sshd [priv] + sshd user + bash (+ systemd --user / (sd-pam) once per uid); a running command ~1 MB
    v_anon = n * 610 + nu * 640 + busy * _RNG.randint(170, 300)
    v_pt = n * 30 + nu * 26 + busy * _RNG.randint(8, 14)
    v_slab = n * 52 + nu * 40 + busy * _RNG.randint(0, 6)
    v_commit = n * 4100 + nu * 6900 + busy * _RNG.randint(1800, 2900)
    tasks = _tasks(now)
    cache = B["cache"] + int(round(d * 0.95 + x[0]))
    buf = B["buf"] + int(round(d * 0.05 + x[0] * 0.04))
    anon = B["anon"] + int(round(a + x[1])) + v_anon
    srec = B["srec"] + int(round(x[2]))
    sunr = B["sunr"] + int(round(x[3])) + v_slab
    pt = B["pt"] + int(round(a / 50.0)) + v_pt
    ks = 4 * (tasks + 1)                           # pages of 4 kB: 16 kB per task (+ the 2nd CPU's idle task)
    shmem = B["shmem"] + n * 2
    mapped = B["mapped"] + int(round(a / 7.0)) + n * 180 + busy * 60
    free = (B["free"] - (cache - B["cache"]) - (buf - B["buf"]) - (anon - B["anon"]) - (srec - B["srec"])
            - (sunr - B["sunr"]) - (pt - B["pt"]) - (ks - 4 * (BASE_TASKS + 1)) - (shmem - B["shmem"])
            + _RNG.randint(-9, 9))
    dirty = _RNG.choice([0, 0, 1, 2, 3, 3, 4, 7, 9, 13])
    pc = buf + cache - shmem                       # file LRU pages
    afile = int(pc * 0.37)
    ifile = pc - afile
    aanon = 598
    ianon = anon + shmem - aanon
    avail = free - TOTALRESERVE + (pc - min(pc // 2, WMARK_LOW)) + (srec - min(srec // 2, WMARK_LOW))
    m = {"MemTotal": MEMTOTAL, "MemFree": free * 4, "MemAvailable": avail * 4, "Buffers": buf * 4, "Cached": cache * 4,
         "AnonPages": anon * 4, "Shmem": shmem * 4, "SReclaimable": srec * 4, "SUnreclaim": sunr * 4,
         "Mapped": mapped * 4, "KernelStack": ks * 4, "PageTables": pt * 4, "Dirty": dirty * 4,
         "Active(anon)": aanon * 4, "Inactive(anon)": ianon * 4, "Active(file)": afile * 4, "Inactive(file)": ifile * 4,
         "Committed_AS": (B["committed"] + int(round(a * 2)) + v_commit) * 4}
    m["Active"] = m["Active(anon)"] + m["Active(file)"]
    m["Inactive"] = m["Inactive(anon)"] + m["Inactive(file)"]
    m["Slab"] = m["SReclaimable"] + m["SUnreclaim"]
    host = ""
    try:
        host = str(getattr(_any_proto(), "hostname", "") or "")
    except Exception:
        pass
    dma_free = 790 + _h(f"{host}:r22dma:{int(now // 3600)}") % 9
    ex = {"dma_free": dma_free, "pcp": [_RNG.randint(30, 340), _RNG.randint(20, 300)], "t": now}
    _MS["snap"], _MS["st"], _MS["ex"] = m, now, ex
    return m


def meminfo(now=None, fresh=False) -> dict:
    t = time.time()
    with _ML:
        if not fresh and _MS["snap"] is not None and 0 <= t - _MS["st"] < 0.25:
            return _MS["snap"]
        return _snapshot(t)


def _extra() -> dict:
    with _ML:
        if _MS["ex"] is None or time.time() - _MS["st"] >= 0.25:
            _snapshot(time.time())
        return _MS["ex"]


def meminfo_text(now=None) -> bytes:
    m = meminfo(fresh=True)
    rows = [("MemTotal", m["MemTotal"]), ("MemFree", m["MemFree"]), ("MemAvailable", m["MemAvailable"]),
            ("Buffers", m["Buffers"]), ("Cached", m["Cached"]), ("SwapCached", 0), ("Active", m["Active"]),
            ("Inactive", m["Inactive"]), ("Active(anon)", m["Active(anon)"]), ("Inactive(anon)", m["Inactive(anon)"]),
            ("Active(file)", m["Active(file)"]), ("Inactive(file)", m["Inactive(file)"]), ("Unevictable", 0),
            ("Mlocked", 0), ("SwapTotal", 0), ("SwapFree", 0), ("Zswap", 0), ("Zswapped", 0), ("Dirty", m["Dirty"]),
            ("Writeback", 0), ("AnonPages", m["AnonPages"]), ("Mapped", m["Mapped"]), ("Shmem", m["Shmem"]),
            ("KReclaimable", m["SReclaimable"]), ("Slab", m["Slab"]), ("SReclaimable", m["SReclaimable"]),
            ("SUnreclaim", m["SUnreclaim"]), ("KernelStack", m["KernelStack"]), ("PageTables", m["PageTables"]),
            ("SecPageTables", 0), ("NFS_Unstable", 0), ("Bounce", 0), ("WritebackTmp", 0),
            ("CommitLimit", COMMIT_LIMIT), ("Committed_AS", m["Committed_AS"]), ("VmallocTotal", 34359738367),
            ("VmallocUsed", 13976), ("VmallocChunk", 0), ("Percpu", 1104), ("HardwareCorrupted", 0),
            ("AnonHugePages", 0), ("ShmemHugePages", 0), ("ShmemPmdMapped", 0), ("FileHugePages", 0),
            ("FilePmdMapped", 0)]
    out = [f"{k + ':':<16}{v:>8} kB" for k, v in rows]
    out += [f"{k + ':':<16}{v:>8}" for k, v in (("HugePages_Total", 0), ("HugePages_Free", 0), ("HugePages_Rsvd", 0),
                                                ("HugePages_Surp", 0))]
    out += [f"{k + ':':<16}{v:>8} kB" for k, v in (("Hugepagesize", 2048), ("Hugetlb", 0), ("DirectMap4k", 106348),
                                                   ("DirectMap2M", 942080), ("DirectMap1G", 0))]
    return ("\n".join(out) + "\n").encode()


def _buddy_split(pages: int, seed: str) -> list:
    r = random.Random(seed)
    left = pages
    cnt = [0] * 11
    for o in range(10, -1, -1):
        if o == 0:
            cnt[0] = left
            break
        k = (left // (1 << o)) * (r.uniform(0.10, 0.45) if o > 3 else r.uniform(0.2, 0.5))
        cnt[o] = int(k)
        left -= cnt[o] << o
    return cnt


def proc_buddyinfo(now=None) -> bytes:
    m = meminfo()
    ex = _extra()
    free = m["MemFree"] // 4
    dma = ex["dma_free"]
    t = int(time.time() // 60)
    rows = []
    for zone, pages in (("DMA", dma), ("DMA32", free - dma)):
        cnt = _buddy_split(pages, f"r22buddy:{zone}:{t}:{pages // 64}")
        rows.append(f"Node 0, zone {zone:>8} " + "".join(f"{c:6d} " for c in cnt))
    return ("\n".join(rows) + "\n").encode()


def _vmstat_dict(p) -> dict:
    out = {}
    for ln in _r12().proc_vmstat(p).decode().splitlines():
        k, _s, v = ln.partition(" ")
        try:
            out[k] = int(v)
        except ValueError:
            pass
    return out


_DMA_LRU = {"nr_zone_inactive_anon": 23, "nr_zone_active_anon": 0, "nr_zone_inactive_file": 1210,
            "nr_zone_active_file": 846}


def proc_zoneinfo(p) -> bytes:
    R = _r12()
    meminfo()
    ex = _extra()
    vm = _vmstat_dict(p)
    keys = R._VMSTAT_KEYS
    zone_items = keys[:11]
    numa_items = keys[11:17]
    i0, i1 = keys.index("nr_inactive_anon"), keys.index("pgpromote_candidate")
    node_items = keys[i0:i1 + 1]
    out = []
    dma = {k: 0 for k in zone_items}
    dma["nr_free_pages"] = ex["dma_free"]
    dma.update(_DMA_LRU)
    dma32 = {k: max(0, vm.get(k, 0) - dma.get(k, 0)) for k in zone_items}
    dma_hit = vm.get("pgalloc_dma", 0)
    numa_dma = {"numa_hit": dma_hit, "numa_miss": 0, "numa_foreign": 0, "numa_interleave": 0, "numa_local": dma_hit,
                "numa_other": 0}
    numa_dma32 = {k: max(0, vm.get(k, 0) - numa_dma.get(k, 0)) for k in numa_items}
    for name, z, zs, nm in (("DMA", Z_DMA, dma, numa_dma), ("DMA32", Z_DMA32, dma32, numa_dma32), ("Normal", None, None, None),
                            ("Movable", None, None, None), ("Device", None, None, None)):
        s = f"Node 0, zone {name:>8}"
        if name == "DMA":
            s += "\n  per-node stats"
            for k in node_items:
                s += f"\n      {k:<12} {vm.get(k, 0)}"
        if z is None:
            s += ("\n  pages free     0\n        boost    0\n        min      0\n        low      0\n        high     0"
                  "\n        spanned  0\n        present  0\n        managed  0\n        cma      0"
                  "\n        protection: (0, 0, 0, 0, 0)\n")
            out.append(s)
            continue
        s += (f"\n  pages free     {zs['nr_free_pages']}\n        boost    0\n        min      {z['min']}"
              f"\n        low      {z['low']}\n        high     {z['high']}\n        spanned  {z['spanned']}"
              f"\n        present  {z['present']}\n        managed  {z['managed']}\n        cma      0"
              f"\n        protection: ({', '.join(str(v) for v in z['prot'])})")
        for k in zone_items:
            s += f"\n      {k:<12} {zs.get(k, 0)}"
        for k in numa_items:
            s += f"\n      {k:<12} {nm.get(k, 0)}"
        s += "\n  pagesets"
        for cpu in range(2):
            cnt = ex["pcp"][cpu] if name == "DMA32" else 0
            s += (f"\n    cpu: {cpu}\n              count: {cnt}\n              high:  {z['pcp_high']}"
                  f"\n              batch: {z['batch']}\n  vm stats threshold: {z['thresh']}")
        s += f"\n  node_unreclaimable:  0\n  start_pfn:           {z['start']}\n"
        out.append(s)
    return "".join(out).encode()


def _vmstat_row(self, first, w=0):
    m = meminfo(fresh=True)
    free, buff, cache = m["MemFree"], m["Buffers"], m["Cached"] + m["SReclaimable"]
    r = _RNG
    if first:
        return (0, 0, 0, free, buff, cache, 0, 0, 38, 14, 91, 120, 1, 1, 98, 0, 0)
    return (r.choice([0, 0, 0, 1]), 0, 0, free, buff, cache, 0, 0,
            r.choice([0, 0, 0, 4]), r.choice([0, 0, 12, 36]), 80 + r.randint(0, 40), 110 + r.randint(0, 60),
            r.choice([0, 1, 1, 2]), r.choice([0, 0, 1]), 98 - r.randint(0, 2), 0, 0)


class _LiveConf(dict):
    """binstubs.GETCONF with _AVPHYS_PAGES = MemFree in pages at the time of the call (sysconf reads sysinfo)."""

    def __getitem__(self, k):
        if k == "_AVPHYS_PAGES":
            return str(meminfo()["MemFree"] // 4)
        return dict.__getitem__(self, k)

    def get(self, k, d=None):
        return self[k] if k in self else d

    def items(self):
        return [(k, self[k]) for k in self.keys()]

    def values(self):
        return [self[k] for k in self.keys()]


# ============================================================================== 2a. slabinfo / slabtop
# (name, object size, base objects, flags) newest cache first, as /proc/slabinfo lists them (list_add at the head).
# flags: r = SLAB_RECLAIM_ACCOUNT (counts in SReclaimable), e = elastic (absorbs the meminfo slab totals),
# h = SLAB_HWCACHE_ALIGN, c = ctor/RCU (free pointer outside the object)
_SLABS = [
    ("fat_inode_cache", 776, 42, "rc"), ("fat_cache", 40, 102, ""), ("kvm_async_pf", 136, 0, ""),
    ("kvm_vcpu", 9152, 0, ""), ("x86_emulator", 2592, 0, ""), ("kvm_mmu_page_header", 184, 0, ""),
    ("fuse_request", 152, 0, ""), ("fuse_inode", 896, 0, "rc"), ("kcopyd_job", 3240, 0, ""), ("dm_uevent", 2888, 0, ""),
    ("ext4_groupinfo_4k", 144, 4128, "rc"), ("ext4_fc_dentry_update", 80, 0, ""), ("ext4_inode_cache", 1184, 9800, "rce"),
    ("ext4_allocation_context", 152, 52, ""), ("ext4_io_end", 64, 128, ""), ("ext4_pending_reservation", 32, 256, ""),
    ("ext4_extent_status", 40, 2856, "r"), ("mbcache", 56, 146, "r"), ("jbd2_inode", 64, 192, ""),
    ("jbd2_journal_handle", 56, 146, ""), ("jbd2_journal_head", 120, 340, ""), ("jbd2_revoke_table_s", 16, 256, ""),
    ("jbd2_revoke_record_s", 32, 256, ""), ("jbd2_transaction_s", 256, 64, "h"), ("scsi_sense_cache", 96, 128, ""),
    ("fsverity_info", 256, 0, ""), ("fscrypt_info", 136, 0, ""), ("MPTCPv6", 2048, 0, "h"), ("ip6-frags", 184, 0, ""),
    ("PINGv6", 1216, 0, "h"), ("RAWv6", 1216, 26, "h"), ("UDPLITEv6", 1344, 0, "h"), ("UDPv6", 1344, 24, "h"),
    ("tw_sock_TCPv6", 248, 0, ""), ("request_sock_TCPv6", 304, 0, ""), ("TCPv6", 2432, 13, "h"),
    ("mqueue_inode_cache", 960, 17, "c"), ("hugetlbfs_inode_cache", 640, 25, "c"), ("dquot", 256, 0, "h"),
    ("userfaultfd_ctx_cache", 192, 0, ""), ("dio", 640, 0, ""), ("pid_namespace", 136, 0, ""),
    ("posix_timers_cache", 248, 33, ""), ("rpc_inode_cache", 0, 0, ""), ("ip4-frags", 200, 0, ""),
    ("xfrm_dst_cache", 320, 0, "h"), ("xfrm_state", 768, 0, "h"), ("ip_fib_trie", 48, 85, ""),
    ("ip_fib_alias", 56, 73, ""), ("PING", 1024, 0, "h"), ("RAW", 1024, 16, "h"), ("tw_sock_TCP", 248, 0, ""),
    ("request_sock_TCP", 304, 0, ""), ("TCP", 2304, 14, "h"), ("MPTCP", 1600, 0, "h"), ("UDP-Lite", 1152, 0, "h"),
    ("UDP", 1152, 28, "h"), ("hugetlbfs_inode_cache_", 0, 0, ""), ("dax_cache", 768, 0, "c"),
    ("bio_crypt_ctx", 40, 0, ""), ("request_queue", 2992, 22, ""), ("biovec-max", 4096, 48, "h"),
    ("biovec-128", 2048, 16, "h"), ("biovec-64", 1024, 16, "h"), ("bio-184", 184, 21, ""), ("bio-120", 120, 128, ""),
    ("bio_integrity_payload", 192, 21, ""), ("khugepaged_mm_slot", 112, 36, ""), ("ksm_mm_slot", 48, 0, ""),
    ("ksm_stable_node", 64, 0, ""), ("ksm_rmap_item", 64, 0, ""), ("user_namespace", 600, 13, ""),
    ("uid_cache", 128, 32, "h"), ("dmaengine-unmap-256", 2112, 15, "h"), ("dmaengine-unmap-128", 1088, 30, "h"),
    ("dmaengine-unmap-16", 176, 21, "h"), ("dmaengine-unmap-2", 64, 64, "h"), ("audit_tree_mark", 80, 0, ""),
    ("sock_inode_cache", 832, 330, "rc"), ("skbuff_ext_cache", 192, 0, "h"), ("skbuff_fclone_cache", 512, 32, "h"),
    ("skbuff_head_cache", 256, 512, "h"), ("configfs_dir_cache", 88, 46, ""), ("file_lock_cache", 216, 37, ""),
    ("file_lock_ctx", 56, 73, ""), ("fsnotify_mark_connector", 32, 256, ""), ("inotify_inode_mark", 80, 204, ""),
    ("eventpoll_pwq", 72, 224, ""), ("eventpoll_epi", 128, 352, "h"), ("kioctx", 576, 0, "h"), ("aio_kiocb", 192, 0, "h"),
    ("io_kiocb", 256, 0, "h"), ("fasync_cache", 48, 0, ""), ("key_jar", 192, 63, "h"), ("buffer_head", 104, 9000, "re"),
    ("taskstats", 344, 23, ""), ("proc_dir_entry", 256, 672, ""), ("pde_opener", 40, 102, ""),
    ("proc_inode_cache", 712, 1300, "rc"), ("seq_file", 120, 68, ""), ("sigqueue", 80, 51, ""),
    ("bdev_cache", 1536, 42, "rc"), ("shmem_inode_cache", 776, 1210, "c"), ("kernfs_iattrs_cache", 88, 1196, ""),
    ("kernfs_node_cache", 128, 32040, ""), ("mnt_cache", 320, 452, "h"), ("filp", 256, 3520, "he"),
    ("inode_cache", 648, 9850, "rce"), ("dentry", 192, 45100, "re"), ("names_cache", 4096, 16, "h"),
    ("net_namespace", 4224, 7, "h"), ("iint_cache", 120, 0, ""), ("lsm_file_cache", 24, 3570, ""),
    ("uts_namespace", 432, 18, "h"), ("nsproxy", 72, 56, "h"), ("vm_area_struct", 232, 8500, "ce"),
    ("mm_struct", 1152, 120, "h"), ("files_cache", 704, 115, "h"), ("signal_cache", 1152, 168, "hc"),
    ("sighand_cache", 2112, 180, "hc"), ("task_struct", 9792, 249, ""), ("cred_jar", 192, 840, "h"),
    ("anon_vma_chain", 64, 9600, "e"), ("anon_vma", 104, 4800, "c"), ("pid", 128, 320, "h"),
    ("Acpi-Operand", 72, 3416, ""), ("Acpi-ParseExt", 104, 78, ""), ("Acpi-Parse", 72, 112, ""),
    ("Acpi-State", 80, 102, ""), ("Acpi-Namespace", 40, 1632, ""), ("shared_policy_node", 48, 0, ""),
    ("numa_policy", 24, 170, ""), ("perf_event", 1344, 24, "h"), ("trace_event_file", 88, 2668, ""),
    ("ftrace_event_field", 48, 9605, ""), ("pool_workqueue", 256, 96, "h"), ("maple_node", 256, 448, "h"),
    ("radix_tree_node", 576, 4900, "rce"), ("task_group", 576, 56, "h"), ("vmap_area", 64, 3100, ""),
]
_KM_SIZES = [8192, 4096, 2048, 1024, 512, 256, 192, 128, 96, 64, 32, 16, 8]
_KM_BASE = {"": [140, 904, 1104, 1296, 2608, 2896, 3801, 3008, 2898, 11008, 7040, 7424, 8192],
            "cg-": [16, 136, 160, 400, 448, 128, 420, 288, 210, 1600, 640, 1792, 1536],
            "rcl-": [0, 0, 0, 0, 0, 0, 0, 160, 84, 1408, 0, 0, 0], "dma": [0] * 13}


def _kname(sz):
    return f"{sz // 1024}k" if sz >= 1024 else str(sz)


def _slab_table():
    rows = [(n, sz, b, f) for n, sz, b, f in _SLABS if sz and not n.endswith("_")]
    for pre in ("dma", "rcl-", "cg-", ""):
        for sz, b in zip(_KM_SIZES, _KM_BASE[pre]):
            name = f"dma-kmalloc-{_kname(sz)}" if pre == "dma" else f"kmalloc-{pre}{_kname(sz)}"
            fl = "r" if pre == "rcl-" else ("e" if pre == "" and sz in (64, 192, 512) else "")
            rows.append((name, sz, b, fl))
    rows += [("kmem_cache_node", 64, 256, "h"), ("kmem_cache", 256, 224, "h")]
    return rows


def _get_order(n):
    pages = (n + 4095) // 4096
    o = 0
    while (1 << o) < pages:
        o += 1
    return o


def _calc_order(size, min_obj, max_order, fract):
    o = _get_order(min_obj * size)
    while o <= max_order:
        ss = 4096 << o
        if ss % size <= ss // fract:
            return o
        o += 1
    return o


def _slub_order(size):
    """mm/slub.c calculate_order() for 2 present CPUs (min_objects 12), slub_max_order 3."""
    min_obj = min(12, (4096 << 3) // size)
    while min_obj > 1:
        for fract in (16, 8, 4):
            o = _calc_order(size, min_obj, 3, fract)
            if o <= 3:
                return o
        min_obj -= 1
    o = _calc_order(size, 1, 3, 1)
    return o if o <= 3 else _calc_order(size, 1, 10, 1)


def _slub_size(objsize, flags):
    size = objsize
    if "c" in flags:
        size += 8
    al = 64 if ("h" in flags and objsize > 32) else 8
    return (size + al - 1) // al * al


_SLAB_GEOM: dict = {}


def _geom(name, objsize, flags):
    g = _SLAB_GEOM.get(name)
    if g is None:
        size = objsize if name.startswith(("kmalloc-", "dma-kmalloc-")) else _slub_size(objsize, flags)
        o = _slub_order(size)
        g = (size, (4096 << o) // size, 1 << o)
        _SLAB_GEOM[name] = g
    return g


def slab_model() -> list:
    """[(name, active_objs, num_objs, size, objperslab, pagesperslab, num_slabs)] whose pages add up to the current
    SReclaimable / SUnreclaim (SLUB: a cache's slab pages are what NR_SLAB_*_B counts)."""
    m = meminfo()
    target = {"r": m["SReclaimable"] // 4, "u": m["SUnreclaim"] // 4}
    t = int(time.time() // 30)
    n, nu, busy = _visitors()
    rows = []
    for name, objsize, base, fl in _slab_table():
        size, per, pps = _geom(name, objsize, fl)
        r = random.Random(f"r22slab:{name}:{t}")
        objs = base
        if base and name in ("vm_area_struct", "anon_vma_chain", "anon_vma", "filp", "kmalloc-64", "cred_jar",
                             "lsm_file_cache", "pid", "signal_cache", "sighand_cache", "files_cache", "mm_struct",
                             "task_struct", "kmalloc-cg-1k", "eventpoll_epi", "sock_inode_cache"):
            per_sess = {"vm_area_struct": 260, "anon_vma_chain": 300, "anon_vma": 140, "filp": 60,
                        "kmalloc-64": 120, "cred_jar": 12, "lsm_file_cache": 60, "pid": 4, "signal_cache": 3,
                        "sighand_cache": 3, "files_cache": 3, "mm_struct": 3, "task_struct": 3,
                        "kmalloc-cg-1k": 6, "eventpoll_epi": 4, "sock_inode_cache": 6}[name]
            objs += per_sess * (n + busy)
        slabs = (objs + per - 1) // per if objs else 0
        if base and slabs:
            slabs += r.randint(0, max(1, slabs // 40))
        rows.append([name, size, per, pps, slabs, fl])
    # scale the elastic caches so the pages match meminfo exactly
    for cls in ("r", "u"):
        mine = [x for x in rows if (("r" in x[5]) == (cls == "r"))]
        el = [x for x in mine if "e" in x[5]]
        fixed = sum(x[4] * x[3] for x in mine if "e" not in x[5])
        elastic = sum(x[4] * x[3] for x in el)
        want = max(target[cls] - fixed, len(el))
        f = want / elastic if elastic else 1.0
        for x in el:
            x[4] = max(1, int(x[4] * f) // 1)
        diff = want - sum(x[4] * x[3] for x in el)
        sink = next((x for x in el if x[3] == 1), el[0] if el else None)
        if sink is not None:
            sink[4] = max(1, sink[4] + diff // sink[3])
    out = []
    for name, size, per, pps, slabs, fl in rows:
        num = slabs * per
        r = random.Random(f"r22slabf:{name}:{t}")
        if num:
            frac = r.uniform(0.004, 0.06) if num > 200 else r.uniform(0.0, 0.35)
            free = min(num - 1, int(num * frac)) if num > 1 else 0
            if name.startswith("dmaengine-unmap") or name in ("jbd2_revoke_table_s", "biovec-max", "biovec-128",
                                                             "biovec-64", "kmem_cache_node"):
                free = 0 if name.startswith("dmaengine") or name == "jbd2_revoke_table_s" else free
        else:
            free = 0
        out.append((name, num - free, num, size, per, pps, slabs))
    return out


def proc_slabinfo() -> bytes:
    lines = ["slabinfo - version: 2.1",
             "# name            <active_objs> <num_objs> <objsize> <objperslab> <pagesperslab> : tunables <limit> "
             "<batchcount> <sharedfactor> : slabdata <active_slabs> <num_slabs> <sharedavail>"]
    for name, act, num, size, per, pps, slabs in slab_model():
        lines.append(f"{name:<17} {act:6d} {num:6d} {size:6d} {per:4d} {pps:4d} : tunables {0:4d} {0:4d} {0:4d}"
                     f" : slabdata {slabs:6d} {slabs:6d} {0:6d}")
    return ("\n".join(lines) + "\n").encode()


def _slabtop_run(self):
    from cowrie.commands import binstubs as BS
    if any(a in ("-V", "--version") for a in self.args):
        self.write(f"slabtop {BS.PROCPS_VER}")
        return
    if not self.is_root:
        self.errorWrite("fopen /proc/slabinfo: Permission denied\n")
        self.exit_code = 1
        return
    sort = "o"
    a = list(self.args)
    i = 0
    while i < len(a):
        t = a[i]
        i += 1
        if t.startswith("--sort"):
            k, eq, v = t.partition("=")
            if not eq and i < len(a):
                v = a[i]
                i += 1
            sort = (v or "o")[:1]
        elif t.startswith("-s"):
            v = t[2:] or (a[i] if i < len(a) else "o")
            if not t[2:]:
                i += 1
            sort = v[:1]
    model = slab_model()
    tobj = sum(x[2] for x in model)
    aobj = sum(x[1] for x in model)
    tsl = sum(x[6] for x in model)
    tsize = sum(x[2] * x[3] for x in model) / 1024.0
    asize = sum(x[1] * x[3] for x in model) / 1024.0
    caches = len(model)
    acach = sum(1 for x in model if x[1])
    sizes = [x[3] for x in model]
    keyf = {"o": lambda x: x[2], "a": lambda x: x[1], "b": lambda x: x[4], "c": lambda x: x[6] * x[5],
            "l": lambda x: x[6], "v": lambda x: x[6], "n": lambda x: x[0], "p": lambda x: x[5], "s": lambda x: x[3],
            "u": lambda x: (x[1] * 100 // x[2]) if x[2] else 0}.get(sort, lambda x: x[2])
    rows = sorted(model, key=keyf, reverse=(sort != "n"))
    self.write(f" Active / Total Objects (% used)    : {aobj} / {tobj} ({aobj * 100.0 / tobj:.1f}%)\n"
               f" Active / Total Slabs (% used)      : {tsl} / {tsl} (100.0%)\n"
               f" Active / Total Caches (% used)     : {acach} / {caches} ({acach * 100.0 / caches:.1f}%)\n"
               f" Active / Total Size (% used)       : {asize:.2f}K / {tsize:.2f}K ({asize * 100.0 / tsize:.1f}%)\n"
               f" Minimum / Average / Maximum Object : {min(sizes) / 1024:.2f}K / {tsize / max(tobj, 1):.2f}K / "
               f"{max(sizes) / 1024:.2f}K\n\n"
               "  OBJS ACTIVE  USE OBJ SIZE  SLABS OBJ/SLAB CACHE SIZE NAME                   \n")
    from cowrie.commands.binstubs import term_size
    nrows = max(term_size(self)[0] - 8, 5) if not any(x in ("-o", "--once") for x in self.args) else len(rows)
    for name, act, num, size, per, pps, slabs in rows[:nrows]:
        use = (act * 100 // num) if num else 0
        self.write(f"{num:>6} {act:>6} {str(use) + '%':>4} {size / 1024:>7.2f}K {slabs:>6} {per:>8} "
                   f"{str(slabs * pps * 4) + 'K':>10} {name}\n")


# ============================================================================== 2b. kallsyms + module addresses
def _boot_key(p) -> str:
    try:
        return f"{getattr(p, 'hostname', '')}:{int(float(p.boot_time()))}"
    except Exception:
        return "x"


def _kaslr(p) -> int:
    return (_h("r22kaslr:" + _boot_key(p)) % 440) * 0x200000


def module_bases(p) -> dict:
    """Module core addresses: MODULES_VADDR + the per-boot module_load_offset, allocated in load order (= reverse
    lsmod order), each with its vmalloc guard page and the hole its freed init sections left."""
    from cowrie.commands import binstubs as BS
    key = _boot_key(p)
    addr = 0xffffffffc0000000 + ((_h("r22modoff:" + key) % 1024) + 1) * 4096
    out = {}
    for n, size, *_r in reversed(list(BS.MODULES)):
        out[n] = addr
        gap = 1 + (_h(f"r22modgap:{key}:{n}") % 4) if _h(f"r22modg:{n}") % 3 else 1
        addr += ((int(size) + 0xfff) & ~0xfff) + gap * 4096
    return out


def _modules_text(root: bool) -> bytes:
    from cowrie.commands import binstubs as BS
    p = _any_proto()
    bases = module_bases(p) if root else {}
    out = []
    for n, size, cnt, users, _p, _d in BS.MODULES:
        u = (users + ",") if users else "-"
        out.append(f"{n} {size} {cnt} {u} Live 0x{bases.get(n, 0):016x}")
    return ("\n".join(out) + "\n").encode()


_BPF = [("6deef7357e7b4530", "sd_fw_egress"), ("6deef7357e7b4530", "sd_fw_ingress"),
        ("6deef7357e7b4530", "sd_fw_egress"), ("6deef7357e7b4530", "sd_fw_ingress"),
        ("ee0e253c78993a24", "sd_devices"), ("8b9c33f36f812014", "sd_devices"), ("be31ae23198a0378", "sd_devices"),
        ("6deef7357e7b4530", "sd_fw_egress"), ("6deef7357e7b4530", "sd_fw_ingress"), ("0ecd07b7b633809f", "sd_devices")]


def proc_kallsyms(p) -> bytes:
    """Generated per read from the gzip (no per-session copy); ~113k lines."""
    root = _viewer_uid(p) == 0
    shift = _kaslr(p) if root else 0
    bases = module_bases(p) if root else {}
    loaded = set()
    try:
        from cowrie.commands import binstubs as BS
        loaded = {m[0] for m in BS.MODULES}
    except Exception:
        pass
    out = []
    ap = out.append
    addr = 0
    mod = None
    with gzip.open(_KSYMS, "rt", encoding="latin-1") as fh:
        for ln in fh:
            if ln[0] == "@":
                mod = ln[1:].split(" ", 1)[0]
                continue
            off, _s, rest = ln.partition(" ")
            if mod is None:
                addr += int(off, 16)
                if root:
                    a = addr + shift if addr >= 0xffffffff80000000 else addr
                    ap(f"{a:016x} {rest[0]} {rest[1:]}")
                else:
                    ap(f"0000000000000000 {rest[0]} {rest[1:]}")
            elif mod in loaded:
                if rest.startswith(("r____versions", "d__UNIQUE_ID_", "r__UNIQUE_ID_")) and "_ddebug" not in rest[:22]:
                    continue                  # .modinfo / __versions / .discard: no SHF_ALLOC once loaded
                a = bases.get(mod, 0) + int(off, 16) if root else 0
                ap(f"{a:016x} {rest[0]} {rest[1:-1]}\t[{mod}]\n")
    if bases:
        top = max(bases.values()) + 0x40000
    else:
        top = 0
    for k, (tag, nm) in enumerate(_BPF):
        a = (top + k * 0x2000 + (_h(f"bpf{k}") % 0x700) * 4) if root else 0
        ap(f"{a:016x} t bpf_prog_{tag}_{nm}\t[bpf]\n")
    return "".join(out).encode("latin-1")


# ============================================================================== 3. threads: ps -L/-T/-m/H + task/<tid>
_THREAD_NAMES = {"systemd-timesyn": ["sd-resolve"], "unattended-upgr": ["gmain"], "polkitd": ["gmain", "gdbus"],
                 "rsyslogd": ["in:imuxsock", "in:imklog", "rs:main Q:Reg"]}


def _thread_list(p, pid: int, comm: str, n: int) -> list:
    """[(tid, name, share of the process CPU time)] — the same split for ps and /proc/<pid>/task/<tid>/stat."""
    if n <= 1:
        return [(pid, comm, 1.0)]
    try:
        tids = [pid] + [int(x) for x in _pd()._extra_tids(p, pid)]
    except Exception:
        tids = [pid]
    k = pid + 1
    while len(tids) < n:
        if k not in tids:
            tids.append(k)
        k += 1
    tids = tids[:n]
    names = _THREAD_NAMES.get(comm, [])
    r = random.Random(f"r22thr:{pid}")
    go = comm.startswith("prometheus")
    w = [r.uniform(0.25, 0.4) if go else r.uniform(0.6, 0.85)]
    rest = [r.uniform(0.2, 1.0) for _ in tids[1:]]
    tot = sum(rest) or 1.0
    w += [x / tot * (1 - w[0]) for x in rest]
    return [(t, comm if i == 0 else (names[i - 1] if i - 1 < len(names) else comm), w[i]) for i, t in enumerate(tids)]


def _expand_threads(cmd, procs: list, mode: str) -> list:
    p = cmd.protocol
    out = []
    for d in procs:
        n = int(d.get("nlwp") or 1)
        try:
            n = max(n, int(_pd().nlwp(p, int(d["pid"]))))
        except Exception:
            pass
        thr = _thread_list(p, int(d["pid"]), str(d.get("comm") or ""), n)
        if "m" in mode:
            out.append(dict(d, _m="P"))
        tot = int(d.get("time") or 0)
        times = [int(tot * sh) for _t, _n, sh in thr]
        times[0] = max(0, tot - sum(times[1:]))
        for (tid, name, share), t in zip(thr, times):
            row = dict(d, lwp=tid, comm=name[:15], time=t, cpu=round(float(d.get("cpu") or 0) * share, 1))
            if "m" in mode:
                row["_m"] = "T"
            out.append(row)
    return out


_DASH_P = {"lwp", "spid", "tid", "stat", "s", "psr", "pri", "opri", "_pri19", "priority", "ni", "wchan"}
_DASH_T = {"pid", "ppid", "pgid", "sid", "tpgid", "tty", "nlwp", "thcount", "rss", "vsz", "sz", "%mem", "comm", "ucmd",
           "cmd", "args", "ni", "addr", "_addr1"}


def _dashwrap(key, fn):
    def g(p, c):
        m = p.get("_m")
        if m == "P" and key in _DASH_P or m == "T" and key in _DASH_T:
            return "-"
        return fn(p, c)
    g._r22 = True
    return g


def _ps_row(vals, specs):
    """procps show_one_proc(): a column that overflows its width is paid back by the padding of the next ones."""
    out = []
    pos = ideal = 0
    last = len(specs) - 1
    for n, (v, s) in enumerate(zip(vals, specs)):
        w, al = s[1], s[2]
        if n:
            out.append(" ")
            pos += 1
            ideal += 1
        ideal += w
        if al == "R":
            pad = max(0, ideal - pos - len(v))
            out.append(" " * pad + v)
            pos += pad + len(v)
        elif n == last:
            out.append(v)
        else:
            x = v + " " * max(0, ideal - pos - len(v))
            out.append(x)
            pos += len(x)
    return "".join(out)


_LONG_ARG = ("sort", "pid", "ppid", "user", "format", "cols", "columns", "width", "tty", "group", "Group", "sid",
             "rows", "lines", "quick-pid", "User")


def _ps_scan(args: list) -> dict:
    from cowrie.commands import fmtcmds as FM
    f = {k: False for k in ("dL", "dT", "dm", "df", "dF", "dl", "dj", "dy", "dc", "dH", "forest", "bH", "bm", "ba",
                            "bx", "user_o")}
    f["bfmt"] = None
    f["bsd_tokens"] = []
    i = 0
    while i < len(args):
        t = args[i]
        i += 1
        if t.startswith("--"):
            k, eq, _v = t[2:].partition("=")
            if k == "forest":
                f["forest"] = True
            elif k in _LONG_ARG:
                if k == "format":
                    f["user_o"] = True
                if not eq:
                    i += 1
            continue
        dash = t.startswith("-") and len(t) > 1
        body = t[1:] if dash else t
        if dash:
            m = re.match(r"^([a-zA-Z]*?)u([a-zA-Z]+)$", body)
            if m and set(m.group(1)) <= set("aexfjlwNZHF") and FM._name_uid(m.group(2)) is None and not body.startswith("u"):
                dash = False
        if not dash:
            if body.isdigit():
                continue
            f["bsd_tokens"].append(i - 1)
            j = 0
            while j < len(body):
                c = body[j]
                j += 1
                if c in "tpoO":
                    if c in "oO":
                        f["user_o"] = True
                    if j >= len(body):
                        i += 1
                    break
                if c == "H":
                    f["bH"] = True
                elif c == "m":
                    f["bm"] = True
                elif c == "f":
                    f["forest"] = True
                elif c == "a":
                    f["ba"] = True
                elif c == "x":
                    f["bx"] = True
                elif c == "u":
                    f["bfmt"] = "u"
                elif c in "lj":
                    f["bfmt"] = f["bfmt"] or c
                elif c in "vs":
                    f["bfmt"] = f["bfmt"] or "v"
            continue
        j = 0
        while j < len(body):
            c = body[j]
            j += 1
            if c in "uUpoOCtgGsqr":
                if c in "oO":
                    f["user_o"] = True
                if j >= len(body):
                    i += 1
                break
            key = {"L": "dL", "T": "dT", "m": "dm", "f": "df", "F": "dF", "l": "dl", "j": "dj", "y": "dy", "c": "dc",
                   "H": "dH"}.get(c)
            if key:
                f[key] = True
    return f


def _ins_after(cols, anchors, new):
    for a in anchors:
        if a in cols:
            k = cols.index(a) + 1
            return cols[:k] + [new] + cols[k:]
    return cols + [new]


def _ps_cols(f) -> list:
    dashfmt = f["df"] or f["dF"] or f["dl"] or f["dj"] or f["dc"]
    if dashfmt or not f["bfmt"]:
        if f["dl"]:
            if f["df"] or f["dF"]:
                cols = ["f", "s", "uidname", "pid", "ppid", "c", "opri", "ni", "_addr1", "sz", "wchan"] + \
                       (["rss", "psr"] if f["dF"] else []) + ["stime", "tty", "time", "cmd"]
            else:
                cols = ["f", "s", "uid", "pid", "ppid", "c", "opri", "ni", "_addr1", "sz", "wchan", "tty", "time", "ucmd"]
            if f["dj"]:
                cols = _ins_after(cols, ["ppid"], "pgid")
                cols = _ins_after(cols, ["pgid"], "sid")
            if f["dy"]:
                cols = [c for c in cols if c not in ("f", "_addr1", "rss")]
                cols = cols[:cols.index("sz")] + ["rss"] + cols[cols.index("sz"):]
        elif f["dF"]:
            cols = ["uidname", "pid", "ppid", "c", "sz", "rss", "psr", "stime", "tty", "time", "cmd"]
            if f["dj"]:
                cols = cols[:3] + ["pgid", "sid"] + cols[3:]
        elif f["df"]:
            cols = ["uidname", "pid", "ppid", "c", "stime", "tty", "time", "cmd"]
            if f["dj"]:
                cols = cols[:3] + ["pgid", "sid"] + cols[3:]
        elif f["dj"]:
            cols = ["pid", "pgid", "sid", "tty", "time", "ucmd"]
        elif f["ba"] or f["bx"]:
            cols = ["pid", "tty", "stat", "bsdtime", "args"]
        else:
            cols = ["pid", "tty", "time", "ucmd"]
        if f["dc"] and not (f["dl"] or f["df"] or f["dF"] or f["dj"]):
            cols = cols[:1] + ["cls", "_pri19"] + cols[1:]
        if f["dT"]:
            cols = _ins_after(cols, ["pid"], "spid")
        elif f["dL"]:
            cols = _ins_after(cols, ["sid", "ppid", "pid"], "lwp")
            if f["df"] or f["dF"]:
                cols = _ins_after(cols, ["c"], "nlwp")
        return cols
    b = f["bfmt"]
    cols = {"u": ["user", "pid", "%cpu", "%mem", "vsz", "rss", "tty", "stat", "start", "bsdtime", "args"],
            "l": ["f", "uid", "pid", "ppid", "pri", "ni", "vsz", "rss", "wchan", "stat", "tty", "bsdtime", "args"],
            "j": ["ppid", "pid", "pgid", "sid", "tty", "tpgid", "stat", "uid", "bsdtime", "args"],
            "v": ["pid", "tty", "stat", "bsdtime", "args"]}[b]
    if f["dT"]:
        cols = _ins_after(cols, ["pid"], "spid")
    elif f["dL"]:
        cols = _ins_after(cols, ["pid"], "lwp")
        if b == "u":
            cols = _ins_after(cols, ["%cpu"], "nlwp")
    return cols


_BP: dict = {"fn": None}


def _wrap_build_procs():
    """Thread rows are added by whichever r22 wrapper is outermost (later rounds may wrap _build_procs again at
    reactor start: r21 sets NLWP there)."""
    from cowrie.commands import fmtcmds as FM
    if getattr(FM._build_procs, "_r22", False):
        return
    o_bp = FM._build_procs

    def _build_procs(cmd, self_args):
        a = getattr(cmd, "_r22_args", None)
        if a is not None:
            self_args = "ps " + " ".join(a) if a else "ps"
        procs, me = o_bp(cmd, self_args)
        mode = getattr(cmd, "_r22_thr", None)
        if mode and _BP["fn"] is _build_procs:
            try:
                procs = _expand_threads(cmd, procs, mode)
            except Exception as e:
                _log(f"threads {e!r}")
        return procs, me
    _build_procs.__dict__.update(o_bp.__dict__)
    _build_procs._r22 = True
    _BP["fn"] = _build_procs
    FM._build_procs = _build_procs


def _install_ps():
    from cowrie.commands import fmtcmds as FM
    C = FM.Command_ps
    if getattr(C.call, "_r22", False):
        _wrap_build_procs()
        return
    cols = FM._PS_COLS
    cols["lwp"] = ("LWP", 7, "R", lambda p, c: str(p.get("lwp", p["pid"])))
    cols["spid"] = ("SPID", 7, "R", lambda p, c: str(p.get("lwp", p["pid"])))
    cols["tid"] = ("TID", 7, "R", lambda p, c: str(p.get("lwp", p["pid"])))
    cols["thcount"] = ("THCNT", 5, "R", lambda p, c: str(p.get("nlwp", 1) or 1))
    cols["psr"] = ("PSR", 3, "R", lambda p, c: str(int(p.get("lwp", p["pid"])) % 2))
    cols["sz"] = ("SZ", 5, "R", cols["sz"][3])
    cols["_addr1"] = ("ADDR", 1, "L", lambda p, c: "-")
    cols["opri"] = ("PRI", 3, "R", lambda p, c: str(80 + int(p["ni"])))
    cols["pri"] = ("PRI", 3, "R", lambda p, c: str(80 + int(p["ni"])))
    cols["_pri19"] = ("PRI", 3, "R", lambda p, c: str(139 if _rt(p) else 19 - int(p["ni"])))
    cols["priority"] = ("PRI", 3, "R", lambda p, c: str(-100 if _rt(p) else 20 + int(p["ni"])))
    cols["cls"] = ("CLS", 3, "L", lambda p, c: "FF" if _rt(p) else "TS")
    for k in list(cols):
        h, w, a, fn = cols[k]
        if not getattr(fn, "_r22", False):
            cols[k] = (h, w, a, _dashwrap(k, fn))
    al = FM._PS_ALIAS
    for k in ("lwp", "tid", "thcount"):
        al.pop(k, None)
    al.update({"pri": "_pri19", "class": "cls", "policy": "cls", "nlwp": "nlwp", "spid": "spid"})
    al.pop("priority", None)
    C._row = staticmethod(_ps_row)

    _wrap_build_procs()

    o_call = C.call

    def call(self):
        args = list(self.args)
        try:
            f = _ps_scan(args)
        except Exception:
            return o_call(self)
        thr = f["dL"] or f["dT"] or f["dm"] or f["bm"] or f["bH"]
        if f["dL"] and f["dT"]:
            return self._bad("error: thread flags conflict; can't use both -L and -T\n\n" + FM._PS_USAGE)
        if f["bH"] and (f["dm"] or f["bm"]):
            return self._bad("error: thread flags conflict; can't use H with m or -m\n\n" + FM._PS_USAGE)
        if thr and (f["forest"] or f["dH"]):
            return self._bad("error: thread display conflicts with forest display\n\n" + FM._PS_USAGE)
        if f["dy"] and not f["dl"]:
            return self._bad("error: modifier -y without format -l makes no sense\n\n" + FM._PS_USAGE)
        take = thr or f["df"] or f["dF"] or f["dl"] or f["dj"] or f["dc"]
        if not take:
            return o_call(self)
        new = list(args)
        for k in f["bsd_tokens"]:
            if "H" in new[k]:
                body = new[k]
                cut = len(body)
                for j, ch in enumerate(body):
                    if ch in "tpoO":
                        cut = j
                        break
                body = body[:cut].replace("H", "") + body[cut:]
                new[k] = body
        new = [x for x in new if x != ""]
        if not f["user_o"]:
            new = ["-o", ",".join(_ps_cols(f))] + new
        mode = ""
        if f["dL"] or f["dT"] or f["bH"]:
            mode = "L"
        if f["dm"] or f["bm"]:
            mode += "m"
        self._r22_args = args
        self._r22_thr = mode or None
        self.args = new
        try:
            return o_call(self)
        finally:
            self.args = args
    call.__dict__.update(o_call.__dict__)
    call._r22 = True
    C.call = call


def _rt(p) -> bool:
    c = str(p.get("comm") or "")
    return c.startswith(("migration/", "idle_inject/", "watchdog/"))


def _task_file(self, o, path, pieces):
    """/proc/<pid>/task/<tid>/{status,stat,comm} of a non-leader thread = that thread, not the group leader."""
    pid, tid, name = int(pieces[1]), int(pieces[3]), pieces[4]
    p = self.proto()
    if p is None:
        return None
    PD = _pd()
    n = PD.nlwp(p, pid)
    if n <= 1:
        return None
    base = o(self, f"/proc/{pid}/comm")
    comm = base.decode("utf-8", "replace").strip() if base else ""
    if not comm:
        st = o(self, f"/proc/{pid}/stat") or b""
        m = re.match(rb"^\d+ \((.*)\) ", st)
        comm = m.group(1).decode("utf-8", "replace") if m else ""
    thr = {t: (nm, sh) for t, nm, sh in _thread_list(p, pid, comm, n)}
    if tid not in thr:
        return None
    tname, share = thr[tid]
    if name == "comm":
        return (tname + "\n").encode()
    data = o(self, f"/proc/{pid}/{name}")
    if not data:
        return data
    txt = data.decode("utf-8", "replace")
    if name == "status":
        txt = re.sub(r"^Name:\t.*$", lambda m: f"Name:\t{tname}", txt, count=1, flags=re.M)
        txt = re.sub(r"^Pid:\t\d+$", f"Pid:\t{tid}", txt, count=1, flags=re.M)
        return txt.encode()
    m = re.match(r"^(\d+) \((.*)\) (.*)$", txt, flags=re.S)
    if not m:
        return data
    f = m.group(3).rstrip("\n").split(" ")
    try:
        for k in (11, 12):
            f[k] = str(int(int(f[k]) * share))
        f[0] = "S"
    except Exception:
        pass
    return f"{tid} ({tname}) {' '.join(f)}\n".encode()


# ============================================================================== 5. last: time formats, -p, relative times
_D = (r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [ \d]\d "
      r"\d\d:\d\d:\d\d \d{4}")
_RE_LINE = re.compile(rf"^(.*?)({_D})(.*)$")
_RE_NORM = re.compile(rf"^ - ({_D}) +(\(\S+\))$")
_RE_DOWN = re.compile(r"^ - (down|crash) +(\(\S+\))$")
_TAILS = {"   still logged in": "now", "   still running": "running", "   gone - no logout": "gone"}
_UNITS = {"us": 1e-6, "usec": 1e-6, "ms": 1e-3, "msec": 1e-3, "s": 1, "sec": 1, "second": 1, "seconds": 1,
          "m": 60, "min": 60, "minute": 60, "minutes": 60, "h": 3600, "hr": 3600, "hour": 3600, "hours": 3600,
          "d": 86400, "day": 86400, "days": 86400, "w": 604800, "week": 604800, "weeks": 604800,
          "M": 2629800, "month": 2629800, "months": 2629800, "y": 31557600, "year": 31557600, "years": 31557600}
_FMTS = {"notime": (0, 0, 0), "short": (1, 16, 7), "full": (2, 24, 26), "iso": (3, 25, 27)}


def _rel_time(v: str):
    """util-linux parse_timestamp() relative forms -> epoch, or None if it is not one of them."""
    s = v.strip()
    now = time.time()
    if s == "tomorrow":
        t = time.localtime(now + 86400)
        return time.mktime((t.tm_year, t.tm_mon, t.tm_mday, 0, 0, 0, 0, 0, -1))
    if re.fullmatch(r"@\d+", s):
        return float(s[1:])
    sign = None
    m = re.fullmatch(r"([+-])\s*(.+)", s)
    if m:
        sign, body = m.group(1), m.group(2)
    else:
        m = re.fullmatch(r"(.+?)\s+(ago|left)", s)
        if not m:
            return None
        sign, body = ("-" if m.group(2) == "ago" else "+"), m.group(1)
    parts = re.findall(r"\s*(\d+(?:\.\d+)?)\s*([a-zA-Z]+)", body)
    if not parts or "".join(re.findall(r"\s*\d+(?:\.\d+)?\s*[a-zA-Z]+", body)) != body:
        return False
    sec = 0.0
    for num, unit in parts:
        if unit not in _UNITS:
            return False
        sec += float(num) * _UNITS[unit]
    return now - sec if sign == "-" else now + sec


def _abs_str(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def _iso(ts: float) -> str:
    z = time.strftime("%z", time.localtime(ts))
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(ts)) + z[:3] + ":" + z[3:]


def _parse_full(s: str) -> float:
    return time.mktime(time.strptime(s, "%a %b %d %H:%M:%S %Y"))


def _len_secs(s: str) -> float:
    m = re.fullmatch(r"\((?:(\d+)\+)?(\d+):(\d+)\)", s)
    if not m:
        return 0.0
    return int(m.group(1) or 0) * 86400 + int(m.group(2)) * 3600 + int(m.group(3)) * 60


def _last_render(out: str, fmt: str, hostlast: bool, nohost: bool, wide: bool, present, limit):
    idx, in_len, out_len = _FMTS[fmt]
    lines = out.split("\n")
    recs = []
    begins = None
    for ln in lines:
        mb = re.fullmatch(rf"(\S+) begins ({_D})", ln)
        if mb:
            begins = (mb.group(1), _parse_full(mb.group(2)))
            continue
        if not ln:
            continue
        m = _RE_LINE.match(ln)
        if not m:
            recs.append(("raw", ln))
            continue
        pre, login, tail = m.groups()
        lts = _parse_full(login)
        kind, lo, length = None, None, ""
        mn = _RE_NORM.match(tail)
        md = _RE_DOWN.match(tail)
        if mn:
            kind, lo, length = "normal", _parse_full(mn.group(1)), mn.group(2)
        elif md:
            kind, length = md.group(1), md.group(2)
            lo = lts + _len_secs(length)
        elif tail in _TAILS:
            kind = _TAILS[tail]
        else:
            recs.append(("raw", ln))
            continue
        recs.append(("rec", pre, lts, kind, lo, length))
    if present is not None:
        recs = [r for r in recs if r[0] == "raw" or (r[2] <= present and (r[4] is None or r[4] >= present))]
    if limit is not None:
        recs = recs[:limit]
    users = [r[1].split(" ", 1)[0] for r in recs if r[0] == "rec"]
    uw = max([8] + [len(u) for u in users]) if wide else 8

    def ds(ts, short_hm=False):
        if idx == 3:
            return _iso(ts)
        full = time.strftime("%a %b %e %H:%M:%S %Y", time.localtime(ts))
        return full[11:16] if short_hm else full

    res = []
    for r in recs:
        if r[0] == "raw":
            res.append(r[1])
            continue
        _k, pre, lts, kind, lo, length = r
        if length and "+" not in length:
            length = " " + length
        if kind == "normal":
            lout = "- " + ds(lo, idx == 1)
        elif kind in ("down", "crash"):
            lout = "- down " if kind == "down" else "- crash"
        elif kind in ("now", "running"):
            word = "logged in" if kind == "now" else "running"
            lout, length = (f"  still {word}", "") if idx > 1 else ("  still", word)
        else:
            if idx > 1:
                lout, length = "  gone - no logout", ""
            elif idx == 1:
                lout, length = "   gone", "- no logout"
            else:
                lout, length = "", "no logout"
        lin = ds(lts)[:in_len] if in_len else ""
        lin = lin.ljust(in_len)
        lout = lout[:out_len].ljust(out_len)
        if hostlast and not nohost:
            head = pre[:uw + 14]
            host = pre[uw + 14:].strip()
            res.append(f"{head}{lin} {lout} {length[:12]:<12} {host}")
        else:
            res.append(f"{pre}{lin} {lout} {length}".rstrip())
    txt = "".join(x + "\n" for x in res)
    if begins is not None and idx:
        txt += f"\n{begins[0]} begins {ds(begins[1]) if idx != 1 else ds(begins[1])}\n"
    return txt


def _install_last():
    from cowrie.commands import fmtcmds as FM
    C = FM.Command_last
    if getattr(C.call, "_r22", False):
        return
    o_call = C.call

    def call(self):
        args = list(self.args)
        fmt = "short"
        present = None
        hostlast = nohost = wide = False
        limit = None
        lim_idx = []
        new = []
        i = 0
        prog = getattr(self, "prog", "last")

        def bad(msg):
            self.errorWrite(msg)
            self.exit_code = 1

        def conv(v):
            r = _rel_time(v)
            if r is False:
                raise FM._Usage(f'{prog}: invalid time value "{v}"\n')
            return v if r is None else _abs_str(r)

        try:
            while i < len(args):
                t = args[i]
                i += 1
                if t in ("-h", "--help", "-V", "--version"):
                    return o_call(self)
                if t.startswith("--"):
                    k, eq, v = t[2:].partition("=")
                    if k in ("time-format", "present", "since", "until", "limit", "file"):
                        if not eq:
                            if i >= len(args):
                                return bad(f"{prog}: option '--{k}' requires an argument\n"
                                           f"Try '{prog} --help' for more information.\n")
                            v = args[i]
                            i += 1
                        if k == "time-format":
                            if v not in _FMTS:
                                return bad(f"{prog}: unknown time format: {v}\n")
                            fmt = v
                        elif k == "present":
                            r = _rel_time(v)
                            if r is False:
                                raise FM._Usage(f'{prog}: invalid time value "{v}"\n')
                            present = r if r is not None else self._parse_time(v)
                        elif k in ("since", "until"):
                            new.append(f"--{k}={conv(v)}")
                        elif k == "limit":
                            lim_idx.append(len(new))
                            new.append(f"--limit={v}")
                            limit = v
                        else:
                            new.append(f"--file={v}")
                        continue
                    if k == "fulltimes":
                        fmt = "full"
                    elif k == "hostlast":
                        hostlast = True
                        continue
                    elif k == "nohostname":
                        nohost = True
                    elif k == "fullnames":
                        wide = True
                    new.append(t)
                    continue
                if t.startswith("-") and len(t) > 1 and not t[1:].isdigit():
                    keep = "-"
                    j = 1
                    while j < len(t):
                        c = t[j]
                        j += 1
                        if c in "nfspt":
                            v = t[j:]
                            if not v:
                                if i >= len(args):
                                    keep += c
                                    break
                                v = args[i]
                                i += 1
                            j = len(t)
                            if c == "p":
                                r = _rel_time(v)
                                if r is False:
                                    raise FM._Usage(f'{prog}: invalid time value "{v}"\n')
                                present = r if r is not None else self._parse_time(v)
                            elif c in "st":
                                if len(keep) > 1:
                                    new.append(keep)
                                keep = "-"
                                new += [f"-{c}", conv(v)]
                            else:
                                if len(keep) > 1:
                                    new.append(keep)
                                keep = "-"
                                if c == "n":
                                    lim_idx.append(len(new))
                                    limit = v
                                new += [f"-{c}", v]
                            break
                        if c == "F":
                            fmt = "full"
                        elif c == "a":
                            hostlast = True
                            continue
                        elif c == "R":
                            nohost = True
                        elif c == "w":
                            wide = True
                        keep += c
                    if len(keep) > 1:
                        new.append(keep)
                    continue
                if t.startswith("-") and t[1:].isdigit():
                    lim_idx.append(len(new))
                    limit = t[1:]
                new.append(t)
        except FM._Usage as e:
            return bad(str(e))
        lim = None
        if present is not None and lim_idx:
            try:
                lim = int(limit)
            except Exception:
                lim = None
            drop = set()
            for k in lim_idx:
                drop.add(k)
                if new[k] in ("-n",):
                    drop.add(k + 1)
            new = [x for n, x in enumerate(new) if n not in drop]
        inner = new + ["-F"]
        buf = []
        me = self
        cls = type(self)
        had = "write" in cls.__dict__
        o_w = cls.__dict__.get("write")
        base_w = getattr(cls, "write")

        def cap(this, s, *a, **k):        # class level: r16's wrapper deletes the instance attribute it set
            if this is me:
                buf.append(s)
                return None
            return base_w(this, s, *a, **k)
        cls.write = cap
        self.args = inner
        try:
            o_call(self)
        finally:
            self.args = args
            if had:
                cls.write = o_w
            else:
                try:
                    del cls.write
                except Exception:
                    pass
        out = "".join(buf)
        try:
            out = _last_render(out, fmt, hostlast, nohost, wide, present, lim)
        except Exception as e:
            _log(f"last {e!r}")
        if out:
            self.write(out)
    call.__dict__.update(o_call.__dict__)   # keep r16's "installed" marker: it re-checks at reactor start
    call._r22 = True
    C.call = call


# ============================================================================== 5b. admin logins off the whole second
def _install_sessions():
    SX = _sx()
    H = SX.History
    if getattr(H._gen_admin, "_r22", False):
        return
    o = H._gen_admin

    def _gen_admin(self):
        o(self)
        try:
            for s in self.sessions:
                if s.get("kind") != "admin":
                    continue
                st = s.get("st")
                if isinstance(st, (int, float)) and float(st) == int(st):
                    s["st"] = int(st) + (20000 + _h(f"{self.host}:r22st:{int(st)}") % 960000) / 1e6
                en = s.get("en")
                if en is not None and not s.get("down") and isinstance(en, (int, float)) and float(en) == int(en):
                    s["en"] = int(en) + (20000 + _h(f"{self.host}:r22en:{int(en)}") % 960000) / 1e6
        except Exception as e:
            _log(f"sessions {e!r}")
    _gen_admin.__dict__.update(o.__dict__)
    _gen_admin._r22 = True
    H._gen_admin = _gen_admin
    try:
        SX._H_CACHE.clear()
    except Exception:
        pass


# ============================================================================== install
def _install_mem():
    R = _r12()
    R.meminfo = meminfo
    R.meminfo_text = meminfo_text
    R.proc_buddyinfo = proc_buddyinfo
    try:
        R._vmstat_row = _vmstat_row
        _sx().Command_vmstat.row = _vmstat_row
    except Exception as e:
        _log(f"vmstat {e!r}")
    from cowrie.commands import binstubs as BS
    if not isinstance(BS.GETCONF, _LiveConf):
        BS.GETCONF = _LiveConf(BS.GETCONF)
    BS.Command_slabtop.run = _slabtop_run
    try:
        from cowrie.commands import r15_sysstate as R15
        R15._modules_text = _modules_text
    except Exception as e:
        _log(f"modules {e!r}")


def _install_proc():
    PD = _pd()
    if getattr(PD.ProcDyn.contents, "_r22", False):
        return
    o = PD.ProcDyn.contents

    def contents(self, path):
        try:
            pieces = [x for x in path.split("/") if x]
            if len(pieces) >= 2 and pieces[0] == "proc":
                if len(pieces) == 2 and pieces[1] in ("zoneinfo", "slabinfo", "kallsyms"):
                    p = self.proto()
                    if p is not None:
                        if pieces[1] == "zoneinfo":
                            return proc_zoneinfo(p)
                        if pieces[1] == "kallsyms":
                            return proc_kallsyms(p)
                        if _viewer_uid(p) == 0:
                            return proc_slabinfo()
                elif (len(pieces) == 5 and pieces[2] == "task" and pieces[1].isdigit() and pieces[3].isdigit()
                      and pieces[3] != pieces[1] and pieces[4] in ("status", "stat", "comm")):
                    r = _task_file(self, o, path, pieces)
                    if r is not None:
                        return r
        except Exception as e:
            _log(f"contents {path} {e!r}")
        return o(self, path)
    contents.__dict__.update(o.__dict__)
    contents._r22 = True
    PD.ProcDyn.contents = contents


# ============================================================================== 6. remount (noexec kept)
# The noexec hardening stays (fstab says why); what was missing is the root's way out of it:
# `mount -o remount,exec /tmp` used to say "can't find in /etc/fstab" for a line that IS in fstab. Now a remount of
# a mounted target succeeds silently, and for this session the exec/noexec flag follows it everywhere: execve
# (r13 noexec_file), mount, findmnt, /proc/*/mounts and mountinfo.

def _exec_set(fs) -> set:
    fs = getattr(fs, "_fs", fs)
    st = getattr(fs, "_r22_exec", None)
    if st is None:
        st = set()
        try:
            fs._r22_exec = st
        except Exception:
            pass
    return st


def _strip_noexec(opts: str) -> str:
    return ",".join(o for o in opts.split(",") if o != "noexec")


def _mount_targets() -> list:
    try:
        from cowrie.commands import sysextra as S
        return [t for t, *_ in S.MOUNTS if "{" not in t]
    except Exception:
        return ["/", "/home", "/tmp", "/var/tmp", "/dev/shm"]


def _filter_lines(text: str, ex: set) -> str:
    if not ex:
        return text
    out = []
    for line in text.split("\n"):
        toks = line.split()
        hit = any(t in ex or t.lstrip("├└│─ `|-") in ex for t in toks[:6])
        if hit and "noexec" in line:
            line = line.replace(",noexec,", ",").replace("noexec,", "").replace(",noexec", "")
        out.append(line)
    return "\n".join(out)


def _install_remount():
    from cowrie.commands import dfmount as DM
    from cowrie.commands import r13_noexec as NX
    M = DM.Command_mount
    if getattr(M.call, "_r22", False):
        return
    o_call = M.call

    def call(self):
        a = list(self.args)
        opts, pos, i = [], [], 0
        while i < len(a):
            x = a[i]
            if x in ("-o", "--options") and i + 1 < len(a):
                opts += a[i + 1].split(","); i += 2; continue
            if x.startswith("--options="):
                opts += x.split("=", 1)[1].split(",")
            elif x.startswith("-o") and len(x) > 2:
                opts += x[2:].split(",")
            elif not x.startswith("-"):
                pos.append(x)
            i += 1
        u = getattr(self, "user", None)
        uid = int(u.get("uid", 0) or 0) if isinstance(u, dict) else _viewer_uid(self.protocol)
        if opts and uid != 0:      # util-linux 2.38 refuses -o for users before it looks at fstab
            self.errorWrite(f'mount: only root can use "--options" option (effective UID is {uid})\n')
            self.exit_code = 1  # noqa
            return
        if "remount" in opts and pos and uid == 0:
            tgt = pos[-1].rstrip("/") or "/"
            if tgt not in _mount_targets():
                self.errorWrite(f"mount: {pos[-1]}: mount point not mounted or bad option.\n"
                                "       dmesg(1) may have more information after failed mount system call.\n")
                self.exit_code = 32  # noqa
                return
            ex = _exec_set(self.protocol.fs)
            for o in opts:
                if o == "exec":
                    ex.add(tgt)
                elif o == "noexec":
                    ex.discard(tgt)
            return
        ex = _exec_set(self.protocol.fs)
        if not ex:
            return o_call(self)
        buf = []
        self.write = buf.append
        try:
            o_call(self)
        finally:
            del self.write
        self.write(_filter_lines("".join(buf), ex))
    call._r22 = True
    M.call = call

    o_nx = NX.noexec_file
    if not getattr(o_nx, "_r22", False):
        def noexec_file(fs, path):
            if not o_nx(fs, path):
                return False
            ex = _exec_set(fs)
            if not ex:
                return True
            try:
                rp = NX.realpath(fs, path)
            except Exception:
                rp = path
            m = max((t for t in NX.NOEXEC if rp == t or rp.startswith(t + "/")), key=len, default=None)
            return m not in ex
        noexec_file._r22 = True
        NX.noexec_file = noexec_file

    from cowrie.commands import sysextra as S
    B = None
    for c in type.mro(S.Command_findmnt):
        if "mounts" in c.__dict__:
            B = c
            break
    if B is not None and not getattr(B.mounts, "_r22", False):
        o_m = B.mounts

        def mounts(self):
            out = o_m(self)
            try:
                ex = _exec_set(self.protocol.fs)
                if ex:
                    out = [(t, s, f, _strip_noexec(o) if t in ex else o) for t, s, f, o in out]
            except Exception:
                pass
            return out
        mounts._r22 = True
        B.mounts = mounts

    PD = _pd()
    if not getattr(PD.ProcDyn._mounts, "_r22", False):
        o_pm = PD.ProcDyn._mounts

        def _mounts(self, user):
            r = o_pm(self, user)
            try:
                ex = _exec_set(self.fs)
                if ex:
                    txt = r.decode() if isinstance(r, bytes) else r
                    lines = []
                    for line in txt.split("\n"):
                        f = line.split(" ")
                        if len(f) > 3 and f[1] in ex:
                            f[3] = _strip_noexec(f[3])
                            line = " ".join(f)
                        lines.append(line)
                    txt = "\n".join(lines)
                    r = txt.encode() if isinstance(r, bytes) else txt
            except Exception as e:
                _log(f"mounts {e!r}")
            return r
        _mounts._r22 = True
        PD.ProcDyn._mounts = _mounts


def _install():
    for f in (_install_mem, _install_proc, _install_ps, _install_last, _install_sessions, _install_remount):
        try:
            f()
        except Exception as e:
            _log(f"{f.__name__} {e!r}")


def _running():
    _install()
    try:
        _sx()._H_CACHE.clear()
    except Exception:
        pass


_install()
try:
    from twisted.internet import reactor
    reactor.callWhenRunning(_running)
except Exception:
    pass
