"""lab realism patch: round 12 -- /proc, /sys and the hardware story (sweep-10 #48-64, #79-81, #84).

The box is what its IMDS says it is: an OCI VM.Standard.E2.1.Micro = 1 OCPU = 2 vCPUs as an SMT pair of an AMD EPYC
7551 (family 23 model 1 stepping 2, 1996.250 MHz, 40/48-bit addresses) with 1 GiB of RAM, on the same QEMU q35 /
SeaBIOS / KVM platform as before (DMI chassis asset tag = OracleCloud.com, as OCI sets it). One memory model
(meminfo()) drives /proc/meminfo, /proc/vmstat, /proc/buddyinfo, free, top, htop, vmstat, ps %MEM, getconf, sysctl,
ulimit/limits and the tmpfs sizes; dmesg/journalctl -k get the matching e820 / Memory: / tsc / BogoMIPS / smpboot lines.

Also: /proc/partitions, net/route, net/arp, net/unix (+ the connected sockets ss -s counts), interrupts (the same IRQ
model as /proc/stat's intr line), softirqs, sys/kernel/ns_last_pid, /proc/1/environ, Groups:/SigQ:/NSpgid: in status,
pgrp/tpgid in stat (foreground job = its own process group), the login shell's environ in sshd order, the missing
/proc/<pid> entries (attr/, fdinfo/, map_files/, auxv, ...), `cat` no longer shows its internal `--` in cmdline,
/sys cgroup.controllers, THP, cpu topology/cache/vulnerabilities, /sys/power, lscpu (flat when piped, tree on a tty).

Loaded as a command module after the other realism modules and patches them at import (no command of its own).
"""
from __future__ import annotations

import math
import random
import re
import time

commands: dict = {}

# ------------------------------------------------------------------------------------------------ hardware constants
NCPU = 2
MHZ = "1996.250"
BOGO = "3992.50"
MODEL = "AMD EPYC 7551 32-Core Processor"
FLAGS = ("fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall "
         "nx mmxext fxsr_opt pdpe1gb rdtscp lm rep_good nopl xtopology cpuid extd_apicid tsc_known_freq pni pclmulqdq "
         "ssse3 fma cx16 sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor "
         "lahf_lm cmp_legacy svm cr8_legacy abm sse4a misalignsse 3dnowprefetch osvw topoext perfctr_core ssbd ibpb "
         "vmmcall fsgsbase tsc_adjust bmi1 avx2 smep bmi2 rdseed adx smap clflushopt sha_ni xsaveopt xsavec xgetbv1 "
         "clzero xsaveerptr virt_ssbd arat npt nrip_save vgif overflow_recov succor arch_capabilities")
BUGS = "sysret_ss_attrs null_seg spectre_v1 spectre_v2 spec_store_bypass retbleed smt_rsb srso div0 ibpb_no_ret"
VULNS = [  # /sys/devices/system/cpu/vulnerabilities/<file> (the 17 files the box has) = lscpu "Vulnerability ..."
    ("gather_data_sampling", "Not affected"), ("indirect_target_selection", "Not affected"),
    ("itlb_multihit", "Not affected"), ("l1tf", "Not affected"), ("mds", "Not affected"), ("meltdown", "Not affected"),
    ("mmio_stale_data", "Not affected"), ("reg_file_data_sampling", "Not affected"),
    ("retbleed", "Mitigation; untrained return thunk; SMT vulnerable"),
    ("spec_rstack_overflow", "Vulnerable: Safe RET, no microcode"),
    ("spec_store_bypass", "Mitigation; Speculative Store Bypass disabled via prctl"),
    ("spectre_v1", "Mitigation; usercopy/swapgs barriers and __user pointer sanitization"),
    ("spectre_v2", "Mitigation; Retpolines; IBPB conditional; STIBP disabled; RSB filling; PBRSB-eIBRS Not affected; "
                   "BHI Not affected"),
    ("srbds", "Not affected"), ("tsa", "Not affected"), ("tsx_async_abort", "Not affected"), ("vmscape", "Not affected")]
# cpu0/cache/indexN: level, type, size, ways, sets (= lscpu caches, getconf LEVEL*)
CACHES = [(1, "Data", "64K", 2, 512), (1, "Instruction", "64K", 2, 512), (2, "Unified", "512K", 16, 512),
          (3, "Unified", "16384K", 16, 16384)]

# ------------------------------------------------------------------------------------------------ memory (1 GiB)
MEMTOTAL = 1023484  # kB: 983592K available + the init/initrd memory freed later (dmesg)
# tmpfs: devtmpfs sized before initrd/init memory was freed, /run + /run/user 10 %, /dev/shm 50 % (pages)
UDEV_K, UDEV_INO = 479924, 119981
RUN_K, RUN_INO = 102348, 25587
RUNUSER_K, RUNUSER_INO = 102344, 25586
SHM_K, SHM_INO = 511740, 127935
THREADS_MAX = MEMTOTAL // 128  # fork_init(): totalram * PAGE_SIZE / (8 * THREAD_SIZE)
NPROC = THREADS_MAX // 2


def meminfo(now=None) -> dict:
    """kB values of /proc/meminfo; page cache / anon breathe a little minute by minute."""
    now = time.time() if now is None else now
    t = int(now // 60)
    r = random.Random(f"r12mem:{t}")
    d = int(2600 * math.sin(t / 37.0)) + r.randint(-400, 400)
    a = int(900 * math.sin(t / 11.0)) + r.randint(-150, 150)
    m = {"MemFree": 148920 - d - a, "Buffers": 38140 + int(d * 0.05), "Cached": 418236 + int(d * 0.95),
         "AnonPages": 141064 + a, "Shmem": 1032, "SReclaimable": 49872 + r.randint(-60, 60), "SUnreclaim": 37904,
         "Mapped": 71388 + a // 7, "KernelStack": 2112, "PageTables": 2836 + a // 50, "Dirty": r.choice([0, 4, 12, 28, 36, 52])}
    pc = m["Buffers"] + m["Cached"] - m["Shmem"]
    m["MemTotal"] = MEMTOTAL
    m["MemAvailable"] = m["MemFree"] + pc + m["SReclaimable"] - 25008
    m["Active(anon)"] = 2392
    m["Inactive(anon)"] = m["AnonPages"] + m["Shmem"] - m["Active(anon)"]
    m["Active(file)"] = int(pc * 0.37)
    m["Inactive(file)"] = pc - m["Active(file)"]
    m["Active"] = m["Active(anon)"] + m["Active(file)"]
    m["Inactive"] = m["Inactive(anon)"] + m["Inactive(file)"]
    m["Slab"] = m["SReclaimable"] + m["SUnreclaim"]
    m["Committed_AS"] = 598712 + a * 2
    return m


def meminfo_text(now=None) -> bytes:
    m = meminfo(now)
    rows = [("MemTotal", m["MemTotal"]), ("MemFree", m["MemFree"]), ("MemAvailable", m["MemAvailable"]),
            ("Buffers", m["Buffers"]), ("Cached", m["Cached"]), ("SwapCached", 0), ("Active", m["Active"]),
            ("Inactive", m["Inactive"]), ("Active(anon)", m["Active(anon)"]), ("Inactive(anon)", m["Inactive(anon)"]),
            ("Active(file)", m["Active(file)"]), ("Inactive(file)", m["Inactive(file)"]), ("Unevictable", 0),
            ("Mlocked", 0), ("SwapTotal", 0), ("SwapFree", 0), ("Zswap", 0), ("Zswapped", 0), ("Dirty", m["Dirty"]),
            ("Writeback", 0), ("AnonPages", m["AnonPages"]), ("Mapped", m["Mapped"]), ("Shmem", m["Shmem"]),
            ("KReclaimable", m["SReclaimable"]), ("Slab", m["Slab"]), ("SReclaimable", m["SReclaimable"]),
            ("SUnreclaim", m["SUnreclaim"]), ("KernelStack", m["KernelStack"]), ("PageTables", m["PageTables"]),
            ("SecPageTables", 0), ("NFS_Unstable", 0), ("Bounce", 0), ("WritebackTmp", 0),
            ("CommitLimit", MEMTOTAL // 2), ("Committed_AS", m["Committed_AS"]), ("VmallocTotal", 34359738367),
            ("VmallocUsed", 13976), ("VmallocChunk", 0), ("Percpu", 1104), ("HardwareCorrupted", 0),
            ("AnonHugePages", 0), ("ShmemHugePages", 0), ("ShmemPmdMapped", 0), ("FileHugePages", 0),
            ("FilePmdMapped", 0)]
    out = [f"{k + ':':<16}{v:>8} kB" for k, v in rows]
    out += [f"{k + ':':<16}{v:>8}" for k, v in (("HugePages_Total", 0), ("HugePages_Free", 0), ("HugePages_Rsvd", 0),
                                                ("HugePages_Surp", 0))]
    out += [f"{k + ':':<16}{v:>8} kB" for k, v in (("Hugepagesize", 2048), ("Hugetlb", 0), ("DirectMap4k", 106348),
                                                   ("DirectMap2M", 942080), ("DirectMap1G", 0))]
    return ("\n".join(out) + "\n").encode()


class _LiveMem:
    """Stand-in for the old MEM_KB tuples: (total, free, buff/cache, avail) kB, read at use time."""

    def _t(self):
        m = meminfo()
        return (MEMTOTAL, m["MemFree"], m["Buffers"] + m["Cached"] + m["SReclaimable"], m["MemAvailable"])

    def __iter__(self):
        return iter(self._t())

    def __getitem__(self, i):
        return self._t()[i]

    def __len__(self):
        return 4


# ------------------------------------------------------------------------------------------------ helpers
def _pd():
    from cowrie.shell import procdyn
    return procdyn


def _sx():
    from cowrie.commands import sysextra
    return sysextra


def _uptime(p, now=None):
    now = time.time() if now is None else now
    try:
        b = float(p.boot_time())
    except Exception:
        b = now - 100000
    return b, max(1.0, now - b)


def _host(p) -> str:
    return str(getattr(p, "hostname", "") or "bkp-node-04")


def _cnt(p, key, rate, up):
    return int(_pd()._integ(f"{_host(p)}:r12:{key}", rate, up))


# ------------------------------------------------------------------------------------------------ /proc files
def proc_cpuinfo(self, p) -> bytes:
    out = []
    for c in range(NCPU):
        out.append(f"processor\t: {c}\nvendor_id\t: AuthenticAMD\ncpu family\t: 23\nmodel\t\t: 1\n"
                   f"model name\t: {MODEL}\nstepping\t: 2\nmicrocode\t: 0x8001279\ncpu MHz\t\t: {MHZ}\n"
                   f"cache size\t: 512 KB\nphysical id\t: 0\nsiblings\t: {NCPU}\ncore id\t\t: 0\ncpu cores\t: 1\n"
                   f"apicid\t\t: {c}\ninitial apicid\t: {c}\nfpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: 13\n"
                   f"wp\t\t: yes\nflags\t\t: {FLAGS}\nbugs\t\t: {BUGS}\nbogomips\t: {BOGO}\nTLB size\t: 1024 4K pages\n"
                   f"clflush size\t: 64\ncache_alignment\t: 64\naddress sizes\t: 40 bits physical, 48 bits virtual\n"
                   f"power management:\n\n")
    return "".join(out).encode()


def proc_partitions() -> bytes:
    """6.1 skips zero-capacity devices (the unused loop0-7)."""
    rows = []
    try:
        for d in _sx().DISKS:
            rows.append((d["maj"], d["min"], d["size"] // 1024, d["name"]))
            for q in d.get("parts", []):
                rows.append((d["maj"], q["min"], q["size"] // 1024, q["name"]))
    except Exception:
        rows = [(8, 0, 52428800, "sda"), (8, 1, 52296704, "sda1"), (8, 14, 3072, "sda14"), (8, 15, 126976, "sda15"),
                (8, 16, 1953514584, "sdb"), (8, 17, 1953513560, "sdb1")]
    return ("major minor  #blocks  name\n\n" + "".join(f"{a:4d}  {b:7d} {c:10d} {n}\n" for a, b, c, n in rows)).encode()


def proc_net_route() -> bytes:
    """= ip r: default via 10.0.3.1, the /24 and the DHCP host route to the gateway, all metric 1024."""
    hdr = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT"
    rows = [("00000000", "0101000A", "0003", "00000000"), ("0001000A", "00000000", "0001", "00FFFFFF"),
            ("0101000A", "00000000", "0005", "FFFFFFFF")]
    out = [f"{hdr:<127}"]
    for dst, gw, fl, mask in rows:
        out.append(f"{'eth0' + chr(9) + dst + chr(9) + gw + chr(9) + fl + chr(9) + '0' + chr(9) + '0' + chr(9) + '1024' + chr(9) + mask + chr(9) + '0' + chr(9) + '0' + chr(9) + '0':<127}")
    return ("\n".join(out) + "\n").encode()


def proc_net_arp() -> bytes:
    return (b"IP address       HW type     Flags       HW address            Mask     Device\n"
            b"10.0.3.1         0x1         0x2         42:27:bc:ba:3b:05     *        eth0\n")


# connected unix sockets (no LISTEN/UNCONN ones: those are sysextra.UNIX_SOCKETS = ss -xl); 57 of them = the
# "57 +" in ss -s. (type 1 stream / 2 dgram, path or "", inode)
def _unix_extra():
    r = random.Random("r12unix")
    out = []
    ino = 11420
    svcs = ["systemd-udevd", "systemd-networkd", "systemd-timesyncd", "dbus-daemon", "systemd-logind", "cron", "rsync",
            "qemu-ga", "unattended-upgr", "sshd", "systemd"]
    for _s in svcs:  # stdout/stderr of every service -> journald (server end shows the socket path)
        ino += r.randint(3, 40)
        out.append((1, "/run/systemd/journal/stdout", ino))
        out.append((1, "", ino - 1))
    for _s in ("systemd", "systemd-logind", "systemd-networkd", "systemd-timesyncd", "systemd --user"):  # D-Bus clients
        ino += r.randint(5, 60)
        out.append((1, "/run/dbus/system_bus_socket", ino))
        out.append((1, "", ino - 1))
    for _s in range(8):  # syslog() clients: connected dgram sockets to /dev/log
        ino += r.randint(2, 30)
        out.append((2, "", ino))
    for _s in range(17):  # socketpairs systemd / journald / udevd / logind keep internally
        ino += r.randint(1, 9)
        out.append((r.choice((1, 1, 2)), "", ino))
    r.shuffle(out)
    return out


_UNIX_EXTRA = _unix_extra()


def proc_net_unix(orig: bytes) -> bytes:
    lines = orig.decode().rstrip("\n").split("\n")
    for typ, path, ino in _UNIX_EXTRA:
        lines.append(f"0000000000000000: 00000003 00000000 00000000 {typ:04X} 03 {ino}" + (f" {path}" if path else ""))
    return ("\n".join(lines) + "\n").encode()


# /proc/interrupts: the procdyn IRQ model (_IRQS -> /proc/stat intr) with names, chips and a CPU split.
# (irq, chip, hwirq, type, name, cpu0 share)
_IRQ_ROWS = [(0, "IO-APIC", 2, "edge", "timer", 1.0), (1, "IO-APIC", 1, "edge", "i8042", 1.0),
             (4, "IO-APIC", 4, "edge", "ttyS0", 1.0), (8, "IO-APIC", 8, "edge", "rtc0", 0.0),
             (9, "IO-APIC", 9, "fasteoi", "acpi", 1.0), (12, "IO-APIC", 12, "edge", "i8042", 0.0),
             (24, "PCI-MSIX-0000:00:01.0", 0, "edge", "virtio0-config", 1.0),
             (25, "PCI-MSIX-0000:00:01.0", 1, "edge", "virtio0-input.0", 1.0),
             (26, "PCI-MSIX-0000:00:01.0", 2, "edge", "virtio0-output.0", 0.0),
             (27, "PCI-MSIX-0000:00:03.0", 0, "edge", "virtio2-config", 1.0),
             (28, "PCI-MSIX-0000:00:03.0", 1, "edge", "virtio2-control", 1.0),
             (29, "PCI-MSIX-0000:00:03.0", 2, "edge", "virtio2-event", 1.0),
             (30, "PCI-MSIX-0000:00:03.0", 3, "edge", "virtio2-request", 0.0),
             (41, "PCI-MSI-0000:00:1f.2", 0, "edge", "ahci[0000:00:1f.2]", 1.0)]
_ARCH = [("NMI", "Non-maskable interrupts", 0.0), ("LOC", "Local timer interrupts", 0.80),
         ("SPU", "Spurious interrupts", 0.0), ("PMI", "Performance monitoring interrupts", 0.0),
         ("IWI", "IRQ work interrupts", 0.006), ("RTR", "APIC ICR read retries", 0.0),
         ("RES", "Rescheduling interrupts", 0.062), ("CAL", "Function call interrupts", 0.095),
         ("TLB", "TLB shootdowns", 0.037), ("TRM", "Thermal event interrupts", 0.0),
         ("THR", "Threshold APIC interrupts", 0.0), ("DFR", "Deferred Error APIC interrupts", 0.0),
         ("MCE", "Machine check exceptions", 0.0), ("MCP", "Machine check polls", 0.0),
         ("HYP", "Hypervisor callback interrupts", 0.0)]


def proc_interrupts(p) -> bytes:
    pd = _pd()
    b, up = _uptime(p)
    host = _host(p)
    out = [" " * 11 + "".join(f"CPU{c:<8d}" for c in range(NCPU))]
    for irq, chip, hw, typ, name, share in _IRQ_ROWS:
        v = pd._IRQS.get(irq, 0)
        n = v if isinstance(v, int) else int(pd._integ(f"{host}:irq{irq}", v, up))
        c0 = int(round(n * share))
        out.append(f"{irq:>3}:" + "".join(f" {x:10d}" for x in (c0, n - c0)) + f" {chip:>8} {hw:>3}{'-' + typ:<8}   {name}")
    arch = int(pd._integ(f"{host}:loc", 108.4, up))  # = what /proc/stat's intr total adds on top of the IRQs
    mcp = int(up // 300)
    hyp = 1
    rest = arch - 2 * mcp - 2 * hyp
    vals = {}
    used = 0
    for key, _d, f in _ARCH:
        if key == "LOC":
            continue
        tot = int(rest * f)
        vals[key] = tot
        used += tot
    vals["LOC"] = rest - used
    vals["MCP"] = 2 * mcp
    vals["HYP"] = 2 * hyp
    for key, desc, _f in _ARCH:
        tot = vals.get(key, 0)
        r = random.Random(f"{host}:r12split:{key}")
        c0 = tot // 2 if key in ("MCP", "HYP") else int(tot * r.uniform(0.46, 0.58))
        out.append(f"{key}:" + "".join(f" {x:10d}" for x in (c0, tot - c0)) + f"   {desc}")
    out.append(f"ERR: {0:10d}")
    out.append(f"MIS: {0:10d}")
    for key, desc in (("PIN", "Posted-interrupt notification event"), ("NPI", "Nested posted-interrupt event"),
                      ("PIW", "Posted-interrupt wakeup event")):
        out.append(f"{key}:" + "".join(f" {0:10d}" for _ in range(NCPU)) + f"   {desc}")
    return ("\n".join(out) + "\n").encode()


def _lsirq(c) -> str:
    rows = []
    for ln in proc_interrupts(getattr(c, "protocol", None)).decode().splitlines()[1:]:
        key, _, rest = ln.partition(":")
        parts = rest.split()
        nums = []
        while parts and parts[0].isdigit() and len(nums) < NCPU:
            nums.append(int(parts.pop(0)))
        if len(nums) < NCPU:
            continue
        rows.append((key.strip(), sum(nums), " ".join(parts)))
    rows.sort(key=lambda r: -r[1])
    w1 = max(3, max(len(r[0]) for r in rows))
    w2 = max(5, max(len(str(r[1])) for r in rows))
    out = [f"{'IRQ':>{w1}} {'TOTAL':>{w2}} NAME"]
    out += [f"{k:>{w1}} {t:>{w2}} {n}".rstrip() for k, t, n in rows]
    return "\n".join(out) + "\n"


def proc_softirqs(p) -> bytes:
    """per-CPU split of /proc/stat's softirq line (same _integ series)."""
    pd = _pd()
    b, up = _uptime(p)
    host = _host(p)
    names = ("HI", "TIMER", "NET_TX", "NET_RX", "BLOCK", "IRQ_POLL", "TASKLET", "SCHED", "HRTIMER", "RCU")
    rates = (0.0004, 58.3, 2.3, 47.1, 6.9, 0.0, 0.11, 31.2, 0.0, 44.8)
    out = [" " * 20 + "".join(f"CPU{c:<8d}" for c in range(NCPU))]
    for k, (n, r_) in enumerate(zip(names, rates)):
        v = int(pd._integ(f"{host}:sirq{k}", r_, up)) if r_ else 0
        c0 = int(v * random.Random(f"{host}:r12sirq{k}").uniform(0.45, 0.6))
        out.append(f"{n + ':':>12}" + "".join(f" {x:10d}" for x in (c0, v - c0)))
    return ("\n".join(out) + "\n").encode()


def proc_buddyinfo(now=None) -> bytes:
    free = meminfo(now)["MemFree"] // 4
    dma = 793
    r = random.Random(f"r12buddy:{int((now or time.time()) // 60)}")
    rows = []
    for zone, pages in (("DMA", dma), ("DMA32", free - dma)):
        left = pages
        cnt = [0] * 11
        for o in range(10, -1, -1):
            if o == 0:
                cnt[0] = left
                break
            k = (left // (1 << o)) * r.uniform(0.10, 0.45) if o > 3 else (left // (1 << o)) * r.uniform(0.2, 0.5)
            cnt[o] = int(k)
            left -= cnt[o] << o
        rows.append(f"Node 0, zone {zone:>8} " + "".join(f"{c:6d} " for c in cnt))
    return ("\n".join(rows) + "\n").encode()


_VMSTAT_KEYS = (
    "nr_free_pages nr_zone_inactive_anon nr_zone_active_anon nr_zone_inactive_file nr_zone_active_file "
    "nr_zone_unevictable nr_zone_write_pending nr_mlock nr_bounce nr_zspages nr_free_cma numa_hit numa_miss "
    "numa_foreign numa_interleave numa_local numa_other nr_inactive_anon nr_active_anon nr_inactive_file "
    "nr_active_file nr_unevictable nr_slab_reclaimable nr_slab_unreclaimable nr_isolated_anon nr_isolated_file "
    "workingset_nodes workingset_refault_anon workingset_refault_file workingset_activate_anon "
    "workingset_activate_file workingset_restore_anon workingset_restore_file workingset_nodereclaim nr_anon_pages "
    "nr_mapped nr_file_pages nr_dirty nr_writeback nr_writeback_temp nr_shmem nr_shmem_hugepages nr_shmem_pmdmapped "
    "nr_file_hugepages nr_file_pmdmapped nr_anon_transparent_hugepages nr_vmscan_write nr_vmscan_immediate_reclaim "
    "nr_dirtied nr_written nr_throttled_written nr_kernel_misc_reclaimable nr_foll_pin_acquired nr_foll_pin_released "
    "nr_kernel_stack nr_page_table_pages nr_sec_page_table_pages nr_swapcached pgpromote_success pgpromote_candidate "
    "nr_dirty_threshold nr_dirty_background_threshold pgpgin pgpgout pswpin pswpout pgalloc_dma pgalloc_dma32 "
    "pgalloc_normal pgalloc_movable allocstall_dma allocstall_dma32 allocstall_normal allocstall_movable pgskip_dma "
    "pgskip_dma32 pgskip_normal pgskip_movable pgfree pgactivate pgdeactivate pglazyfree pgfault pgmajfault "
    "pglazyfreed pgrefill pgreuse pgsteal_kswapd pgsteal_direct pgsteal_khugepaged pgdemote_kswapd pgdemote_direct "
    "pgdemote_khugepaged pgscan_kswapd pgscan_direct pgscan_khugepaged pgscan_direct_throttle pgscan_anon pgscan_file "
    "pgsteal_anon pgsteal_file zone_reclaim_failed pginodesteal slabs_scanned kswapd_inodesteal "
    "kswapd_low_wmark_hit_quickly kswapd_high_wmark_hit_quickly pageoutrun pgrotated drop_pagecache drop_slab "
    "oom_kill numa_pte_updates numa_huge_pte_updates numa_hint_faults numa_hint_faults_local numa_pages_migrated "
    "pgmigrate_success pgmigrate_fail thp_migration_success thp_migration_fail thp_migration_split "
    "compact_migrate_scanned compact_free_scanned compact_isolated compact_stall compact_fail compact_success "
    "compact_daemon_wake compact_daemon_migrate_scanned compact_daemon_free_scanned htlb_buddy_alloc_success "
    "htlb_buddy_alloc_fail cma_alloc_success cma_alloc_fail unevictable_pgs_culled unevictable_pgs_scanned "
    "unevictable_pgs_rescued unevictable_pgs_mlocked unevictable_pgs_munlocked unevictable_pgs_cleared "
    "unevictable_pgs_stranded thp_fault_alloc thp_fault_fallback thp_fault_fallback_charge thp_collapse_alloc "
    "thp_collapse_alloc_failed thp_file_alloc thp_file_fallback thp_file_fallback_charge thp_file_mapped "
    "thp_split_page thp_split_page_failed thp_deferred_split_page thp_split_pmd thp_scan_exceed_none_pte "
    "thp_scan_exceed_swap_pte thp_scan_exceed_share_pte thp_split_pud thp_zero_page_alloc thp_zero_page_alloc_failed "
    "thp_swpout thp_swpout_fallback balloon_inflate balloon_deflate balloon_migrate swap_ra swap_ra_hit "
    "ksm_swpin_copy cow_ksm zswpin zswpout direct_map_level2_splits direct_map_level3_splits nr_unstable").split()
# events per second since boot (the rest stay 0)
_VM_RATES = {"numa_hit": 610.0, "numa_local": 610.0, "numa_interleave": 0.0032, "workingset_nodes": None,
             "nr_dirtied": 14.2, "nr_written": 13.9, "pgpgin": 9.6, "pgpgout": 61.3, "pgalloc_dma32": 640.0,
             "pgalloc_dma": 0.004, "pgfree": 655.0, "pgactivate": 9.1, "pgdeactivate": 0.4, "pgfault": 512.0,
             "pgmajfault": 0.021, "pgrefill": 0.7, "pgreuse": 41.0, "pgsteal_kswapd": 2.1, "pgscan_kswapd": 2.3,
             "pgscan_file": 2.3, "pgsteal_file": 2.1, "slabs_scanned": 1.9, "kswapd_low_wmark_hit_quickly": 0.0004,
             "kswapd_high_wmark_hit_quickly": 0.0002, "pageoutrun": 0.0009, "pgrotated": 0.002,
             "workingset_refault_file": 0.31, "workingset_activate_file": 0.09, "workingset_restore_file": 0.02,
             "workingset_nodereclaim": 0.004, "pgmigrate_success": 0.05, "compact_migrate_scanned": 0.4,
             "compact_free_scanned": 1.3, "compact_isolated": 0.11, "compact_daemon_wake": 0.0007,
             "compact_daemon_migrate_scanned": 0.2, "compact_daemon_free_scanned": 0.6, "unevictable_pgs_culled": 0.0001,
             "thp_fault_alloc": 0.0003, "thp_zero_page_alloc": None, "nr_foll_pin_acquired": 0.0001,
             "direct_map_level2_splits": None, "swap_ra": 0.0}


def proc_vmstat(p) -> bytes:
    now = time.time()
    b, up = _uptime(p, now)
    m = meminfo(now)
    pg = {k: v // 4 for k, v in m.items()}
    g = {"nr_free_pages": pg["MemFree"], "nr_zone_inactive_anon": pg["Inactive(anon)"],
         "nr_zone_active_anon": pg["Active(anon)"], "nr_zone_inactive_file": pg["Inactive(file)"],
         "nr_zone_active_file": pg["Active(file)"], "nr_zone_write_pending": pg["Dirty"],
         "nr_inactive_anon": pg["Inactive(anon)"], "nr_active_anon": pg["Active(anon)"],
         "nr_inactive_file": pg["Inactive(file)"], "nr_active_file": pg["Active(file)"],
         "nr_slab_reclaimable": pg["SReclaimable"], "nr_slab_unreclaimable": pg["SUnreclaim"],
         "nr_anon_pages": pg["AnonPages"], "nr_mapped": pg["Mapped"], "nr_file_pages": pg["Buffers"] + pg["Cached"],
         "nr_dirty": pg["Dirty"], "nr_shmem": pg["Shmem"], "nr_kernel_stack": m["KernelStack"],
         "nr_page_table_pages": pg["PageTables"], "workingset_nodes": 1873, "thp_zero_page_alloc": 1,
         "direct_map_level2_splits": 87, "direct_map_level3_splits": 0}
    avail_pg = pg["MemFree"] + pg["Buffers"] + pg["Cached"] - pg["Shmem"]
    g["nr_dirty_threshold"] = avail_pg * 20 // 100
    g["nr_dirty_background_threshold"] = avail_pg * 10 // 100
    out = []
    for k in _VMSTAT_KEYS:
        if k in g:
            v = g[k]
        else:
            rate = _VM_RATES.get(k)
            v = _cnt(p, "vm:" + k, rate, up) if rate else 0
            if k == "numa_local":
                v = _cnt(p, "vm:numa_hit", _VM_RATES["numa_hit"], up)
            if k == "pgscan_kswapd":
                v = _cnt(p, "vm:pgscan_file", _VM_RATES["pgscan_file"], up)
            if k == "pgsteal_kswapd":
                v = _cnt(p, "vm:pgsteal_file", _VM_RATES["pgsteal_file"], up)
        out.append(f"{k} {v}")
    return ("\n".join(out) + "\n").encode()


PID1_ENVIRON = ("HOME=/\0init=/sbin/init\0TERM=linux\0BOOT_IMAGE=/boot/vmlinuz-{krel}\0drop_caps=\0"
                "PATH=/sbin:/usr/sbin:/bin:/usr/bin\0PWD=/\0rootmnt=/root\0")


def _krel():
    try:
        from cowrie.core.config import CowrieConfig
        return CowrieConfig.get("shell", "kernel_version", fallback="6.1.0-46-amd64")
    except Exception:
        return "6.1.0-46-amd64"


# ------------------------------------------------------------------------------------------------ /sys files
def _cpumask_list(cpus):
    return "0" if cpus == 1 else f"0-{cpus - 1}"


POWER = {"state": "freeze mem disk", "mem_sleep": "s2idle [deep]",
         "disk": "[platform] shutdown reboot suspend test_resume", "pm_async": "1",
         "image_size": str(MEMTOTAL * 1024 * 2 // 5 // 4096 * 4096), "reserved_size": "1048576", "resume": "0:0",
         "resume_offset": "0", "wakeup_count": "0", "sync_on_suspend": "1", "pm_freeze_timeout": "20000",
         "pm_print_times": "0", "pm_debug_messages": "0", "pm_test": "[none] core processors platform devices freezer",
         "pm_trace": "0", "pm_trace_dev_match": "", "pm_wakeup_irq": None}
THP = {"enabled": "always [madvise] never", "defrag": "always defer defer+madvise [madvise] never",
       "hpage_pmd_size": "2097152", "use_zero_page": "1", "shmem_enabled": "always within_size advise [never] deny force"}
KHUGEPAGED = {"defrag": "1", "pages_to_scan": "4096", "scan_sleep_millisecs": "10000", "alloc_sleep_millisecs": "60000",
              "max_ptes_none": "511", "max_ptes_swap": "64", "max_ptes_shared": "256"}
ALL_CTRL = "cpuset cpu io memory hugetlb pids rdma misc"
SUB_CTRL = "cpuset cpu io memory pids"


def sys_contents(p, pieces):
    name = pieces[-1]
    path = "/".join(pieces)
    if "dmi" in pieces and name == "chassis_asset_tag":
        return b"OracleCloud.com\n"
    if path.startswith("sys/fs/cgroup/"):
        if name == "cgroup.controllers":
            return ((ALL_CTRL if len(pieces) == 4 else SUB_CTRL) + "\n").encode()
        if name == "cgroup.subtree_control":
            return ((SUB_CTRL if len(pieces) == 4 or pieces[3] in ("system.slice", "user.slice") else "") + "\n").encode()
        return None
    if path.startswith("sys/kernel/mm/transparent_hugepage/"):
        rest = pieces[4:]
        if len(rest) == 1 and rest[0] in THP:
            return (THP[rest[0]] + "\n").encode()
        if len(rest) == 2 and rest[0] == "khugepaged":
            if rest[1] in KHUGEPAGED:
                return (KHUGEPAGED[rest[1]] + "\n").encode()
            b, up = _uptime(p)
            if rest[1] == "full_scans":
                return f"{int(up // 1290)}\n".encode()
            if rest[1] == "pages_collapsed":
                return f"{int(up // 86400) * 3 + 11}\n".encode()
        return None
    if pieces[:3] == ["sys", "power", "suspend_stats"] and len(pieces) == 4:
        return b"\n" if name in ("last_failed_dev", "last_failed_step") else b"0\n"
    if pieces[:2] == ["sys", "power"] and len(pieces) == 3:
        v = POWER.get(name, "")
        return b"" if v is None else (v + "\n").encode()
    if path.startswith("sys/devices/system/cpu/"):
        if len(pieces) == 6 and pieces[4] == "vulnerabilities":
            v = dict(VULNS).get(name)
            return None if v is None else (v + "\n").encode()
        if len(pieces) == 7 and re.fullmatch(r"cpu\d+", pieces[4]) and pieces[5] == "topology":
            topo = {"core_id": "0", "physical_package_id": "0", "die_id": "0", "cluster_id": "65535"}
            if name in topo:
                return (topo[name] + "\n").encode()
            if name.endswith("_list"):
                return (_cpumask_list(NCPU) + "\n").encode()
            if name in ("core_cpus", "core_siblings", "thread_siblings", "package_cpus", "die_cpus", "cluster_cpus"):
                return f"{(1 << NCPU) - 1:x}\n".encode()
            return None
        if len(pieces) == 8 and re.fullmatch(r"cpu\d+", pieces[4]) and pieces[5] == "cache":
            m = re.fullmatch(r"index(\d)", pieces[6])
            if not m or int(m.group(1)) >= len(CACHES):
                return None
            lvl, typ, size, ways, sets = CACHES[int(m.group(1))]
            vals = {"level": str(lvl), "type": typ, "size": size, "ways_of_associativity": str(ways),
                    "number_of_sets": str(sets), "coherency_line_size": "64", "physical_line_partition": "1",
                    "id": "0", "shared_cpu_list": _cpumask_list(NCPU), "shared_cpu_map": f"{(1 << NCPU) - 1:x}"}
            return (vals[name] + "\n").encode() if name in vals else None
    return None


# ------------------------------------------------------------------------------------------------ process files
_PROC_MORE = [("arch_status", 0o444), ("autogroup", 0o644), ("auxv", 0o400), ("clear_refs", 0o200),
              ("coredump_filter", 0o644), ("cpu_resctrl_groups", 0o444), ("cpuset", 0o444), ("gid_map", 0o644),
              ("ksm_merging_pages", 0o400), ("ksm_stat", 0o400), ("mem", 0o600), ("mountinfo", 0o444),
              ("mountstats", 0o400), ("numa_maps", 0o444), ("oom_adj", 0o644), ("oom_score", 0o444),
              ("pagemap", 0o400), ("patch_state", 0o444), ("personality", 0o400), ("projid_map", 0o644),
              ("sched", 0o644), ("schedstat", 0o444), ("setgroups", 0o644), ("smaps", 0o444),
              ("smaps_rollup", 0o444), ("stack", 0o400), ("syscall", 0o400), ("timens_offsets", 0o644),
              ("timers", 0o444), ("timerslack_ns", 0o666), ("uid_map", 0o644)]
_ATTR = ["current", "exec", "fscreate", "keycreate", "prev", "sockcreate"]
_SSHD_ENV = ("LANG", "USER", "LOGNAME", "HOME", "PATH", "SHELL", "TERM", "XDG_SESSION_ID", "XDG_RUNTIME_DIR",
             "DBUS_SESSION_BUS_ADDRESS", "XDG_SESSION_TYPE", "XDG_SESSION_CLASS", "MOTD_SHOWN", "SSH_CLIENT",
             "SSH_CONNECTION", "SSH_TTY")
_NOT_EXPORTED = ("COLUMNS", "LINES", "PIPESTATUS", "BASH_LINENO", "BASH_SOURCE", "FUNCNAME", "BASH_ARGC", "BASH_ARGV",
                 "OLDPWD_", "HISTFILE", "HISTSIZE", "HISTFILESIZE", "PS1", "PS2", "PS4", "IFS", "OPTIND")


def _groups(self, user) -> str:
    name = str(user.get("username") or "")
    gid = int(user.get("gid", user.get("uid", 0)) or 0)
    gs = {gid}
    try:
        for ln in self.fs.file_contents("/etc/group").decode("utf-8", "replace").splitlines():
            f = ln.split(":")
            if len(f) >= 4 and name and name in f[3].split(","):
                gs.add(int(f[2]))
    except Exception:
        pass
    return " ".join(str(x) for x in sorted(gs))


def _is_cmd(pr) -> bool:
    return getattr(pr, "wchan", "") == "pipe_read"


def _fg_pgrp(self, p, pr):
    """the foreground job's process group of pr's session: the first process of the running pipeline."""
    try:
        procs = self.procs(p)
    except Exception:
        return None
    cmds = [x.pid for x in procs.values() if _is_cmd(x) and x.sid == pr.sid and x.tty]
    return min(cmds) if cmds else None


def _patch_pidfile(orig):
    def _pidfile(self, p, pr, name):
        data = orig(self, p, pr, name)
        try:
            if name == "status" and data is not None:
                s = data.decode()
                grp = _groups(self, pr.user) if not (pr.comm == "sshd" and int(pr.user.get("uid", 0)) == 0) else ""
                s = re.sub(r"^Groups:\t.*$", "Groups:\t" + grp, s, flags=re.M)
                s = re.sub(r"^SigQ:\t(\d+)/\d+$", lambda m: f"SigQ:\t{m.group(1)}/{NPROC}", s, flags=re.M)
                if pr.tty and _is_cmd(pr):
                    fg = _fg_pgrp(self, p, pr)
                    if fg:
                        s = re.sub(r"^NSpgid:\t\d+$", f"NSpgid:\t{fg}", s, flags=re.M)
                return s.encode()
            if name == "stat" and data is not None and pr.tty:
                fg = _fg_pgrp(self, p, pr)
                if fg:
                    s = data.decode()
                    head, tail = s.split(") ", 1)
                    f = tail.split(" ")
                    if len(f) > 6:
                        if _is_cmd(pr):
                            f[2] = str(fg)  # pgrp (field 5)
                        f[5] = str(fg)  # tpgid (field 8)
                        return (head + ") " + " ".join(f)).encode()
            if name == "environ":
                env = dict(pr.environ or {})
                login = False
                try:
                    login = pr.pid == p.cmdstack[0].pid
                except Exception:
                    pass
                if login:
                    uid = int(pr.user.get("uid", 0) or 0)
                    fixed = {"USER": pr.user.get("username"), "LOGNAME": pr.user.get("username"),
                             "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" if uid == 0
                             else "/usr/local/bin:/usr/bin:/bin:/usr/games",
                             "SHELL": env.get("SHELL") or "/bin/bash", "MOTD_SHOWN": "pam"}
                    out = []
                    for k in _SSHD_ENV:
                        v = fixed.get(k) if k in fixed else env.get(k)
                        if v is None or v == "":
                            continue
                        out.append(f"{k}={v}")
                    return b"".join(x.encode("utf-8", "surrogateescape") + b"\0" for x in out)
                if data is not None:
                    items = [kv for kv in data.split(b"\0") if kv]
                    keep = [kv for kv in items if kv.split(b"=", 1)[0].decode("utf-8", "replace") not in _NOT_EXPORTED
                            and not kv.startswith(b"_=")]
                    if _is_cmd(pr):
                        keep.append(b"_=" + str(pr.exe).encode())
                    return b"".join(kv + b"\0" for kv in keep)
        except Exception:
            return data
        return data
    return _pidfile


def _patch_piddir(orig):
    def _piddir(self, pr):
        node = orig(self, pr)
        try:
            pd = _pd()
            o = pr.owner
            uid, gid = int(o.get("uid", 0)), int(o.get("gid", 0))
            t = pr.start_time
            have = {x[0] for x in node[7]}
            extra = [pd._node(n, pd.T_FILE, uid, gid, 0o100000 | m, t) for n, m in _PROC_MORE if n not in have]
            fd = next((x for x in node[7] if x[0] == "fd"), None)
            fdn = [x[0] for x in (fd[7] if fd else [])]
            if "attr" not in have:
                extra.append(pd._node("attr", pd.T_DIR, uid, gid, 0o40555, t,
                                      [pd._node(n, pd.T_FILE, uid, gid, 0o100666 if n != "prev" and n != "current"
                                                else (0o100666 if n == "current" else 0o100444), t) for n in _ATTR]
                                      + [pd._node("apparmor", pd.T_DIR, uid, gid, 0o40555, t,
                                                  [pd._node(n, pd.T_FILE, uid, gid, 0o100666 if n != "prev" else 0o100444, t)
                                                   for n in ("current", "exec", "prev")])]))
            if "fdinfo" not in have:
                extra.append(pd._node("fdinfo", pd.T_DIR, uid, gid, 0o40500, t,
                                      [pd._node(n, pd.T_FILE, uid, gid, 0o100400, t) for n in fdn]))
            if "map_files" not in have:
                extra.append(pd._node("map_files", pd.T_DIR, uid, gid, 0o40500, t, []))
            node[7] = list(node[7]) + extra
        except Exception:
            pass
        return node
    return _piddir


def _patch_x_pidfile(orig):
    def _x_pidfile(self, p, pr, rest):
        try:
            if rest == ["net", "route"]:
                return proc_net_route()
            if rest == ["net", "arp"]:
                return proc_net_arp()
            if rest == ["net", "unix"]:
                return proc_net_unix(orig(self, p, pr, rest) or b"Num       RefCount Protocol Flags    Type St Inode Path\n")
            if rest == ["net", "tcp6"]:
                data = orig(self, p, pr, rest)
                if data is not None and b":0369 " not in data:
                    lines = data.decode().rstrip("\n").split("\n")
                    n = len(lines) - 1
                    lines.append(f"{n:4d}: {'0' * 32}:0369 {'0' * 32}:0000 0A 00000000:00000000 00:00000000 00000000"
                                 f"     0        0 13861 1 0000000000000000 100 0 0 10 0")
                    data = ("\n".join(lines) + "\n").encode()
                return data
            if len(rest) == 2 and rest[0] == "attr":
                return b"unconfined\n" if rest[1] in ("current", "prev") else b""
            if len(rest) == 3 and rest[:2] == ["attr", "apparmor"]:
                return b"unconfined\n" if rest[2] in ("current", "prev") else b""
            if len(rest) == 2 and rest[0] == "fdinfo" and rest[1].isdigit():
                fd = int(rest[1])
                return f"pos:\t0\nflags:\t0{'2' if fd < 3 else '100000'}\nmnt_id:\t{25 if fd < 3 else 15}\nino:\t{3 + fd}\n".encode()
            if rest in (["auxv"], ["clear_refs"], ["mem"], ["pagemap"]):
                return b""
            if rest == ["environ"] and pr.pid == 1:
                return PID1_ENVIRON.format(krel=_krel()).encode()
        except Exception:
            pass
        return orig(self, p, pr, rest)
    return _x_pidfile


def _patch_static_pid_file(orig):
    def _static_pid_file(self, p, pid, rest):
        if pid == 1 and rest == ["environ"]:
            return PID1_ENVIRON.format(krel=_krel()).encode()
        return orig(self, p, pid, rest)
    return _static_pid_file


def _patch_kernel_extra(orig):
    def _kernel_extra(self, p):
        out = orig(self, p)
        try:
            pd = _pd()
            out.append(pd._node("ns_last_pid", pd.T_FILE, 0, 0, 0o100666, self.boot(p)))
        except Exception:
            pass
        return out
    return _kernel_extra


_SYSCTL_PROC = {"kernel/threads-max": str(THREADS_MAX), "vm/min_free_kbytes": "45056",
                "fs/epoll/max_user_watches": str(int(3300738 * MEMTOTAL / 4054744)),
                "fs/inotify/max_user_watches": "8192", "net/netfilter/nf_conntrack_max": "8192",
                "net/netfilter/nf_conntrack_buckets": "8192"}


def _patch_contents(orig):
    def contents(self, path):
        pieces = [x for x in path.split("/") if x]
        try:
            if pieces == ["var", "lib", "dpkg", "info", "ca-certificates.md5sums"] and _CA_MD5:
                data = orig(self, path)
                if data is None:
                    n = self.fs.getfile(path, follow_symlinks=True)
                    real = n[9] if n is not None and len(n) > 9 else None
                    if real:
                        from pathlib import Path
                        data = Path(real).read_bytes()
                    elif n is not None and isinstance(n[7], bytes):
                        data = bytes(n[7])
                if data is not None:
                    return _ca_md5sums(data)
            if len(pieces) >= 2 and pieces[0] in ("proc", "sys"):
                p = self.proto()
                if p is not None:
                    if pieces[0] == "sys":
                        c = sys_contents(p, pieces)
                        if c is not None:
                            return c
                    elif len(pieces) == 2:
                        n = pieces[1]
                        if n == "meminfo":
                            return meminfo_text()
                        if n == "partitions":
                            return proc_partitions()
                        if n == "interrupts":
                            return proc_interrupts(p)
                        if n == "softirqs":
                            return proc_softirqs(p)
                        if n == "vmstat":
                            return proc_vmstat(p)
                        if n == "buddyinfo":
                            return proc_buddyinfo()
                    elif pieces[1] == "sys":
                        if pieces[2:] == ["kernel", "ns_last_pid"]:
                            return f"{int(getattr(p, 'last_pid', 0) or 0)}\n".encode()
                        v = _SYSCTL_PROC.get("/".join(pieces[2:]))
                        if v is not None:
                            return (v + "\n").encode()
                    elif pieces[1] == "1" and pieces[2:] == ["environ"]:
                        return PID1_ENVIRON.format(krel=_krel()).encode()
        except Exception:
            pass
        return orig(self, path)
    return contents


# ------------------------------------------------------------------------------------------------ commands
def _lscpu_rows():
    vul = [(n.replace("_", " ").capitalize(), v) for n, v in VULNS]
    return vul


def _lscpu_run(self):
    o = self.parse("abBCeJpxhVs:", ["all", "online", "offline", "parse", "extended", "json", "version", "help", "caches",
                                    "hex", "output=", "sysroot=", "physical", "bytes", "summary"])
    if o is None:
        return
    opts, _ = o
    f = {k for k, _ in opts}
    if "-V" in f or "--version" in f:
        self.write("lscpu from util-linux 2.38.1\n")
        return
    lst = "0,1" if NCPU == 2 else _cpumask_list(NCPU)
    if "-e" in f or "--extended" in f:
        self.write("CPU NODE SOCKET CORE L1d:L1i:L2:L3 ONLINE    MAXMHZ   MINMHZ       MHZ\n")
        for c in range(NCPU):
            self.write(f"  {c}    0      0    0 0:0:0:0          yes\n")
        return
    if "-p" in f or "--parse" in f:
        self.write("# The following is the parsable format, which can be fed to other\n"
                   "# programs. Each different item in every column has an unique ID\n"
                   "# starting usually from zero.\n# CPU,Core,Socket,Node,,L1d,L1i,L2,L3\n")
        for c in range(NCPU):
            self.write(f"{c},0,0,0,,0,0,0,0\n")
        return
    if "-C" in f or "--caches" in f:
        self.write("NAME ONE-SIZE ALL-SIZE WAYS TYPE        LEVEL  SETS PHY-LINE COHERENCY-SIZE\n"
                   "L1d        64K      64K    2 Data            1   512        1             64\n"
                   "L1i        64K      64K    2 Instruction     1   512        1             64\n"
                   "L2        512K     512K   16 Unified         2   512        1             64\n"
                   "L3         16M      16M   16 Unified         3 16384        1             64\n")
        return
    head = [("Architecture:", "x86_64", 0), ("CPU op-mode(s):", "32-bit, 64-bit", 1),
            ("Address sizes:", "40 bits physical, 48 bits virtual", 1), ("Byte Order:", "Little Endian", 1),
            ("CPU(s):", str(NCPU), 0), ("On-line CPU(s) list:", lst, 1), ("Vendor ID:", "AuthenticAMD", 0),
            ("Model name:", MODEL, 1), ("CPU family:", "23", 2), ("Model:", "1", 2), ("Thread(s) per core:", "2", 2),
            ("Core(s) per socket:", "1", 2), ("Socket(s):", "1", 2), ("Stepping:", "2", 2), ("BogoMIPS:", BOGO, 2),
            ("Flags:", FLAGS, 2)]
    virt = [("Virtualization:", "AMD-V"), ("Hypervisor vendor:", "KVM"), ("Virtualization type:", "full")]
    caches = [("L1d", "64 KiB (1 instance)"), ("L1i", "64 KiB (1 instance)"), ("L2", "512 KiB (1 instance)"),
              ("L3", "16 MiB (1 instance)")]
    numa = [("NUMA node(s):", "1"), ("NUMA node0 CPU(s):", lst)]
    vul = _lscpu_rows()
    tty = True
    try:
        from cowrie.commands.binstubs import stdout_tty
        tty = stdout_tty(self)
    except Exception:
        tty = False
    if not tty:
        rows = [(k, v) for k, v, _i in head] + virt + [(f"{n} cache:", v) for n, v in caches] + numa
        rows += [(f"Vulnerability {n}:", v) for n, v in vul]
        w = max(len(k) for k, _ in rows) + 1
        for k, v in rows:
            self.write(f"{k:<{w}}{v}\n")
        return
    rows = [("  " * i + k, v) for k, v, i in head]
    rows += [("Virtualization features:", "")] + [("  " + k, v) for k, v in virt]
    rows += [("Caches (sum of all):", "")] + [(f"  {n}:", v) for n, v in caches]
    rows += [("NUMA:", "")] + [("  " + k, v) for k, v in numa]
    rows += [("Vulnerabilities:", "")] + [(f"  {n}:", v) for n, v in vul]
    w = max(len(k) for k, _ in rows) + 1
    try:
        from cowrie.commands.binstubs import term_size
        cols = term_size(self)[1]
    except Exception:
        cols = 80
    room = max(cols - w, 10)
    for k, v in rows:
        if len(v) <= room:
            self.write(f"{k:<{w}}{v}\n")
            continue
        chunks = [v[i:i + room] for i in range(0, len(v), room)]
        self.write(f"{k:<{w}}{chunks[0]}\n")
        for c in chunks[1:]:
            self.write(" " * w + c + "\n")


def _vmstat_row(self, first, w=0):
    m = meminfo()
    free, buff, cache = m["MemFree"], m["Buffers"], m["Cached"] + m["SReclaimable"]
    r = random.Random(int(time.time() * 1000))
    if first:
        return (0, 0, 0, free, buff, cache, 0, 0, 38, 14, 91, 120, 1, 1, 98, 0, 0)
    return (r.choice([0, 0, 0, 1]), 0, 0, free - r.randint(0, 40), buff, cache + r.randint(0, 4), 0, 0,
            r.choice([0, 0, 0, 4]), r.choice([0, 0, 12, 36]), 80 + r.randint(0, 40), 110 + r.randint(0, 60),
            r.choice([0, 1, 1, 2]), r.choice([0, 0, 1]), 98 - r.randint(0, 2), 0, 0)


def _vmstat_s(self):
    p = self.protocol
    now = time.time()
    m = meminfo(now)
    b, up = _uptime(p, now)
    try:
        cpus = _pd().cpu_jiffies(_host(p), up)
        tot = [sum(c[i] for c in cpus) for i in range(10)]
    except Exception:
        tot = [0] * 10
    pd = _pd()
    try:
        st = pd.proc_stat(None, p).decode()
        intr = int(re.search(r"^intr (\d+)", st, re.M).group(1))
        ctxt = int(re.search(r"^ctxt (\d+)", st, re.M).group(1))
        forks = int(re.search(r"^processes (\d+)", st, re.M).group(1))
    except Exception:
        intr = ctxt = forks = 0
    rows = [(MEMTOTAL, "K total memory"), (MEMTOTAL - m["MemAvailable"], "K used memory"),
            (m["Active"], "K active memory"), (m["Inactive"], "K inactive memory"), (m["MemFree"], "K free memory"),
            (m["Buffers"], "K buffer memory"), (m["Cached"] + m["SReclaimable"], "K swap cache"),
            (0, "K total swap"), (0, "K used swap"), (0, "K free swap"),
            (tot[0], "non-nice user cpu ticks"), (tot[1], "nice user cpu ticks"), (tot[2], "system cpu ticks"),
            (tot[3], "idle cpu ticks"), (tot[4], "IO-wait cpu ticks"), (tot[5], "IRQ cpu ticks"),
            (tot[6], "softirq cpu ticks"), (tot[7], "stolen cpu ticks"),
            (_cnt(p, "vm:pgpgin", 9.6, up), "pages paged in"), (_cnt(p, "vm:pgpgout", 61.3, up), "pages paged out"),
            (0, "pages swapped in"), (0, "pages swapped out"), (intr, "interrupts"), (ctxt, "CPU context switches"),
            (int(b), "boot time"), (forks, "forks")]
    for v, t in rows:
        self.write(f"{v:>13} {t}\n")


def _patch_vmstat(cls):
    orig_run = cls.run

    def run(self):
        flags = [x for x in self.args if x.startswith("-")]
        if "-s" in flags or "--stats" in flags:
            _vmstat_s(self)
            self.exit()
            return True
        return orig_run(self)
    cls.row = _vmstat_row
    cls.run = run


def _top_mem_lines(s: str) -> str:
    m = meminfo()
    tot = MEMTOTAL / 1024
    free = m["MemFree"] / 1024
    cache = (m["Buffers"] + m["Cached"] + m["SReclaimable"]) / 1024
    avail = m["MemAvailable"] / 1024
    used = tot - avail
    s = re.sub(r"^MiB Mem :.*$", f"MiB Mem : {tot:8.1f} total, {free:8.1f} free, {used:8.1f} used, {cache:8.1f} buff/cache",
               s, count=1, flags=re.M)
    s = re.sub(r"^MiB Swap:.*$", f"MiB Swap:      0.0 total,      0.0 free,      0.0 used. {avail:8.1f} avail Mem",
               s, count=1, flags=re.M)
    return s


def _patch_top(cls):
    orig = cls.snapshot

    def snapshot(self):
        return _top_mem_lines(orig(self))
    cls.snapshot = snapshot


_HTOP_MEM = re.compile(r"  \x1b\[36mMem\x1b\[0m\x1b\[1m\[.*?\x1b\[1m\]\x1b\[0m")


def _patch_htop(cls):
    orig = cls.draw

    def draw(self):
        real_write = self.write

        def write(data, *a, **k):
            try:
                if isinstance(data, str) and "Mem\x1b[0m" in data:
                    from cowrie.commands.binstubs import term_size
                    cols = term_size(self)[1]
                    bar_w = max((cols // 2) - 10, 10)
                    m = meminfo()
                    used = (MEMTOTAL - m["MemAvailable"]) // 1024
                    text = f"{used}M/{MEMTOTAL // 1024}M"
                    pct = used * 100 / (MEMTOTAL / 1024)
                    n = int(bar_w * min(pct, 100) / 100)
                    inner = ("|" * n).ljust(bar_w - len(text)) + text
                    bar = f"  \x1b[36mMem\x1b[0m\x1b[1m[\x1b[0m\x1b[32m{inner[:n]}\x1b[0m{inner[n:]}\x1b[1m]\x1b[0m"
                    data = _HTOP_MEM.sub(lambda _m: bar, data, count=1)
            except Exception:
                pass
            return real_write(data, *a, **k)
        self.write = write
        try:
            return orig(self)
        finally:
            self.write = real_write
    cls.draw = draw


# ------------------------------------------------------------------------------------------------ kernel log
_E820_OLD_USABLE = "BIOS-e820: [mem 0x0000000000100000-0x000000007ffdbfff] usable"
_KLOG_R12 = {
    _E820_OLD_USABLE: "BIOS-e820: [mem 0x0000000000100000-0x000000003ffdbfff] usable",
    "BIOS-e820: [mem 0x000000007ffdc000-0x000000007fffffff] reserved":
        "BIOS-e820: [mem 0x000000003ffdc000-0x000000003fffffff] reserved",
    "tsc: Detected 2399.998 MHz processor": f"tsc: Detected {MHZ} MHz processor",
    "ACPI: MCFG 0x000000007FFE2384 00003C (v01 BOCHS  BXPC     00000001 BXPC 00000001)":
        "ACPI: MCFG 0x000000003FFE2384 00003C (v01 BOCHS  BXPC     00000001 BXPC 00000001)",
    "smpboot: Max logical packages: 2": "smpboot: Max logical packages: 1",
    "smpboot: Total of 2 processors activated (9599.99 BogoMIPS)":
        "smpboot: Total of 2 processors activated (7985.00 BogoMIPS)",
}
_KLOG_DROP = ("BIOS-e820: [mem 0x0000000100000000-", "RAPL PMU:")
_KLOG_MEM = ("Memory: 983592K/1047564K available (14342K kernel code, 2331K rwdata, 9056K rodata, 2796K init, "
             "17384K bss, 63972K reserved, 0K cma-reserved)")
_KLOG_ADD = [(0.004219, "Calibrating delay loop (skipped) preset value.. 3992.50 BogoMIPS (lpj=1996250)"),
             (0.033812, f"smpboot: CPU0: {MODEL} (family: 0x17, model: 0x1, stepping: 0x2)")]


def fix_klog():
    try:
        pd = _pd()
        pd._fix_klog()  # the round-10 4 GiB fix first, so it never runs again over ours
        kl = _sx().KERNEL_LOG
        new = []
        for e in kl:
            t, txt = e[0], e[1]
            if txt.startswith(_KLOG_DROP):
                continue
            if txt.startswith("Memory: ") and "available" in txt:
                txt = _KLOG_MEM
            txt = _KLOG_R12.get(txt, txt)
            new.append((t, txt) + tuple(e[2:]))
        have = {e[1] for e in new}
        for t, txt in _KLOG_ADD:
            if txt not in have:
                j = next((k for k, e in enumerate(new) if e[0] > t), len(new))
                new.insert(j, (t, txt))
        kl[:] = new
        # keep procdyn's own substitution table from ever turning the lines back
        pd._KLOG_SUB.clear()
    except Exception:
        pass


# ------------------------------------------------------------------------------------------------ /var/lib/systemd/timers
_STAMPS = ("apt-daily.timer", "apt-daily-upgrade.timer", "dpkg-db-backup.timer", "e2scrub_all.timer", "fstrim.timer",
           "logrotate.timer", "man-db.timer")


def _stamp_times(fs):
    try:
        pd = fs.procdyn
        p = pd.proto()
        if p is None:
            return {}
        sx = _sx()
        now = time.time()
        b = float(p.boot_time())
        host = _host(p)
        out = {}
        for n in _STAMPS:
            u = next((x for x in sx.UNITS if x["name"] == n), None)
            if u is None:
                continue
            ts = sx.timer_fires(host, u, now - 35 * 86400, now, b)
            if ts:
                out["stamp-" + n] = ts[-1]
        return out
    except Exception:
        return {}


def _patch_fs_getfile(cls):
    orig = cls.getfile

    def getfile(self, path, follow_symlinks=True):
        node = orig(self, path, follow_symlinks)
        try:
            if node is not None and isinstance(path, str) and path.startswith("/var/lib/systemd/timers"):
                d = node if node[1] == 1 else orig(self, "/var/lib/systemd/timers", True)
                ts = _stamp_times(self)
                for c in (d[7] or []) if d is not None else []:
                    if c[0] in ts:
                        c[6] = ts[c[0]]
        except Exception:
            pass
        return node
    cls.getfile = getfile


# ------------------------------------------------------------------------------------------------ the fs tree
# Applied once per process to the shared tree honeyfs.get_tree() caches (every session deep-copies it), so nothing
# is written to the live pickle: /lost+found, tmpfs/devtmpfs dir sizes + dates, /var/lib/systemd, ca-certificates,
# /proc file types, /sys hypervisor/power/cgroup/THP/eth0/DMI.
_T_LINK, _T_DIR, _T_FILE = 0, 1, 2
_CA_PKG_T = 1740162373.0   # 2025-02-21 18:26:13: mtime of the files inside ca-certificates_20230311+deb12u1_all.deb
_CA_INST_T = 1742027560.0  # 2025-03-15 08:32:40: installed (= /var/lib/dpkg/info/ca-certificates.list)
_CA_MD5 = {}               # path -> md5 of what we serve, for the package's md5sums (dpkg -V)
_CA_DOCS = [("README.Debian", 3399), ("changelog.gz", 21875), ("copyright", 1631),
            ("examples/ca-certificates-local/Makefile", 254), ("examples/ca-certificates-local/README", 913),
            ("examples/ca-certificates-local/debian/ca-certificates-local.triggers", 39),
            ("examples/ca-certificates-local/debian/changelog", 191), ("examples/ca-certificates-local/debian/compat", 2),
            ("examples/ca-certificates-local/debian/control", 562), ("examples/ca-certificates-local/debian/copyright", 1236),
            ("examples/ca-certificates-local/debian/postrm", 336), ("examples/ca-certificates-local/debian/rules", 120),
            ("examples/ca-certificates-local/debian/source/format", 12),
            ("examples/ca-certificates-local/local/Local_Root_CA.crt", 1269),
            ("examples/ca-certificates-local/local/Makefile", 524)]


def _nd(name, typ, uid, gid, size, mode, t, contents=None, target=None):
    if typ == _T_DIR and contents is None:
        contents = []
    return [name, typ, uid, gid, size, mode, t, contents, target, None]


def _child(d, name):
    if d is None or d[1] != _T_DIR:
        return None
    return next((c for c in d[7] or [] if c[0] == name), None)


def _at(tree, path):
    n = tree
    for x in [p for p in path.split("/") if p]:
        n = _child(n, x)
        if n is None:
            return None
    return n


def _mkdirs(tree, path, mode=0o40755, t=None, uid=0, gid=0, size=4096):
    n = tree
    for x in [p for p in path.split("/") if p]:
        c = _child(n, x)
        if c is None:
            c = _nd(x, _T_DIR, uid, gid, size, mode, t if t is not None else n[6])
            n[7].append(c)
        n = c
    return n


def _put(d, node):
    d[7][:] = [c for c in d[7] if c[0] != node[0]] + [node]
    return node


def _boot_epoch():
    try:
        from cowrie.core.config import CowrieConfig
        return float(CowrieConfig.get("honeypot", "boot_epoch", fallback="1792552320"))
    except Exception:
        return 1792552320.0


def _off(key, lo, hi):
    return random.Random("r12t:" + key).uniform(lo, hi)


def _tmpfs_fix(n, path, b, lo, hi, special=None):
    """tmpfs/devtmpfs: dirs 40 + 20 per entry, nothing older than this boot."""
    if n[6] < b:
        n[6] = b + _off(path, lo, hi)
    if n[1] == _T_DIR:
        for c in n[7] or []:
            _tmpfs_fix(c, path + "/" + c[0], b, lo, hi, special)
        n[4] = (special or {}).get(path, 40 + 20 * len(n[7] or []))


def _fix_lost_found(tree):
    if _child(tree, "lost+found") is not None:
        return
    ts = [c[6] for c in tree[7] if c[0] in ("bin", "lib", "lib64", "sbin", "media", "mnt", "opt", "srv", "usr", "var",
                                              "home") and c[6] > 1e9]
    t = (min(ts) if ts else tree[6]) - 97.0
    tree[7].append(_nd("lost+found", _T_DIR, 0, 0, 16384, 0o40700, t))


def _fix_run_dev(tree, b):
    run = _at(tree, "/run")
    if run is not None:
        run[7][:] = [c for c in run[7] if c[0] != "runit"]
        for c in run[7]:
            _tmpfs_fix(c, "/run/" + c[0], b, 6.0, 14.0)
    dev = _at(tree, "/dev")
    if dev is not None:
        special = {"/dev/pts": 0, "/dev/hugepages": 0, "/dev/mqueue": 40, "/dev/shm": 40}
        for c in dev[7]:
            if c[1] == _T_DIR:
                _tmpfs_fix(c, "/dev/" + c[0], b, 0.4, 3.0, special)
        try:
            links = set(_pd().ProcDyn.DEV_LINKS)
        except Exception:
            links = set()
        dev[4] = 40 + 20 * len({c[0] for c in dev[7]} | links)


def _fix_var_lib_systemd(tree, b):
    vls = _at(tree, "/var/lib/systemd")
    if vls is None or _child(vls, "timers") is not None:
        return
    t_inst = vls[6]
    sysd = _at(tree, "/usr/share/systemd")
    t_upg = sysd[6] if sysd is not None and sysd[6] > t_inst else t_inst  # last systemd upgrade
    cat = _nd("catalog", _T_DIR, 0, 0, 4096, 0o40755, t_upg,
              [_nd("database", _T_FILE, 0, 0, 159736, 0o100644, t_upg + 0.6)])
    stamps = [_nd("stamp-" + n, _T_FILE, 0, 0, 0, 0o100644, b) for n in _STAMPS]
    timers = _nd("timers", _T_DIR, 0, 0, 4096, 0o40755, t_inst + 41, stamps)
    seed = bytes(random.Random("r12seed").getrandbits(8) for _ in range(512))
    ents = [cat, timers, _nd("random-seed", _T_FILE, 0, 0, 512, 0o100600, b + 1.2, seed),
            _nd("timesync", _T_DIR, 997, 997, 4096, 0o40755, t_inst + 52,
                [_nd("clock", _T_FILE, 997, 997, 0, 0o100644, b + 14.0, b"")]),
            _nd("pstore", _T_DIR, 0, 0, 4096, 0o40755, t_inst + 39),
            _nd("coredump", _T_DIR, 0, 0, 4096, 0o40755, t_inst + 39),
            _nd("deb-systemd-user-helper-enabled", _T_DIR, 0, 0, 4096, 0o40755, t_inst + 38)]
    for e in ents:
        _put(vls, e)


def _ca_data():
    import gzip
    import json
    import os
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "r12_ca.json.gz")
    with open(p, "rb") as f:
        return json.loads(gzip.decompress(f.read()))


def _fix_ca(tree):
    import hashlib
    certs = _at(tree, "/etc/ssl/certs")
    if certs is None or any(c[0] == "ca-certificates.crt" for c in certs[7]):
        return
    d = _ca_data()
    moz = {k: v.encode() for k, v in d["moz"].items()}
    usr = _mkdirs(tree, "/usr/share/ca-certificates", t=_CA_PKG_T)
    usr[6] = _CA_PKG_T
    mz = _mkdirs(tree, "/usr/share/ca-certificates/mozilla", t=_CA_PKG_T)
    mz[4] = 12288
    mz[6] = _CA_PKG_T
    for name in sorted(moz):
        mz[7].append(_nd(name, _T_FILE, 0, 0, len(moz[name]), 0o100644, _CA_PKG_T, moz[name]))
        _CA_MD5["usr/share/ca-certificates/mozilla/" + name] = hashlib.md5(moz[name]).hexdigest()
    upd = d["update"].encode()
    sb = _at(tree, "/usr/sbin")
    if sb is not None and _child(sb, "update-ca-certificates") is None:
        sb[7].append(_nd("update-ca-certificates", _T_FILE, 0, 0, len(upd), 0o100755, _CA_PKG_T, upd))
    _CA_MD5["usr/sbin/update-ca-certificates"] = hashlib.md5(upd).hexdigest()
    doc = _mkdirs(tree, "/usr/share/doc/ca-certificates", t=_CA_PKG_T)
    for rel, size in _CA_DOCS:
        parts = rel.split("/")
        dd = _mkdirs(doc, "/".join(parts[:-1]), t=_CA_PKG_T) if len(parts) > 1 else doc
        if _child(dd, parts[-1]) is None:
            dd[7].append(_nd(parts[-1], _T_FILE, 0, 0, size, 0o100644, _CA_PKG_T))
    m8 = _at(tree, "/usr/share/man/man8")
    if m8 is not None and _child(m8, "update-ca-certificates.8.gz") is None:
        m8[7].append(_nd("update-ca-certificates.8.gz", _T_FILE, 0, 0, 1590, 0o100644, _CA_PKG_T))
    conf = d["conf"].encode()
    etc = _at(tree, "/etc")
    if _child(etc, "ca-certificates.conf") is None:
        etc[7].append(_nd("ca-certificates.conf", _T_FILE, 0, 0, len(conf), 0o100644, _CA_INST_T + 2.1, conf))
    _mkdirs(tree, "/etc/ca-certificates/update.d", t=_CA_PKG_T)
    _at(tree, "/etc/ca-certificates")[6] = _CA_INST_T + 2.0
    # /etc/ssl/certs = what update-ca-certificates made: name.pem -> the .crt, hash.0 -> name.pem, the bundle
    names = [ln[len("mozilla/"):] for ln in d["conf"].splitlines() if ln.startswith("mozilla/")]
    bundle = b"".join(moz[n] if moz[n].endswith(b"\n") else moz[n] + b"\n" for n in names if n in moz)
    t = _CA_INST_T + 3.0
    for k, (name, tgt) in enumerate(sorted(d["links"].items())):
        certs[7].append(_nd(name, _T_LINK, 0, 0, len(tgt), 0o120777, t + k * 0.004, None, tgt))
    certs[7].append(_nd("ca-certificates.crt", _T_FILE, 0, 0, len(bundle), 0o100644, certs[6], bundle))
    certs[4] = 16384


def _ca_md5sums(orig: bytes) -> bytes:
    out = []
    for ln in orig.decode("utf-8", "replace").splitlines():
        m, sep, rel = ln.partition("  ")
        if sep and rel in _CA_MD5:
            ln = f"{_CA_MD5[rel]}  {rel}"
        out.append(ln)
    return ("\n".join(out) + "\n").encode()


_PROC_FILES = {"interrupts": 0o100444, "kcore": 0o100400, "keys": 0o100444, "timer_list": 0o100400}


def _fix_proc(tree):
    pr = _at(tree, "/proc")
    if pr is None:
        return
    pr[7][:] = [c for c in pr[7] if c[0] != "config.gz"]
    for c in pr[7]:
        if c[0] in _PROC_FILES and c[1] != _T_FILE:
            c[1], c[5], c[4], c[7], c[8] = _T_FILE, _PROC_FILES[c[0]], 0, None, None
            if c[0] == "kcore":
                c[4] = 140737471594496
        if c[0] == "acpi" and c[1] == _T_DIR:
            c[4], c[5] = 0, 0o40555
    fw = _at(tree, "/sys/firmware")
    if fw is not None:
        fw[4], fw[5] = 0, 0o40755


_SUSPEND = ["fail", "failed_freeze", "failed_prepare", "failed_resume", "failed_resume_early", "failed_resume_noirq",
            "failed_suspend", "failed_suspend_late", "failed_suspend_noirq", "last_failed_dev", "last_failed_errno",
            "last_failed_step", "success"]
_CG_ROOT = ["cgroup.controllers", "cgroup.max.depth", "cgroup.max.descendants", "cgroup.pressure", "cgroup.procs",
            "cgroup.stat", "cgroup.subtree_control", "cgroup.threads", "cpu.pressure", "cpu.stat",
            "cpuset.cpus.effective", "cpuset.mems.effective", "io.cost.model", "io.cost.qos", "io.pressure", "io.stat",
            "memory.numa_stat", "memory.pressure", "memory.reclaim", "memory.stat", "misc.capacity"]
_CG_CHILD = ["cgroup.controllers", "cgroup.events", "cgroup.freeze", "cgroup.kill", "cgroup.max.depth",
             "cgroup.max.descendants", "cgroup.pressure", "cgroup.procs", "cgroup.stat", "cgroup.subtree_control",
             "cgroup.threads", "cgroup.type", "cpu.idle", "cpu.max", "cpu.max.burst", "cpu.pressure", "cpu.stat",
             "cpu.weight", "cpu.weight.nice", "cpuset.cpus", "cpuset.cpus.effective", "cpuset.cpus.partition",
             "cpuset.mems", "cpuset.mems.effective", "io.max", "io.pressure", "io.prio.class", "io.stat", "io.weight",
             "memory.current", "memory.events", "memory.events.local", "memory.high", "memory.low", "memory.max",
             "memory.min", "memory.numa_stat", "memory.oom.group", "memory.peak", "memory.pressure", "memory.reclaim",
             "memory.stat", "memory.swap.current", "memory.swap.events", "memory.swap.high", "memory.swap.max",
             "memory.zswap.current", "memory.zswap.max", "pids.current", "pids.events", "pids.max"]
_CG_RO = ("cgroup.controllers", "cgroup.events", "cgroup.stat", "cpu.stat", "cpuset.cpus.effective",
          "cpuset.mems.effective", "io.stat", "memory.current", "memory.events", "memory.events.local",
          "memory.numa_stat", "memory.stat", "memory.swap.current", "memory.swap.events", "memory.zswap.current",
          "pids.current", "pids.events", "misc.capacity", "memory.peak")
_CG_WO = ("cgroup.kill", "memory.reclaim")
_CG_DIRS = ["dev-hugepages.mount", "dev-mqueue.mount", "init.scope", "proc-sys-fs-binfmt_misc.mount",
            "sys-fs-fuse-connections.mount", "sys-kernel-config.mount", "sys-kernel-debug.mount",
            "sys-kernel-tracing.mount", "system.slice", "user.slice"]


def _cg_files(names, t):
    return [_nd(n, _T_FILE, 0, 0, 0, 0o100444 if n in _CG_RO else (0o100200 if n in _CG_WO else 0o100644), t)
            for n in names]


def _fix_cgroup(tree, b):
    cg = _at(tree, "/sys/fs/cgroup")
    if cg is None or _child(cg, "system.slice") is not None:
        return
    t = b + 0.9
    kids = []
    for name in _CG_DIRS:
        sub = []
        if name == "system.slice":
            try:
                for u in _sx().UNITS:
                    if u.get("kind") == "service" and u.get("sub") == "running":
                        sub.append(_nd(u["name"], _T_DIR, 0, 0, 0, 0o40755, b + float(u.get("at", 8)) + 0.3,
                                       _cg_files(_CG_CHILD, b + float(u.get("at", 8)) + 0.3)))
            except Exception:
                pass
        kids.append(_nd(name, _T_DIR, 0, 0, 0, 0o40755, t + 0.2, _cg_files(_CG_CHILD, t + 0.2) + sub))
    cg[7][:] = _cg_files(_CG_ROOT, t) + kids


def _fix_sys(tree, b):
    sysn = _at(tree, "/sys")
    if sysn is None:
        return
    if _child(sysn, "hypervisor") is None:
        sysn[7].append(_nd("hypervisor", _T_DIR, 0, 0, 0, 0o40755, b + 0.4))
    if _child(sysn, "power") is None:
        pw = []
        for name in sorted(POWER):
            pw.append(_nd(name, _T_FILE, 0, 0, 4096, 0o100444 if name == "pm_wakeup_irq" else 0o100644, b + 0.4))
        pw.append(_nd("suspend_stats", _T_DIR, 0, 0, 0, 0o40755, b + 0.4,
                      [_nd(n, _T_FILE, 0, 0, 4096, 0o100444, b + 0.4) for n in _SUSPEND]))
        sysn[7].append(_nd("power", _T_DIR, 0, 0, 0, 0o40755, b + 0.4, pw))
    # THP: 6.1 has no per-size (mTHP) dirs and no shrink_underused
    thp = _at(tree, "/sys/kernel/mm/transparent_hugepage")
    if thp is not None:
        thp[7][:] = [c for c in thp[7] if not c[0].startswith("hugepages-") and c[0] != "shrink_underused"]
    # DMI attributes are 4096-byte sysfs files; OCI sets the chassis asset tag
    dmi = _at(tree, "/sys/devices/virtual/dmi/id")
    if dmi is not None:
        for c in dmi[7]:
            if c[1] == _T_FILE:
                c[4] = 4096
                if c[0] == "chassis_asset_tag":
                    c[7] = b"OracleCloud.com\n"
                    c[9] = None
    _fix_cgroup(tree, b)
    # eth0 is the virtio-net device virtio0 on 00:01.0 (the virtio_net driver is bound there)
    pci = _at(tree, "/sys/devices/pci0000:00")
    p1, p3 = _child(pci, "0000:00:01.0"), _child(pci, "0000:00:03.0")
    v0 = _child(p1, "virtio0")
    old = _at(tree, "/sys/devices/pci0000:00/0000:00:03.0/virtio1/net/eth0")
    if v0 is not None and old is not None:
        net = _child(v0, "net") or _put(v0, _nd("net", _T_DIR, 0, 0, 0, 0o40755, b + 1.6))
        net[4] = 0
        for c in old[7]:
            if c[1] == _T_FILE:
                c[4] = 4096
        if _child(old, "device") is None:
            old[7].append(_nd("device", _T_LINK, 0, 0, 16, 0o120777, old[6], None, "../../../virtio0"))
        _put(net, old)
        p3[7][:] = [c for c in p3[7] if c[0] != "virtio1"]
        lk = _at(tree, "/sys/class/net")
        e = _child(lk, "eth0")
        if e is not None and e[1] == _T_LINK:
            e[8] = "../../devices/pci0000:00/0000:00:01.0/virtio0/net/eth0"
            e[4] = len(e[8])
    # MSI-X vectors = /proc/interrupts: virtio0 (net) 24-26 on 00:01.0, virtio2 27-30 on 00:03.0; 00:02.0 none
    for dev, irqs in ((p1, (24, 25, 26)), (p3, (27, 28, 29, 30)), (_child(pci, "0000:00:02.0"), ())):
        mi = _child(dev, "msi_irqs")
        if mi is None:
            continue
        tpl = mi[7][0] if mi[7] else None
        mi[7][:] = [_nd(str(i), _T_FILE, 0, 0, 4096, tpl[5] if tpl else 0o100444, tpl[6] if tpl else mi[6]) for i in irqs]


def fix_tree():
    try:
        from cowrie.core import honeyfs
        tree = honeyfs.get_tree()
    except Exception:
        return
    if getattr(fix_tree, "_done", None) is tree:
        return
    fix_tree._done = tree
    b = _boot_epoch()
    for f, args in ((_fix_lost_found, (tree,)), (_fix_run_dev, (tree, b)), (_fix_var_lib_systemd, (tree, b)),
                    (_fix_ca, (tree,)), (_fix_proc, (tree,)), (_fix_sys, (tree, b))):
        try:
            f(*args)
        except Exception:
            pass


# ------------------------------------------------------------------------------------------------ install
def _install():
    pd = _pd()
    sx = _sx()
    pd.R10_FILES["cpuinfo"] = proc_cpuinfo
    PD = pd.ProcDyn
    if not getattr(PD, "_hh_r12", False):
        PD._hh_r12 = True
        PD.contents = _patch_contents(PD.contents)
        PD._pidfile = _patch_pidfile(PD._pidfile)
        PD._piddir = _patch_piddir(PD._piddir)
        PD._kernel_extra = _patch_kernel_extra(PD._kernel_extra)
        pd._x_pidfile = _patch_x_pidfile(pd._x_pidfile)
        pd._static_pid_file = _patch_static_pid_file(pd._static_pid_file)
        pd.LIMITS[:] = [(n, str(NPROC), str(NPROC), u) if n in ("Max processes", "Max pending signals") else (n, s, h, u)
                        for n, s, h, u in pd.LIMITS]
    # memory totals everywhere
    sx.MEM_KB = _LiveMem()
    for mod, attr in (("fmtcmds", "MEM_TOTAL_KB"), ("binstubs", "MEM_TOTAL_KB")):
        try:
            setattr(__import__(f"cowrie.commands.{mod}", fromlist=[attr]), attr, MEMTOTAL)
        except Exception:
            pass
    try:
        from cowrie.commands import coreutils_extra as ce
        for c in vars(ce).values():
            if isinstance(c, type) and "MEM_TOTAL_KIB" in vars(c):
                c.MEM_TOTAL_KIB = MEMTOTAL
    except Exception:
        pass
    try:
        from cowrie.commands import top as topm
        topm.MEM_KB = _LiveMem()
        if not getattr(topm.Command_top, "_hh_r12", False):
            topm.Command_top._hh_r12 = True
            _patch_top(topm.Command_top)
    except Exception:
        pass
    try:
        from cowrie.commands import binstubs as bs
        if not getattr(bs.Command_htop, "_hh_r12", False):
            bs.Command_htop._hh_r12 = True
            _patch_htop(bs.Command_htop)
        bs.GETCONF.update({"_PHYS_PAGES": str(MEMTOTAL // 4), "_AVPHYS_PAGES": str(meminfo()["MemFree"] // 4),
                           "LEVEL1_DCACHE_SIZE": "65536", "LEVEL1_DCACHE_ASSOC": "2", "LEVEL2_CACHE_ASSOC": "16",
                           "LEVEL3_CACHE_SIZE": "16777216", "LEVEL3_CACHE_ASSOC": "16"})
        if "LEVEL1_ICACHE_ASSOC" in bs.GETCONF:
            bs.GETCONF["LEVEL1_ICACHE_ASSOC"] = "2"
        mods = bs.MODULES
        if any(m[0] == "kvm_intel" for m in mods):
            out = []
            for m in mods:
                if m[0] == "kvm_intel":
                    out.append(("kvm_amd", 155648, 0, "", "arch/x86/kvm", ""))
                    out.append(("ccp", 118784, 1, "kvm_amd", "drivers/crypto/ccp", "AMD Secure Processor driver"))
                elif m[0] == "kvm":
                    out.append(m[:3] + ("kvm_amd",) + m[4:])
                else:
                    out.append(m)
            mods[:] = out
    except Exception:
        pass
    try:
        cls = sx.Command_vmstat
        if not getattr(cls, "_hh_r12", False):
            cls._hh_r12 = True
            _patch_vmstat(cls)
        sx.Command_lscpu.run = _lscpu_run
    except Exception:
        pass
    # sysctl
    try:
        sx.SYSCTL.update({"kernel.threads-max": str(THREADS_MAX), "vm.min_free_kbytes": "45056",
                          "fs.epoll.max_user_watches": _SYSCTL_PROC["fs/epoll/max_user_watches"],
                          "fs.inotify.max_user_watches": "8192", "net.netfilter.nf_conntrack_max": "8192"})
        if "net.netfilter.nf_conntrack_buckets" in sx.SYSCTL:
            sx.SYSCTL["net.netfilter.nf_conntrack_buckets"] = "8192"
    except Exception:
        pass
    # tmpfs sizes (mount, findmnt, df, df -i, stat -f)
    sub = [("size=1995556k,nr_inodes=498889", f"size={UDEV_K}k,nr_inodes={UDEV_INO}"),
           ("size=405476k", f"size={RUN_K}k"), ("size=405472k,nr_inodes=101368", f"size={RUNUSER_K}k,nr_inodes={RUNUSER_INO}")]

    def _s(opt):
        for a, b in sub:
            opt = opt.replace(a, b)
        return opt
    try:
        sx.MOUNTS[:] = [tuple(_s(x) if isinstance(x, str) else x for x in m) for m in sx.MOUNTS]
    except Exception:
        pass
    try:
        from cowrie.commands import dfmount as dm
        size = {"/dev": UDEV_K, "/run": RUN_K, "/dev/shm": SHM_K, "/run/user/{uid}": RUNUSER_K}
        dm.FS[:] = [(a, b, c, size.get(b, d), e, _s(f)) for a, b, c, d, e, f in dm.FS]
        dm.INODES.update({"/run": (RUN_INO, dm.INODES.get("/run", (0, 812))[1]),
                          "/dev": (UDEV_INO, dm.INODES.get("/dev", (0, 452))[1]),
                          "/run/lock": (RUN_INO, dm.INODES.get("/run/lock", (0, 3))[1]),
                          "/dev/shm": (SHM_INO, dm.INODES.get("/dev/shm", (0, 1))[1])})
        if not getattr(dm, "_hh_r12", False):
            dm._hh_r12 = True
            orig_inodes = dm.inodes

            def inodes(target, fstype, size_k):
                if str(target).startswith("/run/user/"):
                    return (RUNUSER_INO, 4)
                return orig_inodes(target, fstype, size_k)
            dm.inodes = inodes
    except Exception:
        pass
    fix_klog()
    fix_tree()
    # lsmem / lsirq stubs: 1 GiB RAM and the same IRQ table as /proc/interrupts
    try:
        from cowrie.commands import binstubs as bs
        bs.NOARGS_OK["lsmem"] = ("RANGE                                  SIZE  STATE REMOVABLE BLOCK\n"
                                 "0x0000000000000000-0x000000003fffffff    1G online       yes   0-7\n\n"
                                 "Memory block size:       128M\nTotal online memory:       1G\nTotal offline memory:      0B\n")
        bs.NOARGS_OK["lsirq"] = _lsirq
    except Exception:
        pass
    # ps/top/htop %MEM = RSS / MemTotal (processes.json carries 4 GiB-era percentages)
    try:
        from cowrie.commands import fmtcmds as fm
        if not getattr(fm, "_hh_r12", False):
            fm._hh_r12 = True
            orig_bp = fm._build_procs

            def _build_procs(cmd, self_args):
                procs, me = orig_bp(cmd, self_args)
                for q in procs:
                    try:
                        q["mem"] = int(q.get("rss") or 0) * 100.0 / MEMTOTAL
                    except Exception:
                        pass
                return procs, me
            fm._build_procs = _build_procs
    except Exception:
        pass
    # cat: /proc/self/cmdline shows what was typed, not cat's internal "--"
    try:
        from cowrie.shell import procfs
        from cowrie.commands import r8cmds
        if not getattr(procfs, "_hh_r12", False):
            procfs._hh_r12 = True
            orig_argv = procfs.process_argv

            def process_argv(process):
                hv = getattr(process, "hh_argv", None)
                if hv is not None:
                    argv0 = getattr(getattr(process, "pp", None), "argv0", None) or process.comm
                    return [argv0, *hv]
                return orig_argv(process)
            procfs.process_argv = process_argv
            cat = r8cmds.Command_cat
            orig_start = cat.start

            def start(self):
                if getattr(self, "hh_argv", None) is None:
                    self.hh_argv = tuple(self.args)
                return orig_start(self)
            cat.start = start
    except Exception:
        pass
    try:
        from cowrie.shell.fs import HoneyPotFilesystem
        if not getattr(HoneyPotFilesystem, "_hh_r12", False):
            HoneyPotFilesystem._hh_r12 = True
            _patch_fs_getfile(HoneyPotFilesystem)
    except Exception:
        pass


_install()
