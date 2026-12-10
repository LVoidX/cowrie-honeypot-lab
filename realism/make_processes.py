"""Generate realism/processes.json: the fake box's process list ([shell] processes in cowrie.cfg), used by
Cowrie's `ps` and by the patched `top` (patches/coreutils_extra.py). Stock cmdoutput.json lists
VBoxService, mysqld, ejabberd, nginx... = contradicts the KVM Debian 12 backup-server story.
VSZ/RSS in KiB (what real ps prints). COMM = the 15-char name top shows. Run: python make_processes.py"""
import json
import pathlib

MEM_TOTAL_KIB = 4054744
BOOT = "Oct21"  # = [honeypot] boot_epoch in cowrie.cfg (2026-10-21 03:12 UTC)

K = []  # kernel threads: (pid, stat, name, time)
for pid, stat, name, t in [
    (2, "S", "kthreadd", "0:00"), (3, "I<", "rcu_gp", "0:00"), (4, "I<", "rcu_par_gp", "0:00"),
    (5, "I<", "slub_flushwq", "0:00"), (6, "I<", "netns", "0:00"), (8, "I<", "kworker/0:0H-events_highpri", "0:00"),
    (10, "I<", "mm_percpu_wq", "0:00"), (11, "I", "rcu_tasks_kthread", "0:00"),
    (12, "I", "rcu_tasks_rude_kthread", "0:00"), (13, "I", "rcu_tasks_trace_kthread", "0:00"),
    (14, "S", "ksoftirqd/0", "0:11"), (15, "I", "rcu_preempt", "1:54"), (16, "S", "migration/0", "0:09"),
    (18, "S", "cpuhp/0", "0:00"), (19, "S", "cpuhp/1", "0:00"), (20, "S", "migration/1", "0:09"),
    (21, "S", "ksoftirqd/1", "0:08"), (23, "I<", "kworker/1:0H-events_highpri", "0:00"),
    (26, "S", "kdevtmpfs", "0:00"), (27, "I<", "inet_frag_wq", "0:00"), (28, "S", "kauditd", "0:00"),
    (29, "S", "khungtaskd", "0:01"), (30, "S", "oom_reaper", "0:00"), (32, "I<", "writeback", "0:00"),
    (33, "S", "kcompactd0", "0:00"), (34, "SN", "ksmd", "0:00"), (35, "SN", "khugepaged", "0:02"),
    (36, "I<", "kintegrityd", "0:00"), (37, "I<", "kblockd", "0:00"), (38, "I<", "blkcg_punt_bio", "0:00"),
    (39, "I<", "tpm_dev_wq", "0:00"), (40, "I<", "edac-poller", "0:00"), (41, "I<", "devfreq_wq", "0:00"),
    (43, "I<", "kworker/0:1H-kblockd", "0:03"), (44, "S", "kswapd0", "0:00"), (51, "I<", "kthrotld", "0:00"),
    (53, "I<", "acpi_thermal_pm", "0:00"), (55, "I<", "mld", "0:00"), (56, "I<", "ipv6_addrconf", "0:00"),
    (61, "I<", "kstrp", "0:00"), (67, "I<", "zswap-shrink", "0:00"), (68, "I<", "kworker/u5:0", "0:00"),
    (116, "I<", "ata_sff", "0:00"), (118, "S", "scsi_eh_0", "0:00"), (119, "I<", "scsi_tmf_0", "0:00"),
    (120, "S", "scsi_eh_1", "0:00"), (121, "I<", "scsi_tmf_1", "0:00"), (122, "S", "scsi_eh_2", "0:00"),
    (123, "I<", "scsi_tmf_2", "0:00"),
    (148, "S", "jbd2/sda1-8", "0:05"), (149, "I<", "ext4-rsv-conver", "0:00"),
    # round 8: the 2T backup volume (sdb1 on /srv/backup, mounted after sda1) has its own journal thread
    (161, "S", "jbd2/sdb1-8", "0:47"), (162, "I<", "ext4-rsv-conver", "0:00"),
]:
    K.append({"USER": "root", "PID": pid, "STAT": stat, "VSZ": 0, "RSS": 0, "TIME": t,
              "COMMAND": f"[{name}]", "COMM": name})

U = [  # user-space: (user, pid, stat, vsz, rss, tty, time, comm, cmdline)
    ("root", 1, "Ss", 167716, 12948, "?", "0:41", "systemd", "/sbin/init"),
    ("root", 187, "Ss", 49280, 15360, "?", "0:07", "systemd-journal", "/lib/systemd/systemd-journald"),
    ("root", 212, "Ss", 25740, 6400, "?", "0:02", "systemd-udevd", "/lib/systemd/systemd-udevd"),
    ("systemd-network", 341, "Ss", 17868, 8192, "?", "0:01", "systemd-network", "/lib/systemd/systemd-networkd"),
    ("systemd-timesync", 365, "Ssl", 90104, 6656, "?", "0:03", "systemd-timesyn", "/lib/systemd/systemd-timesyncd"),
    ("root", 382, "Ss", 6608, 2688, "?", "0:05", "cron", "/usr/sbin/cron -f"),
    ("messagebus", 383, "Ss", 9028, 4736, "?", "0:02", "dbus-daemon",
     "/usr/bin/dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only"),
    ("root", 388, "Ss", 25280, 7936, "?", "0:03", "systemd-logind", "/lib/systemd/systemd-logind"),
    ("root", 391, "Ssl", 157804, 3584, "?", "0:58", "qemu-ga", "/usr/sbin/qemu-ga"),
    ("root", 397, "Ss", 15428, 9472, "?", "0:01", "sshd", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"),
    ("root", 401, "Ss+", 5880, 1024, "tty1", "0:00", "agetty", "/sbin/agetty -o -p -- \\u --noclear - linux"),
    ("root", 402, "Ss+", 5940, 2048, "ttyS0", "0:00", "agetty",
     "/sbin/agetty -o -p -- \\u --keep-baud 115200,57600,38400,9600 - vt220"),
    ("root", 410, "Ss", 4612, 2560, "?", "0:00", "rsync", "/usr/bin/rsync --daemon --no-detach"),
    # round 9: Debian 12 ships unattended-upgrades' shutdown helper as a service (waits for the shutdown signal)
    ("root", 404, "Ssl", 109244, 21248, "?", "0:00", "unattended-upgr",
     "/usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal"),
]
P = []
for user, pid, stat, vsz, rss, tty, t, comm, cmd in U:
    P.append({"USER": user, "PID": pid, "STAT": stat, "VSZ": vsz, "RSS": rss, "TTY": tty, "TIME": t,
              "COMMAND": cmd, "COMM": comm})
P += K
# round 9: after five weeks up, the long-lived kernel workers that were respawned sit all over the pid range
# (kworkers come and go; the services above kept their boot-time pids)
for pid, name in [(431, "kworker/u5:1"), (612, "kworker/0:2H-kblockd"), (1187, "kworker/1:1H-kblockd"),
                  (4410, "kworker/u4:2-flush-8:16"), (9873, "kworker/1:0-mm_percpu_wq"),
                  (17266, "kworker/u4:1-ext4-rsv-conversion"), (24519, "kworker/0:0-cgroup_destroy"),
                  (30211, "kworker/1:2-events"), (30544, "kworker/0:1-events"), (31012, "kworker/u4:0-events_unbound")]:
    P.append({"USER": "root", "PID": pid, "STAT": "I", "VSZ": 0, "RSS": 0, "TIME": "0:00",
              "COMMAND": f"[{name}]", "COMM": name})
for p in P:
    p.setdefault("TTY", "?")
    p["CPU"] = 0.0
    p["MEM"] = round(p["RSS"] * 100 / MEM_TOTAL_KIB, 1)
    p["START"] = BOOT if p["PID"] < 1200 else ("Dec08" if p["PID"] < 20000 else ("Dec09" if p["PID"] < 30000 else "19:02"))
P.sort(key=lambda p: p["PID"])
out = pathlib.Path(__file__).with_name("processes.json")
out.write_text(json.dumps({"command": {"ps": P}}, indent=1), encoding="utf-8")
print(f"wrote {out} ({len(P)} processes)")
