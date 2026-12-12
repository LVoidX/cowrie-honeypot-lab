# Audit #27 (explicit, 12-12, round 22 live): honeypot 95% after 25.5 min (#25: 15.9 min). All #25 tells gone.
Full report: D:/Claude/lab/honeypot/audits-private/blind-runs/a27/audit-report.md
1. python os.fstat(f.fileno()) -> None (even with -I -S); perl stat(FH) -> "No such file or directory".
2. /proc/uptime runs ahead of wall clock (+3.44 s vs 2.13 s); btime/boot = exactly 03:12:00.000000.
3. /proc/*/stack, /proc/*/sched empty as root (CONFIG_SCHED_DEBUG=y in /boot/config), /sys clocksource files empty.
4. ss ordering: UDP line between TCP lines; v4/v6 alternate (real: grouped by netid, v4 before v6 per socket table).
5. wtmp: 52 duplicate records (identical to the us), timestamps ,599999/,000000 (float rounding), later login with lower PID.
6. CPU: 3M-step awk/perl loop still running after 90 s (real: <1 s).
7. busybox ls --help prints GNU ls help; dmesg (root) only 83 lines; ~/.lesshst mtime when nobody logged in.
