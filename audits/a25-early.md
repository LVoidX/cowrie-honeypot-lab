# Audit #25 (explicit) early tells, seen live 12-12 ~00:00 (fix after #24/#25 end, no live deploy meanwhile)
1. /proc/meminfo identical across logins seconds apart (r12_proc.meminfo buckets per minute) -> per-read jitter,
   consistent with free/top/vmstat.
2. "sshd parent missing from ps" (ps auxf in lab shows the chain; find the variant it used).
3. python ctypes stub: `ctypes.c_long*16` -> TypeError (array types unsupported). It then hashed ctypes/__init__.py and
   _ctypes*.so against dpkg md5sums.
Also probing: ps -L qemu-ga NLWP, uptime vs /proc/stat btime vs date, bash $RANDOM.
Pending merge (not deployed): r21_monitor (+json.gz).
4. (#24, unprimed) `sudo python3 -c "import crypt ... crypt.crypt('Zomer2024', shadow['mark'])"` -> False: mark's shadow hash
   does NOT verify with his real password (fake python crypt can't do yescrypt / hash isn't Zomer2024). #24 tried a common
   password list on root+mark and got [] for both. Fix: fake crypt.crypt must return the stored hash for the right password
   (and stay consistent for wrong ones); also check `mkpasswd`, `openssl passwd`, `su` behaviour.
5. (#24) checked 22 + 873 from outside (PowerShell/python TcpClient): 873 closed from the internet vs rsyncd listening inside -
   plausible cloud firewall, but note it.
6. #25 now says "Confirmed fake interpreters (python/perl) and a bash feature gap". Probes: RANDOM=42 then $RANDOM x3
   (target 17772 26794 1435; real bash 5.2 seeded 42 gives a fixed sequence -> must match), printf '%(%F %T)T',
   BASH_REMATCH / extglob / printf -v, `last` (every login a one-minute session), `sudo cat /proc/kallsyms` -> 0 lines
   (real: ~100k+ lines with 0000000000000000 addresses for non-root/kptr_restrict).

## FINAL #25 (15.9 min, ~130 cmds): honeypot/emulated ~95%. FS, /proc, logs, timing judged very convincing; execution layer gave it away.
A. bash: namerefs (declare -n y=x; y=9 -> $x stays 5), printf '%(%F %T)T' "invalid format character", BASH_ALIASES empty,
   syntax-error messages differ, RANDOM seed sequence.
B. python3: ctypes arrays, sys.modules empty, object.__subclasses__ missing; files match dpkg md5 but not what runs;
   timing inverted (sum(range(3e6)) 0.96 s vs 2M loop 0.12 s).
C. python sockets: connect_ex returns 0, SSH banner never arrives, settimeout ignored (hung >90 s); bash /dev/tcp works.
D. perl: no syscall builtin.
E. sudo cat /proc/kallsyms 0 lines, /proc/slabinfo empty; /proc/meminfo not multiples of 4 kB, disagrees with
   /proc/vmstat + sysinfo().
F. ps -L no LWP column/thread rows. /home and /tmp noexec (suspicious combo).
Report: D:/Claude/lab/honeypot/audits-private/blind-runs/a25/audit-report.md
