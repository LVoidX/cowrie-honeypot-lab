# Hardening log: making the honeypot harder to detect

Every change made because something (a scanner, a bot, a blind audit) could tell this box is a honeypot.
One entry per round: what gave it away (the "tells"), and what was changed. Newest at the bottom.
Detailed notes per round are in the main README; the audit reports themselves are in `audits/`.

How the blind audits work: a fresh Claude session with no knowledge of the honeypot gets an SSH login
(the `mark` account, through `ssh-relay.py`) and a realistic task ("health audit of
bkp-node-04"). Its report says whether it trusts the box. The same prompt is reused every round.

| Round | Date | Trigger | Verdict |
|---|---|---|---|
| 1 | 2026-12-08 | Go-based scanner (shell self-test before using a box) | failed the test |
| 2 | 2026-12-08 | same scanner, `top -b -n 1` test | failed (vim "E82 buffer" text) |
| 3 | 2026-12-08 | Mirai-style loader (`/proc/[0-9]*` rival-killer + busybox droppers) | loader ran, killed nothing |
| 4 | 2026-12-10 | blind audit #1 | "very likely not a real server ... specifically Cowrie" |
| 5 | 2026-12-10 | blind audit #2 | report not kept |
| 6 | 2026-12-10 | blind audit #3 | report not kept |
| 7 | 2026-12-10 | blind audit #4 | "tampered with, or not a real ordinary Debian server"; noticeably less sure |
| 8 | 2026-12-10 | blind audit #5 (the owner) + 2 automated blind audits (a1 hand-off framing, a2 "is this a honeypot") | #5: "do not sign off, likely emulated"; a1 2% trust; a2 99% honeypot (both also read the visitorlog note, now out of scope in audit prompts) |

## Round 1: scanner shell self-test
Tells: `!` negation ("!: command not found"), no `shift`/`return` builtins, no sort/xargs/basename/dirname/
md5sum/sha256sum (exit 126), `which` listing every PATH match.
Fixes: bang_negation.py, shift_return.py, coreutils_extra.py (also sha1sum), which.py first-match fix.

## Round 2: scanner `top` test
Tells: stock `top` printed vim's "E82: Cannot allocate any buffer" (a known Cowrie fingerprint the scanner
greps for); `case` never matched mixed-quote patterns; `dash` was "Exec format error"; uptime/ps/top disagreed
across restarts; stock process list (VBoxService, mysqld, nginx); 2009 Debian lenny dmesg.
Fixes: case_quotes.py, a real procps `top`, dash = Cowrie's sh, fixed `boot_epoch`, realism/processes.json
(KVM Debian 12 process list), consistent /proc/meminfo, a 6.1-kernel dmesg.

## Round 3: Mirai-style loader
Tells: globs never expanded in arguments or `for` lists, tftp printed Python errors, /proc/<pid>/maps empty,
running a directory exited 127 instead of 126.
Fixes: glob_expand.py, busybox-style tftp errors, /proc/1/maps + /proc/969/maps, exit126.py.

## Round 4: blind audit #1
Tells: `type` missing, `$BASH_VERSION`/`$PPID` empty, `~` not expanded, /proc held only 2 PIDs, systemctl/ss/ip/
file missing, `cat /etc/fstab` empty, Cowrie's default /etc/passwd ("Phil California"), a non-root user could
list /root, mtimes all `2024-06-12 00:00`, planted-looking files in /root.
Fixes: a full persona (BorgBackup repository server, /srv/backup on sdb1, clients sql01/www01/nas01/smtp01);
build_fs.py + persona.py rebuild the fake filesystem from real Debian 12 packages with realistic timestamps;
Unix permissions for non-root (perms.py); new command modules: shellbits (bash builtins), fmtcmds (GNU ls,
procps ps, last/w/who), sysextra (systemctl, journalctl, ss, ip, stat, lsblk, file...), dfmount, sudofix
(real sudo with password).

## Round 5: blind audit #2
Tells: /proc/self and /proc/$$ didn't match the reading process, boot_id differed between tools, `grep -v '^#'`
broken, lsblk/tty wrong, `last` showed no earlier logins, /etc/rsyncd.conf missing.
Fixes: proc_dynamic.py, grep_fix.py (GNU grep 3.8 clone), lsblk/tty fixes, `last`/`lastlog` merged with the
viewer's own earlier logins, rsyncd config + log, /proc/partitions.

## Round 6: blind audit #3
Tells: 412 programs on disk said "cannot execute binary file: Exec format error"; relative symlinks didn't
resolve (mkfs.ext4 -> mke2fs "command not found"); /bin/dmesg ran Cowrie's bundled 2013 text; /dev had 15 entries.
Fixes: binstubs.py (every /usr/bin + /usr/sbin program: ~200 real emulations, the rest realistic stubs, plus
`aws`), relink.py (symlink resolution, emulation before canned text), /dev filled in (149 entries),
journal sshd PID = the ps session PID.

## Round 7: blind audit #4
Tells:
- same file, two inode numbers (`stat` vs `ls -i`, /bin vs /usr/bin); `file` gave different BuildIDs
- `hostname -f` / `-I` said "you must be root to change the host name"; `awk` printed nothing
- symlinks shown root-relative (`awk -> usr/bin/mawk`)
- wtmp 0 bytes while `last` listed ~100 logins; journal without those logins, borg client logins, cron.d jobs,
  failed logins or sudo; inconsistent session numbers; `journalctl --since` broken
- /proc/sys/kernel/pid_max and /proc/net/dev missing; RX only 96 MB in 36 days
- apt history with impossible version jumps; /etc/debian_version 12.5 next to base-files deb12u15
- 2024 kernel despite unattended-upgrades
- adm group member denied on /var/log/borg (root:adm 750)
- units "enabled" but missing from multi-user.target.wants; borg-check started at exactly 05:00:00
- rsyncd.log static (today missing); `df -i` 28M used inodes on a Borg store
- /etc/hosts comment "via wg0" with no wg0 interface
- every SSH session ended after exactly 5:00

Fixes:
- fileident.py: stat/file resolve symlinks; one inode function; BuildID from the real ELF note
- hostname with all options like inetutils 3.23; mawk.py: a real awk interpreter (mawk 1.3.4)
- textfix.py: `uniq -c`, `tee` writing content, `date -d`
- symlink targets rewritten the way dpkg ships them (`sh -> dash`, `awk -> /etc/alternatives/awk -> /usr/bin/mawk`)
- /proc/sys generated from the same table `sysctl` uses
- apt history as real `+deb12uN-1 -> +deb12uN` chains ending at the installed versions;
  debian_version follows base-files
- unattended-upgrades config excludes `linux-` (reason in a comment), explaining the old kernel
- `ls` honours supplementary groups
- the enabled units linked in the .wants folders
- realistic `df -i`; /etc/hosts comment matches the network
- SSH idle timeout instead of a fixed 5-minute session cap
- journal/log coherence: wtmp, logins, cron, borg clients, rsync log, failed logins, network counters
- `ifconfig` removed (net-tools isn't on Debian 12; its random MAC contradicted `ip`)

## Round 8: blind audits #5 + a1/a2 (system-state half)
- storage: `stat -f`, `df -i` and `stat %d/%D/%m` come from one mount table (dfmount.statfs); /sys/block + /sys/class/block
  on the virtio-scsi path (sda 2:0:0:0, sdb 2:0:0:1) with live stat counters, /proc/diskstats, /proc/self/mountinfo
- one kernel log (sysextra KERNEL_LOG) feeds `journalctl -k` and realism/dmesg.txt: QEMU Q35+ICH9 DMI, root UUID
  <root-uuid>.., sda/sdb, EXT4 sdb1, no ens3 rename; /proc/cmdline matches; jbd2/sdb1-8 + scsi_eh threads in ps
- /proc: loadavg/stat (btime, processes from the pid clock)/swaps/net/{tcp,udp,unix} (= ss)/maps/smaps/fd (0 1 2 255),
  random/boot_id (= journal) + uuid (new per read); /sys/class/net = lo + eth0 with advancing statistics; cpu0-1 only;
  DMI files; kvm_intel (no kvm_amd/ccp)
- borg: repos with real segment layout (data/N, BORG_SEG, index/hints/integrity/nonce, dynamic mtimes); borg logs in
  order with mtimes = last entry; offsite job shows in ps/ss while it runs; rsync tree for www01-static
- apt/dpkg/unattended-upgrades logs generated from one event list (rotated monthly); adduser non-system; README and
  root .bash_history match the borg setup (visitorlog pointer kept)
- sudo writes Debian journal lines (auth failure, N incorrect attempts, COMMAND, session opened/closed) to the
  visitor's ledger; ssh/sshd -V + banner = deb12u10 / OpenSSL 3.0.20; ping answers from the VCN gateway (0.2-0.5 ms)
- stat: Birth <= Modify, package files get install-time Change/Birth, relatime-style Access
- `ls link/` follows the link; df -i crash fixed (flag shadowed inodes())

## Round 8 (shell): a1/a2 shell tells
- Architecture: `patches/hh_shell.py` (installed to src/cowrie/shell/) holds the shell helpers (arrays stored in environ as
  `\x1e\x1fA` + `\x1f`-joined items, brace expansion, `${...}` operators, `[[ ]]`, jobs, PIPESTATUS/pipefail, history file,
  dynamic vars). `patches/shell_r8.py` patches bashparse/honeypot/protocol (versioned stamp: re-patches from `.orig-r8`
  when the file changes). `patches/r8cmds.py` holds the commands, subclassing stock/sysextra classes instead of editing them.
- Expansion: `{a,b}`/`{1..10..2}`/`{a..e}`, arrays (`a=(..)`, `a+=`, `${a[@]}`, `${#a[@]}`, `${!a[@]}`, declare -p),
  `${x:-} ${x:=} ${x#} ${x%} ${x/a/b} ${x^^} ${x,,} ${x:1:2} ${#x} ${!y}`, built-in arrays BASH_VERSINFO/GROUPS/FUNCNAME..,
  PIPESTATUS (also after simple commands), `$-` = himBHs, PPID/BASH_SUBSHELL/SHELLOPTS/BASHOPTS/PS1, unset/readonly rules
- `[[ ]]` keyword (only when `]]` follows on the line) with `=~` + BASH_REMATCH, globs, -v/-o etc.; `time`/`time -p`; `type`
- Builtins: set (-o table, flags, errors), unset -f/-v, history (persisted to ~/.bash_history, `unset HISTFILE` honoured),
  jobs/wait/fg/bg/disown with `cmd &` -> `[1] pid`, `$!`, `[1]+  Done` at the next prompt (not after `wait`), ulimit (-a table)
- bash/sh/dash: --version/--help, `-c cmd name args`, scripts with args, dash wording (`sh: 1: x: not found`, Illegal option)
- Commands: yes (bounded when piped), sleep (fractions/suffixes), gzip/gunzip/zcat (-l, -t, -f), zgrep, cat (all GNU flags,
  -A/-v notation), dd (operands, suffixes, coreutils stats), curl 7.88.1 (-sS, -f, -w, error (7)/(22) wording + exit codes),
  wget 1.21.3 (GNU option errors, -q silences errors, IP literal -> Connection refused, exit 4/8), find 4.9.0 (full
  expression parser, tests/actions incl. -printf/-exec/-delete), chmod -R actually recurses
- apply.sh: installs hh_shell.py, runs shell_r8.py, registers r8cmds after binstubs; the module-loop sed had a literal
  newline (only worked because older modules were already registered) -> fixed to an inline `\n`
- Known limits: `chmod -v/-c` print nothing; zgrep on several files has no `file:` prefixes; find -exec output comes after
  -print output; /dev/zero reads empty (devices); OpenSSL 3.0.20 (ssh -V) vs libssl3 3.0.11 package; no rotated *.gz logs
- follow-up (r8b): openssl package installed (from the verified Debian .deb) + `openssl` command (version = libssl3
  3.0.20-1~deb12u2 = ssh -V string, rand/dgst/passwd/enc -base64); libssl3+openssl and vim/vim-tiny/vim-common/vim-runtime
  step together in u-u history; /var/lib/dpkg/info/*.list/.md5sums/.conffiles generated from the real .debs (Contents
  index for the rest), missing package files added to the fs, status carries Conffiles; dpkg -L/-S read the .list files,
  dpkg -V/--verify checks md5sums + conffiles against what the fs serves, dpkg -p = "not available" (apt system);
  alternatives.log with content + monthly rotation, pager -> less, btmp.1 (last month); sudo prompt times out after
  5 min with "sudo: timed out reading password"

## Round 8 (python/perl/devices/kill/tmp) — 2026-12-10
- New modules (apply.sh loop + import check, before r8cmds): devices, killfix, persist, pyeval, perleval, pyperl.
- devices: /dev/urandom|random|zero give bytes, /dev/null empty, `> /dev/full` = ENOSPC write error, /dev/stdout|stderr|tty.
  (r8cmds' dd/cat load later and win; they serve device bytes too.)
- killfix: kill builtin as mark: EPERM on other uids, "No such process", kill -l/-L tables; /bin/kill procps wording;
  killall not installed (Debian minimal: psmisc absent).
- persist: /tmp, /var/tmp, /dev/shm, ~ persist per source IP for 24h (size-capped, var/lib/cowrie/hh-persist), parent
  dir mtimes bump. Visitor log `>> /tmp/.visitorlog` still yields cowrie.session.file_download (verified).
- python: `python`/`/usr/bin/python` = not found (127). python3/3.11 = pyeval, a pure AST interpreter (never host eval/exec):
  exact 3.11.2 banner/--version, REPL with `...` continuation, `_`, ^C KeyboardInterrupt, 3.11 tracebacks + SyntaxError
  carets, os/sys/subprocess/socket/pty/json/time..., os.system/subprocess -> fake shell, pty.spawn = exec bash,
  socket connect: external -> ~130 s then TimeoutError (or settimeout), localhost -> ConnectionRefused, files via ActorFS
  perms; `sum(range(n))` takes realistic time. Unknown pip modules -> ModuleNotFoundError. REPL input logged (cowrie.session.input).
- perl: own lexer/parser/interpreter (perleval): exact Debian 5.36 `perl -v`, -e/-E/-l/-n/-p/-a/-F/-M/-c, die/syntax-error
  wording + exit codes, @INC "Can't locate" for non-core modules, system/backticks/exec via fake shell, socket/IO::Socket
  revshells time out like a filtered egress (~130 s), ^C = 130.
- Limits: no `match` statement; urlopen doesn't fetch; >400k-step pure loops run until ^C; getpass echoes; perl -i no-op;
  os.system child errors use bash wording; pkill matches mark's own sshd (binstubs, not changed).

## Round 8b (2026-12-10 afternoon)
- `local` was a global assignment (f() { local d=x; }; f; echo $d -> x). New patches/local_scope.py: _call_function pushes a frame, `local` saves the caller value, function end restores/unsets. Found while replaying a Go-based emulation detector (92.118.39.x) and the "Flutter" dropper (dl.sh uses local inside functions).

## Round 9: blind audit #6 (2026-12-10, audit run by the owner, verdict 3% trust)
Three parallel agents (shell / filesystem / logs+system), each with its own files; notes folded in here.
- shell: process substitution `<( )`/`>( )` (/dev/fd/63..), `time` as a keyword (`time ( .. )`, `{ ..; }`, -p,
  TIMEFORMAT), whole line parsed before anything runs (bash error tokens), full bash 5.2 arithmetic (`(( ))`, `let`,
  `for ((;;))`), `$'..'`, `$(< f)`, assoc/indexed arrays + mapfile, `set -e/-u`, `declare -i/-l/-u`, `read -t/-a/-n/-d`,
  `;&`/`;;&`, any compound function body, $LINENO, coproc stub (new patches/hh_r9.py + shell_r9.py).
- filesystem: one view for ls/find/du/stat/python (new fsview.py): borg repos 2254 files / 0.95 TB everywhere, du+df
  agree; python os.stat = real stat_result (3.11 repr, _ns, blocks); birth <= mtime <= ctime, tools agree to the ns;
  every .gz passes gzip -t, dpkg.status.N.gz real; rsyncd.log totals = tree sum; xz-utils + dmidecode installed
  (xz/xzcat commands); process table fills the PID gap with kworkers + stock Debian services; /etc/issue.net present.
- logs/system: `last`/journal rebuilt from Cowrie's own logs (every earlier login of the visitor's IP, real source
  ports); journalctl --since/--until/-r/-n/-o/_UID/_COMM/-p/--list-boots/-b correct (stale cache fixed); `sshd -T`
  computed from sshd_config (+Include) over OpenSSH 9.2 defaults; one kernel story: image shipped 6.1.0-32, root
  upgraded to 6.1.0-46 on 2026-10-21 03:07 + reboot (uname, /proc/version, dmesg, /boot, grub, dpkg, apt agree);
  bait re-dated (AWS profile `backup-s3` eu-west-1 2025-03, wireguard-tools really installed 2025-06, no midnight mtimes).
- own traces: `hp-reset-own` (tools/hp-reset-own.py) wipes per-IP persisted files + shell history for our own IPs and
  sets var/lib/cowrie/own-cutoff; sysextra hides our own logins before that cutoff. Run it before every blind audit.
- known limits: coproc has no real pipes; sparse indexed arrays; `select`/`read -n 1` wait for a whole line; sudofix
  `du` counts dirs as 4096; sysextra caps segment reads at 2 MB.

## Round 10: blind audit #7 (2026-12-10 evening, fingerprinting prompt, verdict 97% honeypot)
- shell: GNU `env` (-i/-u/A=1 cmd; only exported vars reach children), `sh`/`dash` = real dash mode (no BASH_VERSION,
  dash error wording, no [[/arrays/$'..'/<( )/brace expansion, echo interprets escapes), loops on a fast path + the
  shell yields to Twisted every 40 ms (sessions never block each other), `time`/`times` CPU accounting tracks work,
  `hash` only for PATH lookups, real nanoseconds in `date +%N`, per-session fd/job registry (hh_r10.session_state).
- /proc + fs: GNU df 9.1 (all options, never-round free space, = stat -f = os.statvfs), e820 map adds up to MemTotal,
  /proc/stat measured-looking + consistent with /proc/uptime, loadavg thread count follows activity, ld.so runs
  programs + contiguous ASLR-randomised `ldd`, `/proc/$$/fd` + `ps --ppid` show fds and background jobs, shared live
  session registry (lowest free pts/N; tty/who/w/users/ls /dev/pts/ps/last agree across concurrent logins; another
  visitor's IP is shown as a stand-in admin address, never the real one), /run populated.
- python/system: full Linux `time` module, real-looking ctypes (CDLL(None).getpid()), resource/signal/threading/...,
  fast pure loops (2M-iteration sum 0.18 s, never host eval/exec, 20 s CPU cap, yields to the reactor), cloud-init
  identity for a debian-12-genericcloud image on OCI (resolv.conf 169.254.169.254 + oraclevcn search, /var/lib/cloud,
  cloud-init logs/units), getent hosts/ahosts, journalctl as non-adm = own journal + Hint, `seq` fast, login scan no
  longer blocks, canary surroundings de-staged (tokens unchanged, visitorlog trail untouched).
- 10b (loose ends): curl/wget to 169.254.169.254 emulate OCI IMDSv2 locally (403 without `Authorization: Bearer
  Oracle`, instance/vnics/identity docs that match cloud-init.log; v1 404; never proxied), one shared per-shell
  rlimit table (ulimit/prlimit//proc/self/limits/python resource agree), `time` charges python/perl CPU, real
  background jobs for sleep/tail -f/ping/yes/endless loops (jobs, kill %N, wait, fg, nohup).

## Round 11: blind audit #8 (2026-12-10 evening, fingerprinting prompt, verdict 97% honeypot, all-new tells)
- devices/streams (vstream.py): /dev/zero|urandom|yes|pipes no longer capped at 1 MiB (analytic/incremental counts and
  hashes, bounded memory); /dev nodes are real char/block devices in ls/stat/python/test/find; dd speeds + `time` and
  python's own clocks physically plausible; /proc/<pid>/maps built from the reading binary (path + inode match);
  /proc/pressure absent (PSI off); loadavg/top/ls /proc task counts agree; kworkers recycle.
- bash/python (hh_r11.py, pystd_r11.py): `<>`, `|&`, `{var}>`, `<&N`, read -u, bash's own /dev/tcp|udp semantics
  (never really connects), `timeout` kills + 124; 111 stdlib modules carry CPython 3.11 names, __file__ paths, S_ISCHR.
  Offsite S3 sync story now fails since Nov 4 (AccessDenied) instead of impossible nightly successes.
- sessions/logs: other visitors show with their real user/login/idle time behind a bastion address on the VCN
  (never their real IP), one shared PID counter, matching journal/ss/last/utmp entries; wtmp stable since Oct 26,
  `last -f`/`lastb -f`/utmpdump work; journal timestamps get deterministic jitter; grep no longer silently stops on
  big inputs; README toned down (trail pointer unchanged).
- 11b (realism review a9, first-look walkthrough: fooled ~15-20 commands, then 90%): MySQL-dump canarytoken REMOVED
  (owner's call; decoding its base64 showed canarytokens.com) - the dump is now an ordinary 0600 mysqldump with more
  tables; AWS key canary kept. Bot login bursts (several parallel root logins) now show as one foreign session.
  Per-IP history no longer doubles on every login. README explains the dates (OCI host move Oct 26, planned
  reboot Nov 4) and ends with a plain "old folder, check before deleting" line (trail unchanged).

## Round 12: sweep #10 (2026-12-10 night, known-honeypot breadth sweep, 86 indicators: 15 high / 37 medium / 34 low)
Six fixers in parallel, each with its own lab instance; every fix is a new module (r12_*.py, one line in apply.sh),
verified live with the sweep's exact commands, 0 Tracebacks outside restarts.
- sessions (r12_sessions.py): Debian login banner (uname line + motd + "Last login"), /run/motd.dynamic; other visitors'
  logins listed independently of the viewer's own sessions; procps `w` time format; loginctl, /dev/pts and
  coreutils-9.1 `who -a` agree with w/ps; chage as the user himself.
- builtins + packages (r12_packages.py): Cowrie's canned netstat/iptables/yum/ftpget/tftp gone (not installed on
  Debian 12); real apt/dpkg behaviour (frontend lock as a user, -s simulation, list --installed, --version), busybox
  1.35 consistent with dpkg, man pages, nc with its files, python deps of cloud-init importable, one OpenSSL version.
- user tools (r12_usertools.py): real `--help`/`--version` texts of 329 Debian 12 programs (captured from the real
  binaries in a lab container); passwd/useradd/adduser/chpasswd with Debian's messages; finger/dig/lspci not installed;
  ssh to localhost with the real host key fingerprint; scp usage; uname -p/-i.
- coreutils + shell grammar (r12_coreutils_shell.py): tar archives, xargs -n, shuf -i, rm -v paths, test -w as a user,
  hardlink protection, TZ, `date -d "next monday"`, echo -e escapes, stty follows the real window, perl POSIX::uname,
  readonly, coproc, select, enable -n, disowned jobs survive.
- /proc /sys hardware (r12_proc.py + r12_ca.json.gz): the box is now consistently the E2.1.Micro it really is (AMD EPYC
  7551, 2 threads/1 core, 1 GB) across /proc, free/top/vmstat/ps, lscpu, dmesg, lsmod, metadata service; process
  files, ca-certificates store (dpkg -V clean), cgroup/sysfs tree.
- network + timing (r12_network.py): curl/wget/rsync and bash /dev/tcp to local ports answer like the real services
  (sshd/rsyncd greetings, closed ports refused); ping/date/dd timings realistic; a CPU-budget bug that cut off
  sessions listing /var/log/borg fixed; job "Done" notices.
- 12b (live alert, 22:28 UTC): an operator (same OpenSSH 10.6 client + RSA key from two IPs) scp'd a 512-byte static
  x86-64 "Hello, world!" ELF, ran it and left after "Exec format error" - a classic "do uploaded binaries run" honeypot
  check. r12_elf.py: an x86 ELF run as ./file is read AS DATA by a tiny decoder (register loads + write/exit syscalls
  only); a program that only prints constant text prints it with its exit code, other x86 programs exit 0 silently,
  foreign architectures keep "Exec format error". Nothing is ever executed. Both of the bot's variants now print
  "Hello, world!".
