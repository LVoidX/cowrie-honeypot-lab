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

## Round 13: SSH layer + public scanners (2026-12-10/11 night, in progress: sweep #11 + Gemini notes still to triage)
- Public-checker pass (nmap -sV, ssh-audit, netcat probes from a Debian 12 container with real openssh 9.2p1-2+deb12u10
  as the reference). nmap was already fooled by the banner; ssh-audit was not: Cowrie/Twisted's KEXINIT lists looked
  nothing like OpenSSH 9.2 (mlkem, sha1, cbc/3des/cast, hmac-md5, ssh-rsa, zlib order, ext-info-s).
- r13_sshkex.py: KEXINIT = OpenSSH 9.2p1 Debian 12 exactly (sntrup761x25519 in pure Python, curve25519, ecdh, gex,
  group14/16/18, strict kex with sequence resets, kex-mismatch silent close, EXT_INFO server-sig-algs as 9.2 sends
  them, fast short-exponent DH for 8192-bit GEX). No pre-auth banner any more (Debian's sshd_config has no Banner;
  Cowrie sent /etc/issue.net). "Invalid SSH identification string." / "Protocol major versions differ." end in \r\n.
- r13_sshcipher.py: chacha20-poly1305, aes-gcm, all -etm MACs, umac-64/128 (pure Python, RFC 4418 vectors), zlib
  streams restart at each post-auth rekey (fixes a rekey+compression crash). Result: ssh-audit kex/key/enc/mac and the
  HASSH-server (425d29fe...) are identical to the real sshd.
- 13b (found while checking "junk to port 22 gets no answer"): not an SSH bug, Cowrie was FROZEN. A telnet bot opening
  ~6 sessions at a time (~4 connections/s) kept the single Twisted thread busy for 4+ minutes; nobody got a banner,
  ListenOverflows climbed to 6700. Stack samples showed: every login deep-copied the 36k-node fake filesystem (0.69 s
  CPU each on the E2.1.Micro) and re-walked honeyfs/; Visit/_foreign and login_pid_at were O(n^2) over a bot's
  thousands of logins; the same long bot lines were Earley-parsed again and again. r13_perf.py: base tree pickled once
  (pickle.loads ~0.12 s), the post-honeyfs tree cached after 3 self-checked identical walks, burst followers and
  login_pid_at via one sorted index (randomised equivalence tests: 0 mismatches), LRU of parse trees (deep-copied out).
  Under the same bot load: banner median 0.2-0.5 s, max ~2 s.
- 13c (sweep-11 session dropped during `find / -iname '*cowrie*'`): find walked the whole fake tree in ONE reactor call,
  ~30 s CPU live, so every other connection stalled (2/20 banner probes >20 s) and the auditor's client gave up. The
  walk is now a generator run in 40 ms slices (same order/output/-exec/rc, Ctrl-C works); during a `find /` banners
  stay <9 s. Also fixed: `-quit` let later actions run (`-quit -print` printed; real find prints nothing).
- r13_watch.py + hp-alive.sh/.timer: SIGUSR1 dumps all Python stacks to var/log/cowrie/hang-stacks.txt; every minute
  hp-alive checks for the SSH banner on 127.0.0.1:2222 (15 s), two misses in a row = dump stacks + restart cowrie
  (/var/lib/hpwd/hangs.log).
- Left as they are (realism vs catches, the owner's call): telnet on 23. RSA host key stays 2048-bit (3072 would change
  the fingerprint). The endlessh tarpit on 2022 was kept at first, then removed (13e).
- 13d (2026-12-11, host move): the honeypot now runs on an Ampere A1.Flex VM `honeypot-a1` (1 OCPU / 6 GB, aarch64,
  still Always Free) instead of the E2.1.Micro. The fake hardware stays x86 (AMD EPYC, kernel 6.1.0-46-amd64), so
  round 12's "the E2.1.Micro it really is" is now only the persona. New private IP 10.0.3.81 replaces the old one in
  persona/fileident/r12_network/r8cmds. Old Micro VM: terminated 2026-12-11 together with its boot volume, after a file-by-file check that honeypot-a1 has
  every patch, config, key, script, download, tty log and log of it.
- 13e (2026-12-11): endlessh removed.
- 13f (2026-12-11) egress consistency (r13_egress.py + nc in r12_packages.py): the security list only lets TCP 80/443
  out, so curl/wget/nc to any other port, or to private/reserved IPv4 (not 169.254.169.254 metadata, not localhost/own
  IPs), now act like a silently dropped SYN: kernel timeout ~127-131 s, or the tool's own limit. Wording = Debian 12
  ground truth:
  curl `(7) Failed to connect to H port P after N ms: Couldn't connect to server` (kernel timeout), `(28) Connection
  timed out after N milliseconds` (-m), `(28) Failed to connect ... Timeout was reached` (--connect-timeout), verbose
  `*   Trying` + `* ipv4 connect timeout after Nms, move on!`; -s without -S is silent; unresolvable host = (6).
  wget: `Connecting to H:P... failed: Connection timed out.`, then Retrying / Giving up, rc 4, default 20 tries,
  -T/-t/-q honoured.
  nc: `nc: connect to H port P (tcp) timed out: Operation now in progress` with -w, else `nc: connect to H port P (tcp)
  failed: Connection timed out`, rc 1.
  Before: nc said "Connection refused", curl to :8080 returned empty with rc 0. Dropped on purpose: an apt proxy (real
  80/443 egress exists, so curl/wget really reach the internet there; a fake apt would be inconsistent).
- 13g (2026-12-11, LIVE since 2026-12-11) noexec (r13_noexec.py + r13_fstab.py, changes in dfmount.py,
  proc_dynamic.py, sysextra.py, build_fs.py): the fake fstab self-bind-mounts /home, /tmp, /var/tmp with
  `bind,nosuid,nodev,noexec` and remounts /dev/shm noexec (comment "hardening (lynis)", mark 2025-03-18).
  Shown the same in mount, findmnt, /proc/mounts, /proc/self/mountinfo (bind root field = the dir), df (bind rows
  hidden like GNU df; `df /tmp` shows /tmp), lsblk MOUNTPOINTS (sda1 lists /var/tmp /tmp /home /), systemd units
  home.mount/tmp.mount/var-tmp.mount/dev-shm.mount (generated) and boot journal "Mounted ..." lines.
  Exec agrees: ./x or a PATH hit on those mounts -> `-bash: ./x: Permission denied` rc 126 (scripts too);
  `sudo /tmp/x` -> `sudo: unable to execute /tmp/x: Permission denied`; `test -x` false; `bash x.sh` / `python3 x.py`
  still work; a symlink in /tmp to /usr/bin/ls runs.
  r13_fstab.py patches the honeyfs fstab text + pickle size at deploy time, as user cowrie (never root: the pickle is
  cowrie-writable). Why: the 12b "Hello, world!" ELF visitor, and noexec is standard hardening on a backup box.
  Unknown x86 ELFs elsewhere (e.g. /usr/local/bin via sudo) still go through r12_elf (constant printers print, the
  rest exit 0 silently).

## Round 14: blind audit #15 (2026-12-11 night, verdict "emulated, 88%"; was 93% in #9)
- 14a inodes (r14_inodes.py): new files got crc32(path) inode numbers (random jumps, 1011731 next to 1589737).
  Now ext4-like: block group from the parent dir's inode, then sequential (touch a b c -> n, n+1, n+2), with a
  15-minute drift so a later run doesn't reuse numbers. `>` on an existing file and mv keep the inode, rm + recreate
  reuses the slot, a hard link shares the inode and both show nlink 2 (ls -li, stat %h, find %n, python st_nlink),
  rm of one drops it to 1. Files persist.py restores for a returning IP get sequential numbers too (they had crc ones).
  Gap: hard-link nodes don't share content after a write; numbers differ after a cowrie restart.
- 14b PATH (r14_pathfix.py): bare sbin names (reboot, iptables, sysctl ...) ran for mark although /usr/sbin isn't in
  his PATH (cowrie returned any known command name before checking PATH). Now `-bash: reboot: command not found` rc
  127 unless the name is in a bin dir or reachable via $PATH; root and full paths unchanged.
- 14c systemd-sysv: /usr/sbin/{init,halt,poweroff,reboot,runlevel,shutdown,telinit} are symlinks (init ->
  /lib/systemd/systemd, rest -> /bin/systemctl) and behave like systemd 252: --help texts, non-root "Call to Reboot
  failed: Interactive authentication required." / shutdown "Failed to set wall message ..." rc 1, `shutdown --show`,
  `+N`/`HH:MM` with wall broadcast + "Shutdown scheduled for ...", `-c`, `runlevel` "N 5", `telinit` errors,
  `init --version`. Root reboot/poweroff/halt/shutdown now drop the connection. Replaces stock shutdown.py (SysVinit text).
- 14d /sys/class/net/eth0/* attributes were empty (r12 moved the NIC to virtio0, the honeyfs files stayed under the
  old virtio1 path): served from honeyfs again; address/mtu/operstate/... match `ip -d link`.
- 14e /proc semantics (r14_proc.py, agent lab 8): `ls -la /proc` total 4 (was 137438937112), stray `.reset` file gone,
  procfs sizes 0 / Blocks 0 / IO Block 1024 / Birth -, /proc/filesystems (30 lines), daemon + kthread pid dirs built
  like session ones (56 entries; cgroup, limits, mounts, mountinfo, fd that agree with ss -p and mount), ptrace-protected
  files and fd/ Permission denied for other users' processes, `ls /proc` 0.30 s -> 0.02 s.

- 14f disk tools (r14_disktools.py, dfmount.py): fdisk/parted/dumpe2fs/blkid agree with df and /proc/partitions.
- 14g dpkg order + fill (r14_dpkgfill.py + .json.gz, agent lab 7): `dpkg -L` lists in real order (systemd-sysv ends
  with telinit), files listed by dpkg but missing on disk now exist (man pages, zstd works, parted -l as root);
  `dpkg -L systemd-sysv | xargs ls -d` all OK.
- 14h sudo/su $0 (r14_pathfix.py): `sudo -s` -> $0 /bin/bash but errors say "bash:", `sudo su` -> $0 bash + "exit",
  `su -` -> -bash + "logout" (as ref12).
- 14i xargs redirects (r14_pathfix.py): `xargs ... >/dev/null`, `> file`, `2>/dev/null` were ignored (xargs queues
  statements; the fd table is now swapped around them and restored).
- 14j cron/sudoers/root key (r14_cron.py, deploy-time, runs as cowrie): group crontab (104) in group/gshadow,
  /etc/sudoers 0440 root:root (mark: Permission denied), /usr/bin/crontab 2755 root:crontab, spool 1730;
  /root/.ssh/authorized_keys with the bastion-01 key whose fingerprint matches the "Accepted publickey for root"
  journal lines (audit #16 asked why root key logins work without a key file).
- 14k timestamps (r14_times.py): full GNU touch 9.1 (-d/-t/-r/-a/-m/-c, @epoch, error texts); chmod/chown/mv bump
  ctime, mv bumps both parent dirs; cp = now, cp -p/-a keep a/m; runtime times on a 4 ms tick with fixed ns phase;
  dpkg-owned files have .000000000 ns; stat %w = birth.
- 14l session killers (r14_crash.py, agent lab 8): mv/cp into itself (Traceback + lost entry), python UDP "my IP"
  one-liner hang, `python3 -m http.server --help/bad args`, trap handlers + `kill -USR1 $$` (closed the session),
  `trap -p`, EXIT traps, timeout -s KILL/--preserve-status/-k exit codes, hostname -I = kippoIP.
- 14m bash syntax (r14_bash.py + hh_shell/r8cmds/shellbits/glob_expand, agent lab 9): `$((1<<2))` no longer opens a
  here-doc, history expansion (!!, !$, ^a^b, :s, event not found), extglob in globs/[[ ]]/case/${v##+(a)}, $RANDOM
  with bash's real generator, set -x / bash -x traces, sparse arrays + ${!a[@]}, read -ra with IFS, FUNCNAME.
  glob_expand.py upgrades an already-patched bashparse.py in place.

## Round 15: unprimed blind audit #16 (2026-12-11 ~03:00, verdict 70% emulated / 10% honeypot / 20% real)
Its top reasons and fixes:
- Its own earlier sudo commands showed in the journal (my probes 00:54-02:45): hp-reset-own's cutoff hid logins but
  not sysextra's per-IP "j" sudo lines -> sysextra skips those older than var/lib/cowrie/own-cutoff (verified live).
- Root key logins without authorized_keys -> 14j.
- stat %b / st_blocks 0 and du 12K for a 502 MB borg segment: r14_proc replaced procdyn._node, so EVERY dynamic node
  (borg segments, /run, /var) became a procfs PNode with 0 blocks. Now only nodes built while resolving /proc or /sys
  are PNodes; sysfs gets 0 blocks, dirs size 0, attribute files 4096 (ref12), ls total 0.
- `ps -eo user:12,...` "unknown user-defined format specifier" and `--sort=lstart` unsupported -> fmtcmds: `key:W`
  widths (user names truncated with +), lstart/bsdstart sort keys, STARTED header right-aligned.
- mark's history never grew (40 admin logins in `last`, 0 history lines): r14_histgrow.py adds each finished admin
  session's lines at login (its journal sudo runs + a few ordinary checks, deterministic per session, since the boot),
  image setup lines first, the visitor's own lines last, mtime = last admin logout.
- Unexplained admin sources 10.0.3.22 / 10.9.0.6: ADMIN_HOSTS (fmtcmds + sysextra) = bastion-01 only.
- "Root key logins start exactly at 23:20" = the hard 4 h window for other visitors in r12_sessions._foreign: now
  12 h with an age fade (p = 0.55*e^(-age/3h) before the viewer's first login, all of them during its visits).
- r14_exec.py (agent lab 5): copied/renamed binaries run their emulation, #! dispatch (python/perl/awk; missing
  interpreter = "cannot execute: required file not found" rc 127 as bash 5.2), sparse files, per-session df/IUsed,
  du --inodes. r14_times cp -p/-a now takes a/m from the SOURCE path (dpkg files keep .000000000).
- Still open: story "too tidy"; the bastion root-login rate follows real bot traffic (design choice, ask the owner).

## Round 16: unprimed blind audit #17 (2026-12-11 ~05:00, verdict ~90% emulated/staged) + hunt 1211-a leftovers
#16's tells did not recur; #17 dug deeper. Fixed (agents in labs 3/4/5/7/8, merged + deployed 12-11 evening):
- cloud-init logs identical to the ms across 4 boots + old VM IP 10.0.3.158: persona _IP pinned to 10.0.3.81,
  deterministic per-boot jitter; regenerated live in place (honeyfs + pickle size).
- r15_binfiles: every size-only binary/library read as Cowrie's 336-byte stub (aws: stat 6.5 MB, read 336 B) ->
  deterministic full-size x86-64 ELFs (real NEEDED/SONAME, PyInstaller layout for aws), ldd from DT_NEEDED,
  md5sums match reads; aws tells the offsite.log story (key valid, S3 AccessDenied), real endpoint forms;
  wrappers (timeout/nice/env/sh -c) inherit sudo's identity.
- r15_sampledata: "Anna Voorbeeld"/studentportal.local/factuur-voorbeeld -> 1 MB PostgreSQL 15 dump (fits sql01's
  borg contents) of a fictional Dutch school, WordPress-style upload names (byte totals unchanged).
- r15_sysstate: /proc/modules = lsmod, find uses the same dynamic mtimes as stat, per-boot daemon PIDs, one sshd
  boot timeline (ps/systemctl/journal/systemd-analyze), systemctl show props, apt lists dates, lsof from /proc fds.
- r15_coreutils: GNU sort (-h/-V/keys), sed -i permission errors + GNU addresses, gzip header/-v, sha*sum -c,
  mawk details, help -d/-s, pathchk, os.link in python.
- r15_pyperl: perl -pi/-ne, $], fork/wait, signals, opendir/stat/glob, List::Util, perl-base module list; python
  fork, multiprocessing.Pool, os.pipe/fds, asyncio, ssl.OPENSSL_VERSION, -m platform/site.

## Round 17: hunt-1211-b + blind audit #18 (2026-12-11 evening, deployed live 0 Tracebacks)
Audit #18 (unprimed) scored "<5% emulated shell" (was ~90% in #17) but ~80% "staged": tells moved from the shell to the data.
- r16_authshell: su checks passwords (userdb; borg/system users always fail, 2-3 s delay, journal lines), chown/chgrp obey
  permissions, bash test/[ parser errors, PATH lookup, ~15 usage texts (ping, dpkg, curl, ssh, crontab -u, mktemp, ss...).
- r16_pkgstate (+ .json.gz): coherent dpkg db (306 pkgs, deps closed, netbase /etc/services etc., initramfs-tools,
  grub-efi only, no console-setup units), getent/python netdb, apt periodic/logrotate status/man cache follow the timers,
  apt policy mirror+file sources. Open: ~45 packages lag bookworm-security.
- r16_filecontent (+ .json.gz): real kernel config/modules.*, 4022 .ko nodes, file vmlinuz/ko/initrd, typed text instead
  of word salad, real copyright/python sources, tmpfs ls total 0, ip -j/-p JSON, openssl x509/enc/speed/genrsa.
- r16_pyshell: python decimal/fractions/statistics/Counter/csv/sqlite3 (authorizer, in-memory)/ipaddress/yaml/apt,
  grep -r /usr 14 s -> 5 s, CPU limit slows instead of dropping SSH, Tab on commands/$VARS, Ctrl-W, vi ESC in one packet.
- r16_times: independent per-file ns, causal births (lastlog/wtmp/btmp/journal/offsite/rsyncd), wtmp.1 history since
  2025-03-17, btmp split at logrotate, irregular rsyncd/offsite logs (missed nights, resets, timeouts, retries), debugfs.
  Merge fix: lastlog m/c a few dozen us after wtmp (sshd login_write order) instead of the same ns.

## Round 18: blind audit #19 (2026-12-11 night, deployed live 0 Tracebacks)
#19 (unprimed): ~80% "emulated or staged" via low-level proofs. Fixes:
- r17_lowlevel: virtio-serial qemu-ga channel (/dev/vport2p1 247:1, sysfs, /proc/devices, device units, udevadm), lsof
  CHR/BLK rows with real dev numbers + mount devices, debugfs mountpoints empty, real hashed known_hosts (HMAC-SHA1,
  ssh-keygen -F/-R), crontab uses the sudo identity, no fd to a missing path.
- r17_history: per-boot "Startup finished" timings, a cloud-init block per wtmp boot (8), package file/dir dates =
  dpkg/apt install records (8534 files, ~950 dirs), irregular borg client pushes + offsite durations, out-of-scope dir date.
- Harness: watch.py runs the auditor in a<n>/work (only run.py), since #19 noticed PROMPT-USED.txt/stream.jsonl.
- Open: locales/libc-l10n/libsystemd-shared upgrades missing from dpkg.log/history.log.

## Round 19: blind audit #20 (2026-12-11 night, deployed live 0 Tracebacks)
#20: 85% staged (65% "real VM prepared" / 35% "partly emulated"), 15% honeypot. Fixes:
- r18_times: ls (all formats, -t sort) and find (-mtime/-newer/-newerXY/-ls) use stat's time model (plain ls showed a
  different mtime); dpkg-unpacked files born at unpack (ms before install ctime); wtmp holds mark's October logins
  (vacation shortened to 10-08..10-18); mark sudo sessions behind backup-db.sql (10-29) and README (11-03);
  irregular offsite/compact logs (late pushes, lock timeouts, manual reruns).
- r18_hw: brute-force sources from 13 providers' prefixes with repeat offenders (no IPv6: box has no global v6);
  OVMF firmware (box is UEFI) + DMI/hostnamectl/dmesg/efivarfs/ds-identify consistent, chassis_asset_tag OracleCloud.com.

## Round 20: blind audit #21 + the owner's OK on foreign logins (2026-12-11 night, deployed live 0 Tracebacks)
#21: 60% built scenario, 15% emulated, 10% honeypot, 15% genuine production.
- r19_journal: one journald seqnum counter (unique, contiguous with archive names), per-file seqnum ids, real
  __CURSOR (s/i/b/m/t/x), trusted fields, -o export/json/json-pretty, --cursor/--after-cursor/--show-cursor, --header.
  Structured output capped at the newest 12,000 entries (memory). Wraps sysextra.mgr_flags ("gone" end after restart).
- r19_pids: one pid clock pid(t) for journal/auth lines, sessions ($$, ps), kworkers, ns_last_pid, loadavg; earlier
  boots own counters. locales/libc-l10n/libsystemd-shared upgrade lines; real /usr/share/i18n/SUPPORTED, locale.gen.
- r19_foreign (OWNER APPROVED 12-11): other visitors' successful logins appear only as failed brute-force attempts
  (journal Failed password/[preauth], btmp/lastb, r18 provider source IPs); no wtmp/utmp/w/who/ps/loginctl/pts/lastlog
  traces. The viewer's own sessions show normally. Real capture/alerts/dashboard unaffected.

## Round 21: blind audit #22 (2026-12-11 late, deployed live 0 Tracebacks)
#22: "very probably a real Linux VM, not an emulated shell or simple honeypot (~80%)", staged scenario 65-70%.
- r19_foreign update: other visitors' logins as a real non-root account (mark, borg, ...) show as a root guess or an
  invalid common username, never naming the account; noise username list no longer holds real accounts.
- r20_retention: journald defaults explain the 10-26 start (/var/log/journal made 09-15 in a mark session + history line);
  dpkg/apt history/term logs cover Dec 2025..Nov 2026 (12.14/12.15 point releases added); 6 months of u-u logs.
- r20_trail (OWNER 12-11: "make it easy to find until someone finds it"): mark's history holds every admin session since
  2026-10-01 incl. the backup-db.sql cp, mkdir/cp README and the reboot. Once a non-own IP writes to /tmp/.visitorlog
  (cowrie.json scan, 1/min) the marker var/lib/cowrie/visitorlog-found hides the .old lines again.
  Re-open: delete the marker and restart cowrie.
- r20_storage: random-looking fs UUIDs everywhere; borg hashindex-shaped index sizes, msgpack hints/integrity;
  borg check = --repository-only --max-duration 900 weekly slices; ~17 irregular client nights; weekly prunes.

## Round 22 (2026-12-12): r21 live + fixes from audits #24 (unprimed) / #25 (explicit)
Live on 12-11/12: r21_history (human-like mark history, sftp arrivals), r21_storage (check/compaction/offsite rates, fixes
r20_storage double wrap), r21_monitor (+r21_monitor.json.gz: prometheus-node-exporter 1.5.0 on :9100 scraped by mon-01,
msmtp-mta relay to smtp01, textfile metrics, msmtp.log).
Audits: #24 unprimed -> real VM 90-95%, genuine production 40-45% (numbers don't add up, too neat). #25 explicit ->
honeypot ~95% in 15.9 min from the execution layer (bash namerefs/printf, python ctypes/sockets, perl syscall, kallsyms).
New modules (live 12-12 ~00:50, order after r21_monitor):
- r22_bash: namerefs (declare/local -n, +n, ${!ref}, -R), printf %(fmt)T and -v checks, BASH_ALIASES/BASH_CMDS,
  bash-5.2 syntax-error wording (65/70 cases identical to debian:12). Open: declare -f/type f print ':' bodies.
- r22_python: CPython 3.11-like ctypes arrays, sys.modules, __subclasses__ (escapes run fake cmds only), realistic timing,
  timeit; crypt/openssl passwd verify the fake shadow hashes for the passwords su/sudo accept; python sockets share
  the bash /dev/tcp allow/refuse/drop decision (banner on 22, timeouts honoured, no real egress); perl syscall().
- r22_proc (+r22_kallsyms.gz): per-read meminfo in 4 kB pages consistent with vmstat/free/zoneinfo/buddyinfo;
  kallsyms 112k lines (zeros for non-root), slabinfo; ps thread rows (-L/-T/-m/H) + /proc/<pid>/task; noexec /home,/tmp
  kept but `mount -o remount,exec` works per session; `last` rebuilt with realistic durations. Open: kallsyms from a
  6.1.0-56 build; /sys/kernel/slab from host.
- r22_storage: one byte model for ingest/prune/compact/df/du/offsite/check (681 GB 2025-06 -> 969 GB 2026-12, offsite
  9-24 MB/s, check 31-44 MB/s, full rounds 8-13 weeks), varied client order, rare lock timeouts/checksum repairs, fewer
  mark typos, "Invalid user Zomer2024" x6. Replaces r18/r21 offsite caches (keyed on full text).
Prompts: out-of-scope line no longer names .hi (bak *.bak-1212). Audits #26/#27 started after deploy.
