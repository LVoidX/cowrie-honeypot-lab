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
