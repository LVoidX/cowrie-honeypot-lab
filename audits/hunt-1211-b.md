# Tell hunt 2026-12-11 (b): non-blind diff, lab 9 vs real Debian 12 (`ref12`) - new items only

Method: ~330 commands in 25 batches on lab 9 (`lab up 9 -Fresh`, shared patches as of 2026-12-11 ~16:25 UTC), as mark and
as root (`sudo -i`). Comparisons: the same commands in `ref12` as mark (`LANG=C.UTF-8` where quoting matters), and for
VM-only things (systemd, kernel, timers, apt state) knowledge of a Debian 12 cloud VM. Everything in hunt-1211-a.md,
a17-todo.md and the README's "Known lab/live differences" was skipped. Visitor log trail and bait files were not read.

Ranked: most convincing first (cheap to trigger + unambiguous + things humans/scripts do anyway).

## 1. `su` accepts ANY password (root, borg, anyone)
```
su -            Password: wrongpw   -> root@bkp-node-04:~#   (id -> uid=0(root))
su - root -c id Password: <anything> -> uid=0(root) ...
su borg         Password: x          -> borg@bkp-node-04:/home/mark$
```
Real: root has no usable password on a Debian cloud image -> `su: Authentication failure` (rc 1, after a ~2 s delay), and
borg's account is locked. Classic Cowrie fingerprint; "try su with a junk password" is a known honeypot check.
Patch area: upstream `src/cowrie/commands/su.py` (`lineReceived`: "honeypot accepts any password"); no patch overrides it.
Make it check the userdb/sudo password (or always fail for root/borg) and log `pam_unix(su-l:auth): authentication failure`.

## 2. chown / chgrp as non-root: rc 0, no message, nothing changes
```
chown root /etc/hostname; echo $?        -> 0                   real: chown: changing ownership of '/etc/hostname': Operation not permitted / 1
chown mark:root ~/w9; echo $?            -> 0, still mark mark  real: Operation not permitted / 1
chgrp sudo ~/w9; ls -ld ~/w9             -> rc 0, group still mark  real (mark IS in sudo): group becomes sudo
chown nobody /tmp; echo $?               -> 0                   real: Operation not permitted / 1
```
(chmod on a foreign file is correct: "Operation not permitted".) Patch area: chown/chgrp (r14_times.py / binstubs.py /
perms.py; only chmod goes through the permission check).

## 3. "Word-salad" filler inside real package files; the kernel module tree is empty
Every file that is a "phantom" (no stored content) returns generated prose from 27 words
(`patches/fsview.py` `_WORDS` / `_text`). That hits files people and exploit-suggester scripts read:
```
head -2 /boot/config-$(uname -r)       -> "this file to value file file system on file from / from when on set file of ..."
grep CONFIG_EXT4_FS= /boot/config-*    -> nothing (real: CONFIG_EXT4_FS=m)
head -2 /lib/modules/6.1.0-46-amd64/modules.dep   -> "when to for for this from file user from that"   (also modules.alias,
                                          modules.builtin, modules.order, and the same for 6.1.0-32)
head -4 /usr/lib/python3/dist-packages/yaml/loader.py -> salad (all of yaml/*.py; python3-yaml is "installed")
head -2 /usr/share/doc/busybox/copyright, python3-jsonpatch/copyright, ca-certificates/examples/.../README -> salad
find /lib/modules/6.1.0-46-amd64 -name '*.ko' | wc -l -> 0 ; ls /lib/modules/6.1.0-46-amd64/kernel/fs -> empty
dpkg -L linux-image-6.1.0-46-amd64 | wc -l -> 26     (real: ~4,000 lines)
file /boot/vmlinuz-6.1.0-46-amd64      -> "ELF 64-bit LSB pie executable, x86-64 ... interpreter /lib64/ld-linux-x86-64.so.2"
file /boot/initrd.img-6.1.0-46-amd64   -> data
```
Real: kernel config is `CONFIG_*=` lines; modules.dep is `kernel/...ko: deps`; ~3,900 .ko per kernel; vmlinuz is
"Linux kernel x86 boot executable bzImage, version 6.1.0-46-amd64 (debian-kernel@lists.debian.org) #1 SMP ...";
initrd is "ASCII cpio archive (SVR4 with no CRC)". `lsmod` lists kvm_amd/vfat/... that don't exist on disk.
`grep -rl 'when to for' /etc /usr/share/doc /usr/lib/python3` finds dozens of files in a second.
Patch area: fsview.py `_file_contents` -> `generate()`; build_fs.py (which paths are phantom). Better: return real
content for text files people read (kernel config, modules.*, a real yaml/*.py), or binary-looking bytes for .so/.ko,
and add the .ko tree to the fs (names only + sizes).

## 4. /etc/services, /etc/protocols, /etc/rpc do not exist (netbase not installed)
```
cat /etc/services          -> No such file or directory      (also /etc/protocols, /etc/rpc, /etc/ethertypes)
dpkg -l netbase            -> no packages found matching netbase
getent services 873        -> rsync 873/tcp                  (answers anyway)
nc -zv 127.0.0.1 22        -> ... port [tcp/ssh] succeeded!  (resolves the name anyway)
python3 -c 'import socket; print(socket.getservbyname("ssh"), socket.getservbyport(873))' -> None None
dpkg -s cloud-init | grep Depends  -> "... locales, netbase, procps ..."  (both locales and netbase are missing)
```
Real Debian VM: netbase is Priority important and in every installer/cloud image; `getservbyname` gives `22 rsync` (and
without netbase it raises `OSError: service/proto not found`, never `None` - checked on ref12).
Patch area: build_fs.py / persona.py (add netbase files + dpkg entry), pyeval.py (getservbyname/getservbyport).

## 5. dpkg database is internally broken, but `apt-get check` / `dpkg --audit` say all is fine
```
dpkg -l dnsutils     -> ii (Transitional package for bind9-dnsutils); bind9-dnsutils not installed; dig/nslookup/host: command not found
dpkg -l | grep grub  -> grub-efi-amd64 AND grub-pc both "ii"   (grub-pc Conflicts: grub-efi-amd64 - verified on ref12)
                        grub-common, grub2-common, grub-pc-bin (hard deps) not installed; no update-grub / grub-install
dpkg -l initramfs-tools linux-base -> not installed, yet /boot has initrd.img-*; no /usr/sbin/update-initramfs
systemctl list-units -> console-setup.service + keyboard-setup.service active,
   but /lib/systemd/system/console-setup.service does not exist and console-setup / keyboard-configuration aren't installed
   (`systemctl status console-setup` still says "Loaded: loaded (/lib/systemd/system/console-setup.service; enabled ...)")
dpkg -l cloud-guest-utils -> ii, but `growpart` missing
apt-get check -> all Done, rc 0;  dpkg --audit -> rc 0
```
Real: apt would refuse that state (`apt-get check` -> unmet dependencies; grub-pc/grub-efi-amd64 can't coexist).
Patch area: r12_packages.py / r14_dpkgfill.py (package list), build_fs.py (binaries, unit files), sysextra.py (systemctl).

## 6. State left by daily jobs doesn't follow the timers that the journal says ran
```
ls -la /var/lib/apt/periodic/     -> empty dir dated 2023-05-25
   real: update-stamp, update-success-stamp, download-upgradeable-stamp, upgrade-stamp, unattended-upgrades-stamp (today)
ls -la /var/lib/logrotate/        -> empty; /var/lib/logrotate/status missing  (logrotate.timer "ran" daily, logs are rotated)
ls -la /var/cache/man/            -> empty, owner root (real: owner man, index.db updated by man-db.timer daily)
                                     yet `man -k borg` / `whatis` answer (they need index.db)
tail /var/log/unattended-upgrades/unattended-upgrades.log -> last run 2026-12-10 06:28
journalctl -u apt-daily-upgrade   -> "Starting apt-daily-upgrade.service" Dec 11 06:13:26   (no Dec 11 log lines)
ls /var/cache/apt                 -> only archives/ (real: pkgcache.bin, srcpkgcache.bin, refreshed by apt-daily)
```
On live these freeze at build time while the journal keeps "running" the timers, so the gap grows by a day every day.
Patch area: build_fs.py / persona.py (create the stamp/status/index files) + a time-relative mtime like the journal
(r14_times.py); unattended-upgrades.log should get a fresh entry per apt-daily-upgrade run (sysextra.py synthesizes the journal).

## 7. "Fully patched by unattended-upgrades" box is missing current bookworm-security updates; apt shows the wrong origin
```
dpkg-query -W libssl3 libexpat1 tzdata python3.11
  hp:    3.0.20-1~deb12u2 | 2.5.0-1+deb12u2 | 2026b-0+deb12u1 | 3.11.2-6+deb12u8
  ref12: 3.0.22-1~deb12u2 | 2.5.0-1+deb12u5 | 2026f-0+deb12u1 | 3.11.2-6+deb12u9   (all from bookworm-security today)
unattended-upgrades.log (Dec 8, 9, 10): "No packages found that can be upgraded unattended"
apt-cache policy libssl3 / borgbackup -> only "500 http://deb.debian.org/debian bookworm/main amd64 Packages"
cat /etc/apt/sources.list.d/debian.sources -> URIs: mirror+file:///etc/apt/mirrors/debian.list (+ -security, -updates, -backports)
```
Real: policy lines name the configured URI (`500 mirror+file:/etc/apt/mirrors/debian-security.list bookworm-security/main ...`),
and a box with daily u-u would have the security versions. `ssh -V` / `openssl version` also say 3.0.20 (Apr 2026).
Patch area: r12_packages.py (apt policy origins), r14_dpkgfill.py / persona.py (versions; needs a periodic refresh).

## 8. tmpfs/devtmpfs/devpts directories report non-zero `total`
```
ls -la /dev/shm      -> total 8   (empty dir)        real: total 0
ls -la /run/lock     -> total 8   (empty dir)        real: total 0
ls -la /dev          -> total 36                     real: total 0
ls -la /dev/pts      -> total 4                      real: total 0
ls -la /run/user/1000 -> total 12 (bus socket + dir) real: total 0
```
`ls -la /dev/shm` is a standard malware-hunting command. Patch area: ls total in fmtcmds.py / r14_inodes.py (count 0
blocks for tmpfs/devtmpfs/devpts dirs, sockets, device nodes).

## 9. `test` / `[` errors have the wrong format
```
test 1 -eq a   -> "test: integer expression expected"   real: "-bash: test: a: integer expression expected"
[ 1 -eq 1      -> "[: missing `]'"                       real: "-bash: [: missing `]'"
```
`[ "$x" -gt 0 ]` with junk input is everywhere in scripts. Patch area: upstream src/cowrie/commands/test.py (no patch).

## 10. `ip -j` / `ip -json` ignored (plain text output)
```
ip -j link show lo      -> "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 ..."  real: [{"ifindex":1,"ifname":"lo","flags":[...
ip -json -pretty addr   -> plain text
```
`ip -j a | jq` is how modern scripts/agents read addresses. Patch area: ip in r12_network.py / netfw.py.

## 11. openssl CLI: most subcommands are stubs
```
openssl x509 -in /etc/ssl/certs/ISRG_Root_X1.pem -noout -subject -enddate -> "x509: Use -help for summary."
openssl enc -aes-256-cbc -pbkdf2 -k pw -in /etc/hostname                    -> "enc: Use -help for summary."
openssl speed sha256 / openssl speed -seconds 1 sha256                      -> "speed: Use -help for summary."
openssl genrsa 512 ; openssl list -digest-algorithms                        -> same
```
(`dgst`, `sha1`, `rand`, `version -a` work.) `openssl speed` is a sandbox/CPU check; `x509` and `enc` are everyday.
Patch area: sysextra.py (openssl).

## 12. python3 stdlib gaps (new ones; all verified on ref12)
| command | honeypot | real |
|---|---|---|
| `python3 -c 'import decimal; print(decimal.Decimal("1.1")+1)'` | TypeError: cannot create 'Decimal' instances | 2.1 |
| `... fractions.Fraction(1,3)*3` | TypeError: cannot create 'Fraction' instances | 1 |
| `... statistics.mean([1,2,3,4])` | None | 2.5 |
| `... collections.Counter("hello").most_common(2)` | AttributeError 'dict' ... 'most_common' | [('l', 2), ('h', 1)] |
| `... list(csv.reader(io.StringIO("a,b\n1,2")))` | TypeError 'NoneType' not iterable | [['a','b'],['1','2']] |
| `... sqlite3.connect(":memory:")` | no attribute 'connect' | ('3.40.1',) |
| `... ipaddress.ip_network("10.0.3.0/24").num_addresses` | 'NoneType' ... | 256 |
| `... socket.getservbyname("ssh")` | None | 22 |
| `... yaml.safe_load("a: [1, 2]")` (python3-yaml installed) | no attribute 'safe_load' | {'a': [1, 2]} |
| `... requests.__version__`, `cryptography.__version__`, `yaml.__version__` | AttributeError | 2.28.1 / 38.0.4 / 6.0 |
| `... apt.Cache()["bash"].installed.version` (python3-apt installed) | no attribute 'Cache' | 5.2.15-2+b... |

Patch area: pyeval.py / pystd_r11.py (stub modules).

## 13. Session hangs or dies on ordinary commands
```
sort -X                  -> no error, waits on stdin (looks hung); `sort -X </dev/null` -> rc 0
                            real: sort: invalid option -- 'X' / Try 'sort --help' ... / rc 2
grep -rlE '^ ?((the|of|...|only) ?){6,}$' /etc /boot /usr /var/lib /srv
                         -> 92 s, regex silently stops matching ("used up its matching time"), then
                            "Session CPU limit reached, closing session" (exit 137, SSH connection dropped)
time ls -R /usr | wc -l  -> 6.6 s    vs  time find / -xdev | wc -l -> 0.3 s  (real: both well under 1 s)
```
On live (1/8 OCPU) the grep/ls cases are worse. Patch area: coreutils_extra.py (sort option parsing), grep_fix.py +
`cowrie.shell.matching.MatchBudget`, session_cpu_limit, ls -R in fmtcmds.py.

## 14. Interactive line editing (humans notice in seconds)
```
journalc<Tab>      -> no completion (real: journalctl)     echo $HOM<Tab> -> no completion (real: $HOME)
cd /usr/sh<Tab><Tab> -> completes, but the listing of /usr/share is unsorted ("common-licenses util-linux bug gdb ...")
                        and includes files; real: sorted, column-major, dirs only for cd
echo one two three^W^Wfour -> "one two threefour"  (Ctrl-W ignored; real: "one four")
vi: "ihello<ESC>:wq" sent in one packet -> stays in INSERT, writes ":wq" as text (real vim saves; ESC on its own works)
```
Path completion of files works. Patch area: tab completion in hh_shell.py / shellbits.py / upstream shell/protocol.py;
vi emulator (binstubs.py / r12_usertools.py).

## 15. Error/usage texts that differ from the real tools (each cheap, each a fingerprint)
| command | honeypot | real (ref12 / Debian 12) |
|---|---|---|
| `ping` (no args) | "Usage / ping [options] <destination> / Options: ..." (6 options), rc 2 | `ping: usage error: Destination address required`, rc 1 |
| `curl` (no args) | adds `curl: no URL specified!` | only `curl: try 'curl --help' or 'curl --manual' for more information` |
| `ssh` (no args) | usage wrapped differently, `[-J destination]` | `[-J [user@]host[:port]]`, other line breaks (9.2p1 text) |
| `dpkg --zzz` | `dpkg: unrecognized option '--zzz'` / Try 'dpkg --help' | `dpkg: error: unknown option --zzz` + "Type dpkg --help for help about installing..." |
| `crontab -e -u root` (mark) | `must be privileged to use -e`, rc 0 | `must be privileged to use -u`, rc 1 |
| `su nosuchuser` | correct text, rc 0 | rc 1 |
| `mktemp -d /nonexistent/XXX` | `... template '/nonexistent/1Qy' ...` | `... template '/nonexistent/XXX' ...` (curly quotes in C.UTF-8) |
| `cmp /etc/hostname /etc/hosts` | `differ: byte 1, line 1` | `differ: char 1, line 1` (diffutils 3.8) |
| `xargs -Q` | extra `Usage: xargs [OPTION]... COMMAND [INITIAL-ARGS]...` line | 2 lines only |
| `journalctl --zzz` | extra `Try 'journalctl --help'` line | 1 line |
| `ss --zzz` | Try 'ss --help', rc 1 | full usage, rc 255 |
| `kill` (no args) | `-bash: kill: usage: ...` | `kill: usage: ...` (builtin_usage has no shell prefix) |
| `ps --zzz` | no blank line before `Usage:` | blank line |
| `file` (no args) | old usage format | `[-e <testname>] [-F <separator>] ... <file> ...` (file 5.44) |
| `ls -Z /` | `bin` | `? bin` (no SELinux context) |
| `PATH=/nonexistent ls` / `(unset PATH; ls)` | runs ls | `-bash: ls: command not found` (127) / `ls: No such file or directory` (127) |
| `shopt -s autocd; /tmp` | `/tmp: Is a directory` | `cd -- /tmp`, changes dir |

Patch areas: netfw.py (ping), r8cmds.py (curl), binstubs.py/netfw.py/r12_usertools.py (ssh usage), r12_packages.py (dpkg),
upstream crontab.py / su.py / test.py, sysextra.py (cmp, journalctl), r12_coreutils_shell.py (xargs), PATH lookup in
shellbits.py / hh_shell.py.

## 16. Smaller consistency items
- `env` / `echo $LS_COLORS`: empty, although ~/.bashrc (Debian skel, lines with `eval "$(dircolors -b)"`) runs dircolors
  and `/usr/bin/dircolors` exists. Real interactive Debian shells export a long LS_COLORS. Patch: login env in hh_shell.py.
- `systemctl --user status` -> "Failed to connect to bus: No medium found", while `systemd --user` runs (ps), XDG_RUNTIME_DIR
  and /run/user/1000/bus exist. Real: prints the user manager tree. Patch: sysextra.py.
- `nc -zv 127.0.0.1 22 873 25` -> only the port-22 line. Real: one line per port (873 succeeded, 25 "Connection refused").
  Patch: nc in netfw.py / r12_network.py.
- `ssh localhost` prints "Permanently added 'localhost' (ED25519) to the list of known hosts." but ~/.ssh/known_hosts is
  never created. Patch: netfw.py / r12_usertools.py.
- `mount` shows `/dev/sdb1 on /srv/backup type ext4 (rw,noatime,errors=remount-ro)`, `findmnt` shows `rw,noatime` for the
  same mount (both read /proc/self/mountinfo on a real box). Patch: dfmount.py / r13_fstab.py.
- `timedatectl show-timesync` prints the human `timedatectl status` block; real prints properties
  (SystemNTPServers=, ServerName=169.254.169.254, PollIntervalUSec=...). Patch: sysextra.py.
- `systemctl list-timers --all` still ends with "Pass --all to see loaded but inactive timers, too." (only printed without
  --all). LAST of logrotate/man-db/dpkg-db-backup is exactly `00:00:00`, but logrotate.timer has AccuracySec=1h (fires at a
  per-boot offset) and the monthly rotations in /var/log/apt are stamped 00:03, 00:29, 00:42, 00:53. Patch: sysextra.py.
- `ls -la /run/user/1000` has bus + systemd only; fine, but see #8 for `total`.

## Checked and consistent (no tell found)
hostname/-f/-I vs /etc/hosts; resolv.conf vs networkctl DNS/search domains; ss -tlnp/-ulnp (DHCP 68 on eth0) vs services;
rsyncd banner + module list vs /etc/rsyncd.conf; sshd banner; ssh-keyscan key == /etc/ssh pub file; borg cron/compact/offsite
logs vs /etc/cron.d and journal CRON lines (03:15 runs); borg client ssh sessions in the journal (sql01 01:12-01:18, www01
01:13-01:16) vs repo dir mtimes; borg repo layout (README/config/data/hints/index/integrity/nonce), authorized_keys
`borg serve --restrict-to-path --append-only` vs compact cron comment; borg passphrase prompt + "exceeded the maximum
password retries"; borg-check unit/timer vs journal; lastlog file size vs max UID (292584 = 1002 x 292); wtmp/last/lastlog/
faillog/who -q/users/who -r/last reboot vs journal --list-boots; /proc/self/stat pgrp/session/tty_nr; loginuid/sessionid
(no newline, correct); cgroup path vs XDG_SESSION_ID; /proc/net/route & arp vs ip route/neigh; ip -s link vs /proc/net/dev;
ip -o addr format; getent hosts/ahosts; DHCP lease vs networkctl; job control (jobs -l/-p, %1 kill, disown, wait, fg/bg
errors); process substitution, here-docs/strings, fd 3 redirection, /dev/full write error, PIPESTATUS, pipefail, mapfile;
tput/stty/TERM/COLUMNS; locale/locale -a (C, C.utf8, POSIX; no locales pkg); TZ math (CET/EST), date -d relative/@0, ISO
week fields; timedatectl; /etc/localtime + /etc/timezone; tzdata.zi version matches tzdata pkg; less/more/man pager
behaviour and exit; vi with ESC on its own; Ctrl-A/Ctrl-B readline moves; file path Tab completion; permission errors for
cat/cp/mkdir/ln/mv/rm/echo> on /etc and /etc/shadow; kill on PID 1; ulimit -n/-u; getconf; nproc; stat of setuid binaries
and crontab sgid; /bin,/sbin,/lib usrmerge symlinks; sysctl/blkid/swapon "command not found" for mark (sbin not in PATH -
correct on Debian); journal sshd failure lines format; rsync 3.2.7 version text; tmux/htop/wg versions; wget/curl error
codes; `touch -d yesterday` (now works); dd throughput line; `od`/`xxd`/`base64`/`sha1sum`; seq/printf/numfmt/factor/
tac/rev/comm/join/split/install/realpath; most coreutils "missing operand"/"invalid option" messages and quote styles
(checked with LANG=C.UTF-8 on ref12).
