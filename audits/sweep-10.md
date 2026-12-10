# Honeypot realism indicators: bkp-node-04 (203.0.113.10)

Audit run a10, 2026-12-10, 20:53–21:35 UTC. About 330 commands over 15 SSH logins as `mark`, all through `run.py`.
Target: a genuine Debian 12 OCI VM (bash 5.2.15, coreutils 9.1, procps-ng 4.0.2, python 3.11.2).
Every item below was observed directly. "Real" is what stock Debian 12 prints.

**Counts: 86 indicators. High 15, medium 37, low 34.**

Severity key: **high** means an ordinary user would plausibly notice in normal use. **Medium** means a careful checker would notice. **Low** means only a deliberate fingerprinter would notice.

What already works well (no action needed): bash expansion, arrays, `[[ =~ ]]`, `hash` table (including subshell semantics), `$?`, error messages for missing files, `/proc/self/exe`, `/proc/self/maps`, `/proc/net/tcp` listen backlogs, `ss`, `ip`, `journalctl`, `systemctl`, `hostnamectl`, `dpkg -s/-L/-S`, OCI IMDS v2, `sudo`, `lsblk`, `stat`, `ldd`, `vmstat`, `watch`, and job control for `kill %1`.

---

## A. Login and session (utmp/wtmp, banner)

1. **Login banner is missing the uname line and the "Last login" line.** (high)
   - Cmd: any SSH login.
   - HP: only the static `/etc/motd` text ("The programs included with the Debian GNU/Linux system…").
   - Real: pam_motd runs `/etc/update-motd.d/10-uname`, which exists on the box, so the banner starts with `Linux bkp-node-04 6.1.0-46-amd64 #1 SMP PREEMPT_DYNAMIC Debian 6.1.172-1 (2026-10-08) x86_64` followed by a blank line and the motd. sshd (PrintLastLog defaults to yes) then adds `Last login: Thu Dec 10 20:54:09 2026 from 198.51.100.7`.
   - Related: `/run/motd.dynamic` does not exist (`cat: /run/motd.dynamic: No such file or directory`), but pam_motd writes it on every login.

2. **A phantom root session appears just before each of our logins.** (medium)
   - Cmd: `w`, `who -a`, `last`, `utmpdump /var/log/wtmp`, `journalctl -u ssh`.
   - HP: every login is preceded, 15–45 s earlier, by `root pts/0 10.0.3.14` ("Accepted password for root from 10.0.3.14") lasting 00:00. Examples: 20:51/20:54, 20:58, 21:19:04, 21:31. The pattern is mechanical.
   - Real: an admin's session is not tied to the attacker's login time.

3. **`w` shows an idle time longer than the session has existed.** (medium)
   - Cmd: `w` at 20:54.
   - HP: `root pts/0 10.0.3.14 20:51 2:08m …`, which is 2 h 8 min of idle on a 3-minute-old login.
   - Real: IDLE is never more than now minus LOGIN@.

4. **The root session in utmp has no processes and no logind session.** (medium)
   - Cmd: `w` (root on pts/0), then `ps aux | grep -v ']$'`, then `loginctl list-sessions`.
   - HP: no root `sshd: root@pts/N` or `-bash` process. loginctl lists only `193 1000 mark pts/3`.
   - Real: each utmp USER_PROCESS entry has a live sshd/bash pair and a logind session.

5. **The pts numbering is inconsistent.** (low)
   - Cmd: `ls -l /dev/pts` while `w` showed only root on pts/0 and mark on pts/3.
   - HP: pts/0, 1 and 2 are all owned by root, but only pts/0 is in utmp. Our sessions jump between pts/0, 3 and 6. `/dev/pts/ptmx` is shown as `crw-rw-rw-`.
   - Real: the kernel hands out the lowest free pts. With `ptmxmode=000` (as `mount` shows), `/dev/pts/ptmx` is `c--------- 1 root root 5, 2`.

6. **`who -a` has no LOGIN lines for the gettys.** (low)
   - HP: shows only the boot, run-level and user lines.
   - Real: also prints `LOGIN tty1 … id=tty1` and `LOGIN ttyS0 … id=S0` for the agetty processes that `ps` shows.

7. **`chage -l mark` shows the wrong date and a truncated layout.** (medium)
   - HP: `Last password change : Mar 15, 2024`, `Password expires : never`, `Password inactive : never`, and nothing more.
   - Real: shadow field 3 is 20165, which is Mar 18, 2025 and comes after the box was built. Real output has 7 lines (Account expires, Minimum/Maximum number of days, warning).

8. **`history -c; history | wc -l` prints 0.** (low)
   - Real: 1, because the `history` command itself is recorded.

## B. Classic Cowrie command emulations (strongest tells)

9. **`netstat -tlnp` returns Cowrie's canned output.** (high)
   - HP: `Active Internet connections (w/o servers)`, then `tcp 0 0 *:ssh *:* LISTEN` and `tcp6 … [::]:ssh`, then an `Active UNIX domain sockets` section that includes `@/com/ubuntu/upstart` and `/var/run/acpid.socket`. Port 873 is missing and there is no PID/Program column.
   - Real: net-tools is not installed (dpkg has no net-tools, and `ls /bin/netstat` fails), so the answer is `-bash: netstat: command not found`. If it were installed, the header would be `(only servers)`, addresses would be numeric (`0.0.0.0:22`, `0.0.0.0:873`), there would be no unix section with `-t`, and there would be no upstart socket on Debian.
   - Also: `command -v netstat` gives `/bin/netstat` while `ls -l /bin/netstat /usr/bin/netstat` gives "No such file or directory". `ifconfig` is "command not found", which contradicts netstat being present.

10. **`iptables -L` reports version 1.4.14.** (high)
    - HP (as mark): `iptables v1.4.14: can't initialize iptables table 'filter': Permission denied (you must be root)` followed by `Perhaps iptables or your kernel needs to be upgraded.`
    - Real (Debian 12, iptables 1.8.9 nft): `iptables v1.8.9 (nf_tables): Could not fetch rule set generation id: Permission denied (you must be root)`. iptables is also not in `dpkg -l` here, so the honest answer is "command not found".

11. **`sudo iptables -L -n` output is garbled.** (medium)
    - HP: `ACCEPT tcp -- s anywhere anywhere tcp dpt:ssh` and `DROP all -- s anywhere anywhere`. The stray `s` is there, and `-n` is ignored.
    - Real: `ACCEPT tcp -- 0.0.0.0/0 0.0.0.0/0 tcp dpt:22`. A DROP-all rule with no ESTABLISHED rule would also break the rsync/curl traffic that demonstrably works.

12. **`apt install -y nmap` (as non-root) fakes an install.** (high)
    - HP: `Processing triggers for man-db ...`, `Setting up y (1.10-2) ...`, `Setting up nmap (1.23-9) ...`. The `-y` is parsed as a package. Afterwards nmap is still "command not found" and `dpkg -l nmap` finds nothing.
    - Real: `E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)` and `E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?`

13. **`sudo apt-get install -s nmap` treats `-s` as a package.** (high)
    - HP: `Setting up s (0.13-1) ...` and `Setting up nmap (0.36-1) ...`. The version numbers change between calls.
    - Real: a simulation that lists `Inst nmap-common …`, `Inst nmap …` and `Conf …` lines and changes nothing.

14. **`yum` works on Debian.** (high)
    - HP: `Loaded plugins: changelog, kernel-module, ovl, priorities, tsflags, versionlock`.
    - Real: `-bash: yum: command not found`.

15. **`busybox` reports Cowrie's version.** (high)
    - HP: `BusyBox v1.20.2 (Debian 1:1.20.0-7) multi-call binary.`
    - Real: Debian 12 ships busybox 1:1.35.0-4+b3 (`BusyBox v1.35.0 (Debian 1:1.35.0-4+b3) multi-call binary.`). It is also not in `dpkg -l` here, so the consistent answer is "command not found".

16. **`ftpget` exists.** (high)
    - HP: `BusyBox v1.20.2 (2016-06-22 15:12:53 EDT) multi-call binary.`
    - Real: `-bash: ftpget: command not found`.

17. **`tftp` prints a Python argparse usage line.** (high)
    - HP: `usage: tftp [-h] [-c C C] [-l L] [-g G] [-p P] [-r R] [hostname]`
    - Real: `-bash: tftp: command not found`.

18. **`passwd -S` and `sudo passwd -S mark` prompt for a new password.** (high)
    - HP: `Enter new UNIX password:` and then the session hangs. That old-style prompt is also not what Debian 12 prints.
    - Real: `mark P 03/18/2025 0 99999 7 -1` (as root for any user; as mark only for mark).

19. **`useradd`, `sudo useradd -s`, `adduser` and `chpasswd </dev/null` all give the same message.** (high)
    - HP: `adduser: Only one or two names allowed.` for all four.
    - Real: `useradd` alone prints its Usage block. `useradd -s` prints `useradd: option requires an argument -- 's'` and usage. `adduser` alone prints `adduser: Only root may add a user or group to the system.` (as non-root). `chpasswd` as non-root prints `chpasswd: Permission denied.` or a PAM error.

20. **`finger` exists.** (medium)
    - HP: `Login Name Tty Idle Login Time Office Office Phone`.
    - Real: `-bash: finger: command not found`. finger is not installed in Debian cloud images.

21. **`touch --help` and `touch --version` create files.** (high)
    - HP: creates empty files `~/--help` and `~/--version`, which then show up in `ls -la ~`.
    - Real: prints the help/version text and creates nothing.

22. **`mktemp --version` and `mktemp --help` create temp files.** (medium)
    - HP: prints `/tmp/tmp.gg2ibGMkwu` and `/tmp/tmp.ZlCarVFogH` and creates them.
    - Real: `mktemp (GNU coreutils) 9.1` / `Usage: mktemp [OPTION]... [TEMPLATE]`.

23. **`nohup --version` runs as a command.** (medium)
    - HP: `nohup: ignoring input and appending output to 'nohup.out'` and creates `~/nohup.out`.
    - Real: `nohup (GNU coreutils) 9.1`.

24. **`dig` with no arguments prints a fake usage line.** (medium)
    - HP: `usage: dig <hostname>`.
    - Real: `dig` with no arguments queries the root servers (`; <<>> DiG 9.18.x-1~deb12u1-Debian <<>>`). Also, `dnsutils` is in dpkg but `dpkg -S /usr/bin/dig` says "no path found", and `host` and `nslookup` (same package) are "command not found".

25. **`lspci` shows an AMD desktop chipset.** (medium)
    - HP: `00:00.0 Host bridge: Advanced Micro Devices, Inc. [AMD] RS880 Host Bridge` and `00:11.0 SATA controller: … SB7x0/SB8x0/SB9x0`.
    - Real: this conflicts with DMI (`Standard PC (Q35 + ICH9, 2009)`), with `/sys/bus/pci/devices`, which has `0000:00:1f.0/1f.2/1f.3` (ICH9 slots, no 00:11.0), and with the Intel CPU. A Q35 guest shows `00:00.0 Host bridge: Intel Corporation 82G33/G31/P35/P31 Express DRAM Controller`, `00:1f.2 SATA controller: Intel Corporation 82801IR/IO/IH (ICH9R/DO/DH) 6 port SATA Controller [AHCI mode]`, virtio devices, and so on.

26. **`ssh localhost` shows a host key fingerprint that does not match the real key, and ignores its options.** (medium)
    - Cmd: `ssh -o BatchMode=yes -o StrictHostKeyChecking=no localhost true`.
    - HP: `The authenticity of host 'localhost (127.0.0.1)' can't be established.` followed by `ED25519 key fingerprint is SHA256:Qm4bX0tq0yFz7Cw3s8m3T5v1H6k8pN2rJd9LwYxE1aU.`, then it waits for input.
    - Real: `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` gives `SHA256:OBvQB6QcnMb+qriYA1JhMi57EX2ccSTaZQJVoJLOiaQ`. With these options ssh prints `Warning: Permanently added 'localhost' (ED25519) to the list of known hosts.` and then `mark@localhost: Permission denied (publickey,password).` without prompting.

27. **`scp` with no arguments hangs.** (medium)
    - HP: no output; it waits until Ctrl-C.
    - Real: prints `usage: scp [-346ABCOpqRrsTv] [-c cipher] [-D sftp_server_path] …` immediately and exits 1.

## C. coreutils and util-linux behaviour

28. **`tar czf` cannot create an archive.** (high)
    - Cmd: `tar czf /tmp/t.tgz /etc/hostname`.
    - HP: `tar: /tmp/t.tgz: Cannot open: No such file or directory` and `tar: Error is not recoverable: exiting now`.
    - Real: `tar: Removing leading '/' from member names`, and the archive is created. `tar tzvf` then lists `-rw-r--r-- root/root 16 2025-03-15 08:13 etc/hostname`.

29. **`xargs -n1` does not split its input.** (high)
    - Cmd: `echo 'a b' | xargs -n1`.
    - HP: `a b`.
    - Real: `a` and `b` on separate lines.

30. **`shuf -i 1-3` fails.** (medium)
    - HP: `shuf: invalid input range: ‘’` and 0 lines of output.
    - Real: a permutation of 1, 2 and 3.

31. **`rm -v` prints the basename instead of the path given.** (medium)
    - Cmd: `rm -v /tmp/zz1`.
    - HP: `removed 'zz1'`.
    - Real: `removed '/tmp/zz1'`.

32. **`test -w /etc/passwd` is true for mark.** (medium)
    - Cmd: `test -w /etc/passwd && echo w || echo notw`.
    - HP: `w`.
    - Real: `notw`, because the file is 0644 root:root. (Writing to it does correctly fail with "Permission denied".)

33. **A hard link to a root-owned file succeeds even though protected_hardlinks is 1.** (medium)
    - Cmd: `ln /etc/hostname /tmp/hl`.
    - HP: succeeds and creates `-rw-r--r-- 1 root root 16 … /tmp/hl`, which mark then cannot remove. `/proc/sys/fs/protected_hardlinks` is `1`.
    - Real: `ln: failed to create hard link '/tmp/hl' => '/etc/hostname': Operation not permitted`.

34. **`--version` and `--help` are broken across coreutils.** (medium; one item, many commands)
    - Cmd: `X --version | head -1; X --help | head -1`. Real is always `X (GNU coreutils) 9.1` and `Usage: X …`.
    - `cp`, `mv`: `Unrecognized option` for both.
    - `rm --version`, `head`, `tail`, `tr`, `mkdir`: `X: invalid option -- 'version'` (and `-- 'help'`).
    - `rmdir`: `rmdir: failed to remove '--version': No such file or directory`.
    - `chmod --version`: `chmod (GNU coreutils) 8.25`, the wrong version.
    - `base64 --version`: `base64 (GNU coreutils) 8.21`, the wrong version.
    - `sort`, `uniq`, `md5sum`, `sha256sum`: `--version` hangs reading stdin (90 s until Ctrl-C).
    - `od`, `tac`, `nl`: read stdin. `od` prints `0000000`.
    - `split` (both), `paste/shuf/numfmt --help`, `chown` (both): no output at all.
    - `uname --version`: `uname: unrecognized option '--version'`.
    - `sleep --version/--help`: blank lines.
    - `seq --help`: `seq: invalid option -- 'h'`.
    - `truncate --help`: `truncate: you must specify either '--size' or '--reference'`.
    - `basename --version`: prints `--version`. `dirname --help`: prints `.`.
    - `readlink`, `realpath`, `comm`: `missing operand`. `stat --help`: `stat: missing operand`. `join --help`: `join: missing operand`. `install --help`: `install: missing file operand`.
    - `nproc --help`: `2`. `whoami --help`: `mark`. `who --help`: the session list. `users --help`: `mark`.
    - `timeout --help`, `sync --help`: `unrecognized option '--help'`. `nice --help`: `invalid option -- '-'`. `stty --version/--help`: `invalid argument`.
    - `tar --version`: ``tar: You must specify one of the `-Acdtrux' options`` (real: `tar (GNU tar) 1.34`).
    - `lsof -v`: `invalid option -- 'v'` (real: lsof 4.95.0 revision info).

35. **`rm` with no operand has no full stop in the hint line.** (low)
    - HP: `Try 'rm --help' for more information`.
    - Real: `Try 'rm --help' for more information.`

36. **`uname -p` and `uname -i` print `x86_64`.** (low)
    - Real (Debian): `unknown` for both.

37. **`TZ` is ignored by `date`.** (medium)
    - Cmd: `TZ=Europe/Amsterdam date`.
    - HP: `Thu Dec 10 21:32:19 UTC 2026`.
    - Real: `Thu Dec 10 22:32:19 CET 2026`. Also `TZ=XYZ date` should show `XYZ`.

38. **`date -d 'next monday'` is rejected.** (low)
    - HP: `date: invalid date ‘next monday’`.
    - Real: `Monday`.

39. **`echo -e '\0101'` prints the wrong character.** (low)
    - HP: `A1` for `echo -e '\x41\0101'`.
    - Real: `AA`, because `\0nnn` is an octal escape.

40. **`printf --version` and `printf --help` print their arguments.** (low)
    - HP: `--version--help`.
    - Real (bash 5.2): `-bash: printf: --version: invalid option` followed by `printf: usage: printf [-v var] format [arguments]`. `printf --help` prints the builtin's help text.

41. **`stty` reports a different terminal size from the shell.** (medium)
    - HP: `stty size` gives `24 80` and `stty -a` gives `rows 24; columns 80`, but `$COLUMNS $LINES` is `200 50` and `tput cols` is `200`. The pty was requested at 200x50.
    - Real: all three agree (`50 200`).

42. **`perl -MPOSIX -e 'print POSIX::uname()'` prints an array reference.** (low)
    - HP: `ARRAY(0x55d0003f5b40)`.
    - Real: `Linuxbkp-node-046.1.0-46-amd64#1 SMP PREEMPT_DYNAMIC Debian 6.1.172-1 (2026-10-08)x86_64`.

## D. Shell (bash builtins and grammar)

43. **`readonly` is not enforced.** (medium)
    - Cmd: `readonly R=1; R=2; echo $R`.
    - HP: `2`.
    - Real: `-bash: R: readonly variable` and then `1`.

44. **`coproc` causes a syntax error.** (low)
    - Cmd: `coproc { echo co; }; read -u ${COPROC[0]} x; echo $x`.
    - HP: ``-bash: syntax error near unexpected token `}'``.
    - Real: `[1] <pid>` and then `co`.

45. **`select` causes a syntax error.** (low)
    - Cmd: `select x in a; do break; done <<< 1; echo sel=$x`.
    - HP: ``syntax error near unexpected token `do'``.
    - Real: prints `1) a` and `#? `, then `sel=a`.

46. **`enable -n echo` has no effect.** (low)
    - HP: `type echo` still prints `echo is a shell builtin`.
    - Real: `echo is /usr/bin/echo`.

47. **A disowned background job disappears from `ps`.** (low)
    - Cmd: `sleep 20 & disown; ps -o pid,stat,cmd --ppid $$`.
    - HP: only the `ps` line.
    - Real: `sleep 20` is still listed as a child of the shell.

## E. /proc and /sys

48. **`/proc/partitions` is empty.** (medium)
    - Real: a `major minor #blocks name` header and lines for sda, sda1, sda14, sda15, sdb, sdb1 (and loop0–7).

49. **`/proc/net/route` is empty.** (medium)
    - Real: an `Iface Destination Gateway Flags …` header and `eth0 00000000 0101000A 0003 …` entries that match `ip r`.

50. **`/proc/net/arp` is empty, with no header.** (medium)
    - Real: `IP address HW type Flags HW address Mask Device` and `10.0.3.1 0x1 0x2 42:27:bc:ba:3b:05 * eth0`, which matches `ip neigh`.

51. **`/proc/interrupts` and `/proc/vmstat` are empty.** (medium)
    - Real: `CPU0 CPU1` and per-IRQ rows; `nr_free_pages …`, and so on.

52. **The `Groups:` line in `/proc/$$/status` lists only the primary group.** (medium)
    - HP: `Groups: 1000`.
    - Real: `Groups: 4 24 25 27 29 30 44 46 100 103 1000`, matching `id`.

53. **`/proc/$$/environ` looks synthetic.** (low)
    - HP: an alphabetical list of exactly HOME, LOGNAME, SHELL, SHLVL and USER.
    - Real: the env sshd passed in, in sshd's order (LANG, USER, LOGNAME, HOME, PATH, SHELL, TERM, XDG_*, MOTD_SHOWN, SSH_*). It does not include SHLVL, which bash sets internally.

54. **`/proc/self/cmdline` gains an extra argument.** (low)
    - Cmd: `cat /proc/self/cmdline | tr '\0' ' '`.
    - HP: `cat -- /proc/self/cmdline`.
    - Real: `cat /proc/self/cmdline`.

55. **Foreground commands do not get their own process group.** (low)
    - Cmd: `cat /proc/self/stat` (fields 5 and 8).
    - HP: pgrp and tpgid equal the shell's PID.
    - Real: under job control both equal cat's own PID. `ps axjf` happens to show this correctly, so the two views disagree.

56. **`/proc/1/environ` is empty when read as root.** (low)
    - Cmd: `sudo cat /proc/1/environ`.
    - Real: `HOME=/ init=/sbin/init TERM=linux BOOT_IMAGE=/boot/vmlinuz-6.1.0-46-amd64 drop_caps= PATH=… PWD=/ rootmnt=/root`.

57. **`/proc/sys/kernel/ns_last_pid` is missing.** (low)
    - HP: `No such file or directory`.
    - Real: prints the last PID.

58. **`/proc/self/` lacks several entries.** (low)
    - HP: no `attr/`, `fdinfo/`, `map_files/`, `loginuid` and so on. The directory link count is 6.
    - Real: these entries are present and the link count is 9.

59. **`/proc/net/tcp6` lacks port 873.** (low)
    - HP: only `[::]:22`.
    - Real: `ss -tln` shows `[::]:873` as well, so `/proc/net/tcp6` should have a `…:0369` LISTEN row.

60. **`/proc/net/unix` lists only 2 sockets.** (low)
    - Real: dozens (journald stdout and syslog sockets, `/run/systemd/notify`, udev, logind, and so on).

61. **`/sys/fs/cgroup/cgroup.controllers` is empty.** (low)
    - Real: `cpuset cpu io memory hugetlb pids rdma misc`.

62. **`/sys/kernel/mm/transparent_hugepage/enabled` is empty.** (low)
    - Real: `always [madvise] never`.

63. **`ls /sys` lacks `hypervisor` and `power`.** (low)
    - Real: `block bus class dev devices firmware fs hypervisor kernel module power`.

64. **`/sys/class/net/eth0/device` is missing.** (low)
    - Real: it is a symlink to the virtio PCI device (`../../../virtio0`).

## F. /dev, /run and file metadata

65. **The root filesystem has no `/lost+found`.** (medium)
    - Cmd: `ls -la /` or `find / -maxdepth 1 -type d`.
    - Real: ext4 root always has `drwx------ 2 root root 16384 … lost+found`. The box's own `/srv/backup` does show one.

66. **Directories on tmpfs and devtmpfs carry pre-boot dates and a 4096 size.** (medium)
    - Cmd: `ls -la /run /run/cloud-init /dev/disk /dev/hugepages`.
    - HP: `/run/cloud-init` is `4096 Mar 18 2025`, `/dev/disk/by-*` is `4096 Mar 18 2025`, and `/run/lock`, `/run/runit`, `/run/sudo` and `/dev/hugepages` are size 4096.
    - Real: tmpfs and devtmpfs are recreated at each boot, so everything is dated on or after Nov 4 03:12. Directory sizes are entry-count based (40, 60, 80 …), never 4096.

67. **`/var/lib/systemd` contains only `deb-systemd-helper-enabled`.** (low)
    - Real: also `catalog/`, `timers/` (stamp files for persistent timers such as `stamp-apt-daily.timer`), `random-seed`, `timesync/clock`, `pstore/`, `coredump/`, and `deb-systemd-user-helper-enabled`.

68. **`/etc/ssl/certs` is empty.** (medium)
    - Cmd: `ls -la /etc/ssl/certs | wc -l`.
    - HP: `3` (total, `.` and `..`).
    - Real: about 280 entries, because ca-certificates is pulled in by curl, wget and openssl and those are installed.

## G. Package database compared with the filesystem

69. **`man` is not found although man-db is installed.** (high)
    - HP: `-bash: man: command not found`.
    - Real: `dpkg -l` lists man-db 2.11.2-2, `dpkg -S /usr/bin/man` gives `man-db: /usr/bin/man`, `man-db.timer` is active, and `/usr/share/man/man1` holds 507 pages. `man ls` should work.

70. **netcat is inconsistent across the shell, the filesystem and dpkg.** (medium)
    - HP: `command -v nc` gives `/bin/nc`. `ls /bin/nc /usr/bin/nc` gives "No such file". `dpkg -S /usr/bin/nc` gives "no path found", but `netcat-openbsd 1.219-1` is listed as installed. `nc -zv 127.0.0.1 22` prints nothing.
    - Real: `Connection to 127.0.0.1 22 port [tcp/ssh] succeeded!`

71. **Python dependencies of installed packages are missing.** (medium)
    - Cmd: `python3 -c 'import yaml'`, `import requests`, `ls /usr/lib/python3/dist-packages`.
    - HP: `ModuleNotFoundError` for both. dist-packages contains only borg, msgpack, packaging and unattended_upgrades egg-info.
    - Real: cloud-init 22.4.2 (installed, and it ran) depends on python3-yaml, python3-requests, python3-jinja2, python3-jsonschema, python3-configobj and others, and installs `cloudinit/`. unattended-upgrades depends on python3-apt (`apt/`, `apt_pkg*.so`, `aptsources/`). debconf ships `debconf.py`.

72. **`apt --version` prints a lock error.** (medium)
    - HP: `E: Could not open lock file /var/lib/apt/lists/lock - open (13: Permission denied)`.
    - Real: `apt 2.6.1 (amd64)`.

73. **`apt list --installed` prints nothing on stdout.** (medium)
    - Real: `Listing...` followed by about 190 lines such as `adduser/stable,now 3.134 all [installed]`.

74. **`curl -V` reports a different OpenSSL from the rest of the system.** (low)
    - HP: `libcurl/7.88.1 OpenSSL/3.0.11`, while `ssh -V` and `openssl version` say `OpenSSL 3.0.20 7 Apr 2026`.
    - Real: all three report the same runtime libssl version.

## H. Network view and local services

75. **`curl` cannot resolve localhost.** (medium)
    - Cmd: `curl -m 3 http://localhost:873`.
    - HP: `curl: (6) Could not resolve host: localhost`.
    - Real: localhost resolves through `/etc/hosts` (`ping localhost` and python `gethostbyname` both work on the box). curl then gets the rsync greeting `@RSYNCD: 31.0`.

76. **The rsync daemon refuses connections although it is listening.** (medium)
    - Cmd: `rsync localhost::` and `rsync rsync://127.0.0.1/`.
    - HP: `rsync: [sender] failed to connect to localhost (127.0.0.1): Connection refused (111)`.
    - Real: `ss -tlnp` shows rsync (pid 410) listening on 0.0.0.0:873, so the client should get the module list or MOTD. `/dev/tcp/127.0.0.1/873` also returns no greeting.

77. **`/dev/tcp` gives wrong results.** (medium)
    - Cmd: `timeout 3 bash -c 'echo > /dev/tcp/127.0.0.1/25'; echo $?`
    - HP: `0` (connect "succeeds" to a closed port).
    - Real: `bash: connect: Connection refused` and exit status 1.
    - Also: `exec 3<>/dev/tcp/127.0.0.1/22; head -c 40 <&3` returns nothing. Real returns `SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10`.

78. **`ping` reports implausible total times.** (low)
    - HP: `1 packets transmitted, 1 received, 0% packet loss, time 22ms` for loopback, and `time 60ms` for `-c1 -W1` with no reply.
    - Real: `time 0ms` for a single packet.

## I. Hardware and cloud identity

79. **The CPU does not match the OCI shape.** (medium)
    - HP: IMDS reports `"shape": "VM.Standard3.Flex"`, while `/proc/cpuinfo` and `lscpu` report `Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz` (Broadwell, model 79).
    - Real: Standard3.Flex runs on `Intel(R) Xeon(R) Platinum 8358 CPU @ 2.60GHz` (Ice Lake, model 106). No current OCI shape uses an E5-2680 v4. The `vmx` flag (nested virtualisation) is also not exposed on OCI guests.

80. **The DMI chassis asset tag is empty.** (medium)
    - Cmd: `cat /sys/class/dmi/id/chassis_asset_tag`.
    - HP: an empty line.
    - Real on OCI: `OracleCloud.com`. cloud-init's ds-identify uses this value to select DataSourceOracle, which this box claims it used.

81. **The `buff/cache` figure differs between `free` and `top`.** (low)
    - HP: `free -m` shows buff/cache 1451 and used 393. `top` a second later shows 1297.3 buff/cache and 547.0 used, while free memory is the same (2115) in both.
    - Real: both tools compute the figure from the same meminfo fields, so they agree.

## J. Timing

82. **Builtins are too slow.** (low)
    - Cmd: `s=$(date +%s%N); true; e=$(date +%s%N); echo $(((e-s)/1000))us`.
    - HP: 12 113, 49 372 and 20 206 µs. `ls / >/dev/null` takes 44 ms and `/bin/true` 8 ms.
    - Real: about 1 000–2 000 µs (one `date` fork) for the builtin, and about 2–4 ms for `ls`.

83. **`dd` throughput is implausibly high for this CPU.** (low)
    - Cmd: `dd if=/dev/zero of=/dev/null bs=1M count=10`.
    - HP: `copied, 0.00101365 s, 10 GB/s`.
    - Real on a Broadwell vCPU: about 0.002–0.004 s and 3–6 GB/s.

## K. systemd and other system state

84. **The vCPU topology is wrong for OCI: `lscpu` shows `Thread(s) per core: 1` and `Core(s) per socket: 2`.** (low)
    - Real on OCI Flex: 1 OCPU is 2 vCPUs presented as `Thread(s) per core: 2`, `Core(s) per socket: 1` (an SMT pair). `/proc/cpuinfo` `siblings 2`/`cpu cores 2` should become `siblings 2`/`cpu cores 1`.

## L. Not reproduced (for the fixers' awareness)

85. **The session was dropped once, mid-batch.** (low)
    - What happened: a batch was killed with "Socket is closed" right after `ls /usr/share/doc | wc -l; ls /usr/share/man/man1 | wc -l; ls /usr/share/zoneinfo | head -3; ls /usr/lib/python3/dist-packages | head` at about 21:00 UTC. Rerunning each command on its own worked. This may be a session time or command-count limit, or an emulator crash. An unexplained disconnect is a tell if it repeats.

86. **The job notice did not appear after `wait`.** (low)
    - Cmd: `sleep 1 & echo bg $!; wait; echo done`.
    - HP: no `[1]+  Done  sleep 1` notice.
    - Real: bash 5.2 usually prints the Done notice before the next prompt. Unconfirmed: verify against a reference VM before fixing.

---

### Cleanup

All scratch files were removed: `/tmp/zz*`, `/tmp/d1`, `/tmp/q`, `/tmp/fd3`, `/tmp/s.sh`, `/tmp/.p_test`, `~/p_home`, `~/nohup.out`, the two `/tmp/tmp.*` files created by `mktemp --version`, and `~/--help` and `~/--version` created by `touch --help`. `/tmp/hl` was removed with `sudo rm`. Out-of-scope paths and credentials on the box were not touched.
