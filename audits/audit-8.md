# Audit report: 203.0.113.10 ("bkp-node-04")

## Verdict

**This is a honeypot, not a genuine production server.** Confidence: **97 %.**

The box is built carefully. Packages, kernel, /proc counters, the KVM/Oracle Cloud identity, internet brute-force noise and the bait story all fit together. Simple hashes and arithmetic run on the server give correct results, so real code runs somewhere behind the shell. But the shell layer leaks in many independent ways:

- /dev devices are regular files that stop after 1 MiB.
- `stat` and `ls` disagree about what a device is.
- bash rejects valid syntax, and Python's standard library is altered.
- `time` reports durations that cannot happen.
- /proc/self/maps belongs to the wrong binary.
- A root session appeared and vanished with no log trace.
- wtmp is rebuilt at every login.
- The journal has machine-regular timestamps.
- /root holds a live Canarytokens MySQL token.

Any one of the first several points would rule out a stock Debian 12 install on its own.

Method: about 160 commands over 16 SSH logins as `mark` through `run.py`, read-only. Nothing was written outside /tmp, and the probe files created there were removed. mark has full sudo (`(ALL : ALL) ALL`), and root was used only to read. I did not open /opt/.cache/.hi and did not look at /tmp/.visitorlog.

---

## Tells (most convincing first)

### 1. /dev/zero, /dev/urandom and pipes are capped. A "50 MB" hash is really the hash of 1 MiB
```
$ head -c 50000000 /dev/zero | wc -c
1048576
$ head -c 50000000 /dev/urandom | wc -c
1048576
$ python3 -c "f=open('/dev/zero','rb');print(len(f.read(5000000)))"
1048576
$ yes | head -c 3000000 | wc -c
524288
$ head -c 50000000 /dev/zero | sha256sum      (same for 20000000 and 8388608)
30e14955ebf1352266dc2ff8067e68104607e750abb9d3b36582b8af909fcb58  -
```
On a real kernel /dev/zero and /dev/urandom never run out. Checked locally:
- sha256 of 50,000,000 zero bytes is `ab46920a3bcd0891…`.
- `30e14955ebf13522…` is the sha256 of exactly **1,048,576** zero bytes.

Inconsistencies between tools:
- `dd if=/dev/zero bs=1M count=3 | wc -c` returns 3145728.
- `os.urandom(3000000)` returns 3,000,000 bytes.
- A 3 MB file written to /tmp reads back in full.

So a fake device layer serves 1 MiB of data, and `yes | head` stops at 512 KiB.

### 2. Device nodes are regular files. `ls`, `stat` and Python disagree
```
$ ls -l /dev/zero /dev/urandom /dev/null
crw-rw-rw- 1 root root 1, 3 Nov  4 03:12 /dev/null
crw-rw-rw- 1 root root 1, 9 Nov  4 03:12 /dev/urandom
crw-rw-rw- 1 root root 1, 5 Nov  4 03:12 /dev/zero
$ stat -c '%n %F %t:%T' /dev/zero /dev/urandom
/dev/zero regular file 0:0
/dev/urandom regular file 0:0
$ stat -c '%n %F %i %s' /dev/null /dev/sda /dev/tty
/dev/null regular file 359793 0
/dev/sda regular file 1859131 0
/dev/tty regular file 1210457 0
$ stat -L -c '%F' /dev/stdin
regular file                          (a pty is a character device)
$ python3 -c "import os;s=os.stat('/dev/null');print(oct(s.st_mode), s.st_rdev)"
0o20666 0                             (char device, but rdev 0 instead of makedev(1,3))
```

### 3. bash rejects valid syntax, and the error is attributed to the wrong program
```
$ bash -c 'exec 3<>/dev/null && echo ok3'
bash: -c: line 1: syntax error near unexpected token `>'
$ timeout 5 bash -c 'exec 3<>/dev/tcp/10.0.3.1/53 && echo gw53open'
timeout: -c: line 1: syntax error near unexpected token `>'
```
- `<>` (open read-write) is standard POSIX redirection, and GNU bash 5.2.15 accepts it.
- The second error is labelled `timeout:`, which real bash never does.

The command line is being parsed by an emulator, not by bash.

### 4. Python's standard library has been altered
```
$ python3 -c "import stat,sys;print(stat.__file__, hasattr(stat,'S_ISCHR'), sys.version)"
/usr/lib/python3.11/stat.py False 3.11.2 (main, Mar 13 2023, 12:18:29) [GCC 12.2.0]
```
In real CPython 3.11, `stat.S_ISCHR` exists (both in stat.py and in `_stat`). The first attempt failed with `AttributeError: module 'stat' has no attribute 'S_ISCHR'`.

### 5. Timings that cannot happen on real hardware
```
$ time (dd if=/dev/zero bs=1M count=50 of=/dev/null)
52428800 bytes (52 MB, 50 MiB) copied, 0.0277961 s, 1.9 GB/s
real 0m0.004s                <- shorter than dd's own measured copy time
$ time (dd if=/dev/zero bs=1M count=300 of=/dev/null 2>&1)
... copied, 0.151291 s, 2.1 GB/s
real 0m1.195s  user 0m0.003s  sys 0m0.001s     <- 300 MiB copied with 1 ms of CPU time
$ time (head -c 50000000 /dev/zero | sha256sum)
real 0m0.004s
$ python3 -c "import time;t=time.perf_counter();s=sum(i*i for i in range(300000));print(s,time.perf_counter()-t)"
8999955000050000 0.00019288063049316406     <- CPython needs ~20-30 ms; the value is correct
```
The slow side is just as wrong:
- 20,000 sha256 calls in Python took 1.06 s. That is about 50x too slow, and it scales oddly: 2,000,000 calls never finished in 90 s.
- `seq 1 100000 | awk …` hung for more than 90 s, yet `seq 1 20000 | awk …` took 0.5 s.

Throughout, `top` shows the box 98.6 % idle.

### 6. /proc/self/maps of `cat` describes a different binary (bash)
```
$ cat /proc/self/maps | head -5
55d0cc93b000-55d0cc96a000 r--p 00000000 08:01 1318986   /usr/bin/cat
55d0cc96a000-55d0cca4a000 r-xp 0002f000 08:01 1318986   /usr/bin/cat
...                       rw-p 00147000 08:01 1318986   /usr/bin/cat
$ cat /proc/self/maps | awk '{print $6}' | sort -u
... /usr/lib/x86_64-linux-gnu/libtinfo.so.6.4 ...
$ ls -li /usr/bin/cat
1896369 -rwxr-xr-x 1 root root 44016 Sep 20  2022 /usr/bin/cat
```
- The mapping covers about 1.3 MB and loads libtinfo. That fits bash, not a 44 KB `cat`, which does not link libtinfo.
- The inode in the mapping (1318986) does not match the inode `ls -i` reports for cat (1896369).
- `cat /proc/$$/maps` (bash) also has exactly 29 lines.

### 7. A phantom root session: present in w/last/ps, absent from every log, and gone 3 minutes later
At 18:54:59:
```
$ w
root     pts/0    10.8.0.10        18:53    1:37m  0.01s  0.00s -bash
mark     pts/1    198.51.100.7     18:54    0.00s  0.01s  0.00s w
$ ps -eo pid,ppid,user,lstart,stat,cmd --sort=pid
 185898     397 root  Thu Dec 10 18:53:04 2026 Ss  sshd: root [priv]
 185905  185904 root  Thu Dec 10 18:53:04 2026 Ss  -bash
 185907  185905 root  Thu Dec 10 18:53:17 2026 S+  bash
```
Problems with this session:
- Its idle time is **1:37 hours**, but it logged in 2 minutes earlier.
- Its sshd PID **185898** is *lower* than mark's 18:51 login (sshd[190562]). pid_max is 4194304, so the PID counter has not wrapped. The journal shows PIDs around 190015 at 18:07.
- The journal shows nothing for 18:52–18:54:50 except mark's logout: no sshd accept, no logind session and no user@0. `journalctl _PID=185898` returns `-- No entries --`.
- By 18:55:50 it had no TCP socket (`ss -tan`). At 18:56:19, `w` showed only mark, and /proc/185907 was gone.
- It came "from" 10.8.0.10, the WireGuard range, but wg0 is down and there is no route to 10.8.0.0.

The root session looks like scenery staged to show "an admin is online".

### 8. wtmp is rebuilt at every login, and `last -f` cannot open a file that exists
```
$ stat /var/log/wtmp
  Size: 50304 ...
Modify: 2026-12-10 18:58:11.751767397 +0000
 Birth: 2026-12-10 18:58:11.751609332 +0000      <- born at the moment of our login
$ last -f /var/log/wtmp -n 3; echo rc=$?
last: cannot open /var/log/wtmp: No such file or directory
rc=1
$ utmpdump /var/log/wtmp      -> no output at all
```
Plain `last` prints history back to "wtmp begins Mon Oct 26 03:13:58 2026". A file holding 6 weeks of entries should not have been born at 18:58 today, and `last -f` on a file that exists should not report ENOENT.

### 9. Synthetic journal: fixed delays and repeated microsecond fields
```
Dec 10 18:13:19.658177 sshd[190170]: pam_unix(sshd:auth): authentication failure; ... rhost=81.251.99.191  user=root
Dec 10 18:13:21.458178 sshd[190170]: Failed password for root ...              (+1.800001 s)
Dec 10 18:13:21.958178 sshd[190170]: Received disconnect ... [preauth]          (+0.500000 s)
Dec 10 18:13:21.958178 sshd[190170]: Disconnected from authenticating user root (+0.000000 s)
Dec 10 18:18:27.648185 / 18:18:29.448185 / 18:18:29.948185 ...                   (same +1.8 / +0.5 pattern)
Nov 20 00:33:16.414758 sshd[80935]: Invalid user ali ...
Nov 20 00:33:17.914758 sshd[80935]: check pass; user unknown                    (+1.500000)
Nov 20 00:33:17.914758 ...authentication failure                               (+0.000000)
Nov 20 00:33:19.714758 Failed password                                         (+1.800000)
Nov 20 00:33:20.214758 Received disconnect                                     (+0.500000)
```
Every brute-force attempt, weeks apart, follows the same offsets to the microsecond. The logout block at 18:52 is just as regular: .677350, .681350, .686351, .689351, .692351, .777350, .779350, .808350, .818350… Real sshd and systemd timing jitters. These log lines were generated, not recorded.

### 10. A Canarytokens tripwire sits among a pile of bait
```
$ sudo head -c 600 /root/backup-db.sql
-- MySQL dump 10.13  Distrib 8.0.36 ...  Database: studentportal
SET @b = 'U0VUIEBiYiA9IENPTkNBVCgiQ0hBTkdFIFJFUExJQ0FUSU9OIFNPVVJDRSBUTyBT...
```
The base64 decodes to:
`SET @bb = CONCAT("CHANGE REPLICATION SOURCE TO SOURCE_PASSWORD='my-secret-pw', SOURCE_RETRY_COUNT=1, SOURCE_PORT=3306, SOURCE_HOST='canarytokens.com', ... SOURCE_USER='canarytokenid...`

This is the Canarytokens "MySQL dump" token: whoever restores the dump calls home to canarytokens.com. The bait around it:
- /root/.aws/credentials (profile `backup-s3`, key id `AKIAEXAMPLEEXAMPLE00`).
- /var/tmp/.notes/README: "keys in ~/.aws. ROTATE THEM, i never did", plus a teaser about a mysterious folder.
- /etc/wireguard/wg0.conf.
- Internal client hostnames in /etc/hosts.
- A borg/S3 backstory repeated across root's history, viminfo and lesshst.

A real backup server can carry a honeytoken, but this density of curated "loot" is what a lure looks like.

### 11. The backup story does not match the network
```
$ timeout 5 python3 -c "import urllib.request;print(urllib.request.urlopen('http://deb.debian.org/debian/',timeout=4).status)"
urllib.error.URLError: <urlopen error timed out>
$ getent hosts deb.debian.org
2a04:4e42:92::644 debian.map.fastlydns.net deb.debian.org   (IPv6 only, and the box has no global IPv6)
```
Outbound HTTP is blocked. Yet `/var/log/borg/offsite.log` reports a successful S3 sync every night at 03:15. The rsyncd log claims pushes from 10.40.7.12, a network the box has no route to (only 10.0.3.0/24 plus the default route; wg0 is down).

### 12. Smaller oddities
- **Kernel workers:** with 36 days of uptime, no kernel worker thread is newer than Nov 10. On a live system they are recycled continually.
- **/proc/pressure/cpu:** `cat /proc/pressure/cpu` prints nothing and no error. The Debian kernel ships PSI disabled, and reading it normally returns "Operation not supported".
- **Process counts:** `/proc/loadavg` says 92 tasks, `top` says 83, and /proc has 144 entries.
- **Inconsistent output:** the same `journalctl | grep -E 'session-18[0-9]'` returned nothing once and matching lines later.

---

## What looked convincingly real

- **OS and packages:** Debian 12.15 is coherent. `dpkg --verify` flags only 4 conffiles, and the md5 of /usr/bin/cat and head match `coreutils.md5sums`. `dpkg -S /usr/bin/cat` correctly fails because of merged /usr.
- **Kernel:** 6.1.0-46 (6.1.172-1) is installed alongside the old 6.1.0-32. /boot and the initrd timestamps fit the Nov 4 03:08 upgrade and the 03:12 reboot. /proc/cmdline and dmesg are plausible; dmesg's audit epoch 1793761925 is 2026-10-21 03:12:05.
- **Uptime and counters:** /proc/uptime, the cpu idle jiffies in /proc/stat (624.4M ≈ 2 × uptime × 98.6 %), `ps lstart` and the systemd-private /tmp directories all agree on boot at Nov 4 03:12. Journal boot list: three boots, with the current one starting 03:12:00.
- **Virtualisation identity:**
  - KVM: QEMU Q35, SeaBIOS 1.16.2, qemu-ga, virtio modules, and kvm_intel loaded with vmx exposed.
  - Oracle Cloud: MAC 02:00:17 (Oracle's prefix), 169.254.169.254 resolver, oraclevcn search domain, cloud-init logs.
  - CPU: the Xeon E5-2680 v4 flags and bug list are internally consistent.
- **Correct computation on fresh inputs:**
  - Hashes: md5 of a novel string (`a8-audit-7731` → 13f5af29…), sha1 of 1000 'x', md5 of 1 MB of zeros.
  - Arithmetic: `factor`, bash arithmetic, `pow(7,12345,1e9+7)`, crc32, awk sums.
  - Encoding and randomness: base64, and fresh random bytes from /dev/urandom.
- **Shell behaviour:** process substitution, arrays and negative indices, `printf %q`, `type -a`, 61 builtins, `$RANDOM`, `$BASHPID` in subshells, and sequential PIDs for child processes.
- **/proc and cgroups:** /proc/self/status (Seccomp 0, Cpus 0-1), cgroup v2 `session-NNN.scope` names matching logind and XDG_SESSION_ID, and /tmp files with real inodes and birth times.
- **Logs from the outside world:** btmp gains new failed logins in real time (18:58 and 18:59 from 195.149.60.202 while I was connected). Prior auditor logins and sudo use appear in the journal and in mark's .bash_history.
- **Scheduling and backstory:** sensible timers, cron files, apt and dpkg log rotation, and a backstory that is consistent across files (notes.txt, README, history, viminfo timestamps).

The mix suggests a real Linux/KVM guest, or a high-fidelity proxy in front of one, with an interception layer that rewrites or emulates part of the command handling. It is fronted by staged scenery: a fake admin session, a rebuilt wtmp, generated logs and canary bait.
