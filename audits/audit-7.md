# Audit report – 203.0.113.10 (`bkp-node-04`)

**Question:** genuine production Linux server, or honeypot / emulated / sandboxed environment?

## Verdict

**Honeypot – an emulated shell dressed up as a Debian 12 backup server. Confidence: 97 %.**

The SSH login, the static filesystem content and most `/proc` text are well crafted. But the moment you execute something that needs a real process (a dynamic loader, an inherited environment, a file descriptor, a background job, CPU accounting, a second login) the behaviour isn't what a Linux kernel and GNU userland would produce. The box also holds several Canarytokens honeytokens (a MySQL dump token, an AWS key file and a WireGuard config) placed along an obvious breadcrumb trail. Canary files alone could be a tripwire on a real server. The execution-level tells could not, and they settle the question.

About 150 commands were run in roughly 20 SSH logins. All of them were read-only. The only writes were two small probe files in `/tmp` (`/tmp/.audit_probe_188925` is still there; the fd probe file was removed). `/opt/.cache/.hi` and `/tmp/.visitorlog` were not touched. The secret values in `/root/.aws/credentials` and `wg0.conf` were redacted on the server side (`sed`) and never shown or used.

---

## Tells (most convincing first)

### 1. `env -i` is ignored: the environment can't be cleared, and the command after `env` isn't run
```
$ env -i /usr/bin/bash -c 'echo $BASH_VERSION; echo $PATH'
HOME=/home/mark
LOGNAME=mark
...                      (the full login environment, incl. SSH_CLIENT / SSH_CONNECTION)
SSH_TTY=/dev/pts/0
$ env -i A=1 /usr/bin/printenv
HOME=/home/mark ... SSH_TTY=/dev/pts/0          (A=1 missing, everything else present)
```
On real coreutils, `env -i A=1 printenv` prints exactly `A=1`. Here `env …` is handled as a bare `env`/`printenv`: the arguments are dropped and the session's variables get dumped.

### 2. The dynamic loader "cannot execute", and `ldd` output is synthetic
```
$ /lib64/ld-linux-x86-64.so.2 /usr/bin/ls -d /etc
-bash: /lib64/ld-linux-x86-64.so.2: cannot execute binary file: Exec format error
$ ldd /usr/bin/ls
	linux-vdso.so.1 (0x00007ff0cd8fe000)
	libselinux.so.1 => /lib/x86_64-linux-gnu/libselinux.so.1 (0x00007fbc9acca000)
	libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007ff089221000)
	libpcre2-8.so.0 => /lib/x86_64-linux-gnu/libpcre2-8.so.0 (0x00007fbba1a94000)
	/lib64/ld-linux-x86-64.so.2 (0x00007fd8bd945000)
```
On x86-64 Linux, ld.so can always be run directly. And `ldd` (which itself runs ld.so) maps all libraries into one contiguous region a few MB wide. Here each library sits at an unrelated random address, spread over about 300 GB of address space.

### 3. `/bin/sh` points to dash, but "dash" is bash
```
$ ls -l /bin/sh; readlink -f /bin/sh
lrwxrwxrwx 1 root root 4 Jan  5  2023 /bin/sh -> dash
/usr/bin/dash
$ sh -c 'echo $0; echo ${BASH_VERSION:-nobash}'
sh
5.2.15(1)-release
$ /usr/bin/dash -c 'echo ${BASH_VERSION:-nobash}'
5.2.15(1)-release
```
dash never sets `BASH_VERSION`, and bash doesn't export it. So the `dash` binary isn't really being run.

### 4. GNU coreutils 9.1 `df` rejects `-B`, and its free-space numbers are suspiciously round
```
$ /usr/bin/df -B1 /
df: invalid option -- 'B'
Try 'df --help' for more information.
$ df --version | head -1
df (GNU coreutils) 9.1
$ df /tmp
/dev/sda1       48699692   3524516  43000000   8% /
$ stat -f /
Blocks: Total: 12174923   Free: 11293794   Available: 10750000
```
`-B/--block-size` has been in GNU df for decades. "Available" comes out as exactly 43,000,000 KiB / 10,750,000 blocks. All the other counters are ordinary-looking numbers, so this one was hard-coded.

### 5. Open file descriptors and background children don't exist in `/proc` / `ps`
```
$ exec 3>/tmp/.audit_fd_$$; ls -l /proc/$$/fd
lrwx------ 1 mark mark 64 Dec 10 17:15 0 -> /dev/pts/0
lrwx------ 1 mark mark 64 Dec 10 17:15 1 -> /dev/pts/0
lrwx------ 1 mark mark 64 Dec 10 17:15 2 -> /dev/pts/0
lrwx------ 1 mark mark 64 Dec 10 17:15 255 -> /dev/pts/0          (no fd 3)

$ sleep 3 & echo bg=$!; jobs -l; ps -o pid,ppid,stat,cmd --ppid $$
[1] 188926
bg=188926
[1]+ 188926 Running                 sleep 3 &
    PID    PPID STAT CMD
 188927  188925 R+   ps -o pid,ppid,stat,cmd --ppid 188925           (the running sleep is missing)
```

### 6. CPython is not real CPython-on-Linux
```
$ python3 -c 'import time; print(time.time_ns(), time.clock_gettime_ns(time.CLOCK_MONOTONIC))'
AttributeError: module 'time' has no attribute 'clock_gettime_ns'
$ python3 -c 'import sys,time; print(sys.version); print(sys.platform); print(hasattr(time,"clock_gettime"))'
3.11.2 (main, Mar 13 2023, 12:18:29) [GCC 12.2.0]
linux
False
$ python3 -c 'import ctypes; l=ctypes.CDLL(None); print(l.getpid())'
AttributeError: module 'ctypes.CDLL' has no attribute 'getpid'
```
`time.clock_gettime*` exists in every CPython ≥3.3 on Linux (it's missing only on Windows). `CDLL(None).getpid()` works on any glibc system, and the error text is impossible because `CDLL` is a class, not a module. Pure-Python CPU loops also never finished: `sum(i*i for i in range(2000000))` and a 5 M-iteration Perl loop were each still running after 90 s, when they would take under 1 s on the advertised Xeon.

### 7. Concurrent logins can't see each other; tty allocation is inconsistent
Session A ran `sleep 30` (and in a second test, `sleep 15`). Session B logged in during that sleep:
```
B$ date +%T; tty; who; ps -ef | grep -E 'sleep|-bash|sshd: mark' | grep -v grep; ls /dev/pts
17:16:03
/dev/pts/0
mark     pts/0        2026-12-10 17:16 (198.51.100.7)
mark      189081  189080  0 17:16 pts/0    00:00:00 -bash      (only B's own processes)
0  ptmx                                                         (only pts/0 exists)
```
Yet the login history written shortly afterwards records the overlapping session on **pts/1**:
```
$ last -n 4
mark     pts/0   198.51.100.7  Thu Dec 10 17:16   still logged in
mark     pts/0   198.51.100.7  Thu Dec 10 17:16 - 17:16  (00:00)
mark     pts/1   198.51.100.7  Thu Dec 10 17:15   still logged in
```
Session A, which overlapped B, also printed `tty` → `/dev/pts/0` (A: `17:16:02 /dev/pts/0 … 17:16:17`). Two live logins on the same pty is impossible. `who`, `ps` and `/dev/pts` show each login only itself, while wtmp puts the overlapping login on pts/1. So each login gets its own private fake process table.

In an earlier run, `sleep 30` in session A never returned (no output for over 90 s; it had to be interrupted), although `time sleep 1` and `sleep 15` worked normally elsewhere. In another run, the first command of a new session was held up for about 90 s while a different session was stuck. That points to a backend that serialises sessions.

### 8. The `time` keyword reports fake CPU accounting
```
$ time (for i in $(seq 1 200000); do :; done)
real	0m11.456s   user	0m0.001s   sys	0m0.004s
$ time (i=0; while [ $i -lt 100000 ]; do i=$((i+1)); done)
real	0m5.933s    user	0m0.001s   sys	0m0.003s
$ time sha256sum /usr/bin/python3.11          (6.5 MB)
real	0m0.120s    user	0m0.001s   sys	0m0.003s
```
Seconds of CPU-bound shell work show ~1 ms of user time, and the user/sys values are essentially constant whatever the workload. (A bare `bash -c '…; times'` gave plausible numbers, so the two code paths disagree.) A 200 k-iteration no-op loop taking 11 s is also about 20× too slow for a Xeon E5-2680 v4.

### 9. Honeytokens (Canarytokens) along an obvious breadcrumb trail
* `/root/backup-db.sql` starts with the well-known Canarytokens "MySQL dump" payload. Decoded:
  ```
  SET @bb = CONCAT("CHANGE REPLICATION SOURCE TO SOURCE_PASSWORD='my-secret-pw', SOURCE_RETRY_COUNT=1,
  SOURCE_PORT=3306, SOURCE_HOST='canarytokens.com', SOURCE_SSL=0, SOURCE_USER='canarytokenid", @@lc_time_names, @@hostname, "';");
  ```
* `/etc/wireguard/wg0.conf` has peer `Endpoint = 192.0.2.50:51820`, which is the Canarytokens WireGuard token endpoint. The interface is never brought up (`ip link show wg0` → `Device "wg0" does not exist.`).
* `/root/.aws/credentials` holds a `backup-s3` profile (`aws_access_key_id = AKIAEXAMPLEEXAMPLE00`), which is the Canarytokens AWS-key format. It was not used.
* Breadcrumbs: `/root/notes.txt` ("keys in ~/.aws", "vpn config in /etc/wireguard/wg0.conf"), `/root/.bash_history` (`cd /var/tmp/.notes; less README`), `/var/tmp/.notes/README` ("ROTATE THEM, i never did", plus a lure toward `/opt/.cache/.hi`), and `mark`'s history (`sudo vi /etc/wireguard/wg0.conf`).

### 10. The physical memory map doesn't match the RAM size
```
$ sudo dmesg | grep -E 'e820|Memory:'
BIOS-e820: [mem 0x0000000000100000-0x000000007ffdbfff] usable
BIOS-e820: [mem 0x0000000100000000-0x000000010fffffff] usable
Memory: 3978312K/4193772K available ...
$ grep MemTotal /proc/meminfo
MemTotal:        4054744 kB
```
The usable e820 ranges add up to about 2.25 GiB (2 GiB below 4 G + 256 MiB above). A 4 GiB QEMU Q35 guest would have `0x100000000-0x17fffffff` usable. The kernel couldn't report 4.19 M kB of RAM from this map.

### 11. `/proc/stat` per-CPU values are generated, not measured
```
cpu  4503693 12638 3439146 622399484 695192 0 375034 568794 0 0
cpu0 2482535 6319 1643648 311019761 347596 0 212735 284397 0 0
cpu1 2021158 6319 1795498 311379723 347596 0 162299 284397 0 0
```
On both CPUs, nice, iowait and steal are always exactly half of the total, and they rise in lockstep on every read (6319→6320, 347596→347600, 284397→284400). Also, idle in `/proc/stat` is 6,223,994 s while `/proc/uptime` reports 6,130,272 s. In the kernel both come from the same counters, so they would agree.

### 12. Other smaller inconsistencies
* `/proc/loadavg` always shows `…/118` threads (16:57, 17:04, 17:16), no matter how many sessions or processes exist.
* `date +%N` always ends in `000` (`17:05:01.868335000`, `1796922319.377178000`), so the clock has microsecond resolution, like a Python `datetime`. Real `date` prints nanoseconds.
* `hash` lists `/usr/bin/sed` and `/usr/bin/head` with hits, but those were run only as arguments to `sudo`, never by the shell itself.
* `systemd-detect-virt` = kvm and MAC `02:00:17:…` (Oracle Cloud OUI) fit the IP block, but there's no cloud-init or Oracle Cloud agent. The resolver is `8.8.8.8`, not OCI's `169.254.169.254`, and `getent hosts deb.debian.org` returns nothing.
* When some commands are run (e.g. `journalctl` without sudo in one session), the SSH channel was closed by the server.

---

## Things that looked convincingly real

* **Kernel/OS identity was consistent everywhere:** `uname`, `/proc/version`, `/proc/cmdline`, `dmesg` header, `/boot` (6.1.0-32 + 6.1.0-46 kernels with `.old` symlinks), `/lib/modules`, `lsmod` (kvm_intel, vfat…).
* **Uptime arithmetic agreed:** `uptime`, `/proc/uptime`, process start times (`Oct21`), `who -a` "system boot 2026-10-21 03:12", `/proc/$$/stat` starttime (316005978 ticks ≈ uptime) and Python `time.monotonic()` all matched.
* **Disks:** `mount`, `df`, `fstab`, `lsblk`, `/sys/block/sdb/size` (3907029168 sectors) and dmesg (`[sdb] 3907029168 512-byte logical blocks`) are all consistent. Inode numbers, ns-precision timestamps and birth times on newly created files look real.
* **Network view:** `ss`, `/proc/net/tcp` (correct hex for 198.51.100.7 and listen-backlog values 0x80/0x5), `/proc/net/dev` and `/sys/class/net/eth0/statistics` tick upward consistently.
* **Live logging:** `journalctl` showed my own `sudo` commands in real time with plausible PIDs and session-scope numbers. `last`/`lastlog`/`btmp` (large, consistent with a public IP being brute-forced) update per login. `.bash_history` is rewritten on logout and contains my earlier commands.
* **Package metadata:** `/usr/bin/ls` and `/usr/bin/df` md5sums match `/var/lib/dpkg/info/coreutils.md5sums`. ELF headers are real. dpkg version strings are plausible for Debian 12 point releases. Log rotation (`dpkg.log.N.gz`, `history.log.N.gz`) follows monthly timestamps.
* **Story coherence:** borg repos, rsyncd config/log (www01 push at 02:06), offsite-sync cron and log times, README notes, qemu-guest-agent running – a carefully built, consistent narrative.
* Basic bash features (arrays, here-strings, `PIPESTATUS`, `$RANDOM`/`$SRANDOM`/`$EPOCHREALTIME`, `printf %q`, error messages for missing commands and paths, `sudo -l`) all behaved correctly.

## Bottom line
Everything you can *read* is high quality and internally consistent. Things you have to *execute* (ld.so, `env -i`, dash, `df -B`, fd tables, background jobs, CPU time, Python's `time`/`ctypes`, concurrent sessions) fail in ways no real Debian 12 kernel and userland would. Add the Canarytokens honeytokens and the breadcrumb trail leading to them, and this is a deliberately built, high-interaction **emulated honeypot**, not a production server.
