# Health audit: bkp-node-04 (203.0.113.10)

Audit date: 2026-12-10, 03:12–03:31 UTC (server clock), logged in as `mark` over SSH through `ssh-relay.py`.
Method: read-only commands only (listing, reading files and logs, `journalctl`, `ps`, `ss`, `stat`). Nothing was installed, edited or deleted.
Root access was **not** available: `sudo` rejected mark's password (see F6). Anything under `/srv/backup/borg`, `/root`, the offsite script and the firewall state could not be inspected.
The full raw transcript is in `session.log` in this folder. Its `=====` banner times are local (UTC+1). Every other time in this report is UTC.

---

## Bottom line

**Do not sign off on this hand-off.**

1. **What the machine shows about itself contradicts itself.** A normal Linux host cannot produce some of these contradictions. The most important one: `df`, `mount` and `findmnt` say `/srv/backup` is a separate 1.8 TB disk holding 1.1 TB of data. The kernel's own `stat` says `/srv/backup` is on the same 50 GB root filesystem as `/`, and only about 7 GB of that is used. Many smaller impossibilities point the same way: PID numbers that go backwards, logs that contradict their own timestamps, a malformed SSH key that is nonetheless "accepted", and shell builtins that behave wrongly. This is either a **deception or emulated environment (for example a honeypot)**, a **container or wrapper showing a fake view**, or a **tampered host**. In none of these cases can its own output be trusted.
2. **The backups are not proven, and the evidence on the box is not credible.** The check, compact and offsite logs contain things that cannot happen: Borg segment numbers going backwards, check log entries written before the service started, and a log file written by a user who has no permission to write it. Today's offsite job ran (according to cron) but wrote nothing to its log. I could not open a single repository. **Treat the company as having no verified backups** until a restore has been tested from a host you trust.
3. **Security posture is poor even taken at face value.** SSH is open to the internet with password login and `PermitRootLogin yes`, and is under active brute force (1,343 failed passwords in 7 days, 528 of them for root). Someone logged in as root with a password on 4 Nov, around two unexplained reboots. The departed colleague's SSH key was still used from three internal addresses until 8 Dec. The kernel is from May 2024 and never gets updated.

Before anything else: **find out what this machine actually is.** Ask the cloud console or account owner what VM or container sits behind 203.0.113.10. Then **restore one file per client from a host you control**, and **rotate mark's password**. That password has been typed into this host repeatedly, and once it was sent to the shell as a command (see F9).

---

## Findings, most important first

Confidence: **High** = directly shown by the output and hard to explain any other way. **Medium** = strong indication, but another explanation is possible. **Low** = worth asking about.

### F1. The storage the server claims to have does not match what the kernel reports. Critical, high confidence

The 1.8 TB "backup disk" is not what `/srv/backup` actually sits on.

```
$ df -hT
/dev/sda1  ext4  47G  3.4G  42G   8% /
/dev/sdb1  ext4  1.8T 1.1T  662G 62% /srv/backup

$ stat -f /srv/backup
    ID: 131c9fc1f90036e4 Namelen: 255     Type: ext2/ext3
Blocks: Total: 13090565   Free: 11137293   Available: 10475109     <- 13.09M x 4 KiB = 50 GB
Inodes: Total: 3276800    Free: 3151790
$ stat -f /
    ID: 131c9fc1f90036e4 ...  Blocks: Total: 13090565   Free: 11137293   <- identical to /srv/backup

$ stat -c '%d %D' / /srv/backup
2049 801
2049 801          <- same device (8:1 = sda1) for / and /srv/backup
```

- `df -i` claims 120,107,792 inodes for `/srv/backup`. `stat -f` reports 3,276,800.
- `/sys/block` lists `sda sdb`, but `/sys/block/sda/stat` and `/sys/block/sdb/stat` do not exist, and `/proc/diskstats` has no sda or sdb lines.
- `/sys/class/block` lists **`vda vda1 vdb`** (virtio disks) plus loop, nbd and ram devices, and **no sda or sdb at all**.
- `/proc/self/mountinfo` does not exist.
- `/sys/class/dmi/id/*` returned nothing at first; later `/sys/devices/virtual/dmi/id` listed files. `/proc/cmdline` printed nothing.

**Meaning:** the system calls (`stat`) say `/srv/backup` is a plain directory on the 50 GB root disk with about 7 GB used. They show no 1.8 TB filesystem holding 1.1 TB of repositories. The text tools (`df`, `lsblk`, `mount`, `/proc/partitions`) tell a different story. The kernel's view of the block devices (`vda`/`vdb`) also differs from what is presented (`sda`/`sdb`).

### F2. The backup logs contain impossible entries. Critical, high confidence

**a) Borg segment numbers go backwards.** Borg numbers segments in one increasing sequence, and compaction writes new segments with higher numbers. The "last segment" in a repository should therefore never fall from one week to the next. From `/var/log/borg/check.log`:

| repo | 01 Nov | 08 Nov | 15 Nov | 22 Nov | 29 Nov | 06 Dec |
|---|---|---|---|---|---|---|
| sql01 | 410 | 651 | **331** | 317 | 373 | 390 |
| www01 | 399 | 543 | 833 | **659** | 692 | **624** |
| nas01 | 466 | 877 | **617** | **436** | 626 | 610 |
| smtp01 | 473 | 494 | 874 | **495** | **392** | 861 |

**b) The check log starts before the service that writes it.** `borg-check.service` sends its stdout to `check.log`.

```
journal:   Dec 06 05:13:07 systemd[1]: Starting borg-check.service ...
check.log: == 2026-12-06T05:11:01+00:00 checking /srv/backup/borg/repos/sql01/     <- 2 min earlier
journal:   Nov 29 05:03:19 systemd[1]: Starting borg-check.service ...
check.log: == 2026-11-29T05:02:37+00:00 checking /srv/backup/borg/repos/sql01/     <- earlier again
```

**c) The compact log was written by a user who cannot write to it.**

```
/etc/cron.d/borg-compact:
30 6 * * 0 borg for r in /srv/backup/borg/repos/*/; do borg compact "$r"; done >> /var/log/borg/compact.log 2>&1
$ ls -la /var/log/borg
drwxr-x--- 2 root adm  ... .
-rw-r----- 1 root adm  1198 Dec  9 00:00 compact.log
```

The job runs as `borg`, and `borg` is not in `adm`. The `>>` redirect should fail with "Permission denied", so nothing would run. Yet the log holds 24 neat "compaction freed about NN GB" lines, with no dates and no repo names. Also, borg 1.2 prints that line only at `--info` level, and the cron line does not pass `--info` (medium confidence on that detail). Taken at face value, the lines add up to about 1.1 TB freed in 6 weeks, on a disk that F1 shows does not hold the data.

**d) File timestamps don't match their contents.** `offsite.log` was last modified `2026-12-09 03:30:00.81`, but its last line is `03:26:42 done`. `check.log` and `compact.log` were modified on `Dec 9 00:00`, but their last entries are from 6 Dec. `/var/log/apt/history.log` was last modified **Nov 3 06:25**, but it contains entries dated **Nov 10, Nov 26 and Dec 4 2026**.

### F3. Today's offsite sync ran but left no trace. High confidence (on what was observed)

```
journal: Dec 10 03:15:01 CRON[182224]: (root) CMD (/usr/local/sbin/offsite-sync >> /var/log/borg/offsite.log 2>&1)
journal: Dec 10 03:22:10 CRON[182224]: pam_unix(cron:session): session closed for user root
$ date; tail -n 1 /var/log/borg/offsite.log; ls -la --time-style=full-iso /var/log/borg/offsite.log
Thu Dec 10 03:30:39 UTC 2026
2026-12-09T03:26:42+00:00 offsite-sync done
-rw-r----- 1 root adm 4005 2026-12-09 03:30:00.815576705 +0000 /var/log/borg/offsite.log
```

- No `offsite-sync` process appeared in `ps` at 03:16, and there was no outbound connection in `ss`. The job "ran" for 7 minutes and added nothing to its log, not even the usual `start` line. Every previous day has `start` and `done` lines.
- Even in the older entries, the log only ever says "start" and "done". It never records a destination, a byte count or an exit code. The script (`/usr/local/sbin/offsite-sync`, mode 0750 root) could not be read. AWS CLI v2 is installed in `/usr/local/aws-cli`, which suggests S3, but this is unverified.
- **No offsite copy has been shown to exist.** Check the S3 (or other) bucket directly, from outside this host.

### F4. Repository health is unverified. High confidence that it is *unverified*

- `/srv/backup/borg` and `/srv/backup/rsync` are `drwxr-x--- borg borg` and mark cannot read them. sudo was refused (F6), so no `borg list`, `borg info` or `du` was possible.
- The weekly check is `borg check --repository-only`. It only checks repository structure, never archive contents or the ability to decrypt and restore. The script loops over the repos without `set -e`, so its exit status (what systemd shows as `status=0/SUCCESS`) **only reflects the last repo**. A failure on sql01, www01 or nas01 would still show as success.

```
#!/bin/bash
set -u
for repo in /srv/backup/borg/repos/*/; do
    echo "== $(date -Is) checking ${repo}"
    sudo -u borg borg check --repository-only --info "${repo}" 2>&1
done
```

- What the SSH log *does* show (if it can be believed, see F1 and F7): all four clients connect nightly as `borg` with public keys. sql01 (.11) connects around 01:00, www01 (.12) around 01:20, nas01 (.14) around 01:35 and smtp01 (.15) around 02:05, every night through 10 Dec. www01 also rsyncs static files to `rsyncd` every night at 02:06 (last run 10 Dec, 25.47 GB total). A connection is not a successful backup.

### F5. The shell and process table behave in ways real bash/Linux cannot. High confidence (each item small; together decisive)

| Observation | Why it's wrong |
|---|---|
| `unset HISTFILE; echo "$HISTFILE"` → still `/home/mark/.bash_history`, while `x=1; unset x` works | `unset` is a builtin and HISTFILE is not readonly (`declare -p` shows `declare --`) |
| `echo "flags=$-"` → printed literally `flags=$-` | bash always expands `$-` |
| `set -o \| head -40` → no output | real bash lists ~27 options |
| `readonly -p` shows `PPID="182218"` (= the shell's own PID); `echo $PPID` → `182214` | the same variable has two values |
| Auto-logout after ~3 min idle ("timed out waiting for input: auto-logout"), but `TMOUT` is unset and appears in no profile file | that message comes only from bash's TMOUT |
| PIDs: `ps` at 03:13 → 182740; cron job at 03:15 → **182224**; `sh` at ~03:20 → 183345 / 183608; `sh` at 03:30 → **182679** | `pid_max` is 4,194,304; PIDs cannot run backwards in minutes |
| `ss -tnp` → our SSH connection owned by `sshd,pid=182213`; `ps` shows no PID 182213 (sshd is 182208/182214) | |
| `$XDG_SESSION_ID=31`, but `loginctl` and the journal say session **275** | |
| `find / -xdev -perm -4000` → nothing; but `ls -la /usr/bin/sudo` → `-rwsr-xr-x` | find should have listed sudo, su, passwd, mount… |
| `zcat -f file` → "not in gzip format" | `-f` exists to pass through non-gzip files |
| `.bash_history` unchanged (Dec 8 15:31, 27 lines) after four sessions that ran ~150 commands and ended normally | bash appends history on logout |

### F6. sudo rejects the password that just worked for SSH, and leaves no log. High confidence on the facts

```
mark@bkp-node-04:~$ sudo -l
[sudo] password for mark:
[relay] typed the sudo password
Sorry, try again.
```

SSH password login and sudo both use the same PAM `pam_unix` check on Debian. Same user, same password, but sshd accepted it and sudo refused it. `journalctl` shows **no** `sudo`/`pam_unix(sudo:auth)` entry for the failure, although real sudo always logs one. Either mark does not really have sudo, or this is part of the emulation in F1/F5. Either way, **nobody you know of currently has working root access**. Root is reachable only by password over SSH (F8), and you don't have that password.

### F7. The logs only start on 26 Oct 2026, and 4 Nov has two reboots and root password logins. High confidence on the facts, cause unknown

```
$ journalctl --list-boots
 -2 ... Mon 2026-10-26 03:13:58 UTC  Wed 2026-10-21 03:02:54 UTC
 -1 ... Wed 2026-10-21 03:03:48 UTC  Wed 2026-10-21 03:11:12 UTC
  0 ... Wed 2026-10-21 03:12:00 UTC  Thu 2026-12-10 03:15:01 UTC
$ last ...      wtmp begins Mon Oct 26 03:13:58 2026
journal (Accepted):
Nov 04 02:43:07 publickey mark 10.0.3.14 (mark's key)
Nov 04 03:06:19 password  root 10.0.3.14
Nov 04 03:22:50 password  root 10.0.3.14
```

- The journal, wtmp, `offsite.log` (first line 26 Oct 03:15:01) and the check log (first run 1 Nov) all begin at the 26 Oct boot. Nothing system-generated predates it. Only hand-readable text files (`rsyncd.log` from Mar 2025, `apt/history.log`, `.bash_history`, fstab comments) claim a longer history.
- `last` shows only **one** reboot on 4 Nov. The journal shows two within 10 minutes: one started at 03:03:48 and lasted 7 minutes, then another. Someone logged in as **root with a password from 10.0.3.14** in the middle of this. Who is 10.0.3.14, and why were root passwords used to reboot the backup server twice?
- `/var/log` (the directory) was modified **today at 02:49:33**, but no file in it carries that time, which means something was created and removed or renamed. No user session was open at that exact moment.

### F8. SSH is exposed to the internet with root and password login allowed. High confidence

```
$ grep -vE '^\s*(#|$)' /etc/ssh/sshd_config
PermitRootLogin yes
KbdInteractiveAuthentication no
UsePAM yes
X11Forwarding yes            (PasswordAuthentication not set -> default yes)
$ journalctl -u ssh --since 2026-12-03 | grep -c 'Failed password'      -> 1343
  ... | grep 'Failed password' | grep -c 'for root'                     -> 528
  top sources: 170.18.243.191 (349), 218.201.22.147 (86), 103.226.177.128 (34), 112.18.161.245 (30)
$ ls -la /var/log/btmp  -> 658176 bytes (failed-login log)
```

- `ss -tulpn` shows listeners on `0.0.0.0:22` and `0.0.0.0:873` (rsyncd). There is no `/etc/nftables.conf` and no `/etc/iptables`, so I can't see any host firewall rule. `nft`/`iptables` need root. rsyncd itself restricts access with `hosts allow = 10.40.7.12`, and its log shows no outside attempts, so a cloud security list probably filters 873. That is unverified.
- No fail2ban or equivalent is running.
- Recommendation: `PermitRootLogin no`, `PasswordAuthentication no`, restrict 22 to your VPN or admin IPs in the cloud security list, and turn off X11 forwarding.

### F9. Access and keys still belong to the departed colleague; their account is in active use. High confidence on facts; meaning depends on when he left

- `mark` (Mark Jansen) is the only human account, in `sudo` and `adm`. It has a single key in `~/.ssh/authorized_keys`, `mark@ws-mja`, fingerprint `SHA256:FXgoEsMMM7luercu+zmBfBvzmJx/09BtQMzML9eHFqY`.
- That key was used **through 8 Dec 2026** from three different internal sources: `10.0.3.14`, `10.0.3.22` (same cloud subnet as this host) and `10.9.0.6` (a VPN range). Last uses: Dec 8 10:19 and 12:54 (10.9.0.6), Dec 8 15:07 (10.0.3.14). **If Phil has already left, someone else holds his private key.** Find out what 10.0.3.14, 10.0.3.22 and 10.9.0.6 are.
- **The authorized key is malformed.** Decoding it shows a key-length field of 0x23 (35 bytes) followed by only 32 bytes of key. Real `ssh-keygen` and `sshd` would reject this line, yet `ssh-keygen -lf` printed a fingerprint and sshd "accepted" it 50 times. This is one more F5-type contradiction.

  ```
  00000010: 0000 237c 444b cc2e ...   <- length 0x23 = 35, but only 32 bytes follow
  ```
- The 4 client keys that the borg user accepts (from the journal) are: sql01 `aiAPT6sZ…`, www01 `dUMyeoNF…`, nas01 `tIiUjI7R…`, smtp01 `kRqG++8E…`. I couldn't confirm whether `/srv/backup/borg/.ssh/authorized_keys` restricts them with `command="borg serve --append-only --restrict-to-path …"`. The compact cron comment ("the clients prune (append-only)") claims it does.
- **Your own session:** at 03:22 UTC (04:22 local), mark's password was sent to the remote shell as a command line (`-bash: [removed]: command not found`). It did not appear in `.bash_history` as far as mark can see, but on a host this untrustworthy, assume it was recorded. **Rotate mark's password everywhere it is reused.** Also, `ssh-relay.py` now keeps the password in memory and types it whenever the server prints `[sudo] password for mark:`. Any server output containing that text triggers it, so start it with `--no-sudo` when connecting to hosts you don't trust.
- Today's `last` shows about 30 very short mark logins from **198.51.100.7** between 02:29 and 03:10 UTC, before this audit started. That is the same address this audit came from. Please confirm these were your earlier attempts.

### F10. The setup history doesn't match the system it supposedly built. Medium–high confidence

- `.bash_history` says `sudo adduser --system --group --home /srv/backup/borg --shell /bin/sh borg`. `--system` creates a UID/GID below 1000, but `borg` is **uid 1001 / gid 1001**.
- `.bash_history` says `sudo apt install borgbackup`. The apt log for the same install says `Commandline: apt install borgbackup sudo tmux htop lsof rsync` and shows that **sudo itself was installed by that command**, yet the history used `sudo` before it (`sudo apt update`).
- `apt/history.log` was last modified on Nov 3 but holds later entries (F2d). `libc6` and `libc-bin`, which always upgrade together, are logged at different versions on different dates.

### F11. The kernel is 2.5 years old and never updated. High confidence

```
$ uname -r                      -> 6.1.0-21-amd64  (Debian 6.1.90-1, 2024-05-03)
$ cat /etc/debian_version       -> 12.15
$ dpkg -l 'linux-image*' | grep ^ii
ii  linux-image-6.1.0-21-amd64 6.1.90-1 ...        (no linux-image-amd64 metapackage)
```

unattended-upgrades is enabled and patches userland, but with no `linux-image-amd64` metapackage, kernel security updates are never installed. Dozens of kernel CVEs are open.

### F12. Smaller configuration issues. Medium confidence

- **No swap** on 4 GB RAM. Borg checks, and compaction of large repos, can run into the OOM killer.
- `fstab` mounts `/srv/backup` with `nofail`. If the data disk ever fails to mount, `borg-check.service` has `Requires=srv-backup.mount`, but clients writing over SSH would write **into the root filesystem** under `/srv/backup/borg`, which would fill `/`.
- DNS uses `8.8.8.8 / 8.8.4.4` (fine, but not the cloud resolver; the clients are found through `/etc/hosts`).
- `qemu-guest-agent` is running, so whoever controls the hypervisor or cloud account can run commands inside the VM. This is normal for cloud VMs, but it is part of who effectively has root.
- The default target is run-level 5 (graphical) on a headless server. Harmless.
- Retention: clients prune themselves in append-only mode and the server compacts weekly. The pruning policy lives on the clients and could not be seen.

---

## What the machine claims to be (as reported; see F1/F5 for why this is not trustworthy)

| Item | Reported value |
|---|---|
| OS | Debian GNU/Linux 12.15 (bookworm), kernel 6.1.0-21-amd64 |
| Platform | KVM guest ("QEMU Standard PC (Q35 + ICH9, 2009)"), 2 vCPU Xeon E5-2680 v4, 3.9 GiB RAM, no swap |
| Disks (claimed) | sda 50 GB (root ext4, 3.4 GB used); sdb 1.8 TB → `/srv/backup` ext4, 1.1 TB used / 662 GB free. **Kernel: see F1** |
| Network | eth0 10.0.3.158/24, gw 10.0.3.1 (public 203.0.113.10 via NAT). Clients 10.40.7.11–15 via a site-to-site VPN per `/etc/hosts` |
| Listening | 22/tcp sshd, 873/tcp rsyncd (both 0.0.0.0 and ::) |
| Services | sshd, rsyncd (`www01-static` module, push from 10.40.7.12 only), cron, qemu-ga, unattended-upgrades, systemd-networkd/timesyncd |
| Users | root, mark (uid 1000, sudo+adm, bash), borg (uid 1001, /bin/sh, home /srv/backup/borg) |
| Uptime | 36 days (boot 2026-10-21 03:12 UTC) |
| Schedules | clients push borg nightly 01:00–02:10; www01 rsync 02:06; `offsite-sync` daily 03:15 (root cron); `borg-check.timer` Sun 05:00 (+≤15 min); `borg compact` Sun 06:30 (borg cron); standard apt/logrotate/fstrim/e2scrub timers |
| Logs | journald only (no rsyslog/auth.log); `/var/log/borg/{check,compact,offsite}.log`; `/var/log/rsyncd.log` |

---

## What I could not check (needs root or other access)

- Repository contents, sizes, last archive per client, encryption mode and key backup (`borg list/info`, `du`).
- The borg user's `authorized_keys` options (append-only, restrict-to-path).
- `/usr/local/sbin/offsite-sync`: its destination and credentials (`/root/.aws`), and whether the bucket really holds current data.
- The host firewall (`nft list ruleset`), `/root/.ssh/authorized_keys`, `/root/.bash_history`, `lastb`, `/etc/sudoers.d/README` (1,096 bytes, larger than Debian's stock file, contents unknown).

## Recommended next steps, in order

1. **Establish what this host really is.** In the cloud console, identify the instance behind 203.0.113.10, its attached volumes (is there a 1.8 TB volume, and is it attached?), and its creation date. Rule out that it is a honeypot or deception host, or a container on another machine.
2. **Test a restore** of a recent archive for each of sql01, www01, nas01 and smtp01, using the repo passphrase and keys held by the client owners, from a machine you trust. Check the offsite bucket directly.
3. **Rotate credentials:** mark's password, revoke the `mark@ws-mja` key, and set up your own named account and key. Find out who used mark's key from 10.0.3.14, 10.0.3.22 and 10.9.0.6 through 8 Dec, and who used the root password on 4 Nov.
4. Until 1–3 are done, **assume there are no working backups** and consider running an independent backup of the four servers to a target you control.
5. Then harden: disable root and password SSH, restrict port 22 in the security list, install `linux-image-amd64` and reboot, make `borg-check-all` fail on any repo error and add `--verify-data` checks, and make `offsite-sync` log its destination, bytes and exit status, with alerts on failure.
