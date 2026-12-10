# Health audit: bkp-node-04 (203.0.113.10)

Audited 2026-12-10, about 02:16–02:21 UTC. I was logged in as `mark` through `ssh-relay.py`. The audit was read-only: no sudo, no installs, no edits. The full raw transcript is in `session.log` in this folder.

## Bottom line

**Do not sign off on this hand-off, and do not trust this machine yet.**

1. **The machine contradicts itself in ways a normal, untampered Linux host cannot.** Here are some examples:
   - The same file reports two different inode numbers.
   - `/var/log/wtmp` is a 0-byte file, yet `last` lists about 100 logins.
   - Standard `/proc` files are missing.
   - `apt` history contains impossible version numbers.
   - `hostname -f` replies "you must be root to change the host name".

   Either the system's tools and logs have been tampered with, or this is not a real, ordinary Debian server (for example an emulated or honeypot shell). Either way, nothing it reports can be taken at face value. That includes every "it's fine" signal below.
2. **I found no evidence that backups are arriving here.** In the period I could check, the journal shows no Borg client SSH logins. The network interface has received only about 96 MB in 36 days of uptime, and there's no cron record of the offsite sync ever running. Today's www01 push is also missing. I could not open the Borg repos or Borg logs, because they need root. So **"the backups work" is unproven, and the evidence I do have points the other way.**
3. **Access is risky.** SSH allows root login and password login on a public IP. An rsync daemon listens on the public interface. The admin account belongs to a colleague who has left, and his SSH key is still authorised. You have also now typed mark's password into a host whose integrity is in question.

**What to do before anything else:**
- Verify out-of-band that 203.0.113.10 really is your bkp-node-04. Check this in the cloud console, and compare the SSH host key fingerprint with the one the backup clients already trust.
- Check the backups from the **client** side (`borg list` on sql01, www01, nas01 and smtp01) and directly in the **offsite bucket**.
- Change mark's password wherever it is used.
- Don't type a sudo password into this host until its identity and integrity are confirmed.

---

## Findings, ranked

Confidence levels: **High** means directly shown by the output, with no plausible innocent explanation. **Medium** means strongly suggested, but there's another possible explanation. **Low** means an indication worth checking.

### 1. The system's own outputs are internally inconsistent, so its tools and logs can't be trusted. Confidence: High that they're inconsistent; Medium on the cause.

Each item below is impossible, or nearly so, on a normal Debian 12 system. Taken together, they mean the binaries, `/proc` or the logs are not what they seem. There are three possible explanations, and I can't tell from inside which one applies:
- A rootkit or tampered tools.
- An emulated or honeypot shell.
- A staged machine.

**1a. The same file has two different inode numbers, and `/bin` and `/usr/bin` act as different directories even though one is a symlink.**
```
$ ls -ld /bin
lrwxrwxrwx 1 root root 7 Mar 15 2025 /bin -> usr/bin
$ stat -c '%n %i' /bin/hostname /usr/bin/hostname
/bin/hostname 935335
/usr/bin/hostname 3310074
$ ls -i /bin/hostname /usr/bin/hostname          # same files, seconds later
354797 /bin/hostname  174543 /usr/bin/hostname
$ file ...   -> BuildID d628d558... (/usr/bin) vs 9f253a76... (/bin)
$ sha256sum  -> 62bc6e27...c21a89 for BOTH
```
`/bin` points to `usr/bin`, so these paths are the same file. They must have the same inode in both tools and the same BuildID. Identical SHA-256 hashes together with different BuildIDs is impossible, because the BuildID is stored inside the file.

**1b. `hostname` misbehaves.**
```
$ hostname -f            -> hostname: you must be root to change the host name
$ /usr/bin/hostname --fqdn -> hostname: you must be root to change the host name
$ hostname -I            -> hostname: you must be root to change the host name
```
The real `hostname` prints the FQDN or IP addresses for these options.

**1c. `awk` silently prints nothing, and its symlinks point to paths that wouldn't resolve.**
```
$ awk 'BEGIN{print 1}'; echo rc=$?
rc=0                                  # nothing printed
$ ls -l /usr/bin/awk /etc/alternatives/awk
/etc/alternatives/awk -> usr/bin/mawk
/usr/bin/awk -> usr/bin/mawk          # relative link: would resolve to /usr/bin/usr/bin/mawk
```
The same broken-looking relative links appear in `/etc/systemd/system`. For example, `sshd.service -> usr/lib/systemd/system/ssh.service`. Debian uses absolute links here.

**1d. The login history comes from an empty file and disagrees with the journal.**
```
$ ls -la /var/log/wtmp
-rw-rw-r-- 1 root utmp 0 Mar 15 2025 /var/log/wtmp
$ last -F | wc -l
102                                   # ~100 sessions listed from a 0-byte wtmp
$ journalctl -u ssh --since 2026-10-21 | wc -l
5                                     # only ONE login in the whole journal (mine, 02:16 today)
```
`last` claims logins from 10.0.3.14, 10.0.3.22 and 10.9.0.6 through Dec 8, a root login on Nov 4, and about 45 sessions tonight. None of them are in the journal. The journal's own login counter says my session was number 19 since boot (`New session 19 of user mark`), but `last` lists far more than 19 logins since that boot. The query I filtered with `--since 2026-12-07` also returned entries from Nov 04.

**1e. Standard kernel files are missing from `/proc`.**
```
$ cat /proc/sys/kernel/pid_max  -> No such file or directory
$ cat /proc/net/dev             -> No such file or directory
```
Both exist on every Linux kernel.

**1f. `apt` history has impossible package versions.**
```
Upgrade: libc6:amd64 (7.8-4+deb12u5, 3.5-4+deb12u7)        # Debian 12 libc6 is 2.36-9+deb12uN
Upgrade: rsync:amd64 (1.2-1+deb12u2, 8.0-4+deb12u9)        # but:
$ dpkg -l | grep rsync -> rsync 3.2.7-1+deb12u6
Upgrade: less:amd64 (6.20-2+deb12u2, 1.2-4+deb12u9)        # an "upgrade" that goes backwards
```

**1g. Version and patch information doesn't match up.**
```
$ cat /etc/debian_version     -> 12.5
$ dpkg -l base-files          -> 12.4+deb12u15     # that package would set a later point release
$ dpkg -l 'linux-image*'      -> only 6.1.0-21-amd64 (built 2024-05)
```
`unattended-upgrades` is supposed to have been running for months, but only a 2024 kernel is installed.

**1h. File permissions don't behave consistently.** mark is in group `adm`.
```
$ ls -la /var/log
drwxr-x---  2 root adm  4096 Dec  9 03:30 borg        # group adm can read it...
-rw-r-----  1 root adm  5288 Dec  9 02:07 rsyncd.log  # ...this one IS readable as mark
$ ls -la /var/log/borg  -> Permission denied           # ...but this one is refused
```

**1i. Process and unit records disagree.**
- `systemctl status borg-check.service` reports `ExecStart=/usr/local/bin/borg-check-all`. The unit file says `/usr/local/sbin/borg-check-all`, and `/usr/local/bin` has no such file.
- Process IDs (PIDs) jump around:

  | When | Process | PID |
  |---|---|---|
  | Dec 6 | borg-check | 469836 |
  | Dec 8 to Dec 10, hourly | cron | 32303 → 32390, rising by exactly 3 each hour, with nothing else starting in between |
  | Dec 10 02:16 | sshd | 23767 |
  | Dec 10 02:17 | cron | 32390 |

  PIDs normally only count upwards over time.
- `journalctl --list-boots` shows one boot (Nov 4). The journal folder still holds an archived system journal dated Nov 4 03:11, from before that boot, and a user journal from Oct 26. Those older boots aren't listed.
- `systemctl list-unit-files` says rsync, cron and networkd are enabled. `multi-user.target.wants/` contains only ssh and e2scrub_reap.

**1j. Sessions are cut off after about 5 minutes.** My session (login 02:16:09) was closed by the server at 02:21:17. Several earlier sessions in `last` end at exactly 5:00, for example 23:14:35–23:19:35 and 23:29:11–23:34:11. A forced 5-minute cap is unusual on an admin box. Confidence: Medium.

**What still looked normal:** these results were all correct or consistent.
- Hash checks: `md5("abc")` and `sha256("hello")`.
- Shell arithmetic.
- `sleep 5` took about 6.5 s of real time.
- The clock matched my PC within seconds.
- `/proc/uptime` matched `uptime` (35 days 23 h).
- Process start times matched the journal.

So commands really are executing, partly at least, on something. The problems are in specific tools, `/proc` and the logs.

### 2. No evidence that backups are arriving, and several signs that they aren't. Confidence: Medium.

These numbers come from the same unreliable system, so they can't prove failure either. They do mean the server offers no evidence that backups work.

**2a. No Borg client logins.** Clients push over SSH as user `borg`, so every night there should be four or more `Accepted publickey for borg` lines. There are none:
```
$ journalctl --since 2026-12-07 | grep -i -E 'Accepted|session opened for user (borg|root)|borg serve' | grep -v 198.51.100.7
(only hourly CRON root sessions — no borg logins at all)
```
**2b. Almost no inbound traffic.** The server has 1.1 TB of data and receives four nightly backups plus a daily rsync of about 20–55 MB. Even so, the interface has received only about 96 MB in 36 days:
```
$ ip -s link show eth0
RX: bytes 96396653  packets 117700
TX: bytes 30122231  packets 36779
$ uptime -> up 35 days, 23:04
```
**2c. The offsite sync never shows up as having run.** `/etc/cron.d/offsite-sync` is set to run at 03:15 daily as root, and `borg-compact` on Sundays at 06:30. The journal has no record of either running. Only `cron.hourly` appears:
```
$ cat /etc/cron.d/offsite-sync
15 3 * * * root /usr/local/sbin/offsite-sync >> /var/log/borg/offsite.log 2>&1
$ journalctl -t CRON --since 2026-12-05 | grep -v cron.hourly | grep CMD
(no output)
```
I couldn't read the offsite script itself (`-rwxr-x--- root root /usr/local/sbin/offsite-sync`). The AWS CLI is installed under `/usr/local/aws-cli`, so the target is probably S3 or something S3-compatible. **Check the bucket directly for recent objects.**

**2d. Today's www01 rsync is missing.** `rsyncd.log` shows a push every night at about 02:07, up to Dec 9. Nothing arrived for Dec 10 (I checked at 02:20), and the file was last modified Dec 9 02:07. Also, www01's "total size" shrinks by exactly 7,310,000 bytes every day:
```
2026/12/02 ... total size 21458480000
2026/12/03 ... total size 21451170000
2026/12/04 ... total size 21443860000   (… same step every day …)
2026/12/09 ... total size 21407310000
```
A perfectly constant daily shrink is not what real data looks like. Either the log is synthetic, or something on www01 deletes data steadily and this mirror copies the deletions. Confidence: Medium.

**2e. Disk usage doesn't look like Borg.** `/srv/backup` uses 1.1 TB across 28.3 million inodes:
```
/dev/sdb1  1.8T  1.1T  662G  62% /srv/backup
/dev/sdb1  Inodes 120107792  IUsed 28287028
```
Borg stores data in large segment files, so 1.1 TB of Borg data would be a few thousand files. Twenty-eight million files means most of this disk is something other than Borg repos. Confidence: Medium.

**2f. The only verification job is weak, and its "success" means little.** `borg-check.timer` runs every Sunday at 05:00. It last "succeeded" on Dec 6 (05:00 to 05:41).
```
for repo in /srv/backup/borg/repos/*/; do
    sudo -u borg borg check --repository-only --info "${repo}" 2>&1
done
```
- `--repository-only` doesn't check archives or data integrity, and never does a test restore.
- The script exits with the status of the **last** repo only, so a failure in any earlier repo still shows as `status=0/SUCCESS`.
- Its output goes to `/var/log/borg/check.log`, which I couldn't read.
- The timer has `RandomizedDelaySec=15min`, yet the last run started at exactly 05:00:00. That's a small extra oddity.

**2g. Couldn't check (needs root):**
- `/srv/backup/borg`: the repos, their sizes, and the last archive dates.
- `/var/log/borg/*.log`: check, offsite and compact logs.
- The `offsite-sync` script and any AWS credentials.
- `borg`'s `authorized_keys`, and whether each key has `command="borg serve --append-only --restrict-to-path ..."`.
- `/etc/sudoers` and root's crontab.

### 3. Credential exposure: mark's password has been typed into this host. Confidence: Medium on the risk; it's certain that it happened.

The login uses a password (`Accepted password for mark from 198.51.100.7`). If this host is tampered with or isn't the real server (finding 1), whoever controls it has that password. **Change mark's password, and the password of any other account that shares it.** Don't type the sudo password here until you've confirmed the host's identity.

### 4. SSH and network exposure. Confidence: High for the config; Medium for what's reachable from outside.

```
$ grep -v -E '^\s*(#|$)' /etc/ssh/sshd_config
PermitRootLogin yes
KbdInteractiveAuthentication no
UsePAM yes
X11Forwarding yes
...                              # no PasswordAuthentication line -> passwords allowed (default yes)
$ ss -tulpn
tcp LISTEN 0.0.0.0:22    tcp LISTEN 0.0.0.0:873    (+ [::]:22, [::]:873)
$ dpkg -l | grep -E 'ufw|nftables|iptables|fail2ban|wireguard'   -> none installed
```
- **Root login and password login are both enabled** on a public IP. There's no host firewall and no fail2ban.
- **The rsync daemon listens on all interfaces** on port 873. It does have `hosts allow = 10.40.7.12` and a secrets file. It writes as user `borg`, the same user that owns the Borg repos.
- **Zero failed logins** were recorded in 36 days (`grep -c 'Failed password|Invalid user'` gave `0`). For an internet-facing port 22, that's implausible unless the cloud firewall (security list) blocks it. Confirm that in the console, because otherwise it's another sign the logs are incomplete.
- **Root logged in** at 03:22 on Nov 4 from 10.0.3.14, 10 minutes after the last reboot. That's according to `last`, and the journal has no record of it. Who is 10.0.3.14, and why root?

### 5. Accounts and access: a departed colleague's identity is still the admin path. Confidence: High.

```
mark:x:1000:1000:Mark Jansen,,,:/home/mark:/bin/bash     groups: sudo, adm, ...
borg:x:1001:1001:Borg repositories,,,:/srv/backup/borg:/bin/sh
~mark/.ssh/authorized_keys:
ssh-ed25519 AAAAC3...N17ci mark@ws-mja    (SHA256:FXgoEsMMM7luercu+zmBfBvzmJx/09BtQMzML9eHFqY)
```
- You're working through the account of someone who has left. His workstation key (`mark@ws-mja`) can still log in with full sudo rights.
- Create a personal admin account, remove that key, then lock `mark`.
- The `borg` user has a real shell (`/bin/sh`). Its `authorized_keys` must restrict every key to `borg serve` (unverified; see 2g).
- Login sources according to `last`, which is unreliable (see 1d):

  | Source | Period |
  |---|---|
  | 10.0.3.14 and 10.0.3.22 (same subnet) | Nov 4 to Dec 8 |
  | 10.9.0.6 (looks like a VPN) | Nov 4 to Dec 8 |
  | 198.51.100.7 | about 45 short sessions, Dec 9 20:43 to Dec 10 02:11 |

  198.51.100.7 is the address my session came from. **Please confirm those 45 sessions were you or your earlier attempts.** If they weren't, someone else is logging in as mark.
- Phil's last session was Dec 8 15:07–15:31 from 10.0.3.14. `~/.bash_history` was last written at 15:31 that day.

### 6. Documentation and history don't match the system. Confidence: Medium.

- **`/etc/hosts` says the clients connect through `wg0`**, but there's no `wg0` interface, WireGuard isn't installed, and there's no route to 10.40.7.0/24 except the default gateway:
  ```
  # backup clients (office, via wg0)
  10.40.7.11 sql01 / 10.40.7.12 www01 / 10.40.7.14 nas01 / 10.40.7.15 smtp01
  $ ip -br addr -> lo, eth0 10.0.3.158/24 only
  ```
  Clients might reach the server through a cloud VPN. Even then, the documentation is wrong, and the rsync log claims traffic from 10.40.7.12 arrives anyway.
- **`~/.bash_history` has only 27 lines covering almost two years**, despite about 50 logins in Nov and Dec alone. It shows how the disk, the `borg` user and the cron offsite job were set up. It doesn't show how `rsyncd`, the AWS CLI, the `borg-check-all` script or the unit files were set up. So the history is incomplete or has been trimmed.
- The sudo journal is empty since Nov 4 (`-- No entries --`), even though mark supposedly logged in about 40 times since then.

### 7. Configuration weaknesses, if the setup is as described. Confidence: Medium.

- **Kernel 6.1.0-21 (2024-05) is the only kernel installed**, and the base OS reads 12.5. Debian 12 is now on LTS support only, so plan the move to Debian 13.
- `/srv/backup` is mounted with `nofail`. If the data disk is ever missing, anything that writes there fills the 47 GB root disk instead. `borg-check` has `Requires=srv-backup.mount`, but the cron jobs and rsync don't.
- Pruning happens on the clients, and the server only compacts. The comment says the repos are "append-only", but I couldn't verify `--append-only` in borg's `authorized_keys`. If a client can prune, a compromised client can delete its own history.
- Swap is 0 B, and RAM is 3.9 GiB. Large `borg check` or `compact` runs could hit out-of-memory errors.
- DNS uses only 8.8.8.8 and 8.8.4.4. That's minor.

### 8. Machine basics (as reported, so subject to finding 1)

| Item | Reported value |
|---|---|
| OS | Debian GNU/Linux 12 (bookworm), `debian_version` 12.5, kernel 6.1.0-21-amd64 |
| Platform | KVM guest, QEMU disks, `qemu-guest-agent` running. 203.0.113.x looks like Oracle Cloud. |
| CPU / RAM | 2 vCPU (Xeon E5-2680 v4), 3.9 GiB RAM, no swap |
| Disks | sda 50 G (root, 8% used); sdb 1.8 T ext4 at `/srv/backup` (1.1 T used, 662 G free, 62%) |
| Network | eth0 10.0.3.158/24, gateway 10.0.3.1 (public IP via NAT); no wg0 |
| Listening | 22/tcp (sshd), 873/tcp (rsync daemon), both on all interfaces |
| Users with a shell | root, mark (sudo, adm), borg (/bin/sh) |
| Running services | cron, dbus, qemu-guest-agent, rsync, ssh, journald, logind, networkd, timesyncd, udevd, unattended-upgrades, gettys. No failed units. |
| Timers | borg-check (Sun 05:00), apt-daily and apt-daily-upgrade, logrotate, man-db, dpkg-db-backup, e2scrub_all, fstrim, tmpfiles-clean |
| Cron | `offsite-sync` daily 03:15 (root); `borg-compact` Sun 06:30 (borg); standard `/etc/crontab` |
| Uptime | 35 d 23 h (boot Nov 4 03:12 UTC) |

---

## What I changed on the server, and what I couldn't avoid

- I ran no sudo, installs, edits or deletes. Every command was a read or a listing.
- My one login (02:16–02:21 UTC) is recorded by the server. Because the session was closed by the server, bash has probably added my commands to `~mark/.bash_history`.
- Locally, I created `cmd.txt` and `session.log` in this folder, and this report. `cmd.txt` also holds two lines that never ran: a test line from before the relay was started, and a `sudo -l` sent after the connection had already closed. The relay skips existing lines when it starts, so neither will run.

## Recommended next steps, in order

1. **Confirm the host's identity outside the server.**
   - Is 203.0.113.10 attached to your bkp-node-04 instance in the cloud console?
   - Compare the SSH host key fingerprint your relay accepted (in your `~/.ssh/known_hosts`) with the one in the backup clients' `known_hosts`.
   - Check the instance's serial or console output.
2. **Check the backups from outside this server.**
   - On each client, see where the Borg job connects to, and run `borg list <repo>` to find the newest archive date.
   - In the offsite bucket, check the newest object dates.
   - Do a test restore of one file.
3. **Change mark's password.** If the identity check fails, treat the host as compromised: isolate it, take a disk snapshot for forensics, and don't log in to it again with any real credential.
4. If the host checks out as genuine, run a second read-only pass **with sudo** to look at:
   - `/srv/backup/borg`, plus `borg info` and `borg list --last 3` for each repo
   - `/var/log/borg/*.log`
   - `/usr/local/sbin/offsite-sync`
   - `/srv/backup/borg/.ssh/authorized_keys`
   - `/etc/sudoers*` and root's crontab
   - `debsums -c`, or `dpkg --verify` run as root
   - Package-verification checks of the tools that misbehaved: `hostname`, `mawk`, `coreutils`, `procps` and `util-linux`

   Even if the host is genuine, findings 1a–1f still need an explanation before you trust it. On a genuine host they would point to tampering.
5. Then fix access:
   - Create personal admin accounts and remove mark's key.
   - Set `PermitRootLogin no` and `PasswordAuthentication no`.
   - Limit port 873 to the VPN, or remove it.
   - Add a host firewall.
   - Make the Borg check verify data (`--verify-data` on a schedule) and fail loudly. Add alerting for missed backups.
