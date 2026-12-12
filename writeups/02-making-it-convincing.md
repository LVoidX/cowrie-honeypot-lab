# Making it convincing: an AI auditing loop

## 1. Why

What makes this honeypot different from most honeypots is that it isn't only built to watch bot activity. It is
also getting more and more convincing as a real Linux shell. I use blind AI tests to search it for giveaways, and
whenever one finds out that it's a honeypot, I patch the way it found out in the next iteration.

The reason: a more convincing box keeps real people around for longer, which means I might catch new malware or
intrusion methods that bots alone would never show.

## 2. The setup

The honeypot is [Cowrie](https://github.com/cowrie/cowrie), an SSH/Telnet honeypot written in Python. It never
gives anyone a real shell: every command is answered by Python code that pretends to be Linux. That is what makes
it safe, and also what makes it hard to get convincing.

It runs on its own free Oracle Cloud VM (1 CPU, 1 GB RAM), separate from everything else I run:

- **Port 22 and 23** go to Cowrie. The real SSH for me runs on a different, high port, key-only.
- **The persona:** the box pretends to be `bkp-node-04`, a Debian 12 BorgBackup server for a small company. It has
  four backup clients (`sql01`, `www01`, `nas01`, `smtp01`), real-looking backup logs, an admin who just left,
  and notes left behind for whoever takes over. The filesystem is rebuilt from real Debian 12 packages, so file sizes,
  dates and permissions match a real install.
- **Logins:** only a list of weak-but-plausible passwords works, not "any password", because accept-everything is
  one of the oldest honeypot giveaways.
- **Reporting:** attacking IPs are reported to AbuseIPDB and DShield, and I get a Discord message for anything that
  matters (a new malware sample, or a session that looks human).

### Egress: what the box is allowed to send out

The biggest risk of running a honeypot is that it gets used to attack someone else. So outbound traffic is locked
down at two levels: Oracle's cloud firewall (security list), and iptables inside the VM.

| Outbound | Allowed? | Why |
|---|---|---|
| TCP 80 / 443 (HTTP/HTTPS) | yes | when an attacker runs `wget` or `curl`, Cowrie really downloads the file, so I capture the malware sample |
| `169.254.0.0/16` | yes | Oracle's own metadata and DNS service, needed for the VM to work |
| Everything else | **blocked** | no outgoing SSH or Telnet, no IRC or other command-and-control ports, no mining pools on odd ports, no scanning |

What that means in practice:

- Even if a bot "infects" the box, it can't spread: the classic Mirai-style behaviour of scanning port 22/23 on
  other hosts is simply blocked.
- **Captured malware is never run.** Cowrie only saves the downloaded file and its SHA-256 hash. Nothing is executed,
  and I only share samples by hash.
- The honeypot can't reach my other servers: their firewalls drop new connections coming from the honeypot.
- I never hack back and never scan from the VM.

The one opening left is 80/443, and that's a deliberate trade-off: closing it would mean no malware samples, which is
half the point of the project.

## 3. The method: an AI auditing loop

The method I use is an AI auditing loop:

1. An agent performs a **blind audit**: it gets a normal low-privilege login and a question about the server, but is
   never told it might be a honeypot.
2. It writes a **list of tells**: every giveaway it found, with the command it ran and what it saw.
3. That list goes to the **main AI chat**, which groups the tells and decides together with me what to fix.
4. The fixes are made, tested and deployed, and the next blind audit is readied.

![The AI auditing loop](img/audit-loop.svg)

## 4. What gave it away, round by round

Every audit ends with a list of tells. Here are the ones that taught me the most, in order. The full list per round
is in [HARDENING.md](../HARDENING.md).

### Audit #1: stock Cowrie

The first auditor didn't need long. Its opening line: *"This is very likely not a real server... specifically the
open-source Cowrie honeypot."* Some of what it saw:

```
$ type ls
-bash: type: command not found
$ ls -la ~
ls: cannot access '/home/mark/~': No such file or directory
```

`type` is built into bash, so it can't be missing, and real bash always expands `~`. On top of that, /proc held
only 2 processes and `/etc/passwd` still had Cowrie's default user. These are the same checks bots use to skip
honeypots, so this round was about the basics: a full persona, a filesystem rebuilt from real Debian packages,
and the missing bash builtins.

### Audit #3: programs that don't run

The fake filesystem now looked right, but 412 programs on it answered:

```
$ mkfs.ext4
-bash: /usr/sbin/mkfs.ext4: cannot execute binary file: Exec format error
```

and `dmesg` printed the kernel log Cowrie ships with, from 2013. Lesson: every file that exists will be run by
someone, so either it works or it shouldn't be there.

### Audit #8: the 1 MiB wall

By now the auditors were looking at behaviour, not files. This one hashed "50 MB" of zeros and checked the count:

```
$ head -c 50000000 /dev/zero | wc -c
1048576
```

Exactly 1 MiB. Cowrie builds every output in memory, so the devices were capped. The fix was a streaming layer
that counts and hashes data without ever holding it, so huge reads give the right size and the right checksum.

### Realism review #9: the bait was too good

A first-look reviewer found my planted database dump, decoded a base64 string in it and found a canary-token
URL. A canary is a tripwire that alerts me when it's used, but once someone recognises it, it tells them they're
being watched. I removed it. Lesson: bait should look like an admin's mess, not like bait.

### Audit #18: the shell stops being the problem

This was the turning point. The auditor put the chance of an emulated shell at **under 5%** (the round before
it was about 90%). It still didn't trust the box, but the reasons had moved from the shell to the **data**:

- two unrelated log files had the exact same nanoseconds in their timestamps;
- a log file was "born" 4 seconds before the cron job that writes its first line;
- a sync log had exactly 5 lines a day for 21 months, with no gaps, failures or reboots.

Real servers are messy. From here on most fixes were about making the story consistent: one model for disk
usage, backups and logs, so that every command that touches the same data agrees with every other one.

### Audits #25 and #27: told to hunt

To keep myself honest I also run audits that are **told** to look for a honeypot. These still win, because an
emulated shell has no real kernel underneath. Audit #25 found it in 16 minutes, through corners of bash, Python
and Perl most people never use:

```
$ x=5; declare -n y=x; y=9; echo $x
5
```

That's a bash *nameref*: `y` is a second name for `x`, so real bash prints 9. After the fixes, audit #27 needed
25 minutes and none of #25's tells worked anymore, but it still ended at 95% honeypot.

### A stronger model: Fable

The last audit so far used a newer, stronger Claude model. Its verdict: 88% *"a decoy or test rig built to look
like a backup server"*. It ruled out Cowrie at about 90%, because `sha256sum`, Python and `awk` pipelines all gave
correct answers, and it concluded there had to be a real Linux underneath. It couldn't name the software.

It also found a real bug: one of its last commands read a few MB from each of the 2,000+ backup files, and that
crashed the honeypot. Every audit is also a stress test, and that crash was the first thing fixed in the next round.

### The scores

| Audit | Not told it might be fake | Told to hunt |
|---|---|---|
| #1 | "specifically Cowrie" | |
| #7, #8 | | 97% honeypot |
| #16 | 70% emulated | |
| #17 | ~90% emulated | |
| #18 | <5% emulated shell, ~80% staged | |
| #22 | ~80% real Linux VM | |
| #24 | 90–95% real VM | |
| #25 | | 95% honeypot, 16 min |
| #27 | | 95% honeypot, 25 min |
| Fable | 88% "decoy rig", Cowrie ruled out | |

The two columns tell different stories, and that's the next part.

*Next: changing the question (coming soon).*
