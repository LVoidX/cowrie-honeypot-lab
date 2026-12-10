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

*Next: what gave it away, round by round (coming soon).*
