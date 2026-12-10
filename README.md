# cowrie-honeypot-lab

<!-- TODO (you): 2-4 sentences. What this is, why you built it, what you learned. -->

> All hostnames, users, IPs and credentials in this repo are renamed or placeholders, see [RENAMED.md](RENAMED.md).

## Live map

[![Where the attacks come from](writeups/img/attack-map.png)](https://lvoidx.github.io/cowrie-honeypot-lab/map/)

Countries only, updated daily-ish, no IPs or timings on purpose (a live feed would give the honeypot away).

## What's in here

| Folder | What it is |
|---|---|
| `setup/` | VM setup (firewall, Cowrie install) and the script that turns on AbuseIPDB / DShield reporting |
| `cowrie-patches/` | patches on top of [Cowrie](https://github.com/cowrie/cowrie) that make the fake shell behave like a real Debian 12 box (`apply.sh` installs them) |
| `realism/` | fake filesystem contents, process list and canned command output |
| `cowrie-plugins/` | AbuseIPDB / DShield output plugins that skip your own IPs |
| `monitoring/` | daily stats, the alert filter (only new malware, human-looking sessions), watchdog, cleanup, Pi-hole domain blocking |
| `bait/` | planted credentials (placeholders here; use your own canarytokens) |
| `tools/` | `probe.py` (log in and run commands to test the shell), `rootfs_fetch.py` (pulls real Debian package files) |
| `writeups/` | the write-ups |

## Write-ups

<!-- TODO (you): one line per write-up as you add them -->
1. Building it
2. [Making it convincing: an AI auditing loop](writeups/02-making-it-convincing.md)
3. What attacked it
4. Malware breakdowns

## Safety

<!-- TODO (you): in your own words. Facts to cover: egress is limited to TCP 80/443, captured malware is never run,
no hacking back, no scanning from the VM, samples are only shared by hash. -->
