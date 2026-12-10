# What was renamed in this repo

This is the code of a honeypot that is **still running**. If the real names were published, anyone could check a box
against this repo and know it's a honeypot. So every detail that identifies the live box has been replaced in this
public copy. The code works the same; only the names and values are different.

| What | In this repo | Notes |
|---|---|---|
| Fake hostname | `bkp-node-04` | the persona is still "a BorgBackup repository server" |
| Fake admin user | `mark` (Mark Jansen, workstation `ws-mja`) | different user, name and passwords on the live box |
| Accepted passwords | `realism/userdb.txt` | an example list, not the one the live box accepts |
| Backup clients | `sql01`, `www01`, `nas01`, `smtp01` | |
| Company / S3 bucket | `hbx`, `hbx-backup-offsite` | |
| Internal IPs | `10.40.7.x`, `10.0.3.x`, `10.9.0.6` | |
| Public IPs | `203.0.113.x`, `198.51.100.x`, `192.0.2.x` | reserved documentation ranges (RFC 5737), not real hosts |
| Admin SSH port | `22022` | |
| Disk UUIDs, rsync secret, boot date | random / shifted | |
| Bait credentials (AWS keys, WireGuard keys, MySQL dump) | placeholders | the live ones are real [canarytokens](https://canarytokens.org); make your own |
| Hidden "visitor log" trail paths | renamed | the real trail is not published |

What is **not** in this repo:
- Any API key or token (AbuseIPDB, DShield, the alert bot). Configs are read from files that are not included.
- The owner's home IP and the hosting account details.
- Malware. Captured samples are only ever referred to by SHA-256 hash.

The attacker IPs mentioned in code comments are real: they are public scanners/loaders seen hitting the honeypot.
