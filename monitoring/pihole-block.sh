#!/bin/bash
# Hub VM, root (lab-honeypot-block.path fires on change): honeypot-alerts.py (user hub, no sudo) appends malware
# hosting domains to the queue; here they become exact-domain denies on the Pi-hole, so the owner's devices can't reach
# them. Domains are re-validated here (the queue is written from attacker-controlled data).
Q=/opt/lab/honeypot-block.txt
LOG=/var/log/honeypot-pihole-block.log
[ -s "$Q" ] || exit 0
T=$(mktemp); mv "$Q" "$T"; install -o hub -g hub -m 644 /dev/null "$Q"
grep -E '^[a-z0-9]([a-z0-9-]{0,62}\.)+[a-z]{2,24}$' "$T" | sort -u | while read -r d; do
  pihole deny -q "$d" --comment "honeypot malware host $(date +%F)" && echo "$(date -Is) denied $d" >> $LOG
done
rm -f "$T"
