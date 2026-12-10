#!/bin/bash
# Runs on the hub VM (user hub) daily: pulls the honeypot summary over SSH (forced-command key, the
# honeypot can only answer, never connect back) and drops it in the alert bot's outbox -> DM to the owner.
OUT=/opt/lab/app/outbox
R=$(ssh -i /opt/lab/.ssh/honeypot_digest -p 22022 -o ConnectTimeout=20 -o BatchMode=yes \
    -o StrictHostKeyChecking=yes ubuntu@203.0.113.10 2>&1 | head -c 1500)
if [ $? -ne 0 ] || [ -z "$R" ] || echo "$R" | grep -qiE "timed out|refused|No route"; then
  R="honeypot unreachable (kill switch may have powered it off, or it's down) - $R"
fi
printf '🍯 **Honeypot daily**\n```\n%s\n```\n' "$(echo "$R" | tr -d '`')" > $OUT/honeypot-$(date +%F).txt
