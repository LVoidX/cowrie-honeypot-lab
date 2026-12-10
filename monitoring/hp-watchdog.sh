#!/bin/bash
# Kill switch: if the honeypot sends >1 GB in an hour or >5 GB in a day, stop Cowrie and power off.
# (Free tier allows 10 TB/month out; this is to stop abuse long before anyone else notices.)
D=/var/lib/hpwd; mkdir -p $D; L=$D/tx.log
IF=$(ip route show default | awk '{print $5; exit}')
TX=$(cat /sys/class/net/$IF/statistics/tx_bytes); NOW=$(date +%s)
echo "$NOW $TX" >> $L; tail -n 1500 $L > $L.tmp && mv $L.tmp $L
check() { # $1=seconds back, $2=byte limit
  old=$(awk -v t=$((NOW-$1)) '$1>=t{print $2; exit}' $L)
  [ -n "$old" ] && [ $((TX-old)) -gt $2 ] && [ $((TX-old)) -gt 0 ]
}
if check 3600 1000000000 || check 86400 5000000000; then
  echo "$(date -Is) KILL: outbound spike tx=$TX" >> $D/kills.log
  systemctl stop cowrie endlessh; shutdown -h now
fi
