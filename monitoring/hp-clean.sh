#!/bin/bash
# Hourly caps: Cowrie logs kept 30 days, captured downloads max 1 GB (oldest deleted first), tty logs 500 MB.
V=/home/cowrie/cowrie/var
find $V/log/cowrie -type f -mtime +30 -delete 2>/dev/null
cap() { # dir, MB
  while [ -d "$1" ] && [ $(du -sm "$1" | cut -f1) -gt $2 ]; do
    f=$(ls -tr "$1" | head -1); [ -z "$f" ] && break; rm -f "$1/$f"
  done
}
cap $V/lib/cowrie/downloads 1024
cap $V/lib/cowrie/tty 500
