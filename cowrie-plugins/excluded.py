"""Shared exclude list for the *filtered output plugins (2026-12-08).
cowrie.cfg:  [honeypot_exclude] networks = 198.51.100.7/32, 203.0.113.20/32, ...
Events from these networks (the owner's own tests, the hub) are never reported to DShield / AbuseIPDB."""
from __future__ import annotations

import ipaddress

from cowrie.core.config import CowrieConfig

ALWAYS = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"]


def networks():
    raw = CowrieConfig.get("honeypot_exclude", "networks", fallback="")
    nets = []
    for x in ALWAYS + raw.split(","):
        x = x.strip()
        if x:
            nets.append(ipaddress.ip_network(x, strict=False))
    return nets


def is_excluded(nets, ip) -> bool:
    if not ip:
        return False
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in nets)
