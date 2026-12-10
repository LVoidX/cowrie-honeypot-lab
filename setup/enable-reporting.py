#!/usr/bin/env python3
"""Run on the honeypot as root. Reads KEY=VALUE lines from stdin (so keys never show up in `ps`/shell history):
    abuseipdb_key=...      (abuseipdb.com -> Account -> API)
    dshield_userid=...     (isc.sans.edu -> My Account -> My Reports info)
    dshield_key=...        (same page, API key; raw, not base64)
    exclude=198.51.100.7/32,203.0.113.20/32   (optional; replaces the exclude list)
Writes cowrie.cfg sections (only for the services whose keys were given) and restarts Cowrie.
The *filtered plugins (plugins/ here -> src/cowrie/output/) drop events from excluded networks."""
import configparser, os, shutil, subprocess, sys, time

CFG = "/home/cowrie/cowrie/etc/cowrie.cfg"
DEFAULT_EXCLUDE = "198.51.100.7/32, 203.0.113.20/32, 198.18.0.0/20, 198.51.100.8/32, 198.51.100.9/32"  # the owner's home (dynamic! update if it changes), hub VM

kv = {}
for line in sys.stdin:
    if "=" in line:
        k, v = line.strip().split("=", 1)
        kv[k.strip()] = v.strip()

c = configparser.RawConfigParser()
c.optionxform = str
c.read(CFG)
shutil.copy(CFG, CFG + ".bak-" + time.strftime("%Y%m%d%H%M%S"))


def section(name, **opts):
    if not c.has_section(name):
        c.add_section(name)
    for k, v in opts.items():
        c.set(name, k, str(v))


section("honeypot_exclude", networks=kv.get("exclude") or c.get("honeypot_exclude", "networks", fallback=DEFAULT_EXCLUDE))
done = []
if kv.get("abuseipdb_key"):
    os.makedirs("/home/cowrie/cowrie/var/abuseipdb", exist_ok=True)
    shutil.chown("/home/cowrie/cowrie/var/abuseipdb", "cowrie", "cowrie")
    section("output_abuseipdb", enabled="false", api_key=kv["abuseipdb_key"],
            dump_path="/home/cowrie/cowrie/var/abuseipdb",
            tolerance_attempts=2, tolerance_window=120, rereport_after=24)
    section("output_abuseipdbfiltered", enabled="true")
    done.append("abuseipdb")
if kv.get("dshield_userid") and kv.get("dshield_key"):
    section("output_dshield", enabled="false", userid=kv["dshield_userid"], auth_key=kv["dshield_key"], batch_size=100)
    section("output_dshieldfiltered", enabled="true")
    done.append("dshield")

with open(CFG, "w") as f:
    c.write(f)
shutil.chown(CFG, "cowrie", "cowrie")
os.chmod(CFG, 0o600)
subprocess.run(["systemctl", "restart", "cowrie"], check=True)
print("enabled:", ", ".join(done) or "nothing (exclude list only)")
