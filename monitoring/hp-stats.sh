#!/bin/bash
# Forced command for the hub key (authorized_keys: command="sudo /usr/local/sbin/hp-stats.sh \"$SSH_ORIGINAL_COMMAND\"").
#   (no command)      -> daily summary (sanitized, short)
#   events <epoch>    -> JSON lines of malware-ish events after <epoch>: downloads, uploads, run attempts
V=/home/cowrie/cowrie/var/log/cowrie
# sudo drops SSH_ORIGINAL_COMMAND, so authorized_keys passes it as one quoted argument; only "events <num>" is honoured
set -- ${1:-$SSH_ORIGINAL_COMMAND}
if [ "$1" = "events" ]; then
  SINCE=${2//[^0-9.]/}; SINCE=${SINCE:-0}
  F=$(ls -tr $V/cowrie.json* 2>/dev/null | tail -2)
  [ -z "$F" ] && exit 0
  python3 - "$SINCE" $F <<'PY'
import json, sys, re, datetime
since = float(sys.argv[1])
RUN = re.compile(r"(chmod\s+[0-7]*\+?x|chmod\s+7|\./[\w.-]+|\b(sh|bash)\s+[\w./-]*[./][\w./-]*|busybox\s+(wget|tftp|ftpget)|\b(wget|curl|tftp|ftpget)\b|\\x7fELF|\x7fELF|base64\s+-d|python[23]?\s+-c|perl\s+-e|nohup\s)", re.I)
# commands that probe whether this is a honeypot / VM / container (alert even though they succeed)
CHECK = re.compile(r"(cowrie|honeypot|kippo|/proc/1/cgroup|/proc/self/(cgroup|mountinfo)|systemd-detect-virt|virt-what|dmidecode|/sys/class/dmi|/\.dockerenv|ls\s+(-\w+\s+)*/home\b|lsmod|hostnamectl|/proc/\d+/status)", re.I)
# 2026-12-08 visitorlog trail (visitorlog/): .bash_history -> /var/tmp/.notes/README (stage 1)
# -> /opt/.cache/.hi/msg.txt (stage 2) -> /tmp/.visitorlog (stage 3). Every touch is reported with the
# session's timing so the hub can say bot or human (a bot on the trail = move it).
TRAIL = [(3, re.compile(r"\.visitorlog")), (2, re.compile(r"\.hi\b|msg\.txt|cache/\.h")),
         (1, re.compile(r"README|tmp/\.notes|cd\s+\.notes"))]
GB = "/home/cowrie/cowrie/"
sess = {}  # session -> {"tty": bool, "cmds": [ts...], "proto": str}
trail = []
for fn in sys.argv[2:]:
    for line in open(fn, errors="replace"):
        try:
            e = json.loads(line)
            ts = datetime.datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00")).timestamp()
        except Exception:
            continue
        k = e.get("eventid", "")
        s = sess.setdefault(e.get("session"), {"tty": False, "cmds": [], "proto": e.get("protocol")})
        s.setdefault("inp", []); s.setdefault("ip", e.get("src_ip"))
        if k == "cowrie.session.closed":
            s["closed"] = ts; s["dur"] = e.get("duration")
        elif k == "cowrie.login.success":
            s["user"] = e.get("username")
        if k == "cowrie.client.size":  # a pty request; session.params comes with every ssh session, exec too
            s["tty"] = True
        elif k == "cowrie.command.input":
            s["cmds"].append(ts); s["inp"].append(e.get("input", "")[:200])
        if ts <= since:
            continue
        out = None
        inp = e.get("input", "") if k == "cowrie.command.input" else ""
        stage = next((n for n, rx in TRAIL if inp and rx.search(inp)), 0)
        if stage:
            trail.append({"kind": "trail", "stage": stage, "cmd": inp, "ts": ts, "ip": e.get("src_ip"), "session": e.get("session")})
            continue
        if k == "cowrie.session.file_download" and "visitorlog" in (e.get("destfile") or ""):
            try:
                msg = open(GB + e.get("outfile", ""), "rb").read(1500).decode("utf-8", "replace")
            except Exception:
                msg = "(could not read the message)"
            trail.append({"kind": "visitorlog", "msg": msg, "ts": ts, "ip": e.get("src_ip"), "session": e.get("session")})
            continue
        if k == "cowrie.session.file_download":
            out = {"kind": "download", "url": e.get("url"), "sha": e.get("shasum"), "dup": e.get("duplicate")}
        elif k == "cowrie.session.file_download.failed":
            out = {"kind": "download-failed", "url": e.get("url")}
        elif k == "cowrie.session.file_upload":
            out = {"kind": "upload", "name": e.get("filename"), "sha": e.get("shasum")}
        elif k == "cowrie.command.input" and RUN.search(e.get("input", "")):
            out = {"kind": "run", "cmd": e.get("input")}
        elif k == "cowrie.command.input" and CHECK.search(e.get("input", "")):
            out = {"kind": "check", "cmd": e.get("input")}
        elif k == "cowrie.command.failed":
            out = {"kind": "unknown", "cmd": e.get("input")}
        if out:
            out.update(ts=ts, ip=e.get("src_ip"), session=e.get("session"))
            print(json.dumps(out)[:1500])
# 2026-12-09: one "session" summary per session that ENDED after <since> and typed >= 3 commands, so the hub can
# spot a human (interactive, slow, varied typing) - the only non-malware thing it alerts on now
for sid, s in sess.items():
    if s.get("closed", 0) > since and len(s["cmds"]) >= 3:
        c = sorted(s["cmds"]); gaps = sorted(b - a for a, b in zip(c, c[1:]))
        print(json.dumps({"kind": "session", "ts": s["closed"], "ip": s.get("ip"), "session": sid, "tty": s["tty"],
                          "proto": s["proto"], "user": s.get("user"), "dur": s.get("dur"), "ncmds": len(c),
                          "gap": gaps[len(gaps) // 2] if gaps else None, "fast": sum(1 for g in gaps if g < 0.5),
                          "cmds": s["inp"][:12]})[:3000])
for t in trail:  # session stats as of now (commands typed after the trail step count too)
    s = sess.get(t["session"], {"tty": False, "cmds": [], "proto": None})
    c = sorted(s["cmds"]); gaps = sorted(b - a for a, b in zip(c, c[1:]))
    t.update(tty=s["tty"], proto=s["proto"], ncmds=len(c), gap=gaps[len(gaps) // 2] if gaps else None,
             fast=sum(1 for g in gaps if g < 0.5))
    print(json.dumps(t)[:2500])
PY
  exit 0
fi
if [ "$1" = "json" ]; then  # 2026-12-09: Home Hub HONEYPOT tab (hub.py /api/honeypot, cached 60 s)
  F=$(ls -tr $V/cowrie.json* 2>/dev/null | tail -3)
  python3 - $F <<'PY'
import json, sys, collections, re, time, datetime, os, shutil
OWNP = ("198.51.100.7", "203.0.113.20", "198.51.100.8", "198.51.100.9") + tuple(f"198.18.{i}." for i in range( 0, 16))
now = time.time(); day = now - 86400
C = collections.Counter
k24 = C(); pw = C(); usr = C(); ips = C(); cmd = C(); hours = [0] * 24
ips24, sess_ok, dls, gb = set(), set(), [], []
first = None
clean = lambda s, n=80: re.sub(r"[^\w\s./:=@+,()\[\]'-]", "?", str(s or ""))[:n]
def defang(u):
    return clean(u, 120).replace("http", "hxxp").replace("://", "[://]")
for fn in sys.argv[1:]:
    for line in open(fn, errors="replace"):
        try:
            e = json.loads(line)
            ts = datetime.datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00")).timestamp()
        except Exception:
            continue
        first = ts if first is None else min(first, ts)
        if ts < day or (e.get("src_ip") or "").startswith(OWNP):  # the owner's own tests/audits don't count
            continue
        k = e.get("eventid", ""); k24[k] += 1
        if k == "cowrie.session.connect":
            ips[e.get("src_ip")] += 1; ips24.add(e.get("src_ip"))
            hours[min(23, int((now - ts) // 3600))] += 1
        elif k.startswith("cowrie.login"):
            pw[clean(e.get("password"), 30)] += 1; usr[clean(e.get("username"), 30)] += 1
            if k == "cowrie.login.success":
                sess_ok.add(e.get("session"))
        elif k == "cowrie.command.input":
            cmd[clean(e.get("input"), 70)] += 1
        elif k == "cowrie.session.file_download" and e.get("url"):
            dls.append({"t": ts, "ip": e.get("src_ip"), "url": defang(e.get("url")), "sha": (e.get("shasum") or "")[:16],
                        "dup": bool(e.get("duplicate"))})
        elif k == "cowrie.session.file_download" and "visitorlog" in (e.get("destfile") or ""):
            gb.append({"t": ts, "ip": e.get("src_ip")})
du = shutil.disk_usage("/")
kills = "/var/lib/hpwd/kills.log"
print(json.dumps({
    "now": now, "logs_since": first,
    "day": {"connections": k24["cowrie.session.connect"], "ips": len(ips24), "logins": k24["cowrie.login.failed"] + k24["cowrie.login.success"],
            "let_in": k24["cowrie.login.success"], "commands": k24["cowrie.command.input"], "downloads": len(dls),
            "unique_files": len({d["sha"] for d in dls}), "visitorlog": len(gb)},
    "hours": hours[::-1],  # oldest -> newest hour
    "top_passwords": pw.most_common(8), "top_users": usr.most_common(5), "top_ips": ips.most_common(6),
    "top_commands": cmd.most_common(6), "downloads": sorted(dls, key=lambda d: -d["t"])[:8],
    "disk_pct": round(100 * du.used / du.total), "kill_switch": os.path.exists(kills) and os.path.getsize(kills) > 0,
}))
PY
  exit 0
fi
F=$(ls -t $V/cowrie.json* 2>/dev/null | head -2)
[ -z "$F" ] && { echo "no logs yet"; exit 0; }
python3 - $F <<'PY'
import json, sys, collections, re, time
OWNP = ("198.51.100.7", "203.0.113.20", "198.51.100.8", "198.51.100.9") + tuple(f"198.18.{i}." for i in range( 0, 16))
since = time.time() - 86400
c = collections.Counter; ev = c(); ips = set(); pw = c(); cmd = c(); dl = 0; ok = 0
for fn in sys.argv[1:]:
    for line in open(fn, errors="replace"):
        try: e = json.loads(line)
        except Exception: continue
        ts = e.get("timestamp", "")
        try:
            if time.mktime(time.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S")) < since: continue
        except Exception: pass
        if (e.get("src_ip") or "").startswith(OWNP): continue  # the owner's own tests/audits + the hub
        k = e.get("eventid", ""); ev[k] += 1; ips.add(e.get("src_ip"))
        if k.startswith("cowrie.login"): pw[f'{e.get("username","")}/{e.get("password","")}'] += 1
        if k == "cowrie.login.success": ok += 1
        if k == "cowrie.command.input": cmd[e.get("input", "")] += 1
        if k == "cowrie.session.file_download": dl += 1
clean = lambda s: re.sub(r"[^\w\s./:=@+-]", "?", s)[:60]
print(f"last 24h: {ev['cowrie.session.connect']} connections from {len(ips)-1 if None in ips else len(ips)} IPs, "
      f"{sum(pw.values())} login tries ({ok} let in), {ev['cowrie.command.input']} commands, {dl} downloads caught")
print("top passwords: " + ", ".join(f"{clean(k)} x{v}" for k, v in pw.most_common(5)))
print("top commands:"); [print(f"  {clean(k)}  x{v}") for k, v in cmd.most_common(5)]
PY
[ -s /var/lib/hpwd/kills.log ] && echo "KILL SWITCH LOG: $(tail -1 /var/lib/hpwd/kills.log)"
echo "disk $(df -h / | awk 'NR==2{print $5}') used, mem $(free -m | awk '/Mem/{print $3}') MB"
