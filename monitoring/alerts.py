#!/usr/bin/env python3
"""Hub VM (user hub), every 2 min: pull new events from the honeypot (forced-command key, `events <epoch>`) and drop
an alert in the alert bot's outbox -> DM to the owner. Nothing is ever fetched or run here; URLs are defanged.
Alerts on: downloads, uploads, run attempts (wget/chmod +x/./x ...), honeypot/VM probes (CHECK in hp-stats.sh),
and unknown commands - but only the FIRST time a command name is ever seen, minus known bot noise.
2026-12-09 (the owner: "only notify me when something actually relevant happens"): the DM now only goes out for
  - a NEW malware sample (download/upload whose sha256 was never seen before),
  - a session that looks like a HUMAN at the keyboard (interactive, slow, varied typing; once per IP per day),
  - the visitorlog trail (unchanged), and the honeypot being unreachable for 30+ min (and back).
Unknown commands still alert (first time a name is ever seen, junk filtered). Probes, run attempts, failed fetches and repeat samples are only counted (the 19:00 digest
and the dashboard HONEYPOT tab still show them). Pi-hole blocking still works for everything."""
import json, os, re, subprocess, time, collections
# 2026-12-12: the same script also watches the challenge box (env HP_HOST/HP_STATE/HP_LABEL/HP_TAG, own timer)
STATE = os.environ.get("HP_STATE", "/opt/lab/honeypot-alerts.json")
LABEL = os.environ.get("HP_LABEL", "Honeypot")
TAG = os.environ.get("HP_TAG", "")
OUT = "/opt/lab/app/outbox"
SSH = ["ssh", "-T", "-i", "/opt/lab/.ssh/honeypot_digest", "-p", "22022", "-o", "ConnectTimeout=20",
       "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "ubuntu@" + os.environ.get("HP_HOST", "192.0.2.10")]
MAX_PER_HOUR = 6  # alert messages; beyond that events wait for the next hour
# router-CLI words Mirai-style bots send on every login; they always fail in a Linux shell
NOISE = {"", "enable", "system", "shell", "linuxshell", "sh", "start", "config", "terminal", "ping", "development"}
NOISE_RE = re.compile("(?:" + "|".join(sorted((n for n in NOISE if n), key=len, reverse=True)) + ")*")
CHECK_DAYS = 7  # same IP running the same probe again within this -> quiet
BLOCKQ = "/opt/lab/honeypot-block.txt"  # -> hub-pihole-block.sh (root) -> Pi-hole deny
# never block these (attackers also fetch from / test with big legit hosts); exact host or any subdomain
NEVER_BLOCK = ("example.com", "example.org", "example.net", "google.com", "googleapis.com", "gstatic.com",
               "googleusercontent.com", "github.com", "githubusercontent.com", "gitlab.com", "microsoft.com",
               "windows.net", "azureedge.net", "apple.com", "icloud.com", "amazon.com", "amazonaws.com",
               "cloudfront.net", "cloudflare.com", "akamaized.net", "debian.org", "ubuntu.com", "python.org",
               "pypi.org", "npmjs.org", "discord.com", "discordapp.com", "discordapp.net", "whatsapp.net",
               "facebook.com", "fbcdn.net", "instagram.com", "youtube.com", "tiktok.com", "tiktokcdn.com",
               "oracle.com", "oraclecloud.com", "tailscale.com", "ts.net", "pastebin.com", "ipinfo.io", "ifconfig.me")
URL_HOST = re.compile(r"(?i)\b(?:https?|ftp)://([a-z0-9.-]+)")
# 2026-12-08: mute switch, set by the alert bot (`clawd honeypot off|malware|on [for 2h]`, owner-only):
# {"mode": "on"|"malware"|"off", "until": epoch or null}. Muted events are still processed (Pi-hole blocking,
# dedupe) and counted; the counts are DM'd once alerts are back on. The 19:00 digest is not affected.
MODE_FILE = "/opt/lab/honeypot-alerts-mode.json"
MALWARE_KINDS = {"download", "upload", "run", "download-failed"}
# 2026-12-08 visitorlog trail (visitorlog/README in the honeypot folder): someone reading the trail files or leaving a
# message. Always DM'd unless alerts are fully off, as its OWN message (outbox name honeypot-visitorlog-*, which
# the alert bot keeps out of its chat context: the message text is written by a stranger).
TRAIL_KINDS = {"trail", "visitorlog"}

now = time.time()
st = {"since": now - 600, "sent": [], "seen_unknown": {}, "seen_check": {}, "muted": {}, "seen_trail": {}}
if os.path.exists(STATE):
    st.update(json.load(open(STATE)))
st["sent"] = [t for t in st["sent"] if t > now - 3600]
st["seen_check"] = {k: t for k, t in st["seen_check"].items() if t > now - CHECK_DAYS * 86400}
try:
    mode = json.load(open(MODE_FILE))
except (OSError, ValueError):
    mode = {"mode": "on"}
# 2026-12-09 per-type mutes (`clawd honeypot mute downloads until 9am`): {"kinds": {kind: until or null = until unmuted}}
KMUTE = {k: u for k, u in (mode.get("kinds") or {}).items() if not u or u > now}
if mode.get("until") and now >= mode["until"] and mode.get("mode") != "on":
    mode = {"mode": "on", "until": None, "changed": now, "by": "timer", "kinds": KMUTE}  # timed mute ran out
    json.dump(mode, open(MODE_FILE + ".tmp", "w")); os.replace(MODE_FILE + ".tmp", MODE_FILE)
elif KMUTE != (mode.get("kinds") or {}):  # a per-type mute ran out
    mode["kinds"] = KMUTE
    json.dump(mode, open(MODE_FILE + ".tmp", "w")); os.replace(MODE_FILE + ".tmp", MODE_FILE)
MODE = mode.get("mode", "on")
# over the hourly cap only visitorlog-trail events go out (a human's message shouldn't wait behind bot spam);
# everything else, and the "since" cursor, waits for the next hour
CAPPED = len(st["sent"]) >= MAX_PER_HOUR


def muted_summary():
    """One line about what was held back while muted (only kinds the current mode would alert on)."""
    show = {k: n for k, n in st["muted"].items()
            if (MODE == "on" or k in MALWARE_KINDS | TRAIL_KINDS) and k not in KMUTE}
    if not show:
        return ""
    names = {"download": "downloads", "upload": "uploads", "run": "fetch/run attempts", "download-failed": "failed fetches",
             "write": "echo file writes", "check": "honeypot probes", "unknown": "new unknown commands",
             "trail": "visitorlog-trail reads", "visitorlog": "VISITOR LOG MESSAGES (ask Claude to show them)"}
    for k in show:
        st["muted"].pop(k, None)
    return "🔕 while alerts were muted: " + ", ".join(f"{n} {names.get(k, k)}" for k, n in show.items())
class _Own(tuple):
    def __contains__(self, ip):
        return str(ip or "").startswith(tuple(self))
OWN_IPS = _Own(("198.51.100.7", "203.0.113.20", "198.51.100.8", "198.51.100.9") + tuple(f"198.18.{i}." for i in range( 0, 16)))  # the owner home, hub, school eduroam 198.18.0.0/20  # the owner's home + the hub itself
DOWN_AFTER = 15  # failed 2-min runs (= 30 min) before "honeypot unreachable"
try:
    r = subprocess.run(SSH + [f"events {st['since']:.6f}"], capture_output=True, text=True, timeout=60)
    ok = r.returncode == 0
except subprocess.TimeoutExpired:
    ok = False
if not ok:
    st["fails"] = st.get("fails", 0) + 1
    if st["fails"] == DOWN_AFTER and MODE != "off":
        fn = f"{OUT}/honeypot-alert-{int(now)}.txt"
        open(fn + ".tmp", "w").write("🍯 **" + LABEL + " unreachable** for 30 min (Cowrie VM down, or its SSH key/port changed). "
                                     "Ask Claude to check it."); os.replace(fn + ".tmp", fn)
    json.dump(st, open(STATE + ".tmp", "w")); os.replace(STATE + ".tmp", STATE)
    raise SystemExit
if st.get("fails", 0) >= DOWN_AFTER and MODE != "off":
    fn = f"{OUT}/honeypot-alert-{int(now)}.txt"
    open(fn + ".tmp", "w").write("🍯 " + LABEL + " reachable again."); os.replace(fn + ".tmp", fn)
st["fails"] = 0
raw = []
for line in r.stdout.splitlines():
    try: raw.append(json.loads(line))
    except ValueError: pass
if CAPPED:
    raw = [e for e in raw if e.get("kind") in TRAIL_KINDS]


def save():
    json.dump(st, open(STATE + ".tmp", "w")); os.replace(STATE + ".tmp", STATE)


def send(msg, name="honeypot-alert"):
    fn = f"{OUT}/{name}{TAG}-{int(now)}.txt"  # visitorlog keeps its honeypot-visitorlog prefix (kept out of the alert bot)
    open(fn + ".tmp", "w", encoding="utf-8").write(msg[:1900]); os.replace(fn + ".tmp", fn)
    st["sent"].append(now)


if not raw:
    if not CAPPED and MODE != "off" and (summ := muted_summary()):  # just unmuted, nothing new: still say what was missed
        send("🍯 **" + LABEL + " alert**\n" + summ); save()
    raise SystemExit

ev = []
for e in raw:
    cmd = (e.get("cmd") or "").strip()
    if e["kind"] == "unknown":
        name = cmd.split()[0].lower()[:40] if cmd.split() else ""
        if NOISE_RE.fullmatch(name) or name in st["seen_unknown"]:  # also glued telnet noise: "enablelinuxshell"
            continue
        st["seen_unknown"][name] = e["ts"]
    elif e["kind"] == "trail":
        key = f"{e.get('session')}|{e.get('stage')}"  # each stage once per session
        if key in st.setdefault("seen_trail", {}):
            continue
        st["seen_trail"][key] = e["ts"]
    elif e["kind"] == "visitorlog":
        key = f"{e.get('session')}|msg|{e['ts']:.3f}"  # capped runs see the same events again
        if key in st.setdefault("seen_trail", {}):
            continue
        st["seen_trail"][key] = e["ts"]
    elif e["kind"] == "check":
        key = f"{e.get('ip')}|{cmd[:80]}"
        if key in st["seen_check"]:
            continue
        st["seen_check"][key] = e["ts"]
    if e["kind"] == "download" and not e.get("url"):
        e["kind"] = "write"  # Cowrie logs `echo ... > file` as a download without URL
    ev.append(e)
if not CAPPED:
    st["since"] = max(e["ts"] for e in raw)
if len(st["seen_unknown"]) > 3000:  # keep the newest
    st["seen_unknown"] = dict(sorted(st["seen_unknown"].items(), key=lambda kv: kv[1])[-3000:])
st["seen_trail"] = {k: t for k, t in st.get("seen_trail", {}).items() if t > now - 30 * 86400}

hosts = set()
for e in ev:
    if e["kind"] in ("download", "download-failed", "run"):
        for m in URL_HOST.finditer(f"{e.get('url') or ''} {e.get('cmd') or ''}"):
            h = m.group(1).lower().strip(".")
            if re.fullmatch(r"[\d.]+", h) or h.count(".") < 1:
                continue  # raw IPs can't be blocked by DNS
            if any(h == n or h.endswith("." + n) for n in NEVER_BLOCK):
                continue
            hosts.add(h)
if hosts:  # blocking keeps working while alerts are muted
    with open(BLOCKQ, "a") as f:
        f.write("".join(h + "\n" for h in sorted(hosts)))

# 2026-12-09 relevance filter: only new samples, human-looking sessions and the trail get DM'd
BOTCMD = re.compile(r"(?i)(/bin/busybox\s+[A-Z]{4,}|/proc/\*?/?\w*/?maps|^\s*(enable|system|shell|linuxshell|sh|start)\s*$"
                    r"|_filter_find_utility|check_[0-9a-f]{8,}|echo\s+-[en]+\s+.?\\x|uname\s+-s\s+-v)")
EVERYDAY = {"ls", "cd", "pwd", "whoami", "id", "w", "who", "last", "uname", "hostname", "cat", "less", "more", "head",
            "tail", "ps", "top", "htop", "df", "du", "free", "uptime", "history", "ifconfig", "ip", "netstat", "ss",
            "sudo", "su", "nano", "vi", "vim", "find", "grep", "crontab", "systemctl", "service", "docker", "mysql",
            "wget", "curl", "lscpu", "env", "echo", "clear", "exit", "file", "mount", "passwd", "ll", "la", "aws", "git"}
def human(e):
    cmds = [c for c in e.get("cmds") or [] if c.strip()]
    if len(cmds) < 3 or e.get("ip") in OWN_IPS:
        return False
    gap, fast = e.get("gap"), e.get("fast") or 0
    if gap is None or gap < 1.5 or fast > 1:
        return False
    if not str(e.get("user") or "").isprintable() or not str(e.get("user") or "").isascii():
        return False  # telnet line noise
    # humans type short everyday commands; bots paste long one-liner scripts or garbage
    usual = sum(1 for c in cmds if (c.split() or [""])[0].split("/")[-1] in EVERYDAY)
    if usual < 2 or sum(1 for c in cmds if len(c) > 100) * 3 > len(cmds):
        return False
    botty = sum(1 for c in cmds if BOTCMD.search(c) or (len(c) > 100 and ";" in c))
    if botty * 2 >= len(cmds) or len(set(cmds)) < 3:
        return False
    if e.get("proto") == "ssh":
        return bool(e.get("tty"))  # bots almost never ask for a terminal
    return fast == 0 and len(cmds) >= 4 and botty == 0  # telnet: stricter, Mirai types slowly too
def real_unknown(cmd):
    """Unknown command worth a DM: looks like a real program name, not bot junk."""
    c = cmd.strip(); name = (c.split() or [""])[0]
    if not name or not c.isprintable() or not c.isascii():
        return False  # telnet line noise
    if name.startswith(("./", "/tmp/", "/var/", "/dev/", "/run/", ".")) or "/" in name and name.rsplit("/", 1)[-1] in EVERYDAY:
        return False  # dropped malware that never arrived / PATH probing for a normal tool
    if name.lower() in ("ncorrect", "incorrect", "login", "password", "username", "user", "pass"):
        return False  # the bot typed our own "Login incorrect" / prompt text back
    if name.endswith(":") or re.match(r"^[A-Z][\w-]*:$", name) or re.match(r"^(!|shift|return|local|then|fi|do|done|esac|\}|\{)$", name):
        return False  # SIP/HTTP header lines, error text read back, shell-script fragments
    if BOTCMD.search(c) or not re.match(r"^[\w./+-]{2,40}$", name):
        return False
    return True
st.setdefault("seen_sha", {}); st.setdefault("seen_human", {})
st["seen_human"] = {k: t for k, t in st["seen_human"].items() if t > now - 86400}
# a session that sent any garbage (telnet line noise, binary junk) is a broken bot: none of its unknowns count
JUNK_SESS = {e.get("session") for e in raw if e.get("kind") == "unknown" and not re.match(
    r"^[\w./+-]{2,40}$", ((e.get("cmd") or "").strip().split() or [""])[0])}
# a session that opened with router-CLI escapes (enable/system/shell) is a Mirai-style bot: everything it types after,
# like the root password it sends after `su` ("zyad5001"), is not a command (2026-12-09 false alert)
JUNK_SESS |= {e.get("session") for e in raw if e.get("kind") == "unknown"
              and re.match(r"(?i)^\s*(enable|system|shell|linuxshell)\s*$", e.get("cmd") or "")}
keep = []
for e in ev:
    k, sha = e["kind"], (e.get("sha") or "")
    if k in TRAIL_KINDS:
        keep.append(e)
    elif k in ("download", "upload") and sha and e.get("ip") not in OWN_IPS and (k == "upload" or e.get("url")):
        if not e.get("dup") and sha not in st["seen_sha"]:
            keep.append(e)
        st["seen_sha"].setdefault(sha, e["ts"])
    elif k == "unknown" and e.get("ip") not in OWN_IPS and e.get("session") not in JUNK_SESS             and real_unknown(e.get("cmd") or ""):
        keep.append(e)  # 2026-12-09 the owner still wants these: first time a command name is EVER seen, minus junk
    elif k == "session" and human(e) and e.get("ip") not in st["seen_human"]:
        st["seen_human"][e["ip"]] = e["ts"]; keep.append(e)
    else:
        st.setdefault("quiet", {})[k] = st.get("quiet", {}).get(k, 0) + 1
ev = keep

# mute switch: hold back what the current mode doesn't alert on, just count it
held = [e for e in ev if MODE == "off" or (MODE == "malware" and e["kind"] not in MALWARE_KINDS | TRAIL_KINDS)
        or e["kind"] in KMUTE]
for e in held:
    st["muted"][e["kind"]] = st["muted"].get(e["kind"], 0) + 1
held_ids = {id(e) for e in held}
ev = [e for e in ev if id(e) not in held_ids]
summ = muted_summary() if MODE != "off" and not CAPPED else ""


def defang(s):
    s = re.sub(r"[`*_~|<>@\r\n]", "", str(s or ""))[:200]
    s = re.sub(r"(?i)\bhttp", "hxxp", s).replace("://", "[://]")
    return re.sub(r"(?<=[a-zA-Z])\.(?=[a-zA-Z])", "[.]", s)



def who(e):
    """Bot-or-human guess from the session's timing (hp-stats.sh adds tty/ncmds/gap/fast)."""
    gap, fast, n = e.get("gap"), e.get("fast") or 0, e.get("ncmds") or 0
    facts = f"{n} commands" + (f", median {gap:.1f} s apart" if gap is not None else "") + \
            ("" if e.get("tty") or e.get("proto") == "telnet" else ", non-interactive exec")
    if (not e.get("tty") and e.get("proto") == "ssh") or fast >= 3 or (gap is not None and gap < 1.0):
        return True, f"🤖 looks like a BOT ({facts})"
    if gap is not None and gap >= 1.5 and fast <= 1:
        return False, f"🧑 looks human ({facts})"
    return None, f"❔ can't tell ({facts})"


def clean_msg(m):
    """A stranger's free text -> safe for a Discord DM: no mentions/markdown escapes/links, short, in a code block."""
    m = "".join(ch for ch in str(m) if ch == "\n" or (ch.isprintable() and ch not in "`"))
    m = re.sub(r"(?i)\bhttp", "hxxp", m).replace("://", "[://]").replace("@", "(at)")
    m = re.sub(r"\n{3,}", "\n\n", m).strip()[:800]
    return m or "(empty)"


tr = [e for e in ev if e["kind"] in TRAIL_KINDS and e.get("ip") not in OWN_IPS]  # 12-10: own IPs (home, hub, school) excluded - the owner asked; blind audits kept tripping it
ev = [e for e in ev if e["kind"] not in TRAIL_KINDS]
if tr:
    STAGE = {1: "read the readme note (step 1 of 3, /var/tmp/.notes/README)",
             2: "found the hidden folder (step 2 of 3, /opt/.cache/.hi)",
             3: "touched the visitorlog (step 3 of 3, /tmp/.visitorlog)"}
    out, botty = ["📬 **" + LABEL + " visitorlog**"], False
    for e in sorted(tr, key=lambda e: e["ts"]):
        isbot, guess = who(e)
        botty |= bool(isbot)
        if e["kind"] == "visitorlog":
            out.append(f"**new message** from `{e.get('ip')}` - {guess}\n```\n{clean_msg(e.get('msg'))}\n```")
        else:
            out.append(f"- `{e.get('ip')}` {STAGE.get(e.get('stage'), 'touched the trail')}: `{defang(e.get('cmd'))[:120]}` - {guess}")
    if botty:
        out.append("_(a bot is on the trail: it's no longer human-only. Tell Claude to move the visitorlog trail.)_")
    out.append("_(stranger-written text: the alert bot won't read this one)_")
    send("\n".join(out), "honeypot-visitorlog")
if not ev:
    if summ:
        send("🍯 **" + LABEL + " alert**\n" + summ)
    save(); raise SystemExit

HEADS = [("session", "🧑 someone is TYPING by hand"), ("download", "⬇️ caught a NEW malware sample"), ("upload", "⬆️ uploaded a file"),
         ("run", "⚠️ tried to fetch/run something"), ("download-failed", "⚠️ tried to fetch something"),
         ("write", "✍️ wrote files with echo (writable-dir test / dropping a script)"),
         ("check", "🕵️ checked if this is a honeypot"), ("unknown", "❓ new unknown command")]
by = collections.OrderedDict()
for e in ev:
    by.setdefault((e.get("ip"), e.get("session")), []).append(e)
lines, new_unknown = [], False
for (ip, sess), es in by.items():
    kinds = {e["kind"] for e in es}
    head = next(h for k, h in HEADS if k in kinds)
    lines.append(f"**{head}** from `{ip}`")
    # collapse repeats (bots loop the same step over many dirs): one line per distinct thing, with a count
    uniq = collections.OrderedDict()
    for e in es:
        what = e.get("url") or e.get("sha") or e.get("name") or re.sub(r"/[\w./-]*", "/…", e.get("cmd") or "")
        key = (e["kind"], what)  # run commands that only differ in path (same step per directory) -> one line
        if key in uniq:
            uniq[key][1] += 1
        else:
            uniq[key] = [e, 1]
    order = [k for k, _ in HEADS]
    es = sorted(uniq.values(), key=lambda en: order.index(en[0]["kind"]) if en[0]["kind"] in order else 99)
    for e, n in es[:6]:
        k = e["kind"]
        times = f" ×{n}" if n > 1 else ""
        if k == "session":
            mins = f", {e['dur']:.0f} s" if isinstance(e.get("dur"), (int, float)) else ""
            lines.append(f"- {e.get('proto')} as `{defang(e.get('user'))}`, {e.get('ncmds')} commands, "
                         f"median {e.get('gap') or 0:.1f} s apart{mins}")
            for c in (e.get("cmds") or [])[:8]:
                lines.append(f"  `{defang(c)[:120]}`")
        elif k == "write":
            lines.append(f"- wrote a file{times}, sha256 `{(e.get('sha') or '')[:64]}`"
                         + (" (just a newline = writable-dir test)" if (e.get("sha") or "").startswith("01ba4719c80b6fe9") else ""))
        elif k == "download":
            lines.append(f"- got `{defang(e.get('url'))}` sha256 `{(e.get('sha') or '')[:64]}`" + (" (seen before)" if e.get("dup") else ""))
        elif k == "download-failed":
            lines.append(f"- tried `{defang(e.get('url'))}` (failed / blocked)")
        elif k == "upload":
            lines.append(f"- NEW sample uploaded `{defang(e.get('name'))}` sha256 `{(e.get('sha') or '')[:64]}`")
        elif k == "check":
            lines.append(f"- probe `{defang(e.get('cmd'))[:150]}`")
        elif k == "unknown":
            new_unknown = True
            lines.append(f"- unknown (first time ever) `{defang(e.get('cmd'))[:150]}`")
        else:
            lines.append(f"- ran `{defang(e.get('cmd'))[:150]}`{times}")
    if len(es) > 6:
        lines.append(f"- … +{len(es) - 6} more")
    if len(lines) > 30:
        lines.append(f"… {len(by)} sessions total"); break
foot = []
if kinds_all := {e["kind"] for e in ev} & {"download", "upload"}:
    foot.append("files stay in Cowrie's downloads folder on the honeypot, nothing was run; look up the sha256 on VirusTotal")
if new_unknown:
    foot.append("Cowrie answered 'command not found'. If a real Debian box has this command, ask Claude to add it")
if hosts:
    foot.append("blocked on your Pi-hole: " + ", ".join(defang(h) for h in sorted(hosts)))
if MODE == "malware":
    foot.append("alerts are on malware-only (probes/unknown commands muted): `clawd honeypot on` for everything")
msg = "🍯 **" + LABEL + " alert**\n" + (summ + "\n" if summ else "") + "\n".join(lines) + "".join(f"\n_({f})_" for f in foot)
send(msg)
save()
