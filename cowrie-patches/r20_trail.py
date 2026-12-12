"""lab r20 (blind audit #22, the owner 2026-12-11: "make it easy to find until someone finds it").
#22: mark's ~/.bash_history starts at the March 2025 build but lacks exactly the commands the journal records for him
(10-29 sudo cp /tmp/studentportal.sql /root/backup-db.sql, 11-03 sudo mkdir /var/tmp/.notes + sudo cp /tmp/README
..., 11-04 sudo reboot) -> "curated history". r14_histgrow only added mark's admin sessions of the running boot; bash
keeps history across reboots, so every finished admin session since the oldest login `last` can show (wtmp.1 begins
2026-10-01) now leaves its lines, same model as r14 (journal sudo runs in order + a few ordinary checks).
Visitor log trail: once someone outside our own IPs has written to /tmp/.visitorlog (cowrie.command.input with
"/tmp/.visitorlog" + a > / >> / tee, src_ip not in sysextra.NOISE_SKIP / private), the marker
var/lib/cowrie/visitorlog-found is written and the sessions that touched /var/tmp/.notes drop out of mark's history
again (the trail goes back to hard-to-find). Re-open: delete the marker and restart cowrie. Monkeypatches r14_histgrow only."""
import json
import os
import random
import re
import time

from cowrie.core.config import CowrieConfig

commands: dict = {}

LOW = 1790812800.0  # 2026-10-01 00:00 UTC, before wtmp.1's first record (Thu Oct 1 11:28:25)
_CACHE: dict = {}
_SCAN = {"t": 0.0, "file": None, "ino": None, "off": 0, "found": None}
_GB_RE = re.compile(r"(>>?|\btee\b(\s+-a)?)\s*/tmp/\.visitorlog")


def _state_dir():
    try:
        d = CowrieConfig.get("honeypot", "state_path", fallback="var/lib/cowrie")
    except Exception:
        d = "var/lib/cowrie"
    return d


def _marker():
    return os.path.join(_state_dir(), "visitorlog-found")


def _own(ip: str) -> bool:
    try:
        from cowrie.commands import sysextra as SX
        skip = tuple(SX.NOISE_SKIP)
    except Exception:
        skip = ("198.51.100.7",)
    return (not ip or ip.startswith(skip) or ip.startswith(("10.", "127.", "192.168.", "172.")) or ip == "::1")


def found() -> bool:
    """True once a foreign visitor wrote to /tmp/.visitorlog (marker file; scanned at most once a minute)."""
    if _SCAN["found"]:
        return True
    m = _marker()
    if os.path.exists(m):
        _SCAN["found"] = True
        return True
    now = time.time()
    if now - _SCAN["t"] < 60:
        return False
    _SCAN["t"] = now
    try:
        logf = os.path.join(CowrieConfig.get("honeypot", "log_path", fallback="var/log/cowrie"), "cowrie.json")
        st = os.stat(logf)
        if _SCAN["ino"] != st.st_ino or st.st_size < _SCAN["off"]:
            _SCAN["ino"], _SCAN["off"] = st.st_ino, 0
        with open(logf, "rb") as f:
            f.seek(_SCAN["off"])
            chunk = f.read(64 * 1024 * 1024)
            _SCAN["off"] += len(chunk.rsplit(b"\n", 1)[0]) + 1 if b"\n" in chunk else 0
        for raw in chunk.split(b"\n"):
            if b".visitorlog" not in raw or b"cowrie.command.input" not in raw:
                continue
            try:
                ev = json.loads(raw)
            except Exception:
                continue
            ip = str(ev.get("src_ip") or "")
            if _own(ip) or not _GB_RE.search(str(ev.get("input") or "")):
                continue
            try:
                os.makedirs(os.path.dirname(m), exist_ok=True)
                with open(m, "w", encoding="utf-8") as f:
                    json.dump({"t": ev.get("timestamp"), "session": ev.get("session")}, f)
            except Exception:
                pass
            _SCAN["found"] = True
            return True
    except Exception:
        pass
    return False


def _install():
    try:
        from cowrie.commands import r14_histgrow as H
    except Exception:
        return
    if getattr(H._admin_lines, "_r20t", False):
        return

    def _admin_lines(proto, now: float):
        from cowrie.commands import sysextra as SX
        host, b0 = SX._host_boot(proto)
        hide = found()
        key = (host, int(b0), int(now // 600), hide)
        hit = _CACHE.get(key)
        if hit is not None:
            return hit
        h = SX.history(host, b0, now)
        lines: list = []
        last = 0.0
        for s in sorted(h.sessions, key=lambda x: x["st"]):
            if s.get("kind") != "admin" or s.get("user") != "mark" or s["st"] < LOW:
                continue
            en = s.get("en")
            if en is None or en > now:
                continue
            raw = [c for _t, c, *_x in s.get("sudo") or []]
            if hide and any("/var/tmp/.notes" in c for c in raw):
                continue
            r = random.Random(f"{host}:hist:{int(s['st'])}")
            sudo = [H._sudo_typed(c) for c in raw]
            n = r.choice([1, 1, 2, 2, 2, 3, 3, 4])
            cmds = [r.choice(H._POOL) for _ in range(n)]
            # the journal's sudo runs keep their order (r14's repeated insert could swap mkdir and cp)
            pos = sorted(r.randint(min(1, n), n) for _ in sudo)
            for k, (p, c) in enumerate(zip(pos, sudo)):
                cmds.insert(p + k, c)
            if s.get("down"):
                cmds = [c for c in cmds if c != "sudo reboot"] + (["sudo reboot"] if any("reboot" in x for x in sudo) else [])
            elif r.random() < 0.7:
                cmds.append("exit")
            for c in cmds:
                if not lines or lines[-1] != c:
                    lines.append(c)
            last = max(last, float(en))
        if len(_CACHE) > 8:
            _CACHE.clear()
        _CACHE[key] = (lines, last)
        return lines, last

    _admin_lines._r20t = True
    H._admin_lines = _admin_lines


_install()
