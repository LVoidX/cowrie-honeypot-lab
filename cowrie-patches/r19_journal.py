"""r19 (blind audit #21, 2026-12-11): the journal's internal bookkeeping.

`journalctl -o verbose` gave every entry its own file id (s= was an md5 of the entry time) and a "seqnum" of
int(t) % 0xfffff, so ids changed from line to line and numbers repeated (i=c034d twice). Now:
* one journald sequence since the journal went persistent (boot 2026-10-26 03:13:58): seqnum = position in the
  journal (1, 2, 3, ...), shared by the system and user files like journald's one counter, strictly increasing and
  unique, also for entries added live (sessions, sudo, noise, timers: they land at the tail).
* seqnum_id per file: system@7019144b...-0000000000000001-<head>.journal (boot 10-26..11-04) and system.journal
  (rotated from it, so the same id, numbers continue); user-1000@<id>-<head seqnum>-<head realtime>.journal and
  user-1000.journal (its own id). The archived user file is renamed at start so its name = its real first entry.
* __CURSOR = s=<seqnum id>;i=<seqnum>;b=<boot id>;m=<monotonic>;t=<realtime>;x=<hash>, monotonic = since that boot's
  kernel start (= uptime), _BOOT_ID = --list-boots, plus _MACHINE_ID, _GID, _CAP_EFFECTIVE, _CMDLINE, _AUDIT_*,
  _SYSTEMD_CGROUP/SLICE/SESSION/OWNER_UID/INVOCATION_ID, SYSLOG_FACILITY/PID/TIMESTAMP, CODE_* + MESSAGE_ID for pid 1,
  _SOURCE_REALTIME_TIMESTAMP a few us before __REALTIME, _SOURCE_MONOTONIC_TIMESTAMP for the kernel.
* -o export (was verbose), json, json-pretty (systemd's tab + " : " layout), --show-cursor, --cursor, --after-cursor,
  --header (per file: seqnum id, head/tail seqnums + realtimes, entry counts) instead of printing the log.
PIDs are untouched (another round changes them).
Installed as src/cowrie/commands/r19_journal.py, in command_modules right after r18_times.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import time
import uuid

from cowrie.shell import fs as F

commands: dict = {}
SYS_ID = "7019144b846aa1e57ef41583ad7f9446"  # persona.py's archived system journal
JDIR = "/var/log/journal"
_STATE: dict = {"user_id": None, "user_arch": None}


def _md5(s: str) -> str:
    return hashlib.md5(s.encode()).hexdigest()


def _log(msg: str) -> None:
    try:
        from twisted.python import log
        log.msg("r19_journal: " + msg)
    except Exception:
        pass


def _sx():
    from cowrie.commands import sysextra
    return sysextra


def _user_id() -> str:
    if _STATE["user_id"]:
        return _STATE["user_id"]
    try:
        from cowrie.core import honeyfs
        tree = honeyfs.get_tree()
        d = _jdir_node(tree)
        for c in d[F.A_CONTENTS]:
            m = re.match(r"^user-1000@([0-9a-f]{32})-", c[F.A_NAME])
            if m:
                _STATE["user_id"] = m.group(1)
                return m.group(1)
    except Exception:
        pass
    return _md5("user-1000-seqnum-id")


def _jdir_node(tree):
    n = tree
    for part in ("var", "log", "journal"):
        n = next(c for c in n[F.A_CONTENTS] if c[F.A_NAME] == part)
    return next(c for c in n[F.A_CONTENTS] if c[F.A_TYPE] == F.T_DIR and re.fullmatch(r"[0-9a-f]{32}", c[F.A_NAME]))


# ======================================================================================= entry model
def _is_user(e) -> bool:
    sx = _sx()
    u = e[sx.J_UNIT] or ""
    return u.startswith("user@") and e[sx.J_PID] != 1 and e[sx.J_ID] != "(sd-pam)" and not e[sx.J_KERN]


class _Ctx:
    """Seqnums and per-session lookups for one events list (rebuilt when it grows)."""

    def __init__(self, ev, boots):
        sx = _sx()
        self.ev = ev
        self.boots = boots
        self.idx = {id(e): i for i, e in enumerate(ev)}
        self.rot = boots[1][0] - 0.5 if len(boots) > 1 else 1e18  # system.journal starts with the 2nd boot
        self.sess_user: dict = {}
        self.sudo_cmd: dict = {}
        rx = re.compile(r"^New session (\S+) of user (\S+)\.$")
        for e in ev:
            if e[sx.J_ID] == "systemd-logind":
                m = rx.match(e[sx.J_MSG])
                if m:
                    self.sess_user[m.group(1)] = m.group(2)
            elif e[sx.J_ID] == "sudo" and "COMMAND=" in e[sx.J_MSG]:
                self.sudo_cmd[e[sx.J_PID]] = e[sx.J_MSG].split("COMMAND=", 1)[1]

    def seq(self, e) -> int:
        i = self.idx.get(id(e))
        if i is None:
            sx = _sx()
            import bisect
            i = bisect.bisect_left([x[sx.J_T] for x in self.ev], e[sx.J_T])
        return i + 1

    def file_of(self, e):
        """(seqnum id, archived?, user?)"""
        sx = _sx()
        user = _is_user(e)
        arch = e[sx.J_T] < self.rot
        return (_user_id() if user else SYS_ID), arch, user


def _ctx(cmd, ev_hint=None):
    hit = cmd.__dict__.get("_r19c")
    if hit is not None:
        return hit
    sx = _sx()
    v = sx.visit(cmd.protocol)
    ev = v.events()
    key = (len(ev), id(ev[-1]) if ev else 0)
    c = v.__dict__.get("_r19ctx")
    if c is None or c[0] != key:
        c = (key, _Ctx(ev, v.H.boots))
        v.__dict__["_r19ctx"] = c
    cmd.__dict__["_r19c"] = c[1]  # one view per command run (events() copies the list on every call)
    return c[1]


def _uid_of(user: str) -> str:
    return {"root": "0", "mark": "1000"}.get(user, "1000")


_CAPS = {"systemd-logind": "24420020b", "systemd-timesyncd": "2000000", "systemd-networkd": "3c00",
         "systemd-journald": "25402800cf", "systemd-udevd": "1ffffffffff", "rsyncd": "1ffffffffff"}
_FAC_SYSLOG = {"sshd": 4, "sudo": 10, "CRON": 10, "cron": 9, "(sd-pam)": 10, "rsyncd": 3}
_CMDL = {"systemd-logind": "/lib/systemd/systemd-logind", "systemd-journald": "/lib/systemd/systemd-journald",
         "systemd-timesyncd": "/lib/systemd/systemd-timesyncd", "systemd-networkd": "/lib/systemd/systemd-networkd",
         "systemd-udevd": "/lib/systemd/systemd-udevd", "CRON": "/usr/sbin/CRON -f", "cron": "/usr/sbin/cron -f",
         "(sd-pam)": "(sd-pam)", "rsyncd": "/usr/bin/rsync --daemon --no-detach", "qemu-ga": "/usr/sbin/qemu-ga",
         "dbus-daemon": "/usr/bin/dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only"}
# systemd 252 (Debian 12) pid 1 message sources
_PID1 = [
    (re.compile(r"^Starting "), "src/core/job.c", 581, "job_emit_start_message", "7d4958e842da4a758f6c1cdc7b36dcc5", "start", None),
    (re.compile(r"^Stopping "), "src/core/job.c", 581, "job_emit_start_message", "de5b426a63be47a7b6ac3eaac82e2f6f", "stop", None),
    (re.compile(r"^(Started|Finished|Reached target|Created slice|Listening on|Mounted|Activated swap) "), "src/core/job.c", 768,
     "job_emit_done_message", "39f53479d3a045ac8e11786248231fbf", "start", "done"),
    (re.compile(r"^(Stopped|Removed slice|Closed|Unmounted|Stopped target) "), "src/core/job.c", 768, "job_emit_done_message",
     "9d1aaa27d60140bd96365438aad20286", "stop", "done"),
    (re.compile(r"^\S+: Deactivated successfully\.$"), "src/core/unit.c", 5553, "unit_log_success",
     "7ad2d189f7e94e70a38c781354912448", None, None),
    (re.compile(r"^\S+: Consumed "), "src/core/unit.c", 2491, "unit_log_resources", "ae8f7b866b0347b9af31fe1c80b127c0", None, None),
    (re.compile(r"^\S+: Failed with result"), "src/core/unit.c", 5609, "unit_log_failure", "d9b373ed55a64feb8242e02dbe79a49c", None, None),
    (re.compile(r"^\S+: Main process exited"), "src/core/service.c", 3383, "service_sigchld_event", "98e322203f7a4ed290d09fe03c09fe15", None, None),
]


def entry_fields(cmd, c: "_Ctx", e, boots_) -> tuple:
    """(cursor, realtime us, monotonic us, ordered [(field, value)]) of one entry."""
    sx = _sx()
    J = sx
    t = e[J.J_T]
    bi = cmd.bidx(t, boots_)
    bs = boots_[bi][0]
    boot = cmd.bid(bs)
    rt = int(round(t * 1e6))
    mono = max(1, int(round((t - bs) * 1e6)))
    seq = c.seq(e)
    sid, _arch, user = c.file_of(e)
    x = _md5(f"x:{sid}:{seq}:{rt}")[:16]
    cur = f"s={sid};i={seq:x};b={boot};m={mono:x};t={rt:x};x={x}"
    host = cmd.host
    ident, pid, unit, msg, prio = e[J.J_ID], e[J.J_PID], e[J.J_UNIT], e[J.J_MSG], e[J.J_PRIO]
    h = int(_md5(f"src:{rt}:{ident}")[:6], 16)
    out = [("_BOOT_ID", boot), ("_MACHINE_ID", cmd.machine_id()), ("_HOSTNAME", host)]
    if e[J.J_KERN]:
        out += [("_SOURCE_MONOTONIC_TIMESTAMP", str(max(0, mono - 3 - h % 900))), ("_TRANSPORT", "kernel"),
                ("PRIORITY", str(prio)), ("SYSLOG_FACILITY", "0"), ("SYSLOG_IDENTIFIER", "kernel"), ("MESSAGE", msg)]
        return cur, rt, mono, out
    transport = cmd.field(e, "_TRANSPORT", boots_, host) or "journal"
    uid = cmd.field(e, "_UID", boots_, host) or "0"
    if user:
        uid = (unit or "user@1000.service")[5:].split(".")[0]
    gid = uid
    comm = cmd.field(e, "_COMM", boots_, host)
    exe = cmd.field(e, "_EXE", boots_, host)
    u = unit or ""
    owner = sess = None
    if pid == 1:
        cg, sl, sysu = "/init.scope", "-.slice", "init.scope"
    elif u.startswith("session-") and u.endswith(".scope"):
        sess = u[8:-6]
        owner = _uid_of(c.sess_user.get(sess, "mark"))
        cg, sl, sysu = f"/user.slice/user-{owner}.slice/{u}", f"user-{owner}.slice", u
    elif u.startswith("user@"):
        owner = u[5:].split(".")[0]
        sub = "init.scope" if user else "init.scope"
        cg, sl, sysu = f"/user.slice/user-{owner}.slice/{u}/{sub}", f"user-{owner}.slice", u
    elif u:
        cg, sl, sysu = f"/system.slice/{u}", "system.slice", u
    else:
        cg, sl, sysu = "/system.slice/ssh.service" if ident == "sshd" else None, "system.slice", None
    caps = "0" if uid != "0" else _CAPS.get(ident, "1ffffffffff")
    out += [("PRIORITY", str(prio))]
    if transport == "journal":
        out += [("SYSLOG_FACILITY", "3")]
    out += [("_UID", uid), ("_GID", gid), ("_CAP_EFFECTIVE", caps)]
    if owner is not None:
        out += [("_AUDIT_LOGINUID", owner), ("_SYSTEMD_OWNER_UID", owner)]
    out += [("_SYSTEMD_SLICE", sl)]
    if user:
        out += [("_SYSTEMD_USER_SLICE", "-.slice")]
    if transport == "syslog":
        fac = _FAC_SYSLOG.get(ident, 3)
        if ident == "sshd" and not msg.startswith("pam_unix"):
            fac = 4
        if ident == "CRON" and not msg.startswith("pam_unix"):
            fac = 9
        out += [("SYSLOG_FACILITY", str(fac))]
    out += [("_TRANSPORT", transport)]
    code = None
    if pid == 1 and transport == "journal":
        for rx, cf, cl, fn, mid, jt, jr in _PID1:
            if rx.search(msg):
                code = (cf, cl, fn, mid, jt, jr)
                break
        if code:
            out += [("CODE_FILE", code[0]), ("CODE_LINE", str(code[1])), ("CODE_FUNC", code[2])]
    out += [("SYSLOG_IDENTIFIER", ident)]
    if comm:
        out += [("_COMM", comm)]
    if exe:
        out += [("_EXE", exe)]
    if sess is not None:
        out += [("_AUDIT_SESSION", sess)]
    if cg:
        out += [("_SYSTEMD_CGROUP", cg)]
    if sess is not None:
        out += [("_SYSTEMD_SESSION", sess)]
    if sysu:
        out += [("_SYSTEMD_UNIT", sysu)]
    if user:
        out += [("_SYSTEMD_USER_UNIT", "init.scope")]
    if sysu and sysu != "init.scope":
        out += [("_SYSTEMD_INVOCATION_ID", _md5(f"inv:{host}:{sysu}:{bs:.0f}"))]
    elif pid == 1:
        pass
    if pid == 1:
        if code and code[3]:
            out += [("MESSAGE_ID", code[3])]
        if code and code[4]:
            out += [("JOB_TYPE", code[4])]
        if code and code[5]:
            out += [("JOB_RESULT", code[5])]
        un = cmd.field(e, "UNIT", boots_, host)
        if un:
            out += [("UNIT", un), ("INVOCATION_ID", _md5(f"inv:{host}:{un}:{bs:.0f}"))]
    if transport == "syslog":
        lt = time.gmtime(t)
        out += [("SYSLOG_TIMESTAMP", time.strftime("%b ", lt) + f"{lt.tm_mday:2d}" + time.strftime(" %H:%M:%S ", lt))]
    out += [("MESSAGE", msg)]
    if transport == "syslog":
        out += [("SYSLOG_PID", str(pid))]
    out += [("_PID", str(pid))]
    cl = _cmdline(c, e, user)
    if cl:
        out += [("_CMDLINE", cl)]
    out += [("_SOURCE_REALTIME_TIMESTAMP", str(rt - 4 - h % 380))]
    return cur, rt, mono, out


def _cmdline(c, e, user):
    sx = _sx()
    ident, pid, msg = e[sx.J_ID], e[sx.J_PID], e[sx.J_MSG]
    if pid == 1:
        return "/sbin/init"
    if user or (ident == "systemd" and pid != 1):
        return "/lib/systemd/systemd --user"
    if ident == "sshd":
        m = (re.search(r"for user (\S+?)(?:\(uid=\d+\))?(?: from| by|$|\s)", msg)
             or re.search(r"(?:for (?:invalid user )?|user )(\S+?)(?:\(uid=\d+\))?(?: from| by|$|\s)", msg))
        who = m.group(1) if m else "unknown"
        if "Invalid user" in msg or "invalid user" in msg:
            who = "unknown"
        if msg.startswith(("Connection closed by", "Received disconnect", "Disconnected from", "Connection reset")) and not m:
            return "sshd: unknown [priv]"
        return f"sshd: {who} [priv]"
    if ident == "sudo":
        cmd = c.sudo_cmd.get(pid)
        if cmd:
            if cmd in ("/bin/bash", "/usr/bin/bash"):
                return "sudo -i"
            for p in ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"):
                if cmd.startswith(p):
                    cmd = cmd[len(p):]
                    break
            return "sudo " + cmd
        return "sudo -i"
    return _CMDL.get(ident)


# ======================================================================================= output
def _fmt_entry(cmd, e, outfmt, boots_):
    c = _ctx(cmd)
    cur, rt, mono, fields = entry_fields(cmd, c, e, boots_)
    if outfmt == "verbose":
        t = e[_sx().J_T]
        head = _sx().gm(t, "%a %Y-%m-%d %H:%M:%S") + f".{rt % 1000000:06d} UTC [{cur}]"
        return "\n".join([head] + [f"    {k}={v}" for k, v in fields])
    if outfmt == "export":
        rows = [f"__CURSOR={cur}", f"__REALTIME_TIMESTAMP={rt}", f"__MONOTONIC_TIMESTAMP={mono}", f"_BOOT_ID={fields[0][1]}"]
        rows += [f"{k}={v}" for k, v in fields if k != "_BOOT_ID"]
        return "\n".join(rows) + "\n"
    d = {"__CURSOR": cur, "__REALTIME_TIMESTAMP": str(rt), "__MONOTONIC_TIMESTAMP": str(mono)}
    for k, v in fields:
        d[k] = v
    if outfmt == "json-pretty":
        body = ",\n".join(f"\t{json.dumps(k)} : {json.dumps(v, ensure_ascii=False)}" for k, v in d.items())
        return "{\n" + body + "\n}"
    return json.dumps(d, separators=(",", ":"), ensure_ascii=False)


def _hum(n: int) -> str:
    for u, s in (("G", 1 << 30), ("M", 1 << 20), ("K", 1 << 10)):
        if n >= s:
            return f"{n / s:.1f}{u}"
    return f"{n}B"


def _span(us: int) -> str:
    s = us / 1e6
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    parts = []
    if d:
        parts.append(f"{int(d)}d")
    if h:
        parts.append(f"{int(h)}h")
    if m:
        parts.append(f"{int(m)}min")
    parts.append(f"{s:.6f}".rstrip("0").rstrip(".") + "s")
    return " ".join(parts)


def _header(cmd) -> str:
    sx = _sx()
    c = _ctx(cmd)
    boots_ = c.boots
    mid = cmd.machine_id()
    d = f"{JDIR}/{mid}"
    try:
        nodes = {n[F.A_NAME]: n for n in cmd.fs.get_path(d) if n[F.A_NAME].endswith(".journal")}
    except Exception:
        nodes = {}
    groups: dict = {}
    for e in c.ev:
        sid, arch, user = c.file_of(e)
        groups.setdefault((user, arch), []).append(e)
    out = []
    order = sorted(nodes)
    if not cmd.can_read_journal:
        order = [n for n in order if n.startswith(f"user-{cmd.uid}")]
    for name in order:
        user = name.startswith("user-")
        arch = "@" in name
        ents = groups.get((user, arch), [])
        if not ents:
            continue
        size = int(nodes[name][F.A_SIZE] or 0)
        first, last = ents[0], ents[-1]
        hs, ts_ = c.seq(first), c.seq(last)
        ht, tt = int(round(first[sx.J_T] * 1e6)), int(round(last[sx.J_T] * 1e6))
        lb = cmd.bidx(last[sx.J_T], boots_)
        tm = int(round((last[sx.J_T] - boots_[lb][0]) * 1e6))
        n = len(ents)
        r = int(_md5("hdr" + name)[:8], 16)
        dht = size * 4 // 768 // 3 // 16 * 16 if size else 0
        data_o = int(n * (0.92 + (r % 30) / 100))
        fields_o = 70 + r % 40
        arrays = max(1, int(math.log2(max(n, 2))) * 3 + r % 7)
        out.append("\n".join([
            f"File path: {d}/{name}",
            f"File ID: {_md5('fid:' + name)}",
            f"Machine ID: {mid}",
            f"Boot ID: {cmd.bid(boots_[lb][0])}",
            f"Sequential number ID: {_user_id() if user else SYS_ID}",
            f"State: {'ARCHIVED' if arch else 'ONLINE'}",
            "Compatible flags:",
            "Incompatible flags: COMPRESSED-ZSTD KEYED-HASH COMPACT",
            "Header size: 272",
            f"Arena size: {size - 272}",
            f"Data hash table size: {dht}",
            "Field hash table size: 333",
            "Rotate suggested: no",
            f"Head sequential number: {hs} ({hs:x})",
            f"Tail sequential number: {ts_} ({ts_:x})",
            f"Head realtime timestamp: {sx.gm(first[sx.J_T], sx.WK)} UTC ({ht:x})",
            f"Tail realtime timestamp: {sx.gm(last[sx.J_T], sx.WK)} UTC ({tt:x})",
            f"Tail monotonic timestamp: {_span(tm)} ({tm:x})",
            f"Objects: {n + data_o + fields_o + arrays + 2}",
            f"Entry objects: {n}",
            f"Data objects: {data_o}",
            f"Data hash table fill: {100.0 * data_o / max(dht, 1):.1f}%",
            f"Field objects: {fields_o}",
            f"Field hash table fill: {100.0 * fields_o / 333:.1f}%",
            "Tag objects: 0",
            f"Entry array objects: {arrays}",
            f"Deepest field hash chain: {1 + r % 2}",
            f"Deepest data hash chain: {2 + r % 3}",
            f"Disk usage: {_hum(size)}"]))
    return "\n\n".join(out) + ("\n" if out else "")


LINES_CAP = 12000  # ~1.1 KB per structured entry: cowrie runs under MemoryMax=350M (a full dump + grep = OOM kill)


def _cap_lines(args: list) -> list:
    """Structured output (verbose/export/json) keeps at most the newest LINES_CAP entries."""
    out, i, seen = [], 0, False
    while i < len(args):
        a = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else None
        val = None
        if a in ("-n", "--lines"):
            if nxt is not None and re.match(r"^(\+?\d+|all)$", nxt):
                val, i = nxt, i + 2
            else:
                val, i = "10", i + 1
        elif a.startswith("--lines="):
            val, i = a.split("=", 1)[1], i + 1
        elif re.match(r"^-n\d+$", a):
            val, i = a[2:], i + 1
        else:
            out.append(a)
            i += 1
            continue
        seen = True
        v = val.lstrip("+")
        out.append(f"--lines={v if v.isdigit() and int(v) <= LINES_CAP else LINES_CAP}")
    if not seen:
        out.append(f"--lines={LINES_CAP}")
    return out


def _parse_cursor(s: str):
    kv = {}
    for part in s.strip().split(";"):
        k, _, v = part.partition("=")
        kv[k] = v
    try:
        return kv.get("s"), int(kv["i"], 16) if "i" in kv else None, int(kv["t"], 16) / 1e6 if "t" in kv else None
    except Exception:
        return None


def _cursor_time(cmd, cur: str):
    """realtime of the entry a cursor points at (None = invalid)."""
    p = _parse_cursor(cur)
    if p is None or (p[1] is None and p[2] is None):
        return None
    sid, seq, t = p
    c = _ctx(cmd)
    if sid in (SYS_ID, _user_id()) and seq is not None and 1 <= seq <= len(c.ev):
        return c.ev[seq - 1][_sx().J_T]
    return t


def _install():
    sx = _sx()
    JC = sx.Command_journalctl
    if getattr(JC.run, "_r19", False):
        return
    o_run, o_fmt, o_field = JC.run, JC.fmt, JC.field

    def fmt(self, e, outfmt, nohost, boots_):
        if getattr(self, "_r19_export", False) and outfmt == "verbose":
            outfmt = "export"
        if outfmt in ("verbose", "export", "json", "json-pretty"):
            try:
                s = _fmt_entry(self, e, outfmt, boots_)
                self.__dict__["_r19_last"] = e
                return s
            except Exception as ex:
                _log(f"fmt: {ex!r}")
        self.__dict__["_r19_last"] = e
        return o_fmt(self, e, outfmt, nohost, boots_)

    _BASE = {"MESSAGE", "SYSLOG_IDENTIFIER", "_COMM", "_EXE", "_PID", "PRIORITY", "_SYSTEMD_UNIT", "UNIT", "_TRANSPORT",
             "_HOSTNAME", "_BOOT_ID", "_UID", "_SYSTEMD_USER_UNIT"}

    def field(self, e, name, boots_, host):
        if name in _BASE:
            return o_field(self, e, name, boots_, host)
        try:
            _c, _rt, _m, fl = entry_fields(self, _ctx(self), e, boots_)
            for k, v in fl:
                if k == name:
                    return v
        except Exception:
            pass
        return None

    def run(self):
        args = list(self.args)
        new, show_cur, cur, after, header = [], False, None, None, False
        export = False
        structured = False
        i = 0
        while i < len(args):
            a = args[i]
            nxt = args[i + 1] if i + 1 < len(args) else None
            if a == "--show-cursor":
                show_cur = True
            elif a == "--header":
                header = True
            elif a in ("--cursor", "-c", "--after-cursor") and nxt is not None:
                if a == "--after-cursor":
                    after = nxt
                else:
                    cur = nxt
                i += 2
                continue
            elif a.startswith("--cursor="):
                cur = a.split("=", 1)[1]
            elif a.startswith("--after-cursor="):
                after = a.split("=", 1)[1]
            else:
                if a in ("-o", "--output") and nxt == "export" or a in ("--output=export", "-oexport"):
                    export = True
                fv = nxt if a in ("-o", "--output") else (a.split("=", 1)[1] if a.startswith("--output=") else
                                                           (a[2:] if a.startswith("-o") and len(a) > 2 else None))
                if fv in ("verbose", "export", "json", "json-pretty", "json-sse", "json-seq"):
                    structured = True
                new.append(a)
            i += 1
        self.__dict__["_r19_export"] = export
        self.__dict__.pop("_r19c", None)
        if header and "--help" not in args and "--version" not in args:
            if not self.can_read_journal and not any(True for _ in [0]):
                pass
            self.write(_header(self))
            return
        if cur is not None or after is not None:
            t = _cursor_time(self, cur if cur is not None else after)
            if t is None:
                self.errorWrite("Failed to seek to cursor: Invalid argument\n")
                self.exit_code = 1
                return
            if after is not None:
                t = math.nextafter(t, math.inf)
            new.append(f"--since=@{t!r}")
        if structured:
            new = _cap_lines(new)
        self.args = new
        v = None
        saved = None
        if show_cur:
            try:
                v = sx.visit(self.protocol)
                saved = v.__dict__.get("_short")
                v.__dict__["_short"] = {}
            except Exception:
                v = None
        self.__dict__["_r19_last"] = None
        try:
            o_run(self)
        finally:
            self.args = args
            if v is not None:
                if saved is None:
                    v.__dict__.pop("_short", None)
                else:
                    v.__dict__["_short"] = saved
        last = self.__dict__.get("_r19_last")
        if show_cur and last is not None:
            try:
                c = _ctx(self)
                cur_s = entry_fields(self, c, last, c.boots)[0]
                self.write(f"-- cursor: {cur_s}\n")
            except Exception:
                pass

    for f, o in ((run, o_run), (fmt, o_fmt), (field, o_field)):
        f.__dict__.update(getattr(o, "__dict__", {}))
        f._r19 = True
    JC.run, JC.fmt, JC.field = run, fmt, field


def _rename_user_archive():
    """user-1000@<id>-<head seqnum>-<head realtime>.journal: name = its real first entry in the sequence."""
    try:
        sx = _sx()
        from cowrie.core import honeyfs
        from cowrie.core.config import CowrieConfig
        tree = honeyfs.get_tree()
        d = _jdir_node(tree)
        host = CowrieConfig.get("honeypot", "hostname", fallback="svr04")
        b0 = CowrieConfig.getint("honeypot", "boot_epoch", fallback=0)
        if b0 <= 0:
            return
        H = sx.history(host, float(b0))
        lines, boots = H.lines, H.boots
        if len(boots) < 2:
            return
        rot = boots[1][0] - 0.5
        uid = _user_id()
        first = next(((i, e) for i, e in enumerate(lines) if e[sx.J_T] < rot and _is_user(e)), None)
        last_sys = max((e[sx.J_T] for e in lines if e[sx.J_T] < rot and not _is_user(e)), default=None)
        last_usr = max((e[sx.J_T] for e in lines if e[sx.J_T] < rot and _is_user(e)), default=None)
        for c in d[F.A_CONTENTS]:
            nm = c[F.A_NAME]
            if nm.startswith("user-1000@") and first is not None:
                i, e = first
                c[F.A_NAME] = f"user-1000@{uid}-{i + 1:016x}-{int(round(e[sx.J_T] * 1e6)):016x}.journal"
                if last_usr:
                    c[F.A_CTIME] = max(float(c[F.A_CTIME] or 0), last_usr + 0.0041)
                _STATE["user_arch"] = c[F.A_NAME]
            elif nm.startswith("system@") and last_sys:
                c[F.A_CTIME] = max(float(c[F.A_CTIME] or 0), last_sys + 0.0063)  # journald's last write: offline
        _log(f"user archive -> {_STATE['user_arch']}")
    except Exception as ex:
        _log(f"rename: {ex!r}")


def _install_mgr_flags():
    """sysextra.mgr_flags compared a 'gone' session end (a login cut off by a cowrie restart, e.g. an OOM kill) with
    floats -> every journalctl/loginctl of that client crashed. A gone session counts as ended at the restart."""
    sx = _sx()
    o = sx.mgr_flags
    if getattr(o, "_r19", False):
        return

    def mgr_flags(s, sessions):
        if s.get("en") == "gone" or any(x.get("en") == "gone" for x in sessions):
            lg = float(getattr(sx, "_LG_START", time.time()))
            fix = {id(x): dict(x, en=lg) for x in [s] + list(sessions) if x.get("en") == "gone"}
            s2 = fix.get(id(s), s)
            return o(s2, [s2 if x is s else fix.get(id(x), x) for x in sessions])
        return o(s, sessions)

    mgr_flags.__dict__.update(getattr(o, "__dict__", {}))
    mgr_flags._r19 = True
    sx.mgr_flags = mgr_flags


def _running():
    _install()
    _install_mgr_flags()
    _rename_user_archive()


_install()
_install_mgr_flags()
try:
    from twisted.internet import reactor

    reactor.callWhenRunning(_running)
except Exception:
    pass
