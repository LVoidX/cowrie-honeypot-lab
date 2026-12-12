"""r21 (blind audit #23, 2026-12-11): "There is no monitoring or mail at all on a machine whose notes say 'somebody
gets paged'". A Debian 12 backup VM at a school has at least a node exporter and a way to mail root.

mark added both on 2025-03-19 ~14:12 (after the borg user, 03-19 13:25; before the first borg check):
  apt install --no-install-recommends prometheus-node-exporter msmtp-mta  (bookworm: 1.5.0-1+b6, msmtp 1.8.23-1 and
  libgsasl18 / libgssglue1 / libidn12 / libntlm0 / libsecret-1-0 / libsecret-common; libgsasl18 later got the
  12u1 (2026-05-14) and 12u2 (2026-06-17) security updates through unattended-upgrades -> May / June package logs).
  Package files, dpkg status / info / extended_states come from a real bookworm install (r21_monitor.json.gz,
  imported through r16_pkgstate._import). System users prometheus (102/105) and msmtp (103/106) follow mark and borg in
  passwd/group/shadow/gshadow; the "-" backups are the state between the two adduser runs.
Monitoring: prometheus-node-exporter.service (User=prometheus, Debian unit, $ARGS empty) runs as pid 389 of every
  boot (r15 timeline: started 8.948 s, between logind 388 and qemu-ga 391; threads 390, 393-395), listens on *:9100;
  mon-01 (10.0.3.23, same OCI virtual-router MAC as the gateway in the neighbour table) scrapes it every 30 s over one
  keep-alive connection (ss / lsof / /proc/net/tcp6 / /proc/389/fd). Its journal start-up lines are those of 1.5.0.
  curl/wget localhost:9100 get the real landing page and a /metrics built from the emulated /proc, df, disk and
  network counters, systemd units and the textfile collector: /var/lib/prometheus/node-exporter/offsite.prom
  (written by offsite-sync after each success -> stuck at 2026-10-20 since the S3 403s) and borg_check.prom
  (written by borg-check-all at the end of each Sunday run).
Mail: msmtp-mta as sendmail, /etc/msmtprc relays to smtp01:25 (internal, no auth), /etc/aliases root ->
  ict-beheer@vakschooldeltagouwe.nl. offsite-sync mails root from an ERR trap, so every failed run (the transient
  S3 upload errors of 2025 and every night since 2026-10-21) left a line in /var/log/msmtp.log.
Installed as src/cowrie/commands/r21_monitor.py (+ r21_monitor.json.gz) after r20_storage. Monkeypatches only."""
from __future__ import annotations

import calendar
import gzip
import hashlib
import json
import math
import os
import random
import re
import time
from decimal import Decimal

from cowrie.shell.command import HoneyPotCommand

commands: dict = {}

A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET, A_REALFILE = range(10)
DAY = 86400
HOST = "bkp-node-04"
DOMAIN = "vakschooldeltagouwe.nl"
_HERE = os.path.dirname(os.path.abspath(__file__))
_BUNDLE = os.path.join(_HERE, "r21_monitor.json.gz")

T_INST = calendar.timegm((2025, 3, 19, 14, 12, 7)) + 0.284     # apt install start
T_GRP1, T_PW1 = T_INST + 11.212, T_INST + 11.391                 # addgroup / adduser prometheus
T_GRP2, T_PW2 = T_INST + 12.640, T_INST + 12.818                 # addgroup / adduser msmtp
T_ENABLE = T_INST + 13.402                                       # deb-systemd-helper enable + update-rc.d
T_MSMTPRC, T_ALIASES, T_TEST = T_INST + 96.731, T_INST + 141.306, T_INST + 168.912
T_OFFSITE_EDIT, T_CHECK_EDIT = T_INST + 422.517, T_INST + 611.803

PID = 389
TIDS = [390, 393, 394, 395]
START, ACTIVE = 8.948, 8.949
UNIT = "prometheus-node-exporter.service"
IDENT = "prometheus-node-exporter"
COMM = "prometheus-node"
EXE = "/usr/bin/prometheus-node-exporter"
UID_P, GID_P, UID_M, GID_M = 102, 105, 103, 106
MON_IP = "10.0.3.23"
PORT = 9100
VSZ, RSS = 1237484, 18916
CPU_RATE = 0.00118                 # cpu-s per s: one /metrics scrape every 30 s
SCRAPE = 30.0
TEXTFILE_DIR = "/var/lib/prometheus/node-exporter"
RCPT = "ict-beheer@" + DOMAIN
FROM = f"root@{HOST}.{DOMAIN}"

NE_VERSION = "(version=1.5.0, branch=debian/sid, revision=1.5.0-1+b6)"
NE_BUILD = "(go=go1.19.8, platform=linux/amd64, user=team+pkg-go@tracker.debian.org, date=20230409-10:11:09)"
COLLECTORS = ("arp bcache bonding btrfs conntrack cpu cpufreq diskstats dmi edac entropy fibrechannel filefd filesystem "
              "hwmon infiniband ipvs loadavg mdadm meminfo netclass netdev netstat nfs nfsd nvme os powersupplyclass "
              "pressure rapl schedstat selinux sockstat softnet stat systemd tapestats textfile thermal_zone time timex "
              "udp_queues uname vmstat xfs zfs").split()

MSMTPRC = f"""# /etc/msmtprc - system wide: hand root's mail (cron, offsite-sync) to smtp01, internal relay, no auth
defaults
aliases        /etc/aliases
logfile        /var/log/msmtp.log
syslog         off

account        smtp01
host           smtp01
port           25
tls            off
auth           off
# smtp01 only relays for the school domain
from           {FROM}

account default : smtp01
"""
ALIASES = f"""# msmtp aliases: root and the system users -> ICT team
root: {RCPT}
default: {RCPT}
"""

OFFSITE = """#!/bin/bash
# nightly copy of the borg repos to S3 (repos are encrypted, bucket has object lock)
# keys: /root/.aws/credentials profile backup-s3 -- rotate before january!
set -euo pipefail
LOG=/var/log/borg/offsite.log
PROM=/var/lib/prometheus/node-exporter/offsite.prom

failed() {
    rc=$?
    {
        echo "Subject: [bkp-node-04] offsite-sync FAILED (exit ${rc})"
        echo
        echo "offsite-sync failed at $(date -Is) with exit code ${rc}, last lines of ${LOG}:"
        echo
        tail -n 20 "${LOG}"
    } | /usr/sbin/sendmail root
}
trap failed ERR

echo "$(date -Is) offsite-sync start"
/usr/local/bin/aws s3 sync /srv/backup/borg/repos s3://hbx-backup-offsite/bkp-node-04/ \\
    --profile backup-s3 --only-show-errors --storage-class STANDARD_IA
echo "$(date -Is) offsite-sync done"

# node-exporter textfile collector: mon-01 alerts when this gets older than 26 h
printf '# HELP offsite_sync_last_success_timestamp_seconds Unix time of the last successful offsite-sync.\\n# TYPE offsite_sync_last_success_timestamp_seconds gauge\\noffsite_sync_last_success_timestamp_seconds %s\\n' "$(date +%s)" > "${PROM}.$$"
mv "${PROM}.$$" "${PROM}"
"""


def _check_script():
    try:
        from cowrie.commands import r20_storage as S
        base = S.SCRIPT
    except Exception:
        base = ("#!/bin/bash\n# weekly integrity check of all client repos (repository-only, needs no passphrase)\nset -u\n"
                "for repo in /srv/backup/borg/repos/*/; do\n    echo \"== $(date -Is) checking ${repo}\"\n"
                "    sudo -u borg borg check --repository-only --max-duration 900 --info \"${repo}\" 2>&1\ndone\n")
    head, _sep, rest = base.partition("set -u\n")
    loop = rest.split("done\n", 1)[0]
    return (head + "set -u\nPROM=/var/lib/prometheus/node-exporter/borg_check.prom\nrcs=\"\"\ntimes=\"\"\n" + loop +
            "    rc=$?\n    name=$(basename \"${repo}\")\n"
            "    rcs+=\"borg_check_exit_code{repo=\\\"${name}\\\"} ${rc}\"$'\\n'\n"
            "    times+=\"borg_check_last_run_timestamp_seconds{repo=\\\"${name}\\\"} $(date +%s)\"$'\\n'\n"
            "done\n# node-exporter textfile collector (alert: exit code != 0 or no check for 8 days)\n"
            "printf '%s%s' \"${rcs}\" \"${times}\" > \"${PROM}.$$\" && mv \"${PROM}.$$\" \"${PROM}\"\n")


def _log(msg):
    try:
        from twisted.python import log
        log.msg(f"r21_monitor: {msg}")
    except Exception:
        pass


def _sx():
    from cowrie.commands import sysextra
    return sysextra


def _h(s: str) -> int:
    return int.from_bytes(hashlib.sha256(s.encode()).digest()[:8], "big")


_BUNDLE_DATA: dict = {}


def _bundle():
    if not _BUNDLE_DATA:
        with gzip.open(_BUNDLE, "rb") as f:
            _BUNDLE_DATA.update(json.loads(f.read().decode("utf-8")))
    return _BUNDLE_DATA


def _proto():
    try:
        from cowrie.commands import r12_network as N
        p = N._cur_proto()
        if p is not None:
            return p
    except Exception:
        pass
    try:
        from cowrie.shell import procdyn as PD
        for s in PD.sessions():
            q = s["ref"]()
            if q is not None:
                return q
    except Exception:
        pass
    return None


def _boot(proto):
    return _sx()._host_boot(proto)


def _gm(t, f="%Y-%m-%d %H:%M:%S"):
    return time.strftime(f, time.gmtime(t))


def _iso_ms(t):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".%03dZ" % int((t % 1) * 1000)


def gf(v) -> str:
    """Go strconv.FormatFloat(v, 'g', -1, 64), as the Prometheus text format writes values."""
    v = float(v)
    if v != v:
        return "NaN"
    if math.isinf(v):
        return "+Inf" if v > 0 else "-Inf"
    if v == 0:
        return "0"
    sign, digits, exp = Decimal(repr(abs(v))).as_tuple()
    digits = list(digits)
    while len(digits) > 1 and digits[-1] == 0:
        digits.pop()
        exp += 1
    nd = len(digits)
    dp = nd + exp
    x = dp - 1
    s = "-" if v < 0 else ""
    ds = "".join(map(str, digits))
    if x < -4 or x >= 21 or (x >= 6):
        m = ds[0] + ("." + ds[1:] if nd > 1 else "")
        return f"{s}{m}e{'+' if x >= 0 else '-'}{abs(x):02d}"
    if dp <= 0:
        return f"{s}0.{'0' * (-dp)}{ds}"
    if dp >= nd:
        return s + ds + "0" * (dp - nd)
    return f"{s}{ds[:dp]}.{ds[dp:]}"


# =============================================================================== packages (import time)
def _import_packages():
    from cowrie.commands import r16_pkgstate as R16
    data = _bundle()["pkgs"]
    d = os.path.abspath(os.path.join("var", "lib", "cowrie", "r21"))
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, "pkgs.json.gz")
    raw = json.dumps(data).encode()
    with open(path + ".tmp", "wb") as f:
        f.write(gzip.compress(raw, 6, mtime=0))
    os.replace(path + ".tmp", path)
    od, ot = R16._DATA, R16.IMAGE_T
    R16.MANUAL.update({"prometheus-node-exporter", "msmtp-mta"})
    R16._DATA, R16.IMAGE_T = path, T_INST
    try:
        R16._import()
    finally:
        R16._DATA, R16.IMAGE_T = od, ot


# --------------------------------------------------------------- libgsasl18 security updates in the package logs
GSASL = "libgsasl18:amd64"
GS_V = ("2.2.0-1", "2.2.0-1+deb12u1", "2.2.0-1+deb12u2")
LIBC = "libc-bin:amd64 2.36-9+deb12u10"


def _install_r20_hooks():
    from cowrie.commands import r20_retention as R20
    if getattr(R20, "_r21", False):
        return
    R20._r21 = True
    R20._POINT.append(((2026, 6, 17), [(GSASL, GS_V[1], GS_V[2])]))
    R20._POINT.sort(key=lambda x: x[0])
    o = R20._dpkg_entry

    def _dpkg_entry(a, b, pk):
        s = o(a, b, pk)
        if any(p.startswith("lib") for p, _o, _v in pk):
            t = R20._gm(a + 0.6 + max(2.0, b - a - 1) * 0.99 + 0.6)
            s += (f"{t} trigproc {LIBC} <none>\n{t} status half-configured {LIBC}\n{t} status installed {LIBC}\n")
        return s
    R20._dpkg_entry = _dpkg_entry
    o_add = R20._add_chunks

    def _add_chunks(RP, tree, d, base, new, keep, *a, **k):
        # one rotated file per month: two unattended-upgrades runs in a month that had none go into the same file
        by: dict = {}
        for last, txt in sorted(new, key=lambda x: x[0]):
            by.setdefault(time.gmtime(R20._rot_after(last))[:2], []).append((last, txt))
        merged = [(max(x[0] for x in v), "".join(x[1] for x in v)) for v in by.values()]
        return o_add(RP, tree, d, base, merged, keep, *a, **k)
    R20._add_chunks = _add_chunks


def _merge_may(RP, tree):
    """2026-05-14 run (12u1): the May files exist since the build, so the run is merged into them."""
    from cowrie.commands import r20_retention as R20
    from cowrie.shell import fs as F
    day = R20._day(2026, 5, 14)
    f, e = R20.uu_run(day)
    a, b = f + 2.4, e - 1.1
    pk = [(GSASL, GS_V[0], GS_V[1])]
    tz = R20._tz(RP, tree)
    jobs = (("/var/log", "dpkg.log", R20._dpkg_entry(a, b, pk), r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) ", "line"),
            ("/var/log/apt", "history.log", R20._hist_entry(a, b, pk), None, "Start-Date: "),
            ("/var/log/apt", "term.log", R20._term_entry(a, b, pk, tz), None, "Log started: "))
    for d, base, entry, _rx, kind in jobs:
        dn, fam = R20._family(RP, tree, d, base)
        for _n, node in fam:
            name = node[F.A_NAME]
            path = f"{d}/{name}"
            raw = R20._read(RP, node, path)
            if not raw:
                continue
            gz = name.endswith(".gz")
            try:
                txt = (gzip.decompress(raw) if gz else raw).decode("utf-8", "replace")
            except Exception:
                continue
            if "2026-05-08" not in txt or "libgsasl18" in txt:
                continue
            if kind == "line":
                lines = txt.splitlines(keepends=True) + entry.splitlines(keepends=True)
                lines.sort(key=lambda s: s[:19])  # stable: same-second lines keep their order
                new = "".join(lines)
            else:
                blocks = txt.split("\n" + kind)
                head, rest = blocks[0], blocks[1:]
                items = [(r[:20], "\n" + kind + r) for r in rest]
                ent = entry if entry.startswith("\n") else "\n" + entry
                items.append((_gm(a, "%Y-%m-%d  %H:%M:%S"), ent))
                items.sort(key=lambda x: x[0])
                new = head + "".join(x for _k, x in items)
            body = new.encode()
            data = R20._gzip(body, int.from_bytes(raw[4:8], "little")) if gz else body
            t, mode, gid, uid = node[F.A_CTIME], node[F.A_MODE], node[F.A_GID], node[F.A_UID]
            RP._override_file(tree, path, data, "r21-" + name)
            node = RP._walk(tree, path)
            node[F.A_CTIME], node[F.A_MODE], node[F.A_GID], node[F.A_UID] = t, mode, gid, uid
            break


# =============================================================================== users, files
def _users_text(path: str, txt: str) -> str:
    base = path.rstrip("-").rsplit("/", 1)[1]
    final = not path.endswith("-")
    add = {"passwd": [f"prometheus:x:{UID_P}:{GID_P}:Prometheus daemon,,,:/var/lib/prometheus:/usr/sbin/nologin",
                      f"msmtp:x:{UID_M}:{GID_M}::/var/lib/msmtp:/usr/sbin/nologin"],
           "group": [f"prometheus:x:{GID_P}:", f"msmtp:x:{GID_M}:"],
           "shadow": [f"prometheus:!:{int(T_INST // DAY)}::::::", f"msmtp:!:{int(T_INST // DAY)}::::::"],
           "gshadow": ["prometheus:!::", "msmtp:!::"]}[base]
    if not final:
        add = add[:1]  # the backup = the file between the prometheus and the msmtp run
    lines = txt.splitlines()
    if any(ln.startswith("prometheus:") for ln in lines):
        return txt
    if not any(ln.startswith("borg:") for ln in lines) and not final:
        # the "-" copies of the image predate borg: the backup written by the msmtp run holds borg too
        pass
    out = lines + add
    return "\n".join(out) + "\n"


def _users_bytes(path: str, raw: bytes) -> bytes:
    return _users_text(path, raw.decode("utf-8", "replace")).encode()


_USERS_DONE: dict = {}


def _install_users(tree):
    from cowrie.commands import r12_packages as RP
    from cowrie.commands import r16_filecontent as FC
    from cowrie.commands import r17_lowlevel as L
    finals = {"/etc/passwd": T_PW2, "/etc/shadow": T_PW2 + 0.004, "/etc/group": T_GRP2, "/etc/gshadow": T_GRP2 + 0.003}
    for p, t in finals.items():
        for path, mt in ((p, t), (p + "-", {"/etc/passwd": T_PW1, "/etc/shadow": T_PW1 + 0.004,
                                            "/etc/group": T_GRP1, "/etc/gshadow": T_GRP1 + 0.003}[p])):
            n = L._at(tree, path)
            if n is None:
                continue
            if path.endswith("-"):
                src = RP._realfile_bytes(p) or b""   # backup = the full file before the msmtp run
                data = _users_text(path, src.decode("utf-8", "replace")).encode()
            else:
                src = RP._realfile_bytes(path) or b""
                data = _users_bytes(path, src)
            if not src:
                continue
            _USERS_DONE[path] = data
            FC._set_real(n, path, (lambda b=data: b))
            n[A_CTIME] = mt


def _users_hook(o):
    def read_honeyfs_bytes(path, *a, **k):
        data = o(path, *a, **k)
        try:
            if path in ("etc/passwd", "etc/group") and b"\nprometheus:" not in data and data.startswith(b"root:"):
                return _users_bytes("/" + path, data)
        except Exception:
            pass
        return data
    read_honeyfs_bytes._r21 = True
    return read_honeyfs_bytes


def _install_pwd_hook():
    """getpwnam / getgrgid (cowrie.shell.pwd) and sudofix's id / groups read etc/passwd + etc/group themselves."""
    try:
        from cowrie.shell import pwd as PWD
        if not getattr(PWD.read_honeyfs_bytes, "_r21", False):
            PWD.read_honeyfs_bytes = _users_hook(PWD.read_honeyfs_bytes)
    except Exception as e:
        _log(f"pwd hook {e!r}")
    try:
        from cowrie.commands import sudofix as SF
        if not getattr(SF.read_honeyfs_bytes, "_r21", False):
            SF.read_honeyfs_bytes = _users_hook(SF.read_honeyfs_bytes)
    except Exception as e:
        _log(f"sudofix hook {e!r}")
    try:
        from cowrie.commands import fmtcmds as FM
        for c in FM._name_cache.values():
            c.clear()
    except Exception:
        pass


def _node(name, typ, uid, gid, size, mode, t, contents=None, target=None):
    return [name, typ, uid, gid, size, mode, t, contents if contents is not None else ([] if typ == 1 else None),
            target, None]


def _put_file(tree, path, data: bytes, t, mode=0o100644, uid=0, gid=0):
    from cowrie.commands import r14_dpkgfill as DF
    from cowrie.shell import fs as F
    d, name = path.rsplit("/", 1)
    parent = DF._dir(tree, d, t)
    old = next((c for c in parent[A_CONTENTS] if c[A_NAME] == name), None)
    if old is not None:
        parent[A_CONTENTS].remove(old)
    n = [name, F.T_FILE, uid, gid, len(data), mode, t, data, None, None]
    parent[A_CONTENTS].append(n)
    return n


def _put_link(tree, path, target, t):
    from cowrie.commands import r14_dpkgfill as DF
    from cowrie.shell import fs as F
    d, name = path.rsplit("/", 1)
    parent = DF._dir(tree, d, t)
    if any(c[A_NAME] == name for c in parent[A_CONTENTS]):
        return None
    n = [name, F.T_LINK, 0, 0, len(target), 0o120777, t, [], target, None]
    parent[A_CONTENTS].append(n)
    return n


def _bump(tree, path, t):
    from cowrie.commands import r17_lowlevel as L
    n = L._at(tree, path)
    if n is not None and float(n[A_CTIME] or 0) < t:
        n[A_CTIME] = t


def _install_files(tree):
    from cowrie.commands import r16_filecontent as FC
    from cowrie.commands import r17_lowlevel as L
    from cowrie.shell import fs as F
    # systemd enable + sysv links (deb-systemd-helper / update-rc.d in the postinst)
    _put_link(tree, "/etc/systemd/system/multi-user.target.wants/" + UNIT, "/lib/systemd/system/" + UNIT, T_ENABLE)
    dsh = "/var/lib/systemd/deb-systemd-helper-enabled"
    _put_file(tree, f"{dsh}/{UNIT}.dsh-also", b"/etc/systemd/system/multi-user.target.wants/" + UNIT.encode() + b"\n",
              T_ENABLE)
    _put_file(tree, f"{dsh}/multi-user.target.wants/{UNIT}", b"", T_ENABLE)
    _put_file(tree, f"{dsh}/msmtpd.service.dsh-also", b"/etc/systemd/system/multi-user.target.wants/msmtpd.service\n",
              T_ENABLE + 1.1)
    for lvl in "0123456":
        st = "S01" if lvl in "2345" else "K01"
        _put_link(tree, f"/etc/rc{lvl}.d/{st}prometheus-node-exporter", "../init.d/prometheus-node-exporter", T_ENABLE)
        _put_link(tree, f"/etc/rc{lvl}.d/K01msmtpd", "../init.d/msmtpd", T_ENABLE + 1.1)
        _bump(tree, f"/etc/rc{lvl}.d", T_ENABLE + 1.1)
    # msmtp's apparmor profile ships disabled
    _put_link(tree, "/etc/apparmor.d/disable/usr.bin.msmtp", "/etc/apparmor.d//usr.bin.msmtp", T_INST + 10.6)
    _put_file(tree, "/etc/apparmor.d/local/usr.bin.msmtp", b"", T_INST + 10.6)
    # mail config + log
    _put_file(tree, "/etc/msmtprc", MSMTPRC.encode(), T_MSMTPRC)
    _put_file(tree, "/etc/aliases", ALIASES.encode(), T_ALIASES)
    for p, t in (("/etc", T_ALIASES), ("/var/lib/systemd/deb-systemd-helper-enabled", T_ENABLE + 1.1),
                 ("/etc/systemd/system/multi-user.target.wants", T_ENABLE), ("/etc/apparmor.d/disable", T_INST + 10.6),
                 ("/etc/apparmor.d/local", T_INST + 10.6)):
        _bump(tree, p, t)
    n = _put_file(tree, "/var/log/msmtp.log", b"", T_TEST)
    FC._set_real(n, "/var/log/msmtp.log", lambda: _msmtp_log(_proto(), time.time())[0])
    for name, fn in (("offsite.prom", _offsite_prom), ("borg_check.prom", _check_prom)):
        path = f"{TEXTFILE_DIR}/{name}"
        n = _put_file(tree, path, b"", T_INST + 700)
        FC._set_real(n, path, (lambda fn=fn: fn(_proto(), time.time())[0]))
    # the two scripts mark edited for it (vi: new inode, dir mtime follows)
    for path, body, t in (("/usr/local/sbin/offsite-sync", OFFSITE, T_OFFSITE_EDIT),
                          ("/usr/local/sbin/borg-check-all", _check_script(), T_CHECK_EDIT)):
        n = L._at(tree, path)
        if n is None:
            continue
        b = body.encode()
        FC._set_real(n, path, (lambda b=b: b))
        n[A_CTIME] = t
    _bump(tree, "/usr/local/sbin", T_CHECK_EDIT)
    # dirs that got entries from the install
    for p in ("/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib/x86_64-linux-gnu", "/etc/init.d", "/etc/logrotate.d",
              "/etc/default", "/lib/systemd/system", "/var/lib", "/var/log", "/etc/apparmor.d", "/usr/share/doc",
              "/usr/libexec", "/usr/share/lintian/overrides"):
        _bump(tree, p, T_INST + 9.4)
    _bump(tree, "/var/log", T_TEST)
    _bump(tree, TEXTFILE_DIR, T_INST + 700)
    _ = F


# --------------------------------------------------------------- mark's history
_HIST_ADD = ["sudo apt install --no-install-recommends prometheus-node-exporter msmtp-mta",
             "sudo vi /etc/msmtprc",
             "sudo vi /etc/aliases",
             "printf 'Subject: test %s\\n\\nmail relay test\\n' \"$(hostname)\" | sudo sendmail root",
             "sudo cat /var/log/msmtp.log",
             "sudo vi /usr/local/sbin/offsite-sync",
             "sudo vi /usr/local/sbin/borg-check-all",
             "curl -s localhost:9100/metrics | grep -c ^node_"]
_HIST_AFTER = "sudo vi /etc/cron.d/offsite-sync"


def _install_hist():
    from cowrie.shell import hh_shell as HH
    if getattr(HH._pristine_hist, "_r21", False):
        return
    o = HH._pristine_hist

    def _pristine_hist(path):
        b = o(path)
        try:
            if b and path.endswith("/mark/.bash_history"):
                lines = b.decode("utf-8", "replace").split("\n")
                if _HIST_AFTER in lines and _HIST_ADD[0] not in lines:
                    i = lines.index(_HIST_AFTER) + 1
                    lines[i:i] = _HIST_ADD
                    return "\n".join(lines).encode()
        except Exception:
            pass
        return b
    _pristine_hist._r21 = True
    HH._pristine_hist = _pristine_hist


# =============================================================================== mail log, textfiles
def _offsite_runs(proto, now):
    """[(start, end, ok, rc, log text up to end)] of offsite-sync runs, from the offsite.log the box shows."""
    sx = _sx()
    host, b0 = _boot(proto)
    data, _mt = sx.borg_log(proto, "offsite.log", now)
    txt = data.decode("utf-8", "replace")
    H = sx.history(host, b0, now)
    cron = {int(a): b for a, b, _r, _bi, _u, cm in H.cronruns if "offsite-sync" in cm}
    starts = [(m.start(), m.group(1)) for m in re.finditer(r"^(\S+) offsite-sync start$", txt, re.M)]
    out = []
    for i, (pos, iso) in enumerate(starts):
        nxt = starts[i + 1][0] if i + 1 < len(starts) else len(txt)
        seg = txt[pos:nxt]
        st = calendar.timegm(time.strptime(iso[:19], "%Y-%m-%dT%H:%M:%S")) + 0.01
        m = re.search(r"^(\S+) offsite-sync done$", seg, re.M)
        if m:
            en = calendar.timegm(time.strptime(m.group(1)[:19], "%Y-%m-%dT%H:%M:%S")) + 0.5
            out.append((st, en, True, 0, None))
            continue
        en = None
        for k in (int(st), int(st) - 1, int(st) + 1):
            if k in cron:
                en = cron[k]
                break
        if en is None:
            day = int(st // DAY)
            t, d, _nb = sx.offsite_run(host, day)
            if abs(t - st) < 2:
                en = t + d
        if en is None:
            r = random.Random(f"{host}:r21rerun:{int(st)}")
            en = st + (r.uniform(2.1, 3.4) if st >= sx.OFFSITE_BROKEN else r.uniform(300, 700))
        if en > now:
            continue  # still running (or not failed yet)
        rc = 2 if ("warning:" in seg and "upload failed" not in seg and "error" not in seg.lower()) else 1
        out.append((st, en, False, rc, txt[:nxt]))
    return out


def _msmtp_line(t, size, seed):
    r = random.Random(seed)
    qid = "".join(r.choice("0123456789ABCDEF") for _ in range(r.choice((10, 11, 11))))
    return (f"{time.strftime('%b %d %H:%M:%S', time.gmtime(t))} host=smtp01 tls=off auth=off from={FROM} "
            f"recipients={RCPT} mailsize={size} smtpstatus=250 smtpmsg='250 2.0.0 Ok: queued as {qid}' "
            "exitcode=EX_OK\n")


_ML_CACHE: dict = {}


def _msmtp_log(proto, now):
    key = (int(now // 20),)
    c = _ML_CACHE.get("v")
    if c is not None and c[0] == key:
        return c[1]
    lines = [(T_TEST + 0.21, _msmtp_line(T_TEST + 0.21, 211, "r21:test"))]
    try:
        for st, en, ok, rc, upto in _offsite_runs(proto, now):
            if ok or st < T_OFFSITE_EDIT:
                continue
            tail = "".join(upto.splitlines(keepends=True)[-20:])
            body = (f"Subject: [{HOST}] offsite-sync FAILED (exit {rc})\n\noffsite-sync failed at "
                    f"{_gm(en, '%Y-%m-%dT%H:%M:%S+00:00')} with exit code {rc}, last lines of /var/log/borg/offsite.log:"
                    f"\n\n{tail}")
            size = len(body.encode()) + len(f"From: {FROM}\n") + 38 + 57
            t = en + random.Random(f"r21:mt:{int(st)}").uniform(0.06, 0.31)
            if t <= now:
                lines.append((t, _msmtp_line(t, size, f"r21:q:{int(st)}")))
    except Exception as e:
        _log(f"msmtp log {e!r}")
    lines.sort()
    res = ("".join(x for _t, x in lines).encode(), lines[-1][0])
    _ML_CACHE["v"] = (key, res)
    return res


def _offsite_prom(proto, now):
    last = None
    try:
        for st, en, ok, _rc, _u in _offsite_runs(proto, now):
            if ok and st >= T_OFFSITE_EDIT and en - 0.49 <= now:
                last = en - 0.5
    except Exception as e:
        _log(f"offsite.prom {e!r}")
    if last is None:
        return b"", T_INST + 700
    body = ("# HELP offsite_sync_last_success_timestamp_seconds Unix time of the last successful offsite-sync.\n"
            "# TYPE offsite_sync_last_success_timestamp_seconds gauge\n"
            f"offsite_sync_last_success_timestamp_seconds {int(last + 0.003)}\n")
    return body.encode(), last + 0.009


def _check_prom(proto, now):
    sx = _sx()
    try:
        from cowrie.commands import r20_storage as S
        host, b0 = _boot(proto)
        rp = sx.repos(sx.history(host, b0, now))
        best = None
        for st, _en in rp.checks:
            p = S.plan_for(host, st)
            if not p or st < T_CHECK_EDIT:
                continue
            if p[-1][2] + 0.01 <= now:
                best = p
        if best:
            rcs = "".join(f'borg_check_exit_code{{repo="{repo}"}} 0\n' for repo, *_x in best)
            ts = "".join(f'borg_check_last_run_timestamp_seconds{{repo="{repo}"}} {int(b + 0.002)}\n'
                         for repo, _a, b, *_x in best)
            return (rcs + ts).encode(), best[-1][2] + 0.011
    except Exception as e:
        _log(f"borg_check.prom {e!r}")
    return b"", T_INST + 700


def _install_var():
    from cowrie.shell import procdyn as PD
    if getattr(PD.ProcDyn._var, "_r21", False):
        return
    o = PD.ProcDyn._var

    def _var(self, p, pieces):
        o(self, p, pieces)
        try:
            now = time.time()
            if pieces[1:2] == ["log"] and (len(pieces) == 2 or pieces[2:3] == ["msmtp.log"]):
                base = self._raw(["var", "log"])
                n = next((x for x in (base or [None] * 8)[A_CONTENTS] or [] if x[A_NAME] == "msmtp.log"), None)
                if n is not None:
                    data, mt = _msmtp_log(p, now)
                    n[A_SIZE], n[A_CTIME] = len(data), mt
            elif pieces[1:4] == ["lib", "prometheus", "node-exporter"] or pieces[1:3] == ["lib", "prometheus"]:
                base = self._raw(["var", "lib", "prometheus", "node-exporter"])
                if base is not None:
                    newest = 0.0
                    for name, fn in (("offsite.prom", _offsite_prom), ("borg_check.prom", _check_prom)):
                        n = next((x for x in base[A_CONTENTS] if x[A_NAME] == name), None)
                        if n is not None:
                            data, mt = fn(p, now)
                            n[A_SIZE], n[A_CTIME] = len(data), mt
                            newest = max(newest, mt)
                    if newest:
                        base[A_CTIME] = max(float(base[A_CTIME] or 0), newest)  # mv into the dir
        except Exception as e:
            _log(f"_var {e!r}")
    _var._r21 = True
    _var.__dict__.update({k: v for k, v in o.__dict__.items() if k != "_r21"})
    PD.ProcDyn._var = _var


def _refresh_prom(root):
    """size + mtime of the textfile collector files (and their dir: mv) in a session tree."""
    n = root
    for piece in ("var", "lib", "prometheus", "node-exporter"):
        if n is None or n[A_TYPE] != 1:
            return
        n = next((x for x in n[A_CONTENTS] if x[A_NAME] == piece), None)
    if n is None:
        return
    p, now, newest = _proto(), time.time(), 0.0
    for name, fn in (("offsite.prom", _offsite_prom), ("borg_check.prom", _check_prom)):
        c = next((x for x in n[A_CONTENTS] if x[A_NAME] == name), None)
        if c is not None:
            data, mt = fn(p, now)
            c[A_SIZE], c[A_CTIME] = len(data), mt
            newest = max(newest, mt)
    if newest:
        n[A_CTIME] = newest + 0.0004


_GF_MEMO: dict = {}


def _install_getfile():
    from cowrie.shell import fs as F
    o = F.HoneyPotFilesystem.getfile
    if getattr(o, "_r21", False):
        return

    def getfile(self, path, follow_symlinks=True):
        if isinstance(path, str) and path.strip("/").startswith("var/lib/prometheus"):
            now = time.time()
            if now - _GF_MEMO.get(id(self.fs), 0) > 1.0:
                _GF_MEMO[id(self.fs)] = now
                try:
                    _refresh_prom(self.fs)
                except Exception as e:
                    _log(f"getfile {e!r}")
        return o(self, path, follow_symlinks)
    getfile._r21 = True
    getfile.__dict__.update({k: v for k, v in o.__dict__.items() if k != "_r21"})
    F.HoneyPotFilesystem.getfile = getfile


def _install_status():
    """systemctl status / show: the exporter's CPU time = ps TIME (it grows with the scrapes)."""
    sx = _sx()
    C = sx.Command_systemctl
    o = C.unit_status
    if not getattr(o, "_r21", False):
        def unit_status(self, u):
            if u.get("name") == UNIT:
                try:
                    u["cpu"] = _cpu_h(cpu_seconds(self.protocol))
                except Exception:
                    pass
            return o(self, u)
        unit_status._r21 = True
        unit_status.__dict__.update({k: v for k, v in o.__dict__.items() if k != "_r21"})
        C.unit_status = unit_status
    o_show = C.v_show
    if not getattr(o_show, "_r21", False):
        def v_show(self, *a, **k):
            for u in sx.UNITS:
                if u["name"] == UNIT:
                    try:
                        u["cpu"] = _cpu_h(cpu_seconds(self.protocol))
                    except Exception:
                        pass
            return o_show(self, *a, **k)
        v_show._r21 = True
        v_show.__dict__.update({k: v for k, v in o_show.__dict__.items() if k != "_r21"})
        C.v_show = v_show
    from cowrie.commands import r15_sysstate as R15
    o_ns = R15._cpu_ns
    if not getattr(o_ns, "_r21", False):
        def _cpu_ns(s):
            m = re.match(r"^(\d+)h (.*)$", str(s or ""))
            if m:
                return int(m.group(1)) * 3600 * 10 ** 9 + o_ns(m.group(2))
            return o_ns(s)
        _cpu_ns._r21 = True
        R15._cpu_ns = _cpu_ns


def _cpu_h(s):
    """systemd format_timespan (msec accuracy): 1h 6min 50.123s"""
    if s >= 3600:
        h, r = divmod(s, 3600)
        m, sec = divmod(r, 60)
        return f"{int(h)}h {int(m)}min {sec:.3f}s" if int(m) else f"{int(h)}h {sec:.3f}s"
    return _sx()._cpu_str(s)


# =============================================================================== the daemon: units, journal, pids
def _install_tables():
    sx = _sx()
    if not any(u["name"] == UNIT for u in sx.UNITS):
        sx._u(UNIT, "Prometheus exporter for machine metrics", enabled="enabled", preset="enabled", pid=PID,
              cmd=EXE, at=ACTIVE, r15_start=START, docs=["https://github.com/prometheus/node_exporter"],
              path="/lib/systemd/system/" + UNIT, comm=COMM, mem="17.9M", cpu="1h 5min 12.440s",
              exec_start=f"{EXE} $ARGS", user="prometheus")
        sx._u("msmtpd.service", "msmtp daemon", active="inactive", sub="dead", enabled="disabled", preset="enabled",
              docs=["man:msmtpd(1)"], path="/lib/systemd/system/msmtpd.service")
    if not any(x.startswith("msmtpd.service|") for x in sx.EXTRA_UNIT_FILES):
        sx.EXTRA_UNIT_FILES.append("msmtpd.service|disabled|enabled")
        sx.EXTRA_UNIT_FILES.append(UNIT + "|enabled|enabled")
    sx.SERVICES[PORT] = "jetdirect"
    try:
        from cowrie.commands import r12_network as N
        if PORT not in N.OPEN_TCP:
            N.OPEN_TCP = tuple(N.OPEN_TCP) + (PORT,)
    except Exception as e:
        _log(f"open_tcp {e!r}")
    try:
        from cowrie.shell import hh_r11 as R11
        R11.LISTEN_TCP.add(PORT)  # nc, bash /dev/tcp
        from cowrie.commands import r12_packages as RP
        RP.NC_SERV[PORT] = "jetdirect"
    except Exception as e:
        _log(f"listen_tcp {e!r}")
    from cowrie.commands import r15_sysstate as R15
    if not any(d[0] == PID for d in R15.DAEMONS):
        R15.DAEMONS.append((PID, IDENT, START, ACTIVE, UNIT))
        R15.DAEMONS.sort(key=lambda d: d[0])
        R15._PID_GROUPS[:] = [tuple(sorted(set(g) | {PID})) if 388 in g else g for g in R15._PID_GROUPS]
        R15._ANCHORS[:] = sorted(set(R15._ANCHORS) | {(PID, START)} | {(t, START + 0.031 * (t - PID)) for t in ()})
        R15.TASKS[UNIT] = 5
    try:
        from cowrie.commands import r14_proc as R14
        R14._UNITS["prometheus-node-exporter"] = UNIT
        R14._WCHAN[COMM] = "futex_wait_queue"
    except Exception as e:
        _log(f"r14 tables {e!r}")
    try:
        from cowrie.commands import binstubs as BS
        C = BS.Command_systemd_analyze
        if not any(u == UNIT for _t, u in C.BLAME):
            C.BLAME.append(("1ms", UNIT))
    except Exception:
        pass
    for u in sx.UNITS:
        if u["name"] == UNIT:
            u["at"], u["r15_start"] = ACTIVE, START
    try:
        sx._H_CACHE.clear()
    except Exception:
        pass


def _ne_lines(t0):
    """(dt, msg) of the exporter's start-up output (1.5.0 as user prometheus on Debian 12)."""
    out = [(0.0, f'caller=node_exporter.go:180 level=info msg="Starting node_exporter" version="{NE_VERSION}"'),
           (0.0001, f'caller=node_exporter.go:181 level=info msg="Build context" build_context="{NE_BUILD}"'),
           (0.0004, 'caller=systemd_linux.go:133 level=info collector=systemd msg="Parsed flag '
                    '--collector.systemd.unit-include" flag=.+'),
           (0.0004, 'caller=systemd_linux.go:135 level=info collector=systemd msg="Parsed flag '
                    '--collector.systemd.unit-exclude" flag=.+\\.(automount|device|mount|scope|slice|target)'),
           (0.0005, 'caller=filesystem_common.go:111 level=info collector=filesystem msg="Parsed flag '
                    '--collector.filesystem.mount-points-exclude" flag=^/(dev|proc|run|sys|mnt|media|var/lib/docker/.+|'
                    'var/lib/containers/storage/.+)($|/)'),
           (0.0005, 'caller=filesystem_common.go:113 level=info collector=filesystem msg="Parsed flag '
                    '--collector.filesystem.fs-types-exclude" flag=^(autofs|binfmt_misc|bpf|cgroup2?|configfs|debugfs|'
                    'devpts|devtmpfs|fusectl|hugetlbfs|iso9660|mqueue|nsfs|overlay|proc|procfs|pstore|rpc_pipefs|'
                    'securityfs|selinuxfs|squashfs|sysfs|tracefs)$'),
           (0.0006, 'caller=diskstats_common.go:111 level=info collector=diskstats msg="Parsed flag '
                    '--collector.diskstats.device-exclude" flag=^(ram|loop|fd|(h|s|v|xv)d[a-z]|nvme\\d+n\\d+p)\\d+$'),
           (0.0011, 'caller=netdev_common.go:61 level=info collector=netdev msg="Parsed flag '
                    '--collector.netdev.device-exclude" flag=^lo$'),
           (0.0013, 'caller=node_exporter.go:110 level=info msg="Enabled collectors"')]
    out += [(0.0013, f"caller=node_exporter.go:117 level=info collector={c}") for c in COLLECTORS]
    out += [(0.0031, 'caller=tls_config.go:232 level=info msg="Listening on" address=[::]:9100'),
            (0.0032, 'caller=tls_config.go:235 level=info msg="TLS is disabled." http2=false address=[::]:9100')]
    return [(t0 + dt, f"ts={_iso_ms(t0 + dt)} {m}") for dt, m in out]


def _install_journal():
    sx = _sx()
    Hc = sx.History
    if not getattr(Hc._boot_lines, "_r21", False):
        o = Hc._boot_lines

        def _boot_lines(self, bi, b):
            o(self, bi, b)
            try:
                for t, msg in _ne_lines(b + START + 0.0071):
                    self.add(t, IDENT, PID, msg, UNIT)
            except Exception as e:
                _log(f"boot lines {e!r}")
        _boot_lines._r21 = True
        Hc._boot_lines = _boot_lines
    _wrap_fix_raw()


def _wrap_fix_raw():
    from cowrie.commands import r15_sysstate as R15
    o = R15._fix_raw
    if getattr(o, "_r21", False):
        return

    def _fix_raw(H):
        o(H)
        try:
            raw = H.raw
            for i, e in enumerate(raw):
                if e[1] == IDENT and isinstance(e[3], str) and e[3].startswith("ts="):
                    msg = f"ts={_iso_ms(e[0])} " + e[3].split(" ", 1)[1]
                    if msg != e[3]:
                        raw[i] = (e[0], e[1], e[2], msg) + tuple(e[4:])
        except Exception as ex:
            _log(f"fix_raw {ex!r}")
    _fix_raw._r21 = True
    _fix_raw.__dict__.update({k: v for k, v in o.__dict__.items() if k != "_r21"})
    R15._fix_raw = _fix_raw


# --------------------------------------------------------------- ps / proc
def cpu_seconds(proto, now=None):
    now = time.time() if now is None else now
    up = max(1.0, now - _boot(proto)[1] - START)
    return 1.87 + up * CPU_RATE * (1 + 0.04 * math.sin(up / 7200.0))


def _time_str(s):
    s = int(s)
    return f"{s // 60}:{s % 60:02d}"


def _row(proto, rows, now):
    ref = next((r for r in rows if int(r.get("PID", 0)) == 382), None)
    cpu = cpu_seconds(proto, now)
    up = max(1.0, now - _boot(proto)[1])
    return {"USER": "prometheus", "PID": PID, "STAT": "Ssl", "VSZ": VSZ, "RSS": RSS, "TTY": "?",
            "TIME": _time_str(cpu), "COMMAND": EXE, "COMM": COMM, "CPU": round(100.0 * cpu / up, 1),
            "MEM": round(100.0 * RSS / 1023484, 1), "START": (ref or {}).get("START", "Oct21")}


def _install_proc():
    from cowrie.shell import procdyn as PD
    if getattr(PD.kworker_rows, "_r21", False):
        return
    o = PD.kworker_rows

    def kworker_rows(rows, now=None):
        out = o(rows, now)
        try:
            if out and not any(int(r.get("PID", 0)) == PID for r in out):
                p = _proto()
                t = time.time() if now is None else now
                out = sorted(list(out) + [_row(p, out, t)], key=lambda x: int(x["PID"]))
                for u in _sx().UNITS:
                    if u["name"] == UNIT:
                        u["cpu"] = _cpu_h(cpu_seconds(p, t))
        except Exception as e:
            _log(f"rows {e!r}")
        return out
    kworker_rows._r21 = True
    PD.kworker_rows = kworker_rows

    o_map = PD._nlwp_map

    def _nlwp_map(p, now=None):
        m = o_map(p, now)
        if m.get(PID, 1) != 5:
            m = dict(m)
            m[PID] = 5
        return m
    PD._nlwp_map = _nlwp_map

    o_tids = PD._extra_tids

    def _extra_tids(p, pid):
        if int(pid) == PID:
            return list(TIDS)
        return o_tids(p, pid)
    PD._extra_tids = _extra_tids

    from cowrie.commands import fmtcmds as FM
    o_bp = FM._build_procs
    if not getattr(o_bp, "_r21", False):
        def _build_procs(cmd, self_args):
            procs, me = o_bp(cmd, self_args)
            for d in procs:
                if d.get("pid") == PID and d.get("comm") == COMM:
                    d["nlwp"] = 5
            return procs, me
        _build_procs._r21 = True
        FM._build_procs = _build_procs

    o_nt = PD.nr_threads

    def nr_threads(p, now=None):
        return o_nt(p, now) + 3
    nr_threads.__dict__.update(o_nt.__dict__)
    PD.nr_threads = nr_threads


def _estab(proto, now):
    """(local ip, mon-01 port, since) of the scrape connection: a new one at each boot and when mon-01's
    prometheus restarts (now and then, at its own updates)."""
    host, b0 = _boot(proto)
    since = b0 + 41.6 + (_h(f"{host}:r21first:{int(b0)}") % 29000) / 1000.0
    day = int(since // DAY) + 1
    while day * DAY < now:
        if _h(f"{host}:r21promrst:{day}") % 9 == 0:
            t = day * DAY + 6 * 3600 + _h(f"{host}:r21promrst:t:{day}") % 3600
            if since < t <= now:
                since = t
        day += 1
    port = 32768 + _h(f"{host}:r21port:{int(since)}") % 28200
    return port, since


def _install_net():
    sx = _sx()
    SB = sx.SockBase
    if getattr(SB.socks, "_r21", False):
        return
    o = SB.socks

    def socks(self):
        rows = o(self)
        try:
            if getattr(self, "cmd_name", "") == "lsof" and not getattr(self, "is_root", True):
                return rows
            ip = self.ipaddr()
            p = getattr(self, "protocol", None)
            port, _since = _estab(p, time.time())
            n = len(sx.SOCKETS)
            rows.insert(n, dict(netid="tcp", state="LISTEN", rq=0, sq=4096, la="*", lp=PORT, pa="*", pp="*",
                                proc=[(COMM, PID, 3)], uid=UID_P, v6=True, comm=COMM, pid=PID, fd=3))
            rows.append(dict(netid="tcp", state="ESTAB", rq=0, sq=0, la=f"[::ffff:{ip}]", lp=PORT,
                             pa=f"[::ffff:{MON_IP}]", pp=port, proc=[(COMM, PID, 7)], uid=UID_P, v6=True, comm=COMM,
                             pid=PID, fd=7))
        except Exception as e:
            _log(f"socks {e!r}")
        return rows
    socks._r21 = True
    SB.socks = socks

    o_pn = sx.proc_net

    def _v6hex(ip):
        a = [int(x) for x in ip.split(".")]
        return "0000000000000000FFFF0000" + "%02X%02X%02X%02X" % (a[3], a[2], a[1], a[0])

    def proc_net(proto, name):
        data = o_pn(proto, name)
        if name != "tcp6":
            return data
        try:
            ip = str(getattr(proto, "kippoIP", None) or "10.0.3.158")
            out = []
            for ln in data.decode().split("\n"):
                f = ln.split()
                if len(f) > 4 and f[1].endswith(":%04X" % PORT) and f[3] == "01":
                    loc = _v6hex(ip) + ":%04X" % PORT
                    rem = _v6hex(MON_IP) + ":" + f[2].rsplit(":", 1)[1]
                    ln = ln.replace(f[1], loc, 1).replace(f[2], rem, 1)
                out.append(ln)
            return "\n".join(out).encode()
        except Exception as e:
            _log(f"proc_net {e!r}")
            return data
    sx.proc_net = proc_net

    C = sx.Command_lsof
    o_tab = C.table

    def table(self, rows, terse=False):
        try:
            if any(int(r[1]) == PID for r in rows):
                ip = self.ipaddr()
                port, _s = _estab(self.protocol, time.time())
                new = []
                for r in rows:
                    r = tuple(r)
                    if int(r[1]) == PID and len(r) == 9:
                        name = r[8]
                        if "ESTABLISHED" in name:
                            lp = name.split("->")[0].rsplit(":", 1)[1]
                            name = f"[::ffff:{ip}]:{lp}->[::ffff:{MON_IP}]:{port} (ESTABLISHED)"
                        r = (COMM[:9], r[1], self.u8("prometheus")) + r[3:8] + (name,)
                    new.append(r)
                rows = new
        except Exception as e:
            _log(f"lsof {e!r}")
        return o_tab(self, rows, terse)
    C.table = table

    # neighbour table: mon-01 talks to us every 30 s (OCI: every neighbour answers with the virtual router's MAC)
    ipc = sx.Command_ip
    base = ipc.__mro__[1] if len(ipc.__mro__) > 1 and "o_neighbour" in ipc.__mro__[1].__dict__ else ipc
    o_nb = base.o_neighbour

    def o_neighbour(self, a):
        if self.o.get("fam") == 6 or not self.is_show(a):
            return o_nb(self, a)
        buf = []
        ow = self.write
        self.write = buf.append
        try:
            o_nb(self, a)
        finally:
            self.write = ow
        txt = "".join(buf)
        gw = self.gateway()
        m = re.search(rf"^{re.escape(gw)} dev eth0 lladdr (\S+) ", txt, re.M)
        if m:
            txt = f"{MON_IP} dev eth0 lladdr {m.group(1)} REACHABLE \n" + txt
        self.write(txt)
    base.o_neighbour = o_neighbour
    if ipc is not base and "o_neighbour" in ipc.__dict__:
        o_js = ipc.__dict__["o_neighbour"]

        def o_neighbour_js(self, a):
            if not getattr(self, "_json", False):
                return o_js(self, a)
            oj = self._jout

            def _jout(obj, *aa, **kw):
                try:
                    if isinstance(obj, list) and obj and obj[0].get("dst") == self.gateway():
                        obj = [dict(obj[0], dst=MON_IP)] + list(obj)
                except Exception:
                    pass
                return oj(obj, *aa, **kw)
            self._jout = _jout
            try:
                return o_js(self, a)
            finally:
                try:
                    del self._jout
                except Exception:
                    self._jout = oj
        ipc.o_neighbour = o_neighbour_js
    try:
        from cowrie.commands import r12_proc as RP12
        o_arp = RP12.proc_net_arp
        if not getattr(o_arp, "_r21", False):
            def proc_net_arp():
                b = o_arp()
                lines = b.decode().split("\n")
                m = re.search(r"(\S\S(:\S\S){5})", lines[1]) if len(lines) > 1 else None
                mac = m.group(1) if m else "42:27:bc:ba:3b:05"
                ln = f"{MON_IP:<17}0x1         0x2         {mac}     *        eth0"
                return ("\n".join([lines[0], ln] + lines[1:])).encode()
            proc_net_arp._r21 = True
            RP12.proc_net_arp = proc_net_arp
    except Exception as e:
        _log(f"arp {e!r}")


def _install_r14():
    from cowrie.commands import r14_proc as R14
    if getattr(R14._daemon_fds, "_r21", False):
        return
    o = R14._daemon_fds
    RW, RO, WO = R14.RW, R14.RO, R14.WO

    def _daemon_fds(fsobj, p, pid, base, args):
        if int(pid) != PID:
            return o(fsobj, p, pid, base, args)
        try:
            data = _sx().proc_net(p, "tcp6").decode()
            lis = est = None
            for ln in data.splitlines()[1:]:
                f = ln.split()
                if len(f) > 9 and f[1].endswith(":%04X" % PORT):
                    if f[3] == "0A":
                        lis = f[9]
                    elif f[3] == "01":
                        est = f[9]
        except Exception:
            lis = est = None
        js = f"socket:[{10900 + R14._h(f'fd:{pid}:1') % 6000}]"
        pipe = 15000 + R14._h(f"r21pipe:{pid}") % 3000
        return [(0, "/dev/null", RO), (1, js, RW), (2, js, RW), (3, f"socket:[{lis or 14221}]", RW),
                (4, "anon_inode:[eventpoll]", RW), (5, f"pipe:[{pipe}]", RO), (6, f"pipe:[{pipe}]", WO),
                (7, f"socket:[{est or 201733}]", RW)]
    _daemon_fds._r21 = True
    R14._daemon_fds = _daemon_fds

    o_spr = R14._static_pr

    def _static_pr(pd, p, pid, cache):
        spr = o_spr(pd, p, pid, cache)
        if spr is not None and int(pid) == PID and not getattr(spr, "_r21", False):
            try:
                env = dict(spr.environ)
                env.update({"HOME": "/var/lib/prometheus", "LOGNAME": "prometheus", "USER": "prometheus",
                            "SHELL": "/usr/sbin/nologin", "ARGS": ""})
                order = ["LANG", "PATH", "HOME", "LOGNAME", "USER", "SHELL", "INVOCATION_ID", "JOURNAL_STREAM",
                         "SYSTEMD_EXEC_PID", "ARGS"]
                spr.environ = {k: env[k] for k in order if k in env}
                spr.ppid = 1
                spr._r21 = True
            except Exception as e:
                _log(f"spr {e!r}")
        return spr
    R14._static_pr = o_spr if getattr(o_spr, "_r21", False) else _static_pr


# =============================================================================== /metrics
_TPL: dict = {}


def _template():
    if not _TPL:
        fams = {}
        order = []
        cur = None
        for ln in _bundle().get("metrics", "").splitlines():
            if ln.startswith("# HELP "):
                name, _sp, hlp = ln[7:].partition(" ")
                cur = fams.setdefault(name, {"help": hlp, "type": "untyped", "s": []})
                order.append(name)
            elif ln.startswith("# TYPE "):
                name, _sp, typ = ln[7:].partition(" ")
                fams.setdefault(name, {"help": "", "type": typ, "s": []})["type"] = typ
            elif ln and not ln.startswith("#") and cur is not None:
                key, _sp, val = ln.rpartition(" ")
                cur["s"].append((key, val))
        _TPL.update(fams)
    return _TPL


class _M:
    def __init__(self):
        self.f = {}

    def fam(self, name, typ="gauge", hlp=None):
        t = _template().get(name)
        if name not in self.f:
            self.f[name] = {"help": hlp if hlp is not None else (t["help"] if t else name), "type": typ, "s": []}
        return self.f[name]

    def add(self, name, value, labels=None, typ="gauge", hlp=None):
        f = self.fam(name, typ, hlp)
        if labels:
            lab = "{" + ",".join(f'{k}="{v}"' for k, v in sorted(labels.items())) + "}"
        else:
            lab = ""
        f["s"].append((name + lab, value if isinstance(value, str) else gf(value)))

    def keep(self, name, fix=None):
        t = _template().get(name)
        if not t:
            return
        f = self.fam(name, t["type"], t["help"])
        for k, v in t["s"]:
            if fix is not None:
                v = fix(k, v)
                if v is None:
                    continue
            f["s"].append((k, v))

    def render(self):
        out = []
        for name in sorted(self.f):
            f = self.f[name]
            if not f["s"]:
                continue
            out.append(f"# HELP {name} {f['help']}\n# TYPE {name} {f['type']}\n")
            for k, v in sorted(f["s"], key=lambda x: x[0]):
                out.append(f"{k} {v}\n")
        return "".join(out)


def _read(fs, path):
    try:
        return fs.file_contents(path).decode("utf-8", "replace")
    except Exception:
        return ""


_DROP = ("node_cooling_device_", "node_nf_conntrack_", "node_cpu_", "node_disk_", "node_filesystem_", "node_memory_",
         "node_network_", "node_softnet_", "node_scrape_", "node_time_", "node_uname_", "node_textfile_",
         "node_exporter_build", "node_load", "node_boot_time", "node_procs_", "node_context_", "node_forks",
         "node_intr", "node_filefd", "node_entropy", "node_arp", "node_sockstat_", "process_", "promhttp_", "go_",
         "node_os_", "node_systemd_", "node_pressure_", "node_vmstat_")


def metrics(cmd) -> bytes:
    fs = cmd.fs
    proto = cmd.protocol
    sx = _sx()
    now = time.time()
    host, b0 = _boot(proto)
    up = max(1.0, now - b0)
    n_scr = max(1, int((now - (b0 + 41.6)) / SCRAPE))
    M = _M()
    T = _template()
    for name in T:
        if not name.startswith(_DROP):
            M.keep(name)
    # --- go runtime / process / promhttp
    r = random.Random(f"r21go:{int(now // 30)}")
    M.keep("go_gc_duration_seconds", lambda k, v: (gf(int(n_scr * 0.71)) if k.endswith("_count") else
                                                   gf(n_scr * 0.71 * 0.000112) if k.endswith("_sum") else v))
    M.add("go_goroutines", 8 + (1 if r.random() < 0.3 else 0))
    M.add("go_info", 1, {"version": "go1.19.8"})
    for k, v in T.get("go_memstats_alloc_bytes", {"s": []})["s"][:0]:
        pass
    alloc = 2.1e6 + r.uniform(0, 1.6e6)
    tot_alloc = n_scr * 1.93e6 + 2.4e6
    mallocs = int(n_scr * 21480 + 61000)
    mem = {"go_memstats_alloc_bytes": alloc, "go_memstats_alloc_bytes_total": tot_alloc,
           "go_memstats_buck_hash_sys_bytes": 1463154, "go_memstats_frees_total": mallocs - int(14000 + r.uniform(0, 9000)),
           "go_memstats_gc_sys_bytes": 8605080, "go_memstats_heap_alloc_bytes": alloc,
           "go_memstats_heap_idle_bytes": 3.85e6 + r.uniform(0, 1.2e6), "go_memstats_heap_inuse_bytes": alloc + 1.1e6,
           "go_memstats_heap_objects": int(alloc / 104), "go_memstats_heap_released_bytes": 2.67e6,
           "go_memstats_heap_sys_bytes": 1.1993088e+07, "go_memstats_last_gc_time_seconds": now - r.uniform(1, 40),
           "go_memstats_lookups_total": 0, "go_memstats_mallocs_total": mallocs, "go_memstats_mcache_inuse_bytes": 2400,
           "go_memstats_mcache_sys_bytes": 15600, "go_memstats_mspan_inuse_bytes": 138720,
           "go_memstats_mspan_sys_bytes": 179520, "go_memstats_next_gc_bytes": 4.94e6,
           "go_memstats_other_sys_bytes": 1.093062e6, "go_memstats_stack_inuse_bytes": 655360,
           "go_memstats_stack_sys_bytes": 655360, "go_memstats_sys_bytes": 2.4073744e+07}
    for k, v in mem.items():
        t = T.get(k)
        M.add(k, int(v) if k.endswith(("_total", "_objects")) or float(v).is_integer() else v,
              typ=t["type"] if t else "gauge")
    M.add("go_threads", 5)
    cpu = cpu_seconds(proto, now)
    M.add("process_cpu_seconds_total", round(cpu, 2), typ="counter")
    M.add("process_max_fds", 524288)
    M.add("process_open_fds", 9)
    M.add("process_resident_memory_bytes", RSS * 1024 + int(r.uniform(-2, 2)) * 4096)
    M.add("process_start_time_seconds", round(b0 + START, 2))
    M.add("process_virtual_memory_bytes", VSZ * 1024)
    M.add("process_virtual_memory_max_bytes", 1.8446744073709552e+19)
    M.add("promhttp_metric_handler_errors_total", 0, {"cause": "encoding"}, "counter")
    M.add("promhttp_metric_handler_errors_total", 0, {"cause": "gathering"}, "counter")
    M.add("promhttp_metric_handler_requests_in_flight", 1)
    for code, n in (("200", n_scr + (1 if cmd else 0) - 1), ("500", 0), ("503", 0)):
        M.add("promhttp_metric_handler_requests_total", n, {"code": code}, "counter")
    M.add("node_exporter_build_info", 1, {"branch": "debian/sid", "goarch": "amd64", "goos": "linux",
                                          "goversion": "go1.19.8", "revision": "1.5.0-1+b6", "version": "1.5.0"})
    # --- /proc/stat, loadavg, meminfo
    st = _read(fs, "/proc/stat")
    ncpu = 0
    for ln in st.splitlines():
        f = ln.split()
        if not f:
            continue
        if re.fullmatch(r"cpu\d+", f[0]):
            c = f[0][3:]
            ncpu += 1
            vals = [int(x) for x in f[1:]] + [0] * 10
            for mode, v in zip(("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal"), vals):
                M.add("node_cpu_seconds_total", v / 100.0, {"cpu": c, "mode": mode}, "counter")
            M.add("node_cpu_guest_seconds_total", vals[8] / 100.0, {"cpu": c, "mode": "user"}, "counter")
            M.add("node_cpu_guest_seconds_total", vals[9] / 100.0, {"cpu": c, "mode": "nice"}, "counter")
        elif f[0] == "intr":
            M.add("node_intr_total", int(f[1]), typ="counter")
        elif f[0] == "ctxt":
            M.add("node_context_switches_total", int(f[1]), typ="counter")
        elif f[0] == "btime":
            M.add("node_boot_time_seconds", int(f[1]))
        elif f[0] == "processes":
            M.add("node_forks_total", int(f[1]), typ="counter")
        elif f[0] == "procs_running":
            M.add("node_procs_running", int(f[1]))
        elif f[0] == "procs_blocked":
            M.add("node_procs_blocked", int(f[1]))
    la = _read(fs, "/proc/loadavg").split()
    if len(la) >= 3:
        for k, v in zip(("node_load1", "node_load5", "node_load15"), la[:3]):
            M.add(k, float(v))
    for ln in _read(fs, "/proc/meminfo").splitlines():
        m = re.match(r"^([A-Za-z0-9_()]+):\s+(\d+)(\s+kB)?", ln)
        if not m:
            continue
        key = re.sub(r"\((\w+)\)", r"_\1", m.group(1))
        v = int(m.group(2))
        if m.group(3):
            M.add(f"node_memory_{key}_bytes", v * 1024, hlp=f"Memory information field {key}_bytes.")
        else:
            M.add(f"node_memory_{key}", v, hlp=f"Memory information field {key}.")
    # --- file descriptors, entropy, arp, uname, os, time
    fnr = _read(fs, "/proc/sys/fs/file-nr").split()
    if len(fnr) == 3:
        M.add("node_filefd_allocated", int(fnr[0]))
        M.add("node_filefd_maximum", int(fnr[2]))
    ea = _read(fs, "/proc/sys/kernel/random/entropy_avail").strip() or "256"
    M.add("node_entropy_available_bits", int(ea))
    M.add("node_entropy_pool_size_bits", int(_read(fs, "/proc/sys/kernel/random/poolsize").strip() or 256))
    M.add("node_arp_entries", 2, {"device": "eth0"})
    try:
        un = sx.Base.__dict__.get("UNAME")
    except Exception:
        un = None
    kver = _read(fs, "/proc/sys/kernel/version").strip() or "#1 SMP PREEMPT_DYNAMIC Debian 6.1.172-1 (2026-10-08)"
    krel = _read(fs, "/proc/sys/kernel/osrelease").strip() or "6.1.0-46-amd64"
    M.add("node_uname_info", 1, {"domainname": "(none)", "machine": "x86_64", "nodename": host, "release": krel,
                                 "sysname": "Linux", "version": kver})
    _ = un
    M.add("node_os_info", 1, {"build_id": "", "id": "debian", "id_like": "", "image_id": "", "image_version": "",
                              "name": "Debian GNU/Linux", "pretty_name": "Debian GNU/Linux 12 (bookworm)", "variant": "",
                              "variant_id": "", "version": "12 (bookworm)", "version_codename": "bookworm",
                              "version_id": "12"})
    M.add("node_os_version", 12, {"id": "debian", "id_like": "", "name": "Debian GNU/Linux"})
    for cs in ("kvm-clock", "tsc", "acpi_pm"):
        M.add("node_time_clocksource_available_info", 1, {"clocksource": cs, "device": "0"})
    M.add("node_time_clocksource_current_info", 1, {"clocksource": "kvm-clock", "device": "0"})
    M.add("node_time_seconds", round(now, 6))
    M.add("node_time_zone_offset_seconds", 0, {"time_zone": "UTC"})
    # --- disks, filesystems
    disk_names = (("reads_completed_total", 0, 1), ("reads_merged_total", 1, 1), ("read_bytes_total", 2, 512),
                  ("read_time_seconds_total", 3, 0.001), ("writes_completed_total", 4, 1),
                  ("writes_merged_total", 5, 1), ("written_bytes_total", 6, 512),
                  ("write_time_seconds_total", 7, 0.001), ("io_now", 8, 1), ("io_time_seconds_total", 9, 0.001),
                  ("io_time_weighted_seconds_total", 10, 0.001), ("discards_completed_total", 11, 1),
                  ("discards_merged_total", 12, 1), ("discarded_sectors_total", 13, 1),
                  ("discard_time_seconds_total", 14, 0.001), ("flush_requests_total", 15, 1),
                  ("flush_requests_time_seconds_total", 16, 0.001))
    for dev, minor, lun in (("sda", 0, 0), ("sdb", 16, 1)):
        try:
            v = list(sx.disk_counters(proto, dev, now))
        except Exception:
            continue
        for name, i, mul in disk_names:
            if i < len(v):
                M.add("node_disk_" + name, round(float(v[i]) * mul, 3) if mul != 1 and mul != 512 else int(v[i]) * int(mul),
                      {"device": dev}, "gauge" if name == "io_now" else "counter")
        M.add("node_disk_info", 1, {"device": dev, "major": "8", "minor": str(minor), "model": "QEMU_HARDDISK",
                                    "path": f"pci-0000:00:04.0-scsi-0:0:0:{lun}", "revision": "2.5+", "serial": "",
                                    "wwn": ""})
    try:
        from cowrie.commands import dfmount as DF
        excl_mp = re.compile(r"^/(dev|proc|run|sys|mnt|media|var/lib/docker/.+|var/lib/containers/storage/.+)($|/)")
        excl_fs = re.compile(r"^(autofs|binfmt_misc|bpf|cgroup2?|configfs|debugfs|devpts|devtmpfs|fusectl|hugetlbfs|"
                             r"iso9660|mqueue|nsfs|overlay|proc|procfs|pstore|rpc_pipefs|securityfs|selinuxfs|squashfs|"
                             r"sysfs|tracefs)$")
        for src, tgt, typ, size, used, avail, _opt in DF._table({}):
            if excl_mp.match(tgt) or excl_fs.match(typ):
                continue
            lab = {"device": src, "fstype": typ, "mountpoint": tgt}
            M.add("node_filesystem_avail_bytes", int(avail) * 1024, lab)
            M.add("node_filesystem_device_error", 0, lab)
            try:
                tot, iused = DF.inodes(tgt, typ, size)
            except Exception:
                tot, iused = 0, 0
            M.add("node_filesystem_files", int(tot), lab)
            M.add("node_filesystem_files_free", int(tot) - int(iused), lab)
            M.add("node_filesystem_free_bytes", (int(size) - int(used)) * 1024, lab)
            M.add("node_filesystem_readonly", 0, lab)
            M.add("node_filesystem_size_bytes", int(size) * 1024, lab)
    except Exception as e:
        _log(f"fs metrics {e!r}")
    # --- network
    try:
        rx, tx, rxp, txp, _lo, _lop = sx.net_counters(proto, now)
    except Exception:
        rx = tx = rxp = txp = 0
    e0 = {"device": "eth0"}
    for k, v in (("receive_bytes_total", rx), ("receive_packets_total", rxp), ("transmit_bytes_total", tx),
                 ("transmit_packets_total", txp)):
        M.add("node_network_" + k, int(v), e0, "counter")
    for k in ("receive_compressed_total", "receive_drop_total", "receive_errs_total", "receive_fifo_total",
              "receive_frame_total", "receive_multicast_total", "receive_nohandler_total", "transmit_carrier_total",
              "transmit_colls_total", "transmit_compressed_total", "transmit_drop_total", "transmit_errs_total",
              "transmit_fifo_total"):
        M.add("node_network_" + k, 0, e0, "counter")
    mac = "02:00:17:74:34:c8"
    try:
        lk = _read(fs, "/sys/class/net/eth0/address").strip()
        if re.fullmatch(r"[0-9a-f:]{17}", lk):
            mac = lk
    except Exception:
        pass
    mtu = (_read(fs, "/sys/class/net/eth0/mtu").strip() or "9000")
    nc = {"address_assign_type": (0, 0), "carrier": (1, 1), "carrier_changes_total": (1, 0),
          "carrier_down_changes_total": (0, 0), "carrier_up_changes_total": (1, 0), "device_id": (0, 0),
          "dormant": (0, 0), "flags": (4099, 9), "iface_id": (2, 1), "iface_link": (2, 1), "iface_link_mode": (0, 0),
          "mtu_bytes": (int(mtu) if mtu.isdigit() else 9000, 65536), "net_dev_group": (0, 0),
          "protocol_type": (1, 772), "transmit_queue_length": (1000, 1000), "up": (1, 0)}
    for k, (ev, lv) in nc.items():
        typ = "counter" if k.endswith("_total") else "gauge"
        M.add("node_network_" + k, ev, e0, typ)
        M.add("node_network_" + k, lv, {"device": "lo"}, typ)
    M.add("node_network_name_assign_type", 1, e0)
    M.add("node_network_info", 1, {"address": mac, "broadcast": "ff:ff:ff:ff:ff:ff", "device": "eth0",
                                   "duplex": "unknown", "ifalias": "", "operstate": "up"})
    M.add("node_network_info", 1, {"address": "00:00:00:00:00:00", "broadcast": "00:00:00:00:00:00", "device": "lo",
                                   "duplex": "", "ifalias": "", "operstate": "unknown"})
    ncpu = ncpu or 1
    for c in range(ncpu):
        share = rxp * (0.62 if c == 0 else 0.38 / max(1, ncpu - 1)) if ncpu > 1 else rxp
        M.add("node_softnet_processed_total", int(share * 1.03), {"cpu": str(c)}, "counter")
        M.add("node_softnet_dropped_total", 0, {"cpu": str(c)}, "counter")
        M.add("node_softnet_times_squeezed_total", int(share / 2.1e6), {"cpu": str(c)}, "counter")
    # sockstat (= ss: listeners + the connections open now)
    try:
        sb = sx.SockBase.__new__(sx.SockBase)
        sb.protocol = proto
        sb.user = {"uid": 0, "username": "root"}
        socks = sx.SockBase.socks(sb)
    except Exception:
        socks = []
    t4 = len([s for s in socks if s["netid"] == "tcp" and not s["v6"]])
    t6 = len([s for s in socks if s["netid"] == "tcp" and s["v6"]])
    u4 = len([s for s in socks if s["netid"] == "udp"])
    ss = {"FRAG6_inuse": 0, "FRAG6_memory": 0, "FRAG_inuse": 0, "FRAG_memory": 0, "RAW6_inuse": 1, "RAW_inuse": 0,
          "TCP6_inuse": t6, "TCP_alloc": t4 + t6 + 2, "TCP_inuse": t4, "TCP_mem": 2 + t4 + t6,
          "TCP_mem_bytes": (2 + t4 + t6) * 4096, "TCP_orphan": 0, "TCP_tw": 0, "UDP6_inuse": 0, "UDPLITE6_inuse": 0,
          "UDPLITE_inuse": 0, "UDP_inuse": u4, "UDP_mem": 2, "UDP_mem_bytes": 8192,
          "sockets_used": 120 + len(socks)}
    for k, v in ss.items():
        M.add("node_sockstat_" + k, v)
    # vmstat
    vm = {}
    for ln in _read(fs, "/proc/vmstat").splitlines():
        f = ln.split()
        if len(f) == 2:
            vm[f[0]] = f[1]
    for k in ("oom_kill", "pgfault", "pgmajfault", "pgpgin", "pgpgout", "pswpin", "pswpout"):
        if k in vm:
            M.add("node_vmstat_" + k, int(vm[k]), hlp=f"/proc/vmstat information field {k}.", typ="untyped")
        else:
            base = {"oom_kill": 0, "pswpin": 0, "pswpout": 0, "pgfault": up * 210.0, "pgmajfault": up * 0.004,
                    "pgpgin": up * 290.0, "pgpgout": up * 55.0}[k]
            M.add("node_vmstat_" + k, int(base), hlp=f"/proc/vmstat information field {k}.", typ="untyped")
    if fs.exists("/proc/pressure/cpu"):
        M.keep("node_pressure_cpu_waiting_seconds_total",
               lambda k, v: gf(round(up * 0.00019, 6)))
    # --- textfile collector
    files = []
    for name, fn in (("borg_check.prom", _check_prom), ("offsite.prom", _offsite_prom)):
        data, mt = fn(proto, now)
        if not data:
            continue
        files.append(name)
        M.add("node_textfile_mtime_seconds", int(mt), {"file": name})
        helps = {}
        for ln in data.decode().splitlines():
            if ln.startswith("# HELP "):
                nm, _s, hp = ln[7:].partition(" ")
                helps[nm] = hp
            elif ln.startswith("# TYPE "):
                continue
            elif ln.strip():
                key, _s, val = ln.rpartition(" ")
                nm = key.split("{")[0]
                f = M.fam(nm, "gauge" if nm in helps else "untyped",
                          helps.get(nm, f"Metric read from {TEXTFILE_DIR}/{name}"))
                f["s"].append((key, gf(float(val))))
    M.add("node_textfile_scrape_error", 0)
    # --- systemd
    try:
        _systemd_metrics(M, proto, host, b0, now)
    except Exception as e:
        _log(f"systemd metrics {e!r}")
    # --- scrape stats (the collector set of a VM without that hardware)
    rr = random.Random(f"r21scr:{int(now)}")
    for k, v in T.get("node_scrape_collector_success", {"s": []})["s"]:
        c = re.search(r'collector="([^"]+)"', k).group(1)
        ok = {"conntrack": "0", "systemd": "1", "pressure": "1" if fs.exists("/proc/pressure/cpu") else "0",
              "thermal_zone": "1", "hwmon": "1", "dmi": "1"}.get(c, v)
        M.add("node_scrape_collector_success", ok, {"collector": c})
        d = rr.uniform(2e-5, 4e-4) * (12 if c in ("systemd", "filesystem", "diskstats", "netclass") else 1)
        M.add("node_scrape_collector_duration_seconds", round(d, 9), {"collector": c})
    M.fam("node_scrape_collector_success", "gauge")
    return M.render().encode()


def _systemd_metrics(M, proto, host, b0, now):
    sx = _sx()
    from cowrie.commands import r15_sysstate as R15
    states = ("activating", "active", "deactivating", "failed", "inactive")
    counts = dict.fromkeys(states, 0)
    for u in sx.UNITS:
        kind = u.get("kind")
        if kind not in ("service", "socket", "timer", "path", "swap") or u.get("dynamic"):
            continue
        if u.get("enabled") == "transient":
            continue
        act = u.get("active", "active")
        if act not in states:
            act = "inactive"
        counts[act] += 1
        typ = ""
        if kind == "service":
            typ = "notify" if u["name"] in R15.NOTIFY else ("oneshot" if u.get("oneshot") else "simple")
        for s in states:
            M.add("node_systemd_unit_state", 1 if s == act else 0, {"name": u["name"], "state": s, "type": typ},
                  hlp="Systemd unit")
        if kind == "socket":
            acc = 0
            if u["name"] == "dbus.socket":
                acc = 1
            M.add("node_systemd_socket_accepted_connections_total", acc, {"name": u["name"]}, "counter",
                  "Total number of accepted socket connections")
            M.add("node_systemd_socket_current_connections", 1 if acc else 0, {"name": u["name"]}, hlp="Current number of socket connections")
            M.add("node_systemd_socket_refused_connections_total", 0, {"name": u["name"]}, "counter",
                  "Total number of refused socket connections")
        if kind == "timer":
            last = 0.0
            try:
                fires = list(sx.timer_fires(host, u, max(b0, now - 40 * DAY), now, b0))
                if fires:
                    last = max(f for f in fires if f <= now)
            except Exception:
                pass
            M.add("node_systemd_timer_last_trigger_seconds", round(last, 6), {"name": u["name"]},
                  hlp="Seconds since epoch of last trigger.")
    for s in states:
        M.add("node_systemd_units", counts[s], {"state": s}, hlp="Summary of systemd unit states")
    M.add("node_systemd_system_running", 1, hlp="Whether the system is operational (see 'systemctl is-system-running')")
    M.add("node_systemd_version", 252, {"version": sx.SYSTEMD_VERSION.split("-")[0]}, hlp="Detected systemd version")


LANDING = (b"<html>\n\t\t\t<head><title>Node Exporter</title></head>\n\t\t\t<body>\n\t\t\t<h1>Node Exporter</h1>\n"
           b"\t\t\t<p><a href=\"/metrics\">Metrics</a></p>\n\t\t\t</body>\n\t\t\t</html>")


def _http_date():
    return time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime())


def _response(cmd, path, head):
    if path.split("?")[0] == "/metrics":
        body = metrics(cmd) if not head else b""
        hdrs = [("Content-Type", "text/plain; version=0.0.4; charset=utf-8"), ("Date", _http_date())]
        if not head:
            hdrs.append(("Transfer-Encoding", "chunked"))
        return hdrs, body, None
    hdrs = [("Date", _http_date()), ("Content-Length", str(len(LANDING))), ("Content-Type", "text/html; charset=utf-8")]
    return hdrs, (b"" if head else LANDING), len(LANDING)


def _install_http():
    from cowrie.commands import r12_network as N
    from cowrie.commands import r8cmds as R8
    if getattr(R8.Command_curl._imds, "_r21", False):
        return
    o_curl = R8.Command_curl._imds

    def _curl_imds(self, url, info):
        if not isinstance(info, N._Local) or info[1] != PORT:
            return o_curl(self, url, info)
        scheme, port, path, query = info
        host, ip = info.host, info.ip
        self.url = url.encode("utf-8", "replace")
        self.currentlength = 0
        self.host, self.port = host, port
        fl = self.hh_flags
        say = (lambda s: HoneyPotCommand.errorWrite(self, s)) if "v" in fl else (lambda s: None)
        shown = f"[{host}]" if ":" in host else host
        a = "127.0.0.1" if host.lower() in ("localhost", "localhost.localdomain") else ip
        say(f"*   Trying {('[' + a + ']') if ':' in a else a}:{port}...\n* Connected to {host} ({a}) port {port} (#0)\n")
        if scheme == "https":
            say("* ALPN: offers h2,http/1.1\n} [5 bytes data]\n* TLSv1.3 (OUT), TLS handshake, Client hello (1):\n"
                "} [512 bytes data]\n* error:0A00010B:SSL routines::wrong version number\n* Closing connection 0\n")
            self.errorWrite("curl: (35) error:0A00010B:SSL routines::wrong version number\n")
            self.exit(35)
            return None
        head = "I" in fl
        ua = next((h.split(":", 1)[1].strip() for h in self.hh_hdrs if h.lower().startswith("user-agent:")), "curl/7.88.1")
        hdrs, body, clen = _response(self, path + query, head)
        say(f"> {'HEAD' if head else 'GET'} {path}{query} HTTP/1.1\n> Host: {shown}:{port}\n> User-Agent: {ua}\n"
            "> Accept: */*\n" + "".join(f"> {h}\n" for h in self.hh_hdrs if not h.lower().startswith(("user-agent:", "host:")))
            + "> \n< HTTP/1.1 200 OK\n" + "".join(f"< {k}: {v}\n" for k, v in hdrs) + "< \n")
        self.hh_code = 200
        data = b""
        if "i" in fl or head:
            data += ("HTTP/1.1 200 OK\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs) + "\r\n").encode()
        data += body
        self.currentlength = len(body)
        dest = self.hh_o
        if dest is None and "O" in fl:
            dest = path.split("/")[-1]
            if not dest:
                self.errorWrite("curl: Remote file name has no length!\ncurl: (23) Failure writing output to destination\n")
                self.exit(23)
                return None
        quiet = getattr(self, "hh_silent", False)
        if not quiet and "N" not in fl and (dest not in (None, "-") or not R8._stdout_tty(self)):
            n = len(body)
            ns = f"{n // 1024}k" if n >= 100000 else str(n)
            sp = random.randint(n * 40, n * 90) if n else 0
            sps = f"{sp // 1024}k" if sp >= 100000 else str(sp)
            tot = ns if clen is not None else ns
            pct = "100"
            self.errorWrite("  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n"
                            "                                 Dload  Upload   Total   Spent    Left  Speed\n"
                            f"{pct} {tot:>5}  {'100' if clen is not None else '  0'} {ns:>5}    0     0  {sps:>5}      0 "
                            f"--:--:-- --:--:-- --:--:-- {sps:>5}\n")
        if dest not in (None, "-"):
            err = R8._imds_save(self, dest, data)
            if err:
                self.errorWrite(f"Warning: Failed to open the file {dest}: {err}\ncurl: (23) Failure writing output to destination\n")
                self.exit(23)
                return None
        else:
            self.writeBytes(data)
        say(f"* Connection #0 to host {host} left intact\n")
        self.exit(0)
        return None
    _curl_imds._r21 = True
    R8.Command_curl._imds = _curl_imds

    o_wget = R8.Command_wget._imds

    def _wget_imds(self, keep, urls):
        url = urls[0]
        info = R8._imds_url(url)
        if not isinstance(info, N._Local) or info[1] != PORT:
            return o_wget(self, keep, urls)
        scheme, port, path, query = info
        host, ip = info.host, info.ip
        o = dict(quiet="-q" in keep, out=None, pfx=None)
        i = 0
        while i < len(keep):
            if keep[i] in ("-O", "-P") and i + 1 < len(keep):
                o["out" if keep[i] == "-O" else "pfx"] = keep[i + 1]
                i += 2
                continue
            i += 1
        full = url if "://" in url else "http://" + url
        if full.split("://", 1)[1].find("/") < 0:
            full += "/"
        self.hh_quiet = o["quiet"]
        say = (lambda s: None) if o["quiet"] else (lambda s: HoneyPotCommand.errorWrite(self, s))
        stamp = lambda: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())  # noqa: E731
        say(f"--{stamp()}--  {full}\n")
        named = not re.fullmatch(r"[\d.]+|\[?[0-9a-fA-F:]+\]?", host)
        if named:
            say(f"Resolving {host} ({host})... {ip}" + (", ::1" if host.lower() == "localhost" else "") + "\n")
            where = f"{host} ({host})|{ip}|:{port}"
        else:
            where = f"{ip}:{port}" if ":" not in ip else f"[{ip}]:{port}"
        say(f"Connecting to {where}... connected.\n")
        if scheme == "https":
            say("Unable to establish SSL connection.\n")
            HoneyPotCommand.exit(self, 4)
            return None
        hdrs, body, clen = _response(self, path + query, False)
        ctype = dict(hdrs)["Content-Type"].split(";")[0]
        say("HTTP request sent, awaiting response... 200 OK\n"
            + (f"Length: {clen} [{ctype}]\n" if clen is not None else f"Length: unspecified [{ctype}]\n"))
        dest = o["out"]
        if dest is None:
            name = path.split("/")[-1] or "index.html"
            dest = name if not o["pfx"] else os.path.join(o["pfx"], name)
            base, k = dest, 0
            while self.fs.exists(self.fs.resolve_path(dest, self.cwd)):
                k += 1
                dest = f"{base}.{k}"
        say(f"Saving to: ‘{'STDOUT' if dest == '-' else dest}’\n\n")
        if dest == "-":
            self.writeBytes(body)
        else:
            err = R8._imds_save(self, dest, body)
            if err:
                HoneyPotCommand.errorWrite(self, f"{dest}: {err}\n")
                HoneyPotCommand.exit(self, 3)
                return None
        n = len(body)
        bar = os.path.basename(dest) if dest != "-" else "-"
        bar = (bar[:15] + "...") if len(bar) > 18 else bar
        if clen is not None:
            say(f"{bar:<19} 100%[===================>] {n:>7}  --.-KB/s    in 0s      \n\n")
        else:
            ks = f"{n / 1024:.2f}K" if n >= 1024 else str(n)
            say(f"{bar:<19}     [ <=>                ] {ks:>7}  --.-KB/s    in {random.uniform(0.002, 0.009):.3f}s  \n\n")
        rate = f"{random.uniform(15, 60):.1f} MB/s"
        sz = f"[{n}/{n}]" if clen is not None else f"[{n}]"
        if dest == "-":
            say(f"{stamp()} ({rate}) - written to stdout {sz}\n\n")
        else:
            say(f"{stamp()} ({rate}) - ‘{dest}’ saved {sz}\n\n")
        HoneyPotCommand.exit(self, 0)
        return None
    R8.Command_wget._imds = _wget_imds


# =============================================================================== commands
class Command_node_exporter(HoneyPotCommand):
    def call(self):
        a = self.args
        if any(x in ("--version", "-v") for x in a):
            self.errorWrite("node_exporter, version 1.5.0 (branch: debian/sid, revision: 1.5.0-1+b6)\n"
                            "  build user:       team+pkg-go@tracker.debian.org\n  build date:       20230409-10:11:09\n"
                            "  go version:       go1.19.8\n  platform:         linux/amd64\n")
            return
        if any(x in ("--help", "-h", "--help-long") for x in a):
            self.errorWrite("usage: prometheus-node-exporter [<flags>]\n\nFlags:\n"
                            "  -h, --help                     Show context-sensitive help (also try --help-long and\n"
                            "                                 --help-man).\n"
                            "      --collector.textfile.directory=\"/var/lib/prometheus/node-exporter\"\n"
                            "                                 Directory to read text files with metrics from.\n"
                            "      --web.listen-address=\":9100\" ...\n"
                            "                                 Addresses on which to expose metrics and web interface.\n"
                            "      --web.telemetry-path=\"/metrics\"\n"
                            "                                 Path under which to expose metrics.\n"
                            "      --version                  Show application version.\n")
            return
        if a and a[0].startswith("-") and not a[0].startswith("--"):
            self.errorWrite(f"prometheus-node-exporter: error: unknown short flag '{a[0][:2]}', try --help\n")
            self.exit(1)
            return
        t = time.time()
        for _t, msg in _ne_lines(t):
            if "msg=\"Listening on\"" in msg or "TLS is disabled" in msg:
                continue
            self.errorWrite(msg + "\n")
        self.errorWrite(f"ts={_iso_ms(t + 0.0034)} caller=tls_config.go:232 level=info msg=\"Listening on\" "
                        "address=[::]:9100\n")
        self.errorWrite(f"ts={_iso_ms(t + 0.0035)} caller=node_exporter.go:223 level=error err=\"listen tcp [::]:9100: "
                        "bind: address already in use\"\n")
        self.exit(1)


class Command_msmtp(HoneyPotCommand):
    """msmtp as sendmail: delivers to smtp01 quietly (as the real one does), or the usual errors."""

    def start(self):
        a = list(self.args)
        name = os.path.basename(str(getattr(self, "cmd_name", None) or "msmtp"))
        if "--version" in a or "-V" in a and name == "msmtp":
            self.write("msmtp version 1.8.23\nPlatform: x86_64-pc-linux-gnu\nTLS/SSL library: GnuTLS\n"
                       "Authentication library: GNU SASL; oauthbearer and xoauth2: built-in\nSupported authentication "
                       "methods:\nplain scram-sha-1 scram-sha-256 external gssapi cram-md5 digest-md5 login ntlm "
                       "oauthbearer xoauth2 \nIDN support: disabled\nNLS: enabled, LOCALEDIR is /usr/share/locale\n"
                       "Keyring support: Gnome \nSystem configuration file name: /etc/msmtprc\n"
                       f"User configuration file name: {self._home()}/.msmtprc\n\n"
                       "Copyright (C) 2023 Martin Lambers and others.\nThis is free software.  You may redistribute "
                       "copies of it under the terms of\nthe GNU General Public License <http://www.gnu.org/licenses/gpl.html>.\n"
                       "There is NO WARRANTY, to the extent permitted by law.\n")
            self.exit(0)
            return
        if "--help" in a:
            self.write("Usage:\n\nSendmail mode (default):\n  msmtp [option...] [--] recipient...\n"
                       "  msmtp [option...] -t [--] [recipient...]\n  Read a mail from standard input and transmit it "
                       "to an SMTP or LMTP server.\nConfiguration mode:\n  msmtp --configure=mailaddress\n"
                       "Server information mode:\n  msmtp [option...] --serverinfo\n")
            self.exit(0)
            return
        if "--serverinfo" in a or "-S" in a:
            self.write("SMTP server at smtp01 (smtp01 [10.40.7.15]), port 25:\n    smtp01.vakschooldeltagouwe.nl ESMTP "
                       "Postfix (Debian/GNU)\nCapabilities:\n    SIZE 26214400:\n        Maximum message size is 25 MiB\n"
                       "    PIPELINING:\n        Support for command grouping for faster transmission\n"
                       "    STARTTLS:\n        Support for TLS encryption via the STARTTLS command\n"
                       "    DSN:\n        Support for Delivery Status Notifications\n")
            self.exit(0)
            return
        rcpt = [x for x in a if not x.startswith("-")]
        if not rcpt and "-t" not in a:
            self.errorWrite(f"{name}: no recipients found\n")
            self.exit(64)
            return
        if self.input_data is not None:
            self.exit(0)
            return
        # interactive: read the mail until ^D

    def _home(self):
        try:
            return str(self.environ.get("HOME") or self.protocol.user.avatar.home).rstrip("/") or "/"
        except Exception:
            return "/root"

    def lineReceived(self, line):
        pass

    def handle_CTRL_D(self):
        self.exit(0)


class Command_true_quiet(HoneyPotCommand):
    def call(self):
        return


for _k in ("/usr/bin/prometheus-node-exporter", "prometheus-node-exporter"):
    commands[_k] = Command_node_exporter
for _k in ("/usr/bin/msmtp", "msmtp", "/usr/sbin/sendmail", "sendmail", "/usr/lib/sendmail", "/sbin/sendmail"):
    commands[_k] = Command_msmtp
for _k in ("/usr/bin/newaliases", "newaliases"):
    commands[_k] = Command_true_quiet


# =============================================================================== install
_STEPS_DONE: list = []


def _import_time():
    for f in (_import_packages, _install_r20_hooks, _install_tables, _install_journal, _install_pwd_hook,
              _install_hist):
        try:
            f()
        except Exception:
            import traceback
            _log(f"{f.__name__}: " + traceback.format_exc().replace("\n", " | "))


def _running():
    if _STEPS_DONE:
        return
    _STEPS_DONE.append(1)
    try:
        from cowrie.commands import r12_packages as RP
        tree = RP._tree()
    except Exception:
        tree = None
        RP = None
    if tree is not None:
        for f in (_install_users, _install_files):
            try:
                f(tree)
            except Exception:
                import traceback
                _log(f"{f.__name__}: " + traceback.format_exc().replace("\n", " | "))
        try:
            _merge_may(RP, tree)
        except Exception:
            import traceback
            _log("_merge_may: " + traceback.format_exc().replace("\n", " | "))
    for f in (_install_tables, _wrap_fix_raw, _install_var, _install_getfile, _install_status, _install_pwd_hook,
              _install_proc, _install_net, _install_r14, _install_http):
        try:
            f()
        except Exception:
            import traceback
            _log(f"{f.__name__}: " + traceback.format_exc().replace("\n", " | "))
    try:
        _sx()._H_CACHE.clear()
    except Exception:
        pass


_import_time()
try:
    from twisted.internet import reactor

    reactor.callWhenRunning(_running)
except Exception:
    pass
