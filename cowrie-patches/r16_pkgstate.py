"""lab realism patch r16 (2026-12-11): a coherent dpkg database + package state that follows the timers.

Tells fixed (hunt-1211-b #4-#7; lab 8 vs ref12 = a real Debian 12 container):
 * netbase was missing (no /etc/services, /etc/protocols, /etc/rpc, /etc/ethertypes) while getent/nc resolved port
   names and python's socket.getservbyname() returned None. netbase 6.4 is installed now (real files, dpkg entry,
   .list/.md5sums), getent services/protocols/rpc read those files like glibc's files backend, and the python
   emulator's getservbyname/getservbyport/getprotobyname/getprotobynumber do too (OSError like CPython on a miss).
 * dpkg database: 83 packages that installed packages Depend on were missing (libkmod2 for kmod/udev/systemd,
   libsystemd-shared, dbus-bin/-daemon, libpopt0 for rsync/logrotate, perl for needrestart, initramfs-tools +
   linux-base for the kernels whose initrds are in /boot, grub-common/grub2-common/grub-efi-amd64-bin for
   grub-efi-amd64, locales/netbase for cloud-init, ...). r16_pkgstate.json.gz (next to this file) = those packages
   exported from a real bookworm system after `apt-get install --no-install-recommends` of the closure: status
   stanza, .list, .md5sums, .conffiles and every path's metadata (size-only nodes; small text files with their real
   contents: /etc configs, scripts, copyright files). Versions follow the installed sibling of the same source
   (dbus-bin = dbus, libperl5.36 = perl-base, ...), dates = the sibling's .list (else the image install).
   grub-pc (conflicts with grub-efi-amd64; the box boots UEFI from /dev/sda15) and dnsutils (a transitional package
   without bind9-dnsutils) are removed with their files. cloud-guest-utils gets its files (growpart, ec2metadata).
   New executables run as binstubs stubs. console-setup/keyboard-setup units are gone (not installed).
 * State files of the daily jobs follow the journal's timer runs (sysextra history): /var/lib/apt/periodic stamps,
   /var/lib/logrotate/status, /var/cache/man/index.db (owner man), /var/cache/apt/*pkgcache.bin, and
   unattended-upgrades.log gets one entry per apt-daily-upgrade run after the build (dynamic, so no gap on live).
 * apt-cache policy names the configured sources (mirror+file:/etc/apt/mirrors/debian.list / debian-security.list).
Installed as src/cowrie/commands/r16_pkgstate.py (+ .json.gz), in command_modules before "netfw" (after r15_binfiles).
"""
from __future__ import annotations

import bisect
import gzip as _gzip
import json as _json
import os
import posixpath
import random
import re
import time

from twisted.internet import reactor

from cowrie.shell import fs as F

commands: dict = {}

_DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "r16_pkgstate.json.gz")
REMOVE = ("grub-pc", "dnsutils")
MANUAL = {"netbase", "initramfs-tools", "locales", "linux-base", "grub-common", "grub2-common"}
NEW_EXEC: dict = {}     # /usr/bin/x -> package
REMOVED_EXEC: set = set()
IMAGE_T = 1742026320.0  # build_fs IMAGE (2025-03-15 08:12 UTC)
MIRROR = "mirror+file:/etc/apt/mirrors/debian.list"
MIRROR_SEC = "mirror+file:/etc/apt/mirrors/debian-security.list"


def _log(msg: str) -> None:
    try:
        from twisted.python import log
        log.msg("r16_pkgstate: " + msg)
    except Exception:
        pass


def _child(d, name):
    if d is None or not isinstance(d[F.A_CONTENTS], list):
        return None
    for c in d[F.A_CONTENTS]:
        if c[F.A_NAME] == name:
            return c
    return None


def _parse_status(txt: str) -> dict:
    out = {}
    for b in re.split(r"\n\n+", txt.strip()):
        m = re.search(r"^Package: (\S+)", b, re.M)
        if m:
            out[m.group(1)] = b
    return out


def _field(block: str, name: str) -> str:
    m = re.search(rf"^{name}: (.*)$", block, re.M)
    return m.group(1).strip() if m else ""


def _src(block: str) -> str:
    return (_field(block, "Source") or _field(block, "Package")).split(" ")[0]


# ============================================================================== 1. package import (at import time)
def _import():
    from cowrie.commands import r12_packages as RP
    from cowrie.commands import r14_dpkgfill as DF

    with _gzip.open(_DATA, "rb") as f:
        data = _json.loads(f.read().decode("utf-8"))
    tree = RP._tree()
    info = DF._dir(tree, "/var/lib/dpkg/info", 0, create=False)
    if info is None:
        return
    lab = _parse_status(RP._realfile_bytes("/var/lib/dpkg/status").decode("utf-8", "replace"))
    by_src: dict = {}
    for n, b in lab.items():
        by_src.setdefault(_src(b), n)

    def list_time(pkg):
        for nm in (pkg + ".list", pkg + ":amd64.list"):
            ln = _child(info, nm)
            if ln is not None and ln[F.A_CTIME]:
                return float(ln[F.A_CTIME])
        return None

    for pkg, d in data.items():
        block = d["status"]
        sib = by_src.get(_src(block))
        t = (list_time(sib) if sib else None) or IMAGE_T
        if pkg in lab:
            # installed already (cloud-guest-utils): only its missing files
            t = list_time(pkg) or t
        else:
            ref_v = _field(block, "Version")
            if sib and sib != pkg:
                new_v = _field(lab[sib], "Version")
                if _field(block, "Architecture") == "all":
                    new_v = re.sub(r"\+b\d+$", "", new_v)
                if new_v and new_v != ref_v:
                    block = block.replace(ref_v, new_v)
                    rs, ns = re.sub(r"\+b\d+$", "", ref_v), re.sub(r"\+b\d+$", "", new_v)
                    if rs != ns:
                        block = block.replace(rs, ns)
        for path, typ, mode, uid, gid, size, extra in sorted(d["rows"], key=lambda r: (r[0].count("/"), r[0])):
            parent = DF._dir(tree, posixpath.dirname(path), t)
            if parent is None:
                continue
            name = posixpath.basename(path)
            if _child(parent, name) is not None:
                continue
            if typ == "d":
                node = [name, F.T_DIR, uid, gid, 4096, mode, t, [], None, None]
            elif typ == "l":
                node = [name, F.T_LINK, uid, gid, len(extra), mode, t, [], extra, None]
            else:
                body = extra.encode("utf-8") if isinstance(extra, str) else None
                node = [name, F.T_FILE, uid, gid, len(body) if body is not None else size, mode, t, body, None, None]
            parent[F.A_CONTENTS].append(node)
            rp = DF._real_dir(path)
            if posixpath.dirname(rp) in ("/usr/bin", "/usr/sbin") and (typ == "l" or mode & 0o111):
                NEW_EXEC[rp] = pkg
        if pkg in lab:
            continue
        base = d["info"]
        for suf, body in (("list", d["list"]), ("md5sums", d["info_files"].get("md5sums")),
                          ("conffiles", d["info_files"].get("conffiles"))):
            if not body:
                continue
            raw = body.encode("utf-8")
            old = _child(info, f"{base}.{suf}")
            if old is not None:
                info[F.A_CONTENTS].remove(old)
            info[F.A_CONTENTS].append([f"{base}.{suf}", F.T_FILE, 0, 0, len(raw), 0o100644, t, raw, None, None])
        RP._ADDED_STATUS.append((pkg, block.strip() + "\n"))
        if pkg not in MANUAL:
            RP._AUTO_ADDED.append((pkg, _field(block, "Architecture")))


def _remove_pkgs():
    """grub-pc and dnsutils leave: status stanza, info files and the paths only they own."""
    from cowrie.commands import r12_packages as RP
    tree = RP._tree()
    info = RP._walk(tree, "/var/lib/dpkg/info")
    if info is None:
        return
    keep: set = set()
    gone: dict = {}
    for c in list(info[F.A_CONTENTS]):
        nm = c[F.A_NAME]
        if not nm.endswith(".list"):
            continue
        pkg = nm[:-5].split(":")[0]
        body = c[F.A_CONTENTS] if isinstance(c[F.A_CONTENTS], bytes) else RP._realfile_bytes("/var/lib/dpkg/info/" + nm)
        paths = body.decode("utf-8", "replace").splitlines() if body else []
        if pkg in REMOVE:
            gone[pkg] = paths
        else:
            keep.update(paths)
    for pkg, paths in gone.items():
        for p in sorted(set(paths) - keep, key=lambda x: -x.count("/")):
            if p in ("/.", ""):
                continue
            parent = RP._walk(tree, posixpath.dirname(p))
            n = _child(parent, posixpath.basename(p))
            if n is None:
                continue
            if n[F.A_TYPE] == F.T_DIR and n[F.A_CONTENTS]:
                continue
            parent[F.A_CONTENTS].remove(n)
            if posixpath.dirname(p) in ("/usr/bin", "/usr/sbin", "/bin", "/sbin"):
                REMOVED_EXEC.add(p)
    info[F.A_CONTENTS][:] = [c for c in info[F.A_CONTENTS]
                             if c[F.A_NAME].split(".")[0].split(":")[0] not in REMOVE
                             or not re.match(r"^(grub-pc|dnsutils)(:amd64)?\.[a-z]+$", c[F.A_NAME])]
    st_node = RP._walk(tree, "/var/lib/dpkg/status")
    real = st_node[F.A_REALFILE] if st_node is not None and len(st_node) > 9 else None
    if real and os.path.exists(real):
        with open(real, "rb") as f:
            txt = f.read().decode("utf-8", "replace")
        blocks = [b for b in re.split(r"\n\n+", txt.strip()) if b.strip()
                  and (re.search(r"^Package: (\S+)", b, re.M) or [None, None])[1] not in REMOVE]
        RP._override_file(tree, "/var/lib/dpkg/status", ("\n\n".join(blocks) + "\n\n").encode(), "dpkg-status")
    es = RP._walk(tree, "/var/lib/apt/extended_states")
    if es is not None:
        if len(es) > 9 and es[F.A_REALFILE] and os.path.exists(es[F.A_REALFILE]):
            with open(es[F.A_REALFILE], "rb") as f:
                raw = f.read()
        else:
            raw = RP._realfile_bytes("/var/lib/apt/extended_states")
        if raw:
            txt = raw.decode("utf-8", "replace")
            blocks = [b for b in re.split(r"\n\n+", txt.strip()) if b.strip()
                      and (re.search(r"^Package: (\S+)", b, re.M) or [None, None])[1] not in REMOVE]
            new = ("\n\n".join(blocks) + "\n\n").encode()
            if new != raw:
                RP._override_file(tree, "/var/lib/apt/extended_states", new, "extended_states")


def _register(P):
    from cowrie.commands import binstubs as BS
    known = BS._known_commands()
    known.update(P.commands)
    for path, pkg in sorted(NEW_EXEC.items()):
        d, name = posixpath.split(path)
        sbin = d == "/usr/sbin"
        keys = [path, ("/sbin/" if sbin else "/bin/") + name, name]
        if any(k in known for k in keys):
            continue
        safe = re.sub(r"[^A-Za-z0-9]", "_", name)
        cls = type(f"Command_stub_{safe}", (BS.Command_stub,), {"cmd_name": name, "pkg": pkg, "sbin": sbin})
        for k in keys:
            commands[k] = cls
            P.commands[k] = cls
    for path in REMOVED_EXEC:
        name = posixpath.basename(path)
        for k in (path, "/usr" + path if not path.startswith("/usr") else path[4:], name):
            P.commands.pop(k, None)


# ============================================================================== 2. units that are not installed
def _drop_units():
    from cowrie.commands import sysextra as SX
    SX.UNITS[:] = [u for u in SX.UNITS if u.get("name") not in ("console-setup.service", "keyboard-setup.service")]
    try:
        from cowrie.commands import binstubs as BS
        C = BS.Command_systemd_analyze
        C.BLAME = [x for x in C.BLAME if x[1] != "keyboard-setup.service"]
    except Exception:
        pass


# ============================================================================== 3. netbase lookups
def _netdb(text: str):
    rows = []
    for ln in text.splitlines():
        ln = ln.split("#", 1)[0].strip()
        if ln:
            rows.append(ln.split())
    return rows


def _services(text: str):
    out = []  # (name, port, proto, aliases)
    for r in _netdb(text):
        if len(r) >= 2 and "/" in r[1]:
            p, _, pr = r[1].partition("/")
            if p.isdigit():
                out.append((r[0], int(p), pr, r[2:]))
    return out


def _serv_lookup(rows, key: str, proto=None):
    k, _, pr = key.partition("/")
    pr = pr or proto
    for n, p, prt, al in rows:
        if pr and prt != pr:
            continue
        if (k.isdigit() and p == int(k)) or (not k.isdigit() and (k == n or k in al)):
            return n, p, prt, al
    return None


def _patch_getent():
    from cowrie.commands import sysextra as SX
    C = SX.Command_getent
    if getattr(C.run, "_r16", False):
        return
    o_run = C.run

    def run(self):
        a = [x for x in self.args if not x.startswith("-")]
        if not a or a[0] not in ("services", "protocols", "rpc"):
            return o_run(self)
        db, keys = a[0], a[1:]
        path = {"services": "/etc/services", "protocols": "/etc/protocols", "rpc": "/etc/rpc"}[db]
        try:
            text = bytes(self.fs.file_contents(path) or b"").decode("utf-8", "replace")
        except Exception:
            text = ""
        out = []
        if db == "services":
            rows = _services(text)
            fmt = lambda r: " ".join([f"{r[0]:<21} {r[1]}/{r[2]}"] + list(r[3]))  # noqa: E731
            if not keys:
                out = [fmt(r) for r in rows]
            for k in keys:
                hit = _serv_lookup(rows, k)
                if hit is None:
                    self.exit_code = 2
                else:
                    out.append(fmt(hit))
        else:
            rows = [r for r in _netdb(text) if len(r) >= 2 and r[1].isdigit()]
            w = 21 if db == "protocols" else 15
            fmt = lambda r: " ".join([f"{r[0]:<{w}} {r[1]}"] + r[2:])  # noqa: E731
            if not keys:
                out = [fmt(r) for r in rows]
            for k in keys:
                hit = next((r for r in rows if (k.isdigit() and r[1] == str(int(k))) or k == r[0] or k in r[2:]), None)
                if hit is None:
                    self.exit_code = 2
                else:
                    out.append(fmt(hit))
        if out:
            self.write("\n".join(out) + "\n")
    run._r16 = True
    C.run = run


def _patch_python_socket():
    from cowrie.commands import pyeval as PE
    if getattr(PE.make_module, "_r16", False):
        return
    o_mm = PE.make_module

    def err(msg):
        return PE.PyExc(PE.ExcInst(PE.EXC["OSError"], (msg,)))

    def make_module(it, name, *a, **k):
        mod = o_mm(it, name, *a, **k)
        if name == "socket" and isinstance(mod, PE.Module) and not mod.__dict__.get("_r16"):
            mod.__dict__["_r16"] = True
            h = it.host

            def rd(p):
                try:
                    return bytes(h.read_file(p)).decode("utf-8", "replace")
                except Exception:
                    return ""

            def getservbyname(name, proto=None):
                hit = _serv_lookup(_services(rd("/etc/services")), str(name), proto) if not str(name).isdigit() else None
                if hit is None:
                    raise err("service/proto not found")
                return hit[1]

            def getservbyport(port, proto=None):
                if not isinstance(port, int) or not 0 <= port <= 65535:
                    raise PE.PyExc(PE.ExcInst(PE.EXC["OverflowError"], ("getservbyport: port must be 0-65535.",)))
                hit = _serv_lookup(_services(rd("/etc/services")), str(port), proto)
                if hit is None:
                    raise err("port/proto not found")
                return hit[0]

            def _proto(key):
                for r in _netdb(rd("/etc/protocols")):
                    if len(r) >= 2 and r[1].isdigit() and (key == r[0] or key in r[2:] or key == r[1]):
                        return r
                return None

            def getprotobyname(name):
                r = _proto(str(name))
                if r is None or str(name).isdigit():
                    raise err("protocol not found")
                return int(r[1])

            B = PE.Builtin
            A = mod.attrs
            A["getservbyname"] = B("getservbyname", getservbyname)
            A["getservbyport"] = B("getservbyport", getservbyport)
            A["getprotobyname"] = B("getprotobyname", getprotobyname)
        return mod
    make_module._r16 = True
    PE.make_module = make_module


# ============================================================================== 4. daily-job state files
def _runs(p, svc, now):
    try:
        from cowrie.commands import sysextra as SX
        return [(float(r[0]), float(r[1])) for r in SX.visit(p).runs(svc, now) if r[1] <= now]
    except Exception:
        return []


def _first_today(runs, now):
    """apt.systemd.daily's check_stamp: only the first run of a (UTC) day touches the daily stamps."""
    if not runs:
        return None
    days = {}
    for st, en in runs:
        days.setdefault(int(st // 86400), (st, en))
    return days[max(days)]


def _gm(t):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(t)) + "," + str(int((t % 1) * 1000)).zfill(3)


_UU = "/var/log/unattended-upgrades/unattended-upgrades.log"
_UU_BASE: dict = {}


def _uu_text(pd, p, now):
    """The built log + one 'nothing to do' run per apt-daily-upgrade run since its last line (same clock as the journal)."""
    n = _raw(pd.fs, _UU)
    if n is None:
        return None, None
    key = _UU
    if key not in _UU_BASE:
        body = n[F.A_CONTENTS] if isinstance(n[F.A_CONTENTS], bytes) else None
        if body is None and len(n) > 9 and n[F.A_REALFILE] and os.path.exists(n[F.A_REALFILE]):
            with open(n[F.A_REALFILE], "rb") as f:
                body = f.read()
        if body is None:
            return None, None
        last = 0.0
        for m in re.finditer(rb"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),(\d{3}) ", body, re.M):
            last = max(last, time.mktime(time.strptime(m.group(1).decode(), "%Y-%m-%d %H:%M:%S")) - time.timezone)
        _UU_BASE[key] = (bytes(body), last, float(n[F.A_CTIME] or 0))
    body, last, mt0 = _UU_BASE[key]
    month0 = time.strftime("%Y-%m", time.gmtime(now))
    if last and time.strftime("%Y-%m", time.gmtime(last)) != month0:
        body = b""  # logrotate rotated it on the 1st (monthly)
    add = []
    mt = mt0
    for st, en in _runs(p, "apt-daily-upgrade.service", now):
        if st <= last + 60:
            continue
        if time.strftime("%Y-%m", time.gmtime(st)) != month0:
            continue
        a = st + 1.9 + random.Random(f"r16uu:{int(st)}").uniform(0, 0.3)
        b = a + random.Random(f"r16uu2:{int(st)}").uniform(0.55, 0.9)
        add.append(f"{_gm(a)} INFO Starting unattended upgrades script\n"
                   f"{_gm(a)} INFO Allowed origins are: origin=Debian,codename=bookworm,label=Debian, "
                   f"origin=Debian,codename=bookworm,label=Debian-Security, origin=Debian,codename=bookworm-security,label=Debian-Security\n"
                   f"{_gm(a)} INFO Initial blacklist: linux-\n{_gm(a)} INFO Initial whitelist (not strict): \n"
                   f"{_gm(b)} INFO No packages found that can be upgraded unattended and no pending auto-removals\n")
        mt = b
    if not add and body == _UU_BASE[key][0]:
        return None, None
    return body + "".join(add).encode(), mt


def _raw(fsobj, path):
    n = fsobj.fs
    for piece in [x for x in path.split("/") if x]:
        n = _child(n, piece)
        if n is None:
            return None
    return n


def _ensure(parent, name, uid=0, gid=0, mode=0o100644, size=0, t=0.0):
    n = _child(parent, name)
    if n is None:
        n = [name, F.T_FILE, uid, gid, size, mode, t, None, None, None]
        parent[F.A_CONTENTS].append(n)
    n[F.A_UID], n[F.A_GID], n[F.A_SIZE], n[F.A_MODE], n[F.A_CTIME] = uid, gid, size, mode, t
    if size == 0:
        n[F.A_CONTENTS] = b""
    return n


LOGROTATE = ["/var/log/alternatives.log", "/var/log/apt/term.log", "/var/log/apt/history.log", "/var/log/btmp",
             "/var/log/dpkg.log", "/var/log/unattended-upgrades/unattended-upgrades.log",
             "/var/log/unattended-upgrades/unattended-upgrades-dpkg.log",
             "/var/log/unattended-upgrades/unattended-upgrades-shutdown.log", "/var/log/wtmp"]


def _lr_fmt(t):
    g = time.gmtime(t)
    return f"{g.tm_year}-{g.tm_mon}-{g.tm_mday}-{g.tm_hour}:{g.tm_min}:{g.tm_sec}"


def _logrotate_status(pd, p, now, last_run):
    runs = _runs(p, "logrotate.service", now)
    month1 = [st for st, _en in runs if time.gmtime(st).tm_mday == 1]
    out = ["logrotate state -- version 2"]
    found = {}
    for path in LOGROTATE:
        d = _raw(pd.fs, posixpath.dirname(path))
        cands = []
        if d is not None:
            base = posixpath.basename(path)
            for c in d[F.A_CONTENTS]:
                nm = c[F.A_NAME]
                if nm == base or re.fullmatch(re.escape(base) + r"\.\d+(\.gz)?", nm):
                    g = time.gmtime(float(c[F.A_CTIME] or 0))
                    if g.tm_mday == 1 and g.tm_hour == 0:
                        cands.append(float(c[F.A_CTIME]))
        found[path] = max(cands) if cands else None
    # one logrotate run rotates all monthly logs: files without a trace of it (btmp/wtmp: written since) get that run
    rr = max([t for t in found.values() if t] or [month1[-1] if month1 else IMAGE_T])
    for path in LOGROTATE:
        t = found[path]
        if t is None or (path.endswith(("btmp", "wtmp")) and t < rr - 86400 * 20):
            t = rr
        out.append(f'"{path}" {_lr_fmt(min(t, last_run))}')
    return ("\n".join(out) + "\n").encode()


_DYN: dict = {}


def _dyn_contents(path):
    return _DYN.get(path)


def _refresh_state(pd, p):
    now = time.time()
    # apt periodic stamps
    per = _raw(pd.fs, "/var/lib/apt/periodic")
    upd = _first_today(_runs(p, "apt-daily.service", now), now)
    upg = _runs(p, "apt-daily-upgrade.service", now)
    if per is not None:
        if upd:
            st, en = upd
            _ensure(per, "update-stamp", t=st + (en - st) * 0.42)
            _ensure(per, "download-upgradeable-stamp", t=en - 0.05)
            if float(per[F.A_CTIME] or 0) < IMAGE_T:
                per[F.A_CTIME] = IMAGE_T + 2417.31  # stamps first created by the image's first apt-daily run
        if upg:
            st, en = upg[-1]
            _ensure(per, "unattended-upgrades-stamp", t=en - 0.9)
            _ensure(per, "upgrade-stamp", t=en - 0.04)
    # apt binary caches: rebuilt by every apt-get update (apt-daily)
    ca = _raw(pd.fs, "/var/cache/apt")
    allupd = _runs(p, "apt-daily.service", now)
    if ca is not None and allupd:
        st, en = allupd[-1]
        _ensure(ca, "pkgcache.bin", size=31893504 + int(st // 86400) % 97 * 4096, t=st + (en - st) * 0.6)
        _ensure(ca, "srcpkgcache.bin", size=31723520 + int(st // 86400) % 89 * 4096, t=st + (en - st) * 0.55)
        ca[F.A_CTIME] = max(float(ca[F.A_CTIME] or 0), st + (en - st) * 0.6)
    # logrotate
    lr = _raw(pd.fs, "/var/lib/logrotate")
    lrr = _runs(p, "logrotate.service", now)
    if lr is not None and lrr:
        st, en = lrr[-1]
        body = _logrotate_status(pd, p, now, en)
        n = _ensure(lr, "status", size=len(body), t=en - 0.2)
        _DYN["/var/lib/logrotate/status"] = body
        lr[F.A_CTIME] = max(float(lr[F.A_CTIME] or 0), en - 0.2)
        n[F.A_CONTENTS] = body
    # man-db
    mc = _raw(pd.fs, "/var/cache/man")
    mr = _runs(p, "man-db.service", now)
    if mc is not None:
        mc[F.A_UID], mc[F.A_GID], mc[F.A_MODE] = 6, 12, 0o42755
        t = mr[-1][1] - 0.3 if mr else IMAGE_T
        _ensure(mc, "index.db", uid=6, gid=12, size=172032 + (8192 if t > 1790000000 else 0), t=t)
        mc[F.A_CTIME] = max(float(mc[F.A_CTIME] or 0), t)
    # unattended-upgrades.log
    try:
        body, mt = _uu_text(pd, p, now)
    except Exception as e:
        _log(f"uu: {e!r}")
        body, mt = None, None
    if body is not None:
        n = _raw(pd.fs, _UU)
        _DYN[_UU] = body
        n[F.A_SIZE] = len(body)
        n[F.A_CTIME] = mt
        n[F.A_CONTENTS] = body
        if len(n) > 9:
            n[F.A_REALFILE] = None
        d = _raw(pd.fs, posixpath.dirname(_UU))
        if d is not None:
            d[F.A_CTIME] = max(float(d[F.A_CTIME] or 0), mt)


_MEMO: dict = {}
STATE_PATHS = ("var/lib/apt/periodic", "var/lib/logrotate", "var/cache/man", "var/cache/apt", "var/log/unattended-upgrades",
               "var/lib/apt", "var/cache", "var/lib", "var/log")


def _wrap_var(orig):
    def _var(self, p, pieces):
        orig(self, p, pieces)
        try:
            j = "/".join(pieces[:4])
            if any(j == s or j.startswith(s + "/") or s.startswith(j + "/") for s in STATE_PATHS) or j == "var":
                now = time.time()
                if now - _MEMO.get(id(self.fs), 0) > 1.0:
                    _MEMO[id(self.fs)] = now
                    _refresh_state(self, p)
        except Exception as e:
            _log(f"_var: {e!r}")
    _var._r16 = True
    return _var


_GF_PREFIX = ("var/lib/apt/periodic", "var/lib/logrotate", "var/cache/man", "var/cache/apt")


def _wrap_getfile(orig):
    def getfile(self, path, follow_symlinks=True):
        if isinstance(path, str):
            q = path.strip("/")
            if q.startswith(_GF_PREFIX) or q in ("var/lib", "var/cache"):
                pd = getattr(self, "procdyn", None)
                if pd is not None:
                    try:
                        now = time.time()
                        if now - _MEMO.get(id(self.fs), 0) > 1.0:
                            _MEMO[id(self.fs)] = now
                            p = pd.proto()
                            if p is not None:
                                _refresh_state(pd, p)
                    except Exception as e:
                        _log(f"getfile: {e!r}")
        return orig(self, path, follow_symlinks)
    getfile._r16 = True
    return getfile


def _wrap_contents(orig):
    def contents(self, path):
        if isinstance(path, str) and path in (_UU, "/var/lib/logrotate/status"):
            p = self.proto()
            if p is not None:
                try:
                    _refresh_state(self, p)
                except Exception as e:
                    _log(f"contents: {e!r}")
                b = _dyn_contents(path)
                if b is not None:
                    return b
        return orig(self, path)
    contents._r16 = True
    return contents


# ============================================================================== 5. apt-cache policy origins
def _patch_policy():
    from cowrie.commands import binstubs as BS
    C = BS.Command_apt_cache
    if getattr(C.run, "_r16", False):
        return
    o_run = C.run

    def run(self):
        a = [x for x in self.args if not x.startswith("-")]
        if a[:1] != ["policy"]:
            return o_run(self)
        buf = []
        o_w = self.write
        self.write = lambda s: buf.append(s)
        try:
            o_run(self)
        finally:
            self.write = o_w
        out = "".join(buf)
        out = out.replace(f"{BS.DEB_SEC} bookworm-security", f"{MIRROR_SEC} bookworm-security")
        out = out.replace(f"{BS.DEB_MIRROR} bookworm", f"{MIRROR} bookworm")
        if out:
            self.write(out)
    run._r16 = True
    C.run = run


# ============================================================================== install
def _install_import():
    try:
        _import()
    except Exception:
        import traceback
        _log("import failed: " + traceback.format_exc())
    for fn in (_drop_units, _patch_getent, _patch_python_socket, _patch_policy):
        try:
            fn()
        except Exception:
            import traceback
            _log(f"{fn.__name__} failed: " + traceback.format_exc())
    try:
        from cowrie.shell import procdyn as PD
        if not getattr(PD.ProcDyn._var, "_r16", False):
            PD.ProcDyn._var = _wrap_var(PD.ProcDyn._var)
        if not getattr(F.HoneyPotFilesystem.getfile, "_r16", False):
            F.HoneyPotFilesystem.getfile = _wrap_getfile(F.HoneyPotFilesystem.getfile)
        if not getattr(PD.ProcDyn.contents, "_r16", False):
            PD.ProcDyn.contents = _wrap_contents(PD.ProcDyn.contents)
    except Exception:
        import traceback
        _log("procdyn hooks failed: " + traceback.format_exc())


def _late():
    """After r12_packages' reactor-start setup (it merges our status stanzas into the dpkg status file)."""
    try:
        _remove_pkgs()
    except Exception:
        import traceback
        _log("remove failed: " + traceback.format_exc())
    try:
        from cowrie.shell.protocol import HoneyPotBaseProtocol as P
        _register(P)
    except Exception:
        import traceback
        _log("register failed: " + traceback.format_exc())


_install_import()
reactor.callLater(0, _late)
