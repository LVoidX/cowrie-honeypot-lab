# lab realism patch 2026-12-10 (round 8): what a visitor writes survives the next login.
# Blind audit a2: a file written to /tmp in one login was gone at the next login a minute later, and the /tmp mtime
# never changed (each Cowrie connection starts from the pristine filesystem pickle).
#  * at logout the session's /tmp, /var/tmp, /dev/shm, /root and /home subtrees are saved (only when they differ from
#    the base tree) to var/lib/cowrie/hh-persist/<hash of source IP>.json; the next connection from the SAME IP within
#    24 h gets them back. Caps: 200 changed entries, 2 MB of file contents per IP, 3000 state files; files over the
#    budget are dropped. Downloads (wget/curl/tftp) keep pointing at their stored sample (no copy). Nothing is ever run.
#  * creating / deleting / renaming an entry bumps the parent directory's mtime; writing a file bumps its own.
#  * `>> file` on an existing file that this session did not create keeps the old content (stock Cowrie started the
#    append from an empty file) - needed so `echo .. >> /tmp/.visitorlog` from a returning visitor appends.
# Cowrie's own capture is untouched: redirect output still becomes a backing file that logout stores by sha256 and
# reports as cowrie.session.file_download (the visitorlog alert in hp-stats.sh keys on that event's destfile).
# Installed as src/cowrie/commands/persist.py (apply.sh module loop). Monkeypatches only.
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import posixpath
import time

from twisted.internet import reactor
from twisted.logger import Logger

from cowrie.core.config import CowrieConfig
from cowrie.shell import fs as F
from cowrie.shell import pipe as P

commands: dict = {}
_log = Logger()

ROOTS = ("/tmp", "/var/tmp", "/dev/shm", "/root", "/home")
TTL = 24 * 3600
MAX_ENTRIES = 200
MAX_BYTES = 2 * 1024 * 1024
MAX_STATES = 3000
SALT = "hh-persist-1"


def state_dir() -> str:
    base = CowrieConfig.get("honeypot", "state_path", fallback="var/lib/cowrie")
    d = os.path.join(base, "hh-persist")
    os.makedirs(d, exist_ok=True)
    return d


def state_file(ip: str) -> str:
    return os.path.join(state_dir(), hashlib.sha256((SALT + ip).encode()).hexdigest()[:24] + ".json")


def walk(tree, path):
    """Node at path in a raw tree, without symlink/procdyn magic."""
    node = tree
    for piece in [x for x in path.split("/") if x]:
        if not isinstance(node, list) or node[F.A_TYPE] != F.T_DIR:
            return None
        node = next((c for c in node[F.A_CONTENTS] if c[F.A_NAME] == piece), None)
        if node is None:
            return None
    return node


def _same_file(a, b) -> bool:
    if b is None or b[F.A_TYPE] != a[F.A_TYPE]:
        return False
    for i in (F.A_UID, F.A_GID, F.A_SIZE, F.A_MODE, F.A_CTIME, F.A_TARGET):
        if a[i] != b[i]:
            return False
    ra = a[F.A_REALFILE] if len(a) > F.A_REALFILE else None
    rb = b[F.A_REALFILE] if len(b) > F.A_REALFILE else None
    if ra != rb:
        return False
    ca, cb = a[F.A_CONTENTS], b[F.A_CONTENTS]
    if isinstance(ca, (bytes, bytearray)) or isinstance(cb, (bytes, bytearray)):
        return ca == cb
    return True


class _Budget:
    def __init__(self):
        self.entries = 0
        self.bytes = 0


def ser(node, base, fs, budget, changed):
    t = node[F.A_TYPE]
    d = {"n": node[F.A_NAME], "t": t, "u": node[F.A_UID], "g": node[F.A_GID], "s": node[F.A_SIZE],
         "m": node[F.A_MODE], "c": node[F.A_CTIME]}
    if t == F.T_DIR:
        kids = []
        bkids = {c[F.A_NAME]: c for c in base[F.A_CONTENTS]} if base is not None and base[F.A_TYPE] == F.T_DIR else {}
        if base is None or base[F.A_CTIME] != node[F.A_CTIME] or set(bkids) != {c[F.A_NAME] for c in node[F.A_CONTENTS]}:
            changed[0] = True
        for c in node[F.A_CONTENTS]:
            r = ser(c, bkids.get(c[F.A_NAME]), fs, budget, changed)
            if r is not None:
                kids.append(r)
        d["k"] = kids
        return d
    if _same_file(node, base):
        d["b"] = 1
        return d
    changed[0] = True
    if budget.entries >= MAX_ENTRIES:
        return None
    budget.entries += 1
    if t == F.T_LINK:
        d["l"] = node[F.A_TARGET]
        return d
    if t != F.T_FILE:
        return d
    real = node[F.A_REALFILE] if len(node) > F.A_REALFILE else None
    data = None
    if real and real in getattr(fs, "backing_files", {}):
        try:
            with open(real, "rb") as f:
                data = f.read(MAX_BYTES + 1)
        except OSError:
            data = b""
    elif real:
        d["r"] = real
        return d
    elif isinstance(node[F.A_CONTENTS], (bytes, bytearray)):
        data = bytes(node[F.A_CONTENTS])
    if data is not None:
        if budget.bytes + len(data) > MAX_BYTES:
            budget.entries -= 1
            return None
        budget.bytes += len(data)
        d["x"] = base64.b64encode(data).decode()
        d["s"] = len(data) if real else node[F.A_SIZE]
    return d


def deser(d, base):
    t = d["t"]
    if d.get("b") and base is not None:
        return copy.deepcopy(base)
    node = [d["n"], t, d["u"], d["g"], d["s"], d["m"], d["c"], [], None, None]
    if t == F.T_DIR:
        bkids = {c[F.A_NAME]: c for c in base[F.A_CONTENTS]} if base is not None and base[F.A_TYPE] == F.T_DIR else {}
        kids = []
        for k in d.get("k", []):
            n = deser(k, bkids.get(k["n"]))
            if n is not None:
                kids.append(n)
        node[F.A_CONTENTS] = kids
    elif t == F.T_LINK:
        node[F.A_TARGET] = d.get("l")
    elif "x" in d:
        node[F.A_CONTENTS] = base64.b64decode(d["x"])
    elif "r" in d:
        if os.path.isfile(d["r"]):
            node[F.A_REALFILE] = d["r"]
        else:
            return None
    elif d.get("b"):
        return None
    return node


def save(server):
    ip = getattr(server, "_hh_ip", None)
    fs = getattr(server, "fs", None)
    if not ip or fs is None or not getattr(fs, "_private_fs", False):
        return
    from cowrie.core import honeyfs
    base = honeyfs.get_tree()
    budget = _Budget()
    roots = {}
    any_change = False
    for r in ROOTS:
        node = walk(fs.fs, r)
        if node is None or node[F.A_TYPE] != F.T_DIR:
            continue
        changed = [False]
        s = ser(node, walk(base, r), fs, budget, changed)
        if changed[0] and s is not None:
            roots[r] = s
            any_change = True
    path = state_file(ip)
    if not any_change:
        if os.path.exists(path):
            os.remove(path)
        return
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"t": time.time(), "roots": roots}, f)
    os.replace(tmp, path)
    _prune()


def _prune():
    try:
        d = state_dir()
        files = [os.path.join(d, x) for x in os.listdir(d) if x.endswith(".json")]
        now = time.time()
        live = []
        for p in files:
            try:
                m = os.path.getmtime(p)
            except OSError:
                continue
            if now - m > TTL:
                os.remove(p)
            else:
                live.append((m, p))
        live.sort()
        for _m, p in live[:max(0, len(live) - MAX_STATES)]:
            os.remove(p)
    except Exception:
        pass


def restore(server, ip):
    fs = server.fs
    path = state_file(ip)
    if not os.path.exists(path):
        return
    if time.time() - os.path.getmtime(path) > TTL:
        os.remove(path)
        return
    with open(path) as f:
        st = json.load(f)
    from cowrie.core import honeyfs
    base = honeyfs.get_tree()
    fs._ensure_private_fs()
    for r, d in st.get("roots", {}).items():
        if r not in ROOTS:
            continue
        parent = walk(fs.fs, posixpath.dirname(r))
        if parent is None or parent[F.A_TYPE] != F.T_DIR:
            continue
        node = deser(d, walk(base, r))
        if node is None:
            continue
        kids = parent[F.A_CONTENTS]
        for i, c in enumerate(kids):
            if c[F.A_NAME] == node[F.A_NAME]:
                kids[i] = node
                break
        else:
            kids.append(node)


# ------------------------------------------------------------------ directory / file mtimes
def _touch_dir(fs, dirpath):
    try:
        n = walk(fs.fs, dirpath or "/")
        if n is not None and n[F.A_TYPE] == F.T_DIR and getattr(fs, "_private_fs", False):
            n[F.A_CTIME] = time.time()
    except Exception:
        pass


if not getattr(F.HoneyPotFilesystem, "_hh_persist", False):
    H = F.HoneyPotFilesystem
    _o_mkfile, _o_mkdir, _o_rmdir = H.mkfile, H.mkdir, H.rmdir
    _o_link, _o_unlink, _o_size = H.link_entry, H.unlink_entry, H.update_size

    def mkfile(self, path, *a, **k):
        r = _o_mkfile(self, path, *a, **k)
        if r is not False:
            _touch_dir(self, posixpath.dirname(path))
        return r

    def mkdir(self, path, *a, **k):
        r = _o_mkdir(self, path, *a, **k)
        _touch_dir(self, posixpath.dirname(path.rstrip("/")) or "/")
        return r

    def rmdir(self, path):
        r = _o_rmdir(self, path)
        if r:
            _touch_dir(self, posixpath.dirname(path.rstrip("/")) or "/")
        return r

    def link_entry(self, entry, dirpath):
        r = _o_link(self, entry, dirpath)
        _touch_dir(self, dirpath)
        return r

    def unlink_entry(self, entry, dirpath):
        r = _o_unlink(self, entry, dirpath)
        _touch_dir(self, dirpath)
        return r

    def update_size(self, filename, size):
        r = _o_size(self, filename, size)
        try:
            f = self.getfile(filename)
            if f is not None and f[F.A_TYPE] == F.T_FILE:
                f[F.A_CTIME] = time.time()
        except Exception:
            pass
        return r

    H.mkfile, H.mkdir, H.rmdir = mkfile, mkdir, rmdir
    H.link_entry, H.unlink_entry, H.update_size = link_entry, unlink_entry, update_size
    H._hh_persist = True


# ------------------------------------------------------------------ `>>` keeps existing content
if not getattr(P.PipeProtocol, "_hh_persist", False):
    _o_prepare = P.PipeProtocol._prepare_output_file

    def _prepare_output_file(self, target, append):
        old = None
        if append:
            try:
                fs = self.protocol.fs
                path = fs.resolve_path(target, self.cwd)
                n = fs.getfile(path)
                real = n[F.A_REALFILE] if n is not None and len(n) > F.A_REALFILE else None
                if n is not None and n[F.A_TYPE] == F.T_FILE and n[F.A_SIZE] > 0 and \
                        not (real and real in fs.backing_files) and not path.startswith(("/proc/", "/sys/", "/dev/")):
                    old = fs.file_contents(path)[:MAX_BYTES]
            except Exception:
                old = None
        info = _o_prepare(self, target, append)
        if old and info and info.get("real") and not info.get("devnull"):
            try:
                with open(info["real"], "ab") as f:
                    f.write(old)
                info["written"] = len(old)
                self.protocol.fs.update_size(info["virtual"], len(old))
            except OSError:
                pass
        return info

    P.PipeProtocol._prepare_output_file = _prepare_output_file
    P.PipeProtocol._hh_persist = True


# ------------------------------------------------------------------ session hooks (installed once the reactor runs:
# this module is imported while cowrie.shell.protocol is still being defined)
def _install():
    from cowrie.shell import protocol as PR
    from cowrie.shell import server as SV
    B = PR.HoneyPotBaseProtocol
    if getattr(B, "_hh_persist", False):
        return
    o_made = B.connectionMade
    o_logout = SV.CowrieServer.logout

    def connectionMade(self):
        o_made(self)
        try:
            srv = self.user.server
            if not getattr(srv, "_hh_ip", None):
                srv._hh_ip = self.realClientIP
                restore(srv, self.realClientIP)
        except Exception as e:
            _log.error("hh-persist restore failed: {e!r}", e=e)

    def logout(self, events):
        try:
            save(self)
        except Exception as e:
            _log.error("hh-persist save failed: {e!r}", e=e)
        return o_logout(self, events)

    B.connectionMade = connectionMade
    SV.CowrieServer.logout = logout
    B._hh_persist = True


def _try_install():
    try:
        _install()
    except Exception as e:
        _log.error("hh-persist install failed: {e!r}", e=e)


reactor.callLater(0, _try_install)
