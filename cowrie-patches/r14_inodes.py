"""lab round 14: ext4-like inode numbers for files created at runtime.

Blind audit #15: six files created back to back in /tmp got inodes 1587430, 1142060, 584098, ... (crc32 of the
path), on ext4 they are consecutive (same block group as the parent dir). Now:
- a new file / symlink / hard link gets the next number from a per-directory counter that starts inside the
  parent directory's block group (8192 inodes per group, like mke2fs on a 50G fs) -> f1..f6 = n, n+1, ...
- the number belongs to the node (id registry on the session fs), so mv/rename keeps it, `>` over an existing file
  keeps it, a hard link shares its source's number;
- a process-wide path -> inode map keeps it stable across sessions (persist.py restores files as new nodes) and
  re-creating a deleted name gets its old number back (ext4 reuses the lowest free inode too).
Pickle (base) files keep the crc32 numbers everything else already agrees on.
"""
from __future__ import annotations

import posixpath
import time
import zlib

from cowrie.shell import fs as F

commands: dict = {}
PER_GROUP = 8192
PATHINO: dict[str, int] = {}       # process-wide: path -> inode last given to a file created there
NEXT: dict[str, int] = {}          # process-wide: parent dir -> next free inode
_MAXPATHS = 60000


def _norm(p: str) -> str:
    p = posixpath.normpath(p or "/")
    return "/" + p.lstrip("/") if p != "/" else "/"


def _reg(fs) -> dict:
    r = getattr(fs, "_hh_ino", None)
    if r is None:
        r = {}
        try:
            fs._hh_ino = r
        except Exception:
            pass
    return r


def _remember(path: str, ino: int) -> None:
    if path in PATHINO:
        PATHINO.pop(path)
    elif len(PATHINO) >= _MAXPATHS:
        for k in list(PATHINO)[: _MAXPATHS // 10]:
            PATHINO.pop(k, None)
    PATHINO[path] = ino


def _alloc(path: str, base_ino) -> int:
    path = _norm(path)
    if path in PATHINO:
        return PATHINO[path]
    parent = posixpath.dirname(path) or "/"
    n = NEXT.get(parent)
    if n is None:
        try:
            pino = int(base_ino(parent))
        except Exception:
            pino = 12 + zlib.crc32(parent.encode()) % 1900000
        g = max(0, pino - 1) // PER_GROUP
        # + a slow drift (other processes keep creating files) so a cowrie restart doesn't hand out old numbers
        n = g * PER_GROUP + 1 + 1200 + zlib.crc32(("g" + parent).encode()) % 4000 + int(time.time() // 900) % 1800
    NEXT[parent] = n + 1
    return n


_SYS_TOP = {"devices": 3, "bus": 5, "dev": 7, "class": 12, "firmware": 14, "fs": 15, "kernel": 16, "module": 18,
            "power": 19, "block": 20, "hypervisor": 21}


def _pseudo(path):
    """procfs/sysfs numbering (Debian 12, 6.1): both roots are 1; /proc/self 4026531840, thread-self ...41, other
    top-level /proc entries come from proc_alloc_inum (0xF0000000 + n); sysfs top dirs are small kernfs ids."""
    p = _norm(path)
    if p in ("/proc", "/sys"):
        return 1
    parts = [x for x in p.split("/") if x]
    if len(parts) == 2 and parts[0] == "proc" and not parts[1].isdigit():
        if parts[1] == "self":
            return 4026531840
        if parts[1] == "thread-self":
            return 4026531841
        return 4026531842 + zlib.crc32(parts[1].encode()) % 700
    if len(parts) == 2 and parts[0] == "sys" and parts[1] in _SYS_TOP:
        return _SYS_TOP[parts[1]]
    return None


def _install():
    from cowrie.commands import fmtcmds as _fm

    if getattr(_fm._ino, "_hh_r14", False):
        return
    _orig = _fm._ino

    def _node_at(fs, path, follow):
        real = path
        try:
            real = _fm._real_path(path, fs, follow)
        except Exception:
            pass
        try:
            return _norm(real), fs.getfile(real, follow_symlinks=False)
        except Exception:
            return _norm(real), None

    def _ino(path, fs=None, follow=False):
        try:
            pr = _pseudo(_fm._real_path(path, fs, follow) if fs is not None else path)
            if pr is not None:
                return pr
        except Exception:
            pass
        if fs is not None:
            try:
                real, node = _node_at(fs, path, follow)
                if node is not None:
                    hit = _reg(fs).get(id(node))
                    if hit is not None and hit[0] is node:
                        return hit[1]
                    if real in PATHINO and node[F.A_TYPE] != F.T_DIR and getattr(fs, "_private_fs", False):
                        return PATHINO[real]
            except Exception:
                pass
        return _orig(path, fs=fs, follow=follow)

    _ino._hh_r14 = True
    _ino._hh_orig = _orig
    _fm._ino = _ino

    def base_ino(p):
        return _orig(p)

    def current(fs, path):
        try:
            return _ino(path, fs=fs, follow=False)
        except Exception:
            return None

    def register(fs, node, path, ino):
        if node is None or ino is None:
            return
        _reg(fs)[id(node)] = (node, ino)
        if node[F.A_TYPE] != F.T_DIR:
            _remember(_norm(path), ino)

    H = F.HoneyPotFilesystem
    if getattr(H, "_hh_r14", False):
        return
    o_mkfile, o_mkdir, o_link, o_unlink = H.mkfile, H.mkdir, H.link_entry, H.unlink_entry

    def mkfile(self, path, *a, **k):
        old = on = None
        try:
            on = self.getfile(path, follow_symlinks=False)
            if on is not None and on[F.A_TYPE] != F.T_DIR:
                old = current(self, path)
        except Exception:
            old = None
        r = o_mkfile(self, path, *a, **k)
        if r is not False:
            try:
                node = self.getfile(path, follow_symlinks=False)
                g = getattr(on, "group", None)
                if g is not None and node is not None:   # `>` on a hard link: same inode, still linked
                    n2 = HLNode(node)
                    n2.group = g
                    if _swap(self, path, node, n2):
                        for i, m in enumerate(g):
                            if m is on:
                                g[i] = n2
                                break
                        node = n2
                register(self, node, path, old if old is not None else _alloc(path, base_ino))
            except Exception:
                pass
        return r

    def mkdir(self, path, *a, **k):
        r = o_mkdir(self, path, *a, **k)
        try:
            p = _norm(path)
            node = self.getfile(p, follow_symlinks=False)
            if node is not None:
                _reg(self)[id(node)] = (node, base_ino(p))
        except Exception:
            pass
        return r

    def unlink_entry(self, entry, dirpath):
        g = getattr(entry, "group", None)
        if g is not None:
            for i, m in enumerate(g):
                if m is entry:
                    del g[i]
                    break
        try:
            p = posixpath.join(_norm(dirpath), entry[F.A_NAME])
            self._hh_unlinked = (entry, current(self, p))
        except Exception:
            pass
        return o_unlink(self, entry, dirpath)

    def link_entry(self, entry, dirpath):
        r = o_link(self, entry, dirpath)
        g = getattr(entry, "group", None)
        if g is not None and not any(m is entry for m in g):
            g.append(entry)
        try:
            p = posixpath.join(_norm(dirpath), entry[F.A_NAME])
            hit = _reg(self).get(id(entry))
            if hit is not None and hit[0] is entry:
                if entry[F.A_TYPE] != F.T_DIR:
                    _remember(p, hit[1])          # renamed: same inode, now at the new path
            else:
                last = getattr(self, "_hh_unlinked", None)
                if last is not None and last[0] is entry and last[1] is not None:
                    register(self, entry, p, last[1])   # mv of a pickle file: keeps its old number
                elif entry[F.A_TYPE] == F.T_DIR:
                    _reg(self)[id(entry)] = (entry, base_ino(p))
                else:
                    register(self, entry, p, _alloc(p, base_ino))
        except Exception:
            pass
        return r

    H.mkfile, H.mkdir, H.link_entry, H.unlink_entry = mkfile, mkdir, link_entry, unlink_entry
    H._hh_r14 = True

    # hard links share the source's inode
    try:
        from cowrie.commands import binstubs as _bs

        o_mklink = _bs._mklink

        def _mklink(cmd, target, path, symbolic):
            src_ino = None
            if not symbolic:
                try:
                    src_ino = current(cmd.fs, target)
                except Exception:
                    src_ino = None
            src = None
            if not symbolic:
                try:
                    src = cmd.fs.getfile(target, follow_symlinks=False)
                except Exception:
                    src = None
            r = o_mklink(cmd, target, path, symbolic)
            if r is None and src_ino is not None:
                try:
                    node = cmd.fs.getfile(path, follow_symlinks=False)
                    register(cmd.fs, node, path, src_ino)
                    if src is not None and node is not None and src[F.A_TYPE] != F.T_DIR:
                        _hardlink(cmd.fs, target, src, path, node, src_ino)
                except Exception:
                    pass
            return r

        _bs._mklink = _mklink
    except Exception:
        pass

    # link counts: hard-linked nodes become HLNode lists sharing one group (nlink = members still in a directory)
    from cowrie.commands import fsview as _fv

    o_nlink = _fv.nlink

    def nlink(node):
        g = getattr(node, "group", None)
        if g is not None and node[F.A_TYPE] != F.T_DIR:
            return max(1, len(g))
        return o_nlink(node)

    _fv.nlink = nlink

    o_mk = _fm.Command_ls._mk

    def _mk(self, name, path, follow):
        e = o_mk(self, name, path, follow)
        try:
            if e is not None and e.typ != "d":
                n = self.fs.getfile(_fm._real_path(path, self.fs, bool(follow)), follow_symlinks=False)
                if getattr(n, "group", None) is not None:
                    e.nlink = nlink(n)
        except Exception:
            pass
        return e

    _fm.Command_ls._mk = _mk


class HLNode(list):
    __slots__ = ("group",)


def _swap(fs, path, node, new):
    try:
        d = fs.getfile(posixpath.dirname(_norm(path)) or "/", follow_symlinks=True)
        kids = d[F.A_CONTENTS]
        for i, c in enumerate(kids):
            if c is node:
                kids[i] = new
                return True
    except Exception:
        pass
    return False


def _hardlink(fs, src_path, src, path, node, ino):
    g = getattr(src, "group", None)
    if g is None:
        s2 = HLNode(src)
        g = [s2]
        s2.group = g
        if _swap(fs, src_path, src, s2):
            _reg(fs)[id(s2)] = (s2, ino)
        else:
            g = []
    n2 = HLNode(node)
    n2.group = g
    if _swap(fs, path, node, n2):
        g.append(n2)
        _reg(fs)[id(n2)] = (n2, ino)


def _install_restore():
    """persist.restore() brings back a returning IP's /tmp, /home ... as fresh nodes: without this they fell back to the
    crc32 path inode (1011731 next to a new file's 1477191). Give restored files ext4-like numbers (oldest first);
    within one cowrie run PATHINO already holds them, so they keep the number they had."""
    from cowrie.commands import persist as _ps
    from cowrie.commands import fmtcmds as _fm
    from cowrie.core import honeyfs

    o = _ps.restore
    if getattr(o, "_hh_r14", False):
        return

    def restore(server, ip):
        r = o(server, ip)
        try:
            fs = server.fs
            base = honeyfs.get_tree()
            found = []

            def rec(node, path, bnode):
                for c in node[F.A_CONTENTS] or []:
                    cp = posixpath.join(path, c[F.A_NAME])
                    bc = None
                    if bnode is not None and bnode[F.A_TYPE] == F.T_DIR:
                        bc = next((x for x in bnode[F.A_CONTENTS] or [] if x[F.A_NAME] == c[F.A_NAME]), None)
                    if c[F.A_TYPE] == F.T_DIR:
                        if bc is None:
                            _reg(fs)[id(c)] = (c, _fm_orig(cp))
                        rec(c, cp, bc)
                    elif bc is None:
                        found.append((float(c[F.A_CTIME] or 0), cp, c))

            for root in _ps.ROOTS:
                n = _ps.walk(fs.fs, root)
                if n is not None and n[F.A_TYPE] == F.T_DIR:
                    rec(n, root, _ps.walk(base, root))
            for _t, cp, c in sorted(found, key=lambda x: (x[0], x[1])):
                ino = PATHINO.get(cp)
                if ino is None:
                    ino = _alloc(cp, _fm_orig)
                    _remember(cp, ino)
                _reg(fs)[id(c)] = (c, ino)
        except Exception:
            pass
        return r

    restore._hh_r14 = True
    _ps.restore = restore


def _fm_orig(p):
    from cowrie.commands import fmtcmds as _fm
    f = _fm._ino
    while getattr(f, "_hh_r14", False) and getattr(f, "_hh_orig", None) is not None:
        f = f._hh_orig
    return f(p)


try:
    _install()
except Exception:
    try:
        from twisted.internet import reactor

        reactor.callWhenRunning(_install)
    except Exception:
        pass

try:
    _install_restore()
except Exception:
    try:
        from twisted.internet import reactor

        reactor.callWhenRunning(_install_restore)
    except Exception:
        pass
