"""r14 (hunt 2026-12-11 #5): timestamps that move like ext4's.
- touch: stock Cowrie's touch took every argument as a file name (`touch -d '2020-01-02' f` made files "-d" and
  "2020-01-02"), never changed a time and had no -a/-m/-c/-d/-t/-r/--time/--help. Now GNU touch 9.1.
- chmod/chown/rename bump ctime (status change); a plain `cp` gives the copy the current time (cp -p/-a keep
  mtime+atime, birth/ctime = now); `touch` of an existing file sets atime=mtime=ctime=now.
- A freshly created empty file has birth = atime = mtime = ctime (fsview derived birth a few us before mtime).
Times set here live in an override per node (by identity, so mv keeps them); fsview.times() applies it on top of
its model, so stat, ls, find and python all agree."""
from __future__ import annotations

import getopt
import math
import posixpath
import time

from cowrie.shell import fs as F

commands: dict = {}

_OVR: dict = {}  # id(node) -> [node, {"a"|"m"|"c"|"b": (sec, ns)}]
_MAX = 20000


_TICK = 4_000_000  # ext4 stamps come from the coarse clock: one value per 4 ms tick (HZ=250)
_PHASE = 898_241  # sub-tick offset of this boot's tick grid
_START = time.time()


def _q(ts):
    """float epoch -> (sec, ns) on the tick grid."""
    n = int(round(ts * 1e9))
    n = (n - _PHASE) // _TICK * _TICK + _PHASE
    return (n // 1_000_000_000, n % 1_000_000_000)


def _now():
    return _q(time.time())


_PKG: set = set()
_PKG_STATE = {"done": False}


def _pkg_paths(fsobj):
    """Every path a dpkg .list names (also under /usr for the usrmerge dirs): files dpkg unpacked keep the whole-second
    mtime from the .deb's tar header."""
    if _PKG_STATE["done"]:
        return _PKG
    _PKG_STATE["done"] = True
    try:
        from cowrie.core import honeyfs

        tree = honeyfs.get_tree()
        n = tree
        for part in ("var", "lib", "dpkg", "info"):
            n = next(c for c in n[F.A_CONTENTS] if c[F.A_NAME] == part)
        names = [c[F.A_NAME] for c in n[F.A_CONTENTS] if c[F.A_NAME].endswith(".list")]
        for nm in names:
            try:
                txt = fsobj.file_contents("/var/lib/dpkg/info/" + nm).decode("utf-8", "replace")
            except Exception:
                continue
            for ln in txt.splitlines():
                if ln and ln != "/.":
                    _PKG.add(ln)
                    if ln.startswith(("/bin/", "/sbin/", "/lib/", "/lib64/", "/lib32/", "/libx32/")):
                        _PKG.add("/usr" + ln)
    except Exception:
        pass
    return _PKG


def _fv():
    from cowrie.commands import fsview

    return fsview


def _get(node):
    e = _OVR.get(id(node))
    if e is not None and e[0] is node:
        return e[1]
    return None


def _snap(fsobj, path, node):
    """Freeze the node's current four times (as everyone sees them now) into its override, return the dict."""
    d = _get(node)
    if d is not None:
        return d
    try:
        cur = _fv().times(fsobj, path, node)
    except Exception:
        t = float(node[F.A_CTIME] or time.time())
        s = int(t)
        cur = {k: (s, int((t - s) * 1e9)) for k in "amcb"}
    d = dict(cur)
    if len(_OVR) > _MAX:
        for k in list(_OVR)[: _MAX // 4]:
            _OVR.pop(k, None)
    _OVR[id(node)] = [node, d]
    return d


def set_times(fsobj, path, node, **kw):
    """kw: a/m/c/b = (sec, ns). m also goes into the node's own time (what persist + plain readers use)."""
    d = _snap(fsobj, path, node)
    d.update({k: v for k, v in kw.items() if v is not None})
    if "m" in kw and kw["m"] is not None:
        node[F.A_CTIME] = kw["m"][0] + kw["m"][1] / 1e9


def fresh(node, t=None):
    """A node that was just created: all four times = t (now)."""
    t = t or _now()
    if len(_OVR) > _MAX:
        for k in list(_OVR)[: _MAX // 4]:
            _OVR.pop(k, None)
    _OVR[id(node)] = [node, {"a": t, "m": t, "c": t, "b": t}]
    node[F.A_CTIME] = t[0] + t[1] / 1e9


def changed(fsobj, path, node):
    """Status change (chmod/chown/rename/link): ctime = now."""
    set_times(fsobj, path, node, c=_now())


# ------------------------------------------------------------------ fsview.times applies the overrides
def _install_times():
    fv = _fv()
    if getattr(fv.times, "_hh_r14t", False):
        return
    o = fv.times

    def times(fsobj, path, node, now=None):
        r = o(fsobj, path, node, now)
        d = _get(node)
        if d is not None:
            r = dict(r)
            r.update(d)
            # if something else rewrote the node's time since (echo >>, sed -i, utime), that write wins for m/c
            mt = float(node[F.A_CTIME] or 0)
            om = d.get("m")
            if om is not None and abs((om[0] + om[1] / 1e9) - mt) > 1e-6:
                m = _q(mt) if mt >= _START - 5 else (int(math.floor(mt)), int(round((mt - math.floor(mt)) * 1e9)) % 1_000_000_000)
                r["m"] = m
                if r["c"] < m:
                    r["c"] = m
            return r
        try:
            typ = node[F.A_TYPE]
            mt = float(node[F.A_CTIME] or 0)
            if mt >= _START - 5:  # written while running: coarse-clock stamps
                r = dict(r)
                m = _q(mt)
                for k in "amcb":
                    if r[k][0] >= int(_START) - 5 and r[k] == r["m"]:
                        r[k] = m
                r["m"] = m
                for k in "acb":
                    if r[k][0] >= int(_START) - 5 and r[k] != m:
                        r[k] = _q(r[k][0] + r[k][1] / 1e9)
                if r["c"] < m:
                    r["c"] = m
                if r["b"] > m:
                    r["b"] = m
                if r["a"] < r["b"]:
                    r["a"] = r["b"]
            elif typ in (F.T_FILE, F.T_LINK) and r["m"][1] and not path.startswith("/srv/backup/") \
                    and path in _pkg_paths(fsobj):
                r = dict(r)
                r["m"] = (r["m"][0], 0)
        except Exception:
            pass
        try:
            if node[F.A_TYPE] == F.T_FILE and not int(node[F.A_SIZE] or 0) and r["m"][0] >= time.time() - 86400 * 400 \
                    and r["b"] < r["m"] and r["m"][0] - r["b"][0] <= 1 and r["c"] == r["m"]:
                # empty file made by open(O_CREAT) and never written: one timestamp for all four
                r = dict(r)
                r["b"] = r["a"] = r["m"]
        except Exception:
            pass
        return r

    times._hh_r14t = True
    fv.times = times


# ------------------------------------------------------------------ filesystem calls that change ctime
def _install_fs():
    from cowrie.shell.fs import HoneyPotFilesystem as H

    if getattr(H.chmod, "_hh_r14t", False):
        return
    o_chmod, o_chown, o_rename, o_utime, o_mkfile, o_mkdir = H.chmod, H.chown, H.rename, H.utime, H.mkfile, H.mkdir

    def _n(self, path, follow=True):
        try:
            return self.getfile(path, follow_symlinks=follow)
        except Exception:
            return None

    def chmod(self, path, perm):
        o_chmod(self, path, perm)
        n = _n(self, path)
        if n is not None:
            changed(self, path, n)

    def chown(self, path, uid, gid):
        o_chown(self, path, uid, gid)
        n = _n(self, path)
        if n is not None:
            changed(self, path, n)

    def rename(self, oldpath, newpath):
        n = _n(self, oldpath, False)
        if n is not None:
            _snap(self, oldpath, n)
        o_rename(self, oldpath, newpath)
        if n is not None:
            changed(self, newpath, n)
        t = _now()
        for d in {posixpath.dirname(oldpath), posixpath.dirname(newpath)}:
            dn = _n(self, d)
            if dn is not None:
                set_times(self, d, dn, m=t, c=t)

    def utime(self, path, atime, mtime):
        n = _n(self, path)
        if n is not None:
            _snap(self, path, n)
        o_utime(self, path, atime, mtime)
        if n is not None:
            ms = int(math.floor(mtime))
            m = (ms, int(round((mtime - ms) * 1e9)) % 1_000_000_000)
            asec = int(math.floor(atime)) if atime is not None else ms
            a = (asec, int(round(((atime or mtime) - asec) * 1e9)) % 1_000_000_000)
            set_times(self, path, n, a=a, m=m, c=_now())

    def mkfile(self, path, *a, **k):
        r = o_mkfile(self, path, *a, **k)
        n = _n(self, path, False)
        if n is not None and _get(n) is None:
            t = _now()
            given = float(n[F.A_CTIME] or 0)
            if given and abs(given - (t[0] + t[1] / 1e9)) > 2:  # caller gave a time (tar/wget/apt): keep it as mtime
                gs = int(math.floor(given))
                fresh(n, t)
                set_times(self, path, n, m=(gs, int(round((given - gs) * 1e9)) % 1_000_000_000))
            else:
                fresh(n, t)
        return r

    def mkdir(self, path, *a, **k):
        r = o_mkdir(self, path, *a, **k)
        n = _n(self, path, False)
        if n is not None and _get(n) is None:
            fresh(n)
        return r

    for f in (chmod, chown, rename, utime, mkfile, mkdir):
        f._hh_r14t = True
    H.chmod, H.chown, H.rename, H.utime, H.mkfile, H.mkdir = chmod, chown, rename, utime, mkfile, mkdir


# ------------------------------------------------------------------ cp: the copy is new (cp -p/-a keep a+m)
def _install_cp():
    from cowrie.commands import fs as cfs
    from cowrie.shell.fs import HoneyPotFilesystem as H

    C = cfs.Command_cp
    if getattr(C.call, "_hh_r14t", False):
        return
    o_call = C.call
    o_link = H.link_entry
    ctx: list = []

    def link_entry(self, entry, dirpath):
        if ctx:
            ctx[-1].append((entry, dirpath))
        return o_link(self, entry, dirpath)

    link_entry._hh_r14t = True
    H.link_entry = link_entry

    def call(self):
        keep = False
        for a in self.args:
            if a == "--":
                break
            if a in ("--archive", "--preserve") or a.startswith("--preserve=") and "timestamps" in a or a == "--preserve=all":
                keep = True
            elif a.startswith("-") and not a.startswith("--") and ("p" in a[1:] or "a" in a[1:]):
                keep = True
        srcs = []
        if keep:  # the source paths: -p takes a/m from the SOURCE (its path decides e.g. dpkg's whole-second mtimes)
            try:
                ops, dd = [], False
                for a in self.args:
                    if not dd and a == "--":
                        dd = True
                    elif dd or not a.startswith("-") or a == "-":
                        ops.append(a)
                cwd = getattr(self, "cwd", None) or self.protocol.cwd
                srcs = [self.fs.resolve_path(x, cwd) for x in ops[:-1]]
            except Exception:
                srcs = []
        ctx.append([])
        try:
            return o_call(self)
        finally:
            got = ctx.pop()
            t = _now()
            for entry, dirpath in got:
                root_src = None
                if keep and srcs:
                    if len(srcs) == 1:
                        root_src = srcs[0]
                    else:
                        root_src = next((x for x in srcs if posixpath.basename(x.rstrip("/")) == entry[F.A_NAME]), None)
                stack = [(entry, posixpath.join(dirpath, entry[F.A_NAME]), root_src)]
                while stack:
                    n, p, sp = stack.pop()
                    if keep:
                        try:
                            sn = self.fs.getfile(sp) if sp else None
                            src = _fv().times(self.fs, sp, sn) if sn is not None else _fv().times(self.fs, p, n)
                        except Exception:
                            src = None
                        a_ = src["a"] if src else t
                        m_ = src["m"] if src else t
                        _OVR.pop(id(n), None)
                        fresh(n, t)
                        set_times(self.fs, p, n, a=a_, m=m_)
                    else:
                        _OVR.pop(id(n), None)
                        fresh(n, t)
                    if n[F.A_TYPE] == F.T_DIR and isinstance(n[F.A_CONTENTS], list):
                        for c in n[F.A_CONTENTS]:
                            stack.append((c, posixpath.join(p, c[F.A_NAME]), posixpath.join(sp, c[F.A_NAME]) if sp else None))
                dn = None
                try:
                    dn = self.fs.getfile(dirpath)
                except Exception:
                    pass
                if dn is not None:
                    set_times(self.fs, dirpath, dn, m=t, c=t)

    call._hh_r14t = True
    C.call = call


# ------------------------------------------------------------------ touch (GNU coreutils 9.1)
_HELP = """Usage: touch [OPTION]... FILE...
Update the access and modification times of each FILE to the current time.

A FILE argument that does not exist is created empty, unless -c or -h
is supplied.

A FILE argument string of - is handled specially and causes touch to
change the times of the file associated with standard output.

Mandatory arguments to long options are mandatory for short options too.
  -a                     change only the access time
  -c, --no-create        do not create any files
  -d, --date=STRING      parse STRING and use it instead of current time
  -f                     (ignored)
  -h, --no-dereference   affect each symbolic link instead of any referenced
                         file (useful only on systems that can change the
                         timestamps of a symlink)
  -m                     change only the modification time
  -r, --reference=FILE   use this file's times instead of current time
  -t STAMP               use [[CC]YY]MMDDhhmm[.ss] instead of current time
      --time=WORD        change the specified time:
                           WORD is access, atime, or use: equivalent to -a
                           WORD is modify or mtime: equivalent to -m
      --help        display this help and exit
      --version     output version information and exit

Note that the -d and -t options accept different time-date formats.

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Full documentation <https://www.gnu.org/software/coreutils/touch>
or available locally via: info '(coreutils) touch invocation'
"""
_VERSION = """touch (GNU coreutils) 9.1
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Paul Rubin, Arnold Robbins, Jim Kingdon,
David MacKenzie, and Randy Smith.
"""
_TRY = "Try 'touch --help' for more information.\n"


def _parse_t(s):
    """[[CC]YY]MMDDhhmm[.ss] -> epoch seconds or None (box TZ = UTC)."""
    import calendar
    import datetime as dt
    import re

    m = re.fullmatch(r"(\d{8}|\d{10}|\d{12})(?:\.(\d{2}))?", s)
    if not m:
        return None
    d, ss = m.group(1), int(m.group(2) or 0)
    now = dt.datetime.utcnow()
    if len(d) == 12:
        y, rest = int(d[:4]), d[4:]
    elif len(d) == 10:
        yy = int(d[:2])
        y, rest = (2000 + yy if yy < 69 else 1900 + yy), d[2:]
    else:
        y, rest = now.year, d
    try:
        if ss > 60:
            return None
        t = dt.datetime(y, int(rest[:2]), int(rest[2:4]), int(rest[4:6]), int(rest[6:8]), min(ss, 59))
    except ValueError:
        return None
    return calendar.timegm(t.timetuple()) + (1 if ss == 60 else 0)


def _parse_d(s):
    import datetime as dt

    try:
        from cowrie.commands import textfix
    except Exception:
        return None
    try:
        r = textfix.parse_date(s, dt.datetime.now(dt.timezone.utc))
    except Exception:
        return None
    if r is None:
        return None
    ts = r.timestamp()
    import re

    m = re.search(r"\d:\d\d:\d\d\.(\d{1,9})", s)
    if m:  # GNU keeps the fraction
        ts = math.floor(ts) + int(m.group(1).ljust(9, "0")) / 1e9
    return ts


def _tup(ts):
    s = int(math.floor(ts))
    return (s, int(round((ts - s) * 1e9)) % 1_000_000_000)


def _install_touch():
    from cowrie.commands import fs as cfs
    from cowrie.shell.command import HoneyPotCommand

    class Command_touch(HoneyPotCommand):
        def call(self):
            try:
                opts, args = getopt.gnu_getopt(self.args, "acd:fhmr:t:", ["no-create", "date=", "no-dereference",
                                                                         "reference=", "time=", "help", "version"])
            except getopt.GetoptError as e:
                o = e.opt or ""
                if e.msg.startswith("option --") and ("not recognized" in e.msg or "not a unique prefix" in e.msg):
                    self.errorWrite(f"touch: unrecognized option '--{o}'\n" if "not recognized" in e.msg
                                    else f"touch: option '--{o}' is ambiguous\n")
                elif "requires argument" in e.msg:
                    if len(o) == 1:
                        self.errorWrite(f"touch: option requires an argument -- '{o}'\n")
                    else:
                        self.errorWrite(f"touch: option '--{o}' requires an argument\n")
                else:
                    self.errorWrite(f"touch: invalid option -- '{o}'\n")
                self.errorWrite(_TRY)
                self.exit_code = 1
                return
            only_a = only_m = nocreate = False
            when = None  # dict a/m -> (s, ns) or None = now
            date_s = t_s = ref = None
            for o, v in opts:
                if o == "--help":
                    self.write(_HELP)
                    return
                if o == "--version":
                    self.write(_VERSION)
                    return
                if o == "-a":
                    only_a = True
                elif o == "-m":
                    only_m = True
                elif o in ("-c", "--no-create", "-h", "--no-dereference"):
                    nocreate = True
                elif o in ("-d", "--date"):
                    date_s = v
                elif o == "-t":
                    t_s = v
                elif o in ("-r", "--reference"):
                    ref = v
                elif o == "--time":
                    w = v.lower()
                    if w in ("access", "atime", "use"):
                        only_a = True
                    elif w in ("modify", "mtime"):
                        only_m = True
                    else:
                        self.errorWrite(f"touch: invalid argument '{v}' for '--time'\n"
                                        "Valid arguments are:\n  - 'atime', 'access', 'use'\n  - 'mtime', 'modify'\n" + _TRY)
                        self.exit_code = 1
                        return
            if date_s is not None and t_s is not None:
                self.errorWrite("touch: cannot specify times from more than one source\n" + _TRY)
                self.exit_code = 1
                return
            if ref is not None and t_s is not None:
                self.errorWrite("touch: cannot specify times from more than one source\n" + _TRY)
                self.exit_code = 1
                return
            if ref is not None:
                rp = self.fs.resolve_path(ref, self.cwd)
                rn = None
                try:
                    rn = self.fs.getfile(rp)
                except Exception:
                    pass
                if rn is None:
                    self.errorWrite(f"touch: failed to get attributes of '{ref}': No such file or directory\n")
                    self.exit_code = 1
                    return
                rt = _fv().times(self.fs, rp, rn)
                when = {"a": rt["a"], "m": rt["m"]}
                if date_s is not None:  # -r + -d: the date is relative to the reference... rare; use the date
                    ts = _parse_d(date_s)
                    if ts is None:
                        self.errorWrite(f"touch: invalid date format '{date_s}'\n")
                        self.exit_code = 1
                        return
                    when = {"a": _tup(ts), "m": _tup(ts)}
            elif date_s is not None:
                ts = _parse_d(date_s)
                if ts is None:
                    self.errorWrite(f"touch: invalid date format '{date_s}'\n")
                    self.exit_code = 1
                    return
                when = {"a": _tup(ts), "m": _tup(ts)}
            elif t_s is not None:
                ts = _parse_t(t_s)
                if ts is None:
                    self.errorWrite(f"touch: invalid date format '{t_s}'\n")
                    self.exit_code = 1
                    return
                when = {"a": (int(ts), 0), "m": (int(ts), 0)}
            if not args:
                self.errorWrite("touch: missing file operand\n" + _TRY)
                self.exit_code = 1
                return
            if not only_a and not only_m:
                only_a = only_m = True
            for f in args:
                if f == "-":
                    continue
                p = self.fs.resolve_path(f, self.cwd)
                n = None
                try:
                    n = self.fs.getfile(p)
                except Exception:
                    n = None
                if n is None:
                    if nocreate:
                        continue
                    par = posixpath.dirname(p)
                    pn = None
                    try:
                        pn = self.fs.getfile(par)
                    except Exception:
                        pass
                    if pn is None or pn[F.A_TYPE] != F.T_DIR:
                        why = "No such file or directory" if pn is None else "Not a directory"
                        self.errorWrite(f"touch: cannot touch '{f}': {why}\n")
                        self.exit_code = 1
                        continue
                    if f.endswith("/"):
                        self.errorWrite(f"touch: setting times of '{f}': No such file or directory\n")
                        self.exit_code = 1
                        continue
                    if not self.fs.perm(p, "c") or any(p.startswith(sp) for sp in getattr(cfs.fs, "SPECIAL_PATHS", [])):
                        self.errorWrite(f"touch: cannot touch '{f}': Permission denied\n")
                        self.exit_code = 1
                        continue
                    try:
                        self.fs.mkfile(p, self.user["uid"], self.user["gid"], 0, 33188)
                    except Exception:
                        self.errorWrite(f"touch: cannot touch '{f}': Permission denied\n")
                        self.exit_code = 1
                        continue
                    n = self.fs.getfile(p)
                    if n is None:
                        continue
                    if when is None:
                        continue
                else:
                    uid = int(self.user.get("uid", 1000)) if isinstance(self.user, dict) else 1000
                    owner = int(n[F.A_UID] or 0) == uid
                    if when is not None and uid != 0 and not owner:
                        self.errorWrite(f"touch: setting times of '{f}': Operation not permitted\n")
                        self.exit_code = 1
                        continue
                    if when is None and uid != 0 and not owner and not self.fs.perm(p, "w"):
                        self.errorWrite(f"touch: cannot touch '{f}': Permission denied\n")
                        self.exit_code = 1
                        continue
                now = _now()
                kw = {"c": now}
                if only_a:
                    kw["a"] = when["a"] if when else now
                if only_m:
                    kw["m"] = when["m"] if when else now
                set_times(self.fs, p, n, **kw)

    for k in ("touch", "/bin/touch", "/usr/bin/touch"):
        cfs.commands[k] = Command_touch
        commands[k] = Command_touch
    try:
        from cowrie.commands import __init__ as _ci  # noqa: F401
    except Exception:
        pass


def _install():
    _install_times()
    _install_fs()
    _install_cp()
    _install_touch()


try:
    _install()
except Exception:
    try:
        from twisted.internet import reactor

        reactor.callWhenRunning(_install)
    except Exception:
        pass
