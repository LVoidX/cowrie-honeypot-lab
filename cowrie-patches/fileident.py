"""lab realism patch (2026-12-10): one identity per file + a real `hostname`.

Audit finding 1a: /bin -> usr/bin, yet `stat -c %i /bin/hostname` and `/usr/bin/hostname` gave different
inodes and `file` different BuildIDs (while sha256sum matched). Here `stat` and `file` (the sysextra
implementations, subclassed) look every operand up by its symlink-resolved path, inode numbers come from the
single shared function fmtcmds._ino (sysextra's own _ino is re-pointed to it), and `file` takes the BuildID
from the real ELF note when the node is backed by a real Debian binary, else from the resolved path.

Audit finding 1b: stock `hostname` answered every option with "you must be root to change the host name".
Command_hostname here is Debian's hostname 3.23+nmu1 (-f -s -d -i -I -A -a -y -V --help, set only as root).

Installed as src/cowrie/commands/fileident.py; must come AFTER sysextra in command_modules (and before netfw)."""

from __future__ import annotations

import hashlib
import inspect
import posixpath
import re

from cowrie.commands import sysextra as _sx
from cowrie.shell import fs as F
from cowrie.shell.command import HoneyPotCommand

commands = {}

_CUR_FS = [None]


# ------------------------------------------------------------------------------------------- path identity
def _lnode(fs, path):
    try:
        return fs.getfile(path, follow_symlinks=False)
    except Exception:
        return None


def _link_target(fs, linkpath: str, tgt: str) -> str:
    """Where a link points, resolved the same way the patched fs.getfile does (relink patch: an existing
    root-relative path first, then relative to the link's own folder)."""
    if tgt.startswith("/"):
        return posixpath.normpath(tgt)
    root_rel = posixpath.normpath("/" + tgt)
    rel = posixpath.normpath(posixpath.join(posixpath.dirname(linkpath), tgt))
    try:
        if fs.exists(rel):
            return rel if not fs.exists(root_rel) else root_rel
    except Exception:
        pass
    return root_rel


def canon(fs, path: str, follow_last: bool, _depth: int = 0) -> str:
    """Resolve symlinks in every directory component (and in the last one when follow_last)."""
    if _depth > 40 or not path.startswith("/"):
        return path
    parts = [p for p in path.split("/") if p not in ("", ".")]
    cur = "/"
    for i, part in enumerate(parts):
        if part == "..":
            cur = posixpath.dirname(cur) or "/"
            continue
        nxt = posixpath.join(cur, part)
        last = i == len(parts) - 1
        if last and not follow_last:
            cur = nxt
            break
        n = _lnode(fs, nxt)
        if n is not None and n[F.A_TYPE] == F.T_LINK and n[F.A_TARGET]:
            nxt = canon(fs, _link_target(fs, nxt, n[F.A_TARGET]), True, _depth + 1)
        cur = nxt
    return cur


def shared_ino(path: str, fs=None, follow: bool = False) -> int:
    """The one inode function: fmtcmds._ino (the same one `ls -i` uses), given the fs when it takes one."""
    from cowrie.commands import fmtcmds

    f = fmtcmds._ino
    fs = fs if fs is not None else _CUR_FS[0]
    try:
        params = inspect.signature(f).parameters
    except (TypeError, ValueError):
        params = {}
    kw = {"follow": follow} if "follow" in params else {}
    if fs is not None and "fs" in params:
        return f(path, fs=fs, **kw)
    return f(path, **kw)


# sysextra's stat calls its module-level _ino(p) with our resolved p: route it to the shared function.
_sx._ino = shared_ino


def _flag_in(args, letter: str, longname: str, arg_opts: str) -> bool:
    for a in args:
        if a == "--":
            break
        if a == longname:
            return True
        if a.startswith("-") and not a.startswith("--") and len(a) > 1:
            for ch in a[1:]:
                if ch == letter:
                    return True
                if ch in arg_opts:
                    break
    return False


class Command_stat(_sx.Command_stat):
    def ap(self, p: str) -> str:
        full = super().ap(p)
        return canon(self.fs, full, getattr(self, "_deref", False) or p.endswith("/"))

    # round 9 (audit 6): one timestamp model (fsview.times: birth <= modify <= change, same ns as ls/find/python),
    # real directory sizes (ls shows 20480 for a big dir, stat must too)
    def ts(self, n, path, which):
        from cowrie.commands import fsview
        return fsview.times(self.fs, path, n)[which]

    def _sz(self, n):
        from cowrie.commands import fsview
        return fsview.size(n), fsview.blocks(n)

    def run(self):
        _CUR_FS[0] = self.fs
        self._deref = _flag_in(self.args, "L", "--dereference", "c")
        args = [a for a in self.args]
        plain = not any(a.startswith(("-c", "--format", "--printf", "-f", "--file-system", "-t", "--terse", "--help",
                                      "--version")) or (a.startswith("-") and not a.startswith("--") and
                                                       any(ch in a[1:] for ch in "cft")) for a in args if a != "--")
        if not plain:
            return _sx.Command_stat.run(self)
        names = []
        dd = False
        for a in args:
            if dd or not a.startswith("-") or a == "-":
                names.append(a)
            elif a == "--":
                dd = True
            elif a in ("-L", "--dereference"):
                pass
            elif a.startswith("--cached"):
                pass
            else:
                return _sx.Command_stat.run(self)
        if not names:
            return _sx.Command_stat.run(self)
        for nm in names:
            p = self.ap(nm)
            n = self.node(p, follow=self._deref)
            if n is None:
                self.errorWrite(f"stat: cannot statx '{nm}': No such file or directory\n")
                self.exit_code = 1
                continue
            size, blocks = self._sz(n)
            typ = self.FT.get(n[F.A_TYPE], "regular file")
            if n[F.A_TYPE] == F.T_FILE and size == 0:
                typ = "regular empty file"
            from cowrie.commands import fsview
            links = fsview.nlink(n)
            nameline = f"{nm} -> {n[F.A_TARGET]}" if n[F.A_TYPE] == F.T_LINK else nm
            ino = shared_ino(p, self.fs, follow=n[F.A_TYPE] != F.T_LINK)
            uid, gid = n[F.A_UID], n[F.A_GID]
            mnt = self.mnt(p)
            self.write(f"  File: {nameline}\n  Size: {size:<10}\tBlocks: {blocks:<10} IO Block: 4096   {typ}\n"
                       f"Device: {mnt[1]},{mnt[2]}\tInode: {ino:<10}  Links: " + _sx._devlinks(p, n, links) + "\n"
                       f"Access: ({n[F.A_MODE] & 0o7777:04o}/{self.modestr(n)})  Uid: ({uid:5d}/{self.uname(uid):>8})   "
                       f"Gid: ({gid:5d}/{self.gname(gid):>8})\n"
                       f"Access: {self.tfmt(n, p, 'a')}\nModify: {self.tfmt(n, p, 'm')}\nChange: {self.tfmt(n, p, 'c')}\n"
                       f" Birth: {self.tfmt(n, p, 'b')}\n")

    def format(self, fmt, nm, p, n, escapes) -> str:
        size, blocks = self._sz(n)
        from cowrie.commands import fsview
        T = fsview.times(self.fs, p, n)
        fix = {"s": str(size), "b": str(blocks), "h": str(fsview.nlink(n)),
               "X": str(T["a"][0]), "Y": str(T["m"][0]), "Z": str(T["c"][0]), "W": str(T["b"][0])}

        def sub(m):
            k = m.group(2)
            return "\x00HH" + k + "\x00" if k in fix and m.group(1) == "" else m.group(0)
        raw = fmt.replace("%%", "\x00PCT\x00")
        raw = re.sub(r"%([-+ #0-9]*)([sbhXYZW])", sub, raw)
        out = _sx.Command_stat.format(self, raw.replace("\x00PCT\x00", "%%"), nm, p, n, escapes)
        return re.sub("\x00HH(.)\x00", lambda m: fix[m.group(1)], out)


_GNU_NOTE = re.compile(rb"\x04\x00\x00\x00\x14\x00\x00\x00\x03\x00\x00\x00GNU\x00(.{20})", re.S)


class Command_file(_sx.Command_file):
    def run(self):
        _CUR_FS[0] = self.fs
        self._deref = _flag_in(self.args, "L", "--dereference", "fFmeP")
        return super().run()

    def ap(self, p: str) -> str:
        full = super().ap(p)
        return canon(self.fs, full, getattr(self, "_deref", False) or p.endswith("/"))

    def build_id(self, path: str) -> str:
        real = canon(self.fs, path, True)
        try:
            n = self.fs.getfile(real, follow_symlinks=True)
        except Exception:
            n = None
        if n is not None and len(n) > F.A_REALFILE and n[F.A_REALFILE]:
            data = self.read(real) or b""
            if data[:4] == b"\x7fELF":
                m = _GNU_NOTE.search(data[:65536]) or _GNU_NOTE.search(data)
                if m:
                    return m.group(1).hex()
                return hashlib.sha1(data).hexdigest()
        return hashlib.sha1(("buildid:" + real).encode("utf-8", "replace")).hexdigest()

    def elf(self, path: str, mode: int):
        d, mime = super().elf(path, mode)
        bid = self.build_id(path)
        d = re.sub(r"BuildID\[sha1\]=[0-9a-f]+", f"BuildID[sha1]={bid}", d)
        return d, mime


for _n in ("stat", "file"):
    _c = Command_stat if _n == "stat" else Command_file
    commands[_n] = _c
    commands[f"/usr/bin/{_n}"] = _c
    commands[f"/bin/{_n}"] = _c


# ------------------------------------------------------------------------------------------- hostname
HOSTNAME_USAGE = """Usage: hostname [-b] {hostname|-F file}         set host name (from file)
       hostname [-a|-A|-d|-f|-i|-I|-s|-y]       display formatted name
       hostname                                 display host name

       {yp,nis,}domainname {nisdomain|-F file}  set NIS domain name (from file)
       {yp,nis,}domainname                      display NIS domain name

       dnsdomainname                            display dns domain name

       hostname -V|--version|-h|--help          print info and exit

Program name:
       {yp,nis,}domainname=hostname -y
       dnsdomainname=hostname -d

Program options:
    -a, --alias            alias names
    -A, --all-fqdns        all long host names (FQDNs)
    -b, --boot             set default hostname if none available
    -d, --domain           DNS domain name
    -f, --fqdn, --long     long host name (FQDN)
    -F, --file             read host name or NIS domain name from given file
    -i, --ip-address       addresses for the host name
    -I, --all-ip-addresses all addresses for the host
    -s, --short            short host name
    -y, --yp, --nis        NIS/YP domain name

Description:
   This command can get or set the host name or the NIS domain name. You can
   also get the DNS domain or the FQDN (fully qualified domain name).
   Unless you are using bind or NIS for host lookups you can change the
   FQDN (Fully Qualified Domain Name) and the DNS domain name (which is
   part of the FQDN) in the /etc/hosts file.
"""
_LONG = {"--alias": "a", "--all-fqdns": "A", "--boot": "b", "--domain": "d", "--fqdn": "f", "--long": "f",
         "--file": "F", "--ip-address": "i", "--all-ip-addresses": "I", "--short": "s", "--yp": "y", "--nis": "y",
         "--version": "V", "--help": "h"}
ETH0_ADDR = "10.0.3.158"  # = what `ip a` / ifconfig show for eth0


class Command_hostname(HoneyPotCommand):
    def _hosts(self):
        try:
            txt = bytes(self.fs.file_contents("/etc/hosts") or b"").decode("utf-8", "replace")
        except Exception:
            txt = ""
        rows = []
        for ln in txt.splitlines():
            ln = ln.split("#", 1)[0].split()
            if len(ln) >= 2:
                rows.append((ln[0], ln[1:]))
        return rows

    def _lookup(self, host):
        """-> (canonical name, aliases, [addresses]) the way glibc reads /etc/hosts (first match wins)"""
        for addr, names in self._hosts():
            if host in names and ":" not in addr:
                addrs = [a for a, ns in self._hosts() if host in ns and ":" not in a]
                return names[0], names[1:], addrs
        return host, [], []

    def _is_root(self) -> bool:
        try:
            return int(self.user.get("uid", 1)) == 0
        except Exception:
            return False

    def call(self) -> None:
        host = str(self.protocol.hostname)
        mode = None
        setfile = None
        newname = None
        args = list(self.args)
        i = 0
        while i < len(args):
            a = args[i]
            i += 1
            if a == "--":
                newname = args[i] if i < len(args) else None
                break
            if a.startswith("--"):
                key = a.split("=", 1)[0]
                cands = [k for k in _LONG if k.startswith(key)]
                if key in _LONG:
                    cands = [key]
                if len(cands) != 1:
                    msg = "unrecognized" if not cands else "ambiguous"
                    self.errorWrite(f"hostname: {msg} option '{a}'\n" + HOSTNAME_USAGE)
                    self.exit_code = 1
                    return
                o = _LONG[cands[0]]
                if o == "F":
                    if "=" in a:
                        setfile = a.split("=", 1)[1]
                    elif i < len(args):
                        setfile = args[i]
                        i += 1
                    else:
                        self.errorWrite(f"hostname: option '{a}' requires an argument\n" + HOSTNAME_USAGE)
                        self.exit_code = 1
                        return
                else:
                    mode = o
                continue
            if a.startswith("-") and len(a) > 1:
                j = 1
                while j < len(a):
                    ch = a[j]
                    j += 1
                    if ch == "F":
                        if j < len(a):
                            setfile = a[j:]
                        elif i < len(args):
                            setfile = args[i]
                            i += 1
                        else:
                            self.errorWrite("hostname: option requires an argument -- 'F'\n" + HOSTNAME_USAGE)
                            self.exit_code = 1
                            return
                        break
                    if ch not in "aAbdfhiIsVy?":
                        self.errorWrite(f"hostname: invalid option -- '{ch}'\n" + HOSTNAME_USAGE)
                        self.exit_code = 1
                        return
                    mode = "h" if ch == "?" else ch
                continue
            newname = a
        if mode == "V":
            self.write("hostname 3.23+nmu1\n")
            return
        if mode == "h":
            self.write(HOSTNAME_USAGE)
            return
        if setfile is not None or (newname is not None and mode in (None, "b")):
            if not self._is_root():
                self.errorWrite("hostname: you must be root to change the host name\n")
                self.exit_code = 1
                return
            if setfile is not None:
                try:
                    p = self.fs.resolve_path(setfile, self.cwd)
                    data = bytes(self.fs.file_contents(p) or b"").decode("utf-8", "replace")
                except Exception:
                    self.errorWrite(f"hostname: {setfile}: No such file or directory\n")
                    self.exit_code = 1
                    return
                names = [ln.strip() for ln in data.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
                if not names:
                    return
                newname = names[0]
            if len(newname) > 64 or not re.match(r"^[A-Za-z0-9][A-Za-z0-9.-]*$", newname):
                self.errorWrite("hostname: the specified hostname is invalid\n")
                self.exit_code = 1
                return
            self.protocol.hostname = newname
            return
        if mode == "y":
            self.errorWrite("hostname: Local domain name not set\n")
            self.exit_code = 1
            return
        short = host.split(".", 1)[0]
        fqdn, aliases, addrs = self._lookup(short)
        if "." not in fqdn and "." in host:
            fqdn = host
        if mode in (None, "b"):
            self.write(host + "\n")
        elif mode == "s":
            self.write(short + "\n")
        elif mode == "f":
            self.write(fqdn + "\n")
        elif mode == "d":
            self.write((fqdn.split(".", 1)[1] if "." in fqdn else "") + "\n")
        elif mode == "a":
            self.write(" ".join(aliases) + "\n")
        elif mode == "i":
            if not addrs:
                self.errorWrite("hostname: Name or service not known\n")
                self.exit_code = 1
                return
            self.write(" ".join(addrs) + "\n")
        elif mode == "I":
            self.write(ETH0_ADDR + " \n")
        elif mode == "A":
            self.write("\n")  # no PTR record for the private address via 8.8.8.8


for _p in ("hostname", "/bin/hostname", "/usr/bin/hostname"):
    commands[_p] = Command_hostname
