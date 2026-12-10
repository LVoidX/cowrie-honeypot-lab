"""Cowrie realism patch (2026-12-10): enforce Unix file permissions for non-root users (a blind audit saw a non-root
user list /root and cat mode-600 root files).
Mechanism (central, not per command):
- HoneyPotFilesystem.perm_check(path, user, want): owner/group/other rwx evaluation (supplementary groups read from the
  fake /etc/group), search (x) needed on every parent directory, create/delete need w+x on the parent, sticky bit honoured.
  Root (uid 0) always passes. HoneyPotFilesystem.perm() is the always-True variant used by root sessions.
- ActorFS: a thin per-command wrapper around the session fs, installed by HoneyPotCommand.__init__ for non-root users. It makes
  exists/getfile/isdir/... fail on unsearchable paths, file_contents/get_path/listdir fail on unreadable ones, and remembers the
  path. HoneyPotCommand.errorWrite then turns the command's own "No such file or directory" line for that path into
  "Permission denied", so cat/head/tail/grep/wc/cut/sed/awk/base64/dd/md5sum/... keep their exact GNU wording and exit codes.
- Explicit checks where the GNU wording differs: ls (cannot open directory), cd, touch, mkdir, rmdir, rm, cp, mv, tee, chmod,
  find, shell redirections (< > >>), glob expansion and tab completion (no names from unreadable directories).
- sudo now really runs the command as root (pp.run_as); before, the inner command inherited the caller's identity.
- groups: validates the user against /etc/passwd instead of /etc/shadow (shadow is unreadable for normal users now).
Run on the honeypot as user cowrie, from /home/cowrie/cowrie:  cowrie-env/bin/python patches/perms.py
Idempotent (marker per file). Re-apply after every Cowrie update, then restart cowrie."""
import pathlib
import sys

MARK = "# lab realism patch: perms"
failed = False
APPEND = object()


def patch(path, edits):
    global failed
    p = pathlib.Path(path)
    s = p.read_text()
    if MARK in s:
        print(f"{path}: already patched")
        return
    for old, new in edits:
        if old is APPEND:
            s = s.rstrip("\n") + "\n" + new
            continue
        if s.count(old) != 1:
            print(f"{path}: anchor not found once: {old[:70]!r}")
            failed = True
            return
        s = s.replace(old, new)
    s = s.rstrip("\n") + "\n" + MARK + "\n"
    p.write_text(s)
    print(f"{path}: patched")


C = "src/cowrie/commands/"
S = "src/cowrie/shell/"

# ---------------------------------------------------------------- core: fs.py
FS_METHODS = '''    # lab realism patch: perms (core)
    def perm(self, path: str, want: str = "") -> bool:
        # root sessions use the plain filesystem: everything is allowed
        return True

    def _user_gids(self, user: dict) -> set:
        gids = {user.get("gid")}
        name = user.get("username")
        try:
            data = self.file_contents("/etc/group").decode("utf-8", "replace")
        except Exception:
            return gids
        for line in data.splitlines():
            parts = line.split(":")
            if len(parts) >= 4 and name and name in parts[3].split(","):
                try:
                    gids.add(int(parts[2]))
                except ValueError:
                    pass
        return gids

    def _bit_ok(self, node: Node, user: dict, bit: int) -> bool:
        mode = node[A_MODE]
        if node[A_UID] == user.get("uid"):
            shift = 6
        elif node[A_GID] in self._user_gids(user):
            shift = 3
        else:
            shift = 0
        return bool((mode >> shift) & bit)

    def perm_check(self, path: str, user: dict, want: str = "") -> bool:
        # want: "" = may the path be reached (search permission on every parent directory)
        #       r / w / x = that access to the final node, c = create an entry, d = remove an entry
        # A missing final node passes (the caller reports ENOENT itself); root passes everything.
        if not user or user.get("uid", 0) == 0:
            return True
        parts = [p for p in path.split("/") if p]
        for i in range(len(parts)):
            node = self.getfile("/" + "/".join(parts[:i]))
            if node is None:
                return True
            if node[A_TYPE] == T_DIR and not self._bit_ok(node, user, 1):
                return False
        if not want or not parts:
            return True
        if want in ("c", "d"):
            parent = self.getfile("/" + "/".join(parts[:-1]))
            if parent is None:
                return True
            if want == "d" and self.getfile(path, follow_symlinks=False) is None:
                return True
            if not (self._bit_ok(parent, user, 2) and self._bit_ok(parent, user, 1)):
                return False
            if want == "d" and parent[A_MODE] & 0o1000:
                node = self.getfile(path, follow_symlinks=False)
                if user.get("uid") not in (node[A_UID], parent[A_UID]):
                    return False
            return True
        node = self.getfile(path)
        if node is None:
            return True
        return self._bit_ok(node, user, {"r": 4, "w": 2, "x": 1}[want])

'''

ACTORFS = '''

# lab realism patch: perms (ActorFS)
class ActorFS:
    # The session filesystem as one non-root command sees it: lookups through unsearchable
    # directories fail and unreadable files / directories cannot be read. Every denied path is
    # remembered so the command's own "No such file or directory" line becomes "Permission denied".

    def __init__(self, real, user):
        self._fs = real
        self.user = user
        self.denied = []

    def __getattr__(self, name):
        if name.startswith("__") or name in ("_fs", "user", "denied"):
            raise AttributeError(name)
        return getattr(self._fs, name)

    def perm(self, path, want=""):
        return self._fs.perm_check(path, self.user, want)

    def _reach(self, path):
        if self._fs.perm_check(path, self.user, ""):
            return True
        self.denied.append(path)
        return False

    def exists(self, path):
        return self._reach(path) and self._fs.exists(path)

    def lexists(self, path):
        return self._reach(path) and self._fs.lexists(path)

    def isdir(self, path):
        return self._reach(path) and self._fs.isdir(path)

    def isfile(self, path):
        return self._reach(path) and self._fs.isfile(path)

    def islink(self, path):
        return self._reach(path) and self._fs.islink(path)

    def getfile(self, path, follow_symlinks=True):
        if not self._reach(path):
            return None
        return self._fs.getfile(path, follow_symlinks=follow_symlinks)

    def file_contents(self, target):
        path = self._fs.resolve_path(target, posixpath.dirname(target))
        if not self._fs.perm_check(path, self.user, "r"):
            self.denied.append(path)
            raise FileNotFound
        return self._fs.file_contents(target)

    def get_path(self, path, follow_symlinks=True):
        if not self._fs.perm_check(path, self.user, "r"):
            self.denied.append(path)
            raise FileNotFound
        return self._fs.get_path(path, follow_symlinks=follow_symlinks)

    def listdir(self, path):
        if not self._fs.perm_check(path, self.user, "r"):
            self.denied.append(path)
            raise FileNotFound
        return self._fs.listdir(path)
'''

patch(S + "fs.py", [
    ("    def is_executable(self, path: str, uid: int, gid: int) -> bool:",
     FS_METHODS + "    def is_executable(self, path: str, uid: int, gid: int) -> bool:"),
    (APPEND, ACTORFS),
])

# ---------------------------------------------------------------- command.py
patch(S + "command.py", [
    ('''        self.fs = self.protocol.fs
        self.data: bytes = b""  # output data''',
     '''        self.fs = self.protocol.fs
        # lab realism patch: perms: sudo runs its command as another identity; non-root commands get a permission-aware fs
        _run_as = getattr(pp, "run_as", None)
        if _run_as:
            self.user.update(_run_as)
        if self.user.get("uid") not in (0, None):
            from cowrie.shell.fs import ActorFS

            self.fs = ActorFS(self.protocol.fs, self.user)
        self.data: bytes = b""  # output data'''),
    ('''        self.errorWritefn(data.encode("utf8"))''',
     '''        _denied = getattr(getattr(self, "fs", None), "denied", None)
        if _denied and "No such file or directory" in data:
            # lab realism patch: perms: the path exists but may not be reached / read
            _bases = [posixpath.basename(p.rstrip("/")) for p in _denied]
            _bases = [b for b in _bases if b]
            data = "\\n".join(
                ln.replace("No such file or directory", "Permission denied")
                if "No such file or directory" in ln and any(b in ln for b in _bases)
                else ln
                for ln in data.split("\\n")
            )
        self.errorWritefn(data.encode("utf8"))'''),
])

# ---------------------------------------------------------------- sudo.py: really run as root
patch(C + "sudo.py", [
    ('''    def start(self) -> None:
        start_value = None''',
     '''    def _sudo_identity(self, optlist):
        ident = {"uid": 0, "gid": 0, "username": "root", "home": "/root"}
        for o, a in optlist:
            if o == "-u" and a not in ("root", "#0", "0"):
                try:
                    from cowrie.shell import pwd as _pwd

                    pw = _pwd.Passwd().getpwnam(a)
                    ident = {
                        "uid": pw["pw_uid"],
                        "gid": pw["pw_gid"],
                        "username": pw["pw_name"],
                        "home": pw["pw_dir"],
                    }
                except Exception:
                    pass
        return ident

    def start(self) -> None:
        start_value = None'''),
    ('''                pp.stdin_from_pipe = self.pp.stdin_from_pipe
                self.exec_command(pp, cmdclass, *parsed_arguments[1:])''',
     '''                pp.stdin_from_pipe = self.pp.stdin_from_pipe
                pp.run_as = self._sudo_identity(optlist)
                self.exec_command(pp, cmdclass, *parsed_arguments[1:])'''),
])

# ---------------------------------------------------------------- commands/fs.py: cd cp mv touch
patch(C + "fs.py", [
    ('''        # cd is a builtin: it changes the running shell's directory, not this
        # command process's own.''',
     '''        if not self.fs.perm(newpath, "x"):
            self.errorWrite(
                f"{self.shell.error_prefix()}cd: {pname}: Permission denied\\n"
            )
            self.exit_code = 1
            return
        # cd is a builtin: it changes the running shell's directory, not this
        # command process's own.'''),
    ('''            s = copy.deepcopy(self.fs.getfile(resolv(src)))''',
     '''            if not self.fs.perm(resolv(src), "r"):
                self.errorWrite(f"cp: cannot open '{src}' for reading: Permission denied\\n")
                self.exit_code = 1
                continue
            _tgt = (
                posixpath.join(resolv(dest), posixpath.basename(src))
                if isdir
                else resolv(dest)
            )
            if not self.fs.perm(_tgt, "w" if self.fs.exists(_tgt) else "c"):
                _shown = posixpath.join(dest, posixpath.basename(src)) if isdir else dest
                self.errorWrite(f"cp: cannot create regular file '{_shown}': Permission denied\\n")
                self.exit_code = 1
                continue
            s = copy.deepcopy(self.fs.getfile(resolv(src)))
            s[fs.A_UID] = self.user["uid"]
            s[fs.A_GID] = self.user["gid"]'''),
    ('''            self.fs.rename(srcpath, destpath)''',
     '''            if not self.fs.perm(srcpath, "d") or not self.fs.perm(destpath, "c"):
                _shown = (
                    posixpath.join(dest, posixpath.basename(src)) if isdir else dest
                )
                self.errorWrite(
                    f"mv: cannot move '{src}' to '{_shown}': Permission denied\\n"
                )
                self.exit_code = 1
                continue
            self.fs.rename(srcpath, destpath)'''),
    ('''            if self.fs.exists(pname):
                # FIXME: modify the timestamp here
                continue''',
     '''            if self.fs.exists(pname):
                # FIXME: modify the timestamp here
                if not self.fs.perm(pname, "w"):
                    self.errorWrite(f"touch: cannot touch '{f}': Permission denied\\n")
                    self.exit_code = 1
                continue
            if not self.fs.perm(pname, "c"):
                self.errorWrite(f"touch: cannot touch '{f}': Permission denied\\n")
                self.exit_code = 1
                continue'''),
])

# ---------------------------------------------------------------- ls
p = pathlib.Path(C + "ls.py")
s = p.read_text()
if MARK in s:
    print(C + "ls.py: already patched")
else:
    anchor = '''            if self.protocol.fs.isdir(path) and not self.showDirectories:
                files = self.protocol.fs.get_path(path)[:]'''
    if s.count(anchor) != 1:
        print("ls.py: anchor not found once")
        failed = True
    else:
        s = s.replace(anchor, '''            if self.protocol.fs.isdir(path) and not self.showDirectories:
                if not self.protocol.fs.perm(path, "r"):
                    self.errorWrite(
                        f"ls: cannot open directory '{name}': Permission denied\\n"
                    )
                    self.exit_code = 2
                    return
                files = self.protocol.fs.get_path(path)[:]''')
        s = s.replace("self.protocol.fs", "self.fs")
        p.write_text(s.rstrip("\n") + "\n" + MARK + "\n")
        print(C + "ls.py: patched")

# ---------------------------------------------------------------- rm / rmdir / mkdir / tee / chmod / groups / dd / find
patch(C + "rm.py", [
    ('''            pname = self.fs.resolve_path(f, self.cwd)
            node = self.fs.getfile(pname, follow_symlinks=False)''',
     '''            pname = self.fs.resolve_path(f, self.cwd)
            if not self.fs.perm(pname, ""):
                self.errorWrite(f"rm: cannot remove '{f}': Permission denied\\n")
                self.exit_code = 1
                continue
            node = self.fs.getfile(pname, follow_symlinks=False)'''),
    ('''            self.fs.remove(pname)''',
     '''            if not self.fs.perm(pname, "d"):
                self.errorWrite(f"rm: cannot remove '{f}': Permission denied\\n")
                self.exit_code = 1
                continue
            self.fs.remove(pname)'''),
])

patch(C + "mkdir.py", [
    ('''            return self.fail(name, "File exists")
        try:
            self.fs.mkdir(''',
     '''            return self.fail(name, "File exists")
        if not self.fs.perm(path, "c"):
            return self.fail(name, "Permission denied")
        try:
            self.fs.mkdir('''),
    ('''            pname = self.fs.resolve_path(f, self.cwd)
            try:
                if len(self.fs.get_path(pname)):''',
     '''            pname = self.fs.resolve_path(f, self.cwd)
            if not self.fs.perm(pname, "d"):
                self.errorWrite(f"rmdir: failed to remove '{f}': Permission denied\\n")
                self.exit_code = 1
                continue
            try:
                if len(self.fs.get_path(pname)):'''),
])

patch(C + "tee.py", [
    ('''            try:
                self.fs.mkfile(pname, self.user["uid"], self.user["gid"], 0, 0o644)''',
     '''            if not self.fs.perm(pname, "w" if self.fs.exists(pname) else "c"):
                self.errorWrite(f"tee: {arg}: Permission denied\\n")
                self.exit_code = 1
                continue
            try:
                self.fs.mkfile(pname, self.user["uid"], self.user["gid"], 0, 0o644)'''),
])

patch(C + "chmod.py", [
    ('''        node = self.fs.getfile(path)
        if node is None:
            return
        current =''',
     '''        node = self.fs.getfile(path)
        if node is None:
            return
        if self.user["uid"] != 0 and node[fs.A_UID] != self.user["uid"]:
            self.errorWrite(
                f"chmod: changing permissions of '{file}': Operation not permitted\\n"
            )
            self.exit_code = 1
            return
        current ='''),
])

patch(C + "coreutils_extra.py", [
    ("""                except Exception:
                    chunks.append((f, b""))""",
     """                except Exception:
                    self.errorWrite(f"{self.cmd_name}: {f}: No such file or directory\\n")
                    self.exit_code = 1"""),
])

patch(C + "groups.py", [
    ('''self.fs.file_contents("/etc/shadow")''', '''self.fs.file_contents("/etc/passwd")'''),
])

patch(C + "dd.py", [
    ('''self.errorWrite(f"dd: {iname}: No such file or directory\\n")''',
     '''self.errorWrite(f"dd: failed to open '{iname}': No such file or directory\\n")'''),
])

patch(C + "find.py", [
    ('''        start = self.fs.getfile(self.start_path, follow_symlinks=False)
        if start is not None:
            self.find_recursive(self.start_path, start, 0)''',
     '''        start = self.fs.getfile(self.start_path, follow_symlinks=False)
        if start is None and not self.fs.perm(self.start_path, ""):
            self.errorWrite(f"find: '{self.start_path}': Permission denied\\n")
            self.exit_code = 1
        if start is not None:
            self.find_recursive(self.start_path, start, 0)'''),
    ('''            if node[A_TYPE] == T_DIR:
                for child in node[A_CONTENTS]:''',
     '''            if node[A_TYPE] == T_DIR and not self.fs.perm(path, "r"):
                self.errorWrite(f"find: '{path}': Permission denied\\n")
                self.exit_code = 1
                return
            if node[A_TYPE] == T_DIR:
                for child in node[A_CONTENTS]:'''),
])

# ---------------------------------------------------------------- shell: redirections, tab completion, glob
patch(S + "pipe.py", [
    ('''        path: str = self.protocol.fs.resolve_path(target, self.cwd)
        if not self.protocol.fs.exists(path):''',
     '''        path: str = self.protocol.fs.resolve_path(target, self.cwd)
        if not self.protocol.fs.perm_check(path, self.user, "r"):
            self._emit_redirection_error(
                f"{self.error_prefix}{target}: Permission denied\\n"
            )
            return None
        if not self.protocol.fs.exists(path):'''),
    ('''        p = self.protocol.fs.getfile(outfile)
        if outfile == "/dev/null":''',
     '''        p = self.protocol.fs.getfile(outfile)
        if outfile != "/dev/null" and not self.protocol.fs.perm_check(
            outfile, self.user, "w" if p else "c"
        ):
            self._emit_redirection_error(
                f"{self.error_prefix}{target}: Permission denied\\n"
            )
            return None
        if outfile == "/dev/null":'''),
])

patch(S + "honeypot.py", [
    ('''        if not self.protocol.fs.exists(r):
            return

        files = []''',
     '''        if not self.protocol.fs.exists(r):
            return
        if not self.protocol.fs.perm_check(r, self.user, "r"):
            return

        files = []'''),
])

patch(S + "bashparse.py", [
    ('''        if fs is None:
            return []

        def is_glob(comp):''',
     '''        if fs is None:
            return []
        _usr = getattr(self.context, "user", None)

        def _pc(p, w):
            return fs.perm_check(p, _usr, w) if hasattr(fs, "perm_check") else True

        def is_glob(comp):'''),
    ('''if text in ("", ".", "..") or fs.exists(rp):''',
     '''if text in ("", ".", "..") or (fs.exists(rp) and _pc(rp, "")):'''),
    ('''names = fs.listdir(real) if fs.isdir(real) else []''',
     '''names = fs.listdir(real) if fs.isdir(real) and _pc(real, "r") else []'''),
])

sys.exit(1 if failed else 0)
