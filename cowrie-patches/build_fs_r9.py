# Round 9 (blind audit 6) part of build_fs.py - exec'd by build_fs.py after persona.py, in its namespace
# (node, put, mkdir, remove, walk, DEBINFO, SRC, HONEYFS, _apt_ev, T_BORG, ... are build_fs/persona globals).
# Files that had a size but no bytes get real contents, so cat/md5sum/zcat/gzip -t/tar agree with ls/stat:
#  * /var/backups: dpkg-db-backup's real rotation of /var/lib/dpkg/status (cp -p + savelog -c 7): .0 = status, .N.gz =
#    the status as it was before each of the last apt runs (versions taken back per apt history), gzip -9 with the
#    original file name + mtime in the header; diversions/statoverride/arch copies; apt.extended_states.*;
#    alternatives.tar.0 = tar of /var/lib/dpkg/alternatives
#  * /var/lib/dpkg: status-old, diversions(-old), cmethopt, available, triggers/File + ldconfig, alternatives/*,
#    info/<pkg>.{postinst,prerm,...,shlibs,symbols,triggers,templates} from the real .deb control tarballs
#  * every other size-only file that exists in the unpacked Debian packages (SRC) gets that file
#  * /usr/sbin/policy-rc.d (a Docker build artifact, no package owns it) removed
#  * www01-static (rsync -a target): directory mtimes = the source's, i.e. derived from their entries, not build time
import gzip as _gz9
import io as _io9
import tarfile as _tf9


def _r9_phantom(path, n):
    if n[A_TYPE] != T_FILE or not (n[A_SIZE] or 0) or n[A_REALFILE]:
        return False
    hp = HONEYFS + path  # a honeyfs file from an earlier build counts only if the tree agrees with its size
    return not os.path.exists(hp) or os.path.getsize(hp) != n[A_SIZE]


def _r9_gzip(name, data, mt):
    """gzip -9 as savelog runs it: original name + mtime in the header, OS = Unix."""
    buf = _io9.BytesIO()
    with _gz9.GzipFile(filename=name, mode="wb", fileobj=buf, compresslevel=9, mtime=int(mt)) as g:
        g.write(data if isinstance(data, bytes) else data.encode())
    b = bytearray(buf.getvalue())
    b[9] = 3
    return bytes(b)


def _r9_put(path, data, t=None, keep_meta=True):
    n = node(path)
    uid, gid, mode = (n[A_UID], n[A_GID], n[A_MODE] & 0o7777) if (n and keep_meta) else (0, 0, 0o644)
    t = t if t is not None else (n[A_CTIME] if n else ADMIN)
    put(path, data, uid=uid, gid=gid, mode=mode, t=int(t) if float(t).is_integer() else t)
    node(path)[A_CTIME] = t


# ---- dpkg status history ------------------------------------------------------------------------
def _r9_stanzas(text):
    res = {}
    for block in text.strip("\n").split("\n\n"):
        m = re.match(r"Package: (\S+)", block)
        if m:
            res[m.group(1)] = block
    return res


def _r9_render(st):
    return "\n\n".join(st[k] for k in sorted(st)) + "\n\n"


_st_node = node("/var/lib/dpkg/status")
_st_text = open(HONEYFS + "/var/lib/dpkg/status", encoding="utf-8").read()
_cur = _r9_stanzas(_st_text)
_events = sorted(_apt_ev, key=lambda e: e[1])
_last_end = max(e[1] for e in _events) if _events else _st_node[A_CTIME]
_status_t = int(max(_st_node[A_CTIME], _last_end - 0.9))
# dpkg writes the status sorted by package name
_r9_put("/var/lib/dpkg/status", _r9_render(_cur), t=_status_t)

_states = [(_status_t, dict(_cur))]  # newest first: (mtime of status at that time, stanzas)
_work = dict(_cur)
for a, b, _cmd, _by, pk, _auto in reversed(_events):
    for p, o, v in pk:
        nm = p.split(":")[0]
        if nm not in _work:
            continue
        if o is None:
            del _work[nm]
        else:
            _work[nm] = re.sub(r"(?m)^Version: .*$", f"Version: {o}", _work[nm], count=1)
    # the state before this run was last written at the end of the previous run (or the image build)
    prev = [e for e in _events if e[1] < a]
    _states.append((int(prev[-1][1] - 0.9) if prev else IMAGE + 1209, dict(_work)))

# status-old = the status before dpkg's last invocation (the configure step of the last run: packages unpacked)
if _events:
    _so = dict(_cur)
    for p, o, v in _events[-1][4]:
        nm = p.split(":")[0]
        if nm in _so:
            _so[nm] = _so[nm].replace("Status: install ok installed", "Status: install ok unpacked", 1)
    _r9_put("/var/lib/dpkg/status-old", _r9_render(_so), t=int(_events[-1][1] - 2.7))


# dpkg-db-backup runs daily (00:00 + jitter); it rotates only when the status changed since dpkg.status.0
def _r9_backup_run(t):
    day = int(t // 86400) + 1
    return day * 86400 + rnd(f"dpkg-db-backup:{day}").randint(1, 50)


_bk = []  # captured states, newest first
_seen_runs = set()
for i, (mt, stz) in enumerate(_states):
    nxt_change = _states[i - 1][0] if i else None
    run = _r9_backup_run(mt)
    if run > NOW:
        continue
    if nxt_change is not None and nxt_change < run:
        continue  # changed again before the nightly backup saw it
    if run in _seen_runs:
        continue
    _seen_runs.add(run)
    _bk.append((mt, stz))
d = node("/var/backups")
d[A_CONTENTS][:] = [c for c in d[A_CONTENTS] if not re.fullmatch(r"dpkg\.status\.\d+(\.gz)?", c[A_NAME])]
if _bk:
    put("/var/backups/dpkg.status.0", _r9_render(_bk[0][1]), t=_bk[0][0])
    for k, (mt, stz) in enumerate(_bk[1:7], 1):
        put(f"/var/backups/dpkg.status.{k}.gz", _r9_gzip("dpkg.status.1", _r9_render(stz), mt), t=mt)
print("r9: dpkg.status backups:", min(len(_bk), 7), "states:", len(_states))

# ---- other dpkg databases + their backups ------------------------------------------------------
_DIVERSIONS = ("/bin/sh\n/bin/sh.distrib\ndash\n/usr/share/man/man1/sh.1.gz\n/usr/share/man/man1/sh.distrib.1.gz\ndash\n"
               "/lib32/ld-linux.so.2\n/lib32/ld-linux.so.2.usr-is-merged\nlibc6-i386\n")
_DIVERSIONS_OLD = "/bin/sh\n/bin/sh.distrib\ndash\n/usr/share/man/man1/sh.1.gz\n/usr/share/man/man1/sh.distrib.1.gz\ndash\n"
_STATOVERRIDE = "root crontab 2755 /usr/bin/crontab\nroot ssl-cert 710 /etc/ssl/private\nroot messagebus 4754 /usr/lib/dbus-1.0/dbus-daemon-launch-helper\n"
if node("/var/lib/dpkg/diversions"):
    _r9_put("/var/lib/dpkg/diversions", _DIVERSIONS)
    if node("/var/lib/dpkg/diversions-old"):
        _r9_put("/var/lib/dpkg/diversions-old", _DIVERSIONS_OLD)
if node("/var/lib/dpkg/statoverride") is None:
    put("/var/lib/dpkg/statoverride", _STATOVERRIDE, t=IMAGE + 1180)
else:
    _r9_put("/var/lib/dpkg/statoverride", _STATOVERRIDE)
if node("/var/lib/dpkg/arch") is None:
    put("/var/lib/dpkg/arch", "amd64\n", t=IMAGE + 61)
if node("/var/lib/dpkg/cmethopt"):
    _r9_put("/var/lib/dpkg/cmethopt", "apt apt\n")
if node("/var/lib/dpkg/available"):  # apt never updates it: what debootstrap left (empty)
    _r9_put("/var/lib/dpkg/available", "")
if node("/var/lib/dpkg/triggers/File"):
    _r9_put("/var/lib/dpkg/triggers/File", "/usr/share/man man-db/noawait\n/usr/lib/x86_64-linux-gnu/gio/modules libglib2.0-0\n"
            if node("/usr/lib/x86_64-linux-gnu/gio") else "/usr/share/man man-db/noawait\n")
if node("/var/lib/dpkg/triggers/ldconfig"):
    _r9_put("/var/lib/dpkg/triggers/ldconfig", "libc-bin\n")
for nm, src in (("arch", "/var/lib/dpkg/arch"), ("diversions", "/var/lib/dpkg/diversions"),
                ("statoverride", "/var/lib/dpkg/statoverride")):
    sn = node(src)
    data = open(HONEYFS + src, "rb").read() if os.path.exists(HONEYFS + src) else b""
    put(f"/var/backups/dpkg.{nm}.0", data, t=sn[A_CTIME])  # cp -p keeps the source mtime

# /var/lib/dpkg/alternatives/<name>: update-alternatives' admin files (from /etc/alternatives)
_ALT_LINK = {"awk": "/usr/bin/awk", "editor": "/usr/bin/editor", "pager": "/usr/bin/pager", "rmt": "/usr/sbin/rmt",
             "which": "/usr/bin/which", "builtins.7.gz": "/usr/share/man/man7/builtins.7.gz", "vi": "/usr/bin/vi",
             "view": "/usr/bin/view", "ex": "/usr/bin/ex", "vim": "/usr/bin/vim", "rview": "/usr/bin/rview",
             "rvim": "/usr/bin/rvim", "vimdiff": "/usr/bin/vimdiff"}
_ALT_PRIO = {"awk": "5", "editor": "30", "pager": "77", "rmt": "50", "which": "10", "builtins.7.gz": "10"}
_altdir = node("/var/lib/dpkg/alternatives")
_etcalt = node("/etc/alternatives")
if _altdir is not None and _etcalt is not None:
    for c in list(_altdir[A_CONTENTS]):
        nm = c[A_NAME]
        tgt = next((x[A_TARGET] for x in _etcalt[A_CONTENTS] if x[A_NAME] == nm and x[A_TYPE] == T_LINK), None)
        if tgt is None:
            continue
        slaves = sorted(x for x in _etcalt[A_CONTENTS] if x[A_TYPE] == T_LINK and x[A_NAME].startswith(nm + ".")
                        and x[A_NAME] != nm)
        body = f"auto\n{_ALT_LINK.get(nm, '/usr/bin/' + nm)}\n"
        for sl in slaves:
            m_ = re.search(r"\.(\d\w*\.gz)$", os.path.basename(sl[A_TARGET]))
            body += f"{sl[A_NAME]}\n{os.path.dirname(sl[A_TARGET])}/{nm}.{m_.group(1) if m_ else '1.gz'}\n"
        body += f"\n{tgt}\n{_ALT_PRIO.get(nm, '50' if 'vim' in tgt else '10')}\n"
        for sl in slaves:
            body += sl[A_TARGET] + "\n"
        body += "\n"
        _r9_put(f"/var/lib/dpkg/alternatives/{nm}", body)
    # alternatives.tar.0 (dpkg's cron.daily / dpkg-db-backup: tar of the admin dir, savelog keeps .0 plain)
    buf = _io9.BytesIO()
    with _tf9.open(fileobj=buf, mode="w", format=_tf9.GNU_FORMAT) as tf:
        ti = _tf9.TarInfo("alternatives/")
        ti.type, ti.mode, ti.mtime, ti.uname, ti.gname = _tf9.DIRTYPE, 0o755, int(_altdir[A_CTIME]), "root", "root"
        tf.addfile(ti)
        for c in sorted(_altdir[A_CONTENTS], key=lambda x: x[A_NAME]):
            pth = f"/var/lib/dpkg/alternatives/{c[A_NAME]}"
            data = open(HONEYFS + pth, "rb").read() if os.path.exists(HONEYFS + pth) else b""
            ti = _tf9.TarInfo("alternatives/" + c[A_NAME])
            ti.size, ti.mode, ti.mtime, ti.uname, ti.gname = len(data), 0o644, int(c[A_CTIME]), "root", "root"
            tf.addfile(ti, _io9.BytesIO(data))
    _ab = node("/var/backups/alternatives.tar.0")
    put("/var/backups/alternatives.tar.0", buf.getvalue(), t=_ab[A_CTIME] if _ab else T_BORG + 86400)

# apt's extended_states (auto-installed marks) + its daily backups
_auto = set()
for a, b, _cmd, _by, pk, auto in _events:
    _auto |= {p.split(":")[0] for p in auto}
for nm, stz in _cur.items():
    if re.match(r"lib|python3-(?!msgpack$)", nm) and not re.search(r"(?m)^Priority: (required|important)", stz):
        _auto.add(nm)


def _r9_ext(names):
    out = []
    for nm in sorted(names):
        m = re.search(r"(?m)^Architecture: (\S+)", _cur.get(nm, ""))
        out.append(f"Package: {nm}\nArchitecture: {m.group(1) if m else 'amd64'}\nAuto-Installed: 1\n")
    return "\n".join(out) + "\n"


_borg_auto = {p.split(":")[0] for p in (_events[0][5] if _events else set())}
_ext_now = _r9_ext(_auto & set(_cur))
_ext_img = _r9_ext((_auto & set(_cur)) - _borg_auto)
_t_ext = int(T_BORG + 17)
_r9_put("/var/lib/apt/extended_states", _ext_now, t=_t_ext)
put("/var/backups/apt.extended_states.0", _ext_now, t=_t_ext)  # apt.systemd.daily: cp -p, rotate when changed
put("/var/backups/apt.extended_states.1.gz", _r9_gzip("apt.extended_states.1", _ext_img, IMAGE + 1053), t=IMAGE + 1053)

# ---- maintainer scripts / shlibs / symbols ... from the .deb control tarballs ------------------
_INFO = "/var/lib/dpkg/info"
_infod = node(_INFO)
_filled = _gone = 0
for c in list(_infod[A_CONTENTS]) if _infod else []:
    path = f"{_INFO}/{c[A_NAME]}"
    if not _r9_phantom(path, c):
        continue
    if "." not in c[A_NAME]:
        continue
    base, ext = c[A_NAME].rsplit(".", 1)
    pkg = base.split(":")[0]
    data = (DEBINFO.get(pkg) or {}).get("ctl", {}).get(ext)
    if data is not None:
        _r9_put(path, data)
        _filled += 1
    elif ext in ("postinst", "preinst", "prerm", "postrm"):
        _r9_put(path, "#!/bin/sh\nset -e\n# Automatically added by dh_installdeb/13.11.4\n"
                      f"dpkg-maintscript-helper rm_conffile /etc/{pkg}/{pkg}.conf -- \"$@\"\n# End automatically added section\n")
        _filled += 1
    elif ext == "triggers":
        _r9_put(path, "activate-noawait ldconfig\n")
        _filled += 1
    elif ext == "shlibs":
        so = re.sub(r"(\d+)$", r" \1", pkg[3:]) if pkg.startswith("lib") else pkg
        _r9_put(path, f"lib{so} {pkg} (>= {re.search(r'(?m)^Version: (.*)$', _cur.get(pkg, 'Version: 0')).group(1)})\n")
        _filled += 1
    else:
        _infod[A_CONTENTS].remove(c)
        _gone += 1
print("r9: dpkg info control files filled:", _filled, "dropped:", _gone)

# ---- /var/log/apt/eipp.log.xz: apt's planner request of the last run (xz -6)
if node("/var/log/apt/eipp.log.xz") is not None and _events:
    _ea, _eb, _ec, _eby, _epk, _ = _events[-1]
    _req = ["Request: EIPP 0.1", "Architecture: amd64", "Architectures: amd64", "Install: " +
            " ".join(p for p, o, v in _epk), "Planner: internal", ""]
    for nm in sorted(_cur):
        m = re.search(r"(?m)^Version: (.*)$", _cur[nm]); ar = re.search(r"(?m)^Architecture: (\S+)", _cur[nm])
        _req += [f"Package: {nm}", f"Architecture: {ar.group(1) if ar else 'amd64'}", f"Version: {m.group(1) if m else ''}",
                 "APT-ID: " + str(int(hashlib.md5(nm.encode()).hexdigest()[:6], 16) % 9000 + 100), "Installed: yes", ""]
    import lzma as _lz9
    put("/var/log/apt/eipp.log.xz", _lz9.compress("\n".join(_req).encode(), preset=6), t=int(_eb))


# ---- everything else that has a real Debian counterpart --------------------------------------
remove("/usr/sbin/policy-rc.d")
_from_src = 0
for path, c in list(walk()):
    if path.startswith(("/proc/", "/sys/", "/dev/", "/srv/", "/run/")) or not _r9_phantom(path, c):
        continue
    real = SRC + path
    if os.path.isfile(real) and not os.path.islink(real):
        t, uid, gid, mode = c[A_CTIME], c[A_UID], c[A_GID], c[A_MODE] & 0o7777
        if os.path.getsize(real) < (1 << 20):  # honeyfs, so Cowrie's own readers (telnet issue.net ...) find it
            put(path, open(real, "rb").read(), uid=uid, gid=gid, mode=mode, t=t)
        else:
            put(path, src=real, uid=uid, gid=gid, mode=mode, t=t)
        _from_src += 1
print("r9: size-only files replaced by their Debian file:", _from_src)


# ---- logrotate compresses through a pipe (gzip -9 < log > log.N.gz): no name, mtime 0, OS Unix
_lg = 0
for path, c in list(walk(node("/var/log"), "/var/log")):
    if c[A_TYPE] == T_FILE and path.endswith(".gz") and os.path.exists(HONEYFS + path):
        raw = bytearray(open(HONEYFS + path, "rb").read())
        if raw[:3] == b"\x1f\x8b\x08" and not raw[3] & 0x08:
            raw[4:8] = b"\0\0\0\0"
            raw[8], raw[9] = 2, 3
            open(HONEYFS + path, "wb").write(bytes(raw))
            _lg += 1
print("r9: rotated log headers fixed:", _lg)


# ---- rsync -a target: directory mtimes are the source's -----------------------------------
def r9_after_fix_dirs():
    rs = node("/srv/backup/rsync/www01-static")
    if rs is None:
        return

    def go(n):
        """-> (created, mtime) of directory n as it is on www01."""
        newest, oldest = 0, None
        for c in n[A_CONTENTS]:
            if c[A_TYPE] == T_DIR:
                cr, _m = go(c)
                newest = max(newest, cr)  # creating a subdirectory changes this one
                oldest = cr if oldest is None else min(oldest, cr)
            else:
                newest = max(newest, c[A_CTIME])
                oldest = c[A_CTIME] if oldest is None else min(oldest, c[A_CTIME])
        if newest:
            n[A_CTIME] = newest
        return (oldest if oldest is not None else n[A_CTIME]) - 60, n[A_CTIME]
    go(rs)
    print("r9: www01-static mtime:", time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(rs[A_CTIME])))
