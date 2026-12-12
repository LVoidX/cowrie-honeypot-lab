"""r14: cron's group + the modes Debian gives sudo/cron files, applied to the honeyfs text + the pickle (idempotent).
- /etc/sudoers was 0644 in the pickle (build_fs.py says 0440, but the pickle predates that): mark could cat it.
  Real: -r--r----- root root.
- cron 3.0pl1 is installed but its postinst work was missing: no `crontab` group, /usr/bin/crontab not setgid,
  /var/spool/cron/crontabs drwxr-xr-x root:root. Real: group crontab (here gid 104, created right after netdev),
  -rwxr-sr-x root:crontab /usr/bin/crontab, drwx-wx--T root:crontab /var/spool/cron/crontabs.
The filesystem is not rebuilt on deploy, so this runs from apply.sh AS THE cowrie USER (never root: the pickle is
cowrie-writable and loading it as root would let a compromised cowrie plant a payload)."""
import os
import pickle
import sys

sys.path.insert(0, os.path.join(sys.argv[1], "src"))
from cowrie.shell.fs import A_CONTENTS, A_CTIME, A_GID, A_MODE, A_NAME, A_SIZE, A_TYPE, A_UID, T_DIR, T_FILE  # noqa: E402

GID = 104
if os.geteuid() == 0:
    sys.exit("r14_cron: run as the cowrie user, not root")
root = sys.argv[1]
hf = os.path.join(root, "honeyfs/etc")
pk = os.path.join(root, "var/custom-fs.pickle")
LINES = {"group": f"crontab:x:{GID}:", "group-": f"crontab:x:{GID}:", "gshadow": "crontab:!::", "gshadow-": "crontab:!::"}
sizes, changed = {}, []
for name, line in LINES.items():
    p = os.path.join(hf, name)
    if not os.path.exists(p):
        continue
    txt = open(p, "rb").read().decode()
    rows = txt.split("\n")
    if not any(r.startswith("crontab:") for r in rows):
        at = next((i + 1 for i, r in enumerate(rows) if r.startswith("netdev:")), None)
        if at is None:
            at = next((i for i, r in enumerate(rows) if r.split(":")[2:3] and r.split(":")[2:3][0].isdigit()
                       and int(r.split(":")[2]) >= 1000), len(rows) - 1) if name.startswith("group") else \
                next((i for i, r in enumerate(rows) if r.startswith("mark:")), len(rows) - 1)
        rows.insert(at, line)
        new = "\n".join(rows).encode()
        st = os.stat(p)
        tmp = p + ".r14"
        with open(tmp, "wb") as f:
            f.write(new)
        os.utime(tmp, (st.st_atime, st.st_mtime))
        os.chmod(tmp, st.st_mode & 0o7777)
        os.replace(tmp, p)
        changed.append(name)
    sizes[name] = os.path.getsize(p)

# root's key for the bastion: other visitors' root logins are journalled as "Accepted publickey for root from
# 10.0.3.14 ... ED25519 SHA256:<fp of persona.ed_pub('root@bastion-01')>", so that key must be in root's
# authorized_keys (audit #16: "root logs in by key every minute with no authorized_keys anywhere").
import base64 as _b64  # noqa: E402
import hashlib as _hl  # noqa: E402

_blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + _hl.sha256(b"root@bastion-01").digest()
ROOT_AK = ('from="10.0.3.14" ssh-ed25519 ' + _b64.b64encode(_blob).decode() + " root@bastion-01\n").encode()
ak = os.path.join(root, "honeyfs/root/.ssh/authorized_keys")
if os.path.isdir(os.path.dirname(ak)) and (not os.path.exists(ak) or open(ak, "rb").read() != ROOT_AK):
    with open(ak + ".r14", "wb") as f:
        f.write(ROOT_AK)
    os.replace(ak + ".r14", ak)
    changed.append("root-ak")

# The pickle is Cowrie's own filesystem image, written by the cowrie user and loaded by Cowrie itself; this script
# refuses to run as root (above), so loading it here gives no more power than Cowrie already has.
with open(pk, "rb") as f:
    tree = pickle.load(f)


def walk(path):
    n = tree
    for part in [x for x in path.split("/") if x]:
        if n[A_TYPE] != T_DIR:
            return None
        n = next((c for c in n[A_CONTENTS] if c[A_NAME] == part), None)
        if n is None:
            return None
    return n


dirty = False
_ssh = walk("/root/.ssh")
if _ssh is not None and os.path.exists(ak):
    _kh = next((c for c in _ssh[A_CONTENTS] if c[A_NAME] == "known_hosts"), None)
    _n = next((c for c in _ssh[A_CONTENTS] if c[A_NAME] == "authorized_keys"), None)
    if _n is None:
        _t = (float(_kh[A_CTIME]) if _kh is not None else 1742290000.0) - 412.6
        _ssh[A_CONTENTS].insert(0, ["authorized_keys", T_FILE, 0, 0, len(ROOT_AK), 0o100600, _t, None, None, None])
        dirty = True
    elif _n[A_SIZE] != len(ROOT_AK):
        _n[A_SIZE] = len(ROOT_AK)
        dirty = True
for name, size in sizes.items():
    n = walk("/etc/" + name)
    if n is not None and n[A_SIZE] != size:
        n[A_SIZE] = size
        dirty = True
for path, uid, gid, mode in (("/etc/sudoers", 0, 0, 0o100440), ("/usr/bin/crontab", 0, GID, 0o102755),
                             ("/var/spool/cron/crontabs", 0, GID, 0o41730)):
    n = walk(path)
    if n is not None and (n[A_UID], n[A_GID], n[A_MODE]) != (uid, gid, mode):
        n[A_UID], n[A_GID], n[A_MODE] = uid, gid, mode
        dirty = True
        changed.append(path)
if dirty:
    st = os.stat(pk)
    tmp = pk + ".r14"
    with open(tmp, "wb") as f:
        pickle.dump(tree, f)
    os.chmod(tmp, st.st_mode & 0o7777)
    os.replace(tmp, pk)
print("r14_cron:", ("updated " + " ".join(changed)) if changed else "already current")
