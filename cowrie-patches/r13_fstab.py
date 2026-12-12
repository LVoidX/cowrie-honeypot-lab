"""r13: put the noexec hardening lines into the fake /etc/fstab (honeyfs text + the pickle's size), idempotent.
The filesystem is not rebuilt on deploy (apply.sh), so build_fs.py's new fstab text is applied here as well.
Run by apply.sh AS THE cowrie USER (runuser -u cowrie): the pickle is Cowrie's own filesystem image, which the cowrie
user can write and Cowrie itself loads; never load it as root (a compromised cowrie could plant a payload in it)."""
import os
import pickle
import sys

sys.path.insert(0, os.path.join(sys.argv[1], "src"))
from cowrie.shell.fs import A_CONTENTS, A_NAME, A_SIZE, A_TYPE, T_DIR, T_FILE  # noqa: E402

UUID_ROOT, UUID_EFI, UUID_BACKUP = "9c2e7b41-3f6a-4d8e-a1b5-60d4f2c8e7a3", "5D2E-8B4A", "4e7a1c93-b2d5-4a6f-8e10-c3f9d7a2b541"
FSTAB = f"""# /etc/fstab: static file system information.
UUID={UUID_ROOT} / ext4 rw,discard,errors=remount-ro,x-systemd.growfs 0 1
UUID={UUID_EFI} /boot/efi vfat defaults 0 0

# 2T data disk for the borg repos (mark 2025-03-18)
UUID={UUID_BACKUP} /srv/backup ext4 defaults,noatime,nofail 0 2

# hardening (lynis): nothing executes from where users can write (mark 2025-03-18)
/home     /home     none   bind,nosuid,nodev,noexec 0 0
/tmp      /tmp      none   bind,nosuid,nodev,noexec 0 0
/var/tmp  /var/tmp  none   bind,nosuid,nodev,noexec 0 0
tmpfs     /dev/shm  tmpfs  defaults,nosuid,nodev,noexec 0 0
""".encode()

if os.geteuid() == 0:
    sys.exit("r13_fstab: run as the cowrie user, not root")
root = sys.argv[1]
hf = os.path.join(root, "honeyfs/etc/fstab")
pk = os.path.join(root, "var/custom-fs.pickle")
changed = False
if not os.path.exists(hf) or open(hf, "rb").read() != FSTAB:
    st = os.stat(hf) if os.path.exists(hf) else None
    tmp = hf + ".r13"
    with open(tmp, "wb") as f:
        f.write(FSTAB)
    if st:
        os.utime(tmp, (st.st_atime, st.st_mtime))
    os.replace(tmp, hf)
    changed = True

with open(pk, "rb") as f:
    tree = pickle.load(f)
etc = next(c for c in tree[A_CONTENTS] if c[A_NAME] == "etc" and c[A_TYPE] == T_DIR)
node = next(c for c in etc[A_CONTENTS] if c[A_NAME] == "fstab" and c[A_TYPE] == T_FILE)
if node[A_SIZE] != len(FSTAB):
    node[A_SIZE] = len(FSTAB)
    st = os.stat(pk)
    tmp = pk + ".r13"
    with open(tmp, "wb") as f:
        pickle.dump(tree, f)
    os.chmod(tmp, st.st_mode & 0o7777)
    os.replace(tmp, pk)
    changed = True
print("r13_fstab:", "updated" if changed else "already current", len(FSTAB), "bytes")
