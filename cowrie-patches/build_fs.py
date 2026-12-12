"""Cowrie realism patch (2026-12-10): rebuild the fake filesystem (var/custom-fs.pickle) so it reads like a real
Debian 12 VM instead of the stock Docker-captured tree a blind audit saw through.
- files that had a size but no contents get the real Debian 12 file (unpacked .debs from deb.debian.org, see
  tools/rootfs_fetch.py) and its real size; package files keep their package mtime
- own /etc/passwd, group, shadow, gshadow (+ backups "-"), fstab, sudoers, ssh host keys (.pub = Cowrie's real host keys),
  root/mark dotfiles, /var/lib/dpkg/status from the Packages index; written into honeyfs/ (Cowrie's contents_path)
- Docker-Desktop-on-Mac leftovers removed (/sys/module/rosetta, grpcfuse, shiftfs, fakeowner, selfowner; /var/log/runit)
- realistic timestamps: image build 2025-03-15, first boot 2025-03-17, admin work after, /proc /sys /dev /run = boot
- the persona: a BorgBackup repository server (see persona() below)
Run on the honeypot as root:  python3 build_fs.py /home/cowrie/cowrie /root/hp-rootfs
It backs up the pickle to var/custom-fs.pickle.bak-<epoch> and always starts from var/custom-fs.pickle.orig
(the pre-rebuild pickle, made on the first run), so re-running is safe. Restart cowrie afterwards."""
import calendar, configparser, gzip, hashlib, lzma, os, pickle, random, re, shutil, stat, subprocess, sys, time

A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET, A_REALFILE = range(10)
T_LINK, T_DIR, T_FILE = 0, 1, 2

COWRIE, FETCH = sys.argv[1], sys.argv[2]
SRC = f"{FETCH}/root"                       # unpacked debs
PK = f"{COWRIE}/var/custom-fs.pickle"
ORIG = PK + ".orig"
DATA = f"{COWRIE}/realism/rootfs"           # package files the pickle points at (A_REALFILE)
HONEYFS = f"{COWRIE}/honeyfs"               # contents_path: generated text files (Cowrie maps them itself)
HOST = "bkp-node-04"


def ts(s):
    return calendar.timegm(time.strptime(s, "%Y-%m-%d %H:%M:%S"))


IMAGE = ts("2025-03-15 08:12:00")     # Debian 12.10 cloud image build
FIRSTBOOT = ts("2025-03-17 09:41:00")  # VM created
ADMIN = ts("2025-03-18 13:05:00")      # mark sets the box up
cfg = configparser.ConfigParser(interpolation=None)
cfg.read(f"{COWRIE}/etc/cowrie.cfg")
BOOT = cfg.getint("honeypot", "boot_epoch", fallback=ts("2026-10-21 03:12:00"))
KVER = "6.1.0-46-amd64"  # = persona KNEW, sysextra.KERNEL_FALLBACK
NOW = int(time.time())

if not os.path.exists(ORIG):
    shutil.copy2(PK, ORIG)
shutil.copy2(PK, f"{PK}.bak-{NOW}")
fsroot = pickle.load(open(ORIG, "rb"))


# ---------------------------------------------------------------- tree helpers
def node(path, follow=False):
    n = fsroot
    for part in [p for p in path.strip("/").split("/") if p]:
        if n[A_TYPE] != T_DIR:
            return None
        m = [c for c in n[A_CONTENTS] if c[A_NAME] == part]
        if not m:
            return None
        n = m[0]
    return n


def parent_of(path):
    return node(os.path.dirname(path.rstrip("/")) or "/")


def remove(path):
    p = parent_of(path)
    if p:
        p[A_CONTENTS][:] = [c for c in p[A_CONTENTS] if c[A_NAME] != os.path.basename(path.rstrip("/"))]


def mkdir(path, uid=0, gid=0, mode=0o755, t=None):
    cur = fsroot
    parts = [p for p in path.strip("/").split("/") if p]
    for i, part in enumerate(parts):
        m = [c for c in cur[A_CONTENTS] if c[A_NAME] == part]
        if m:
            cur = m[0]
            if cur[A_TYPE] == T_LINK:  # /lib -> usr/lib etc.
                cur = node("/" + "/".join(parts[:i]) + "/" + cur[A_TARGET]) if not cur[A_TARGET].startswith("/") else node(cur[A_TARGET])
            continue
        new = [part, T_DIR, uid, gid, 4096, stat.S_IFDIR | mode, t or ADMIN, [], None, None]
        cur[A_CONTENTS].append(new)
        cur = new
    return cur


def honeyfs_write(path, data, keep_existing=False):
    real = HONEYFS + path
    if keep_existing and os.path.exists(real):
        return real
    os.makedirs(os.path.dirname(real), exist_ok=True)
    with open(real, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    return real


def put(path, data=None, uid=0, gid=0, mode=0o644, t=None, src=None):
    """Create/replace a file node. data -> honeyfs file; src -> a real file copied under DATA."""
    d = mkdir(os.path.dirname(path))
    old = [c for c in d[A_CONTENTS] if c[A_NAME] == os.path.basename(path)]
    if src:
        real = DATA + path
        os.makedirs(os.path.dirname(real), exist_ok=True)
        if os.path.abspath(src) != os.path.abspath(real):
            shutil.copyfile(src, real)
        size, realfile = os.path.getsize(real), real
    else:
        real = honeyfs_write(path, data)
        size, realfile = os.path.getsize(real), None  # Cowrie maps honeyfs files itself
    if old:
        n = old[0]
        n[A_TYPE], n[A_SIZE], n[A_CONTENTS], n[A_REALFILE] = T_FILE, size, None, realfile
        n[A_UID], n[A_GID], n[A_MODE] = uid, gid, stat.S_IFREG | mode
        if t:
            n[A_CTIME] = t
    else:
        d[A_CONTENTS].append([os.path.basename(path), T_FILE, uid, gid, size, stat.S_IFREG | mode, t or ADMIN,
                              None, None, realfile])


def link(path, target, t=None):
    d = mkdir(os.path.dirname(path))
    d[A_CONTENTS][:] = [c for c in d[A_CONTENTS] if c[A_NAME] != os.path.basename(path)]
    d[A_CONTENTS].append([os.path.basename(path), T_LINK, 0, 0, len(target), stat.S_IFLNK | 0o777, t or ADMIN,
                          [], target, None])


def walk(n=None, path=""):
    n = n or fsroot
    for c in n[A_CONTENTS]:
        p = f"{path}/{c[A_NAME]}"
        yield p, c
        if c[A_TYPE] == T_DIR and isinstance(c[A_CONTENTS], list):
            yield from walk(c, p)


def src_for(p):
    cands = [p]
    for d in ("bin", "sbin", "lib", "lib64"):
        if p.startswith(f"/{d}/"):
            cands.append("/usr" + p)
        if p.startswith(f"/usr/{d}/"):
            cands.append(p[4:])
    for c in cands:
        f = SRC + c
        if os.path.isfile(f) and not os.path.islink(f):
            return f
    return None


def rnd(key):
    return random.Random(hashlib.sha256(key.encode()).digest())


# ---------------------------------------------------------------- 1. Docker leftovers
for m in ("rosetta", "grpcfuse", "shiftfs", "fakeowner", "selfowner"):
    remove(f"/sys/module/{m}")
remove("/var/log/runit")
remove("/.dockerenv")

# ---------------------------------------------------------------- 2. package contents + timestamps
docker_era = (ts("2024-01-01 00:00:00"), ts("2026-07-01 00:00:00"))
filled = 0
for p, n in list(walk()):
    top = p.split("/")[1]
    if top in ("proc", "sys", "dev", "run"):
        n[A_CTIME] = BOOT + rnd(p).randint(1, 40)
        continue
    if n[A_TYPE] == T_FILE:
        src = src_for(p)
        if src and not n[A_REALFILE] and not isinstance(n[A_CONTENTS], bytes) and not p.startswith(("/etc/ssh/ssh_host_", "/etc/shadow", "/etc/gshadow")):
            real = DATA + p
            os.makedirs(os.path.dirname(real), exist_ok=True)
            if not os.path.exists(real):
                shutil.copyfile(src, real)
            n[A_REALFILE], n[A_SIZE] = real, os.path.getsize(real)
            filled += 1
        if src and not p.startswith("/etc/"):
            n[A_CTIME] = int(os.stat(src).st_mtime)  # package build time, as dpkg leaves it
        elif docker_era[0] <= n[A_CTIME] <= docker_era[1] or n[A_CTIME] == 1718150400:
            n[A_CTIME] = IMAGE + rnd(p).randint(0, 1500)
    elif n[A_TYPE] in (T_DIR, T_LINK) and (docker_era[0] <= n[A_CTIME] <= docker_era[1] or n[A_CTIME] == 1718150400):
        n[A_CTIME] = IMAGE + rnd(p).randint(0, 1500)
print("filled from packages:", filled)

# ---------------------------------------------------------------- 3. identity files
PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin
proxy:x:13:13:proxy:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin
irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin
_apt:x:42:65534::/nonexistent:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
systemd-network:x:998:998:systemd Network Management:/:/usr/sbin/nologin
systemd-timesync:x:997:997:systemd Time Synchronization:/:/usr/sbin/nologin
messagebus:x:100:101::/nonexistent:/usr/sbin/nologin
sshd:x:101:65534::/run/sshd:/usr/sbin/nologin
mark:x:1000:1000:Mark Jansen,,,:/home/mark:/bin/bash
borg:x:1001:1001:Borg repositories,,,:/srv/backup/borg:/bin/sh
"""
GROUPS = [("root", 0, ""), ("daemon", 1, ""), ("bin", 2, ""), ("sys", 3, ""), ("adm", 4, "mark"), ("tty", 5, ""),
          ("disk", 6, ""), ("lp", 7, ""), ("mail", 8, ""), ("news", 9, ""), ("uucp", 10, ""), ("man", 12, ""),
          ("proxy", 13, ""), ("kmem", 15, ""), ("dialout", 20, ""), ("fax", 21, ""), ("voice", 22, ""),
          ("cdrom", 24, "mark"), ("floppy", 25, "mark"), ("tape", 26, ""), ("sudo", 27, "mark"), ("audio", 29, "mark"),
          ("dip", 30, "mark"), ("www-data", 33, ""), ("backup", 34, ""), ("operator", 37, ""), ("list", 38, ""),
          ("irc", 39, ""), ("src", 40, ""), ("shadow", 42, ""), ("utmp", 43, ""), ("video", 44, "mark"),
          ("sasl", 45, ""), ("plugdev", 46, "mark"), ("staff", 50, ""), ("games", 60, ""), ("users", 100, "mark"),
          ("nogroup", 65534, ""), ("systemd-journal", 999, ""), ("systemd-network", 998, ""),
          ("systemd-timesync", 997, ""), ("input", 996, ""), ("sgx", 995, ""), ("kvm", 994, ""), ("render", 993, ""),
          ("messagebus", 101, ""), ("_ssh", 102, ""), ("netdev", 103, "mark"), ("mark", 1000, ""), ("borg", 1001, "")]
GROUP = "".join(f"{g}:x:{i}:{m}\n" for g, i, m in GROUPS)
GSHADOW = "".join(f"{g}:{'!' if i >= 1000 else '*'}::{m}\n" for g, i, m in GROUPS)


def yescrypt(pw, key):
    import warnings
    warnings.simplefilter("ignore", DeprecationWarning)
    import crypt  # noqa: deprecated but present in 3.12 (libxcrypt)
    alpha = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    r = rnd(key)
    # 22 salt chars = 16 bytes; the last char only carries 2 bits, so it must be one of the first 4 (else crypt -> "*0")
    h = crypt.crypt(pw, "$y$j9T$" + "".join(r.choice(alpha) for _ in range(21)) + r.choice(alpha[:4]) + "$")
    assert h.startswith("$y$"), h
    return h


DAY = lambda t: t // 86400  # noqa: E731
shadow_lines = []
for line in PASSWD.splitlines():
    u = line.split(":")[0]
    if u == "root":
        h, d = yescrypt(rnd("rootpw").choice(["Bstore!2025", "R00t-backup#7", "zK9#mq2LxP"]), "root"), DAY(ADMIN)
    elif u == "mark":
        h, d = yescrypt("Zomer2024", "mark"), DAY(ADMIN)
    elif u == "borg":
        h, d = "!", DAY(ADMIN + 86400)
    else:
        h, d = "*", DAY(IMAGE)
    shadow_lines.append(f"{u}:{h}:{d}:0:99999:7:::\n")
SHADOW = "".join(shadow_lines)
T_USERS = ADMIN + 86400 + 1234  # borg user added the day after
put("/etc/passwd", PASSWD, t=T_USERS)
put("/etc/passwd-", PASSWD.replace("borg:x:1001:1001:Borg repositories,,,:/srv/backup/borg:/bin/sh\n", ""), t=ADMIN + 600)
put("/etc/group", GROUP, t=T_USERS)
put("/etc/group-", GROUP.replace("borg:x:1001:\n", ""), t=ADMIN + 600)
put("/etc/shadow", SHADOW, gid=42, mode=0o640, t=T_USERS)
put("/etc/shadow-", "".join(l for l in shadow_lines if not l.startswith("borg:")), gid=42, mode=0o640, t=ADMIN + 600)
put("/etc/gshadow", GSHADOW, gid=42, mode=0o640, t=T_USERS)
put("/etc/gshadow-", GSHADOW.replace("borg:!::\n", ""), gid=42, mode=0o640, t=ADMIN + 600)
put("/etc/subuid", "mark:100000:65536\nborg:165536:65536\n", t=T_USERS)
put("/etc/subgid", "mark:100000:65536\nborg:165536:65536\n", t=T_USERS)

# ---------------------------------------------------------------- 4. config files that are generated on install
UUID_ROOT, UUID_EFI, UUID_BACKUP = "9c2e7b41-3f6a-4d8e-a1b5-60d4f2c8e7a3", "5D2E-8B4A", "4e7a1c93-b2d5-4a6f-8e10-c3f9d7a2b541"
put("/etc/fstab", f"""# /etc/fstab: static file system information.
UUID={UUID_ROOT} / ext4 rw,discard,errors=remount-ro,x-systemd.growfs 0 1
UUID={UUID_EFI} /boot/efi vfat defaults 0 0

# 2T data disk for the borg repos (mark 2025-03-18)
UUID={UUID_BACKUP} /srv/backup ext4 defaults,noatime,nofail 0 2

# hardening (lynis): nothing executes from where users can write (mark 2025-03-18)
/home     /home     none   bind,nosuid,nodev,noexec 0 0
/tmp      /tmp      none   bind,nosuid,nodev,noexec 0 0
/var/tmp  /var/tmp  none   bind,nosuid,nodev,noexec 0 0
tmpfs     /dev/shm  tmpfs  defaults,nosuid,nodev,noexec 0 0
""", t=ADMIN + 1800)
put("/etc/timezone", "Etc/UTC\n", t=IMAGE)
put("/etc/shells", """# /etc/shells: valid login shells
/bin/sh
/usr/bin/sh
/bin/bash
/usr/bin/bash
/bin/rbash
/usr/bin/rbash
/usr/bin/dash
""", t=IMAGE)
put("/etc/hosts.allow", "# /etc/hosts.allow: list of hosts that are allowed to access the system.\n#                   See the manual pages hosts_access(5) and hosts_options(5).\n#\n# Example:    ALL: LOCAL @some_netgroup\n#             ALL: .foobar.edu EXCEPT terminalserver.foobar.edu\n#\n# If you're going to protect the portmapper use the name \"rpcbind\" for the\n# daemon name. See rpcbind(8) and rpc.mountd(8) for further information.\n#\n", t=IMAGE)
put("/etc/hosts.deny", "# /etc/hosts.deny: list of hosts that are _not_ allowed to access the system.\n#                  See the manual pages hosts_access(5) and hosts_options(5).\n#\n# Example:    ALL: some.host.name, .some.domain\n#             ALL EXCEPT in.fingerd: other.host.name, .other.domain\n#\n# If you're going to protect the portmapper use the name \"rpcbind\" for the\n# daemon name. See rpcbind(8) and rpc.mountd(8) for further information.\n#\n# The PARANOID wildcard checks hostnames and addresses for consistency.\n#\n# ALL: PARANOID\n", t=IMAGE)
put("/etc/apt/sources.list.d/debian.sources", """Types: deb deb-src
URIs: mirror+file:///etc/apt/mirrors/debian.list
Suites: bookworm bookworm-updates bookworm-backports
Components: main

Types: deb deb-src
URIs: mirror+file:///etc/apt/mirrors/debian-security.list
Suites: bookworm-security
Components: main
""", t=IMAGE)
put("/etc/apt/mirrors/debian.list", "https://deb.debian.org/debian\n", t=IMAGE)
put("/etc/apt/mirrors/debian-security.list", "https://deb.debian.org/debian-security\n", t=IMAGE)
for name, srcf, dest, mode, uid, gid, t in [
    ("profile", "usr/share/base-files/profile", "/etc/profile", 0o644, 0, 0, IMAGE),
    ("root bashrc", "usr/share/base-files/dot.bashrc", "/root/.bashrc", 0o644, 0, 0, IMAGE),
    ("root profile", "usr/share/base-files/dot.profile", "/root/.profile", 0o644, 0, 0, IMAGE),
    ("mark bashrc", "etc/skel/.bashrc", "/home/mark/.bashrc", 0o644, 1000, 1000, ADMIN),
    ("mark profile", "etc/skel/.profile", "/home/mark/.profile", 0o644, 1000, 1000, ADMIN),
    ("mark logout", "etc/skel/.bash_logout", "/home/mark/.bash_logout", 0o644, 1000, 1000, ADMIN),
    ("inputrc", "usr/share/readline/inputrc", "/etc/inputrc", 0o644, 0, 0, IMAGE),
    ("sshd_config", "usr/share/openssh/sshd_config", "/etc/ssh/sshd_config", 0o644, 0, 0, IMAGE),
]:
    f = f"{SRC}/{srcf}"
    if os.path.exists(f):
        data = open(f, "rb").read()
        if dest == "/etc/ssh/sshd_config":
            data = data.replace(b"#PermitRootLogin prohibit-password", b"PermitRootLogin yes")
            t = ADMIN + 2400
        put(dest, data, uid=uid, gid=gid, mode=mode, t=t)
    else:
        print("missing source for", name)
for m in ("account", "auth", "password", "session", "session-noninteractive"):
    f = f"{SRC}/usr/share/pam/common-{m}"
    if os.path.exists(f):
        put(f"/etc/pam.d/common-{m}", open(f, "rb").read(), t=IMAGE)
put("/etc/sudoers", """#
# This file MUST be edited with the 'visudo' command as root.
#
# Please consider adding local content in /etc/sudoers.d/ instead of
# directly modifying this file.
#
# See the man page for details on how to write a sudoers file.
#
Defaults	env_reset
Defaults	mail_badpass
Defaults	secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# This fixes CVE-2005-4890 and possibly breaks some versions of kdesu
# (#1011624, https://bugzilla.kernel.org/show_bug.cgi?id=218345)
Defaults	use_pty

# This preserves proxy settings from user environments of root
# equivalent users (group sudo)
#Defaults:%sudo env_keep += "http_proxy https_proxy ftp_proxy all_proxy no_proxy"

# This allows running arbitrary commands, but so does ALL, and it means
# different sudoers have their choice of editor respected.
#Defaults:%sudo env_keep += "EDITOR"

# Completely harmless preservation of a user preference.
#Defaults:%sudo env_keep += "GREP_COLOR"

# While you shouldn't normally run git as root, you need to with etckeeper
#Defaults:%sudo env_keep += "GIT_AUTHOR_* GIT_COMMITTER_*"

# Per-user preferences; root won't have sensible values for them.
Defaults:%sudo env_keep += "EMAIL DEBEMAIL DEBFULLNAME"

# "sudo scp" or "sudo rsync" should be able to use your SSH agent.
#Defaults:%sudo env_keep += "SSH_AGENT_PID SSH_AUTH_SOCK"

# Ditto for GPG agent
#Defaults:%sudo env_keep += "GPG_AGENT_INFO"

# Host alias specification

# User alias specification

# Cmnd alias specification

# User privilege specification
root	ALL=(ALL:ALL) ALL

# Allow members of group sudo to execute any command
%sudo	ALL=(ALL:ALL) ALL

# See sudoers(5) for more information on "@include" directives:

@includedir /etc/sudoers.d
""", gid=0, mode=0o440, t=IMAGE)
put("/etc/sudoers.d/README", """#
# The default /etc/sudoers file created on installation of the
# sudo  package now includes the directive:
#
# 	@includedir /etc/sudoers.d
#
# This will cause sudo to read and parse any files in the /etc/sudoers.d
# directory that do not end in '~' or contain a '.' character.
#
# Note that there must be at least one `#includedir' directive in /etc/sudoers.d/ for this to work.
#
# Note also, that because sudoers contents can vary widely, no attempt is
# made to add this directive to existing sudoers files on upgrade.  Feel free
# to add the above directive to the end of your /etc/sudoers file to enable
# this functionality for existing installations if you wish!
#
# Finally, please note that using the visudo command is the recommended way
# to update sudoers content, since it protects against many failure modes.
# See the man page for visudo and sudoers for more information.
#
""", mode=0o440, t=IMAGE)
mkdir("/etc/sudoers.d", mode=0o750, t=IMAGE)
put("/usr/bin/sudo", src=src_for("/usr/bin/sudo") or None, mode=0o4755, t=ts("2025-06-30 14:20:11")) if src_for("/usr/bin/sudo") else None
import uuid as _uuid  # systemd writes a random v4 UUID (version nibble 4, variant 8-b), without dashes
MACHINE_ID = _uuid.UUID(hex=hashlib.md5(HOST.encode()).hexdigest(), version=4).hex
put("/etc/machine-id", MACHINE_ID + "\n", mode=0o444, t=FIRSTBOOT)
link("/var/lib/dbus/machine-id", "/etc/machine-id", t=FIRSTBOOT)

# ssh host keys: .pub = the keys Cowrie really presents; private halves are fresh fakes of the same type
for kt, bits in (("rsa", 2048), ("ecdsa", 256), ("ed25519", 0)):
    pub = open(f"{COWRIE}/var/lib/cowrie/ssh_host_{kt}_key.pub").read().split()
    put(f"/etc/ssh/ssh_host_{kt}_key.pub", f"{pub[0]} {pub[1]} root@{HOST}\n", t=FIRSTBOOT + 7)
    tmp = f"/tmp/hk-{kt}"
    for x in (tmp, tmp + ".pub"):
        if os.path.exists(x):
            os.remove(x)
    args = ["ssh-keygen", "-q", "-t", kt, "-N", "", "-C", f"root@{HOST}", "-f", tmp] + (["-b", str(bits)] if bits else [])
    subprocess.run(args, check=True)
    put(f"/etc/ssh/ssh_host_{kt}_key", open(tmp, "rb").read(), mode=0o600, t=FIRSTBOOT + 7)
    os.remove(tmp); os.remove(tmp + ".pub")

# /var/lib/dpkg/status from the Packages index (+ packages the persona adds)
EXTRA_PKGS = ["borgbackup", "python3-msgpack", "python3-packaging", "python3-pyfuse3", "sudo", "cron",
              "cron-daemon-common", "openssh-sftp-server", "rsync", "less", "vim-tiny", "unattended-upgrades",
              "qemu-guest-agent", "readline-common", "logrotate", "man-db", "systemd-timesyncd", "dbus",
              "systemd", "systemd-sysv", "libpam-systemd", "ifupdown", "isc-dhcp-client", "grub-pc", "grub-efi-amd64",
              "curl", "ca-certificates", "htop", "tmux", "lsof", "netcat-openbsd", "dnsutils", "bash-completion",
              "e2fsprogs", "parted", "xfsprogs", "smartmontools", "apt-listchanges", "needrestart", "pigz", "zstd", "openssl",
              "dmidecode", "xz-utils"]  # round 9: important/standard, in every Debian cloud image
debs = sorted(os.listdir(f"{FETCH}/debs"))
names = {d.split("_")[0] for d in debs} | set(EXTRA_PKGS)
stanzas = {}
for arch in ("amd64", "all"):
    with lzma.open(f"{FETCH}/Packages-{arch}.xz", "rt") as f:
        for block in f.read().split("\n\n"):
            m = re.match(r"Package: (\S+)", block)
            if m and m.group(1) in names and m.group(1) not in stanzas:
                stanzas[m.group(1)] = block
keep = ("Package", "Priority", "Section", "Installed-Size", "Maintainer", "Architecture", "Multi-Arch", "Source",
        "Version", "Replaces", "Provides", "Depends", "Pre-Depends", "Recommends", "Suggests", "Breaks", "Conflicts",
        "Description", "Homepage")
# round 8: what dpkg itself knows about each installed package (.list, md5sums, conffiles), from the real .debs
import io, tarfile
def _deb_tar(deb, what):
    r = subprocess.run(["dpkg-deb", what, deb], capture_output=True)
    return tarfile.open(fileobj=io.BytesIO(r.stdout)) if r.returncode == 0 else None
DEBINFO = {}
_debfile = {d.split("_")[0]: d for d in debs}
for name in sorted(stanzas):
    if name not in _debfile:
        continue
    deb = f"{FETCH}/debs/{_debfile[name]}"
    ctl, data = _deb_tar(deb, "--ctrl-tarfile"), _deb_tar(deb, "--fsys-tarfile")
    if ctl is None or data is None:
        continue
    cf, ctlfiles = {}, {}
    for m in ctl.getmembers():
        if m.isfile() and os.path.basename(m.name) in ("md5sums", "conffiles"):
            cf[os.path.basename(m.name)] = ctl.extractfile(m).read().decode("utf-8", "replace")
        if m.isfile() and os.path.basename(m.name) in ("preinst", "postinst", "prerm", "postrm", "shlibs", "symbols",
                                                       "triggers", "templates", "config"):
            ctlfiles[os.path.basename(m.name)] = ctl.extractfile(m).read()  # round 9: /var/lib/dpkg/info/<pkg>.<x>
    members = []
    for m in data.getmembers():
        pth = m.name[1:] if m.name.startswith("./") else "/" + m.name
        pth = pth.rstrip("/") or "/."
        members.append((pth, m))
    conff = [c for c in cf.get("conffiles", "").split("\n") if c.startswith("/")]
    cmd5 = {}
    for pth, m in members:
        if pth in conff and m.isfile():
            cmd5[pth] = hashlib.md5(data.extractfile(m).read()).hexdigest()
    DEBINFO[name] = {"members": members, "md5sums": cf.get("md5sums", ""), "conffiles": conff, "cmd5": cmd5,
                     "ctl": ctlfiles}
print("dpkg info from .debs:", len(DEBINFO))

out = []
for name in sorted(stanzas):
    fields, cur = {}, None
    for line in stanzas[name].splitlines():
        if line.startswith(" ") and cur:
            fields[cur] += "\n" + line
        elif ":" in line:
            cur, v = line.split(":", 1)
            fields[cur] = v.strip()
    lines = [f"Package: {name}", "Status: install ok installed"]
    lines += [f"{k}: {fields[k]}" for k in keep[1:] if k in fields and k not in ("Description", "Homepage")]
    di = DEBINFO.get(name)
    if di and di["conffiles"]:
        lines.append("Conffiles:\n" + "\n".join(f" {c} {di['cmd5'].get(c, '')}" for c in di["conffiles"]))
    lines += [f"{k}: {fields[k]}" for k in ("Description", "Homepage") if k in fields]
    out.append("\n".join(lines))
kpkg = f"""Package: linux-image-{KVER}
Status: install ok installed
Priority: optional
Section: kernel
Installed-Size: 398636
Maintainer: Debian Kernel Team <debian-kernel@lists.debian.org>
Architecture: amd64
Source: linux-signed-amd64 (6.1.172+1)
Version: 6.1.172-1
Depends: kmod, linux-base (>= 4.3~), initramfs-tools (>= 0.120+deb8u2) | linux-initramfs-tool
Recommends: firmware-linux-free, apparmor
Suggests: linux-doc-6.1, debian-kernel-handbook, grub-pc | grub-efi-amd64 | extlinux
Description: Linux 6.1 for 64-bit PCs (signed)"""
out.append(kpkg)
put("/var/lib/dpkg/status", "\n\n".join(out) + "\n\n", t=ts("2026-10-20 06:25:41"))
print("dpkg status packages:", len(out))

# round 8: /var/lib/dpkg/info/<pkg>.list/.md5sums/.conffiles (dpkg -L/-S/-V read them) + package files the image lacked
def lookup(path, depth=0):
    n = fsroot
    parts = [p for p in path.strip("/").split("/") if p]
    for i, part in enumerate(parts):
        if n is None or n[A_TYPE] != T_DIR:
            return None
        m = [c for c in n[A_CONTENTS] if c[A_NAME] == part]
        if not m:
            return None
        n = m[0]
        if n[A_TYPE] == T_LINK and (i < len(parts) - 1) and depth < 8:
            tgt = n[A_TARGET] if n[A_TARGET].startswith("/") else "/" + "/".join(parts[:i] + [n[A_TARGET]])
            n = lookup(os.path.normpath(tgt), depth + 1)
    return n
_pinfo = {}
for name in sorted(stanzas):
    f_ = dict(re.findall(r"^([A-Za-z-]+): (.*)$", stanzas[name], re.M))
    _pinfo[name] = f"{name}:amd64" if f_.get("Multi-Arch") == "same" and f_.get("Architecture") != "all" else name
_nodeb = {n for n in _pinfo if n not in DEBINFO}
_cont = {n: [] for n in _nodeb}
for arch in ("amd64", "all"):
    with gzip.open(f"{FETCH}/Contents-{arch}.gz", "rt", errors="replace") as f:
        for line in f:
            pth, _, pk = line.rstrip("\n").rpartition(" ")
            for q in pk.split(","):
                q = q.rsplit("/", 1)[-1]
                if q in _cont:
                    _cont[q].append("/" + pth.strip())
INFO = "/var/lib/dpkg/info"
infodir = mkdir(INFO)
infodir[A_CONTENTS][:] = [c for c in infodir[A_CONTENTS] if c[A_NAME].rsplit(".", 1)[0] in _pinfo.values()
                          or c[A_NAME] == "format"]
added = 0
for name, fname in sorted(_pinfo.items()):
    t = IMAGE + rnd("dpkg-info:" + name).randint(0, 1500)
    di = DEBINFO.get(name)
    if di:
        lst = ["/."] + [p for p, _m in di["members"] if p != "/."]
        sums = di["md5sums"]
        for p, m in di["members"]:
            if p == "/." or lookup(p) is not None:
                continue
            mode = m.mode & 0o7777
            if m.isdir():
                mkdir(p, uid=m.uid, gid=m.gid, mode=mode, t=int(m.mtime))
            elif m.issym():
                link(p, m.linkname, t=int(m.mtime))
            elif (m.isfile() or m.islnk()) and os.path.isfile(SRC + p):
                put(p, uid=m.uid, gid=m.gid, mode=mode, t=int(m.mtime), src=SRC + p)
            else:
                continue
            added += 1
    else:
        files = sorted(set(_cont.get(name, [])))
        dirs = set()
        for p in files:
            d = os.path.dirname(p)
            while d not in ("/", ""):
                dirs.add(d)
                d = os.path.dirname(d)
        lst = ["/."] + sorted(dirs | set(files))
        sums = "".join(f"{hashlib.md5(('pkgfile:' + name + p).encode()).hexdigest()}  {p[1:]}\n" for p in files
                       if not p.startswith("/etc/"))
    put(f"{INFO}/{fname}.list", "\n".join(lst) + "\n", t=t)
    if sums:
        put(f"{INFO}/{fname}.md5sums", sums, t=t)
    if di and di["conffiles"]:
        put(f"{INFO}/{fname}.conffiles", "\n".join(di["conffiles"]) + "\n", t=t)
print("dpkg info lists:", len(_pinfo), "files added from .debs:", added)

# ---------------------------------------------------------------- 5. the persona (BorgBackup repository server)
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "persona.py")).read())

# ---------------------------------------------------------------- 5b. round 9 (audit 6): files with a size but no bytes
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "build_fs_r9.py")).read())

# ---------------------------------------------------------------- 6. directory mtimes follow their newest entry
def fix_dirs(n, path):
    newest = 0
    for c in n[A_CONTENTS]:
        if c[A_TYPE] == T_DIR and isinstance(c[A_CONTENTS], list):
            fix_dirs(c, f"{path}/{c[A_NAME]}")
            continue  # a change deep inside a subdirectory does not touch this directory's mtime
        newest = max(newest, c[A_CTIME])
    top = path.split("/")[1] if path else ""
    if newest and top not in ("proc", "sys", "dev", "run") and path not in ("", "/tmp"):
        n[A_CTIME] = min(max(n[A_CTIME], newest), NOW)


fix_dirs(fsroot, "")
fsroot[A_SIZE], fsroot[A_CTIME] = 4096, IMAGE + 900  # "/" was Docker's (size 0, 2024)
r9_after_fix_dirs()
pickle.dump(fsroot, open(PK, "wb"))
subprocess.run(["chown", "-R", "cowrie:cowrie", DATA, HONEYFS, PK])
print("pickle written:", PK)
