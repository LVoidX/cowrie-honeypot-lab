"""Find the files the fake fs lists with a size but no contents, work out which Debian 12 packages own them
(Contents-amd64), download those .debs from deb.debian.org and unpack them (dpkg-deb -x, no maintainer scripts run)
into OUT. Run as root on the honeypot VM:  python3 rootfs_fetch.py /home/cowrie/cowrie/var/custom-fs.pickle /root/hp-rootfs"""
import gzip, lzma, os, pickle, stat, subprocess, sys, urllib.request, collections
A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET, A_REALFILE = range(10)
T_LINK, T_DIR, T_FILE = 0, 1, 2
pk, OUT = sys.argv[1], sys.argv[2]
MIRROR = "https://deb.debian.org/debian"
os.makedirs(f"{OUT}/debs", exist_ok=True); os.makedirs(f"{OUT}/root", exist_ok=True)
fsroot = pickle.load(open(pk, "rb"))
empty = []
def walk(node, path):
    for c in node[A_CONTENTS]:
        p = f"{path}/{c[A_NAME]}"
        if c[A_TYPE] == T_DIR:
            walk(c, p)
        elif c[A_TYPE] == T_FILE and c[A_SIZE] > 0 and not c[A_REALFILE] and not isinstance(c[A_CONTENTS], bytes):
            empty.append(p)
walk(fsroot, "")
print("empty files:", len(empty))
def variants(p):
    v = {p.lstrip("/")}
    for d in ("bin", "sbin", "lib", "lib64"):
        if p.startswith(f"/{d}/"): v.add("usr" + p)
        if p.startswith(f"/usr/{d}/"): v.add(p[5:])
    return v
want = {}
for p in empty:
    for v in variants(p): want[v] = p
def fetch(url, dest):
    if not os.path.exists(dest):
        urllib.request.urlretrieve(url, dest)
    return dest
owner = {}
for arch in ("amd64", "all"):
    cf = fetch(f"{MIRROR}/dists/bookworm/main/Contents-{arch}.gz", f"{OUT}/Contents-{arch}.gz")
    with gzip.open(cf, "rt", errors="replace") as f:
        for line in f:
            path, _, pkgs = line.rstrip("\n").rpartition(" ")
            path = path.strip()
            if path in want and want[path] not in owner:
                owner[want[path]] = pkgs.split(",")[0].split("/")[-1]
print("owned:", len(owner), "unowned:", len(empty) - len(owner))
pkgs = collections.Counter(owner.values())
print("packages:", len(pkgs)); print(pkgs.most_common(40))
fn = {}
for arch in ("amd64", "all"):
    pf = fetch(f"{MIRROR}/dists/bookworm/main/binary-{arch}/Packages.xz", f"{OUT}/Packages-{arch}.xz")
    cur = None
    with lzma.open(pf, "rt") as f:
        for line in f:
            if line.startswith("Package: "): cur = line[9:].strip()
            elif line.startswith("Filename: ") and cur: fn.setdefault(cur, line[10:].strip())
for name in pkgs:
    if name not in fn: print("no Filename for", name); continue
    deb = fetch(f"{MIRROR}/{fn[name]}", f"{OUT}/debs/{os.path.basename(fn[name])}")
    subprocess.run(["dpkg-deb", "-x", deb, f"{OUT}/root"], check=True)
open(f"{OUT}/unowned.txt", "w").write("\n".join(sorted(set(empty) - set(owner))) + "\n")
open(f"{OUT}/owner.tsv", "w").write("".join(f"{p}\t{o}\n" for p, o in sorted(owner.items())))
print("done")
