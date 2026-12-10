"""Run on the honeypot as user cowrie from /home/cowrie/cowrie with PYTHONPATH=src:
   cowrie-env/bin/python <this> <realism-dir>
Writes realism/fs/* contents (+ sizes) into var/custom-fs.pickle and adds /usr/bin entries for txtcmds
that are missing from the fake filesystem (copied from lscpu's entry). Backs up the pickle first."""
import os, pickle, shutil, sys, time
from cowrie.shell import fs as F
R = sys.argv[1]; P = "var/custom-fs.pickle"
shutil.copy(P, P + ".bak-" + time.strftime("%Y%m%d%H%M%S"))
t = pickle.load(open(P, "rb"))
def get(path):
    n = t
    for part in path.strip("/").split("/"):
        n = next(c for c in n[F.A_CONTENTS] if c[F.A_NAME] == part)
    return n
for root, _, files in os.walk(os.path.join(R, "fs")):
    for f in files:
        local = os.path.join(root, f); vpath = "/" + os.path.relpath(local, os.path.join(R, "fs")).replace(os.sep, "/")
        try:
            n = get(vpath)
        except StopIteration:
            print("skipped (not in the fs):", vpath); continue
        data = open(local, "rb").read()
        assert n[F.A_TYPE] == F.T_FILE, vpath
        n[F.A_CONTENTS] = data; n[F.A_SIZE] = 0 if vpath.startswith("/proc/") else len(data)  # real /proc files report 0; print("set", vpath, len(data))
tmpl = get("/usr/bin/lscpu")
for root, _, files in os.walk(os.path.join(R, "txtcmds")):
    for f in files:
        vdir = "/" + os.path.relpath(root, os.path.join(R, "txtcmds")).replace(os.sep, "/")
        d = get(vdir)
        if not any(c[F.A_NAME] == f for c in d[F.A_CONTENTS]):
            new = list(tmpl); new[F.A_NAME] = f; d[F.A_CONTENTS].append(new); print("added", vdir + "/" + f)
pickle.dump(t, open(P, "wb"))
