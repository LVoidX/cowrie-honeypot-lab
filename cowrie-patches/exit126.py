"""Cowrie realism patch (2026-12-08): `./` (or any directory run as a command) exits 126 like bash, not 127.
A Mirai-style loader (80.94.92.69) runs `./` as a shell test; bash says "Is a directory" with status 126.
Run on the honeypot as user cowrie, from /home/cowrie/cowrie:  cowrie-env/bin/python patches/exit126.py
Idempotent (marker). Re-apply after every Cowrie update, then restart cowrie."""
import pathlib
import sys

P = pathlib.Path("src/cowrie/shell/honeypot.py")
MARK = "# lab realism patch: exit126"
s = P.read_text()
if MARK in s:
    print("already patched"); sys.exit(0)

OLD = "            self.last_exit_code = 127  # command not found\n"
NEW = (OLD +
       f"            {MARK}\n"
       "            if cmd[:1] in (\".\", \"/\") and self.protocol.fs.isdir(\n"
       "                    self.protocol.fs.resolve_path(cmd, self.cwd)):\n"
       "                self.last_exit_code = 126\n")
if s.count(OLD) != 1:
    print("anchor not found", s.count(OLD)); sys.exit(1)
s = s.replace(OLD, NEW)
compile(s, str(P), "exec")
P.with_suffix(".py.orig-126").write_text(P.read_text())
P.write_text(s)
print("patched")
