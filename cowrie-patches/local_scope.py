"""Cowrie realism patch (2026-12-10): make `local` variables really local to the shell function.
Before: `f() { local d=x; }; f; echo "[$d]"` printed [x] (local behaved like a global assignment).
A Go-based emulation detector and the "Flutter" dropper both rely on function-local variables.
_call_function now pushes a frame; Command_local (shellbits.py) stores the caller's old value in it;
the function-end restore puts the old values back (or unsets names that did not exist).
Run on the honeypot as user cowrie, from /home/cowrie/cowrie:  cowrie-env/bin/python patches/local_scope.py
Idempotent (marker). Re-apply after every Cowrie update, then restart cowrie."""
import pathlib
import sys

P = pathlib.Path("src/cowrie/shell/honeypot.py")
MARK = "# lab realism patch: local scope"
s = P.read_text()
if MARK in s:
    print("already patched"); sys.exit(0)

old_push = "        saved_loop_depth, self._loop_depth = self._loop_depth, 0\n"
new_push = old_push + (
    f"        {MARK}\n"
    "        frames = self.__dict__.setdefault(\"_local_frames\", [])\n"
    "        frames.append({})\n")
old_restore = "            self._loop_depth = saved_loop_depth\n            self._advance()\n"
new_restore = (
    "            self._loop_depth = saved_loop_depth\n"
    "            frame = frames.pop() if frames else {}\n"
    "            for key, old in frame.items():\n"
    "                if old is None:\n"
    "                    self.environ.pop(key, None)\n"
    "                else:\n"
    "                    self.environ[key] = old\n"
    "            self._advance()\n")
if s.count(old_push) != 1 or s.count(old_restore) != 1:
    sys.exit("local_scope: anchor not found exactly once - honeypot.py changed, check _call_function")
s = s.replace(old_push, new_push).replace(old_restore, new_restore)
P.write_text(s)
print("patched")
