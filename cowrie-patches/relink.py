"""Relative symlinks (lab realism patch, 2026-12-10).
Stock Cowrie's getfile() never tracks the directory it is in (`# cwd = ...` is commented out), so a relative link
target is resolved from "/". Most links in the fs pickle were written for that ("usr/bin/mawk"), but real package
links are relative to their own folder (/usr/sbin/mkfs.ext4 -> mke2fs) and were broken: `mkfs.ext4` said
"command not found". Fix: keep the old lookup, and if it fails, resolve against the link's own directory."""
import pathlib

p = pathlib.Path("src/cowrie/shell/fs.py")
s = p.read_text()
if "relink patch" in s:
    print("relink already patched")
else:
    old = '''                            fileobj = self.getfile(
                                "/".join((cwd, x[A_TARGET])),
                                follow_symlinks=follow_symlinks,
                            )
'''
    new = '''                            fileobj = self.getfile(  # relink patch: old root-relative lookup first
                                "/" + x[A_TARGET],
                                follow_symlinks=follow_symlinks,
                            )
                            if not fileobj and cwd:  # relink patch: then relative to the link's own folder
                                fileobj = self.getfile(
                                    __import__("posixpath").normpath(cwd + "/" + x[A_TARGET]),
                                    follow_symlinks=follow_symlinks,
                                )
'''
    assert s.count(old) == 1 and s.count("            # cwd = '/'.join((cwd, piece))") == 1
    s = s.replace(old, new)
    s = s.replace("            # cwd = '/'.join((cwd, piece))", "            cwd = cwd + \"/\" + piece  # relink patch")
    p.write_text(s)
    print("relink patched")

# Full paths ran the bundled canned text (stock 2013 `dmesg` etc.) BEFORE the emulated command, so `dmesg` and
# `/bin/dmesg` behaved differently. Emulation first, the same as a bare command name.
p = pathlib.Path("src/cowrie/shell/protocol.py")
s = p.read_text()
old = """        output = self._text_command_output(path)
        if output is not None:
            return self.txtcmd(output)

        emulation = self._emulation(path)
        if emulation is not None:
            return emulation
"""
new = """        emulation = self._emulation(path)  # relink patch: emulation before canned text
        if emulation is not None:
            return emulation

        output = self._text_command_output(path)
        if output is not None:
            return self.txtcmd(output)
"""
if "relink patch: emulation before" in s:
    print("protocol order already patched")
else:
    assert s.count(old) == 1
    p.write_text(s.replace(old, new))
    print("protocol order patched")

# Session cap: transport.py set a 300 s timeout after login and never reset it, so EVERY ssh session was cut at
# exactly 5:00 (an auditor spotted the identical 5:00 durations in `last`). Real sshd has no cap. Reset it on every
# received packet (= idle timeout), and raise both idle timeouts to 15 min.
p = pathlib.Path("src/cowrie/ssh/transport.py")
s = p.read_text()
if "relink patch: idle" not in s:
    old = '''        packets.

        @type data: C{str}'''
    assert s.count(old) == 1
    i = s.index(old)
    j = s.index('"""', i) + 3  # end of the docstring
    s = s[:j] + "\n        if getattr(self, \"timeOut\", None):  # relink patch: idle, not absolute\n            self.resetTimeout()" + s[j:]
    s = s.replace('"honeypot", "interactive_timeout", fallback=300', '"honeypot", "interactive_timeout", fallback=900')
    p.write_text(s)
    print("transport idle timeout patched")
p = pathlib.Path("src/cowrie/shell/protocol.py")
s = p.read_text()
if '"idle_timeout", fallback=900' not in s:
    s = s.replace('"honeypot", "idle_timeout", fallback=180', '"honeypot", "idle_timeout", fallback=900')
    p.write_text(s)
    print("shell idle timeout 900")
