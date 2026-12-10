"""Cowrie realism patch (2026-12-09): add the `trap` shell builtin.
Stock Cowrie answers "trap: command not found" - a script bot ran `trap cleanup EXIT` (36.255.97.219), on real
bash that is silent. Traps are accepted and forgotten (Cowrie never fires signals); `trap -l` lists signals,
`trap` / `trap -p` print nothing (no traps set), a bad signal name gives bash's error + status 1.
Run on the honeypot as user cowrie, from /home/cowrie/cowrie:  cowrie-env/bin/python patches/trap.py
Idempotent (marker). Re-apply after every Cowrie update, then restart cowrie."""
import pathlib
import sys

P = pathlib.Path("src/cowrie/commands/base.py")
MARK = "# lab realism patch: trap"
s = P.read_text()
if MARK in s:
    print("already patched"); sys.exit(0)

CODE = f'''

{MARK}
_TRAP_SIGS = ["HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "BUS", "FPE", "KILL", "USR1", "SEGV", "USR2", "PIPE",
              "ALRM", "TERM", "STKFLT", "CHLD", "CONT", "STOP", "TSTP", "TTIN", "TTOU", "URG", "XCPU", "XFSZ",
              "VTALRM", "PROF", "WINCH", "IO", "PWR", "SYS"]


class Command_trap(HoneyPotCommand):
    """``trap [-lp] [[action] signal ...]``: bash builtin; traps are accepted silently."""

    def start(self) -> None:
        args = list(self.args)
        if args and args[0] == "-l":
            row = []
            for i, n in enumerate(_TRAP_SIGS, 1):
                row.append(f"{{i:2d}}) SIG{{n}}")
                if len(row) == 5:
                    self.write("\\t".join(row) + "\\n"); row = []
            if row:
                self.write("\\t".join(row) + "\\n")
            self.exit(0)
            return
        if args and args[0] in ("-p", "--"):
            args = args[1:]
        sigs = args[1:] if len(args) > 1 else []
        for sig in sigs:
            name = sig.upper().removeprefix("SIG")
            ok = name in ("EXIT", "ERR", "DEBUG", "RETURN") or name in _TRAP_SIGS or (
                sig.isdigit() and 0 <= int(sig) <= 64)
            if not ok:
                self.errorWrite(f"{{self.shell.error_prefix()}}trap: {{sig}}: invalid signal specification\\n")
                self.exit(1)
                return
        self.exit(0)


commands["trap"] = Command_trap
'''
P.write_text(s.rstrip("\n") + "\n" + CODE)
print("trap patched")
