"""Cowrie realism patch (2026-12-08): add the `shift` and `return` shell builtins.
Stock Cowrie answers "shift: command not found" / "return: command not found" - a function like
`f() { name=$1; shift; ...; return 1; }` (used by a Go-based scanner to test the shell) then misbehaves.
Run on the honeypot as user cowrie, from /home/cowrie/cowrie:  cowrie-env/bin/python patches/shift_return.py
Idempotent (marker). Re-apply after every Cowrie update, then restart cowrie."""
import pathlib
import sys

P = pathlib.Path("src/cowrie/commands/base.py")
MARK = "# lab realism patch: shift/return"
s = P.read_text()
if MARK in s:
    print("already patched"); sys.exit(0)

CODE = f'''

{MARK}
class Command_shift(HoneyPotCommand):
    """``shift [n]``: drop the first n (default 1) positional parameters; status 1 if n > $#."""

    def start(self) -> None:
        try:
            n = int(self.args[0]) if self.args else 1
        except ValueError:
            self.errorWrite(f"{{self.shell.error_prefix()}}shift: {{self.args[0]}}: numeric argument required\\n")
            self.exit(1)
            return
        count = int(self.shell.environ.get("#", "0") or 0)
        if n < 0 or n > count:
            self.exit(1)
            return
        params = [self.shell.environ.get(str(i), "") for i in range(1, count + 1)]
        self.shell.replace_positional_params(params[n:])
        self.exit(0)


commands["shift"] = Command_shift


class Command_return(HoneyPotCommand):
    """``return [n]``: leave the running shell function with status n (default: the last status).
    Drops the function's remaining queued statements up to the function-end continuation that
    _call_function queues (its ``restore`` callback), running on_discard of dropped loop entries."""

    def start(self) -> None:
        shell = self.shell
        if self.args:
            try:
                code = int(self.args[0]) & 0xFF
            except ValueError:
                self.errorWrite(f"{{shell.error_prefix()}}return: {{self.args[0]}}: numeric argument required\\n")
                code = 2
        else:
            code = shell.last_exit_code
        pending = shell.cmdpending
        idx = next((i for i, node in enumerate(pending)
                    if type(node).__name__ == "_Continuation"
                    and "_call_function" in getattr(node.fn, "__qualname__", "")), None)
        if idx is None:
            self.errorWrite(f"{{shell.error_prefix()}}return: can only `return' from a function or sourced script\\n")
            self.exit(1)
            return
        for node in pending[:idx]:
            if type(node).__name__ == "_Continuation" and node.on_discard is not None:
                node.on_discard()
        del pending[:idx]
        shell._loop_signal = None
        self.exit(code)


commands["return"] = Command_return
'''
s = s.rstrip("\n") + "\n" + CODE
compile(s, str(P), "exec")
P.with_suffix(".py.orig").write_text(P.read_text())
P.write_text(s)
print("patched")
