"""Cowrie realism patch (2026-12-08): support bash's `! cmd` pipeline negation.
Stock Cowrie treats `!` as a command name -> "bash: line 1: !: command not found", a clear honeypot tell
(seen from a Go-based scanner running `if ! _filter_find_utility uname; ...`).
Run on the honeypot as user cowrie, from /home/cowrie/cowrie:  cowrie-env/bin/python patches/bang_negation.py
Idempotent (marker). Re-apply after every Cowrie update, then restart cowrie."""
import pathlib
import sys

P = pathlib.Path("src/cowrie/shell/honeypot.py")
MARK = "# lab realism patch: bang negation"
s = P.read_text()
if MARK in s:
    print("already patched"); sys.exit(0)

HOOK_ANCHOR = """        # A redirection on a compound command ("(...) > f", "done 2>&1")"""
HOOK = f"""        {MARK}
        negated = _strip_bang(command)
        if negated is not None:
            self.cmdpending[0:0] = [negated, _Continuation(self._invert_status)]
            self._advance()
            return

"""
METHOD_ANCHOR = "    def runCommand(self):"
METHOD = f"""    def _invert_status(self) -> None:
        {MARK}: `! cmd` -> exit status 0 becomes 1, anything else becomes 0 (like bash)
        self.last_exit_code = 0 if self.last_exit_code else 1
        self._advance()

"""
FUNC_ANCHOR = "class HoneyPotShell:"
FUNC = f'''def _strip_bang(command):
    """{MARK}: if `command` (or the first stage of a pipeline) starts with a lone `!` word,
    return a copy without it (joined with op=None, as the original op was already evaluated); else None."""
    import dataclasses
    target = command.stages[0] if isinstance(command, Pipeline) and command.stages else command
    if not isinstance(target, Command) or len(target.items) < 2:
        return None
    first = target.items[0]
    children = getattr(first, "children", None)
    if not children or len(children) != 1 or getattr(children[0], "type", None) != "LITERAL" or str(children[0]) != "!":
        return None
    stripped = dataclasses.replace(target, items=target.items[1:])
    if target is command:
        return dataclasses.replace(stripped, op=None)
    return dataclasses.replace(command, stages=[stripped, *command.stages[1:]], op=None)


'''
for anchor in (HOOK_ANCHOR, METHOD_ANCHOR, FUNC_ANCHOR):
    if s.count(anchor) != 1:
        sys.exit(f"anchor not found exactly once (Cowrie changed?): {anchor.strip()}")
s = s.replace(HOOK_ANCHOR, HOOK + HOOK_ANCHOR)
s = s.replace(METHOD_ANCHOR, METHOD + METHOD_ANCHOR)
s = s.replace(FUNC_ANCHOR, FUNC + FUNC_ANCHOR)
compile(s, str(P), "exec")
P.with_suffix(".py.orig").write_text(P.read_text())
P.write_text(s)
print("patched")
