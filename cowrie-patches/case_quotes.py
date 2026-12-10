"""Cowrie realism patch (2026-12-08): bash-style `case` pattern matching.
Stock Cowrie only strips quotes when they wrap the WHOLE pattern, then fnmatch()es the rest, so mixed
patterns like  'check_x_status':*)  or  *'status:0')  never match (bash: quoted parts are literal,
unquoted * ? [..] are globs). A Go-based scanner's `top` test uses exactly that and logged "top-failed".
Run on the honeypot as user cowrie from /home/cowrie/cowrie:  cowrie-env/bin/python patches/case_quotes.py
Idempotent (marker). Re-apply after every Cowrie update, then restart cowrie."""
import pathlib
import sys

P = pathlib.Path("src/cowrie/shell/honeypot.py")
MARK = "# lab realism patch: case patterns"
s = P.read_text()
if MARK in s:
    print("already patched"); sys.exit(0)

FUNC = f'''
{MARK}
def _case_pattern_regex(pattern: str) -> str:
    """Translate a raw bash case pattern to a regex: quoted parts ('..', "..", \\\\x) are literal,
    unquoted * ? [...] are globs (with [!..] / [^..] negation)."""
    import re as _re

    out = []
    i, n = 0, len(pattern)
    while i < n:
        c = pattern[i]
        if c == "'":
            j = pattern.find("'", i + 1)
            j = n if j < 0 else j
            out.append(_re.escape(pattern[i + 1:j]))
            i = j + 1
        elif c == '"':
            j = i + 1
            lit = []
            while j < n and pattern[j] != '"':
                if pattern[j] == "\\\\" and j + 1 < n and pattern[j + 1] in '"\\\\$`':
                    j += 1
                lit.append(pattern[j])
                j += 1
            out.append(_re.escape("".join(lit)))
            i = j + 1
        elif c == "\\\\" and i + 1 < n:
            out.append(_re.escape(pattern[i + 1]))
            i += 2
        elif c == "*":
            out.append(".*")
            i += 1
        elif c == "?":
            out.append(".")
            i += 1
        elif c == "[":
            j = i + 1
            if j < n and pattern[j] in "!^":
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 1
            if j >= n:
                out.append(_re.escape(c))
                i += 1
            else:
                body = pattern[i + 1:j]
                neg = body[:1] in ("!", "^")
                body = body[1:] if neg else body
                body = body.replace("\\\\", "\\\\\\\\")
                out.append("[" + ("^" if neg else "") + body + "]")
                i = j + 1
        else:
            out.append(_re.escape(c))
            i += 1
    return "".join(out)


def _case_match(word: str, pattern: str) -> bool:
    import fnmatch as _fn
    import re as _re

    try:
        return _re.fullmatch(_case_pattern_regex(pattern), word, _re.DOTALL) is not None
    except _re.error:
        return _fn.fnmatchcase(word, pattern)


'''
old_call = "if fnmatch.fnmatchcase(word, self._strip_quotes(pattern)):"
assert s.count(old_call) == 1, "honeypot.py case code changed upstream"
assert s.count("\nclass HoneyPotShell") == 1
s = s.replace(old_call, "if _case_match(word, pattern):")
s = s.replace("\nclass HoneyPotShell", FUNC + "\nclass HoneyPotShell", 1)
compile(s, str(P), "exec")
orig = P.with_name("honeypot.py.orig-case")
if not orig.exists():
    orig.write_text(P.read_text())
P.write_text(s)
print("patched")
