"""Cowrie realism patch (2026-12-08): pathname expansion (globbing) in the shell.
Stock Cowrie never expands * ? [..] (bashparse.py: "left to the individual command implementations"), so
`echo /etc/host*` prints `/etc/host*` and `for pid in /proc/[0-9]*` loops once over the literal pattern -
one command exposes the honeypot. A Mirai-style loader (103.153.68.126) runs exactly that /proc loop.
Bash rules implemented: only unquoted literal text and unquoted expansions are glob-active (quoted / escaped
text is literal); a word with no match stays as typed; `*`/`?` don't match a leading '.'; results sorted;
expansion only for words that stay one field (no IFS split) - assignments, case words, redirect targets
are never globbed (they are evaluated with split=False).
Run as user cowrie from /home/cowrie/cowrie:  cowrie-env/bin/python patches/glob_expand.py  (idempotent)."""
import pathlib
import sys

P = pathlib.Path("src/cowrie/shell/bashparse.py")
MARK = "# lab realism patch: globbing"
s = P.read_text()
if MARK in s:
    # r14 upgrade for boxes patched before extglob: an unquoted ( also sends the word to the glob expander
    _o = 'for c in "*?[") for t, a in gparts):\n'
    _n = 'for c in "*?[(") for t, a in gparts):  # r14: ( = extglob\n'
    if _o in s:
        P.write_text(s.replace(_o, _n)); print("upgraded (extglob)"); sys.exit(0)
    print("already patched"); sys.exit(0)


def sub(old, new, count=1):
    global s
    assert s.count(old) == count, f"bashparse.py changed upstream: {old[:60]!r} x{s.count(old)}"
    s = s.replace(old, new)


# 1) collect (text, glob_active) parts while evaluating a word
sub("        pieces: list[tuple[str, bool] | None] = []\n        for atom in word.children:\n",
    "        pieces: list[tuple[str, bool] | None] = []\n"
    f"        gparts: list[tuple[str, bool]] = []  {MARK}\n"
    "        for atom in word.children:\n")
sub("                for i, segment in enumerate(segments):\n"
    "                    if i:\n"
    "                        pieces.append(None)\n"
    "                    pieces.append((segment, False))\n"
    "                continue\n",
    "                for i, segment in enumerate(segments):\n"
    "                    if i:\n"
    "                        pieces.append(None)\n"
    "                    pieces.append((segment, False))\n"
    "                gparts.append((\" \".join(segments), False))\n"
    "                continue\n")
sub("            pieces.append((await self._eval_atom(line, atom), unquoted))\n",
    "            _text = await self._eval_atom(line, atom)\n"
    "            pieces.append((_text, unquoted))\n"
    "            gparts.append((_text, unquoted or (isinstance(atom, Token) and atom.type != \"ESC\")))\n")
# 2) expand after field splitting
sub("            return [\"\".join(\" \" if piece is None else piece[0] for piece in pieces)]\n"
    "        return self._split_fields(pieces)\n",
    "            return [\"\".join(\" \" if piece is None else piece[0] for piece in pieces)]\n"
    "        fields = self._split_fields(pieces)\n"
    "        if len(fields) == 1 and any(a and any(c in t for c in \"*?[(\") for t, a in gparts):  # r14: ( = extglob\n"
    "            try:\n"
    "                matches = self._glob_expand(gparts)\n"
    "            except Exception:  # never break a command line over this patch\n"
    "                matches = []\n"
    "            if matches:\n"
    "                return matches\n"
    "        return fields\n")

# 3) the matcher itself, added to BashParser
GLOB = f'''
    {MARK}
    def _glob_expand(self, gparts: list[tuple[str, bool]]) -> list[str]:
        """Expand one word's (text, active) parts against the fake filesystem; [] when nothing matches."""
        import posixpath
        import re as _re

        chars = [(c, a) for t, a in gparts for c in t]
        comps: list[list[tuple[str, bool]]] = [[]]
        for c, a in chars:
            if c == "/":
                comps.append([])
            else:
                comps[-1].append((c, a))
        absolute = bool(chars) and chars[0][0] == "/"
        proto = getattr(self.context, "protocol", None)
        fs = getattr(proto, "fs", None)
        cwd = getattr(self.context, "cwd", None) or getattr(proto, "cwd", None) or "/"  # the shell tracks cd
        if fs is None:
            return []

        def is_glob(comp):
            return any(a and c in "*?[" for c, a in comp)

        def regex(comp):
            out, i = [], 0
            while i < len(comp):
                c, a = comp[i]
                if a and c == "*":
                    out.append("[^/]*")
                elif a and c == "?":
                    out.append("[^/]")
                elif a and c == "[":
                    j = i + 1
                    if j < len(comp) and comp[j][0] in "!^":
                        j += 1
                    if j < len(comp) and comp[j][0] == "]":
                        j += 1
                    while j < len(comp) and comp[j][0] != "]":
                        j += 1
                    if j >= len(comp):
                        out.append(_re.escape(c))
                    else:
                        body = "".join(x for x, _ in comp[i + 1:j])
                        neg = body[:1] in ("!", "^")
                        body = (body[1:] if neg else body).replace("\\\\", "\\\\\\\\")
                        out.append("[" + ("^" if neg else "") + body + "]")
                        i = j
                else:
                    out.append(_re.escape(c))
                i += 1
            return "".join(out)

        # results: (shown path, real path)
        if absolute:
            results = [("", "/")]
            comps = comps[1:]
        else:
            results = [("", cwd)]
        for n, comp in enumerate(comps):
            last = n == len(comps) - 1
            text = "".join(c for c, _ in comp)
            nxt = []
            for shown, real in results:
                if not is_glob(comp):
                    rp = posixpath.normpath(posixpath.join(real, text)) if text else real
                    if text in ("", ".", "..") or fs.exists(rp):
                        nxt.append((shown + text + ("" if last else "/"), rp))
                    continue
                try:
                    names = fs.listdir(real) if fs.isdir(real) else []
                except Exception:
                    names = []
                rx = _re.compile(regex(comp), _re.DOTALL)
                dot_ok = bool(comp) and comp[0][0] == "."
                for name in sorted(names):
                    if name.startswith(".") and not dot_ok:
                        continue
                    if rx.fullmatch(name):
                        rp = posixpath.join(real, name)
                        if not last and not fs.isdir(rp):
                            continue
                        nxt.append((shown + name + ("" if last else "/"), rp))
            results = nxt
            if not results:
                return []
        if absolute:
            return ["/" + shown for shown, _ in results]
        return [shown for shown, _ in results]

'''
sub("    @staticmethod\n    def _split_fields(", GLOB + "    @staticmethod\n    def _split_fields(")
compile(s, str(P), "exec")
orig = P.with_name("bashparse.py.orig-glob")
if not orig.exists():
    orig.write_text(P.read_text())
P.write_text(s)
print("patched")
