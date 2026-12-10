"""lab realism patch: shell r8 (round 8, 2026-12-10). Run from /home/cowrie/cowrie as cowrie (apply.sh).
Hooks bashparse.py / honeypot.py / protocol.py into src/cowrie/shell/hh_shell.py (copied by apply.sh):
$- / $!, the full ${...} operator set, brace expansion, indexed arrays, [[ ]], `cmd &` jobs, pipefail/PIPESTATUS,
BASH_SUBSHELL, one PPID everywhere, unset of computed variables, persistent ~/.bash_history (HISTCONTROL=ignoreboth),
UTF-8 typing, no "auto-logout" text, dash-style "not found" for sh -c."""
import pathlib
import sys

MARK = "# lab realism patch: shell r8"
failed = False
VER = __import__("hashlib").sha256(pathlib.Path(__file__).read_bytes()).hexdigest()[:10]


def patch(path, edits):
    global failed
    p = pathlib.Path(path)
    s = p.read_text()
    bak = p.with_name(p.name + ".orig-r8")
    stamp = f"{MARK} v={VER}"
    if stamp in s:
        print(f"{path}: already patched (r8)")
        return
    if MARK in s:  # an older r8 version: start again from the pre-r8 copy
        s = bak.read_text()
    if not bak.exists():
        bak.write_text(s)
    for old, new, count in edits:
        n = s.count(old)
        if n != count:
            print(f"{path}: anchor found {n}x (want {count}): {old[:70]!r}")
            failed = True
            return
        s = s.replace(old, new)
    s += f"\n{stamp}\n"
    p.write_text(s)
    print(f"{path}: patched (r8)")


HH = "from cowrie.shell import hh_shell as _hh  # lab realism patch: shell r8"

# ---------------------------------------------------------------- bashparse.py
patch("src/cowrie/shell/bashparse.py", [
    # $- and ${-}
    ("BRACE_NAME: /[_a-zA-Z0-9]+|[?@$#!*]/", "BRACE_NAME: /[_a-zA-Z0-9]+|[?@$#!*-]/", 1),
    ("DOLLAR_SPECIAL: /\\$[?@$#!*]/", "DOLLAR_SPECIAL: /\\$[?@$#!*-]/", 1),
    ("BARE_DOLLAR: /\\$(?![_a-zA-Z0-9{(?@$#!*])/", "BARE_DOLLAR: /\\$(?![_a-zA-Z0-9{(?@$#!*-])/", 1),
    ('_SPECIAL_PARAMS = frozenset("?@$#!*")', '_SPECIAL_PARAMS = frozenset("?@$#!*-")', 1),
    # every ${...} that is not a plain ${name}: one token, expanded by hh_shell.param
    ("PARAM_OP: /\\$\\{(?:#[_a-zA-Z0-9]+|[_a-zA-Z0-9]+(?:##?|%%?|:?[-+])[^}$`'\"\\\\]*)\\}/",
     "PARAM_OP: /\\$\\{(?![_a-zA-Z0-9]+\\}|[?@$#!*-]\\})(?:[^{}'\"`\\\\$]|\\\\.|'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`"
     "|\\$\\{[^{}]*\\}|\\$(?!\\{))+\\}/", 1),
    # a=(x y z) / a+=(...) as the first atom of a word; [[ ... ]] as one word
    ("word: _atom (_atom | HASH_LITERAL)*",
     "word: (_atom | ARRAY_ASSIGN) (_atom | HASH_LITERAL)*\n"
     "ARRAY_ASSIGN: /[_a-zA-Z][_a-zA-Z0-9]*\\+?=\\((?:[^()'\"\\\\`]|\\\\.|'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|\\$\\([^()]*\\))*\\)/\n"
     "dbracket: DBRACKET -> word\n"
     "DBRACKET: /\\[\\[(?=[ \\t])(?:[^\\]'\"\\\\\\n]|\\\\.|'[^']*'|\"(?:[^\"\\\\]|\\\\.)*\"|\\](?!\\]))*\\]\\](?![^ \\t\\r\\n;&|)])/", 1),
    ("_content: subshell | word | _funcdef | case_clause | _COMMENT",
     "_content: subshell | word | _funcdef | case_clause | _COMMENT | dbracket", 1),
    ("LITERAL: /(?!#|\\d+[<>]|", "LITERAL: /(?!#|\\[\\[[ \\t](?=[^\\n]*\\]\\])|\\d+[<>]|", 1),
    ('_ASSIGNMENT_PREFIX = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")',
     '_ASSIGNMENT_PREFIX = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\\[[^\\]]*\\])?\\+?=")', 1),
    ('            and first.type == "LITERAL"\n            and _ASSIGNMENT_PREFIX',
     '            and first.type in ("LITERAL", "ARRAY_ASSIGN")\n            and _ASSIGNMENT_PREFIX', 1),
    # & ends a statement and backgrounds it
    ('_STATEMENT_END = frozenset({"SEP", "NEWLINE"})', '_STATEMENT_END = frozenset({"SEP", "NEWLINE", "AMP"})', 1),
    ('        return self._token_type(node) in ("SEP", "NEWLINE")',
     '        return self._token_type(node) in ("SEP", "NEWLINE", "AMP")', 1),
    ("""                separator = cursor.next()
                if self._token_type(separator) == "NEWLINE":
                    line_start = len(statements)
""", """                separator = cursor.next()
                if self._token_type(separator) == "NEWLINE":
                    line_start = len(statements)
                if self._token_type(separator) == "AMP":  # lab realism patch: shell r8: cmd &
                    if not seen or pending_op is not None or not statements:
                        statements.append(SyntaxError_(token="&", lineno=self._node_line(separator)))
                        return statements
                    try:
                        statements[-1].hh_bg = True
                    except Exception:
                        pass
""", 1),
    # ${...} through hh_shell (async: operands may hold $(...))
    ("self._expand_param_op(", "await self._hh_param(", 3),
    ("    def _expand_param_op(self, node: Tree[Token]) -> str:",
     f"""    async def _hh_param(self, node: Tree[Token]) -> str:
        {HH}
        return await _hh.param(self, self._leaf_value(node)[2:-1])

    def _expand_param_op(self, node: Tree[Token]) -> str:""", 1),
    ("""        if node.data == "dollar_brace":
            return "${" + self._leaf_value(node) + "}"
        return self._leaf_value(node)""",
     f"""        if special == "-":
            {HH}
            return _hh.dollar_dash(self.context)
        if special == "!":
            return self.context.get_variable("!") or ""
        if node.data == "dollar_brace":
            return "${{" + self._leaf_value(node) + "}}"
        return self._leaf_value(node)""", 1),
    # array literal atom
    ("""            if atom.type == "ESC":
                # Unquoted backslash escape: the backslash is removed.
                return str(atom.value)[1:]""",
     f"""            if atom.type == "ESC":
                # Unquoted backslash escape: the backslash is removed.
                return str(atom.value)[1:]
            if atom.type == "ARRAY_ASSIGN":
                {HH}
                return await _hh.array_literal(self, str(atom.value))""", 1),
    # [[ ]] fields and brace expansion
    ("""        pieces: list[tuple[str, bool] | None] = []
        gparts""",
     f"""        {HH}
        if (len(word.children) == 1 and isinstance(word.children[0], Token)
                and word.children[0].type == "DBRACKET"):
            return await _hh.dbracket_fields(self, str(word.children[0]))
        if split:
            _bw = _hh.brace_words(word)
            if _bw is not None:
                _out: list[str] = []
                for _w in _bw:
                    _out.extend(await self._eval_word(line, _w, split=split))
                return _out
        pieces: list[tuple[str, bool] | None] = []
        gparts""", 1),
    # "${a[@]}" -> one field per element
    ("""            if isinstance(part, Tree) and self._is_at(part):
                params = self._positional_params()""",
     f"""            _hh_items = None
            if isinstance(part, Tree) and part.data == "param_op":
                {HH}
                _hh_items = _hh.at_items(self, self._leaf_value(part)[2:-1])
            if isinstance(part, Tree) and (self._is_at(part) or _hh_items is not None):
                params = self._positional_params() if _hh_items is None else _hh_items
                if params:
                    _hh_any = True""", 1),
    ("""        if only_at and dq.children and not self._positional_params():
            return []""", """        if only_at and dq.children and not _hh_any:
            return []""", 1),
    ("""        segments = [""]
        only_at = True
""", """        segments = [""]
        only_at = True
        _hh_any = False  # lab realism patch: shell r8
""", 1),
])

# ---------------------------------------------------------------- honeypot.py
patch("src/cowrie/shell/honeypot.py", [
    ("""        if value is None:
            value = _hh_dynamic_var(self, name)  # lab realism patch: shell basics
        return value""",
     f"""        if value is None:
            if name in getattr(self, "hh_unset", ()):  # lab realism patch: shell r8: unset
                return None
            {HH}
            value = _hh.dynamic(self, name)
            if value is None:
                value = _hh_dynamic_var(self, name)  # lab realism patch: shell basics
        elif value.startswith("\\x1e\\x1fA"):
            {HH}
            value = _hh.arr_first(value)
        return value""", 1),
    ("""            self.functions: dict[str, list[Statement]] = dict(
                getattr(parent, "functions", {})
            )""",
     """            self.functions: dict[str, list[Statement]] = dict(
                getattr(parent, "functions", {})
            )
            # lab realism patch: shell r8: unset computed variables stay unset in children
            self.hh_unset = set(getattr(parent, "hh_unset", None)
                                or getattr(getattr(parent, "shell", None), "hh_unset", None) or ())""", 1),
    ("""            self.name: str = launcher.name
""", """            self.name: str = launcher.name
            self.hh_dash = getattr(launcher, "hh_dash", False)  # lab realism patch: shell r8
""", 1),
    ("""        if self._short_circuit(command.op):
            self._advance()
            return
""", f"""        if self._short_circuit(command.op):
            self._advance()
            return

        if getattr(command, "hh_bg", False):  # lab realism patch: shell r8: cmd &
            {HH}
            _hh.start_bg(self, command)
            return
""", 1),
    ("""        def stage_finished(child: HoneyPotShell) -> None:
            nonlocal output
            output = child.captured
            self.last_exit_code = child.last_exit_code
""", """        _hh_st: list[int] = []  # lab realism patch: shell r8: PIPESTATUS / pipefail

        def stage_finished(child: HoneyPotShell) -> None:
            nonlocal output
            output = child.captured
            self.last_exit_code = child.last_exit_code
            _hh_st.append(child.last_exit_code)
""", 1),
    ("""                    finished.addCallback(continue_from, index)
                    return
            self._advance()
""", f"""                    finished.addCallback(continue_from, index)
                    return
            {HH}
            _hh.pipe_done(self, _hh_st)
            self._advance()
""", 1),
    ("""        if not self.interactive:
            return

        prompt = \"\"""", f"""        if not self.interactive:
            return
        {HH}
        _hh.notify(self)

        prompt = \"\"""", 1),
    ("""        return f"{self.error_prefix()}{cmd}: command not found\\n\"""",
     """        if getattr(self, "hh_dash", False):  # lab realism patch: shell r8: dash wording
            return f"{self.name}: {self.current_line}: {cmd}: not found\\n"
        return f"{self.error_prefix()}{cmd}: command not found\\n\"""", 1),
    ("""        if self.interactive:
            self.protocol.setInsertMode()
        # Go through the _advance trampoline""",
     """        if self.interactive:
            self.protocol.setInsertMode()
        # lab realism patch: shell r8: a simple command sets PIPESTATUS=(status); pipelines overwrite it later
        self.environ["PIPESTATUS"] = "\\x1e\\x1fA" + str(self.last_exit_code)
        # Go through the _advance trampoline""", 1),
])

# ---------------------------------------------------------------- protocol.py
patch("src/cowrie/shell/protocol.py", [
    ("""        assert self.terminal is not None
        self.terminal.write(b"timed out waiting for input: auto-logout\\n")
        HoneyPotBaseProtocol.timeoutConnection(self)""",
     """        # lab realism patch: shell r8: no TMOUT in this bash -> the idle close is silent (sshd/keepalive)
        HoneyPotBaseProtocol.timeoutConnection(self)""", 1),
    ("""        self.cmdstack = [honeypot.HoneyPotShell(self)]
        # Show the first prompt now that the interactive shell is on the stack.
""", f"""        self.cmdstack = [honeypot.HoneyPotShell(self)]
        {HH}
        _hh.hist_load(self)
        # Show the first prompt now that the interactive shell is on the stack.
""", 1),
    ("""        HoneyPotBaseProtocol.connectionLost(self, reason)
        recvline.HistoricRecvLine.connectionLost(self, reason)
        self.keyHandlers = {}""", f"""        {HH}
        _hh.hist_save(self)
        HoneyPotBaseProtocol.connectionLost(self, reason)
        recvline.HistoricRecvLine.connectionLost(self, reason)
        self.keyHandlers = {{}}""", 1),
    ("""        if len(self.cmdstack) == 1:
            if self.lineBuffer:
                self.historyLines.append(b"".join(self.lineBuffer))""",
     f"""        if len(self.cmdstack) == 1:
            {HH}
            if self.lineBuffer and _hh.hist_keep(self, b"".join(self.lineBuffer)):
                self.historyLines.append(b"".join(self.lineBuffer))""", 1),
    ("""    def handle_RETURN(self) -> None:
        if len(self.cmdstack) == 1:""", f"""    def keystrokeReceived(self, keyID, modifier):
        {HH}: UTF-8 typing
        ch = _hh.utf8_key(self, keyID)
        if ch is None:
            return recvline.HistoricRecvLine.keystrokeReceived(self, keyID, modifier)
        if ch:
            self.characterReceived(ch, False)

    def handle_RETURN(self) -> None:
        if len(self.cmdstack) == 1:""", 1),
])

sys.exit(1 if failed else 0)
