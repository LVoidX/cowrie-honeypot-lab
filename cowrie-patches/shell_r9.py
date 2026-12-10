"""lab realism patch: shell r9 (round 9, 2026-12-10). Run from /home/cowrie/cowrie as cowrie (apply.sh), after
shell_r8.py. Hooks bashparse.py / honeypot.py into src/cowrie/shell/hh_r9.py (copied by apply.sh):
process substitution <(..) >(..), (( )), for (( ;; )), the `time` keyword, $'..', a syntax error anywhere in a line
rejects the whole line, an expansion error drops the rest of the line, set -e / set -u, a[i]=x / a+=(..) / m[k]=v
assignments, $(< file), bash 5.2 arithmetic (assignment, ++, comma ...)."""
import pathlib

MARK = "# lab realism patch: shell r9"
failed = False
VER = __import__("hashlib").sha256(pathlib.Path(__file__).read_bytes()).hexdigest()[:10]


def patch(path, edits):
    global failed
    p = pathlib.Path(path)
    s = p.read_text()
    bak = p.with_name(p.name + ".orig-r9")
    stamp = f"{MARK} v={VER}"
    if stamp in s:
        print(f"{path}: already patched (r9)")
        return
    if MARK in s:  # an older r9 version: start again from the pre-r9 copy
        s = bak.read_text()
    else:
        bak.write_text(s)  # the current (post-r8) file is the base
    for old, new, count in edits:
        n = s.count(old)
        if n != count:
            print(f"{path}: anchor found {n}x (want {count}): {old[:70]!r}")
            failed = True
            return
        s = s.replace(old, new)
    s += f"\n{stamp}\n"
    p.write_text(s)
    print(f"{path}: patched (r9)")


H9 = "from cowrie.shell import hh_r9 as _hh9  # lab realism patch: shell r9"

# ---------------------------------------------------------------- bashparse.py
patch("src/cowrie/shell/bashparse.py", [
    # grammar: (( )) as a command word, <( ) >( ) and $'...' as word atoms
    ("_content: subshell | word | _funcdef | case_clause | _COMMENT | dbracket\n",
     "_content: subshell | word | _funcdef | case_clause | _COMMENT | dbracket | arith_cmd\n"
     "arith_cmd: ARITH_CMD\n"
     "ARITH_CMD: /\\(\\(@ARITH_BODY@\\)\\)/\n", 1),
    ("_atom: sq | dq | arith | cmdsub | backtick | dollar_brace | param_op | dollar_var | ESC | BARE_DOLLAR | LITERAL\n",
     "_atom: sq | dq | ansic | procsub | arith | cmdsub | backtick | dollar_brace | param_op | dollar_var | ESC"
     " | WBARE_DOLLAR | LITERAL\n"
     "ansic: ANSIC\n"
     "ANSIC: /\\$'(?:[^'\\\\]|\\\\.)*'/\n"
     "procsub: PROCSUB_OPEN start \")\"\n"
     "PROCSUB_OPEN: /[<>]\\(/\n"
     "WBARE_DOLLAR: /\\$(?![_a-zA-Z0-9{(?@$#!*'-])/\n", 1),
    ("REDIR: />>|>&|&>>|&>|>(?![>&])|<<<|<<-|<<(?![<-])|<(?!<)/",
     "REDIR: />>|>&|&>>|&>|>(?![>&(])|<<<|<<-|<<(?![<-])|<(?![<(])/", 1),
    ('LPAR: "("\n', "LPAR: /\\((?!\\(@ARITH_BODY@\\)\\))/\n", 1),
    # evaluation
    ("""        if atom.data == "param_op":
            return await self._hh_param(atom)
        if atom.data == "arith":
            return await self._eval_arith(atom)
""", """        if atom.data == "param_op":
            return await self._hh_param(atom)
        if atom.data in ("procsub", "ansic"):
            """ + H9 + """
            if atom.data == "ansic":
                return _hh9.ansi_c(self._leaf_value(atom))
            return await _hh9.procsub(self, line, atom)
        if atom.data == "arith":
            return await self._eval_arith(atom)
""", 1),
    # set -u
    ("""        value = self.context.get_variable(self._var_name(node)[0])
        if value is None:
            return ""
        return value
""", """        value = self.context.get_variable(self._var_name(node)[0])
        if value is None:
            """ + H9 + """
            _hh9.unbound(self.context, self._var_name(node)[0])
            return ""
        return value
""", 1),
    # the time keyword
    ("""        if self._token_type(cursor.peek()) == "PIPE":
            return SyntaxError_(token="|")
        stages = [self._parse_command(line, cursor, op)]
""", """        if self._word_literal(cursor.peek()) == "time":
            """ + H9 + """
            return _hh9.parse_time(self, line, cursor, op)
        if self._token_type(cursor.peek()) == "PIPE":
            return SyntaxError_(token="|")
        stages = [self._parse_command(line, cursor, op)]
""", 1),
    # (( expr ))
    ("""        node = cursor.peek()

        if isinstance(node, Tree) and node.data == "subshell":
            cursor.next()
""", """        node = cursor.peek()

        if isinstance(node, Tree) and node.data == "arith_cmd":
            """ + H9 + """
            cursor.next()
            return _hh9.ArithCmd(expr=self._leaf_value(node)[2:-2], op=op)

        if isinstance(node, Tree) and node.data == "subshell":
            cursor.next()
""", 1),
    ("""            if self._token_type(node) == "FUNC_PARENS":
                return SyntaxError_(token="(")
            units.append(cursor.next())
""", """            if self._token_type(node) == "FUNC_PARENS":
                return SyntaxError_(token="(")
            if isinstance(node, Tree) and node.data == "arith_cmd":  # lab realism patch: shell r9
                return SyntaxError_(token="(")
            units.append(cursor.next())
""", 1),
    # "(" after words: one word is a function head (bash names what follows the "("), more words -> "("
    ("""            if isinstance(node, Tree) and node.data == "subshell":
                return SyntaxError_(token=self._error_token(line, node))
""", """            if isinstance(node, Tree) and node.data == "subshell":
                """ + H9 + """
                _p = node.meta.start_pos
                _t = _hh9.paren_token(line[:_p])
                if _t is None:
                    _m = __import__("re").match(r"\\s*([^\\s)]+|\\))", line[_p + 1:])
                    _t = _m.group(1) if _m else ""
                return SyntaxError_(token=_t or self._error_token(line, node))
""", 1),
    # a function body may be any compound command: f() ( subshell ), f() if ...; fi, f() (( ... ))
    ("""        self._skip_separators(cursor)
        if self._keyword(cursor.peek()) != "{":
            return self._unexpected_error(line, cursor)
""", """        self._skip_separators(cursor)
        _n = cursor.peek()  # lab realism patch: shell r9
        if self._keyword(_n) != "{" and (
            (isinstance(_n, Tree) and _n.data in ("subshell", "arith_cmd"))
            or self._keyword(_n) in ("if", "while", "until", "for", "case", "select", "[[")
        ):
            _b = self._parse_statement(line, cursor, None)
            if isinstance(_b, SyntaxError_):
                return _b
            return FunctionDef(name=name, body=[_b], op=op)
        if self._keyword(cursor.peek()) != "{":
            return self._unexpected_error(line, cursor)
""", 1),
    # case terminators ;& and ;;& (bash 4+)
    ("""DSEMI: ";;"
SEP: "&&" | "||" | /;(?!;)/
""", """DSEMI: /;;&?|;&/
SEP: "&&" | "||" | /;(?![;&])/
""", 1),
    ("""            elif child.data == "case_item":
                items.append(self._case_item(line, child))
        assert word is not None
        return CaseClause(word=Command(items=[word], line=line), items=items, op=op)
""", """            elif child.data == "case_item":
                items.append(self._case_item(line, child))
                _terms.append(next((str(t) for t in child.children  # lab realism patch: shell r9
                                    if isinstance(t, Token) and t.type == "DSEMI"), ";;"))
        assert word is not None
        _c = CaseClause(word=Command(items=[word], line=line), items=items, op=op)
        _c.hh_terms = _terms
        return _c
""", 1),
    ("""        word: Tree[Token] | None = None
        items: list[tuple[list[str], list[Statement]]] = []
        for child in tree.children:
""", """        word: Tree[Token] | None = None
        items: list[tuple[list[str], list[Statement]]] = []
        _terms: list[str] = []
        for child in tree.children:
""", 1),
    ("""        for token in (";;", ")"):
            if rest.startswith(token):
""", """        for token in (";;&", ";;", ";&", ")"):  # lab realism patch: shell r9
            if rest.startswith(token):
""", 1),
    # "echo (" at the end of the input is an error at once, not a continuation prompt
    ("""        if scanned.incomplete == "(":
""", """        if scanned.incomplete == "(":
            """ + H9 + """
            _t = _hh9.dangling_paren(text)
            if _t:
                return [SyntaxError_(token=_t, lineno=self._line_offset + text.rstrip("\\n").count("\\n") + 1)]
""", 1),
    # for (( init; cond; step ))
    ("""        cursor.next()  # "for"
        name = self._word_literal(cursor.peek())
""", """        cursor.next()  # "for"
        if isinstance(cursor.peek(), Tree) and cursor.peek().data == "arith_cmd":
            """ + H9 + """
            return _hh9.parse_for_arith(self, line, cursor, op)
        name = self._word_literal(cursor.peek())
""", 1),
    # a syntax error rejects its whole input line, also the statements before it on that line
    ("""            statements.append(statement)
            seen = True
            pending_op = None
            if isinstance(statement, SyntaxError_):
                if statement.incomplete:
""", """            statements.append(statement)
            seen = True
            pending_op = None
            _hh9_err = statement if isinstance(statement, SyntaxError_) else self._hh9_nested_error(statement)
            if _hh9_err is not None and not _hh9_err.incomplete:  # lab realism patch: shell r9
                del statements[line_start:]
                statements.append(_hh9_err)
                statement = _hh9_err
            if isinstance(statement, SyntaxError_):
                if statement.incomplete:
""", 1),
    ("""                    if not seen or pending_op is not None or not statements:
                        statements.append(SyntaxError_(token="&", lineno=self._node_line(separator)))
                        return statements
""", """                    if not seen or pending_op is not None or not statements:
                        del statements[line_start:]  # lab realism patch: shell r9
                        statements.append(SyntaxError_(token="&", lineno=self._node_line(separator)))
                        return statements
""", 1),
    ("""    def _parse_statement(self, line: str, cursor: _Cursor, op: str | None) -> Statement:
""", """    def _hh9_nested_error(self, statement):  # lab realism patch: shell r9
        inner = None
        if isinstance(statement, Subshell):
            inner = statement.statements
        elif isinstance(statement, Pipeline):
            inner = statement.stages
        if not inner:
            return None
        for s in inner:
            if isinstance(s, SyntaxError_):
                return s
            e = self._hh9_nested_error(s)
            if e is not None:
                return e
        return None

    def _parse_statement(self, line: str, cursor: _Cursor, op: str | None) -> Statement:
""", 1),
])

# ---------------------------------------------------------------- honeypot.py
patch("src/cowrie/shell/honeypot.py", [
    ("""    def runCommand(self):
        # A pending break / continue: drop the rest of the current loop body up
""", """    def runCommand(self):
        """ + H9 + """
        if _hh9.errexit_check(self):
            return
        # A pending break / continue: drop the rest of the current loop body up
""", 1),
    ("""        if self._short_circuit(command.op):
            self._advance()
            return

        if getattr(command, "hh_bg", False):""", """        if self._short_circuit(command.op):
            self._advance()
            return

        if _hh9.on_statement(self, command):  # lab realism patch: shell r9: time, (( )), for (( )), set -e
            return

        if getattr(command, "hh_bg", False):""", 1),
    ("""        if self.interactive:
            self.showPrompt()
        elif self.reads_stdin:""", """        """ + H9 + """
        if _hh9.errexit_check(self):
            return
        if self.interactive:
            self.showPrompt()
        elif self.reads_stdin:""", 1),
    ("""            self._log.failure("shell statement failed", failure=failure)
        self.last_exit_code = 1
        self._advance()
""", """            self._log.failure("shell statement failed", failure=failure)
        self.last_exit_code = 1
        if failure.check(ArithmeticExpansionError):
            """ + H9 + """
            _hh9.abort_line(self)  # bash drops the rest of the line after an expansion error
        self._advance()
""", 1),
    ("""            if ASSIGNMENT_WORD.match(piece):
                key, val = piece.split("=", 1)
""", """            from cowrie.shell import hh_shell as _hh  # lab realism patch: shell r9: a[i]=x, a+=(..), m[k]=v
            if ASSIGNMENT_WORD.match(piece) or _hh.is_ext_assign(piece):
                key, val = _hh.split_assign(piece, environ, self)
""", 1),
    ("""        statements = self._resolve_eof(self.bashparser.parse(source), source, 1)
        fds, buf = self._capture_fds()
""", """        """ + H9 + """
        source = _hh9.cmdsub_source(source)  # $(< file)
        statements = self._resolve_eof(self.bashparser.parse(source), source, 1)
        fds, buf = self._capture_fds()
""", 1),
    ("""        elif value.startswith("\\x1e\\x1fA"):""",
     """        elif value.startswith(("\\x1e\\x1fA", "\\x1e\\x1fH")):  # shell r8 arrays + r9 associative arrays""", 1),
    # case ;& (fall into the next body) and ;;& (test the next patterns too)
    ("""        word = " ".join(tokens)
        for patterns, body in node.items:
            for pattern in patterns:
                if _case_match(word, pattern):
                    # A matched body's status is its last command, or 0 when the
                    # body is empty; the prior command's status must not leak.
                    if not body:
                        self.last_exit_code = 0
                    self.cmdpending[0:0] = list(body)
                    self._advance()
                    return
""", """        word = " ".join(tokens)
        _terms = getattr(node, "hh_terms", None) or []  # lab realism patch: shell r9
        _queued: list = []
        _hit = False
        _i = 0
        while _i < len(node.items):
            patterns, body = node.items[_i]
            if any(_case_match(word, pattern) for pattern in patterns):
                _hit = True
                _queued += list(body)
                _t = _terms[_i] if _i < len(_terms) else ";;"
                while _t == ";&" and _i + 1 < len(node.items):
                    _i += 1
                    _queued += list(node.items[_i][1])
                    _t = _terms[_i] if _i < len(_terms) else ";;"
                if _t != ";;&":
                    break
            _i += 1
        if _hit:
            # A matched body's status is its last command, or 0 when the
            # body is empty; the prior command's status must not leak.
            if not _queued:
                self.last_exit_code = 0
            self.cmdpending[0:0] = _queued
            self._advance()
            return
""", 1),
])

# ---------------------------------------------------------------- prescan.py
# $'it\'s': a backslash-escaped quote inside $'..' does not close it (bash reads on otherwise)
patch("src/cowrie/shell/prescan.py", [
    ("""        if c == _SQ or c == _DQ or c == _BQ:
            self.stack.append((c, self.line))
            self.word_start = False
""", """        if c == "$" and text.startswith("$'", i):  # lab realism patch: shell r9
            j = i + 2
            while j < n and text[j] != _SQ:
                if text[j] == "\\\\":
                    j += 1
                elif text[j] == "\\n":
                    self.line += 1
                j += 1
            if j < n:
                self.i = j + 1
                self.word_start = False
                return
        if c == _SQ or c == _DQ or c == _BQ:
            self.stack.append((c, self.line))
            self.word_start = False
""", 1),
])

# ---------------------------------------------------------------- read.py (Cowrie ignored -t/-a/-n/-d)
patch("src/cowrie/commands/read.py", [
    ("""            elif opt == "-p":
                prompt = arg
""", """            elif opt == "-p":
                prompt = arg
        """ + H9 + """
        if _hh9.read_opts(self, optlist):
            return
""", 1),
    ("""            if prompt:
                self.errorWrite(prompt)
            return
""", """            if prompt:
                self.errorWrite(prompt)
            _hh9.read_live(self)  # lab realism patch: shell r9
            return
""", 1),
    ("""        line, complete, rest = self.take_line(self.input_data)
""", """        line, complete, rest = _hh9.read_take(self, self.input_data)  # lab realism patch: shell r9
""", 1),
    ("""    def lineReceived(self, line: str) -> None:
""", """    def lineReceived(self, line: str) -> None:
        if getattr(self, "_hh9_done", False):  # lab realism patch: shell r9 (timed out)
            return
""", 1),
    ("""    def finish(self, status: int) -> None:
        if not self.names:
""", """    def finish(self, status: int) -> None:
        from cowrie.shell import hh_r9 as _hh9  # lab realism patch: shell r9
        if hasattr(self, "_hh9_t"):
            if self._hh9_done:  # timed out already
                return
            if _hh9.read_finish(self):
                self.exit(status)
                return
        if not self.names:
""", 1),
])

if failed:
    raise SystemExit(1)
