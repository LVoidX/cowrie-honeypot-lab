"""Cowrie realism patch (2026-12-10): `cut -c/-b` really cut characters/bytes (stock Cowrie accepted them but printed the
whole line - `... | cut -c1-12` is a classic shell one-liner), version string = Debian 12 coreutils 9.1, and
--complement / --output-delimiter.
Run on the honeypot as user cowrie, from /home/cowrie/cowrie:  cowrie-env/bin/python patches/cut_chars.py  (idempotent)"""
import pathlib
import sys

p = pathlib.Path("src/cowrie/commands/cut.py")
s = p.read_text()
MARK = "# lab realism patch: cut chars"
if MARK in s:
    print("cut already patched")
    sys.exit(0)
edits = [
    ('"d:f:b:c:s", ["help", "version", "delimiter=", "fields="]',
     '"d:f:b:c:sz", ["help", "version", "delimiter=", "fields=", "bytes=", "characters=", "complement",\n'
     '                                "only-delimited", "output-delimiter=", "zero-terminated"]'),
    ('cut (GNU coreutils) 8.30', 'cut (GNU coreutils) 9.1'),
    ('''        delimiter = "\\t"
        field_spec = None
        suppress = False
''', '''        delimiter = "\\t"
        field_spec = None
        suppress = False
        self.char_mode = False  ''' + MARK + '''
        self.complement = False
        self.out_delim = None
'''),
    ('''            elif opt == "-s":
                suppress = True
            elif opt in ("-b", "-c"):
                # Accept but don't implement byte/character mode
                field_spec = val
''', '''            elif opt in ("-s", "--only-delimited"):
                suppress = True
            elif opt in ("-b", "-c", "--bytes", "--characters"):
                field_spec = val
                self.char_mode = True
            elif opt == "--complement":
                self.complement = True
            elif opt == "--output-delimiter":
                self.out_delim = val
'''),
    ('''    def _process(self, data: bytes) -> None:
        lines = data.split(b"\\n")
        if lines and lines[-1] == b"":
            lines.pop()
        for line in lines:
            line_str = line.decode("utf-8", errors="replace")
''', '''    def _pick(self, n: int) -> list[int]:
        keep = set()
        for start, end in self.field_indices:
            keep.update(range(start, n if end is None else min(end, n)))
        if self.complement:
            keep = set(range(n)) - keep
        return sorted(keep)

    def _process(self, data: bytes) -> None:
        lines = data.split(b"\\n")
        if lines and lines[-1] == b"":
            lines.pop()
        for line in lines:
            line_str = line.decode("utf-8", errors="replace")
            if getattr(self, "char_mode", False):
                self.write("".join(line_str[i] for i in self._pick(len(line_str))) + "\\n")
                continue
            if getattr(self, "complement", False) or getattr(self, "out_delim", None) is not None:
                if self.delimiter not in line_str:
                    if not self.suppress:
                        self.write(line_str + "\\n")
                    continue
                fields = line_str.split(self.delimiter)
                od = self.out_delim if self.out_delim is not None else self.delimiter
                self.write(od.join(fields[i] for i in self._pick(len(fields))) + "\\n")
                continue
'''),
]
for old, new in edits:
    if s.count(old) != 1:
        print("cut: anchor not found once:", old[:60])
        sys.exit(1)
    s = s.replace(old, new)
p.write_text(s)
print("cut patched")
