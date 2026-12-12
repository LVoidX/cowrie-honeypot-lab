"""lab realism patch, round 23 (2026-12-12): bounded memory for huge word lists.

`for i in $(seq 1 3000000); do :; done` built three copies of a 2M-word list (list of str + Field wrappers + slices,
~140 bytes a word) and OOM-killed Cowrie in its 350 MB budget; `echo $(seq 1 3000000) | wc -c` did the same.

1. A `for` whose only word is one command substitution keeps a big result (>= 100k chars) as the captured text plus
   two int arrays of word offsets (8 bytes a word) and hands the loop a lazy sequence: no per-word objects. Normal
   (small) loops take exactly the old path: the substitution is evaluated once, its text is handed to the old code
   (globbing, xtrace, fast loop all unchanged).
2. Any other unquoted expansion is split into at most 300 000 words (the rest is dropped, like a box that stops
   at its argument limit); the cap is applied before the split so the full list never exists.
"""
from __future__ import annotations

import re
import traceback
from array import array
from collections.abc import Sequence

commands: dict = {}

LAZY_MIN = 100_000     # chars of captured text from which a for loop iterates lazily
MAX_WORDS = 300_000    # words one unquoted expansion may yield in an ordinary command line
_WORD = re.compile(r"[^ \t\n]+")


def _log(msg):
    try:
        from twisted.python import log
        log.msg(f"r23_loopmem: {msg}")
    except Exception:
        pass


class LazyWords(Sequence):
    """The IFS-split words of a big text, as offsets into it"""

    def __init__(self, text, st=None, en=None):
        self.text = text
        if st is None:
            st, en = array("I"), array("I")
            for m in _WORD.finditer(text):
                st.append(m.start())
                en.append(m.end())
        self.st, self.en = st, en

    def __len__(self):
        return len(self.st)

    def __getitem__(self, i):
        if isinstance(i, slice):
            if i.step in (None, 1):
                return LazyWords(self.text, self.st[i], self.en[i])
            return [self[k] for k in range(*i.indices(len(self)))]
        return self.text[self.st[i]:self.en[i]]

    def __iter__(self):
        t = self.text
        for a, b in zip(self.st, self.en):
            yield t[a:b]


class _CappedSplit:
    """stands in for bashparse._HH10_WS: re.split that never materialises more than MAX_WORDS words"""

    def __init__(self, rx):
        self.rx = rx

    def split(self, text, *a):
        parts = self.rx.split(text, MAX_WORDS)
        if len(parts) > MAX_WORDS:
            parts = parts[:MAX_WORDS] + [""]
        return parts

    def __getattr__(self, k):
        return getattr(self.rx, k)


def _patch():
    from lark import Tree
    from twisted.internet.defer import Deferred
    from cowrie.shell import bashparse as BP
    from cowrie.shell import honeypot as HP
    if getattr(BP, "_r23_loopmem", False):
        return
    BP._r23_loopmem = True
    if not isinstance(BP._HH10_WS, _CappedSplit):
        BP._HH10_WS = _CappedSplit(BP._HH10_WS)

    P = BP.BashParser
    o_atom = P._eval_atom

    async def _eval_atom(self, line, atom):
        pre = self.__dict__.get("_r23_pre")
        if pre is not None and pre[0] is atom:
            self.__dict__["_r23_pre"] = None
            return pre[1]
        return await o_atom(self, line, atom)
    P._eval_atom = _eval_atom

    S = HP.HoneyPotShell
    o_for = S._run_for

    def _run_for(self, node):
        try:
            cmd = node.items
            its = cmd.items if node.items else []
            atom = None
            if len(its) == 1 and isinstance(its[0], Tree) and len(its[0].children) == 1:
                a = its[0].children[0]
                if isinstance(a, Tree) and a.data in ("cmdsub", "backtick"):
                    atom = a
            if atom is None:
                return o_for(self, node)
        except Exception:
            return o_for(self, node)
        bp = self.bashparser

        async def get():
            return await bp._eval_atom(cmd.line, atom)

        d = Deferred.fromCoroutine(get())

        def have(text):
            if len(text) >= LAZY_MIN:
                return self._run_for_expanded(LazyWords(text), node)
            bp.__dict__["_r23_pre"] = (atom, text)  # the old path evaluates the word once more: give it this text
            try:
                return o_for(self, node)
            finally:
                bp.__dict__["_r23_pre"] = None
        d.addCallback(have)
        d.addErrback(self._statement_failed)
    S._run_for = _run_for


try:
    _patch()
except Exception:
    _log(traceback.format_exc())
