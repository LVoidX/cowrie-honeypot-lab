# lab r13: keep the reactor responsive under login bursts.
# 2026-12-10 23:49 UTC a telnet bot opened ~6 sessions at a time for minutes and Cowrie (one Twisted thread) stopped
# answering anyone for 4+ min: no SSH banner on port 22. Stacks (r13_watch) showed two hot spots:
#  1. every session copies the whole fake filesystem (36k nodes) with copy.deepcopy: 0.69 s CPU on the E2.1.Micro.
#     The base tree only changes at startup (r12_proc.fix_tree, r12_packages._setup_fs run at import), so it is
#     pickled once and every session gets pickle.loads of that blob: ~0.12 s, same nesting/sharing as deepcopy.
#  2. Visit._foreign calls sysextra._burst_follower for every other-source login in the last 4 h, and that loops over
#     all logins again: O(n^2) per login and every 2 s per live session. Now one sorted pass per scan generation.
#  3. Visit.__init__ calls sysextra.login_pid_at once per earlier login of the visitor, and that loops over every
#     login start the visitor ever had (the "s" dict only grows): O(n^2) again for a bot with thousands of logins.
#     Now a sorted index per dict (cached on its size: keys are only ever added) + bisect, same answer.
#  4. bots send the same long lines over and over and the Earley parse of each costs 50-200 ms: an LRU of parse trees
#     (deep-copied out, so nothing downstream can change the cached one).
import copy
import pickle
import time

from cowrie.shell import fs as _fs

_BLOB = {"id": None, "ref": None, "blob": None}


def _ensure_private_fs(self) -> None:
    if self._private_fs:
        return
    base = self.fs
    try:
        if _BLOB["ref"] is not base:
            _BLOB["blob"] = pickle.dumps(base, protocol=pickle.HIGHEST_PROTOCOL)
            _BLOB["ref"] = base
        self.fs = pickle.loads(_BLOB["blob"])
    except Exception:
        self.fs = copy.deepcopy(base)
    self._private_fs = True


_fs.HoneyPotFilesystem._ensure_private_fs = _ensure_private_fs

# init_honeyfs (every session, contents_path is set): walks honeyfs/ and getfile()s 1263 paths on the fresh copy.
# The result only depends on the base tree + the honeyfs dir (static until a deploy restarts cowrie), so the finished
# tree is cached too. Self-check: the first 3 sessions still run the real walk and must produce the identical pickle,
# any difference switches the cache off for good.
def _log(msg):
    try:
        from twisted.python import log as _tlog
        _tlog.msg(msg)
    except Exception:
        pass


_orig_init_honeyfs = _fs.HoneyPotFilesystem.init_honeyfs
_HFS = {"ref": None, "path": None, "blob": None, "ok": 0, "off": False}


def init_honeyfs(self, honeyfs_path: str) -> None:
    base = None if self._private_fs else self.fs
    if base is None or _HFS["off"]:
        return _orig_init_honeyfs(self, honeyfs_path)
    same = _HFS["ref"] is base and _HFS["path"] == honeyfs_path and _HFS["blob"] is not None
    if same and _HFS["ok"] >= 3:
        try:
            self.fs = pickle.loads(_HFS["blob"])
            self._private_fs = True
            return None
        except Exception:
            _HFS["off"] = True
            return _orig_init_honeyfs(self, honeyfs_path)
    _orig_init_honeyfs(self, honeyfs_path)
    try:
        b = pickle.dumps(self.fs, protocol=pickle.HIGHEST_PROTOCOL)
        if same:
            if b == _HFS["blob"]:
                _HFS["ok"] += 1
                if _HFS["ok"] == 3:
                    _log("r13_perf: honeyfs tree cache ON (3 identical walks)")
            else:
                _HFS["off"] = True
                _log("r13_perf: honeyfs tree cache OFF (walk results differ)")
        else:
            _HFS.update(ref=base, path=honeyfs_path, blob=b, ok=1)
    except Exception:
        _HFS["off"] = True
    return None


_fs.HoneyPotFilesystem.init_honeyfs = init_honeyfs

try:
    from cowrie.commands import sysextra as _sx

    _orig_bf = _sx._burst_follower
    _FC = {"key": None, "set": frozenset()}

    def _followers(scan, bs):
        key = (id(scan), len(scan), bs, _sx._LG.get("scanned"))
        if _FC["key"] == key:
            return _FC["set"]
        by_ip = {}
        for k, o in list(scan.items()):
            st = o.get("start")
            if not o.get("pty") or not st or st < bs:
                continue
            by_ip.setdefault(o.get("ip"), []).append((st, k, o.get("end")))
        out = set()
        inf = float("inf")
        for rows in by_ip.values():
            rows.sort(key=lambda x: (x[0], x[1]))
            mx = -inf
            for st, k, en in rows:
                if mx > st:
                    out.add(k)
                e = inf if en is None else en
                if e > mx:
                    mx = e
        _FC["key"], _FC["set"] = key, frozenset(out)
        return _FC["set"]

    def _burst_follower(scan, sid, r, bs) -> bool:
        st = r.get("start")
        if not r.get("pty") or not st or st < bs or scan.get(sid) is not r:
            return _orig_bf(scan, sid, r, bs)
        return sid in _followers(scan, bs)

    _sx._burst_follower = _burst_follower
except Exception:
    pass

try:
    import bisect as _bisect

    _orig_lpa = _sx.login_pid_at
    _LPI = {}  # id(e["s"]) -> (dict, len, sorted [(t, idx, key)])

    def login_pid_at(proto, st: float):
        e = _sx._pc_entry(proto, create=False)
        if not e:
            return None
        s = e["s"]
        c = _LPI.get(id(s))
        if c is None or c[0] is not s or c[1] != len(s):
            rows = []
            for i, k in enumerate(list(s)):
                try:
                    rows.append((float(k), i, k))
                except ValueError:
                    continue
            rows.sort()
            if len(_LPI) > 2000:
                _LPI.clear()
            c = _LPI[id(s)] = (s, len(s), rows, [r[0] for r in rows])
        rows, ts = c[2], c[3]
        best = None
        for j in range(_bisect.bisect_left(ts, st - 5), len(rows)):
            t, i, k = rows[j]
            if t > st + 5:
                break
            d = abs(t - st)
            if d <= 5 and (best is None or (d, i) < best[0]):
                best = ((d, i), k)
        return s.get(best[1]) if best else None

    _sx.login_pid_at = login_pid_at
except Exception:
    pass

try:
    from collections import OrderedDict as _OD

    from cowrie.shell import bashparse as _bp

    _orig_lark = _bp.BashParser._lark_parse
    _TREES = _OD()
    _PST = {"hit": 0, "miss": 0, "miss_s": 0.0, "slow": 0.0, "slow_len": 0, "next": time.time() + 180}

    def _lark_parse(self, text, start):
        if len(text) < 40 or len(text) > 8192:
            return _orig_lark(self, text, start)
        key = (start, str(text))
        t = _TREES.get(key)
        if t is None:
            t0 = time.process_time()
            t = _orig_lark(self, text, start)
            dt = time.process_time() - t0
            _PST["miss"] += 1
            _PST["miss_s"] += dt
            if dt > _PST["slow"]:
                _PST["slow"], _PST["slow_len"] = dt, len(text)
            _TREES[key] = t
            if len(_TREES) > 300:
                _TREES.popitem(last=False)
        else:
            _PST["hit"] += 1
            _TREES.move_to_end(key)
        if time.time() > _PST["next"]:
            _log("r13_perf: parse cache %d hits, %d misses (%.1f s CPU, slowest %.2f s for %d chars)"
                 % (_PST["hit"], _PST["miss"], _PST["miss_s"], _PST["slow"], _PST["slow_len"]))
            _PST.update(hit=0, miss=0, miss_s=0.0, slow=0.0, slow_len=0, next=time.time() + 600)
        return copy.deepcopy(t)

    _bp.BashParser._lark_parse = _lark_parse
except Exception:
    pass

# 13c: `find /` walked the whole fake tree (procdyn /proc, /sys, perm checks per directory) in ONE reactor call:
# ~30 s of CPU on the E2.1.Micro, during which nobody else got an SSH banner (sweep-11 run.py timed out, 2/20 connects
# >20 s). The walk is now a generator run in ~40 ms slices (callLater 0 between them): same visit order, same output,
# same -exec/-quit/rc handling; Ctrl-C stops it.
try:
    import time as _time

    from cowrie.commands import r8cmds as _r8
    from cowrie.shell import fs as _F

    _CF = _r8.Command_find
    _orig_find_run = _CF.run

    def _gvisit(self, disp, real, n, depth, start):
        yield None
        if self.quit:
            return
        self.prune = False
        isdir = n[_F.A_TYPE] == _F.T_DIR
        if not self.depth_first and depth >= self.mindepth:
            self.ev(self.expr, disp, real, n, depth, start)
        pruned = self.prune
        if isdir and not pruned and (self.maxdepth is None or depth < self.maxdepth) and not self.quit:
            if self.xdev and depth > 0 and real in self.mounts():
                pass
            elif not self.can_list(real):
                self.flush()
                self.errorWrite(f"find: \u2018{disp}\u2019: Permission denied\n")
                self.rc = 1
            else:
                kids = n[_F.A_CONTENTS] if isinstance(n[_F.A_CONTENTS], list) else []
                base_d = disp if disp.endswith("/") else disp + "/"
                base_r = real if real.endswith("/") else real + "/"
                for k in list(kids):
                    name = k[_F.A_NAME]
                    if name in (".", ".."):
                        continue
                    kn = k
                    if self.follow and k[_F.A_TYPE] == _F.T_LINK:
                        kn = self.node(base_r + name, follow=True) or k
                    yield from _gvisit(self, base_d + name, base_r + name, kn, depth + 1, start)
                    if self.quit:
                        break
        if self.depth_first and depth >= self.mindepth and not self.quit:
            self.ev(self.expr, disp, real, n, depth, start)

    def _gwalk_start(self, s):
        p = self.ap(s)
        n = self.node(p, follow=True)
        if n is None:
            why = "Permission denied" if getattr(self.fs, "denied", None) else "No such file or directory"
            self.errorWrite(f"find: \u2018{s}\u2019: {why}\n")
            self.rc = 1
            return
        if not self.follow:
            ln = self.node(p, follow=False)
            if ln is not None and ln[_F.A_TYPE] == _F.T_LINK and not s.endswith("/"):
                n = ln
        yield from _gvisit(self, s, p, n, 0, s)

    def _gall(self, starts):
        for s in starts:
            if self.quit:
                break
            yield from _gwalk_start(self, s)

    def _find_run(self):
        starts = []
        self.walk_start = starts.append  # the original run() only parses now; the walk itself is done below
        try:
            _orig_find_run(self)
        finally:
            del self.walk_start
        if not starts:
            return None
        self._r13_gen = _gall(self, starts)
        self._r13_dead = False
        self.exit_code = 0
        _find_step(self)
        return True

    def _find_step(self):
        if self._r13_dead:
            return
        end = _time.perf_counter() + 0.04
        try:
            for _ in self._r13_gen:
                if _time.perf_counter() > end:
                    self.flush()
                    self.callLater(0, _find_step, self)
                    return
        except Exception:
            self._r13_dead = True
            try:
                self.flush()
                self.exit_code = 1
                self.exit()
            except Exception:
                pass
            return
        self._r13_dead = True
        try:
            self.flush()
            for argv in self.plus_jobs.values():
                if len(argv) > 0:
                    self.exec_jobs.append(argv)
            self.exit_code = self.rc
            if self.exec_jobs:
                self.run_execs()
        finally:
            self.exit()

    def _find_ctrl_c(self):
        self.quit = True
        self._r13_dead = True
        self.flush()
        self.write("^C\n")
        self.exit_code = 130
        self.exit()

    _CF.run = _find_run
    _CF.keep_open = True
    if "handle_CTRL_C" not in _CF.__dict__:
        _CF.handle_CTRL_C = _find_ctrl_c
except Exception:
    pass

commands: dict = {}
