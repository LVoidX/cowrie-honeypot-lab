"""lab realism patch (2026-12-10): coreutils that stock Cowrie gets visibly wrong.

- uniq: stock ignored -c/-d/-u (`sort | uniq -c` printed the lines without counts).
- tee: stock only bumped the target's size, the file stayed empty (`echo x | tee f; cat f` -> nothing).
- date: stock ignored -d/--date (`date -d yesterday` printed now), used %d instead of %e, no -R/-I/-r.
Installed as src/cowrie/commands/textfix.py; listed in command_modules after the stock modules (before netfw)."""

from __future__ import annotations

import calendar
import datetime as _dt
import getopt
import re
import time

from cowrie.shell import fs as F
from cowrie.shell.command import HoneyPotCommand

commands = {}


def _gnu_err(cmd, e: getopt.GetoptError) -> str:
    if "not recognized" in e.msg:
        if e.opt and len(e.opt) > 1:
            return f"{cmd.cmd_name}: unrecognized option '--{e.opt}'\nTry '{cmd.cmd_name} --help' for more information.\n"
        return f"{cmd.cmd_name}: invalid option -- '{e.opt}'\nTry '{cmd.cmd_name} --help' for more information.\n"
    if "requires argument" in e.msg:
        if e.opt and len(e.opt) > 1:
            return f"{cmd.cmd_name}: option '--{e.opt}' requires an argument\nTry '{cmd.cmd_name} --help' for more information.\n"
        return (f"{cmd.cmd_name}: option requires an argument -- '{e.opt}'\n"
                f"Try '{cmd.cmd_name} --help' for more information.\n")
    return f"{cmd.cmd_name}: {e.msg}\nTry '{cmd.cmd_name} --help' for more information.\n"


def _write_file(fs, path: str, data: bytes, uid: int, gid: int) -> bool:
    try:
        if fs.exists(path):
            n = fs.getfile(path)
            if n is None or n[F.A_TYPE] != F.T_FILE:
                return False
            n[F.A_CONTENTS] = bytes(data)
            n[F.A_SIZE] = len(data)
            if len(n) > F.A_REALFILE:
                n[F.A_REALFILE] = None
            n[F.A_CTIME] = time.time()
            return True
        if fs.mkfile(path, uid, gid, len(data), 0o100644) is False:
            return False
        n = fs.getfile(path)
        n[F.A_CONTENTS] = bytes(data)
        n[F.A_SIZE] = len(data)
        return True
    except Exception:
        return False


# =========================================================================================== uniq
class Command_uniq(HoneyPotCommand):
    cmd_name = "uniq"
    consumes_stdin = True

    def start(self) -> None:
        self._buf = bytearray()
        self._wait = False
        try:
            self._start()
        except Exception:
            self.exit_code = 1
            self.exit()

    def _start(self):
        try:
            opts, rest = getopt.gnu_getopt(self.args, "cdDuif:s:w:z", [
                "count", "repeated", "all-repeated=", "unique", "ignore-case", "skip-fields=", "skip-chars=",
                "check-chars=", "zero-terminated", "group=", "help", "version"])
        except getopt.GetoptError as e:
            self.errorWrite(_gnu_err(self, e))
            self.exit_code = 1
            self.exit()
            return
        self.o = {"c": False, "d": False, "D": False, "u": False, "i": False, "f": 0, "s": 0, "w": None, "z": False}
        for k, v in opts:
            if k == "--help":
                self.write("Usage: uniq [OPTION]... [INPUT [OUTPUT]]\nFilter adjacent matching lines from INPUT (or standard input),\n"
                           "writing to OUTPUT (or standard output).\n\nWith no options, matching lines are merged to the first occurrence.\n")
                self.exit()
                return
            if k == "--version":
                self.write("uniq (GNU coreutils) 9.1\n")
                self.exit()
                return
            key = {"--count": "c", "--repeated": "d", "--unique": "u", "--ignore-case": "i", "--skip-fields": "f",
                   "--skip-chars": "s", "--check-chars": "w", "--zero-terminated": "z", "--all-repeated": "D",
                   "--group": "D"}.get(k, k.lstrip("-"))
            if key in ("f", "s", "w"):
                try:
                    self.o[key] = int(v)
                except ValueError:
                    what = {"f": "number of fields to skip", "s": "number of bytes to skip",
                            "w": "number of bytes to compare"}[key]
                    self.errorWrite(f"uniq: {v}: invalid {what}\n")
                    self.exit_code = 1
                    self.exit()
                    return
            else:
                self.o[key] = True
        if self.o["c"] and self.o["D"]:
            self.errorWrite("uniq: printing all duplicated lines and repeat counts is meaningless\n"
                            "Try 'uniq --help' for more information.\n")
            self.exit_code = 1
            self.exit()
            return
        if len(rest) > 2:
            self.errorWrite(f"uniq: extra operand '{rest[2]}'\nTry 'uniq --help' for more information.\n")
            self.exit_code = 1
            self.exit()
            return
        self.outfile = rest[1] if len(rest) > 1 else None
        if rest and rest[0] != "-":
            p = self.fs.resolve_path(rest[0], self.cwd)
            if not self.fs.exists(p):
                self.errorWrite(f"uniq: {rest[0]}: No such file or directory\n")
                self.exit_code = 1
                self.exit()
                return
            if self.fs.isdir(p):
                self.errorWrite(f"uniq: {rest[0]}: Is a directory\n")
                self.exit_code = 1
                self.exit()
                return
            self.finish(bytes(self.fs.file_contents(p) or b""))
            return
        if self.input_data:
            self.finish(bytes(self.input_data))
            return
        self._wait = True

    def lineReceived(self, line: str) -> None:
        if self._wait:
            self._buf += line.encode() + b"\n"

    def eofReceived(self) -> None:
        if self._wait and not self.exited:
            self._wait = False
            self.finish(bytes(self._buf))
        elif not self.exited:
            self.exit()

    def key(self, line: bytes) -> bytes:
        k = line
        f = self.o["f"]
        if f:
            m = re.match(rb"(?:[ \t]*[^ \t]+){0,%d}" % f, k)
            k = k[m.end():] if m else k
        if self.o["s"]:
            k = k[self.o["s"]:]
        if self.o["w"] is not None:
            k = k[:self.o["w"]]
        if self.o["i"]:
            k = k.lower()
        return k

    def finish(self, data: bytes):
        sep = b"\0" if self.o["z"] else b"\n"
        lines = data.split(sep)
        if lines and lines[-1] == b"":
            lines.pop()
        groups = []
        for ln in lines:
            k = self.key(ln)
            if groups and groups[-1][0] == k:
                groups[-1][2].append(ln)
            else:
                groups.append([k, ln, [ln]])
        out = []
        for _, first, members in groups:
            n = len(members)
            if self.o["d"] and n < 2:
                continue
            if self.o["u"] and n > 1:
                continue
            if self.o["D"]:
                if n > 1:
                    out.extend(members)
                continue
            out.append((b"%7d " % n + first) if self.o["c"] else first)
        blob = b"".join(x + sep for x in out)
        if self.outfile:
            p = self.fs.resolve_path(self.outfile, self.cwd)
            if not _write_file(self.fs, p, blob, self.user["uid"], self.user.get("gid", self.user["uid"])):
                self.errorWrite(f"uniq: {self.outfile}: Permission denied\n")
                self.exit_code = 1
        elif blob:
            self.writeBytes(blob)
        self.exit()


# =========================================================================================== tee
class Command_tee(HoneyPotCommand):
    cmd_name = "tee"
    consumes_stdin = True

    def start(self) -> None:
        self.files = []
        self.data = bytearray()
        self.ign = False
        try:
            self._start()
        except Exception:
            self.exit_code = 1
            self.exit()

    def _start(self):
        try:
            opts, rest = getopt.gnu_getopt(self.args, "aip", ["append", "ignore-interrupts", "output-error=",
                                                              "help", "version"])
        except getopt.GetoptError as e:
            self.errorWrite(_gnu_err(self, e))
            self.exit_code = 1
            self.exit()
            return
        append = False
        for k, _v in opts:
            if k == "--help":
                self.write("Usage: tee [OPTION]... [FILE]...\nCopy standard input to each FILE, and also to standard output.\n\n"
                           "  -a, --append              append to the given FILEs, do not overwrite\n"
                           "  -i, --ignore-interrupts   ignore interrupt signals\n")
                self.exit()
                return
            if k == "--version":
                self.write("tee (GNU coreutils) 9.1\n")
                self.exit()
                return
            if k in ("-a", "--append"):
                append = True
            if k in ("-i", "--ignore-interrupts"):
                self.ign = True
        uid = self.user["uid"]
        gid = self.user.get("gid", uid)
        for a in rest:
            if a == "-":
                continue
            p = self.fs.resolve_path(a, self.cwd)
            try:  # round 9: tee >(cmd) -- the process substitution's pipe
                from cowrie.shell import hh_r9 as _hh9
                _sink = _hh9.sink_buf(self.protocol.fs, p)
            except Exception:
                _sink = None
            if _sink is not None:
                self.files.append((p, _sink))
                continue
            if p in ("/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty"):
                self.files.append((p, b""))
                continue
            if self.fs.exists(p) and self.fs.isdir(p):
                self.errorWrite(f"tee: {a}: Is a directory\n")
                self.exit_code = 1
                continue
            parent = p.rsplit("/", 1)[0] or "/"
            if not (self.fs.exists(parent) and self.fs.isdir(parent)):
                self.errorWrite(f"tee: {a}: No such file or directory\n")
                self.exit_code = 1
                continue
            perm = getattr(self.fs, "perm", None)
            try:
                ok = perm(p, "w" if self.fs.exists(p) else "c") if perm else True
            except Exception:
                ok = True
            if not ok:
                self.errorWrite(f"tee: {a}: Permission denied\n")
                self.exit_code = 1
                continue
            prev = b""
            if append and self.fs.exists(p):
                try:
                    prev = bytes(self.fs.file_contents(p) or b"")
                except Exception:
                    prev = b""
            if not _write_file(self.fs, p, prev, uid, gid):
                self.errorWrite(f"tee: {a}: Permission denied\n")
                self.exit_code = 1
                continue
            self.files.append((p, prev))
        if self.input_data:
            self.feed(bytes(self.input_data))
            self.exit()

    def feed(self, chunk: bytes):
        self.data += chunk
        self.writeBytes(chunk)
        uid = self.user["uid"]
        gid = self.user.get("gid", uid)
        for p, prev in self.files:
            if isinstance(prev, bytearray):  # round 9: >(cmd) sink
                prev += chunk
                continue
            if p == "/dev/stderr":
                self.errorWrite(chunk.decode("utf-8", "replace"))
            elif p == "/dev/stdout":
                self.writeBytes(chunk)
            elif not p.startswith("/dev/"):
                _write_file(self.fs, p, prev + bytes(self.data), uid, gid)

    def lineReceived(self, line: str) -> None:
        self.protocol.events.dispatch("cowrie.session.input", "INPUT (%(realm)s): %(input)s", realm="tee", input=line)
        self.feed(line.encode("utf-8") + b"\n")

    def handle_CTRL_C(self) -> None:
        if not self.ign:
            self.write("^C\n")
            self.exit(130)

    def eofReceived(self) -> None:
        if not self.exited:
            self.exit()


# =========================================================================================== date
_UNITS = {"sec": 1, "second": 1, "min": 60, "minute": 60, "hour": 3600, "day": 86400, "week": 604800,
          "fortnight": 1209600, "month": "m", "year": "y"}
_MONTHS = {m.lower(): i for i, m in enumerate(calendar.month_abbr) if m}


def _add_months(t: _dt.datetime, n: int) -> _dt.datetime:
    y, m = divmod(t.month - 1 + n, 12)
    y += t.year
    d = t.day
    last = calendar.monthrange(y, m + 1)[1]
    if d > last:  # GNU date overflows into the next month (Jan 31 + 1 month = Mar 3)
        return _dt.datetime(y, m + 1, last, t.hour, t.minute, t.second, t.microsecond, tzinfo=t.tzinfo) + \
            _dt.timedelta(days=d - last)
    return t.replace(year=y, month=m + 1)


def parse_date(s: str, now: _dt.datetime):
    """GNU date -d subset. Returns an aware UTC datetime or None."""
    s0 = s
    s = " ".join(s.strip().lower().split())
    utc = _dt.timezone.utc
    if s.startswith("@"):
        try:
            return _dt.datetime.fromtimestamp(float(s[1:]), utc)
        except (ValueError, OverflowError, OSError):
            return None
    t = now
    base_set = False
    toks = s.replace(",", " ").split()
    i = 0
    while i < len(toks):
        w = toks[i]
        nxt = toks[i + 1] if i + 1 < len(toks) else ""
        if w in ("now",):
            i += 1
            continue
        if w == "today":
            i += 1
            continue
        if w in ("yesterday", "tomorrow"):
            t += _dt.timedelta(days=-1 if w == "yesterday" else 1)
            i += 1
            continue
        if w in ("midnight", "noon"):
            t = t.replace(hour=0 if w == "midnight" else 12, minute=0, second=0, microsecond=0)
            i += 1
            continue
        m = re.fullmatch(r"(\d{4})-(\d{1,2})-(\d{1,2})(?:t(\d{1,2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?(z|[+-]\d{2}:?\d{2})?)?", w)
        if m:
            y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
            try:
                t = _dt.datetime(y, mo, d, int(m.group(4) or 0), int(m.group(5) or 0), int(m.group(6) or 0), tzinfo=utc)
            except ValueError:
                return None
            base_set = True
            i += 1
            continue
        m = re.fullmatch(r"(\d{1,2})/(\d{1,2})/(\d{2,4})", w)
        if m:
            y = int(m.group(3))
            y += 2000 if y < 69 else (1900 if y < 100 else 0)
            try:
                t = _dt.datetime(y, int(m.group(1)), int(m.group(2)), tzinfo=utc)
            except ValueError:
                return None
            base_set = True
            i += 1
            continue
        m = re.fullmatch(r"(\d{1,2}):(\d{2})(?::(\d{2}))?(am|pm)?", w)
        if m:
            h = int(m.group(1))
            ap = m.group(4) or (nxt if nxt in ("am", "pm") else "")
            if ap:
                if h > 12:
                    return None
                h = h % 12 + (12 if ap == "pm" else 0)
                if nxt in ("am", "pm"):
                    i += 1
            if h > 23:
                return None
            if not base_set and t == now:
                pass
            t = t.replace(hour=h, minute=int(m.group(2)), second=int(m.group(3) or 0), microsecond=0)
            i += 1
            continue
        if w in ("utc", "gmt", "z", "+0000", "+00:00"):
            i += 1
            continue
        if w[:3] in _MONTHS and re.fullmatch(r"[a-z]+\.?", w):
            mo = _MONTHS[w[:3]]
            d = int(nxt) if nxt.isdigit() and int(nxt) <= 31 else 1
            if nxt.isdigit() and int(nxt) <= 31:
                i += 1
            y = t.year
            if i + 1 < len(toks) and re.fullmatch(r"\d{4}", toks[i + 1]):
                y = int(toks[i + 1])
                i += 1
            try:
                t = t.replace(year=y, month=mo, day=d) if base_set or True else t
            except ValueError:
                return None
            if not any(":" in x for x in toks):
                t = t.replace(hour=0, minute=0, second=0, microsecond=0)
            base_set = True
            i += 1
            continue
        if w in ("next", "last", "this"):
            n = {"next": 1, "last": -1, "this": 0}[w]
            unit = nxt.rstrip("s") if nxt not in ("this",) else ""
            if unit in _UNITS:
                t = _shift(t, n, unit)
                i += 2
                continue
            return None
        m = re.fullmatch(r"([+-]?\d+)([a-z]*)", w)
        if m:
            n = int(m.group(1))
            unit = m.group(2) or nxt
            if not m.group(2):
                i += 1
            unit = unit.rstrip("s") if unit not in ("s",) else "sec"
            unit = {"min": "min", "mins": "min", "hr": "hour", "h": "hour", "d": "day", "w": "week", "y": "year"}.get(unit, unit)
            if unit not in _UNITS:
                return None
            i += 1
            if i < len(toks) and toks[i] == "ago":
                n = -n
                i += 1
            t = _shift(t, n, unit)
            continue
        if w.rstrip("s") in _UNITS:  # "day ago", "hour"
            n = 1
            i += 1
            if i < len(toks) and toks[i] == "ago":
                n = -1
                i += 1
            t = _shift(t, n, w.rstrip("s"))
            continue
        return None
    _ = s0
    return t


def _shift(t, n, unit):
    u = _UNITS[unit]
    if u == "m":
        return _add_months(t, n)
    if u == "y":
        return _add_months(t, 12 * n)
    return t + _dt.timedelta(seconds=n * u)


class Command_date(HoneyPotCommand):
    cmd_name = "date"

    def call(self) -> None:
        try:
            self._call()
        except Exception:
            self.write(time.strftime("%a %b %e %H:%M:%S UTC %Y\n", time.gmtime()))

    def fmt(self, t: _dt.datetime, f: str) -> str:
        def conv(m):
            c = m.group(1)
            if c == "s":
                return str(int(t.timestamp()))
            if c.endswith("N") and c[:-1].lstrip("-_0^#").isdigit() or c in ("N", "-N", "_N", "0N", "^N", "#N"):
                ns = getattr(self, "_hh_ns", None)  # round 10: real nanoseconds when t is "now"
                if ns is None or t.microsecond != ns // 1000:
                    ns = t.microsecond * 1000
                w = c[:-1].lstrip("-_0^#")
                digits = f"{ns:09d}"
                return digits[:int(w)] if w and int(w) < 9 else digits
            if c == ":z":
                return "+00:00"
            if c == "::z":
                return "+00:00:00"
            if c == "Z":
                return "UTC"
            if c == "%":
                return "%%"
            return "%" + c

        f2 = re.sub(r"%(::z|:z|[-_0^#]?\d*N|[-_0^#]?[A-Za-z%])", conv, f)
        try:
            return t.strftime(f2)
        except ValueError:
            return f

    def _call(self) -> None:
        try:
            args = []
            for a in self.args:  # -I / --iso-8601 take an OPTIONAL argument, which getopt can't express
                if a == "-I" or a == "--iso-8601":
                    a = "--iso-8601=date"
                elif a.startswith("-I") and not a.startswith("--"):
                    a = "--iso-8601=" + a[2:]
                args.append(a)
            opts, rest = getopt.gnu_getopt(args, "d:f:r:Rs:u", [
                "date=", "file=", "iso-8601=", "reference=", "rfc-email", "rfc-2822", "rfc-3339=", "set=",
                "debug", "utc", "universal", "help", "version", "resolution"])
        except getopt.GetoptError as e:
            self.errorWrite(_gnu_err(self, e))
            self.exit_code = 1
            return
        _ns = time.time_ns()  # round 10: %N shows real nanoseconds
        self._hh_ns = _ns % 1_000_000_000
        now = _dt.datetime.fromtimestamp(_ns // 1_000_000_000, _dt.timezone.utc).replace(
            microsecond=(_ns % 1_000_000_000) // 1000)
        t = now
        out_fmt = None
        setting = None
        for k, v in opts:
            if k == "--help":
                self.write("Usage: date [OPTION]... [+FORMAT]\n  or:  date [-u|--utc|--universal] [MMDDhhmm[[CC]YY][.ss]]\n"
                           "Display date and time in the given FORMAT.\nWith -s, or with [MMDDhhmm[[CC]YY][.ss]], set the date and time.\n")
                return
            if k == "--version":
                self.write("date (GNU coreutils) 9.1\nCopyright (C) 2022 Free Software Foundation, Inc.\n"
                           "License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n"
                           "This is free software: you are free to change and redistribute it.\n"
                           "There is NO WARRANTY, to the extent permitted by law.\n\n"
                           "Written by David MacKenzie.\n")
                return
            if k in ("-d", "--date"):
                p = parse_date(v, now)
                if p is None:
                    self.errorWrite(f"date: invalid date ‘{v}’\n")
                    self.exit_code = 1
                    return
                t = p
            elif k in ("-r", "--reference"):
                path = self.fs.resolve_path(v, self.cwd)
                n = None
                try:
                    n = self.fs.getfile(path)
                except Exception:
                    pass
                if n is None:
                    self.errorWrite(f"date: {v}: No such file or directory\n")
                    self.exit_code = 1
                    return
                t = _dt.datetime.fromtimestamp(float(n[F.A_CTIME] or 0), _dt.timezone.utc)
                try:  # round 10: the file's own mtime nanoseconds (fsview, same as stat/ls --full-time)
                    from cowrie.commands import fsview as _fv
                    _m = _fv.times(self.fs, path, n)["m"]
                    t = _dt.datetime.fromtimestamp(_m[0], _dt.timezone.utc).replace(microsecond=_m[1] // 1000)
                    self._hh_ns = _m[1]
                except Exception:
                    pass
            elif k in ("-R", "--rfc-email", "--rfc-2822"):
                out_fmt = "%a, %d %b %Y %H:%M:%S +0000"
            elif k in ("-I", "--iso-8601"):
                spec = (v or "date").lower()
                out_fmt = {"date": "%Y-%m-%d", "hours": "%Y-%m-%dT%H+00:00", "minutes": "%Y-%m-%dT%H:%M+00:00",
                           "seconds": "%Y-%m-%dT%H:%M:%S+00:00", "ns": "%Y-%m-%dT%H:%M:%S,%N+00:00"}.get(spec)
                if out_fmt is None:
                    self.errorWrite(f"date: invalid argument ‘{v}’ for ‘--iso-8601’\n"
                                    "Valid arguments are:\n  - ‘hours’\n  - ‘minutes’\n"
                                    "  - ‘date’\n  - ‘seconds’\n  - ‘ns’\n"
                                    "Try 'date --help' for more information.\n")
                    self.exit_code = 1
                    return
            elif k == "--rfc-3339":
                out_fmt = {"date": "%Y-%m-%d", "seconds": "%Y-%m-%d %H:%M:%S+00:00",
                           "ns": "%Y-%m-%d %H:%M:%S.%N+00:00"}.get(v.lower(), "%Y-%m-%d %H:%M:%S+00:00")
            elif k in ("-s", "--set"):
                setting = v
        for a in rest:
            if a.startswith("+"):
                if out_fmt is not None and not a == "+":
                    self.errorWrite("date: multiple output formats specified\n")
                    self.exit_code = 1
                    return
                out_fmt = a[1:]
            elif setting is None:
                if re.fullmatch(r"\d{8}(\d{2}|\d{4})?(\.\d{2})?", a):
                    setting = a
                else:
                    self.errorWrite(f"date: invalid date ‘{a}’\n")
                    self.exit_code = 1
                    return
            else:
                self.errorWrite(f"date: extra operand ‘{a}’\nTry 'date --help' for more information.\n")
                self.exit_code = 1
                return
        if setting is not None:
            if setting and not re.fullmatch(r"\d{8}(\d{2}|\d{4})?(\.\d{2})?", setting):
                p = parse_date(setting, now)
                if p is None:
                    self.errorWrite(f"date: invalid date ‘{setting}’\n")
                    self.exit_code = 1
                    return
                t = p
            if int(self.user.get("uid", 1)) != 0:
                self.errorWrite("date: cannot set date: Operation not permitted\n")
                self.exit_code = 1
        f = out_fmt if out_fmt is not None else "%a %b %e %H:%M:%S %Z %Y"
        self.write(self.fmt(t, f) + "\n")


for _n, _c in (("uniq", Command_uniq), ("tee", Command_tee), ("date", Command_date)):
    commands[_n] = _c
    commands[f"/usr/bin/{_n}"] = _c
    commands[f"/bin/{_n}"] = _c
