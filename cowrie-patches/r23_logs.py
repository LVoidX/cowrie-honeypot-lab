"""lab realism patch r23 (module B "logs / auth / kernel", 2026-12-12).

 B1  btmp: ONE source. The /var/log/btmp bytes now come from sysextra.btmp_records() (the list lastb prints, r16 month
     rotation + r19 visitor attempts), so size = 384 x records, mtime = last record, `cp btmp x; lastb -f x`, utmpdump
     and python reads all agree, and the count grows live.
 B2  PAM: the five common-* files are what pam-auth-update writes for unix + systemd (+ mkhomedir in /var/lib/pam/seen),
     mtimes after libpam-runtime's unpack (2025-03-15 08:22:2x), /var/lib/pam/* written by the same run.
 B3  dmesg (util-linux 2.38.1 option handling, exact errors, facility/level/-x/-T/-t/-k/-r/-H/-w/-W/-c/-C/--since/
     --until), a ring buffer of ~700 lines, /dev/kmsg for root (prio,seq,ts,-;msg records, EAGAIN at the end).
 B4  AppArmor: package apparmor 3.0.8-3 in dpkg, /etc/apparmor.d, aa-status, /sys/kernel/security/lsm,
     /sys/module/apparmor/parameters/*, apparmor.service enabled/active (exited), matching kernel-log profile_load lines.
 B5  /proc/<pid>/status in the full 6.1 layout for every pid.
 B6  nftables 1.0.6 (+ libnftables1, libnftnl11): `nft` with an empty ruleset as root, "Operation not permitted" as a
     user, nftables.service disabled, stock /etc/nftables.conf. iptables stays absent.
 carry-over: /proc/uptime follows the same virtual clock as date(1); /proc/*/stack and /proc/*/sched for root;
     /sys clocksource files; ss output grouped by netid / family.
Installed as src/cowrie/commands/r23_logs.py (+ r23_logs_pkgs.json.gz), in command_modules before "netfw".
"""
from __future__ import annotations

import gzip as _gzip
import hashlib
import json as _json
import os
import posixpath
import random
import re
import time

from twisted.internet import reactor

from cowrie.shell import fs as F

commands: dict = {}

_DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "r23_logs_pkgs.json.gz")
BOOT = 1792552320                 # [honeypot] boot_epoch (2026-10-21 03:12:00 UTC)
IMAGE_T = 1742026320              # rootfs build 2025-03-15 08:12:00
T_APPARMOR = IMAGE_T + 240        # 08:16:00
T_NFT = IMAGE_T + 720             # 08:24:00
T_PAM = IMAGE_T + 631             # 08:22:31 (libpam-runtime unpacked 08:22:29)


def _log(msg: str) -> None:
    try:
        from twisted.python import log
        log.msg("r23_logs: " + msg)
    except Exception:
        pass
    try:
        with open("/tmp/r23_logs.err", "a") as f:
            f.write(msg[:600] + "\n")
    except Exception:
        pass


_CACHE: dict = {}


def _data() -> dict:
    d = _CACHE.get("d")
    if d is None:
        with _gzip.open(_DATA, "rb") as f:
            d = _CACHE["d"] = _json.loads(f.read().decode("utf-8"))
    return d


def _sx():
    from cowrie.commands import sysextra
    return sysextra


def _rp():
    from cowrie.commands import r12_packages
    return r12_packages


def _child(d, name):
    if d is None or not isinstance(d[F.A_CONTENTS], list):
        return None
    for c in d[F.A_CONTENTS]:
        if c[F.A_NAME] == name:
            return c
    return None


# ============================================================================== B1 btmp: one source
def _install_btmp():
    from cowrie.shell import procdyn as PD
    if getattr(PD.var_log, "_r23", False):
        return
    orig = PD.var_log
    cache: dict = {}

    def var_log(p, name, now):
        if name == "btmp":
            try:
                key = id(p)
                hit = cache.get(key)
                if hit is not None and hit[1] is p and 0 <= now - hit[0] < 1.0:
                    return hit[2]
                from cowrie.commands import r16_times as R16
                fails, _begins = _sx().btmp_records(p, now)
                data = b"".join(R16._ut(6, 0, "ssh:notty", "", u, ip, t, ip) for t, u, ip in fails)
                last = fails[-1][0] if fails else R16.month_rot(now) + 0.0042
                res = (data, len(data), last)
                if len(cache) > 100:
                    cache.clear()
                cache[key] = (now, p, res)
                return res
            except Exception as e:
                _log(f"btmp {e!r}")
        return orig(p, name, now)

    var_log.__dict__.update(getattr(orig, "__dict__", {}))
    var_log._r23 = True
    PD.var_log = var_log


# ============================================================================== B2 PAM
def _setup_pam():
    RP = _rp()
    tree = RP._tree()
    D = _data()
    for name, txt in D["__pam__"].items():
        path = "/etc/pam.d/" + name
        RP._override_file(tree, path, txt.encode(), "r23-pam-" + name)
        n = RP._walk(tree, path)
        if n is not None:
            n[F.A_CTIME] = T_PAM
    for name, txt in D["__pampriv__"].items():
        path = "/var/lib/pam/" + name
        RP._override_file(tree, path, txt.encode(), "r23-pampriv-" + name)
        n = RP._walk(tree, path)
        if n is not None:
            n[F.A_CTIME] = T_PAM


# ============================================================================== B4/B6 packages
def _import_pkgs():
    from cowrie.commands import r14_dpkgfill as DF
    RP = _rp()
    D = _data()
    tree = RP._tree()
    info = DF._dir(tree, "/var/lib/dpkg/info", 0, create=False)
    if info is None:
        return
    mt = D.get("__mtime__", {})
    for pkg in ("apparmor", "libnftnl11", "libnftables1", "nftables"):
        d = D[pkg]
        t = float(T_APPARMOR if pkg == "apparmor" else T_NFT)
        block = d["status"]
        for path, typ, mode, uid, gid, size, extra in sorted(d["rows"], key=lambda r: (r[0].count("/"), r[0])):
            parent = DF._dir(tree, posixpath.dirname(path), t)
            if parent is None:
                continue
            name = posixpath.basename(path)
            if _child(parent, name) is not None:
                continue
            ft = t
            m = mt.get(path)
            if typ != "d" and m and m < 1796000000:
                ft = float(m)
            if typ == "d":
                node = [name, F.T_DIR, uid, gid, 4096, mode, t, [], None, None]
            elif typ == "l":
                node = [name, F.T_LINK, uid, gid, len(extra), mode, ft, [], extra, None]
            else:
                body = extra.encode("utf-8") if isinstance(extra, str) else None
                node = [name, F.T_FILE, uid, gid, len(body) if body is not None else size, mode, ft, body, None, None]
            parent[F.A_CONTENTS].append(node)
        base = d["info"]
        for suf, body in (("list", d["list"]), ("md5sums", d["info_files"].get("md5sums")),
                          ("conffiles", d["info_files"].get("conffiles"))):
            if not body:
                continue
            raw = body.encode("utf-8")
            old = _child(info, f"{base}.{suf}")
            if old is not None:
                info[F.A_CONTENTS].remove(old)
            info[F.A_CONTENTS].append([f"{base}.{suf}", F.T_FILE, 0, 0, len(raw), 0o100644, t, raw, None, None])
        RP._ADDED_STATUS.append((pkg, block.strip() + "\n"))
        if pkg in ("libnftnl11", "libnftables1"):
            RP._AUTO_ADDED.append((pkg, "amd64"))
    # sysinit.target.wants/apparmor.service: enabled by the postinst
    wants = DF._dir(tree, "/etc/systemd/system/sysinit.target.wants", T_APPARMOR + 1)
    if wants is not None and _child(wants, "apparmor.service") is None:
        tgt = "/lib/systemd/system/apparmor.service"
        wants[F.A_CONTENTS].append(["apparmor.service", F.T_LINK, 0, 0, len(tgt), 0o120777, float(T_APPARMOR + 1), [],
                                    tgt, None])


def _fix_units():
    sx = _sx()
    lst = sx.EXTRA_UNIT_FILES
    if isinstance(lst, str):
        lst = sx.EXTRA_UNIT_FILES = lst.splitlines()
    for i, ln in enumerate(lst):
        if ln.startswith("apparmor.service|"):
            lst[i] = "apparmor.service|enabled|enabled"
        elif ln.startswith("nftables.service|"):
            lst[i] = "nftables.service|disabled|disabled"
    if not any(u.get("name") == "apparmor.service" for u in sx.UNITS):
        sx._u("apparmor.service", "Load AppArmor profiles", sub="exited", enabled="enabled", preset="enabled", at=4.4,
              oneshot=True, path="/lib/systemd/system/apparmor.service",
              exec_start="/lib/apparmor/apparmor.systemd reload",
              docs=["man:apparmor(7)", "https://gitlab.com/apparmor/apparmor/wikis/home/"])


# ---------------------------------------------------------------------------- the loaded AppArmor profile set
PROFILES = ["/usr/bin/man", "/usr/lib/NetworkManager/nm-dhcp-client.action", "/usr/lib/NetworkManager/nm-dhcp-helper",
            "/usr/lib/connman/scripts/dhclient-script", "/{,usr/}sbin/dhclient", "lsb_release", "man_filter",
            "man_groff", "nvidia_modprobe", "nvidia_modprobe//kmod"]


def _is_root(cmd) -> bool:
    try:
        return cmd.user.get("uid", 1) == 0
    except Exception:
        return False


def _base():
    from cowrie.commands import binstubs as BS
    return BS


def _make_cmds():
    BS = _base()
    B = BS.B

    class Command_aa_status(B):
        cmd_name = "aa-status"
        sbin_only = True

        def run(self):
            a = list(self.args)
            opts = {"--enabled", "--profiled", "--enforced", "--complaining", "--kill", "--special-unconfined",
                    "--process-mixed", "--json", "--pretty-json", "--verbose", "--help", "-h"}
            for x in a:
                if x not in opts:
                    self.errorWrite(f"aa-status: unrecognized option '{x}'\n" if x.startswith("--") else
                                    f"aa-status: invalid option -- '{x.lstrip('-')}'\n")
                    self.errorWrite(_AA_USAGE)
                    self.exit_code = 1
                    return
            if "--help" in a or "-h" in a:
                self.write(_AA_USAGE)
                return
            if "--enabled" in a:
                self.exit_code = 0 if True else 1
                return
            if not self.is_root:
                if a and a[0] not in ("--verbose",):
                    self.errorWrite("You do not have enough privilege to read the profile set.\n")
                else:
                    self.write("apparmor module is loaded.\n")
                    self.errorWrite("You do not have enough privilege to read the profile set.\n")
                self.exit_code = 4
                return
            n = len(PROFILES)
            if "--profiled" in a:
                self.write(f"{n}\n")
            elif "--enforced" in a:
                self.write(f"{n}\n")
            elif a and a[0] in ("--complaining", "--kill", "--special-unconfined", "--process-mixed"):
                self.write("0\n")
            elif "--json" in a or "--pretty-json" in a:
                prof = ", ".join(f'"{p}": "enforce"' for p in sorted(PROFILES))
                if "--pretty-json" in a:
                    body = ",\n".join(f'    "{p}": "enforce"' for p in sorted(PROFILES))
                    self.write('{\n  "version": "1",\n  "profiles": {\n' + body + '\n  },\n  "processes": {\n  }\n}\n')
                else:
                    self.write('{"version": "1", "profiles": {' + prof + '}, "processes": {}}\n')
            else:
                out = ["apparmor module is loaded.", f"{n} profiles are loaded.", f"{n} profiles are in enforce mode."]
                out += [f"   {p}" for p in sorted(PROFILES)]
                out += ["0 profiles are in complain mode.", "0 profiles are in kill mode.",
                        "0 profiles are in unconfined mode.", "0 processes have profiles defined.",
                        "0 processes are in enforce mode.", "0 processes are in complain mode.",
                        "0 processes are unconfined but have a profile defined.", "0 processes are in mixed mode.",
                        "0 processes are in kill mode."]
                self.write("\n".join(out) + "\n")
            if "--enforced" in a or "--profiled" in a:
                self.exit_code = 0

    class Command_aa_enabled(B):
        cmd_name = "aa-enabled"

        def run(self):
            a = list(self.args)
            if a and a[0] in ("-h", "--help"):
                self.write("Usage: aa-enabled [OPTIONS]\nChecks to see if AppArmor is enabled\nOPTIONS:\n"
                           "  -q | --quiet   don't print out any messages\n  -h | --help    this message\n")
                return
            if "-q" not in a and "--quiet" not in a:
                self.write("Yes\n")

    class Command_apparmor_parser(B):
        cmd_name = "apparmor_parser"
        sbin_only = True

        def run(self):
            a = list(self.args)
            if a and a[0] in ("-V", "--version"):
                self.write("AppArmor parser version 3.0.8\nCopyright (C) 1999-2008 Novell Inc.\n"
                           "Copyright 2009-2018 Canonical Ltd.\n\n")
                return
            if not self.is_root:
                self.errorWrite("Warning: unable to find a suitable fs in /proc/mounts, is it mounted?\n"
                                "Use --subdomainfs to override.\n" if False else
                                "apparmor_parser: Sorry. You need administrative privileges to run this program.\n")
                self.exit_code = 1
                return
            if not a:
                self.errorWrite("apparmor_parser: unable to read from stdin\n" if False else "")
                return

    class Command_aa_root_only(B):
        cmd_name = ""
        sbin_only = True
        msg = "ERROR: Must be root\n"

        def run(self):
            if not self.is_root:
                self.errorWrite(self.msg)
                self.exit_code = 1
                return
            return

    def sub(name, msg, sbin=True):
        return type("Command_" + re.sub(r"\W", "_", name), (Command_aa_root_only,),
                    {"cmd_name": name, "msg": msg, "sbin_only": sbin})

    cmds = {
        "/usr/sbin/aa-status": Command_aa_status, "/usr/sbin/apparmor_status": Command_aa_status,
        "/usr/bin/aa-enabled": Command_aa_enabled, "aa-enabled": Command_aa_enabled,
        "/usr/sbin/apparmor_parser": Command_apparmor_parser,
        "/usr/sbin/aa-remove-unknown": sub("aa-remove-unknown", "ERROR: This script needs to be run as root\n"),
        "/usr/sbin/aa-teardown": sub("aa-teardown", "ERROR: Must be root\n"),
    }
    for k in list(cmds):
        if k.startswith("/usr/sbin/"):
            cmds["/sbin/" + k[len("/usr/sbin/"):]] = cmds[k]
    return cmds


_AA_USAGE = """Usage: aa-status [OPTIONS]
Displays various information about the currently loaded AppArmor policy.
OPTIONS (one only):
  --enabled       returns error code if AppArmor not enabled
  --profiled      prints the number of loaded policies
  --enforced      prints the number of loaded enforcing policies
  --complaining   prints the number of loaded non-enforcing policies
  --kill          prints the number of loaded enforcing policies that kill tasks on policy violations
  --special-unconfined   prints the number of loaded non-enforcing policies in the special unconfined mode
  --process-mixed prints the number processes with mixed profile modes
  --json          displays multiple data points in machine-readable JSON format
  --pretty-json   same data as --json, formatted for human consumption as well
  --verbose       (default) displays multiple data points about loaded policy set
  --help          this message
"""


# ============================================================================== B6 nft
STOCK_NFT = ("#!/usr/sbin/nft -f\n\nflush ruleset\n\ntable inet filter {\n\tchain input {\n\t\ttype filter hook input priority "
             "filter;\n\t}\n\tchain forward {\n\t\ttype filter hook forward priority filter;\n\t}\n\tchain output {\n\t\ttype "
             "filter hook output priority filter;\n\t}\n}\n")
NFT_VER = "nftables v1.0.6 (Lester Gooch #5)"
_NFT_LONG = {"help": "h", "version": "v", "numeric": "n", "stateless": "s", "service": "S", "terse": "t",
             "guid": "u", "ip2name": "N", "includepath": "I", "file": "f", "interactive": "i", "json": "j",
             "check": "c", "optimize": "o", "debug": "d", "handle": "a", "echo": "e", "numeric-priority": "y",
             "numeric-protocol": "p", "numeric-time": "T", "reversedns": "N", "literal": "l"}


def _caret(line: str, a: int, b: int) -> str:
    """line with a caret row under [a, b) (tabs in the line become tabs in the caret row, like nft)."""
    pad = "".join("\t" if ch == "\t" else " " for ch in line[:a])
    return f"{line}\n{pad}{'^' * max(1, b - a)}\n"


def _make_nft():
    BS = _base()
    B = BS.B

    class Command_nft(B):
        cmd_name = "nft"
        sbin_only = True

        def _err(self, s):
            self.errorWrite(s)
            self.exit_code = 1

        def run(self):
            a = list(self.args)
            files = []
            flags = set()
            i = 0
            rest = []
            while i < len(a):
                x = a[i]
                if x == "--":
                    rest += a[i + 1:]
                    break
                if x.startswith("--") and len(x) > 2:
                    nm, eq, val = x[2:].partition("=")
                    cands = [k for k in _NFT_LONG if k.startswith(nm)]
                    if nm in _NFT_LONG:
                        cands = [nm]
                    if len(cands) != 1:
                        self._err(f"nft: unrecognized option '{x}'\n" if not cands else f"nft: option '{x}' is ambiguous\n")
                        return
                    k = _NFT_LONG[cands[0]]
                    if k in "fI":
                        if not eq:
                            i += 1
                            if i >= len(a):
                                self._err(f"nft: option '--{cands[0]}' requires an argument\n")
                                return
                            val = a[i]
                        if k == "f":
                            files.append(val)
                    elif k == "d":
                        if not eq and i + 1 < len(a) and a[i + 1] in ("scanner", "parser", "eval", "netlink", "mnl",
                                                                      "proto-ctx", "segtree", "all"):
                            i += 1
                    flags.add(k)
                elif x.startswith("-") and len(x) > 1:
                    j = 1
                    while j < len(x):
                        ch = x[j]
                        if ch not in "hvVnsStuNIfijcodaeypTl":
                            self._err(f"nft: invalid option -- '{ch}'\n")
                            return
                        if ch in "fI":
                            val = x[j + 1:]
                            if not val:
                                i += 1
                                if i >= len(a):
                                    self._err(f"nft: option requires an argument -- '{ch}'\n")
                                    return
                                val = a[i]
                            if ch == "f":
                                files.append(val)
                            flags.add(ch)
                            break
                        if ch == "d":
                            rest_ = x[j + 1:]
                            if not rest_ and i + 1 < len(a) and a[i + 1] in ("scanner", "parser", "eval", "netlink",
                                                                             "mnl", "proto-ctx", "segtree", "all"):
                                i += 1
                            flags.add("d")
                            break
                        flags.add(ch)
                        j += 1
                else:
                    rest.append(x)
                    rest += a[i + 1:]
                    break
                i += 1
            if "h" in flags:
                self.write(_data()["__nfthelp__"])
                return
            if "v" in flags:
                self.write(NFT_VER + "\n")
                return
            if "V" in flags:
                self.write(NFT_VER + "\n  cli:\t\teditline\n  json:\t\tyes\n  minigmp:\tno\n  libxtables:\tyes\n")
                return
            if files:
                self._run_file(files[0], "c" in flags)
                return
            if "i" in flags:
                if not rest:
                    self.exit_code = 0
                    return
            if not rest:
                self._err("nft: no command specified\n")
                return
            self._run_cmd(rest, flags)

        # ---- one command line (args joined with blanks, like nft)
        def _run_cmd(self, toks, flags):
            line = " ".join(toks)
            verbs = ("add", "create", "insert", "delete", "destroy", "get", "list", "reset", "flush", "rename", "import",
                     "export", "monitor", "describe", "replace")
            first = toks[0]
            tail = ""
            if not self.is_root:
                tail = "Operation not permitted (you must be root)\n"
            # syntax checks that need no kernel
            err = self._syntax(toks, line, first, verbs)
            if err is not None:
                self.errorWrite(tail + err)
                self.exit_code = 1
                return
            if first == "describe":
                self.write(self._describe(toks))
                return
            if not self.is_root:
                if first in ("list", "get", "reset", "monitor", "export"):
                    self.errorWrite(tail + "netlink: Error: cache initialization failed: Operation not permitted\n")
                else:
                    self.errorWrite(tail + "Error: Could not process rule: Operation not permitted\n" + _caret(line, 0, len(line)))
                self.exit_code = 1
                return
            # root: the ruleset is empty
            if first == "list":
                what = toks[1] if len(toks) > 1 else ""
                if what in ("table", "chain", "set", "map", "flowtable", "counter", "quota", "ct", "limit", "synproxy", "secmark"):
                    self._missing(toks, line)
                    return
                if "j" in flags and what in ("ruleset", "tables"):
                    self.write('{"nftables": [{"metainfo": {"version": "1.0.6", "release_name": "Lester Gooch #5", '
                               '"json_schema_version": 1}}]}\n')
                return
            if first in ("delete", "destroy") and first == "delete":
                self._missing(toks, line, rule=True)
                return
            if first in ("flush", "add", "create", "insert", "replace", "rename", "reset"):
                if first in ("add", "create", "insert") and len(toks) > 1 and toks[1] in ("table", "chain", "rule", "set", "map"):
                    # ruleset change: we cannot really hold state; refuse like a kernel without the module
                    self.errorWrite("Error: Could not process rule: Operation not supported\n" + _caret(line, 0, len(line)))
                    self.exit_code = 1
                    return
                if first == "flush" and len(toks) > 1 and toks[1] != "ruleset":
                    self._missing(toks, line, rule=True)
                    return
                return

        def _missing(self, toks, line, rule=False):
            # "nft list table inet filter": the caret sits under the table name (last word of the object spec)
            words = [(m.start(), m.end()) for m in re.finditer(r"\S+", line)]
            kind = toks[1] if len(toks) > 1 else ""
            fam = len(toks) > 2 and toks[2] in ("ip", "ip6", "inet", "arp", "bridge", "netdev")
            idx = 3 if fam else 2
            if kind == "ruleset":
                return
            if idx >= len(words):
                idx = len(words) - 1
            a, b = words[idx]
            self.errorWrite(("Error: Could not process rule: No such file or directory\n" if rule else
                             "Error: No such file or directory\n") + _caret(line, a, b))
            self.exit_code = 1

        def _syntax(self, toks, line, first, verbs):
            words = [(m.start(), m.end(), m.group(0)) for m in re.finditer(r"\S+", line)]
            if first not in verbs:
                a, b, _w = words[0]
                if len(toks) == 1:
                    return f"Error: syntax error, unexpected newline, expecting string\n" + _caret(line, len(line), len(line) + 1)
                return "Error: syntax error, unexpected string\n" + _caret(line, a, b)
            if len(toks) == 1 and first in ("list", "add", "delete", "flush", "create", "insert", "export", "reset",
                                           "get", "replace", "rename"):
                if first == "export":
                    return ("Error: syntax error, unexpected newline, expecting xml or json or vm\n" +
                            _caret(line, len(line), len(line) + 1))
                return "Error: syntax error, unexpected newline\n" + _caret(line, len(line), len(line) + 1)
            if first == "list" and len(toks) > 1:
                kinds = ("ruleset", "tables", "table", "chains", "chain", "sets", "set", "maps", "map", "flowtables",
                         "flowtable", "counters", "counter", "quotas", "quota", "limits", "limit", "ct", "hooks",
                         "secmarks", "secmark", "synproxys", "synproxy", "meters", "meter", "elements")
                if toks[1] not in kinds:
                    a, b, _w = words[1]
                    return "Error: syntax error, unexpected string\n" + _caret(line, a, b)
                if toks[1] in ("ruleset", "tables", "chains", "sets", "maps", "counters", "quotas", "limits",
                               "flowtables") and len(toks) > 2:
                    extra = 2
                    if toks[1] in ("ruleset", "tables", "chains", "sets", "maps", "counters", "quotas", "limits",
                                   "flowtables") and toks[2] in ("ip", "ip6", "inet", "arp", "bridge", "netdev"):
                        extra = 3
                    if len(toks) > extra:
                        a, b, _w = words[extra]
                        return ("Error: syntax error, unexpected string, expecting end of file or newline or semicolon\n"
                                + _caret(line, a, b))
            if first == "export":
                a, b, _w = words[1]
                if toks[1] not in ("xml", "json", "vm"):
                    return "Error: syntax error, unexpected string, expecting xml or json or vm\n" + _caret(line, a, b)
            return None

        def _describe(self, toks):
            return "payload expression, datatype inet_service (internet network service) (basetype integer), 16 bits\n"

        # ---- -f / -c -f file
        def _run_file(self, path, check):
            try:
                if path == "-":
                    self.exit_code = 0
                    return
                raw = self.fs.file_contents(path)
            except Exception:
                raw = None
            if raw is None or not self.fs.exists(path):
                self.errorWrite(f'internal:0:0-0: Error: Could not open file "{path}": No such file or directory\n\n\n')
                self.exit_code = 1
                return
            try:
                if self.fs.isdir(path):
                    self.errorWrite(f'internal:0:0-0: Error: Could not open file "{path}": Is a directory\n\n\n')
                    self.exit_code = 1
                    return
            except Exception:
                pass
            if self.is_root:
                return
            txt = bytes(raw).decode("utf-8", "replace")
            lines = txt.split("\n")
            out = []
            depth = 0
            for no, ln in enumerate(lines, 1):
                s = ln.strip()
                if not s or s.startswith("#") or s == "}":
                    depth = max(0, depth - (1 if s == "}" else 0))
                    continue
                if depth == 0:
                    m = re.match(r"\s*(flush ruleset|table \S+ \S+ \{|add .*|delete .*|flush .*)", ln)
                    if m:
                        if s.startswith("table") and s.endswith("{"):
                            a = len(ln) - len(ln.lstrip())
                            out.append((no, a, a + 1, ln))
                            depth += 1
                        else:
                            a = len(ln) - len(ln.lstrip())
                            out.append((no, a, len(ln.rstrip()), ln))
                elif depth == 1 and s.endswith("{"):
                    mm = re.match(r"(\s*)(chain|set|map)\s+(\S+)", ln)
                    if mm:
                        a = mm.start(3)
                        out.append((no, a, a + len(mm.group(3)), ln))
                    depth += 1
                elif s.endswith("{"):
                    depth += 1
            if not out:
                self.exit_code = 0
                return
            buf = []
            for no, a, b, ln in out:
                buf.append(f"{path}:{no}:{a + 1}-{b}: Error: Could not process rule: Operation not permitted\n" + _caret(ln, a, b))
            self.errorWrite("".join(buf))
            self.exit_code = 1

    cmds = {"/usr/sbin/nft": Command_nft, "/sbin/nft": Command_nft}
    return cmds


# ============================================================================== /sys + /proc extras
def _kmsg_boot(t: float) -> float:
    return t


def _sys_files() -> dict:
    return {
        "/sys/kernel/security/lsm": (b"lockdown,capability,landlock,yama,apparmor", 0o100444, 0),
        "/sys/kernel/security/lockdown": (b"[none] integrity confidentiality\n", 0o100644, 0),
        "/sys/kernel/security/apparmor/profiles": (
            ("".join(f"{p} (enforce)\n" for p in sorted(PROFILES))).encode(), 0o100444, 0),
        "/sys/kernel/security/apparmor/.access": (b"", 0o100666, 0),
        "/sys/kernel/security/apparmor/.load": (b"", 0o100222, 0),
        "/sys/kernel/security/apparmor/.remove": (b"", 0o100222, 0),
        "/sys/kernel/security/apparmor/.replace": (b"", 0o100222, 0),
        "/sys/kernel/security/apparmor/.stacked": (b"yes\n", 0o100444, 0),
        "/sys/kernel/security/apparmor/revision": (b"1\n", 0o100444, 0),
        "/sys/kernel/security/apparmor/.ns_name": (b"", 0o100444, 0),
        "/sys/module/apparmor/parameters/audit": (b"normal\n", 0o100644, 4096),
        "/sys/module/apparmor/parameters/audit_header": (b"Y\n", 0o100644, 4096),
        "/sys/module/apparmor/parameters/debug": (b"N\n", 0o100644, 4096),
        "/sys/module/apparmor/parameters/enabled": (b"Y\n", 0o100444, 4096),
        "/sys/module/apparmor/parameters/hash_policy": (b"N\n", 0o100644, 4096),
        "/sys/module/apparmor/parameters/lock_policy": (b"N\n", 0o100644, 4096),
        "/sys/module/apparmor/parameters/logsyscall": (b"N\n", 0o100644, 4096),
        "/sys/module/apparmor/parameters/mode": (b"enforce\n", 0o100644, 4096),
        "/sys/module/apparmor/parameters/paranoid_load": (b"Y\n", 0o100444, 4096),
        "/sys/module/apparmor/parameters/path_max": (b"8192\n", 0o100444, 4096),
        "/sys/module/apparmor/parameters/rawdata_compression_level": (b"1\n", 0o100644, 4096),
        "/sys/module/apparmor/initstate": (b"live\n", 0o100444, 4096),
        "/sys/devices/system/clocksource/clocksource0/current_clocksource": (b"kvm-clock\n", 0o100644, 4096),
        "/sys/devices/system/clocksource/clocksource0/available_clocksource": (b"kvm-clock tsc acpi_pm \n", 0o100444, 4096),
    }


def _setup_sys():
    RP = _rp()
    tree = RP._tree()
    t = float(BOOT + 5)
    for path, (body, mode, size) in _sys_files().items():
        n = RP._walk(tree, path)
        if n is None:
            n = RP._put(tree, path, size, mode, contents=None, t=t)
        while len(n) < 10:
            n.append(None)
        n[F.A_SIZE] = size
        n[F.A_MODE] = mode
        n[F.A_CONTENTS] = body
        n[F.A_REALFILE] = None
    for d in ("/sys/kernel/security/apparmor", "/sys/module/apparmor", "/sys/module/apparmor/parameters"):
        n = RP._walk(tree, d)
        if n is not None:
            n[F.A_CTIME] = t
    # the module dir listing for /sys/module is sorted by the tree order: keep alphabetical
    mod = RP._walk(tree, "/sys/module")
    if mod is not None and isinstance(mod[F.A_CONTENTS], list):
        mod[F.A_CONTENTS].sort(key=lambda c: c[F.A_NAME])
    # fs mount info of securityfs is already there; the apparmor dir needs the directory mode of securityfs
    ap = RP._walk(tree, "/sys/kernel/security/apparmor")
    if ap is not None:
        ap[F.A_MODE] = 0o40755


# ----------------------------------------------------------------------------- /proc/uptime on the date(1) clock
def _install_uptime():
    from cowrie.shell import procdyn as PD
    if getattr(PD.R10_FILES.get("uptime"), "_r23", False):
        return

    def proc_uptime(self, p) -> bytes:
        try:
            from cowrie.commands import r12_network as N
            now = N.vtime(p)
        except Exception:
            now = time.time()
        _b, up = PD._boot_up(p, now)
        idle = sum(c[3] for c in PD.cpu_jiffies(PD._host(p), up))
        return f"{up:.2f} {idle / 100:.2f}\n".encode()

    proc_uptime._r23 = True
    PD.R10_FILES["uptime"] = proc_uptime


# ----------------------------------------------------------------------------- /proc/<pid>/stack and /sched
_STACKS = {
    "epoll": ["do_epoll_wait+0x6e5/0x7d0", "__x64_sys_epoll_wait+0x67/0xa0", "do_syscall_64+0x55/0xb0",
              "entry_SYSCALL_64_after_hwframe+0x6e/0xd8"],
    "poll": ["do_sys_poll+0x3f5/0x560", "__x64_sys_ppoll+0xbd/0x100", "do_syscall_64+0x55/0xb0",
             "entry_SYSCALL_64_after_hwframe+0x6e/0xd8"],
    "select": ["core_sys_select+0x1c9/0x3a0", "do_pselect.constprop.0+0xd8/0x120", "__x64_sys_pselect6+0x56/0x80",
               "do_syscall_64+0x55/0xb0", "entry_SYSCALL_64_after_hwframe+0x6e/0xd8"],
    "nanosleep": ["hrtimer_nanosleep+0xcb/0x1c0", "common_nsleep+0x44/0x50", "__x64_sys_clock_nanosleep+0xc2/0x130",
                  "do_syscall_64+0x55/0xb0", "entry_SYSCALL_64_after_hwframe+0x6e/0xd8"],
    "read_tty": ["wait_woken+0x4b/0x70", "n_tty_read+0x4cf/0x6d0", "tty_read+0xf7/0x200", "vfs_read+0xb6/0x2f0",
                 "ksys_read+0x6a/0xe0", "do_syscall_64+0x55/0xb0", "entry_SYSCALL_64_after_hwframe+0x6e/0xd8"],
    "wait": ["do_wait+0x1d0/0x300", "kernel_wait4+0xb0/0x140", "__do_sys_wait4+0x87/0xa0", "do_syscall_64+0x55/0xb0",
             "entry_SYSCALL_64_after_hwframe+0x6e/0xd8"],
    "accept": ["inet_csk_accept+0x1ee/0x2f0", "inet_accept+0x45/0x140", "do_accept+0x112/0x1d0",
               "__sys_accept4+0x75/0xc0", "__x64_sys_accept4+0x1b/0x30", "do_syscall_64+0x55/0xb0",
               "entry_SYSCALL_64_after_hwframe+0x6e/0xd8"],
    "kthread": ["kthreadd+0x2cd/0x300", "ret_from_fork+0x1f/0x30"],
    "worker": ["worker_thread+0x1ab/0x3a0", "kthread+0xd2/0x100", "ret_from_fork+0x2c/0x50"],
    "smpboot": ["smpboot_thread_fn+0x1d9/0x270", "kthread+0xd2/0x100", "ret_from_fork+0x2c/0x50"],
    "rcu": ["rcu_gp_kthread+0xdc/0x240", "kthread+0xd2/0x100", "ret_from_fork+0x2c/0x50"],
    "kswapd": ["kswapd+0x37f/0x4a0", "kthread+0xd2/0x100", "ret_from_fork+0x2c/0x50"],
}
_STACK_OF = {"systemd": "epoll", "systemd-journal": "epoll", "systemd-udevd": "epoll", "systemd-network": "epoll",
             "systemd-timesyn": "epoll", "systemd-logind": "epoll", "dbus-daemon": "epoll", "(sd-pam)": "wait",
             "cron": "nanosleep", "sshd": "select", "agetty": "read_tty", "bash": "wait", "qemu-ga": "poll",
             "prometheus-node": "epoll", "unattended-upgr": "poll", "rsync": "select"}


def _stack_text(pr) -> str:
    comm = str(getattr(pr, "comm", "") or "")
    k = _STACK_OF.get(comm)
    if k is None:
        ppid = getattr(pr, "ppid", 1)
        if ppid == 2 or comm.startswith(("kworker", "kthreadd")):
            if comm.startswith("kworker") or comm in ("rcu_gp", "rcu_par_gp", "slub_flushwq", "netns", "mm_percpu_wq"):
                k = "worker"
            elif comm.startswith(("ksoftirqd", "migration", "cpuhp")):
                k = "smpboot"
            elif comm.startswith("rcu"):
                k = "rcu"
            elif comm == "kswapd0":
                k = "kswapd"
            else:
                k = "worker"
        elif getattr(pr, "running", False):
            return "[<0>] 0xffffffffffffffff\n" if False else ""
        else:
            k = "poll"
    if comm == "sshd" and "listener" not in " ".join(getattr(pr, "argv", []) or []):
        k = "select" if getattr(pr, "ppid", 1) != 1 else "poll"
    if comm == "sshd" and "[listener]" in " ".join(getattr(pr, "argv", []) or []):
        k = "accept" if False else "select"
    return "".join(f"[<0>] {fn}\n" for fn in _STACKS[k])


def _sched_text(pr, p, now) -> str:
    pid = pr.pid
    comm = str(getattr(pr, "comm", "") or "")
    r = random.Random(f"sched:{pid}:{comm}")
    st = float(getattr(pr, "start_time", BOOT + 10) or (BOOT + 10))
    up = max(1.0, now - BOOT)
    exec_start = (now - BOOT) * 1000.0 - r.uniform(2000, 90000)   # ms, kernel rq clock
    sw = max(1, int((now - st) * r.uniform(0.02, 3.0)))
    inv = int(sw * r.uniform(0.01, 0.2))
    sum_exec = max(0.05, (now - st) * r.uniform(1e-5, 4e-4) * 1000.0)
    vr = sum_exec * r.uniform(0.5, 3) + r.uniform(0, 800)
    thr = 1
    try:
        from cowrie.shell import procdyn as PD
        thr = int(PD.nlwp(p, pid))
    except Exception:
        pass
    kth = getattr(pr, "ppid", 1) == 2 or pid == 2
    prio = 120
    w = 1048576
    lines = [f"{comm} ({pid}, #threads: {thr})",
             "-------------------------------------------------------------------"]

    def P(name, val):
        lines.append(f"{name:<45}:{val:>14}")

    def PN(name, ms):
        whole = int(ms)
        frac = int(round((ms - whole) * 1e6))
        lines.append(f"{name:<45}:{whole:>14}.{frac:06d}")

    PN("se.exec_start", exec_start)
    PN("se.vruntime", vr)
    PN("se.sum_exec_runtime", sum_exec)
    P("se.nr_migrations", int(sw * r.uniform(0.0, 0.05)))
    P("nr_switches", sw)
    P("nr_voluntary_switches", sw - inv)
    P("nr_involuntary_switches", inv)
    P("se.load.weight", w if prio == 120 else 1024)
    P("se.avg.load_sum", r.randrange(0, 4000))
    P("se.avg.runnable_sum", r.randrange(0, 4000000))
    P("se.avg.util_sum", r.randrange(0, 4000000))
    P("se.avg.load_avg", r.randrange(0, 3))
    P("se.avg.runnable_avg", r.randrange(0, 3))
    P("se.avg.util_avg", r.randrange(0, 3))
    P("se.avg.last_update_time", int(exec_start * 1e6) & ~1023)
    P("se.avg.util_est.ewma", r.randrange(0, 3))
    P("se.avg.util_est.enqueued", r.randrange(0, 3))
    P("policy", 0)
    P("prio", prio)
    P("clock-delta", r.randrange(30, 90))
    P("mm->numa_scan_seq", 0)
    P("numa_pages_migrated", 0)
    P("numa_preferred_nid", -1)
    P("total_numa_faults", 0)
    if kth:
        lines[-5:] = []
        P("clock-delta", r.randrange(30, 90))
    lines.append("current_node=0, numa_group_id=0") if not kth else None
    if not kth:
        lines.append("numa_faults node=0 task_private=0 task_shared=0 group_private=0 group_shared=0")
    return "\n".join(lines) + "\n"


def _pr_static(p, pid):
    """minimal process record for a processes.json daemon / kernel thread (no session)"""
    try:
        from cowrie.shell import procdyn as PD
        row = PD._static_row(p, pid)
        if row is None:
            return None
        cmd = str(row.get("COMMAND", ""))
        kth = cmd.startswith("[")
        comm = (row.get("COMM") or cmd.strip("[]").split(" ")[0].split("/")[-1])[:15]
        from types import SimpleNamespace
        return SimpleNamespace(pid=pid, ppid=0 if pid in (1, 2) else (2 if kth else 1), comm=comm,
                               start_time=BOOT + min(pid, 900), argv=cmd.split(), running=False)
    except Exception as e:
        _log(f"pr_static {e!r}")
        return None


def _viewer_root(p) -> bool:
    try:
        from cowrie.commands import r22_proc as R22
        return R22._viewer_uid(p) == 0
    except Exception:
        try:
            return int(p.user.uid) == 0
        except Exception:
            return False


class _KmsgCtx:
    def __init__(self, p):
        self.boot = float(BOOT)


_SECCOMP_COMMS = {"systemd-journal", "systemd-logind", "systemd-timesyn", "systemd-udevd", "systemd-resolve"}
_CAP_SPECIAL = {"systemd-timesyn": "0000000002000000", "dbus-daemon": "0000000000000000", "chronyd": "0000000002000000"}


def _full_status(pd, p, pid, base: bytes):
    """a daemon's /proc/<pid>/status in the full kernel-6.1 layout (same field set + order as every session pid),
    built from the short static text (Name/State/ids/Vm*) + per-daemon capability / seccomp / signal / ctx fields."""
    try:
        txt = base.decode(errors="replace")

        def g(key, default=""):
            m = re.search(rf"^{key}:\t(.*)$", txt, re.M)
            return m.group(1).strip() if m else default
        name, comm = g("Name"), g("Name")[:15]
        uid = int((g("Uid", "0").split() or ["0"])[0])
        gid = int((g("Gid", "0").split() or ["0"])[0])
        ppid = g("PPid", "1")
        state = g("State", "S (sleeping)")
        thr = g("Threads", "1")
        kthread = not g("VmSize")
        rng = random.Random(f"{comm}:{pid}")
        uptime = max(time.time() - BOOT, 1.0)
        L = [("Name", name), ("Umask", "0022"), ("State", state), ("Tgid", str(pid)), ("Ngid", "0"), ("Pid", str(pid)),
             ("PPid", ppid), ("TracerPid", "0"), ("Uid", f"{uid}\t{uid}\t{uid}\t{uid}"), ("Gid", f"{gid}\t{gid}\t{gid}\t{gid}"),
             ("FDSize", g("FDSize", "64")), ("Groups", g("Groups", "")),
             ("NStgid", str(pid)), ("NSpid", str(pid)), ("NSpgid", str(pid if not kthread else 0)), ("NSsid", str(pid if not kthread else 0))]
        if not kthread:
            size = int(g("VmSize").split()[0])
            peak = int(g("VmPeak", g("VmSize")).split()[0])
            rss = int(g("VmRSS").split()[0])
            hwm = rss + rng.randrange(0, max(2, rss // 12))
            anon = max(60, int(rss * rng.uniform(0.12, 0.45)))
            data = max(300, int(size * rng.uniform(0.04, 0.2)))
            exe = rng.randrange(20, 1100)
            lib = rng.randrange(1500, 9000)
            pte = max(40, size // 140)
            def kb(v):
                return f"{v:8d} kB"
            L += [("VmPeak", kb(peak)), ("VmSize", kb(size)), ("VmLck", kb(0)), ("VmPin", kb(0)), ("VmHWM", kb(hwm)),
                  ("VmRSS", kb(rss)), ("RssAnon", kb(anon)), ("RssFile", kb(rss - anon)), ("RssShmem", kb(0)),
                  ("VmData", kb(data)), ("VmStk", kb(132)), ("VmExe", kb(exe)), ("VmLib", kb(lib)), ("VmPTE", kb(pte)),
                  ("VmSwap", kb(0)), ("HugetlbPages", kb(0))]
        sec = comm in _SECCOMP_COMMS
        cap = "000001ffffffffff" if (uid == 0 or kthread) else _CAP_SPECIAL.get(comm, "0000000000000000")
        if comm == "chronyd":
            cap = "0000000002000000"
        bnd = "000001ffffffffff"
        if comm in ("systemd-timesyn",):
            cap = bnd = "0000000002000000"
        if kthread:
            sigign, sigcgt, sigblk = "ffffffffffffffff", "0000000000000000", "0000000000000000"
        elif pid == 1:
            sigign, sigcgt, sigblk = "0000000000001000", "00000001c9fb7efb", "7be3c0fe28014a03"
        else:
            sigign = "0000000000001000" if rng.random() < 0.8 else "0000000000000000"
            sigcgt = f"{(0x4a07 | (rng.getrandbits(15) << 14)) & 0xffffffff:016x}"
            sigblk = "0000000000000000"
        vol = (int(uptime * rng.uniform(0.01, 1.5)) + 3) if kthread else (int(uptime * rng.uniform(0.04, 1.2)) + rng.randrange(50, 900))
        nvol = max(1, int(vol * rng.uniform(0.004, 0.06)))
        L += [("CoreDumping", "0"), ("THP_enabled", "1" if not kthread else "0"), ("Threads", thr), ("SigQ", f"0/{3997}"),
              ("SigPnd", "0000000000000000"), ("ShdPnd", "0000000000000000"), ("SigBlk", sigblk), ("SigIgn", sigign),
              ("SigCgt", sigcgt), ("CapInh", "0000000000000000"), ("CapPrm", cap), ("CapEff", cap), ("CapBnd", bnd),
              ("CapAmb", cap if (comm in ("systemd-timesyn", "chronyd") and uid != 0) else "0000000000000000"),
              ("NoNewPrivs", "1" if sec else "0"), ("Seccomp", "2" if sec else "0"), ("Seccomp_filters", "1" if sec else "0"),
              ("Speculation_Store_Bypass", "thread vulnerable"), ("SpeculationIndirectBranch", "conditional enabled"),
              ("Cpus_allowed", "3"), ("Cpus_allowed_list", "0-1"), ("Mems_allowed", "00000000,00000001"),
              ("Mems_allowed_list", "0"), ("voluntary_ctxt_switches", str(vol)), ("nonvoluntary_ctxt_switches", str(nvol))]
        return ("".join(f"{k}:\t{v}\n" for k, v in L)).encode()
    except Exception as e:
        _log(f"full_status {e!r}")
        return None


def _install_proc():
    from cowrie.shell import procdyn as PD
    if getattr(PD.ProcDyn.contents, "_r23", False):
        return
    o = PD.ProcDyn.contents

    def contents(self, path):
        try:
            if path == "/dev/kmsg":
                p = self.proto()
                if p is not None and _viewer_root(p):
                    return kmsg_text(_KmsgCtx(p))
            if path.startswith("/proc/"):
                pieces = [x for x in path.split("/") if x]
                if len(pieces) in (3, 5) and pieces[1].isdigit():
                    name = pieces[-1]
                    if name == "status" and len(pieces) == 3:
                        base = o(self, path)
                        if base is not None and base.count(b"\n") < 30:
                            full = _full_status(self, self.proto(), int(pieces[1]), base)
                            if full is not None:
                                return full
                        return base
                    if name in ("stack", "sched") and (len(pieces) == 3 or (pieces[2] == "task" and pieces[3].isdigit())):
                        p = self.proto()
                        if p is not None:
                            pid = int(pieces[1])
                            pr = self.procs(p).get(pid) or _pr_static(p, pid)
                            if pr is not None:
                                if name == "stack":
                                    return _stack_text(pr).encode() if _viewer_root(p) else None
                                return _sched_text(pr, p, time.time()).encode()
        except Exception as e:
            _log(f"contents {path} {e!r}")
        return o(self, path)
    contents.__dict__.update(o.__dict__)
    contents._r23 = True
    PD.ProcDyn.contents = contents


# ============================================================================== B3 dmesg / kernel ring buffer
_RING_WINDOWS = [
    (0.0, 0.0124, [
        "x86/fpu: Supporting XSAVE feature 0x001: 'x87 floating point registers'",
        "x86/fpu: Supporting XSAVE feature 0x002: 'SSE registers'",
        "x86/fpu: Supporting XSAVE feature 0x004: 'AVX registers'",
        "x86/fpu: xstate_offset[2]:  576, xstate_sizes[2]:  256",
        "x86/fpu: Enabled xstate features 0x7, context size is 832 bytes, using 'compacted' format.",
        "last_pfn = 0x3ffdc max_arch_pfn = 0x400000000",
        "x86/PAT: Configuration [0-7]: WB  WC  UC- UC  WB  WP  UC- WT  ",
        "RAMDISK: [mem 0x3d6f2000-0x3f7dffff]",
        "Zone ranges:", "  DMA      [mem 0x0000000000001000-0x0000000000ffffff]",
        "  DMA32    [mem 0x0000000001000000-0x000000003ffdbfff]", "  Normal   empty", "  Device   empty",
        "Movable zone start for each node", "Early memory node ranges",
        "  node   0: [mem 0x0000000000001000-0x000000000009efff]",
        "  node   0: [mem 0x0000000000100000-0x000000003ffdbfff]",
        "Initmem setup node 0 [mem 0x0000000000001000-0x000000003ffdbfff]",
        "On node 0, zone DMA: 1 pages in unavailable ranges", "On node 0, zone DMA: 97 pages in unavailable ranges",
        "On node 0, zone DMA32: 36 pages in unavailable ranges"]),
    (0.0339, 0.0358, [
        "TSC deadline timer available", "kvm-clock: cpu 1, msr 3ee01041, secondary cpu clock",
        "KVM setup async PF for cpu 1", "kvm-guest: stealtime: cpu 1, msr 3ee1f080",
        "Performance Events: PMU not available due to virtualization, using software events only.",
        "signal: max sigframe size: 1776", "NMI watchdog: Perf NMI watchdog permanently disabled"]),
    (0.5483, 0.5700, [
        "pcieport 0000:00:02.0: PME: Signaling with IRQ 24", "pcieport 0000:00:02.0: AER: enabled with IRQ 24",
        "pcieport 0000:00:02.1: PME: Signaling with IRQ 25", "pcieport 0000:00:02.1: AER: enabled with IRQ 25",
        "pcieport 0000:00:02.2: PME: Signaling with IRQ 26", "pcieport 0000:00:02.2: AER: enabled with IRQ 26",
        "pcieport 0000:00:02.3: PME: Signaling with IRQ 27", "pcieport 0000:00:02.3: AER: enabled with IRQ 27",
        "pciehp 0000:00:02.1:pcie004: Slot #0 AttnBtn+ PwrCtrl+ MRL- AttnInd+ PwrInd+ HotPlug+ Surprise+ Interlock+ NoCompl- IbPresDis- LLActRep+",
        "pciehp 0000:00:02.2:pcie004: Slot #0 AttnBtn+ PwrCtrl+ MRL- AttnInd+ PwrInd+ HotPlug+ Surprise+ Interlock+ NoCompl- IbPresDis- LLActRep+",
        "pciehp 0000:00:02.3:pcie004: Slot #0 AttnBtn+ PwrCtrl+ MRL- AttnInd+ PwrInd+ HotPlug+ Surprise+ Interlock+ NoCompl- IbPresDis- LLActRep+"]),
    (0.7190, 0.7200, [
        "ahci 0000:00:1f.2: version 3.0",
        "ahci 0000:00:1f.2: AHCI 0001.0000 32 slots 6 ports 1.5 Gbps 0x3f impl SATA mode"][:1]),
    (0.0125, 0.0192, [
        "ACPI: XSDT 0x000000003FFE0070 00004C (v01 BOCHS  BXPC     00000001 BXPC 00000001)",
        "ACPI: FACP 0x000000003FFE1F9C 0000F4 (v03 BOCHS  BXPC     00000001 BXPC 00000001)",
        "ACPI: DSDT 0x000000003FFE0120 001E7C (v01 BOCHS  BXPC     00000001 BXPC 00000001)",
        "ACPI: FACS 0x000000003FFE00C0 000040",
        "ACPI: APIC 0x000000003FFE2030 000080 (v03 BOCHS  BXPC     00000001 BXPC 00000001)",
        "ACPI: WAET 0x000000003FFE20B0 000028 (v01 BOCHS  BXPC     00000001 BXPC 00000001)",
        "ACPI: Reserving FACP table memory at [mem 0x3ffe1f9c-0x3ffe208f]",
        "ACPI: Reserving DSDT table memory at [mem 0x3ffe0120-0x3ffe1f9b]",
        "ACPI: Reserving FACS table memory at [mem 0x3ffe00c0-0x3ffe00ff]",
        "ACPI: Reserving APIC table memory at [mem 0x3ffe2030-0x3ffe20af]",
        "ACPI: Reserving WAET table memory at [mem 0x3ffe20b0-0x3ffe20d7]",
        "ACPI: Reserving MCFG table memory at [mem 0x3ffe2384-0x3ffe23bf]"]),
    (0.0194, 0.0338, [
        "software IO TLB: area num 2.", "Booting paravirtualized kernel on KVM",
        "clocksource: refined-jiffies: mask: 0xffffffff max_cycles: 0xffffffff, max_idle_ns: 1910969940391419 ns",
        "setup_percpu: NR_CPUS:8192 nr_cpumask_bits:2 nr_cpu_ids:2 nr_node_ids:1",
        "percpu: Embedded 55 pages/cpu s185240 r8192 d31592 u1048576",
        "kvm-guest: PV spinlocks enabled", "PV qspinlock hash table entries: 256 (order: 0, 4096 bytes, linear)",
        "Built 1 zonelists, mobility grouping on.  Total pages: 257875",
        "Dentry cache hash table entries: 131072 (order: 8, 1048576 bytes, linear)",
        "Inode-cache hash table entries: 65536 (order: 7, 524288 bytes, linear)",
        "mem auto-init: stack:all(zero), heap alloc:on, heap free:off",
        "Kernel/User page tables isolation: enabled", "ftrace: allocating 40246 entries in 158 pages",
        "ftrace: allocated 158 pages with 5 groups", "Dynamic Preempt: voluntary",
        "rcu: Preemptible hierarchical RCU implementation.",
        "rcu: \tRCU restricting CPUs from NR_CPUS=8192 to nr_cpu_ids=2.",
        "\tTrampoline variant of Tasks RCU enabled.", "\tRude variant of Tasks RCU enabled.",
        "\tTracing variant of Tasks RCU enabled.",
        "rcu: RCU calculated value of scheduler-enlistment delay is 100 jiffies.",
        "rcu: Adjusting geometry for rcu_fanout_leaf=16, nr_cpu_ids=2",
        "NR_IRQS: 524544, nr_irqs: 440, preallocated irqs: 16",
        "rcu: srcu_init: Setting srcu_struct sizes based on contention.",
        "random: crng init done", "Console: colour dummy device 80x25",
        "printk: console [tty0] enabled", "printk: console [ttyS0] enabled",
        "ACPI: Core revision 20220331", "APIC: Switch to symmetric I/O mode setup",
        "x2apic enabled", "Switched APIC routing to physical x2apic.",
        "..TIMER: vector=0x30 apic1=0 pin1=2 apic2=-1 pin2=-1",
        "clocksource: tsc-early: mask: 0xffffffffffffffff max_cycles: 0x398c1b11d38, max_idle_ns: 881590595364 ns",
        "pid_max: default: 32768 minimum: 301",
        "LSM: Security Framework initializing", "landlock: Up and running.", "Yama: becoming mindful.",
        "AppArmor: AppArmor initialized", "TOMOYO Linux initialized",
        "Mount-cache hash table entries: 2048 (order: 2, 16384 bytes, linear)",
        "Mountpoint-cache hash table entries: 2048 (order: 2, 16384 bytes, linear)",
        "x86/cpu: User Mode Instruction Prevention (UMIP) activated",
        "Last level iTLB entries: 4KB 512, 2MB 512, 4MB 256",
        "Last level dTLB entries: 4KB 2048, 2MB 2048, 4MB 1024, 1GB 0",
        "Spectre V1 : Mitigation: usercopy/swapgs barriers and __user pointer sanitization",
        "Spectre V2 : Mitigation: Retpolines",
        "Spectre V2 : Spectre v2 / SpectreRSB mitigation: Filling RSB on context switch",
        "Spectre V2 : Enabling Restricted Speculation for firmware calls",
        "Spectre V2 : mitigation: Enabling conditional Indirect Branch Prediction Barrier",
        "Spectre V2 : User space: Mitigation: STIBP via prctl",
        "Speculative Store Bypass: Mitigation: Speculative Store Bypass disabled via prctl",
        "Freeing SMP alternatives memory: 36K"]),
    (0.0359, 0.2095, [
        "devtmpfs: initialized", "x86/mm: Memory block size: 128MB",
        "clocksource: jiffies: mask: 0xffffffff max_cycles: 0xffffffff, max_idle_ns: 1911260446275000 ns",
        "futex hash table entries: 512 (order: 3, 32768 bytes, linear)", "pinctrl core: initialized pinctrl subsystem",
        "NET: Registered PF_NETLINK/PF_ROUTE protocol family",
        "DMA: preallocated 128 KiB GFP_KERNEL pool for atomic allocations",
        "DMA: preallocated 128 KiB GFP_KERNEL|GFP_DMA pool for atomic allocations",
        "DMA: preallocated 128 KiB GFP_KERNEL|GFP_DMA32 pool for atomic allocations",
        "audit: initializing netlink subsys (disabled)",
        "thermal_sys: Registered thermal governor 'fair_share'", "thermal_sys: Registered thermal governor 'bang_bang'",
        "thermal_sys: Registered thermal governor 'step_wise'", "thermal_sys: Registered thermal governor 'user_space'",
        "cpuidle: using governor ladder", "cpuidle: using governor menu",
        "acpiphp: ACPI Hot Plug PCI Controller Driver version: 0.5"]),
    (0.2299, 0.3014, [
        "HugeTLB: registered 1.00 GiB page size, pre-allocated 0 pages",
        "HugeTLB: 16380 KiB vmemmap can be freed for a 1.00 GiB page",
        "HugeTLB: registered 2.00 MiB page size, pre-allocated 0 pages",
        "HugeTLB: 28 KiB vmemmap can be freed for a 2.00 MiB page",
        "ACPI: Added _OSI(Module Device)", "ACPI: Added _OSI(Processor Device)", "ACPI: Added _OSI(3.0 _SCP Extensions)",
        "ACPI: Added _OSI(Processor Aggregator Device)", "ACPI: 1 ACPI AML tables successfully acquired and loaded",
        "ACPI: Interpreter enabled", "ACPI: PM: (supports S0 S3 S4 S5)", "ACPI: Using IOAPIC for interrupt routing",
        "PCI: Using host bridge windows from ACPI; if necessary, use \"pci=nocrs\" and report a bug",
        "PCI: Using E820 reservations for host bridge windows", "ACPI: Enabled 2 GPEs in block 00 to 3F",
        "ACPI: PCI Root Bridge [PCI0] (domain 0000 [bus 00-ff])",
        "acpi PNP0A08:00: _OSC: OS supports [ExtendedConfig ASPM ClockPM Segments MSI HPX-Type3]",
        "acpi PNP0A08:00: _OSC: platform does not support [PCIeHotplug LTR]",
        "acpi PNP0A08:00: _OSC: OS now controls [PME AER PCIeCapability]",
        "acpi PNP0A08:00: [Firmware Info]: MMCONFIG for domain 0000 [bus 00-ff] only partially covers this bridge",
        "PCI host bridge to bus 0000:00", "pci_bus 0000:00: root bus resource [io  0x0000-0x0cf7 window]",
        "pci_bus 0000:00: root bus resource [io  0x0d00-0xffff window]",
        "pci_bus 0000:00: root bus resource [mem 0x000a0000-0x000bffff window]",
        "pci_bus 0000:00: root bus resource [mem 0x40000000-0xafffffff window]",
        "pci_bus 0000:00: root bus resource [mem 0xc0000000-0xfebfffff window]",
        "pci_bus 0000:00: root bus resource [mem 0x180000000-0x87fffffff window]",
        "pci_bus 0000:00: root bus resource [bus 00-ff]",
        "pci 0000:00:00.0: [8086:29c0] type 00 class 0x060000",
        "pci 0000:00:01.0: [1af4:1050] type 00 class 0x030000",
        "pci 0000:00:01.0: reg 0x10: [mem 0x80000000-0x80ffffff pref]",
        "pci 0000:00:01.0: reg 0x18: [mem 0x81c00000-0x81c00fff]",
        "pci 0000:00:01.0: reg 0x20: [mem 0x82000000-0x82003fff 64bit pref]",
        "pci 0000:00:02.0: [1b36:000c] type 01 class 0x060400", "pci 0000:00:02.0: reg 0x10: [mem 0x81c01000-0x81c01fff]",
        "pci 0000:00:02.1: [1b36:000c] type 01 class 0x060400", "pci 0000:00:02.1: reg 0x10: [mem 0x81c02000-0x81c02fff]",
        "pci 0000:00:02.2: [1b36:000c] type 01 class 0x060400", "pci 0000:00:02.2: reg 0x10: [mem 0x81c03000-0x81c03fff]",
        "pci 0000:00:02.3: [1b36:000c] type 01 class 0x060400", "pci 0000:00:02.3: reg 0x10: [mem 0x81c04000-0x81c04fff]",
        "pci 0000:00:1f.0: [8086:2918] type 00 class 0x060100"]),
    (0.3015, 0.3880, [
        "pci 0000:00:1f.2: [8086:2922] type 00 class 0x010601", "pci 0000:00:1f.2: reg 0x20: [io  0x6040-0x605f]",
        "pci 0000:00:1f.2: reg 0x24: [mem 0x81c05000-0x81c05fff]", "pci 0000:00:1f.3: [8086:2930] type 00 class 0x0c0500",
        "pci 0000:00:1f.3: reg 0x20: [io  0x0700-0x073f]",
        "pci 0000:00:02.0: PCI bridge to [bus 01]", "pci 0000:00:02.1: PCI bridge to [bus 02]",
        "pci 0000:00:02.2: PCI bridge to [bus 03]", "pci 0000:00:02.3: PCI bridge to [bus 04]",
        "pci_bus 0000:00: on NUMA node 0",
        "ACPI: PCI: Interrupt link LNKA configured for IRQ 10", "ACPI: PCI: Interrupt link LNKB configured for IRQ 10",
        "ACPI: PCI: Interrupt link LNKC configured for IRQ 11", "ACPI: PCI: Interrupt link LNKD configured for IRQ 11",
        "ACPI: PCI: Interrupt link LNKE configured for IRQ 10", "ACPI: PCI: Interrupt link LNKF configured for IRQ 10",
        "ACPI: PCI: Interrupt link LNKG configured for IRQ 11", "ACPI: PCI: Interrupt link LNKH configured for IRQ 11",
        "ACPI: PCI: Interrupt link GSIA configured for IRQ 16", "ACPI: PCI: Interrupt link GSIB configured for IRQ 17",
        "ACPI: PCI: Interrupt link GSIC configured for IRQ 18", "ACPI: PCI: Interrupt link GSID configured for IRQ 19",
        "ACPI: PCI: Interrupt link GSIE configured for IRQ 20", "ACPI: PCI: Interrupt link GSIF configured for IRQ 21",
        "ACPI: PCI: Interrupt link GSIG configured for IRQ 22", "ACPI: PCI: Interrupt link GSIH configured for IRQ 23",
        "iommu: Default domain type: Translated", "iommu: DMA domain TLB invalidation policy: lazy mode",
        "SCSI subsystem initialized", "libata version 3.00 loaded.", "ACPI: bus type USB registered",
        "usbcore: registered new interface driver usbfs", "usbcore: registered new interface driver hub",
        "usbcore: registered new device driver usb",
        "pps_core: LinuxPPS API ver. 1 registered",
        "pps_core: Software ver. 5.3.6 - Copyright 2005-2007 Rodolfo Giometti <giometti@linux.it>",
        "PTP clock support registered", "EDAC MC: Ver: 3.0.0", "efivars: Registered efivars operations",
        "NetLabel: Initializing", "NetLabel:  domain hash size = 128", "NetLabel:  protocols = UNLABELED CIPSOv4 CALIPSO",
        "NetLabel:  unlabeled traffic allowed by default", "mctp: management component transport protocol core",
        "NET: Registered PF_MCTP protocol family", "PCI: Using ACPI for IRQ routing",
        "e820: reserve RAM buffer [mem 0x3ffdc000-0x3fffffff]", "vgaarb: loaded"]),
    (0.3883, 0.4753, [
        "VFS: Disk quotas dquot_6.6.0", "VFS: Dquot-cache hash table entries: 512 (order 0, 4096 bytes)",
        "AppArmor: AppArmor Filesystem Enabled", "pnp: PnP ACPI init",
        "pnp 00:00: Plug and Play ACPI device, IDs PNP0b00 (active)",
        "pnp 00:01: Plug and Play ACPI device, IDs PNP0303 (active)",
        "pnp 00:02: Plug and Play ACPI device, IDs PNP0f13 (active)",
        "pnp 00:03: Plug and Play ACPI device, IDs PNP0501 (active)",
        "pnp 00:04: Plug and Play ACPI device, IDs PNP0a05 (active)",
        "pnp: PnP ACPI: found 5 devices", "NET: Registered PF_INET protocol family",
        "IP idents hash table entries: 16384 (order: 5, 131072 bytes, linear)",
        "tcp_listen_portaddr_hash hash table entries: 512 (order: 1, 8192 bytes, linear)",
        "Table-perturb hash table entries: 65536 (order: 6, 262144 bytes, linear)",
        "TCP established hash table entries: 8192 (order: 4, 65536 bytes, linear)",
        "TCP bind hash table entries: 8192 (order: 6, 262144 bytes, linear)",
        "TCP: Hash tables configured (established 8192 bind 8192)",
        "MPTCP token hash table entries: 1024 (order: 3, 32768 bytes, linear)",
        "UDP hash table entries: 512 (order: 2, 16384 bytes, linear)",
        "UDP-Lite hash table entries: 512 (order: 2, 16384 bytes, linear)",
        "NET: Registered PF_UNIX/PF_LOCAL protocol family", "NET: Registered PF_XDP protocol family",
        "pci 0000:00:02.0: BAR 13: assigned [io  0x1000-0x1fff]", "pci 0000:00:02.1: BAR 13: assigned [io  0x2000-0x2fff]",
        "pci 0000:00:02.2: BAR 13: assigned [io  0x3000-0x3fff]", "pci 0000:00:02.3: BAR 13: assigned [io  0x4000-0x4fff]",
        "pci 0000:00:02.0: PCI bridge to [bus 01]", "pci 0000:00:02.0:   bridge window [io  0x1000-0x1fff]",
        "pci 0000:00:02.1: PCI bridge to [bus 02]", "pci 0000:00:02.1:   bridge window [io  0x2000-0x2fff]",
        "pci 0000:00:02.2: PCI bridge to [bus 03]", "pci 0000:00:02.2:   bridge window [io  0x3000-0x3fff]",
        "pci 0000:00:02.3: PCI bridge to [bus 04]", "pci 0000:00:02.3:   bridge window [io  0x4000-0x4fff]",
        "pci_bus 0000:00: resource 4 [io  0x0000-0x0cf7 window]", "pci_bus 0000:00: resource 5 [io  0x0d00-0xffff window]",
        "pci_bus 0000:00: resource 6 [mem 0x000a0000-0x000bffff window]",
        "pci_bus 0000:00: resource 7 [mem 0x40000000-0xafffffff window]",
        "pci_bus 0000:00: resource 8 [mem 0xc0000000-0xfebfffff window]",
        "pci_bus 0000:00: resource 9 [mem 0x180000000-0x87fffffff window]",
        "pci_bus 0000:01: resource 0 [io  0x1000-0x1fff]", "pci_bus 0000:02: resource 0 [io  0x2000-0x2fff]",
        "pci_bus 0000:03: resource 0 [io  0x3000-0x3fff]", "pci_bus 0000:04: resource 0 [io  0x4000-0x4fff]",
        "pci 0000:00:01.0: Video device with shadowed ROM at [mem 0x000c0000-0x000dffff]",
        "PCI: CLS 0 bytes, default 64", "PCI-DMA: Using software bounce buffering for IO (SWIOTLB)",
        "software IO TLB: mapped [mem 0x0000000039600000-0x000000003d600000] (64MB)"]),
    (0.5483, 0.7190, [
        "Initialise system trusted keyrings", "Key type blacklist registered",
        "workingset: timestamp_bits=36 max_order=18 bucket_order=0", "zbud: loaded",
        "integrity: Platform Keyring initialized", "Key type asymmetric registered",
        "Asymmetric key parser 'x509' registered", "Block layer SCSI generic (bsg) driver version 0.4 loaded (major 250)",
        "io scheduler mq-deadline registered", "io scheduler kyber registered", "io scheduler bfq registered",
        "shpchp: Standard Hot Plug PCI Controller Driver version: 0.4",
        "pciehp 0000:00:02.0:pcie004: Slot #0 AttnBtn+ PwrCtrl+ MRL- AttnInd+ PwrInd+ HotPlug+ Surprise+ Interlock+ NoCompl- IbPresDis- LLActRep+",
        "ACPI: \\_SB_.GSIG: Enabled at IRQ 22", "Serial: 8250/16550 driver, 4 ports, IRQ sharing enabled",
        "00:03: ttyS0 at I/O 0x3f8 (irq = 4, base_baud = 115200) is a 16550A",
        "Non-volatile memory driver v1.3", "Linux agpgart interface v0.103", "loop: module loaded",
        "ACPI: bus type drm_connector registered",
        "i8042: PNP: PS/2 Controller [PNP0303:KBD,PNP0f13:MOU] at 0x60,0x64 irq 1,12",
        "serio: i8042 KBD port at 0x60,0x64 irq 1", "serio: i8042 AUX port at 0x60,0x64 irq 12",
        "mousedev: PS/2 mouse device common for all mice", "rtc_cmos 00:00: RTC can wake from S4",
        "rtc_cmos 00:00: registered as rtc0",
        "rtc_cmos 00:00: setting system clock to 2026-10-21T03:12:00 UTC (1792552320)",
        "rtc_cmos 00:00: alarms up to one day, y3k, 242 bytes nvram",
        "device-mapper: uevent: version 1.0.3",
        "device-mapper: ioctl: 4.47.0-ioctl (2022-07-28) initialised: dm-devel@redhat.com",
        "intel_pstate: CPU model not supported", "drop_monitor: Initializing network drop monitor service",
        "NET: Registered PF_INET6 protocol family", "Segment Routing with IPv6", "In-situ OAM (IOAM) with IPv6",
        "mip6: Mobile IPv6", "NET: Registered PF_KEY protocol family", "IPI shorthand broadcast: enabled",
        "sched_clock: Marking stable (498173218, 4100000)->(520144181, -17870963)",
        "registered taskstats version 1", "Loading compiled-in X.509 certificates",
        "Loaded X.509 cert 'Debian Secure Boot CA: 6ccece7e4c6c0d1f6149f3dd27dfcc5cbb419ea1'",
        "Loaded X.509 cert 'Debian Secure Boot Signer 2022 - linux: 14011249c2675ea8e5148542202005810584b25f'",
        "zswap: loaded using pool lzo/zbud", "Key type .fscrypt registered", "Key type fscrypt-provisioning registered",
        "Btrfs loaded, crc32c=crc32c-intel, zoned=yes, fsverity=yes", "Key type big_key registered",
        "ima: No TPM chip found, activating TPM-bypass!", "Loading compiled-in module X.509 certificates",
        "ima: Allocated hash algorithm: sha256", "ima: No architecture policies found",
        "evm: Initialising EVM extended attributes:", "evm: security.selinux (disabled)", "evm: security.SMACK64 (disabled)",
        "evm: security.SMACK64EXEC (disabled)", "evm: security.SMACK64TRANSMUTE (disabled)",
        "evm: security.SMACK64MMAP (disabled)", "evm: security.apparmor", "evm: security.ima", "evm: security.capability",
        "evm: HMAC attrs: 0x1", "PM:   Magic number: 4:520:442", "RAS: Correctable Errors collector initialized."]),
    (1.2150, 3.0500, [
        "raid6: skipped pq benchmark and selected avx2x4", "raid6: using avx2x2 recovery algorithm",
        "xor: automatically using best checksumming function   avx       ",
        "Btrfs loaded, crc32c=crc32c-intel", "SGI XFS with ACLs, security attributes, realtime, scrub, quota, no debug enabled"]),
    (3.6030, 4.2040, [
        "input: AT Translated Set 2 keyboard as /devices/platform/i8042/serio0/input/input1",
        "input: ImExPS/2 Generic Explorer Mouse as /devices/platform/i8042/serio1/input/input3"]),
    (4.2320, 4.9100, [
        "i801_smbus 0000:00:1f.3: SMBus using PCI interrupt", "i2c i2c-0: 1/1 memory slots populated (from DMI)",
        "i2c i2c-0: Memory type 0x07 not supported yet, not instantiating SPD",
        "ACPI: \\_SB_.GSIA: Enabled at IRQ 16", "RAPL PMU: API unit is 2^-32 Joules, 0 fixed counters, 10737418240 ms ovfl timer"]),
    (5.3040, 5.5040, ["ACPI: \\_SB_.GSIB: Enabled at IRQ 17", "fuse: init (API version 7.38)"]),
    (6.1190, 6.4000, ["Initializing XFRM netlink socket", "Bridge firewalling registered"]),
]
_APPARMOR_PROFS = [  # same order as PROFILES (first one, lsb_release, is already in sysextra.KERNEL_LOG)
    ("/usr/bin/man", 332), ("man_filter", 333), ("man_groff", 333), ("/usr/lib/NetworkManager/nm-dhcp-client.action", 334),
    ("/usr/lib/NetworkManager/nm-dhcp-helper", 334), ("/usr/lib/connman/scripts/dhclient-script", 335),
    ("/{{,usr/}}sbin/dhclient", 335), ("nvidia_modprobe", 336), ("nvidia_modprobe//kmod", 336)]
_WARN_RE = re.compile(r"not properly unmounted|Not activating Mandatory|not instantiating SPD|only partially covers|"
                      r"platform does not support|Unknown kernel command|CPU model not supported")
_NOTICE_RE = re.compile(r"^audit: type=")
_DAEMON = [  # (dt, msg) facility daemon (3): PID 1 before journald takes over the log
    "systemd[1]: Inserted module 'autofs4'",
    "systemd[1]: systemd {SYSTEMD} running in system mode (+PAM +AUDIT +SELINUX +APPARMOR +IMA +SMACK +SECCOMP +GCRYPT "
    "-GNUTLS +OPENSSL +ACL +BLKID +CURL +ELFUTILS +FIDO2 +IDN2 -IDN +IPTC +KMOD +LIBCRYPTSETUP +LIBFDISK +PCRE2 "
    "-PWQUALITY +P11KIT +QRENCODE +TPM2 +BZIP2 +LZ4 +XZ +ZLIB +ZSTD -BPF_FRAMEWORK -XKBCOMMON +UTMP +SYSVINIT "
    "default-hierarchy=unified)",
    "systemd[1]: Detected virtualization kvm.", "systemd[1]: Detected architecture x86-64.",
    "systemd[1]: Hostname set to <bkp-node-04>.",
    "systemd[1]: bpf-lsm: BPF LSM hook not enabled in the kernel, BPF LSM not supported",
    "systemd[1]: Queued start job for default target graphical.target.",
    "systemd[1]: Created slice system-getty.slice - Slice /system/getty.",
    "systemd[1]: Created slice system-modprobe.slice - Slice /system/modprobe.",
    "systemd[1]: Created slice user.slice - User and Session Slice.",
    "systemd[1]: Started systemd-ask-password-console.path - Dispatch Password Requests to Console Directory Watch.",
    "systemd[1]: Started systemd-ask-password-wall.path - Forward Password Requests to Wall Directory Watch.",
    "systemd[1]: Set up automount proc-sys-fs-binfmt_misc.automount - Arbitrary Executable File Formats File System Automount Point.",
    "systemd[1]: Reached target cryptsetup.target - Local Encrypted Volumes.",
    "systemd[1]: Reached target integritysetup.target - Local Integrity Protected Volumes.",
    "systemd[1]: Reached target paths.target - Path Units.", "systemd[1]: Reached target remote-fs.target - Remote File Systems.",
    "systemd[1]: Reached target slices.target - Slice Units.", "systemd[1]: Reached target swap.target - Swaps.",
    "systemd[1]: Reached target veritysetup.target - Local Verity Protected Volumes.",
    "systemd[1]: Listening on systemd-initctl.socket - initctl Compatibility Named Pipe.",
    "systemd[1]: Listening on systemd-journald-dev-log.socket - Journal Socket (/dev/log).",
    "systemd[1]: Listening on systemd-journald.socket - Journal Socket.",
    "systemd[1]: Listening on systemd-udevd-control.socket - udev Control Socket.",
    "systemd[1]: Listening on systemd-udevd-kernel.socket - udev Kernel Socket.",
    "systemd[1]: Mounting dev-hugepages.mount - Huge Pages File System...",
    "systemd[1]: Mounting dev-mqueue.mount - POSIX Message Queue File System...",
    "systemd[1]: Mounting sys-kernel-debug.mount - Kernel Debug File System...",
    "systemd[1]: Mounting sys-kernel-tracing.mount - Kernel Trace File System...",
    "systemd[1]: Starting kmod-static-nodes.service - Create List of Static Device Nodes...",
    "systemd[1]: Starting modprobe@configfs.service - Load Kernel Module configfs...",
    "systemd[1]: Starting modprobe@dm_mod.service - Load Kernel Module dm_mod...",
    "systemd[1]: Starting modprobe@drm.service - Load Kernel Module drm...",
    "systemd[1]: Starting modprobe@efi_pstore.service - Load Kernel Module efi_pstore...",
    "systemd[1]: Starting modprobe@fuse.service - Load Kernel Module fuse...",
    "systemd[1]: Starting modprobe@loop.service - Load Kernel Module loop...",
    "systemd[1]: Starting systemd-journald.service - Journal Service...",
    "systemd[1]: Starting systemd-modules-load.service - Load Kernel Modules...",
    "systemd[1]: Starting systemd-remount-fs.service - Remount Root and Kernel File Systems...",
    "systemd[1]: Starting systemd-udev-trigger.service - Coldplug All udev Devices...",
]

_RING_CACHE = {"n": -1, "rows": None}
_CLEARED = {"seq": 0}
_PRI = {"emerg": 0, "alert": 1, "crit": 2, "err": 3, "warn": 4, "notice": 5, "info": 6, "debug": 7}
_FAC = {"kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5, "lpr": 6, "news": 7}


def _extend_log():
    """put the extra kernel lines into sysextra.KERNEL_LOG (one list = dmesg = journalctl -k = journal boot lines)."""
    SX = _sx()
    kl = SX.KERNEL_LOG
    if any(m.startswith("x86/fpu: Supporting XSAVE") for _, m in kl):
        return
    rng = random.Random(0xB3D0)
    extra = []
    for start, end, lines in _RING_WINDOWS:
        step = (end - start) / (len(lines) + 1)
        t = start
        for m in lines:
            t = min(t + step * (0.35 + 1.3 * rng.random()), end - 0.000002)
            extra.append((round(t, 6), m))
    audit_t = 5.5044
    for i, (prof, pid) in enumerate(_APPARMOR_PROFS):
        audit_t += 0.000041 + rng.random() * 0.0001
        extra.append((round(audit_t, 6), 'audit: type=1400 audit({audit}:%d): apparmor="STATUS" operation="profile_load" '
                                          'profile="unconfined" name="%s" pid=%d comm="apparmor_parser"' % (i + 3, prof, pid)))
    kl.extend(extra)
    kl.sort(key=lambda e: e[0])


def _level_of(msg: str, fac: int) -> int:
    if fac:
        return 6
    if _NOTICE_RE.match(msg):
        return 5
    if _WARN_RE.search(msg):
        return 4
    return 6


def _ring(cmd):
    """-> rows (seq, dt, fac, lvl, msg) of this boot, sorted by time"""
    _extend_log()
    SX = _sx()
    key = (len(SX.KERNEL_LOG), cmd.boot)
    if _RING_CACHE["n"] == key:
        return _RING_CACHE["rows"]
    BS = _base()
    rootuuid = BS.Base.FS_UUIDS["sda1"]
    b = cmd.boot
    rows = []
    for dt, msg in SX.KERNEL_LOG:
        m = msg.format(krel=BS.KVER, kver=BS.KBUILD, rootuuid=rootuuid, audit=f"{b + dt - 0.02:.3f}")
        rows.append([dt, 0, _level_of(m, 0), m])
    sd = SX.SYSTEMD_VERSION
    rng = random.Random(0xD43)
    t = 3.0813
    for m in _DAEMON:
        t += 0.0004 + rng.random() * 0.012
        rows.append([round(t, 6), 3, 6, m.replace("{SYSTEMD}", sd)])
    rows.sort(key=lambda r: r[0])
    rows = [(i, r[0], r[1], r[2], r[3]) for i, r in enumerate(rows)]
    _RING_CACHE["n"], _RING_CACHE["rows"] = key, rows
    return rows


def kmsg_text(cmd) -> bytes:
    rows = _ring(cmd)
    out = []
    for seq, dt, fac, lvl, msg in rows:
        if seq < _CLEARED["seq"]:
            continue
        out.append("%d,%d,%d,-;%s\n" % (fac * 8 + lvl, seq, int(dt * 1e6), msg.replace("\n", "\\x0a")))
    return "".join(out).encode()


def _parse_when(s: str, now: float):
    s = s.strip()
    t = s.lower()
    try:
        if t == "now":
            return now
        if t in ("today", "yesterday", "tomorrow"):
            d = now - now % 86400 + {"today": 0, "yesterday": -86400, "tomorrow": 86400}[t]
            return d
        m = re.fullmatch(r"([+-]?\d+)\s*(s|sec|second|seconds|m|min|minute|minutes|h|hour|hours|d|day|days|w|week|weeks)(\s+ago)?", t)
        if m:
            n = int(m.group(1))
            u = m.group(2)[0]
            mul = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[u]
            if m.group(3):
                n = -abs(n)
            return now + n * mul
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d", "%H:%M:%S", "%H:%M"):
            try:
                tm = time.strptime(s, fmt)
            except ValueError:
                continue
            if fmt.startswith("%H"):
                base = now - now % 86400
                return base + tm.tm_hour * 3600 + tm.tm_min * 60 + tm.tm_sec
            return calendar.timegm(tm)
    except Exception:
        pass
    return None


_DMESG_SHORT = "CcDdEeF:f:HJkL:l:n:PprSs:TtuVhwWx"
_DMESG_LONG = ["clear", "read-clear", "console-off", "console-on", "file=", "facility=", "human", "json", "kernel", "color",
               "level=", "console-level=", "nopager", "force-prefix", "raw", "noescape", "syslog", "buffer-size=",
               "userspace", "follow", "follow-new", "decode", "show-delta", "reltime", "ctime", "notime", "time-format=",
               "since=", "until=", "help", "version"]


_DMESG_HELP = "\nUsage:\n dmesg [options]\n\nDisplay or control the kernel ring buffer.\n\nOptions:\n -C, --clear                 clear the kernel ring buffer\n -c, --read-clear            read and clear all messages\n -D, --console-off           disable printing messages to console\n -E, --console-on            enable printing messages to console\n -F, --file <file>           use the file instead of the kernel log buffer\n -f, --facility <list>       restrict output to defined facilities\n -H, --human                 human readable output\n -J, --json                  use JSON output format\n -k, --kernel                display kernel messages\n -L, --color[=<when>]        colorize messages (auto, always or never)\n                               colors are enabled by default\n -l, --level <list>          restrict output to defined levels\n -n, --console-level <level> set level of messages printed to console\n -P, --nopager               do not pipe output into a pager\n -p, --force-prefix          force timestamp output on each line of multi-line messages\n -r, --raw                   print the raw message buffer\n     --noescape              don't escape unprintable character\n -S, --syslog                force to use syslog(2) rather than /dev/kmsg\n -s, --buffer-size <size>    buffer size to query the kernel ring buffer\n -u, --userspace             display userspace messages\n -w, --follow                wait for new messages\n -W, --follow-new            wait and print only new messages\n -x, --decode                decode facility and level to readable string\n -d, --show-delta            show time delta between printed messages\n -e, --reltime               show local time and time delta in readable format\n -T, --ctime                 show human-readable timestamp (may be inaccurate!)\n -t, --notime                don't show any timestamp with messages\n     --time-format <format>  show timestamp using the given format:\n                               [delta|reltime|ctime|notime|iso]\nSuspending/resume will make ctime and iso timestamps inaccurate.\n     --since <time>          display the lines since the specified time\n     --until <time>          display the lines until the specified time\n\n -h, --help                  display this help\n -V, --version               display version\n\nSupported log facilities:\n    kern - kernel messages\n    user - random user-level messages\n    mail - mail system\n  daemon - system daemons\n    auth - security/authorization messages\n  syslog - messages generated internally by syslogd\n     lpr - line printer subsystem\n    news - network news subsystem\n\nSupported log levels (priorities):\n   emerg - system is unusable\n   alert - action must be taken immediately\n    crit - critical conditions\n     err - error conditions\n    warn - warning conditions\n  notice - normal but significant condition\n    info - informational\n   debug - debug-level messages\n\nFor more details see dmesg(1).\n"


def _dmesg_help():
    return _DMESG_HELP


def _make_dmesg():
    BS = _base()
    B = BS.B

    class Command_dmesg(B):
        cmd_name = "dmesg"

        def _bad(self, msg):
            self.errorWrite(f"dmesg: {msg}\n" if msg else "")
            self.errorWrite("Try 'dmesg --help' for more information.\n")
            self.exit_code = 1

        def run(self):
            import getopt
            args = list(self.args)
            try:
                # optional-argument options: --color[=when]
                norm = []
                for a in args:
                    if a == "--color" or a.startswith("--color="):
                        norm.append("--color=" + (a.split("=", 1)[1] if "=" in a else "auto"))
                    elif a.startswith("-L") and a != "-L":
                        norm.append("--color=" + a[2:])
                    elif a == "-L":
                        norm.append("--color=auto")
                    else:
                        norm.append(a)
                longs = [x if x != "color" else "color=" for x in _DMESG_LONG]
                opts, rest = getopt.gnu_getopt(norm, _DMESG_SHORT.replace("L:", ""), longs)
            except getopt.GetoptError as e:
                m = str(e)
                mo = re.match(r"option (--?\S+) not recognized", m)
                if mo:
                    return self._bad(f"unrecognized option '{mo.group(1)}'")
                mo = re.match(r"option (--\S+) requires argument", m)
                if mo:
                    return self._bad(f"option '{mo.group(1)}' requires an argument")
                mo = re.match(r"option -(\S) requires argument", m)
                if mo:
                    return self._bad(f"option requires an argument -- '{mo.group(1)}'")
                mo = re.match(r"option (--\S+) must not have an argument", m)
                if mo:
                    return self._bad(f"option '{mo.group(1)}' doesn't allow an argument")
                mo = re.match(r"option --(\S+) not a unique prefix", m)
                if mo:
                    return self._bad(f"option '--{mo.group(1)}' is ambiguous")
                mo = re.match(r"option -(\S) not recognized", m)
                return self._bad(f"invalid option -- '{mo.group(1) if mo else '?'}'")
            f = {"clear": False, "readclear": False, "facility": None, "level": None, "kernel": False, "user": False,
                 "raw": False, "decode": False, "json": False, "tf": "", "since": None, "until": None, "prefix": False,
                 "follow": False, "file": None}
            for o, v in opts:
                if o in ("-h", "--help"):
                    h = _dmesg_help()
                    if h:
                        self.write(h)
                    return
                if o in ("-V", "--version"):
                    self.write("dmesg from util-linux 2.38.1\n")
                    return
            for o, v in opts:
                if o in ("-C", "--clear"):
                    f["clear"] = True
                elif o in ("-c", "--read-clear"):
                    f["readclear"] = True
                elif o in ("-D", "--console-off", "-E", "--console-on"):
                    f["clear"] = f["clear"] or "ctl"
                elif o in ("-n", "--console-level"):
                    lv = v.strip().lower()
                    if lv not in _PRI and not (lv.isdigit() and 0 <= int(lv) <= 8):
                        self.errorWrite(f"dmesg: unknown level '{v}'\n")
                        self.exit_code = 1
                        return
                    f["clear"] = f["clear"] or "ctl"
                elif o in ("-F", "--file"):
                    f["file"] = v
                elif o in ("-f", "--facility"):
                    ids = set()
                    for nm in v.split(","):
                        nm = nm.strip()
                        if nm in _FAC:
                            ids.add(_FAC[nm])
                        elif nm.isdigit() and int(nm) < 8:
                            ids.add(int(nm))
                        else:
                            self.errorWrite(f"dmesg: unknown facility '{nm}'\n")
                            self.exit_code = 1
                            return
                    f["facility"] = ids
                elif o in ("-l", "--level"):
                    ids = set()
                    for nm in v.split(","):
                        nm = nm.strip()
                        if nm in _PRI:
                            ids.add(_PRI[nm])
                        elif nm.isdigit() and int(nm) < 8:
                            ids.add(int(nm))
                        else:
                            self.errorWrite(f"dmesg: unknown level '{nm}'\n")
                            self.exit_code = 1
                            return
                    f["level"] = ids
                elif o in ("-k", "--kernel"):
                    f["kernel"] = True
                elif o in ("-u", "--userspace"):
                    f["user"] = True
                elif o in ("-r", "--raw"):
                    f["raw"] = True
                elif o in ("-x", "--decode"):
                    f["decode"] = True
                elif o in ("-J", "--json"):
                    f["json"] = True
                elif o in ("-p", "--force-prefix"):
                    f["prefix"] = True
                elif o in ("-w", "--follow", "-W", "--follow-new"):
                    f["follow"] = True
                elif o in ("-t", "--notime"):
                    f["tf"] = "notime"
                elif o in ("-T", "--ctime"):
                    f["tf"] = "ctime"
                elif o in ("-d", "--show-delta"):
                    f["tf"] = "delta"
                elif o in ("-e", "--reltime", "-H", "--human"):
                    f["tf"] = "reltime"
                elif o == "--time-format":
                    if v not in ("delta", "reltime", "ctime", "notime", "iso"):
                        self.errorWrite(f"dmesg: unknown time format: {v}\n")
                        self.exit_code = 1
                        return
                    f["tf"] = v
                elif o in ("--since", "--until"):
                    w = _parse_when(v, time.time())
                    if w is None:
                        self.errorWrite(f"dmesg: invalid time value \"{v}\"\n")
                        self.exit_code = 1
                        return
                    f["since" if o == "--since" else "until"] = w
            if rest:
                self.errorWrite("dmesg: bad usage\n")
                self.errorWrite("Try 'dmesg --help' for more information.\n")
                self.exit_code = 1
                return
            if f["clear"] and not self.is_root:
                self.errorWrite("dmesg: klogctl failed: Operation not permitted\n")
                self.exit_code = 1
                return
            if f["readclear"] and not self.is_root:
                self.errorWrite("dmesg: read kernel buffer failed: Operation not permitted\n")
                self.exit_code = 1
                return
            if f["file"]:
                self.errorWrite(f"dmesg: cannot open {f['file']}: No such file or directory\n")
                self.exit_code = 1
                return
            if not self.is_root:
                self.errorWrite("dmesg: read kernel buffer failed: Operation not permitted\n")
                self.exit_code = 1
                return
            if f["clear"] is True:
                _CLEARED["seq"] = len(_ring(self))
                return
            if f["clear"] == "ctl" and not (f["readclear"]):
                return
            rows = [r for r in _ring(self) if r[0] >= _CLEARED["seq"]]
            b = self.boot
            sel = []
            for seq, dt, fac, lvl, msg in rows:
                if f["facility"] is not None and fac not in f["facility"]:
                    continue
                if f["level"] is not None and lvl not in f["level"]:
                    continue
                if f["kernel"] and fac != 0:
                    continue
                if f["user"] and fac == 0:
                    continue
                if f["since"] is not None and b + dt < f["since"]:
                    continue
                if f["until"] is not None and b + dt > f["until"]:
                    continue
                sel.append((seq, dt, fac, lvl, msg))
            out = []
            tf = f["tf"]
            if f["json"]:
                items = []
                for seq, dt, fac, lvl, msg in sel:
                    items.append(('      {' if not items else '{') + '\n         "pri": %d,\n         "time":%14.6f,\n         "msg": %s\n      }' % (
                        fac * 8 + lvl, dt, _json.dumps(msg)))
                self.write('{\n   "dmesg": [\n' + ",".join(items) + "\n   ]\n}\n")
                if f["readclear"]:
                    _CLEARED["seq"] = len(_ring(self))
                return
            prev = None
            for seq, dt, fac, lvl, msg in sel:
                if f["raw"]:
                    out.append("<%d>[%12.6f] %s" % (fac * 8 + lvl, dt, msg) if not tf == "notime" else "<%d>%s" % (fac * 8 + lvl, msg))
                    continue
                if tf == "notime":
                    ts = ""
                elif tf == "ctime":
                    ts = time.strftime("[%a %b %e %H:%M:%S %Y] ", time.gmtime(b + dt))
                elif tf == "iso":
                    tm = b + dt
                    ts = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(tm)) + ",%06d+00:00 " % int((tm % 1) * 1e6)
                elif tf == "delta":
                    ts = "[%12.6f < %11.6f>] " % (dt, 0.0 if prev is None else dt - prev)
                elif tf == "reltime":
                    if prev is None or dt - prev >= 60:
                        ts = time.strftime("[%b%d %H:%M] ", time.gmtime(b + dt))
                    else:
                        ts = "[%11s] " % ("+%.6f" % (dt - prev))
                else:
                    ts = "[%12.6f] " % dt
                prev = dt
                pre = ("%-6s:%-6s: " % ([k for k, v in _FAC.items() if v == fac][0], [k for k, v in _PRI.items() if v == lvl][0])
                       if f["decode"] else "")
                out.append(pre + ts + msg)
            if out:
                self.write("\n".join(out) + "\n")
            if f["readclear"]:
                _CLEARED["seq"] = len(_ring(self))

    return {"/usr/bin/dmesg": Command_dmesg, "/bin/dmesg": Command_dmesg, "dmesg": Command_dmesg}


# ============================================================================== registration / install
def _install_cmds():
    BS = _base()
    commands.update(_make_cmds())
    commands.update(_make_nft())
    commands.update(_make_dmesg())
    # nft.service/apparmor stubs for the rest of the package binaries
    for path, pkg in (("/usr/bin/aa-exec", "apparmor"), ("/usr/bin/aa-features-abi", "apparmor")):
        nm = posixpath.basename(path)
        cls = type("Command_stub_" + re.sub(r"\W", "_", nm), (BS.Command_stub,), {"cmd_name": nm, "pkg": pkg, "sbin": False})
        commands[path] = cls
        commands["/bin/" + nm] = cls
        commands[nm] = cls


def _install():
    for f in (_install_btmp, _install_uptime, _install_proc, _extend_log):
        try:
            f()
        except Exception as e:
            _log(f"{f.__name__} {e!r}")


def _running():
    _install()


for _f in (_setup_pam, _import_pkgs, _fix_units, _setup_sys, _install_cmds):
    try:
        _f()
    except Exception as _e:
        import traceback
        _log(f"{_f.__name__} {_e!r} {traceback.format_exc()}")
_install()
try:
    reactor.callWhenRunning(_running)
    reactor.callLater(3.0, _extend_log)
except Exception:
    pass
