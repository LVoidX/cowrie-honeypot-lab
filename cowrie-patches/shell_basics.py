"""Cowrie realism patch (2026-12-10): shell basics a blind audit (an AI agent with SSH) used to spot the honeypot.
- login environment like a Debian 12 sshd login: no TMOUT/UID exported; PWD, LANG, MAIL, SSH_CLIENT/CONNECTION/TTY,
  XDG_* and MOTD_SHOWN set (stock Cowrie env showed TMOUT=1800 and UID=1000, and $PWD was empty)
- bash's dynamic variables: BASH_VERSION, PPID, BASHPID, UID, EUID, HOSTNAME, RANDOM, SECONDS, ... (were all empty)
- tilde expansion of the first word part: ~ ~/x ~user (was passed through literally)
- cd keeps $PWD / $OLDPWD and `cd -` works
- every external command run by name is remembered for `hash` / `type` ("ls is hashed (/usr/bin/ls)")
- `help` says bash 5.2.15 like Debian 12 (was 4.2.37)
Run on the honeypot as user cowrie, from /home/cowrie/cowrie:  cowrie-env/bin/python patches/shell_basics.py
Idempotent (marker per file). Re-apply after every Cowrie update, then restart cowrie."""
import pathlib
import sys

MARK = "# lab realism patch: shell basics"
failed = False


def patch(path, edits):
    global failed
    p = pathlib.Path(path)
    s = p.read_text()
    if MARK in s:
        print(f"{path}: already patched")
        return
    for old, new in edits:
        if s.count(old) != 1:
            print(f"{path}: anchor not found once: {old[:60]!r}")
            failed = True
            return
        s = s.replace(old, new)
    p.write_text(s)
    print(f"{path}: patched")


# 1) login environment
patch("src/cowrie/shell/session.py", [(
    '''            "SHLVL": "1",
            "TMOUT": "1800",
            "UID": str(self.uid),
            "USER": self.username,
        }''',
    f'''            "SHLVL": "1",
            "USER": self.username,
            {MARK}: Debian 12 sshd login env (no TMOUT, UID is a shell variable not an env one)
            "PWD": self.avatar.home,
            "LANG": "C.UTF-8",
            "MAIL": f"/var/mail/{{self.username}}",
            "MOTD_SHOWN": "pam",
            "XDG_SESSION_TYPE": "tty",
            "XDG_SESSION_CLASS": "user",
            "XDG_SESSION_ID": str(__import__("random").randint(3, 40)),
            "XDG_RUNTIME_DIR": f"/run/user/{{self.uid}}",
            "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/user/{{self.uid}}/bus",
        }}'''),
])

# SSH_* need the transport: set them once the connection is up (before the login shell copies the env)
patch("src/cowrie/shell/protocol.py", [(
    '''            except Exception:
                self.kippoIP = "192.168.0.1"
''',
    f'''            except Exception:
                self.kippoIP = "192.168.0.1"
        {MARK}: SSH_CLIENT / SSH_CONNECTION / SSH_TTY as sshd sets them
        try:
            _host = pt.transport.getHost()
            self.environ["SSH_CLIENT"] = f"{{self.realClientIP}} {{self.realClientPort}} 22"
            self.environ["SSH_CONNECTION"] = (
                f"{{self.realClientIP}} {{self.realClientPort}} {{self.kippoIP}} 22")
            if type(self).__name__ == "HoneyPotInteractiveProtocol":
                self.environ["SSH_TTY"] = __import__("cowrie.shell.procdyn", fromlist=["tty_path"]).tty_path(self) or "/dev/pts/0"
        except Exception:
            pass
'''),
])

# 2) dynamic variables
patch("src/cowrie/shell/honeypot.py", [(
    '''        value = self.environ.get(name)
        if value is None and name == "0":
            return self.name
        return value
''',
    f'''        value = self.environ.get(name)
        if value is None and name == "0":
            return self.name
        if value is None:
            value = _hh_dynamic_var(self, name)  {MARK}
        return value
'''), (
    '''def _strip_bang(command):''',
    f'''{MARK}
_HH_BASHOPTS = ("checkwinsize:cmdhist:complete_fullquote:expand_aliases:extglob:extquote:force_fignore:"
                "globasciiranges:globskipdots:histappend:interactive_comments:login_shell:patsub_replacement:"
                "progcomp:promptvars:sourcepath")


def _hh_dynamic_var(shell, name):
    """bash's own variables, which are not part of the login environment."""
    import random as _r
    import time as _t
    user = getattr(shell, "user", None) or {{}}
    uid = str(user.get("uid", 0))
    if name == "BASH_VERSION":
        return "5.2.15(1)-release"
    if name == "BASH":
        return "/bin/bash"
    if name == "PPID":
        return str(shell.ppid)
    if name == "BASHPID":
        return str(shell.pid)
    if name in ("UID", "EUID"):
        return uid
    if name == "GROUPS":
        return str(user.get("gid", 0))
    if name == "HOSTNAME":
        return str(shell.protocol.hostname)
    if name == "RANDOM":
        return str(_r.randint(0, 32767))
    if name == "SRANDOM":
        return str(_r.getrandbits(32))
    if name == "SECONDS":
        return str(int(_t.time() - shell.start_time))
    if name == "EPOCHSECONDS":
        return str(int(_t.time()))
    if name == "EPOCHREALTIME":
        return f"{{_t.time():.6f}}"
    if name == "HOSTTYPE":
        return "x86_64"
    if name == "MACHTYPE":
        return "x86_64-pc-linux-gnu"
    if name == "OSTYPE":
        return "linux-gnu"
    if name == "BASHOPTS":
        return _HH_BASHOPTS
    if name == "SHELLOPTS":
        return "braceexpand:emacs:hashall:histexpand:history:interactive-comments:monitor"
    if name == "IFS":
        return " \\t\\n"
    if name == "OPTIND":
        return "1"
    if name == "PS2":
        return "> "
    if name == "PS4":
        return "+ "
    if name == "HISTFILE":
        return f"{{user.get('home', '/root')}}/.bash_history"
    if name == "HISTSIZE":
        return "1000"
    if name == "HISTFILESIZE":
        return "2000"
    if name == "HISTCONTROL":
        return "ignoreboth"
    return None


def _strip_bang(command):'''),
])

# 3) tilde expansion (bashparse)
patch("src/cowrie/shell/bashparse.py", [(
    '''            _text = await self._eval_atom(line, atom)
            pieces.append((_text, unquoted))''',
    f'''            _text = await self._eval_atom(line, atom)
            if (atom is word.children[0] and isinstance(atom, Token) and atom.type == "LITERAL"
                    and _text.startswith("~")):
                _text = self._hh_tilde(_text)  {MARK}
            pieces.append((_text, unquoted))'''), (
    '''    # lab realism patch: globbing
    def _glob_expand(''',
    f'''    {MARK}: tilde expansion
    def _hh_tilde(self, text: str) -> str:
        head, sep, rest = text[1:].partition("/")
        if head == "":
            home = self.context.get_variable("HOME")
        elif head == "+":
            home = self.context.get_variable("PWD")
        elif head == "-":
            home = self.context.get_variable("OLDPWD")
        else:
            try:
                from cowrie.shell.pwd import Passwd
                home = Passwd().getpwnam(head)["pw_dir"]
            except Exception:
                home = None
        if not home:
            return text
        return home + sep + rest

    # lab realism patch: globbing
    def _glob_expand('''),
])

# 4) cd: $PWD / $OLDPWD, cd -
patch("src/cowrie/commands/fs.py", [(
    '''        if not self.args or self.args[0] == "~":
            pname = self.user["home"]
        else:
            pname = self.args[0]''',
    f'''        args = [a for a in self.args if a not in ("-L", "-P", "--")]  {MARK}
        show = False
        if not args or args[0] == "~":
            pname = self.environ.get("HOME") or self.user["home"]
        elif args[0] == "-" and self.environ.get("OLDPWD"):
            pname, show = self.environ["OLDPWD"], True
        else:
            pname = args[0]
        if len(args) > 1:
            self.errorWrite(f"{{self.shell.error_prefix()}}cd: too many arguments\\n")
            self.exit_code = 1
            return'''), (
    '''        self.shell.cwd = newpath
''',
    '''        self.environ["OLDPWD"] = self.shell.cwd
        self.shell.cwd = newpath
        self.environ["PWD"] = newpath
        if show:
            self.write(newpath + "\\n")
'''),
])

# 5) remember external commands for hash/type
patch("src/cowrie/shell/command.py", [(
    '''        else:
            self.pid = self.protocol.next_pid()
            self.ppid = self.shell.pid''',
    f'''        else:
            if argv0 and "/" not in argv0:  {MARK}: bash's hash table
                _h = self.shell.__dict__.setdefault("hh_hash", {{}})
                _h[argv0] = _h.get(argv0, 0) + 1
            self.pid = self.protocol.next_pid()
            self.ppid = self.shell.pid'''),
])

# 6) help banner version
patch("src/cowrie/commands/base.py", [(
    '''            """GNU bash, version 4.2.37(1)-release (x86_64-pc-linux-gnu)''',
    f'''            """GNU bash, version 5.2.15(1)-release (x86_64-pc-linux-gnu)'''),
    ('''class Command_help(HoneyPotCommand):''', f'''{MARK}: help version
class Command_help(HoneyPotCommand):'''),
])

sys.exit(1 if failed else 0)
