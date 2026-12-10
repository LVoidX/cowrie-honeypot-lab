"""One SSH login, shared by you and Claude.

Run it in a terminal tab:   python -u ssh-relay.py <host> <user> [port]
- You type the password once (it is never stored or shown).
- Everything the server prints appears live in this tab and is also written to session.log.
- Claude sends commands by appending lines to cmd.txt; you can also type commands in this tab yourself.
- A line "!ctrl-c" in cmd.txt sends Ctrl-C. "exit" (or the server closing) ends the relay.
- sudo: the login password is kept in memory only (never written anywhere) and typed automatically when the
  server shows "[sudo] password for <user>:". If sudo then says "Sorry, try again", the relay stops answering for
  that attempt and you type it yourself. Add --no-sudo to turn this off.
"""
import getpass
import os
import re
import sys
import threading
import time

import paramiko

HERE = os.path.dirname(os.path.abspath(__file__))
CMD = os.path.join(HERE, "cmd.txt")
LOG = os.path.join(HERE, "session.log")
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][AB012]|\r")


def main():
    args = [a for a in sys.argv[1:] if a != "--no-sudo"]
    auto_sudo = "--no-sudo" not in sys.argv
    if len(args) < 2:
        sys.exit(__doc__)
    host, user = args[0], args[1]
    port = int(args[2]) if len(args) > 2 else 22

    client = paramiko.SSHClient()
    client.load_system_host_keys()
    known = os.path.expanduser("~/.ssh/known_hosts")

    class Ask(paramiko.MissingHostKeyPolicy):
        def missing_host_key(self, cl, hostname, key):
            fp = key.fingerprint if hasattr(key, "fingerprint") else key.get_base64()[:40]
            print(f"The authenticity of host '{hostname}' can't be established.\n"
                  f"{key.get_name()} key fingerprint is {fp}.")
            if input("Are you sure you want to continue connecting (yes/no)? ").strip().lower() != "yes":
                raise SystemExit("Host key not accepted.")
            cl.get_host_keys().add(hostname, key.get_name(), key)
            # APPEND one line (paramiko's save_host_keys rewrites the whole file and drops every other host)
            entry = hostname if port == 22 else f"[{hostname.strip('[]').split(']:')[0]}]:{port}"
            try:
                with open(known, "a") as f:
                    f.write(f"{entry} {key.get_name()} {key.get_base64()}\n")
            except OSError:
                pass

    client.set_missing_host_key_policy(Ask())
    pw = getpass.getpass(f"{user}@{host}'s password: ")
    client.connect(host, port, user, pw, look_for_keys=False, allow_agent=False, timeout=20)
    if not auto_sudo:
        del pw
    prompt_re = re.compile(r"\[sudo\] password for " + re.escape(user) + r": ?$")
    state = {"tail": "", "refused": False, "hold_until": 0.0}
    chan = client.invoke_shell(term="xterm", width=200, height=50)

    open(CMD, "a").close()
    pos = os.path.getsize(CMD)  # only commands added from now on
    log = open(LOG, "a", encoding="utf-8")
    log.write(f"\n===== connected to {user}@{host}:{port} at {time.strftime('%Y-%m-%d %H:%M:%S')} =====\n")
    log.flush()

    def reader():
        while True:
            data = chan.recv(65536)
            if not data:
                break
            text = data.decode("utf-8", errors="replace")
            sys.stdout.write(text)
            sys.stdout.flush()
            log.write(ANSI.sub("", text))
            log.flush()
            if auto_sudo:
                state["tail"] = (state["tail"] + ANSI.sub("", text))[-300:]
                if "Sorry, try again" in state["tail"]:
                    state["refused"] = True  # wrong password: don't loop, let the human type
                if prompt_re.search(state["tail"]):
                    state["tail"] = ""
                    state["hold_until"] = time.time() + 30  # queued commands wait: they would land in the password prompt
                    if state["refused"]:
                        print("\n[relay] sudo refused the saved password - type it yourself")
                        state["hold_until"] = 0.0
                    else:
                        time.sleep(0.6)  # like a person typing
                        chan.send(pw + "\n")
                        state["hold_until"] = time.time() + 3  # sudo needs a moment before it reads the next line
                        log.write("\n[relay] typed the sudo password\n")
                        log.flush()
                elif state["tail"].rstrip().endswith(("$", "#")):
                    state["refused"] = False  # back at a shell prompt: the next sudo gets a fresh try
        print("\n[relay] connection closed")
        log.write(f"\n===== disconnected at {time.strftime('%H:%M:%S')} =====\n")
        log.flush()
        os._exit(0)

    def keyboard():  # you can type in this tab too
        for line in sys.stdin:
            chan.send(line.rstrip("\r\n") + "\n")

    threading.Thread(target=reader, daemon=True).start()
    threading.Thread(target=keyboard, daemon=True).start()

    while True:  # Claude's commands
        time.sleep(0.3)
        if time.time() < state["hold_until"]:
            continue  # a sudo password prompt is being answered
        size = os.path.getsize(CMD)
        if size < pos:
            pos = 0  # file was cleared
        if size > pos:
            with open(CMD, encoding="utf-8") as f:
                f.seek(pos)
                new = f.read()
                pos = f.tell()
            for line in new.splitlines():
                while time.time() < state["hold_until"]:
                    time.sleep(0.2)
                if line.strip() == "!ctrl-c":
                    chan.send("\x03")
                else:
                    chan.send(line + "\n")
                time.sleep(0.4)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
