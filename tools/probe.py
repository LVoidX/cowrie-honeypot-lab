"""Run commands on the honeypot as mark in one interactive session and print the cleaned output.
python probe.py "cmd1" "cmd2" ...   or   python probe.py -f file_with_one_cmd_per_line
Runs from the PC, whose IP is excluded from alerts and AbuseIPDB/DShield reports."""
import re, sys, time
import paramiko
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\r")
cmds = open(sys.argv[2]).read().splitlines() if sys.argv[1:2] == ["-f"] else sys.argv[1:]
c = paramiko.SSHClient(); c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
c.connect("203.0.113.10", 22, "mark", "Zomer2024", look_for_keys=False, allow_agent=False, timeout=20)
ch = c.invoke_shell(term="xterm", width=200, height=50); time.sleep(1.5); ch.recv(65536)
def drain(quiet=1.2, maxw=30):
    out, last, t0 = b"", time.time(), time.time()
    while time.time() - t0 < maxw:
        if ch.recv_ready():
            out += ch.recv(65536); last = time.time()
        elif time.time() - last > quiet and out.rstrip().endswith((b"$", b"#")):
            break
        else:
            time.sleep(0.1)
    return ANSI.sub("", out.decode(errors="replace"))
for cmd in cmds:
    if not cmd.strip():
        continue
    ch.send(cmd + "\n")
    print(drain(), end="")
    print()
ch.send("exit\n"); time.sleep(0.5); c.close()
