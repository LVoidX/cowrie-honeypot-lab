# lab r13: hang forensics. Cowrie is one Twisted reactor thread; a command that loops forever freezes the
# whole honeypot (2026-12-10 23:49 UTC: 4+ min, no banner for anyone). hp-alive.sh sends SIGUSR1 before restarting
# a frozen cowrie; faulthandler then appends every thread's Python stack to var/log/cowrie/hang-stacks.txt
# (works while the main thread is busy, it runs at C level).
import faulthandler
import os
import signal
import time

_p = os.path.join(os.getcwd(), "var", "log", "cowrie", "hang-stacks.txt")
try:
    _f = open(_p, "a", buffering=1)
    _f.write("--- cowrie started pid %d at %s\n" % (os.getpid(), time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())))
    faulthandler.register(signal.SIGUSR1, file=_f, all_threads=True)
except Exception:
    pass
