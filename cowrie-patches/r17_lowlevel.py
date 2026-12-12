"""r17 (blind audit #19, items 2/3/4/7): low-level tells a real Debian 12 KVM guest can't have.
2. qemu-guest-agent has its virtio-serial channel: virtio2 on 00:03.0 is the virtio_console device (port 1 =
   org.qemu.guest_agent.0): /sys/devices/.../virtio2/virtio-ports/vport2p1, /sys/class/virtio-ports/vport2p1,
   /sys/dev/char/247:1, /dev/vport2p1 (crw------- 247,1), /dev/virtio-ports/org.qemu.guest_agent.0 -> ../vport2p1,
   "247 virtio-portsdev" in /proc/devices, virtio_console/virtio_rng in lsmod, MSI-X config+virtqueues vectors in
   /proc/interrupts, device units in `systemctl list-units --type=device`, udevadm info. The SCSI HBA moved to
   virtio3 (00:04.0, = /dev/disk/by-path), balloon = virtio1, rng = virtio4; bus links are relative like sysfs.
   lsof: every /dev fd is CHR/BLK with its rdev and the devtmpfs inode stat(1) gives (qemu-ga fd 4 included).
   qemu-ga 7.2 logs nothing at its default verbosity (info/debug only with -v), so the journal stays as it is.
3. debugfs on /dev/sda1: /dev /proc /sys /run /boot/efi are empty mountpoint dirs on the root fs (. and .. only),
   with their own ext4 inode/mode/times, nothing below them is found.
4. root's known_hosts: real hashed entries |1|base64(20-byte salt)|base64(HMAC-SHA1(salt, host)) for the four
   clients root ssh'ed to by name; ssh-keygen -F/-R match hashed entries.
7. crontab uses the effective user (sudo crontab -l = root's), reads /var/spool/cron/crontabs/<user>, "no crontab
   for X" on stderr with status 1, "crontab:  user `x' unknown" for -u of a missing user (root only).
Installed as src/cowrie/commands/r17_lowlevel.py (command_modules after r16_times). Monkeypatches only."""
from __future__ import annotations

import base64
import hashlib
import hmac
import posixpath
import re
import time
import zlib

from cowrie.shell import fs as F

commands: dict = {}

A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET, A_REALFILE = range(10)
VPORT_MAJ = 247
VPORT = "vport2p1"
GA_NAME = "org.qemu.guest_agent.0"
PCI = "/sys/devices/pci0000:00"
VP_SYS = f"{PCI}/0000:00:03.0/virtio2/virtio-ports/{VPORT}"


def _log(msg):
    try:
        from twisted.python import log
        log.msg(f"r17_lowlevel: {msg}")
    except Exception:
        pass


def _h(s: str) -> int:
    return int.from_bytes(hashlib.sha256(s.encode()).digest()[:8], "big")


def _tree():
    from cowrie.core import honeyfs
    return honeyfs.get_tree()


def _child(d, name):
    if d is None or d[A_TYPE] != F.T_DIR or not isinstance(d[A_CONTENTS], list):
        return None
    return next((c for c in d[A_CONTENTS] if c[A_NAME] == name), None)


def _at(tree, path):
    n = tree
    for x in [p for p in path.split("/") if p]:
        n = _child(n, x)
        if n is None:
            return None
    return n


def _mk(d, name, typ, mode, t, contents=None, target=None, size=None, uid=0, gid=0):
    """Create/replace child `name` of dir d (sysfs-ish nodes are PNode if the parent is)."""
    if typ == F.T_DIR and contents is None:
        contents = []
    if size is None:
        size = 0 if typ == F.T_DIR else (len(target) if typ == F.T_LINK else 4096)
    n = [name, typ, uid, gid, size, mode, t, contents, target, None]
    try:
        from cowrie.commands.r14_proc import PNode
        if isinstance(d, PNode):
            n = PNode(n)
    except Exception:
        pass
    d[A_CONTENTS][:] = [c for c in d[A_CONTENTS] if c[A_NAME] != name] + [n]
    return n


def _mkdirs(tree, path, t, mode=0o40755):
    n = tree
    for x in [p for p in path.split("/") if p]:
        c = _child(n, x)
        if c is None:
            c = _mk(n, x, F.T_DIR, mode, t)
        n = c
    return n


def _boot():
    try:
        from cowrie.commands.r12_proc import _boot_epoch
        return float(_boot_epoch())
    except Exception:
        return 1792552320.0


# ============================================================================== 2. virtio layout in sysfs/dev
# (index, pci slot, driver, virtio device id, pci device id, pci class)
VIRTIO = [(0, "0000:00:01.0", "virtio_net", 1, 0x1041, 0x020000),
          (1, "0000:00:02.0", "virtio_balloon", 5, 0x1045, 0x00ff00),
          (2, "0000:00:03.0", "virtio_console", 3, 0x1043, 0x078000),
          (3, "0000:00:04.0", "virtio_scsi", 8, 0x1048, 0x010000),
          (4, "0000:00:05.0", "virtio_rng", 4, 0x1044, 0x00ff00)]


def _set_file(d, name, data: bytes, t):
    c = _child(d, name)
    if c is None or c[A_TYPE] != F.T_FILE:
        c = _mk(d, name, F.T_FILE, 0o100444, t)
    c[A_CONTENTS] = data
    c[A_SIZE] = 4096
    c[A_REALFILE] = None


def _fix_links(node, old, new):
    if node[A_TYPE] == F.T_LINK and isinstance(node[A_TARGET], str) and old in node[A_TARGET]:
        node[A_TARGET] = node[A_TARGET].replace(old, new)
        node[A_SIZE] = len(node[A_TARGET])
    elif node[A_TYPE] == F.T_DIR and isinstance(node[A_CONTENTS], list):
        for c in node[A_CONTENTS]:
            _fix_links(c, old, new)


def _fix_virtio(tree, b):
    pci = _at(tree, PCI)
    bus = _at(tree, "/sys/bus/virtio")
    if pci is None or bus is None:
        return
    # SCSI HBA: 04.0/virtio2/host2 -> 04.0/virtio3/host2
    p4 = _child(pci, "0000:00:04.0")
    if p4 is not None:
        old = _child(p4, "virtio2")
        v3 = _child(p4, "virtio3") or _mk(p4, "virtio3", F.T_DIR, 0o40755, b + 1.9)
        if old is not None:
            for c in old[A_CONTENTS]:
                v3[A_CONTENTS][:] = [x for x in v3[A_CONTENTS] if x[A_NAME] != c[A_NAME]] + [c]
            p4[A_CONTENTS][:] = [c for c in p4[A_CONTENTS] if c[A_NAME] != "virtio2"]
        _fix_links(_at(tree, "/sys"), "0000:00:04.0/virtio2/", "0000:00:04.0/virtio3/")
    drivers = _child(bus, "drivers")
    devs = _child(bus, "devices")
    for d in (drivers[A_CONTENTS] if drivers else []):
        if d[A_TYPE] == F.T_DIR:
            d[A_CONTENTS][:] = [c for c in d[A_CONTENTS] if not (c[A_TYPE] == F.T_LINK and c[A_NAME].startswith("virtio")
                                                                 and c[A_NAME][6:].isdigit())]
    for idx, slot, drv, vid, pdid, pcls in VIRTIO:
        pd = _child(pci, slot)
        if pd is None:
            continue
        vn = _child(pd, f"virtio{idx}") or _mk(pd, f"virtio{idx}", F.T_DIR, 0o40755, b + 1.9)
        _set_file(vn, "device", f"0x{vid:04x}\n".encode(), vn[A_CTIME])
        _set_file(vn, "vendor", b"0x1af4\n", vn[A_CTIME])
        _set_file(vn, "modalias", f"virtio:d{vid:08X}v00001AF4\n".encode(), vn[A_CTIME])
        _set_file(vn, "status", b"0x0000000f\n", vn[A_CTIME])
        _set_file(vn, "uevent", f"DRIVER={drv}\nMODALIAS=virtio:d{vid:08X}v00001AF4\n".encode(), vn[A_CTIME])
        _mk(vn, "driver", F.T_LINK, 0o120777, vn[A_CTIME], target=f"../../../../bus/virtio/drivers/{drv}")
        _mk(vn, "subsystem", F.T_LINK, 0o120777, vn[A_CTIME], target="../../../../bus/virtio")
        for nm, val in (("vendor", "0x1af4"), ("device", f"0x{pdid:04x}"), ("class", f"0x{pcls:06x}"),
                        ("subsystem_vendor", "0x1af4"), ("subsystem_device", "0x1100"), ("revision", "0x01")):
            _set_file(pd, nm, (val + "\n").encode(), pd[A_CTIME])
        _set_file(pd, "modalias", f"pci:v00001AF4d0000{pdid:04X}sv00001AF4sd00001100bc{pcls >> 16:02X}sc{(pcls >> 8) & 0xff:02X}i00\n"
                  .encode(), pd[A_CTIME])
        if devs is not None:
            _mk(devs, f"virtio{idx}", F.T_LINK, 0o120777, b + 1.9 + idx * 0.01,
                target=f"../../../devices/pci0000:00/{slot}/virtio{idx}")
        dd = _child(drivers, drv) if drivers else None
        if dd is not None:
            _mk(dd, f"virtio{idx}", F.T_LINK, 0o120777, b + 2.0,
                target=f"../../../../devices/pci0000:00/{slot}/virtio{idx}")
    # the virtio-serial port of the guest agent
    v2 = _at(tree, f"{PCI}/0000:00:03.0/virtio2")
    if v2 is not None:
        vp = _mk(v2, "virtio-ports", F.T_DIR, 0o40755, b + 2.3)
        port = _mk(vp, VPORT, F.T_DIR, 0o40755, b + 2.3)
        _set_file(port, "dev", f"{VPORT_MAJ}:1\n".encode(), b + 2.3)
        _set_file(port, "name", (GA_NAME + "\n").encode(), b + 2.3)
        _set_file(port, "uevent", f"MAJOR={VPORT_MAJ}\nMINOR=1\nDEVNAME={VPORT}\n".encode(), b + 2.3)
        _mk(port, "device", F.T_LINK, 0o120777, b + 2.3, target="../../../virtio2")
        _mk(port, "subsystem", F.T_LINK, 0o120777, b + 2.3, target="../../../../../../class/virtio-ports")
        pw = _mk(port, "power", F.T_DIR, 0o40755, b + 2.3)
        for nm, val, md in (("async", "disabled", 0o100644), ("autosuspend_delay_ms", None, 0o100644),
                            ("control", "auto", 0o100644), ("runtime_active_kids", "0", 0o100444),
                            ("runtime_active_time", "0", 0o100444), ("runtime_enabled", "disabled", 0o100444),
                            ("runtime_status", "unsupported", 0o100444), ("runtime_suspended_time", "0", 0o100444),
                            ("runtime_usage", "0", 0o100444)):
            _set_file(pw, nm, (val + "\n").encode() if val is not None else b"", b + 2.3)
            _child(pw, nm)[A_MODE] = md
        for nm in ("dev", "name"):
            _child(port, nm)[A_MODE] = 0o100444
        _child(port, "uevent")[A_MODE] = 0o100644
    cls = _mkdirs(tree, "/sys/class/virtio-ports", b + 1.0)
    _mk(cls, VPORT, F.T_LINK, 0o120777, b + 2.3, target=f"../../devices/pci0000:00/0000:00:03.0/virtio2/virtio-ports/{VPORT}")
    dc = _mkdirs(tree, "/sys/dev/char", b + 1.0)
    _mk(dc, f"{VPORT_MAJ}:1", F.T_LINK, 0o120777, b + 2.3,
        target=f"../../devices/pci0000:00/0000:00:03.0/virtio2/virtio-ports/{VPORT}")
    # MSI-X: console = config + one shared "virtqueues" vector (64 vqs > 32 vectors), scsi = config/control/event/request
    for slot, irqs in (("0000:00:03.0", (27, 28)), ("0000:00:04.0", (29, 30, 31, 32))):
        pd = _child(pci, slot)
        mi = _child(pd, "msi_irqs") if pd is not None else None
        if pd is not None and mi is None:
            mi = _mk(pd, "msi_irqs", F.T_DIR, 0o40755, pd[A_CTIME])
        if mi is not None:
            mi[A_CONTENTS][:] = []
            for i in irqs:
                _set_file(mi, str(i), b"msix\n", mi[A_CTIME])


def _dev_nodes(tree, b):
    dev = _at(tree, "/dev")
    if dev is None:
        return
    t = _child(dev, "null")[A_CTIME] if _child(dev, "null") is not None else b + 2.3
    _mk(dev, VPORT, F.T_CHR, 0o20600, t + 0.7, size=0)
    vp = _mk(dev, "virtio-ports", F.T_DIR, 0o40755, t + 0.7, size=60)
    _mk(vp, GA_NAME, F.T_LINK, 0o120777, t + 0.7, target=f"../{VPORT}")
    try:
        from cowrie.commands import fmtcmds
        fmtcmds.DEV_NUMBERS[VPORT] = (VPORT_MAJ, 1)
    except Exception:
        pass
    # devtmpfs inode numbers that no other /dev entry uses
    try:
        from cowrie.commands import devices as DV
        used = set()

        def walk(n, p):
            for c in n[A_CONTENTS] if isinstance(n[A_CONTENTS], list) else []:
                cp = p + "/" + c[A_NAME]
                if cp in ("/dev/" + VPORT, "/dev/virtio-ports", f"/dev/virtio-ports/{GA_NAME}"):
                    continue
                if cp.startswith(("/dev/pts", "/dev/shm", "/dev/mqueue", "/dev/hugepages")):
                    continue
                i = DV.dev_ino(cp)
                if i is not None:
                    used.add(i)
                if c[A_TYPE] == F.T_DIR:
                    walk(c, cp)
        walk(dev, "/dev")
        used.update(range(1, 20))
        nxt = 571
        for p in ("/dev/virtio-ports", f"/dev/virtio-ports/{GA_NAME}", "/dev/" + VPORT):
            while nxt in used:
                nxt += 1
            DV._DEV_INO_FIXED[p] = nxt
            used.add(nxt)
            nxt += 3
    except Exception as e:
        _log(f"dev_ino {e!r}")


# /proc/devices and /proc/misc (6.1 guest; modules loaded = lsmod)
PROC_DEVICES = """Character devices:
  1 mem
  4 /dev/vc/0
  4 tty
  4 ttyS
  5 /dev/tty
  5 /dev/console
  5 /dev/ptmx
  7 vcs
 10 misc
 13 input
 21 sg
 29 fb
128 ptm
136 pts
247 virtio-portsdev
248 hidraw
249 ptp
250 pps
251 bsg
252 rtc
253 dax
254 gpiochip

Block devices:
  7 loop
  8 sd
 65 sd
 66 sd
 67 sd
 68 sd
 69 sd
 70 sd
 71 sd
128 sd
129 sd
130 sd
131 sd
132 sd
133 sd
134 sd
135 sd
254 device-mapper
259 blkext
"""
PROC_MISC = """229 fuse
235 autofs
236 device-mapper
237 loop-control
183 hw_random
231 snapshot
126 userfaultfd
  1 psaux
228 hpet
124 cpu_dma_latency
127 vga_arbiter
"""


def _patch_procfiles():
    from cowrie.shell import procdyn as pd
    PD = pd.ProcDyn
    if getattr(PD, "_r17", False):
        return
    o = PD.contents

    def contents(self, path):
        if path in ("/proc/devices", "/proc/misc"):
            return (PROC_DEVICES if path == "/proc/devices" else PROC_MISC).encode()
        return o(self, path)
    PD.contents = contents
    PD._r17 = True


def _cron_pid(p) -> int:
    try:
        for row in list(getattr(p.user.server, "process", None) or []):
            if str(row.get("COMMAND", "")).startswith("/usr/sbin/cron"):
                return int(row["PID"])
    except Exception:
        pass
    return 382


def _patch_run():
    """/run/crond.pid: cron 3.0pl1 keeps it open as fd 3 ("(CRON) INFO (pidfile fd = 3)")."""
    from cowrie.shell import procdyn as pd
    if getattr(pd._run_entries, "_r17", False):
        return
    o_ents, o_cont = pd._run_entries, pd._x_run_contents

    def _run_entries(self, p):
        ents = o_ents(self, p)
        try:
            if not any(e[A_NAME] == "crond.pid" for e in ents):
                b = float(p.boot_time())
                ents.append(pd._node("crond.pid", F.T_FILE, 0, 0, 0o100644, b + 11.2, None, None,
                                     len(f"{_cron_pid(p)}\n")))
                ents.sort(key=lambda e: e[A_NAME])
        except Exception as e:
            _log(f"run {e!r}")
        return ents

    def _x_run_contents(self, p, pieces):
        if pieces == ["run", "crond.pid"]:
            return f"{_cron_pid(p)}\n".encode()
        return o_cont(self, p, pieces)
    _run_entries._r17 = True
    pd._run_entries, pd._x_run_contents = _run_entries, _x_run_contents


def _patch_irqs():
    from cowrie.commands import r12_proc as R
    from cowrie.shell import procdyn as pd
    if any(r[4] == "virtio2-virtqueues" for r in R._IRQ_ROWS):
        return
    rows =[r for r in R._IRQ_ROWS if not (27 <= r[0] <= 32)]
    rows += [(27, "PCI-MSIX-0000:00:03.0", 0, "edge", "virtio2-config", 1.0),
             (28, "PCI-MSIX-0000:00:03.0", 1, "edge", "virtio2-virtqueues", 0.0),
             (29, "PCI-MSIX-0000:00:04.0", 0, "edge", "virtio3-config", 1.0),
             (30, "PCI-MSIX-0000:00:04.0", 1, "edge", "virtio3-control", 1.0),
             (31, "PCI-MSIX-0000:00:04.0", 2, "edge", "virtio3-event", 1.0),
             (32, "PCI-MSIX-0000:00:04.0", 3, "edge", "virtio3-request", 0.0)]
    R._IRQ_ROWS[:] = sorted(rows, key=lambda r: r[0])
    q = dict(pd._IRQS)
    req = q.get(30, 2.2)
    for k in (27, 28, 29, 30, 31, 32):
        q.pop(k, None)
    q.update({27: 0, 28: 0.013, 29: 0, 30: 0, 31: 0, 32: req})
    pd._IRQS.clear()
    pd._IRQS.update(dict(sorted(q.items())))


def _patch_modules():
    from cowrie.commands import binstubs as bs
    mods = bs.MODULES
    if any(m[0] == "virtio_console" for m in mods):
        return
    out = []
    for m in mods:
        if m[0] in ("virtio", "virtio_ring"):
            m = (m[0], m[1], 6, "virtio_net,virtio_balloon,virtio_rng,virtio_console,virtio_scsi,virtio_pci") + m[4:]
        if m[0] == "virtio_balloon":
            out.append(("virtio_console", 40960, 1, "", "drivers/char", "Virtio console driver"))
            out.append(m)
            out.append(("virtio_rng", 16384, 0, "", "drivers/char/hw_random", "Virtio random number driver"))
            continue
        out.append(m)
    mods[:] = out
    bs.MOD_BY.update({m[0]: m for m in out})


# lsof: device fds are CHR/BLK with their rdev + devtmpfs inode
def _patch_lsof():
    from cowrie.commands import r15_sysstate as R
    if getattr(R._lsof_rows, "_r17", False):
        return
    o = R._lsof_rows

    def rows(cmd, pid, pr, is_root, inet_rows):
        out = o(cmd, pid, pr, is_root, inet_rows)
        try:
            from cowrie.commands import devices as DV
            fixed = []
            for r in out:
                path = r[-1]
                if len(r) == 9 and r[3][:1].isdigit() and isinstance(path, str) and path.startswith("/dev/") \
                        and not path.startswith(("/dev/shm/", "/dev/mqueue/")):
                    n = None
                    try:
                        n = cmd.fs.getfile(path, follow_symlinks=True)
                    except Exception:
                        pass
                    mm = DV.rdev(path, n) if n is not None else None
                    if mm:
                        typ = "BLK" if n[A_TYPE] == F.T_BLK else "CHR"
                        ino = DV.dev_ino(path)
                        r = r[:4] + (typ, f"{mm[0]},{mm[1]}", "0t0", str(ino if ino is not None else r[7]), path)
                elif len(r) == 9 and r[3][:1].isdigit() and isinstance(path, str) and path.startswith("/"):
                    # a path fd: the device of the mount holding it (= stat %d), FIFOs/dirs typed like stat says
                    try:
                        from cowrie.commands import fsview as FV
                        n = cmd.fs.getfile(path, follow_symlinks=True)
                        ma, mi = FV.dev(path)
                        typ, sz = r[4], r[6]
                        if n is not None and n[A_TYPE] == getattr(F, "T_FIFO", -11):
                            typ, sz = "FIFO", "0t0"
                        elif n is not None and n[A_TYPE] == F.T_DIR:
                            typ = "DIR"
                            if ma == 0:
                                sz = "0"
                        r = r[:4] + (typ, f"{ma},{mi}", sz, r[7], path)
                    except Exception:
                        pass
                fixed.append(r)
            return fixed
        except Exception as e:
            _log(f"lsof {e!r}")
            return out
    rows._r17 = True
    R._lsof_rows = rows


# systemd device units (udev-tagged devices + their devlinks)
def _esc(path: str) -> str:
    p = path.strip("/")
    out = []
    for i, ch in enumerate(p):
        if ch == "/":
            out.append("-")
        elif ch.isalnum() or ch in ":_" or (ch == "." and i > 0):
            out.append(ch)
        else:
            out.append("\\x%02x" % ord(ch))
    return "".join(out)


def _dev_units(tree):
    """[(unit name, description, sysfs path)] like systemd 252 on this box."""
    units = []
    disk = f"{PCI}/0000:00:04.0/virtio3/host2/target2:0:0"
    model = "QEMU_HARDDISK"
    blk = [("sda", f"{disk}/2:0:0:0/block/sda", model, 0), ("sdb", f"{disk}/2:0:0:1/block/sdb", model, 1)]
    parts = [("sda1", "sda", "1"), ("sda14", "sda", "14"), ("sda15", "sda", "UEFI"), ("sdb1", "sdb", "backup")]
    devlinks: dict = {}
    for sub in ("by-uuid", "by-label", "by-path", "by-id", "by-partuuid"):
        d = _at(tree, "/dev/disk/" + sub)
        for c in (d[A_CONTENTS] if d is not None and isinstance(d[A_CONTENTS], list) else []):
            if c[A_TYPE] == F.T_LINK and isinstance(c[A_TARGET], str):
                devlinks.setdefault(posixpath.basename(c[A_TARGET]), []).append(f"/dev/disk/{sub}/{c[A_NAME]}")
    for name, sysp, mdl, _ in blk:
        for p in [f"/dev/{name}", sysp] + devlinks.get(name, []):
            units.append((_esc(p) + ".device", mdl, sysp))
    for pn, disk_name, label in parts:
        sysp = next(s for n, s, _m, _i in blk if n == disk_name) + "/" + pn
        for p in [f"/dev/{pn}", sysp] + devlinks.get(pn, []):
            units.append((_esc(p) + ".device", f"{model} {label}", sysp))
    net = f"{PCI}/0000:00:01.0/virtio0/net/eth0"
    for p in (net, "/sys/subsystem/net/devices/eth0"):
        units.append((_esc(p) + ".device", "Virtio 1.0 network device", net))
    for i in range(4):
        sysp = "/sys/devices/pnp0/00:04/tty/ttyS0" if i == 0 else f"/sys/devices/platform/serial8250/tty/ttyS{i}"
        units.append((f"dev-ttyS{i}.device", f"/dev/ttyS{i}", sysp))
        units.append((_esc(sysp) + ".device", sysp, sysp))
    for p in (f"/dev/{VPORT}", f"/dev/virtio-ports/{GA_NAME}", VP_SYS):
        units.append((_esc(p) + ".device", p, VP_SYS))
    for m in ("configfs", "fuse"):
        units.append((f"sys-module-{m}.device", f"/sys/module/{m}", f"/sys/module/{m}"))
    return units


def _patch_systemd():
    from cowrie.commands import sysextra as SX
    if any(u.get("kind") == "device" for u in SX.UNITS):
        return
    try:
        tree = _tree()
    except Exception:
        return
    for name, desc, sysp in _dev_units(tree):
        SX.UNITS.append(dict(name=name, desc=desc, kind="device", active="active", sub="plugged", enabled="static",
                             preset="-", pid=None, cmd=None, at=2.4, docs=[], path=None, load="loaded", sysfs=sysp,
                             device=True))
    C = SX.Command_systemctl if hasattr(SX, "Command_systemctl") else None
    if C is None:
        return
    o_luf = C.v_list_unit_files

    def v_list_unit_files(self, args):
        o_units = self.units
        self.units = lambda: [u for u in o_units() if u.get("kind") != "device"]
        try:
            return o_luf(self, args)
        finally:
            try:
                del self.units
            except Exception:
                pass
    C.v_list_unit_files = v_list_unit_files
    o_status = C.v_status

    def v_status(self, args):
        devs = [a for a in args if a.endswith(".device")]
        if not devs:
            return o_status(self, args)
        rest = [a for a in args if not a.endswith(".device")]
        first = True
        for a in devs:
            u = self.find(a)
            if not first:
                self.write("\n")
            first = False
            if u is None:
                self.write(f"○ {a}\n     Loaded: loaded\n     Active: inactive (dead)\n")
                self.exit_code = 3
                continue
            since = self.boot + u.get("at", 2.4)
            try:
                ago = SX.rel_time(time.time() - since) + " ago"
            except Exception:
                ago = ""
            try:
                bul = self.bullet("active")
            except Exception:
                bul = "●"
            self.write(f"{bul} {u['name']} - {u['desc']}\n     Loaded: loaded\n"
                       f"     Active: active (plugged) since {time.strftime('%a %Y-%m-%d %H:%M:%S', time.gmtime(since))} UTC; {ago}\n"
                       f"     Device: {u['sysfs']}\n")
        if rest:
            self.write("\n")
            return o_status(self, rest)
    C.v_status = v_status


def _patch_udevadm():
    from cowrie.commands import binstubs as bs
    C = bs.Command_udevadm
    if getattr(C.run, "_r17", False):
        return
    o = C.run
    rx = re.compile(r"0000:00:04\.0/virtio1/host0/target0:0:(\d):0/0:0:\d:1/")

    def run(self):
        a = list(self.args)
        tgt = next((x for x in a[1:] if not x.startswith("-")), "")
        for i, x in enumerate(a):
            if x in ("-n", "--name", "-p", "--path") and i + 1 < len(a):
                tgt = a[i + 1]
            elif x.startswith(("--name=", "--path=")):
                tgt = x.split("=", 1)[1]
        if a and a[0] == "info" and tgt and (tgt.endswith(VPORT) or tgt.endswith(GA_NAME)):
            dp = VP_SYS[4:]
            self.write(f"P: {dp}\nM: {VPORT}\nR: 1\nU: virtio-ports\nD: c {VPORT_MAJ}:1\nN: {VPORT}\nL: 0\n"
                       f"S: virtio-ports/{GA_NAME}\nE: DEVPATH={dp}\nE: SUBSYSTEM=virtio-ports\nE: DEVNAME=/dev/{VPORT}\n"
                       f"E: MAJOR={VPORT_MAJ}\nE: MINOR=1\nE: USEC_INITIALIZED=2391046\nE: DEVLINKS=/dev/virtio-ports/{GA_NAME}\n"
                       "E: TAGS=:systemd:\nE: CURRENT_TAGS=:systemd:\n\n")
            return
        ow = self.write

        def write(s, *k, **kw):
            if isinstance(s, str) and "virtio1/host0" in s:
                s = rx.sub(lambda m: f"0000:00:04.0/virtio3/host2/target2:0:0/2:0:0:{m.group(1)}/", s)
                s = re.sub(r"scsi-0:0:(\d):1", r"scsi-0:0:0:\1", s)
            return ow(s, *k, **kw)
        self.write = write
        try:
            return o(self)
        finally:
            try:
                del self.write
            except Exception:
                pass
    run._r17 = True
    C.run = run


# ============================================================================== 3. debugfs: mountpoints are empty
MOUNTPOINTS = {"/dev": 0o40755, "/proc": 0o40555, "/sys": 0o40555, "/run": 0o40755, "/boot/efi": 0o40755}
_MP_INO = {"/dev": 393217, "/proc": 524289, "/sys": 655361, "/run": 786433, "/boot/efi": 917507}


def _patch_debugfs():
    from cowrie.commands import r16_times as T
    D = T.Command_debugfs
    if getattr(D, "_r17", False):
        return
    o_resolve, o_ino, o_times = D._resolve, D._ino, D._times

    def _under(full):
        return next((m for m in MOUNTPOINTS if full.startswith(m + "/")), None)

    def _fake(full, t):
        return [posixpath.basename(full), F.T_DIR, 0, 0, 4096, MOUNTPOINTS[full], t, [], None, None]

    def _mp_times(self, full):
        try:
            rt = o_times(self, "/", self.fs.getfile("/"))
            b = rt["b"]
        except Exception:
            b = (1742026320, 0)
        s = b[0] + 40 + _h("mp:" + full) % 120
        v = (s, _h("mpns:" + full) % 1_000_000_000)
        return {"a": v, "m": v, "c": v, "b": v}

    def _resolve(self, arg):
        full, n = o_resolve(self, arg)
        if n is None or self._root != "/":
            return full, n
        if full in MOUNTPOINTS:
            return full, _fake(full, _mp_times(self, full)["m"][0])
        if _under(full):
            return None, None
        if n[A_TYPE] == F.T_DIR and isinstance(n[A_CONTENTS], list):
            kids = []
            for c in n[A_CONTENTS]:
                cp = posixpath.join(full, c[A_NAME])
                kids.append(_fake(cp, _mp_times(self, cp)["m"][0]) if cp in MOUNTPOINTS else c)
            n = list(n)
            n[A_CONTENTS] = kids
        return full, n

    def _ino(self, full):
        if self._root == "/" and full in MOUNTPOINTS:
            return _MP_INO[full]
        return o_ino(self, full)

    def _times(self, full, n):
        if self._root == "/" and full in MOUNTPOINTS:
            return _mp_times(self, full)
        return o_times(self, full, n)

    D._resolve, D._ino, D._times = _resolve, _ino, _times
    D._r17 = True


# ============================================================================== 4. known_hosts
KH_HOSTS = ["sql01", "www01", "nas01", "smtp01"]  # persona.CLIENTS order (root ssh'ed to them by name)


def _ed_pub(seed):
    return base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + hashlib.sha256(seed.encode()).digest()).decode()


def kh_hash(host: str, salt: bytes) -> str:
    return base64.b64encode(hmac.new(salt, host.encode(), hashlib.sha1).digest()).decode()


def known_hosts_root() -> bytes:
    out = []
    for h in KH_HOSTS:
        salt = hashlib.sha256(f"bkp-node-04:kh-salt:{h}".encode()).digest()[:20]
        out.append(f"|1|{base64.b64encode(salt).decode()}|{kh_hash(h, salt)} ssh-ed25519 {_ed_pub('host-key:' + h)}\n")
    return "".join(out).encode()


def _install_known_hosts():
    from cowrie.commands import r16_filecontent as FC
    tree = _tree()
    n = _at(tree, "/root/.ssh/known_hosts")
    if n is None:
        return
    FC._set_real(n, "/root/.ssh/known_hosts", known_hosts_root)


def _hashed_match(field: str, host: str) -> bool:
    for ent in field.split(","):
        if ent.startswith("|1|"):
            try:
                _, _, s, hv = ent.split("|", 3)
                if hmac.compare_digest(kh_hash(host, base64.b64decode(s)), hv):
                    return True
            except Exception:
                continue
        elif ent == host:
            return True
    return False


def _patch_ssh_keygen():
    from cowrie.commands import binstubs as bs
    C = bs.Command_ssh_keygen
    if getattr(C.run, "_r17", False):
        return
    o = C.run

    def run(self):
        a = list(self.args)
        mode = host = None
        kh = None
        i = 0
        while i < len(a):
            x = a[i]
            if x in ("-F", "-R", "-f") and i + 1 < len(a):
                if x == "-f":
                    kh = a[i + 1]
                else:
                    mode, host = x, a[i + 1]
                i += 2
                continue
            if x[:2] in ("-F", "-R") and len(x) > 2:
                mode, host = x[:2], x[2:]
            elif x.startswith("-f") and len(x) > 2:
                kh = x[2:]
            i += 1
        if mode is None or "-H" in a:
            return o(self)
        try:
            home = self.environ.get("HOME", "/root" if self.is_root else f"/home/{self.username}")
            path = self.ap(kh or f"{home}/.ssh/known_hosts")
            data = self.read(path)
            if data is None:
                return o(self)
            lines = data.decode("utf-8", "replace").splitlines()
            hits = [(k + 1, ln) for k, ln in enumerate(lines)
                    if ln and not ln.startswith("#") and _hashed_match(ln.split(" ")[0], host)]
            if not any(ln.split(" ")[0].startswith("|1|") for _, ln in hits):
                return o(self)
            if mode == "-F":
                for k, ln in hits:
                    self.write(f"# Host {host} found: line {k} \n{ln}\n")
                self.exit_code = 0
                return
            if not self.can_write(path):
                self.errorWrite("mkstemp: Permission denied\n")
                self.exit_code = 255
                return
            for k, _ in hits:
                self.write(f"# Host {host} found: line {k}\n")
            drop = {k for k, _ in hits}
            keep = [ln for k, ln in enumerate(lines) if (k + 1) not in drop]
            self.put_file(path + ".old", data, 0o100644)
            self.put_file(path, ("\n".join(keep) + "\n").encode() if keep else b"", 0o100644)
            self.write(f"{path} updated.\nOriginal contents retained as {path}.old\n")
        except Exception as e:
            _log(f"ssh-keygen {e!r}")
            return o(self)
    run._r17 = True
    C.run = run


# ============================================================================== 7. crontab = effective user
def _patch_crontab():
    from cowrie.commands import crontab as CT
    cls = CT.Command_crontab
    if getattr(cls, "_r17", False):
        return
    o_start = cls.start

    def start(self):
        import getopt
        try:
            opts, rest = getopt.getopt(self.args, "u:elri")
        except getopt.GetoptError:
            return o_start(self)
        try:
            u = getattr(self, "user", None)
            me = str(u.get("username")) if isinstance(u, dict) and u.get("username") else \
                self.protocol.user.avatar.username
            uid = int(u.get("uid", 0)) if isinstance(u, dict) else 0
        except Exception:
            return o_start(self)
        who = me
        op = None
        for k, v in opts:
            if k == "-u":
                if uid != 0:
                    self.errorWrite("must be privileged to use -u\n")
                    self.exit_code = 1
                    self.exit()
                    return
                who = v
            elif k in ("-e", "-l", "-r"):
                op = k
        if op is None:
            return o_start(self)
        if who != me:
            try:
                from cowrie.shell import pwd as _pwd
                _pwd.Passwd().getpwnam(who)
            except Exception:
                self.errorWrite(f"crontab:  user `{who}' unknown\n")
                self.exit_code = 1
                self.exit()
                return
        sp = f"/var/spool/cron/crontabs/{who}"
        data = None
        try:
            if self.fs.exists(sp):
                data = self.fs.file_contents(sp)
        except Exception:
            data = None
        if op == "-l":
            if data is None:
                self.errorWrite(f"no crontab for {who}\n")
                self.exit_code = 1
            else:
                lines = data.decode("utf-8", "replace").split("\n")
                k = 0
                while k < 3 and k < len(lines) and lines[k].startswith(("# DO NOT EDIT THIS FILE", "# (", "# (Cron")):
                    k += 1
                self.write("\n".join(lines[k:]))
            self.exit()
            return
        if op == "-r":
            if data is None:
                self.errorWrite(f"no crontab for {who}\n")
                self.exit_code = 1
            else:
                try:
                    self.fs.remove(sp)
                except Exception:
                    pass
            self.exit()
            return
        # -e without a terminal editor session
        if data is None:
            self.errorWrite(f"no crontab for {who} - using an empty one\n")
        self.errorWrite("No modification made\n")
        self.exit()
    cls.start = start
    cls._r17 = True


# ============================================================================== install
def _install():
    try:
        tree = _tree()
    except Exception:
        tree = None
    if tree is not None and not getattr(_install, "_tree_done", None) is tree:
        b = _boot()
        for f in (_fix_virtio, _dev_nodes):
            try:
                f(tree, b)
            except Exception as e:
                _log(f"{f.__name__} {e!r}")
        _install._tree_done = tree
    for f in (_patch_procfiles, _patch_run, _patch_irqs, _patch_modules, _patch_lsof, _patch_systemd, _patch_udevadm,
              _patch_debugfs, _install_known_hosts, _patch_ssh_keygen, _patch_crontab):
        try:
            f()
        except Exception as e:
            _log(f"{f.__name__} {e!r}")


_install()
try:
    from twisted.internet import reactor

    reactor.callWhenRunning(_install)
except Exception:
    pass
