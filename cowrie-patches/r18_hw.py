"""r18 (blind audit #20, weak signs 8 + 9).
8. Brute-force sources: sshd's "Failed password"/"Invalid user" lines, btmp/lastb and everything else built from
   sysextra.History.fails came from a uniform draw over ~130 /8s (old university/company blocks included). Now they
   come from a fixed table of hosting/cloud/ISP prefixes (Chinanet/Unicom, Tencent, Alibaba, Huawei Cloud,
   DigitalOcean, OVH, Hetzner, Vultr, Linode, Contabo, Google Cloud, AWS, a few residential APNIC/LACNIC ISPs) with
   per-week "regulars" that come back day after day in bursts; the Chinanet root bots try root almost only. Totals stay
   whatever History builds, so journalctl/auth.log/btmp/lastb/utmpdump/last -f btmp keep agreeing.
   No IPv6 sources: eth0 has only fe80:: (no global IPv6 address or route), so no IPv6 client could reach sshd.
9. Firmware: the box is a UEFI install (grub-efi-amd64 only, /boot/efi/EFI/debian, efivarfs + efi_pstore in lsmod),
   and OCI x86 VMs boot QEMU Q35 with Oracle's OVMF build (DMI "EFI Development Kit II / OVMF", chassis asset tag
   OracleCloud.com). DMI files/modalias, dmesg (efi:, SMBIOS 3.0.0, DMI:, RSDP, secureboot, efi pstore), hostnamectl,
   /sys/firmware/efi (+ efivars), the efivarfs mount (mount, /proc/mounts, mountinfo, findmnt, systemd unit) and
   /run/cloud-init/ds-identify.log (product name Q35, this boot's kernel command line) now agree.
Installed as src/cowrie/commands/r18_hw.py (command_modules after r17_lowlevel). Monkeypatches only."""
from __future__ import annotations

import ipaddress
import random
import struct

from cowrie.shell import fs as F

commands: dict = {}

A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET, A_REALFILE = range(10)


def _log(msg):
    try:
        from twisted.python import log
        log.msg(f"r18_hw: {msg}")
    except Exception:
        pass


# ============================================================================== 8. brute-force sources
# (provider, weight, root-bot share, prefixes). Public allocations of these networks, host bits drawn at random.
PROVIDERS = [
    ("chinanet", 15, 0.85, "218.92.0.0/24 218.92.0.0/16 61.177.172.0/22 222.186.0.0/16 58.218.0.0/16 121.229.0.0/16 "
                           "180.101.88.0/21 183.6.0.0/16 125.124.0.0/16 112.85.40.0/21 221.131.165.0/24"),
    ("tencent", 11, 0.45, "43.128.0.0/14 43.134.0.0/16 43.153.0.0/16 43.155.0.0/16 43.156.0.0/16 43.159.0.0/16 "
                          "101.32.0.0/16 101.33.0.0/16 119.28.0.0/16 124.156.0.0/16 129.226.0.0/16 150.109.0.0/16 "
                          "170.106.0.0/16 49.51.0.0/16 162.62.0.0/16"),
    ("alibaba", 7, 0.4, "8.208.0.0/12 47.74.0.0/15 47.88.0.0/14 47.236.0.0/14 47.242.0.0/15 47.245.0.0/16 "
                        "47.250.0.0/15 149.129.0.0/16 161.117.0.0/16 39.96.0.0/13 47.92.0.0/14 47.96.0.0/11 "
                        "120.24.0.0/14 121.40.0.0/14 139.196.0.0/16 106.14.0.0/15"),
    ("huawei", 4, 0.45, "119.8.0.0/16 159.138.0.0/16 114.119.128.0/17 124.70.0.0/16 121.36.0.0/16 139.9.0.0/16 "
                        "190.92.192.0/18 94.74.64.0/18 101.44.0.0/16"),
    ("digitalocean", 13, 0.3, "104.131.0.0/16 104.236.0.0/16 134.209.0.0/16 137.184.0.0/16 138.68.0.0/16 "
                              "139.59.0.0/16 142.93.0.0/16 143.198.0.0/16 146.190.0.0/16 157.230.0.0/16 159.65.0.0/16 "
                              "159.89.0.0/16 159.203.0.0/16 161.35.0.0/16 164.90.0.0/16 164.92.0.0/16 165.22.0.0/16 "
                              "165.227.0.0/16 167.71.0.0/16 167.99.0.0/16 167.172.0.0/16 178.128.0.0/16 188.166.0.0/16 "
                              "206.189.0.0/16 68.183.0.0/16 128.199.0.0/16 174.138.0.0/17 64.227.0.0/16"),
    ("ovh", 6, 0.3, "51.38.0.0/16 51.68.0.0/16 51.75.0.0/16 51.77.0.0/16 51.79.0.0/16 51.83.0.0/16 51.89.0.0/16 "
                    "51.91.0.0/16 51.161.0.0/16 51.178.0.0/16 51.195.0.0/16 51.210.0.0/16 54.36.0.0/16 54.37.0.0/16 "
                    "54.38.0.0/16 137.74.0.0/16 145.239.0.0/16 146.59.0.0/16 147.135.0.0/16 149.202.0.0/16 "
                    "151.80.0.0/16 164.132.0.0/16 176.31.0.0/16 178.32.0.0/15 188.165.0.0/16 5.135.0.0/16 "
                    "5.196.0.0/16 91.121.0.0/16 92.222.0.0/16 94.23.0.0/16"),
    ("hetzner", 5, 0.3, "5.9.0.0/16 46.4.0.0/16 78.46.0.0/15 88.198.0.0/16 88.99.0.0/16 95.216.0.0/15 116.202.0.0/15 "
                        "135.181.0.0/16 136.243.0.0/16 138.201.0.0/16 144.76.0.0/16 148.251.0.0/16 157.90.0.0/16 "
                        "159.69.0.0/16 162.55.0.0/16 167.235.0.0/16 168.119.0.0/16 176.9.0.0/16 178.63.0.0/16 "
                        "195.201.0.0/16 65.108.0.0/15 65.21.0.0/16 37.27.0.0/16 5.161.0.0/16 49.12.0.0/15"),
    ("vultr", 5, 0.3, "45.32.0.0/16 45.76.0.0/15 66.42.32.0/19 95.179.128.0/17 104.156.224.0/19 108.61.0.0/16 "
                      "136.244.64.0/18 139.180.128.0/17 144.202.0.0/16 149.28.0.0/16 155.138.128.0/17 "
                      "207.148.0.0/17 209.250.224.0/19 216.128.128.0/17 78.141.192.0/18 70.34.192.0/18 65.20.64.0/18"),
    ("linode", 3, 0.3, "45.33.0.0/17 45.56.64.0/18 45.79.0.0/16 50.116.0.0/18 139.162.0.0/16 172.104.0.0/15 "
                       "173.255.192.0/18 66.228.32.0/19 194.195.208.0/20"),
    ("contabo", 3, 0.3, "161.97.64.0/18 173.212.192.0/18 207.180.192.0/18 213.136.64.0/18 164.68.96.0/19 "
                        "144.91.64.0/18 62.171.128.0/17 194.163.128.0/17 5.189.128.0/17"),
    ("gcp", 6, 0.25, "34.16.0.0/12 34.64.0.0/11 34.96.0.0/12 34.116.0.0/14 34.124.0.0/14 34.130.0.0/15 34.138.0.0/15 "
                     "35.184.0.0/13 35.192.0.0/12 35.208.0.0/12 35.224.0.0/12 104.154.0.0/15 104.196.0.0/14 "
                     "130.211.0.0/16 146.148.0.0/17"),
    ("aws", 4, 0.25, "3.80.0.0/12 3.120.0.0/14 3.8.0.0/14 13.200.0.0/15 13.232.0.0/14 18.130.0.0/15 18.140.0.0/14 "
                     "18.184.0.0/15 18.196.0.0/15 52.14.0.0/16 52.47.0.0/16 52.76.0.0/16 54.144.0.0/12 54.169.0.0/16 "
                     "54.180.0.0/15 54.193.0.0/16 54.250.0.0/15"),
    ("residential", 16, 0.35, "113.160.0.0/11 116.96.0.0/12 171.224.0.0/11 14.160.0.0/11 177.0.0.0/8 179.0.0.0/8 "
                              "187.0.0.0/8 189.0.0.0/8 201.0.0.0/8 36.64.0.0/11 103.0.0.0/8 117.192.0.0/10 "
                              "122.160.0.0/12 175.192.0.0/11 182.48.0.0/12 41.32.0.0/11 196.188.0.0/14 "
                              "200.0.0.0/8 186.0.0.0/8 190.0.0.0/8 103.0.0.0/8 110.136.0.0/13 95.24.0.0/13"),
]
_NETS = {name: [ipaddress.ip_network(x) for x in nets.split()] for name, _w, _r, nets in PROVIDERS}
_WEIGHTS = [(name, w) for name, w, _r, _n in PROVIDERS]
_ROOT = {name: r for name, _w, r, _n in PROVIDERS}


def _skip(ip: str) -> bool:
    from cowrie.commands import sysextra as sx
    return ip.startswith(tuple(sx.NOISE_SKIP)) or ip.startswith("203.0.113.")


def _provider(r) -> str:
    x = r.uniform(0, sum(w for _n, w in _WEIGHTS))
    for name, w in _WEIGHTS:
        x -= w
        if x <= 0:
            return name
    return _WEIGHTS[-1][0]


def _ip_in(r, prov: str) -> str:
    while True:
        nets = _NETS[prov]
        # the /24 of the famous Jiangsu root bots is drawn far more often than its size says
        n = nets[0] if prov == "chinanet" and r.random() < 0.35 else r.choice(nets)
        k = r.randrange(1, n.num_addresses - 1) if n.num_addresses > 2 else 0
        ip = str(n.network_address + k)
        last = int(ip.rsplit(".", 1)[1])
        if 0 < last < 255 and not _skip(ip):
            return ip


def pub_ip(r) -> str:
    return _ip_in(r, _provider(r))


def _regulars(host: str, week: int):
    """this week's newcomers: (ip, provider, weight, last active week)."""
    r = random.Random(f"{host}:r18regs:{week}")
    out = []
    for _ in range(r.randint(9, 16)):
        prov = _provider(r)
        out.append((_ip_in(r, prov), prov, min(40.0, r.paretovariate(1.1)), week + int(r.paretovariate(1.3)) - 1))
    return out


def _active(host: str, day: int):
    wk = day // 7
    act = []
    for w in range(wk - 10, wk + 1):
        act += [x for x in _regulars(host, w) if x[3] >= wk]
    return act


def _noise(self, bi, bs, end, D, day):
    r = random.Random(f"{self.host}:noise:{day}")
    act = _active(self.host, day)
    tot = sum(x[2] for x in act)
    attackers = []
    for _ in range(r.randint(30, 58)):
        n = min(90, 1 + int(r.paretovariate(1.25)))
        attackers.append((n, r.choice([(2.0, 9.0), (6.0, 40.0), (30.0, 420.0)])))
    if r.random() < 0.16:  # a dictionary run from one host
        attackers.append((r.randint(180, 560), (2.5, 11.0)))
    for n, gap in attackers:
        if act and r.random() < 0.72:
            x = r.uniform(0, tot)
            pick = act[-1]
            for a in act:
                x -= a[2]
                if x <= 0:
                    pick = a
                    break
            ip, prov = pick[0], pick[1]
        else:
            prov = _provider(r)
            ip = _ip_in(r, prov)
        rootbot = r.random() < _ROOT.get(prov, 0.38)
        t = D + r.uniform(0, 86400)
        for _ in range(n):
            if bs + 40 <= t <= end - 8:
                self._attempt(bi, t, ip, r, rootbot)
            t += r.uniform(*gap)


def _install_noise():
    from cowrie.commands import sysextra as sx
    if getattr(sx.History._noise, "_r18", False):
        return
    _noise._r18 = True
    sx.History._noise = _noise
    sx._pub_ip = pub_ip
    sx._H_CACHE.clear()


# ============================================================================== 9. firmware = Oracle's OVMF on Q35
BIOS_VENDOR, BIOS_VERSION, BIOS_DATE = "EFI Development Kit II / OVMF", "1.6.4", "02/27/2023"
OLD_VER = "1.16.2-debian-1.16.2-1"
DMI = {"bios_vendor": BIOS_VENDOR, "bios_version": BIOS_VERSION, "bios_date": BIOS_DATE, "bios_release": "0.0"}
MODALIAS = (f"dmi:bvnEFIDevelopmentKitII/OVMF:bvr{BIOS_VERSION}:bd{BIOS_DATE}:br0.0:svnQEMU:"
            "pnStandardPC(Q35+ICH9,2009):pvrpc-q35-7.2:cvnQEMU:ct1:cvrpc-q35-7.2:sku:")
DMI["modalias"] = MODALIAS
DMI_LINE = f"DMI: QEMU Standard PC (Q35 + ICH9, 2009), BIOS {BIOS_VERSION} {BIOS_DATE}"
EFI_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
# firmware tables live in the reserved block at the top of low RAM (e820 0x3ffdc000-0x3fffffff)
SYSTAB = "ACPI20=0x3ffe0014\nACPI=0x3ffe0000\nSMBIOS3=0x3ffdc000\nSMBIOS=0x3ffde000\n"
KLOG_SUB = {
    "BIOS-e820: [mem 0x0000000000000000-0x000000000009fbff] usable":
        "BIOS-e820: [mem 0x0000000000000000-0x000000000009ffff] usable",
    "SMBIOS 2.8 present.": "SMBIOS 3.0.0 present.",
    "ACPI: RSDP 0x00000000000F5A50 000014 (v00 BOCHS )": "ACPI: RSDP 0x000000003FFE0014 000024 (v02 BOCHS )",
}
KLOG_DROP = ("BIOS-e820: [mem 0x000000000009fc00-0x000000000009ffff] reserved",
             "BIOS-e820: [mem 0x00000000000f0000-0x00000000000fffff] reserved")
KLOG_ADD = [(0.000000, "efi: EFI v2.70 by EDK II", "SMBIOS 3.0.0 present."),
            (0.000000, "efi: SMBIOS=0x3ffde000 SMBIOS 3.0=0x3ffdc000 ACPI=0x3ffe0000 ACPI 2.0=0x3ffe0014 "
                       "MEMATTR=0x3e9a1018", "SMBIOS 3.0.0 present."),
            (0.000000, "secureboot: Secure boot disabled", "SMBIOS 3.0.0 present.")]
KLOG_LATE = [(4.468211, "pstore: Using crash dump compression: deflate"),
             (4.468244, "pstore: Registered efi as persistent store backend")]


def _fix_klog():
    from cowrie.commands import sysextra as sx
    kl = sx.KERNEL_LOG
    if any(e[1].startswith("efi: EFI v2.70") for e in kl):
        return
    new = []
    for e in kl:
        txt = e[1]
        if txt in KLOG_DROP:
            continue
        if txt.startswith("DMI: QEMU"):
            txt = DMI_LINE
        txt = KLOG_SUB.get(txt, txt)
        if txt == "SMBIOS 3.0.0 present.":
            for t, add, _before in KLOG_ADD:
                new.append((e[0], add))
        new.append((e[0], txt) + tuple(e[2:]))
    for t, txt in KLOG_LATE:
        j = next((k for k, e in enumerate(new) if e[0] > t), len(new))
        new.insert(j, (t, txt))
    kl[:] = new


# /sys/firmware/efi (kernel 6.1 x86, EFI_RUNTIME_MAP=y): files + efivarfs variables
def _ucs2(s: str) -> bytes:
    return (s + "\0").encode("utf-16-le")


def _load_option(desc: str, path: bytes) -> bytes:
    return struct.pack("<IH", 1, len(path)) + _ucs2(desc) + path


_END = b"\x7f\xff\x04\x00"
_FV = bytes.fromhex("04061400") + bytes.fromhex("c9bdb87cebf8344faaea3ee4af6516a1")  # FvFile placeholder node
_DISK = (bytes.fromhex("02010c00d041030a00000000") + bytes.fromhex("01010600021f")  # PciRoot(0x0)/Pci(0x1F,0x2)
         + bytes.fromhex("03120a000000ffff0000"))  # Sata(0x0,0xFFFF,0x0)


def _vars():
    """(name, attributes, data) of the variables OVMF + grub-install leave on this VM."""
    g = EFI_GUID
    grub_path = (bytes.fromhex("04012a000f000000") + (262144).to_bytes(8, "little") + (227328).to_bytes(8, "little")
                 + bytes.fromhex("a1b2c3d4e5f60718293a4b5c6d7e8f90") + b"\x02\x02"
                 + b"\x04\x04" + (4 + len(_ucs2("\\EFI\\debian\\grubx64.efi"))).to_bytes(2, "little")
                 + _ucs2("\\EFI\\debian\\grubx64.efi") + _END)
    out = [
        (f"Boot0000-{g}", 7, _load_option("UiApp", _FV + _END)),
        (f"Boot0001-{g}", 7, _load_option("UEFI QEMU QEMU HARDDISK ", _DISK + _END)),
        (f"Boot0002-{g}", 7, _load_option("EFI Internal Shell", _FV + _END)),
        (f"Boot0003-{g}", 7, _load_option("debian", grub_path)),
        (f"BootCurrent-{g}", 6, b"\x03\x00"),
        (f"BootOrder-{g}", 7, b"\x03\x00\x01\x00\x00\x00\x02\x00"),
        (f"BootOptionSupport-{g}", 6, b"\x03\x00\x00\x00"),
        (f"Timeout-{g}", 7, b"\x00\x00"),
        (f"Lang-{g}", 7, b"eng\x00"),
        (f"PlatformLang-{g}", 7, b"en\x00"),
        (f"LangCodes-{g}", 6, b"engfra\x00"),
        (f"PlatformLangCodes-{g}", 6, b"en;fr;en-US;fr-FR\x00"),
        (f"OsIndicationsSupported-{g}", 6, b"\x45\x00\x00\x00\x00\x00\x00\x00"),
        (f"SecureBoot-{g}", 6, b"\x00"),
        (f"SetupMode-{g}", 6, b"\x01"),
        (f"ConIn-{g}", 7, bytes(46)),
        (f"ConOut-{g}", 7, bytes(70)),
        (f"ErrOut-{g}", 7, bytes(70)),
        (f"ConInDev-{g}", 6, bytes(46)),
        (f"ConOutDev-{g}", 6, bytes(70)),
        (f"ErrOutDev-{g}", 6, bytes(70)),
        (f"Key0000-{g}", 7, bytes(14)),
        (f"Key0001-{g}", 7, bytes(14)),
        ("MTC-eb704011-1402-11d3-8e77-00a0c969723b", 7, (9).to_bytes(4, "little")),
        ("VarErrorFlag-04b37fe8-f6ae-480b-bdd5-37d98c5e89aa", 7, b"\xff"),
        ("MemoryTypeInformation-4c19049f-4137-4dd3-9c10-8b97a83ffdfa", 7, bytes(64)),
        ("certdb-d9bee56e-75dc-49d9-b4d7-b534210f637a", 0x27, b"\x04\x00\x00\x00"),
        ("certdbv-d9bee56e-75dc-49d9-b4d7-b534210f637a", 0x27, b"\x04\x00\x00\x00"),
    ]
    return [(n, a, struct.pack("<I", a) + d) for n, a, d in out]


def _runtime_map():
    # (type, phys, pages, attribute): EfiRuntimeServicesCode/Data inside the reserved top-of-RAM block
    return [(5, 0x3ffdc000, 6, 0x800000000000000f), (6, 0x3ffe2000, 4, 0x800000000000000f),
            (6, 0x3fff0000, 16, 0x800000000000000f), (11, 0xffc00000, 1024, 0x8000000000000001)]


_EFI_FILES: dict = {}


def _build_efi(tree):
    from cowrie.commands import r17_lowlevel as L
    fw = L._at(tree, "/sys/firmware")
    if fw is None or L._child(fw, "efi") is not None:
        return
    from cowrie.commands.r12_proc import _boot_epoch
    b = float(_boot_epoch())
    efi = L._mk(fw, "efi", F.T_DIR, 0o40755, b + 0.3)
    files = {"fw_platform_size": ("64\n", 0o100444), "systab": (SYSTAB, 0o100400),
             "fw_vendor": ("0x3fff2018\n", 0o100400), "runtime": ("0x3fff0f18\n", 0o100400),
             "config_table": ("0x3fff1018\n", 0o100400)}
    for nm, (txt, md) in files.items():
        L._set_file(efi, nm, txt.encode(), b + 0.3)
        L._child(efi, nm)[A_MODE] = md
        _EFI_FILES[f"sys/firmware/efi/{nm}"] = txt.encode()
    rm = L._mk(efi, "runtime-map", F.T_DIR, 0o40755, b + 0.3)
    for i, (typ, phys, pages, attr) in enumerate(_runtime_map()):
        d = L._mk(rm, str(i), F.T_DIR, 0o40755, b + 0.3)
        vals = {"type": f"0x{typ:x}", "phys_addr": f"0x{phys:x}", "num_pages": f"0x{pages:x}",
                "attribute": f"0x{attr:x}", "virt_addr": f"0x{0xfffffffeff000000 + i * 0x40000:x}"}
        for nm, v in vals.items():
            L._set_file(d, nm, (v + "\n").encode(), b + 0.3)
            L._child(d, nm)[A_MODE] = 0o100400
            _EFI_FILES[f"sys/firmware/efi/runtime-map/{i}/{nm}"] = (v + "\n").encode()
    ev = L._mk(efi, "efivars", F.T_DIR, 0o40755, b + 0.9)
    for nm, attr, data in _vars():
        n = [nm, F.T_FILE, 0, 0, len(data), 0o100644, b + 0.9, data, None, None]
        ev[A_CONTENTS].append(n)
        _EFI_FILES[f"sys/firmware/efi/efivars/{nm}"] = data


def _fix_dmi_tree(tree):
    from cowrie.commands import r17_lowlevel as L
    d = L._at(tree, "/sys/devices/virtual/dmi/id")
    if d is None:
        return
    for nm, v in DMI.items():
        c = L._child(d, nm)
        if c is not None:
            c[A_CONTENTS] = (v + "\n").encode()
            c[A_REALFILE] = None
            c[A_SIZE] = 4096
    c = L._child(d, "uevent")
    if c is not None:
        c[A_CONTENTS] = f"MODALIAS={MODALIAS}\n".encode()
        c[A_REALFILE] = None
        c[A_SIZE] = 4096


def _patch_sys_contents():
    from cowrie.commands import r12_proc as R
    if getattr(R.sys_contents, "_r18", False):
        return
    o = R.sys_contents

    def sys_contents(p, pieces):
        try:
            name = pieces[-1]
            if "dmi" in pieces and "id" in pieces:
                if name in DMI:
                    return (DMI[name] + "\n").encode()
                if name == "uevent":
                    return f"MODALIAS={MODALIAS}\n".encode()
            path = "/".join(pieces)
            if path.startswith("sys/firmware/efi/") and path in _EFI_FILES:
                return _EFI_FILES[path]
        except Exception:
            pass
        return o(p, pieces)
    sys_contents._r18 = True
    R.sys_contents = sys_contents


EFIVARFS = ("/sys/firmware/efi/efivars", "efivarfs", "efivarfs", "rw,nosuid,nodev,noexec,relatime")


def _patch_mounts():
    from cowrie.commands import dfmount as dm
    from cowrie.commands import sysextra as sx
    line = "efivarfs on /sys/firmware/efi/efivars type efivarfs (rw,nosuid,nodev,noexec,relatime)\n"
    anchor = "pstore on /sys/fs/pstore type pstore (rw,nosuid,nodev,noexec,relatime)\n"
    if line not in dm.VIRT and anchor in dm.VIRT:
        dm.VIRT = dm.VIRT.replace(anchor, anchor + line)
    if not any(p[2] == EFIVARFS[0] for p in dm.PSEUDO):
        k = next((i for i, p in enumerate(dm.PSEUDO) if p[2] == "/sys/fs/pstore"), len(dm.PSEUDO) - 1)
        dm.PSEUDO.insert(k + 1, (dm.PSEUDO[k][0], "efivarfs", EFIVARFS[0], "efivarfs"))
    try:
        dm.PSEUDO_TYPES.add("efivarfs")
    except Exception:
        pass
    if not any(m[0] == EFIVARFS[0] for m in sx.MOUNTS):
        k = next((i for i, m in enumerate(sx.MOUNTS) if m[0] == "/sys/fs/pstore"), 0)
        sx.MOUNTS.insert(k + 1, EFIVARFS)
    if not any(u["name"] == "sys-firmware-efi-efivars.mount" for u in sx.UNITS):
        tpl = next((u for u in sx.UNITS if u["name"] == "sys-kernel-config.mount"), None)
        u = dict(tpl) if tpl else {}
        u.update(name="sys-firmware-efi-efivars.mount", desc="/sys/firmware/efi/efivars", kind="mount", active="active", sub="mounted", enabled="static",
                 preset="-", at=1, path="/proc/self/mountinfo", what="efivarfs", load="loaded", docs=[],
                 nofile=True)
        u.pop("dynamic", None)
        sx.UNITS.append(u)
    # an API mount of PID 1 (no unit file): not in list-unit-files
    C = sx.Command_systemctl
    if not getattr(C.v_list_unit_files, "_r18", False):
        o_luf = C.v_list_unit_files

        def v_list_unit_files(self, args):
            o_units = self.units
            self.units = lambda: [x for x in o_units() if not x.get("nofile")]
            try:
                return o_luf(self, args)
            finally:
                try:
                    del self.units
                except Exception:
                    pass
        v_list_unit_files._r18 = True
        C.v_list_unit_files = v_list_unit_files


def _patch_hostnamectl():
    from cowrie.commands import sysextra as sx
    C = sx.Command_hostnamectl
    if getattr(C.run, "_r18", False):
        return
    o = C.run

    def run(self):
        ow = self.write

        def write(s, *k, **kw):
            if isinstance(s, str) and OLD_VER in s:
                s = s.replace(OLD_VER, BIOS_VERSION)
            return ow(s, *k, **kw)
        self.write = write
        try:
            return o(self)
        finally:
            try:
                del self.write
            except Exception:
                pass
    run._r18 = True
    C.run = run


def _ds_identify() -> bytes:
    from cowrie.commands import sysextra as sx
    from cowrie.core.config import CowrieConfig
    krel = CowrieConfig.get("shell", "kernel_version", fallback="6.1.0-46-amd64")
    cmd = next(e[1] for e in sx.KERNEL_LOG if e[1].startswith("Command line: "))[len("Command line: "):]
    cmd = cmd.format(krel=krel, rootuuid=sx.Base.FS_UUIDS["sda1"])
    return ("[up 2.01s] ds-identify\npolicy loaded: mode=search report=false found=all maybe=all notfound=disabled\n"
            "/etc/cloud/cloud.cfg.d/90-oci.cfg set datasource_list: [ Oracle, None ]\n"
            "DMI_PRODUCT_NAME=Standard PC (Q35 + ICH9, 2009)\nDMI_SYS_VENDOR=QEMU\nDMI_PRODUCT_SERIAL=\n"
            "DMI_PRODUCT_UUID=\nPID_1_PRODUCT_NAME=unavailable\nDMI_CHASSIS_ASSET_TAG=OracleCloud.com\n"
            "FS_LABELS=UEFI,backup\nISO9660_DEVS=\n"
            f"KERNEL_CMDLINE={cmd}\nVIRT=kvm\nUNAME_KERNEL_NAME=Linux\nUNAME_MACHINE=x86_64\nDSNAME=\n"
            "DSLIST=Oracle None\nMODE=search\nON_FOUND=all\nON_MAYBE=all\nON_NOTFOUND=disabled\npid=223 ppid=209\n"
            "is_container=false\nsingle entry in datasource_list (Oracle None) use that.\n[up 2.09s] returning 0\n"
            ).encode()


def _install_ds_identify(tree):
    from cowrie.commands import r16_filecontent as FC
    from cowrie.commands import r17_lowlevel as L
    n = L._at(tree, "/run/cloud-init/ds-identify.log")
    if n is not None:
        FC._set_real(n, "/run/cloud-init/ds-identify.log", _ds_identify)


# ============================================================================== install
def _install():
    try:
        from cowrie.core import honeyfs
        tree = honeyfs.get_tree()
    except Exception:
        tree = None
    steps = [_install_noise, _fix_klog, _patch_sys_contents, _patch_mounts, _patch_hostnamectl]
    for f in steps:
        try:
            f()
        except Exception as e:
            _log(f"{f.__name__} {e!r}")
    if tree is not None:
        for f in (_fix_dmi_tree, _build_efi, _install_ds_identify):
            try:
                f(tree)
            except Exception as e:
                _log(f"{f.__name__} {e!r}")


_install()
try:
    from twisted.internet import reactor

    reactor.callWhenRunning(_install)
except Exception:
    pass
