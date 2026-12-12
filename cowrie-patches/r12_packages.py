# lab realism patch, round 12 (2026-12-10): COWRIE-BUILTINS + PACKAGES (sweep-10 #9-17, #69-74).
# Stock Cowrie command emulations that no Debian 12 box has, and the package database vs the filesystem:
#  * netstat / iptables / yum / ftpget / tftp are not installed here -> bash's "command not found" (dropped from the
#    merged command table once the reactor runs, like pyperl drops `python`). busybox IS installed now (dpkg status,
#    /bin/busybox, Debian 1:1.35.0-4+b3 banner), so the Mirai-style `/bin/busybox wget|tftp|ftpget` droppers still run.
#  * apt / apt-get = apt 2.6.1: lock errors for non-root, real option parsing, -s simulation (Inst/Conf lines),
#    apt list/search/show/policy, --version, update/upgrade/install/remove as root (session-local dpkg status).
#  * man-db works: man (groff-ish renderer of the real pages in /usr/share/man), whatis, apropos, manpath, and the
#    man-db binaries dpkg lists exist. netcat: /usr/bin/nc -> /etc/alternatives/nc -> /bin/nc.openbsd, local connects
#    answer like OpenBSD nc. cloud-init / unattended-upgrades python deps are installed (dpkg + dist-packages + import).
#  * curl -V reports the system OpenSSL (= libssl3, openssl version, ssh -V) and the dpkg revision.
# Installed as src/cowrie/commands/r12_packages.py (late in command_modules, before netfw).
from __future__ import annotations

import fnmatch
import getopt
import gzip
import hashlib
import os
import posixpath
import random
import re
import time

from twisted.internet import reactor

from cowrie.core.config import CowrieConfig
from cowrie.shell import fs as F
from cowrie.commands import binstubs as BS
from cowrie.commands import sysextra as SX
from cowrie.commands.binstubs import B, stdout_tty, term_size

commands: dict = {}

DEB_HTTPS = "https://deb.debian.org/debian"
DEB_SEC_HTTPS = "https://deb.debian.org/debian-security"
SSL_VER = "3.0.20"
PKG_MTIME = 1742026320  # = build_fs IMAGE (2025-03-15 08:12 UTC): the cloud image's install time


def _reg(cls, names, dirs=("/usr/bin", "/bin")):
    for n in names:
        commands[n] = cls
        for d in dirs:
            commands[f"{d}/{n}"] = cls


def _reg_sbin(cls, names):
    for n in names:
        commands[f"/usr/sbin/{n}"] = cls
        commands[f"/sbin/{n}"] = cls


# =============================================================================================== package data
# python deps of cloud-init 22.4.2 / unattended-upgrades that a Debian 12 cloud image has (sweep-10 #71)
# name, version, arch, source, installed-size, depends, description, dist-packages entries
PYPKGS = [
    ("libyaml-0-2", "0.2.5-1", "amd64", "libyaml", 155, "libc6 (>= 2.14)", "Fast YAML 1.1 parser and emitter library",
     ["/usr/lib/x86_64-linux-gnu/libyaml-0.so.2.0.9:137232", "@/usr/lib/x86_64-linux-gnu/libyaml-0.so.2=libyaml-0.so.2.0.9"]),
    ("python3-yaml", "6.0-3+b2", "amd64", "pyyaml (6.0-3)", 727,
     "python3 (<< 3.12), python3 (>= 3.11~), python3:any, libc6 (>= 2.14), libyaml-0-2",
     "YAML parser and emitter for Python3",
     ["yaml:__init__ composer constructor cyaml dumper emitter error events loader nodes parser reader representer "
      "resolver scanner serializer tokens", "yaml/_yaml.cpython-311-x86_64-linux-gnu.so:1194576", "egg:PyYAML-6.0:yaml"]),
    ("python3-six", "1.16.0-4", "all", "six", 61, "python3:any", "Python 2 and 3 compatibility library",
     ["six.py:34549", "egg:six-1.16.0:six"]),
    ("python3-certifi", "2022.9.24-1", "all", "python-certifi", 30, "ca-certificates, python3:any",
     "root certificates for validating SSL certs and verifying TLS hosts (python3)",
     ["certifi:__init__ __main__ core", "egg:certifi-2022.9.24:certifi"]),
    ("python3-chardet", "5.1.0+dfsg-2", "all", "chardet", 1024, "python3-pkg-resources, python3:any",
     "Universal Character Encoding Detector (Python3)",
     ["chardet:__init__ big5freq big5prober chardistribution charsetgroupprober charsetprober codingstatemachine "
      "cp949prober enums escprober eucjpprober euckrprober gb2312prober hebrewprober jpcntx langbulgarianmodel "
      "latin1prober mbcharsetprober sbcharsetprober sjisprober universaldetector utf8prober version",
      "egg:chardet-5.1.0:chardet"]),
    ("python3-charset-normalizer", "3.0.1-2", "all", "charset-normalizer", 251, "python3:any",
     "charset, encoding and language detection (Python 3)",
     ["charset_normalizer:__init__ api cd constant legacy md models utils version",
      "egg:charset_normalizer-3.0.1:charset_normalizer"]),
    ("python3-idna", "3.3-1+deb12u1", "all", "python-idna", 395, "python3:any", "Python IDNA2008 (RFC 5891) handling (Python 3)",
     ["idna:__init__ codec compat core idnadata intranges package_data uts46data", "egg:idna-3.3:idna"]),
    ("python3-urllib3", "1.26.12-1+deb12u1", "all", "python-urllib3", 474, "ca-certificates, python3-six, python3:any",
     "HTTP library with thread-safe connection pooling for Python3",
     ["urllib3:__init__ _collections _version connection connectionpool exceptions fields filepost poolmanager request "
      "response", "egg:urllib3-1.26.12:urllib3"]),
    ("python3-requests", "2.28.1+dfsg-1", "all", "requests", 219,
     "python3-certifi, python3-charset-normalizer, python3-idna, python3-urllib3 (>= 1.21.1), python3:any, ca-certificates, python3-chardet (>= 3.0.2)",
     "elegant and simple HTTP library for Python3, built for human beings",
     ["requests:__init__ __version__ _internal_utils adapters api auth certs compat cookies exceptions help hooks models "
      "packages sessions status_codes structures utils", "egg:requests-2.28.1:requests"]),
    ("python3-markupsafe", "2.1.2-1+b1", "amd64", "markupsafe (2.1.2-1)", 48,
     "python3 (<< 3.12), python3 (>= 3.11~), python3:any, libc6 (>= 2.4)", "HTML/XHTML/XML string library",
     ["markupsafe:__init__ _native", "markupsafe/_speedups.cpython-311-x86_64-linux-gnu.so:19264",
      "egg:MarkupSafe-2.1.2:markupsafe"]),
    ("python3-jinja2", "3.1.2-1+deb12u1", "all", "jinja2", 922, "python3-markupsafe (>= 2.0), python3:any",
     "small but fast and easy to use stand-alone template engine",
     ["jinja2:__init__ _identifier async_utils bccache compiler constants debug defaults environment exceptions ext "
      "filters idtracking lexer loaders meta nativetypes nodes optimizer parser runtime sandbox tests utils visitor",
      "egg:Jinja2-3.1.2:jinja2"]),
    ("python3-configobj", "5.0.8-1", "all", "configobj", 160, "python3-six, python3:any",
     "simple but powerful config file reader and writer for Python 3",
     ["configobj:__init__ _version validate", "validate.py:1384", "egg:configobj-5.0.8:configobj"]),
    ("python3-jsonpointer", "2.3-2", "all", "python-json-pointer", 32, "python3:any", "resolve JSON pointers - Python 3.x",
     ["jsonpointer.py:9944", "egg:jsonpointer-2.3:jsonpointer"]),
    ("python3-jsonpatch", "1.32-2", "all", "python-json-patch", 41, "python3-jsonpointer, python3:any",
     "library to apply JSON patches - Python 3.x", ["jsonpatch.py:28767", "egg:jsonpatch-1.32:jsonpatch"]),
    ("python3-attr", "22.2.0-1", "all", "python-attrs", 255, "python3:any", "Attributes without boilerplate (Python 3)",
     ["attr:__init__ _cmp _compat _config _funcs _make _next_gen _version_info converters exceptions filters setters "
      "validators", "attrs:__init__ converters exceptions filters setters validators", "egg:attrs-22.2.0:attr"]),
    ("python3-pyrsistent", "0.18.1-1+b3", "amd64", "pyrsistent (0.18.1-1)", 342,
     "python3 (<< 3.12), python3 (>= 3.11~), python3:any, libc6 (>= 2.14)",
     "persistent/functional/immutable data structures for Python",
     ["pyrsistent:__init__ _checked_types _field_common _helpers _immutable _pbag _pclass _pdeque _plist _pmap "
      "_precord _pset _pvector _toolz _transformations typing", "_pyrsistent_version.py:23",
      "pvectorc.cpython-311-x86_64-linux-gnu.so:51400", "egg:pyrsistent-0.18.1:pyrsistent"]),
    ("python3-jsonschema", "4.10.3-1", "all", "python-jsonschema", 457, "python3-attr, python3-pyrsistent, python3:any",
     "An(other) implementation of JSON Schema (Draft 3, 4, 6, 7, 2019-09, 2020-12)",
     ["jsonschema:__init__ __main__ _format _legacy_validators _types _utils _validators cli exceptions protocols "
      "validators", "egg:jsonschema-4.10.3:jsonschema"]),
    ("python3-netifaces", "0.11.0-2+b1", "amd64", "netifaces (0.11.0-2)", 46,
     "python3 (<< 3.12), python3 (>= 3.11~), python3:any, libc6 (>= 2.4)", "portable network interface information - Python 3.x",
     ["netifaces.cpython-311-x86_64-linux-gnu.so:27104", "egg:netifaces-0.11.0:netifaces"]),
    ("python3-blinker", "1.5-1", "all", "blinker", 52, "python3:any",
     "fast, simple object-to-object and broadcast signaling library", ["blinker:__init__ _saferef _utilities base",
                                                                       "egg:blinker-1.5:blinker"]),
    ("python3-cffi-backend", "1.15.1-5+b1", "amd64", "python-cffi (1.15.1-5)", 192,
     "python3 (<< 3.12), python3 (>= 3.11~), python3:any, libc6 (>= 2.14), libffi8 (>= 3.4)",
     "Foreign Function Interface for Python 3 calling C code - runtime",
     ["_cffi_backend.cpython-311-x86_64-linux-gnu.so:194488"]),
    ("python3-cryptography", "38.0.4-3+deb12u1", "amd64", "python-cryptography", 2051,
     "python3 (<< 3.12), python3 (>= 3.11~), python3-cffi-backend-api-min (<= 9729), python3-cffi-backend-api-max (>= 9729), "
     "python3:any, libc6 (>= 2.34), libgcc-s1 (>= 4.2), libssl3 (>= 3.0.0)",
     "Python library exposing cryptographic recipes and primitives (Python 3)",
     ["cryptography:__init__ __about__ exceptions fernet utils", "cryptography/hazmat:__init__ _oid",
      "cryptography/hazmat/bindings/_rust.abi3.so:4383808", "egg:cryptography-38.0.4:cryptography"]),
    ("python3-jwt", "2.6.0-1", "all", "pyjwt", 77, "python3:any", "Python 3 implementation of JSON Web Token",
     ["jwt:__init__ algorithms api_jwk api_jws api_jwt exceptions help jwk_set_cache jwks_client types utils",
      "egg:PyJWT-2.6.0:jwt"]),
    ("python3-oauthlib", "3.2.2-1", "all", "python-oauthlib", 580, "python3-blinker, python3-cryptography, python3-jwt, python3:any",
     "generic, spec-compliant implementation of OAuth for Python3",
     ["oauthlib:__init__ common signals uri_validate", "egg:oauthlib-3.2.2:oauthlib"]),
    ("python3-serial", "3.5-1.1", "all", "pyserial", 478, "python3:any",
     "pyserial - module encapsulating access for the serial port",
     ["serial:__init__ rfc2217 rs485 serialposix serialutil win32", "egg:pyserial-3.5:serial"]),
    ("python-apt-common", "2.6.0", "all", "python-apt", 254, "", "Python interface to libapt-pkg (locales)",
     ["/usr/share/python-apt/templates/Debian.info:3241", "/usr/share/python-apt/templates/Debian.mirrors:6409"]),
    ("distro-info-data", "0.58+deb12u5", "all", "distro-info-data", 21, "",
     "information about the distributions' releases (data files)",
     ["/usr/share/distro-info/debian.csv:3156", "/usr/share/distro-info/ubuntu.csv:4378"]),
    ("python3-distro-info", "1.5+deb12u1", "all", "distro-info", 46, "distro-info-data (>= 0.46), python3:any",
     "information about distributions' releases (Python 3 module)", ["distro_info.py:13542",
                                                                   "egg:distro_info-1.5:distro_info"]),
    ("python3-apt", "2.6.0", "amd64", "python-apt", 731,
     "python3 (<< 3.12), python3 (>= 3.11~), python3:any, libapt-pkg6.0 (>= 2.6.1), libc6 (>= 2.14), libgcc-s1 (>= 3.0), "
     "libstdc++6 (>= 11), python-apt-common, distro-info-data",
     "Python 3 interface to libapt-pkg",
     ["apt:__init__ auth cache cdrom debfile package progress utils", "apt/progress:__init__ base text",
      "aptsources:__init__ distinfo distro sourceslist",
      "apt_pkg.cpython-311-x86_64-linux-gnu.so:351792", "apt_inst.cpython-311-x86_64-linux-gnu.so:56912",
      "apt_pkg.pyi:13021", "apt_inst.pyi:1964", "egg:python_apt-2.6.0:apt"]),
    ("python3-dbus", "1.3.2-4+b1", "amd64", "dbus-python (1.3.2-4)", 539,
     "python3 (<< 3.12), python3 (>= 3.11~), python3:any, libc6 (>= 2.14), libdbus-1-3 (>= 1.9.14), libglib2.0-0 (>= 2.16.0)",
     "simple interprocess messaging system (Python 3 interface)",
     ["dbus:__init__ _compat _dbus _expat_introspect_parser bus connection decorators exceptions gi_service lowlevel "
      "proxies server service types", "dbus/mainloop:__init__ glib",
      "_dbus_bindings.cpython-311-x86_64-linux-gnu.so:167520", "_dbus_glib_bindings.cpython-311-x86_64-linux-gnu.so:14976",
      "egg:dbus_python-1.3.2:dbus"]),
]

# python parts of installed packages (cloud-init 22.4.2's cloudinit/, debconf's debconf.py)
_CI = ("__init__ atomic_helper apport cloud dmi event features gpg helpers importer log netinfo persistence "
       "registry safeyaml settings signal_handler simpletable ssh_util stages subp templater temp_utils type_utils "
       "url_helper user_data util version")
EXTRA_PY = {
    "cloud-init": ["cloudinit:" + _CI,
                   "cloudinit/cmd:__init__ clean cloud_id main query status",
                   "cloudinit/cmd/devel:__init__ hotplug_hook logs make_mime net_convert parser render",
                   "cloudinit/config:__init__ cc_apt_configure cc_bootcmd cc_ca_certs cc_disk_setup cc_growpart "
                   "cc_grub_dpkg cc_keys_to_console cc_locale cc_mounts cc_ntp cc_package_update_upgrade_install "
                   "cc_resizefs cc_rsyslog cc_runcmd cc_scripts_per_boot cc_scripts_user cc_set_hostname "
                   "cc_set_passwords cc_ssh cc_ssh_authkey_fingerprints cc_timezone cc_update_etc_hosts "
                   "cc_update_hostname cc_users_groups cc_write_files modules schema",
                   "cloudinit/distros:__init__ debian networking ug_util",
                   "cloudinit/net:__init__ activators dhcp eni ephemeral netplan network_state networkd renderer "
                   "renderers sysconfig",
                   "cloudinit/sources:__init__ DataSourceConfigDrive DataSourceNoCloud DataSourceNone "
                   "DataSourceOpenStack DataSourceOracle",
                   "cloudinit/sources/helpers:__init__ openstack",
                   "cloudinit/handlers:__init__ boot_hook cloud_config jinja_template shell_script "
                   "shell_script_by_frequency",
                   "cloudinit/reporting:__init__ events handlers",
                   "cloudinit/analyze:__init__ dump show",
                   "cloudinit/mergers:__init__ m_dict m_list m_str",
                   "cloudinit/filters:__init__ launch_index",
                   "egg:cloud_init-22.4.2:cloudinit"],
    "debconf": ["debconf.py:6247"],
}

BUSYBOX = ("busybox", "1:1.35.0-4+b3", "amd64", "busybox (1:1.35.0-4)", 798, "libc6 (>= 2.34), libresolv-wrapper?",
           "Tiny utilities for small and embedded systems")
BUSYBOX_VER = "BusyBox v1.35.0 (Debian 1:1.35.0-4+b3) multi-call binary."
BUSYBOX_APPLETS = (
    "[ [[ acpid adjtimex ar arch arp arping ascii ash awk base32 base64 basename bc blkdiscard blkid blockdev brctl "
    "bunzip2 busybox bzcat bzip2 cal cat chgrp chmod chown chroot chvt clear cmp cp cpio crc32 cttyhack cut date dc dd "
    "deallocvt depmod devmem df diff dirname dmesg dnsdomainname dos2unix dpkg dpkg-deb du dumpkmap dumpleases echo ed "
    "egrep env expand expr factor fallocate false fatattr fdisk fgrep find findfs fold free freeramdisk fsfreeze fstrim "
    "ftpget ftpput getopt getty grep groups gunzip gzip halt head hexdump hostid hostname httpd hwclock i2cdetect "
    "i2cdump i2cget i2cset i2ctransfer id ifconfig ifdown ifup init insmod ionice ip ipcalc ipneigh kill killall klogd "
    "last less link linux32 linux64 linuxrc ln loadfont loadkmap logger login logname logread losetup ls lsmod lsscsi "
    "lzcat lzma lzop md5sum mdev microcom mim mkdir mkdosfs mke2fs mkfifo mknod mkpasswd mkswap mktemp modinfo modprobe "
    "more mount mt mv nameif nbd-client nc netstat nl nologin nproc nsenter nslookup nuke od openvt partprobe paste "
    "patch pidof ping ping6 pivot_root poweroff printf ps pwd rdate readlink realpath reboot renice reset resume rev rm "
    "rmdir rmmod route rpm rpm2cpio run-init run-parts sed seq setkeycodes setpriv setsid sh sha1sum sha256sum sha3sum "
    "sha512sum shred shuf sleep sort ssl_client start-stop-daemon stat static-sh strings stty su svc svok swapoff swapon "
    "switch_root sync sysctl syslogd tac tail tar taskset tc tee telnet telnetd test tftp time timeout top touch tr "
    "traceroute traceroute6 true truncate ts tty tunctl ubirename udhcpc udhcpc6 udhcpd uevent umount uname uncompress "
    "unexpand uniq unix2dos unlink unlzma unshare unxz unzip uptime usleep uudecode uuencode vconfig vi w watch "
    "watchdog wc wget which who whoami xargs xxd xz xzcat yes zcat").split()

# apt's view of the archive for packages that are NOT installed (bookworm 12.x). name: (version, arch, download kB,
# installed kB, depends, recommends, suggests, binaries, description)
UNIVERSE_TXT = """
nmap|7.93+dfsg1-1|amd64|1893|4571|libblas3,liblinear4,liblua5.3-0,libpcap0.8,libssh2-1,nmap-common|nmap-common|ncat,ndiff,zenmap|nmap|The Network Mapper
nmap-common|7.93+dfsg1-1|all|4012|21360|||liblinear-tools,liblinear-dev||Architecture independent files for nmap
libblas3|3.11.0-2|amd64|149|1015||||Basic Linear Algebra Reference implementations, shared library
liblinear4|2.3.0+dfsg-5|amd64|42|117|libblas3|||Library for Large Linear Classification
liblua5.3-0|5.3.6-2|amd64|123|448||||Shared library for the Lua interpreter version 5.3
libpcap0.8|1.10.3-1|amd64|157|409|libdbus-1-3,libibverbs1|||system interface for user-level packet capture
libibverbs1|44.0-2|amd64|60|185|libnl-3-200,libnl-route-3-200|ibverbs-providers||Library for direct userspace use of RDMA (InfiniBand/iWARP)
ibverbs-providers|44.0-2|amd64|337|1283|libibverbs1||||User space provider drivers for libibverbs
libnl-3-200|3.7.0-0.2+b1|amd64|63|174||||library for dealing with netlink sockets
libnl-route-3-200|3.7.0-0.2+b1|amd64|185|695|libnl-3-200|||library for dealing with netlink sockets - route interface
ncat|7.93+dfsg1-1|amd64|441|961|liblua5.3-0,libpcap0.8|||ncat|NMAP netcat reimplementation
net-tools|2.10-0.1|amd64|243|1015||||NET-3 networking toolkit
iptables|1.8.9-2|amd64|380|2721|libip4tc2,libip6tc2,libxtables12,netbase,libnetfilter-conntrack3,libnfnetlink0,libnftnl11|nftables|firewalld,kmod|iptables,ip6tables,iptables-save,iptables-restore,ip6tables-save,ip6tables-restore,xtables-nft-multi,xtables-legacy-multi|administration tools for packet filtering and NAT
libip4tc2|1.8.9-2|amd64|19|66||||netfilter libip4tc library
libip6tc2|1.8.9-2|amd64|19|66||||netfilter libip6tc library
libxtables12|1.8.9-2|amd64|30|94||||netfilter xtables library
libnetfilter-conntrack3|1.0.9-3|amd64|40|119|libnfnetlink0|||Netfilter netlink-conntrack library
libnfnetlink0|1.0.2-2|amd64|15|54||||Netfilter netlink library
libnftnl11|1.2.4-2|amd64|61|225||||Netfilter nftables userspace API library
nftables|1.0.6-2+deb12u2|amd64|70|182|libnftables1||firewalld|nft|Program to control packet filtering rules by Netfilter project
libnftables1|1.0.6-2+deb12u2|amd64|299|1032|libjansson4,libnftnl11,libxtables12|||Netfilter nftables high level userspace API library
libjansson4|2.14-2|amd64|40|97||||C library for encoding, decoding and manipulating JSON data
git|1:2.39.5-0+deb12u2|amd64|7260|39125|git-man,liberror-perl,libcurl3-gnutls,patch|less,ssh-client|gettext-base,git-daemon-run,git-doc,git-email,git-gui,gitk,gitweb,git-cvs,git-mediawiki,git-svn|git,git-shell,git-receive-pack,git-upload-archive,git-upload-pack|fast, scalable, distributed revision control system
git-man|1:2.39.5-0+deb12u2|all|2051|12083||||fast, scalable, distributed revision control system (manual pages)
liberror-perl|0.17029-2|all|29|67||||Perl module for error/exception handling in an OO-ish way
libcurl3-gnutls|7.88.1-10+deb12u15|amd64|384|1036||||easy-to-use client-side URL transfer library (GnuTLS flavour)
patch|2.7.6-7|amd64|128|240|||ed,diffutils-doc|patch|Apply a diff file to an original
make|4.3-4.1|amd64|396|1203|||make-doc|make,make-first-existing-target|utility for directing compilation
gcc|4:12.2.0-3|amd64|5|36|cpp,gcc-12|libc6-dev|gcc-multilib,autoconf,automake,libtool,flex,bison,gcc-doc|gcc,gcc-ar,gcc-nm,gcc-ranlib,c89,c99,cc|GNU C compiler
gcc-12|12.2.0-14+deb12u1|amd64|19306|67913|cpp-12,libcc1-0,binutils,libgcc-12-dev,libisl23,libmpc3,libmpfr6|libc6-dev|gcc-12-multilib,gcc-12-doc,gcc-12-locales|gcc-12,gcc-ar-12,gcc-nm-12,gcc-ranlib-12,x86_64-linux-gnu-gcc-12|GNU C compiler
cpp|4:12.2.0-3|amd64|7|29|cpp-12|||cpp|GNU C preprocessor (cpp)
cpp-12|12.2.0-14+deb12u1|amd64|9768|30174|libisl23,libmpc3,libmpfr6||gcc-12-locales,cpp-12-doc|cpp-12|GNU C preprocessor
libcc1-0|12.2.0-14+deb12u1|amd64|41|142||||GCC cc1 plugin for GDB
libgcc-12-dev|12.2.0-14+deb12u1|amd64|2437|11009|libasan8,libatomic1,libgomp1,libitm1,liblsan0,libquadmath0,libtsan2,libubsan1|||GCC support library (development files)
libasan8|12.2.0-14+deb12u1|amd64|2193|8133||||AddressSanitizer -- a fast memory error detector
libatomic1|12.2.0-14+deb12u1|amd64|9|43||||support library providing __atomic built-in functions
libgomp1|12.2.0-14+deb12u1|amd64|116|338||||GCC OpenMP (GOMP) support library
libitm1|12.2.0-14+deb12u1|amd64|26|113||||GNU Transactional Memory Library
liblsan0|12.2.0-14+deb12u1|amd64|969|3128||||LeakSanitizer -- a memory leak detector (runtime)
libquadmath0|12.2.0-14+deb12u1|amd64|145|287||||GCC Quad-Precision Math Library
libtsan2|12.2.0-14+deb12u1|amd64|2196|8125||||ThreadSanitizer -- a Valgrind-based detector of data races (runtime)
libubsan1|12.2.0-14+deb12u1|amd64|883|2845||||UBSan -- undefined behaviour sanitizer (runtime)
binutils|2.40-2|amd64|65|94|binutils-common,libbinutils,binutils-x86-64-linux-gnu||binutils-doc,gprofng-gui|ld,as,ar,nm,objdump,objcopy,readelf,strip,ranlib,size,strings,addr2line,c++filt,elfedit,gprof,ld.bfd,ld.gold|GNU assembler, linker and binary utilities
binutils-common|2.40-2|amd64|2487|11795||||Common files for the GNU assembler, linker and binary utilities
libbinutils|2.40-2|amd64|572|2462|binutils-common,libctf-nobfd0,libctf0,libgprofng0,libjansson4|||GNU binary utilities (private shared library)
libctf-nobfd0|2.40-2|amd64|153|375||||Compact C Type Format library (runtime, no BFD dependency)
libctf0|2.40-2|amd64|89|205||||Compact C Type Format library (runtime, BFD dependency)
libgprofng0|2.40-2|amd64|808|3807||||GNU Next Generation profiler (runtime library)
binutils-x86-64-linux-gnu|2.40-2|amd64|2246|10726|binutils-common,libbinutils|||GNU binary utilities, for x86-64-linux-gnu target
libisl23|0.25-1.1|amd64|676|3616||||manipulating sets and relations of integer points bounded by linear constraints
libmpc3|1.3.1-1|amd64|51|130|libmpfr6|||multiple precision complex floating-point library
libmpfr6|4.2.0-1|amd64|701|1340||||multiple precision floating-point computation
libc6-dev|2.36-9+deb12u14|amd64|1903|12443|libc-dev-bin,linux-libc-dev,libcrypt-dev,libnsl-dev,rpcsvc-proto|manpages-dev|glibc-doc|ldd|GNU C Library: Development Libraries and Header Files
libc-dev-bin|2.36-9+deb12u14|amd64|47|138|||manpages-dev|gencat,sotruss,sprof|GNU C Library: Development binaries
linux-libc-dev|6.1.172-1|amd64|2189|10512||||Linux support headers for userspace development
libcrypt-dev|1:4.4.33-2|amd64|118|318||||libcrypt development files
libnsl-dev|1.3.0-2|amd64|66|333|libtirpc-dev|||libnsl development files
libtirpc-dev|1.3.3+ds-1|amd64|191|959||||transport-independent RPC library - development files
rpcsvc-proto|1.4.3-1|amd64|63|212|||rpcgen|rpcgen|RPC protocol compiler and definitions
manpages-dev|6.03-2|all|2030|3994||||Manual pages about using GNU/Linux for development
build-essential|12.9|amd64|7|20|libc6-dev,gcc,g++,make,dpkg-dev||||Informational list of build-essential packages
g++|4:12.2.0-3|amd64|1356|14|cpp,gcc,g++-12|||c++,g++|GNU C++ compiler
g++-12|12.2.0-14+deb12u1|amd64|10712|36662|gcc-12,libstdc++-12-dev||g++-12-multilib,gcc-12-doc|g++-12|GNU C++ compiler
libstdc++-12-dev|12.2.0-14+deb12u1|amd64|2047|18914|libgcc-12-dev,libc6-dev|||GNU Standard C++ Library v3 (development files)
dpkg-dev|1.21.22|all|1353|3386|libdpkg-perl,binutils,bzip2,make,patch,xz-utils|fakeroot,gnupg,libalgorithm-merge-perl|debian-keyring|dpkg-buildpackage,dpkg-source,dpkg-shlibdeps,dpkg-genchanges,dpkg-architecture|Debian package development tools
libdpkg-perl|1.21.22|all|1607|7135|perl||||Dpkg perl modules
bzip2|1.0.8-5+b1|amd64|49|113|||bzip2-doc|bzip2,bunzip2,bzcat|high-quality block-sorting file compressor - utilities
screen|4.9.0-4|amd64|629|1056|libutempter0||byobu,screenie,iselect,ncurses-term|screen|terminal multiplexer with VT100/ANSI terminal emulation
libutempter0|1.2.1-3|amd64|9|43||||privileged helper for utmp/wtmp updates (runtime)
nano|7.2-1+deb12u1|amd64|690|2802|||hunspell|nano,rnano|small, friendly text editor inspired by Pico
zip|3.0-13|amd64|230|634|||||zip,zipcloak,zipnote,zipsplit|Archiver for .zip files
unzip|6.0-28|amd64|166|529|||zip|unzip,funzip,unzipsfx,zipinfo,zipgrep|De-archiver for .zip files
socat|1.7.4.4-2|amd64|375|1453|||netcat-openbsd|socat,filan,procan|multipurpose relay for bidirectional data transfer
netcat-traditional|1.10-47|amd64|67|159|||||nc.traditional|TCP/IP swiss army knife
tcpdump|4.99.3-1|amd64|481|1259|libpcap0.8||apparmor|tcpdump|command-line network traffic analyzer
masscan|2:1.3.2+ds1-1|amd64|283|739|libpcap0.8|||masscan|TCP port scanner
hping3|3.a2.ds2-10|amd64|99|294|libpcap0.8,libtcl8.6|||hping3|Active Network Smashing Tool
libtcl8.6|8.6.13+dfsg-2|amd64|1033|4029||||Tcl (the Tool Command Language) v8.6 - run-time library files
sshpass|1.09-1|amd64|13|34||||sshpass|Non-interactive ssh password authentication
tor|0.4.7.16-1|amd64|1915|6025|libevent-2.1-7,torsocks|tor-geoipdb|mixmaster,torbrowser-launcher,apparmor-utils,nyx,obfs4proxy|tor,tor-gencert,tor-resolve,torify|anonymizing overlay network for TCP
tor-geoipdb|0.4.7.16-1|all|1438|11393||||GeoIP database for Tor
torsocks|2.4.0-1|amd64|61|212||||torsocks|use SOCKS-friendly applications with Tor
libevent-2.1-7|2.1.12-stable-8|amd64|181|459||||Asynchronous event notification library
proxychains4|4.16-2|amd64|17|53|libproxychains4|||proxychains4,proxychains4-daemon|redirect connections through socks/http proxies (proxychains-ng)
libproxychains4|4.16-2|amd64|31|95||||runtime shared library for proxychains-ng
python3-pip|23.0.1+dfsg-1|all|1325|6950|ca-certificates,python3-distutils,python3-setuptools,python3-wheel,python3-lib2to3|build-essential,python3-dev||pip,pip3,pip3.11|Python package installer
python3-setuptools|66.1.1-1+deb12u1|all|522|2665|python3-pkg-resources|python3-distutils|python-setuptools-doc||Python3 Distutils Enhancements
python3-pkg-resources|66.1.1-1+deb12u1|all|296|1222||||Package Discovery and Resource Access using pkg_resources
python3-wheel|0.38.4-2|all|30|146|||||wheel|built-package format for Python
python3-distutils|3.11.2-3|all|131|832|python3-lib2to3|||Python distutils module
python3-lib2to3|3.11.2-3|all|76|409||||Interactive high-level object-oriented language (lib2to3)
python3-dev|3.11.2-1+b1|amd64|26|33|python3.11-dev,libpython3-dev|||header files and a static library for Python (default)
python3.11-dev|3.11.2-6+deb12u8|amd64|509|1817|libpython3.11-dev|||Header files and a static library for Python (v3.11)
libpython3.11-dev|3.11.2-6+deb12u8|amd64|4741|22735||||Header files and a static library for Python (v3.11)
libpython3-dev|3.11.2-1+b1|amd64|9|19|libpython3.11-dev|||header files and a static library for Python (default)
john|1.9.0-2|amd64|245|633|john-data|||john,mailer,unafs,unique,unshadow|active password cracking tool
john-data|1.9.0-2|all|4300|14138||||active password cracking tool - character sets
telnet|0.17+2.4-2+deb12u1|all|20|65|inetutils-telnet||||transitional dummy package for inetutils-telnet default switch
inetutils-telnet|2:2.4-2+deb12u1|amd64|128|286||||telnet,inetutils-telnet|telnet client
tftp-hpa|5.2+20150808-1.4|amd64|20|66||||tftp|HPA's tftp client
whois|5.5.17|amd64|76|380||||whois,mkpasswd|intelligent WHOIS client
traceroute|1:2.1.2-1|amd64|59|179||||traceroute,traceroute6,traceproto,tcptraceroute.db,lft.db|Traces the route taken by packets over an IPv4/IPv6 network
mtr-tiny|0.95-1|amd64|59|165||||mtr,mtr-packet|Full screen ncurses traceroute tool
strace|6.1-0.1|amd64|1270|2719||||strace,strace-log-merge|System call tracer
p7zip-full|16.02+dfsg-8|amd64|1103|4664|p7zip|||7z,7za|7z and 7za file archivers with high compression ratio
p7zip|16.02+dfsg-8|amd64|365|1037||||7zr,p7zip|7zr file archiver with high compression ratio
iftop|1.0~pre4-9|amd64|42|108|libpcap0.8|||iftop|displays bandwidth usage information on an network interface
nload|0.7.4-2+b1|amd64|43|112||||nload|realtime console network usage monitor
ufw|0.36.2-1|all|168|880|iptables,ucf|rsyslog||ufw|program for managing a Netfilter firewall
ftp|20230507-2|all|56|58|tnftp||||dummy transitional package for tnftp
tnftp|20230507-2|amd64|126|273||||tnftp,ftp|enhanced ftp client
"""


def _universe():
    u = {}
    for ln in UNIVERSE_TXT.strip().splitlines():
        p = ln.split("|")
        if len(p) == 9:      # no binaries column
            p.insert(8, "")
        elif len(p) == 11:   # one empty column too many
            del p[5]
        if len(p) != 10:
            continue
        u[p[0]] = dict(name=p[0], ver=p[1], arch=p[2], dl=int(p[3]), inst=int(p[4]),
                       deps=[x for x in p[5].split(",") if x], recs=[x for x in p[6].split(",") if x],
                       sugs=[x for x in p[7].split(",") if x], bins=[x for x in p[8].split(",") if x], desc=p[9])
    return u


UNIVERSE = _universe()


# =============================================================================================== fake fs additions
def _node(name, typ, size=0, mode=0o100644, t=PKG_MTIME, contents=None, target=None):
    n = [None] * 10
    n[F.A_NAME], n[F.A_TYPE], n[F.A_UID], n[F.A_GID], n[F.A_SIZE], n[F.A_MODE] = name, typ, 0, 0, size, mode
    n[F.A_CTIME] = t
    n[F.A_CONTENTS] = [] if typ == F.T_DIR else contents
    n[F.A_TARGET] = target
    n[F.A_REALFILE] = None
    return n


def _child(d, name):
    if not isinstance(d[F.A_CONTENTS], list):
        return None
    return next((c for c in d[F.A_CONTENTS] if c[F.A_NAME] == name), None)


def _walk(tree, path):
    n = tree
    for part in [x for x in path.split("/") if x]:
        if n is None or n[F.A_TYPE] != F.T_DIR:
            return None
        n = _child(n, part)
    return n


def _mkdirs(tree, path, t=PKG_MTIME):
    n = tree
    cur = ""
    for part in [x for x in path.split("/") if x]:
        cur += "/" + part
        c = _child(n, part)
        if c is None:
            c = _node(part, F.T_DIR, 4096, 0o40755, t)
            n[F.A_CONTENTS].append(c)
        elif c[F.A_TYPE] == F.T_LINK:  # /bin -> usr/bin and friends
            tgt = c[F.A_TARGET]
            full = tgt if tgt.startswith("/") else posixpath.normpath(posixpath.join(posixpath.dirname(cur), tgt))
            c = _mkdirs(tree, full, t)
        n = c
    return n


def _put(tree, path, size=0, mode=0o100644, contents=None, t=PKG_MTIME, replace=False):
    d = _mkdirs(tree, posixpath.dirname(path), t)
    name = posixpath.basename(path)
    old = _child(d, name)
    if old is not None:
        if not replace:
            return old
        d[F.A_CONTENTS].remove(old)
    if contents is not None:
        size = len(contents)
    n = _node(name, F.T_FILE, size, mode, t, contents)
    d[F.A_CONTENTS].append(n)
    return n


def _link(tree, path, target, t=PKG_MTIME):
    d = _mkdirs(tree, posixpath.dirname(path), t)
    name = posixpath.basename(path)
    if _child(d, name) is not None:
        return
    d[F.A_CONTENTS].append(_node(name, F.T_LINK, len(target), 0o120777, t, None, target))


def _size_for(path):
    return 900 + int(hashlib.md5(path.encode()).hexdigest()[:6], 16) % 38000


def _py_entries(spec):
    """dist-packages spec -> [(abs path, size or None for dir, link target or None)]."""
    dp = "/usr/lib/python3/dist-packages"
    out = []
    for item in spec:
        if item.startswith("@"):
            path, _, tgt = item[1:].partition("=")
            out.append((path, None, tgt))
        elif item.startswith("egg:"):
            _, dist, top = item.split(":")
            d = f"{dp}/{dist}.egg-info"
            out += [(d, None, None), (f"{d}/PKG-INFO", 1200 + _size_for(d) % 2500, None),
                    (f"{d}/dependency_links.txt", 1, None), (f"{d}/top_level.txt", len(top) + 1, None)]
        elif item.startswith("/"):
            p, _, sz = item.partition(":")
            out.append((p, int(sz or _size_for(p)), None))
        elif ":" in item and not item.split(":", 1)[1].isdigit():
            pkgdir, _, mods = item.partition(":")
            base = f"{dp}/{pkgdir}"
            out += [(base, None, None), (f"{base}/__pycache__", None, None)]
            for m in mods.split():
                out.append((f"{base}/{m}.py", _size_for(f"{base}/{m}.py"), None))
                out.append((f"{base}/__pycache__/{m}.cpython-311.pyc", _size_for(f"{base}/{m}.pyc") + 600, None))
        else:
            p, _, sz = item.partition(":")
            full = f"{dp}/{p}"
            parent = posixpath.dirname(full)
            if parent != dp:
                out.append((parent, None, None))
            out.append((full, int(sz) if sz else _size_for(full), None))
            if full.endswith(".py") and parent == dp:
                out.append((f"{dp}/__pycache__", None, None))
                out.append((f"{dp}/__pycache__/{posixpath.basename(full)[:-3]}.cpython-311.pyc", _size_for(full) + 500, None))
    return out


def _status_block(name, ver, arch, source, isize, deps, desc, section="python", maint=None, extra=""):
    maint = maint or "Debian Python Team <team+python@tracker.debian.org>"
    if name.startswith("lib"):
        section = "libs"
    src = f"Source: {source}\n" if source and source != name else ""
    ma = "Multi-Arch: same\n" if name.startswith("lib") else ("Multi-Arch: foreign\n" if arch == "all" else "")
    dep = f"Depends: {deps}\n" if deps else ""
    return (f"Package: {name}\nStatus: install ok installed\nPriority: optional\nSection: {section}\n"
            f"Installed-Size: {isize}\nMaintainer: {maint}\nArchitecture: {arch}\n{ma}{src}Version: {ver}\n{dep}{extra}"
            f"Description: {desc}\n")


_ADDED_STATUS: list = []   # status blocks added at startup (name, block)
_AUTO_ADDED: list = []
_DIRS_ADDED: set = set()


def _list_text(paths):
    """dpkg .list: every parent directory first, then the files (dpkg's own order is close enough)."""
    seen, out = set(), ["/."]
    for p in paths:
        if "__pycache__" in p:  # py3compile's output, not in the .deb
            continue
        parts = p.split("/")
        for i in range(2, len(parts)):
            d = "/".join(parts[:i])
            if d not in seen:
                seen.add(d)
                out.append(d)
        if p not in seen:
            seen.add(p)
            out.append(p)
    return ("\n".join(out) + "\n").encode()


def _md5sums_text(name, paths, tree):
    lines = []
    for p in [x for x in paths if "__pycache__" not in x]:
        n = _walk(tree, p)
        if n is not None and n[F.A_TYPE] == F.T_FILE:
            lines.append(f"{hashlib.md5(('pkgfile:' + name + p).encode()).hexdigest()}  {p.lstrip('/')}")
    return ("\n".join(lines) + "\n").encode() if lines else None


def _add_package(tree, name, block, files, links=(), auto=True):
    """files: [(path, size, mode)] created if missing; links: [(path, target)]. Writes info/<name>.list/.md5sums."""
    paths = []
    for path, size, mode in files:
        if size is None:
            _mkdirs(tree, path)
            _DIRS_ADDED.add(path)
        else:
            _put(tree, path, size, mode)
        paths.append(path)
    for path, tgt in links:
        _link(tree, path, tgt)
        paths.append(path)
    doc = f"/usr/share/doc/{name}"
    _mkdirs(tree, doc)
    _put(tree, f"{doc}/copyright", _size_for(doc + "c"))
    _put(tree, f"{doc}/changelog.Debian.gz", 600 + _size_for(doc + "l") % 4000)
    paths += [doc, f"{doc}/changelog.Debian.gz", f"{doc}/copyright"]
    arch = re.search(r"^Architecture: (\S+)", block, re.M).group(1)
    info = name + (":amd64" if arch == "amd64" and name.startswith("lib") else "")
    _put(tree, f"/var/lib/dpkg/info/{info}.list", contents=_list_text(sorted(set(paths))), replace=True)
    md5 = _md5sums_text(name, sorted(set(paths)), tree)
    if md5:
        _put(tree, f"/var/lib/dpkg/info/{info}.md5sums", contents=md5, replace=True)
    _ADDED_STATUS.append((name, block))
    if auto:
        _AUTO_ADDED.append((name, arch))


def _extend_list(tree, pkg, paths):
    """Add paths to an installed package's info/<pkg>.list (dpkg -L / dpkg -S see them)."""
    for info in (f"/var/lib/dpkg/info/{pkg}.list", f"/var/lib/dpkg/info/{pkg}:amd64.list"):
        cur = _realfile_bytes(info).decode("utf-8", "replace")
        if not cur:
            continue
        have = set(cur.splitlines())
        add = []
        for p in sorted(set(x for x in paths if "__pycache__" not in x)):
            parts = p.split("/")
            for i in range(2, len(parts) + 1):
                d = "/".join(parts[:i])
                if d not in have:
                    have.add(d)
                    add.append(d)
        if add:
            _override_file(tree, info, (cur.rstrip("\n") + "\n" + "\n".join(add) + "\n").encode(),
                           "list-" + posixpath.basename(info))
        return


def _realfile_bytes(path):
    """Bytes the sessions see for a honeyfs file (contents_path wins over the pickle)."""
    cp = CowrieConfig.get("honeypot", "contents_path", fallback="")
    if cp and os.path.isfile(cp + path):
        with open(cp + path, "rb") as f:
            return f.read()
    n = _walk(_tree(), path)
    if n is not None and isinstance(n[F.A_CONTENTS], bytes):
        return bytes(n[F.A_CONTENTS])
    return b""


def _tree():
    from cowrie.core import honeyfs
    return honeyfs.get_tree()


def _override_file(tree, path, data: bytes, tag: str):
    """Point a (honeyfs-backed) file at our own copy on disk: init_honeyfs only sets A_REALFILE when it is empty."""
    d = os.path.abspath(os.path.join("var", "lib", "cowrie", "r12"))
    os.makedirs(d, exist_ok=True)
    real = os.path.join(d, tag)
    tmp = real + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, real)
    n = _walk(tree, path)
    if n is None:
        n = _put(tree, path, len(data))
    while len(n) < 10:
        n.append(None)
    n[F.A_REALFILE] = real
    n[F.A_CONTENTS] = None
    n[F.A_SIZE] = len(data)


def _merge_status(txt: str, blocks):
    have = {m.group(1) for m in re.finditer(r"^Package: (\S+)", txt, re.M)}
    parts = [b for b in re.split(r"\n\n+", txt.strip()) if b.strip()]
    for name, blk in blocks:
        if name not in have:
            parts.append(blk.strip())
    parts.sort(key=lambda b: re.search(r"^Package: (\S+)", b, re.M).group(1) if re.search(r"^Package: (\S+)", b, re.M) else "")
    return "\n\n".join(parts) + "\n\n"


def _setup_fs():
    tree = _tree()
    if _walk(tree, "/usr/share/man/man1") is None or getattr(_setup_fs, "done", False):
        return
    _setup_fs.done = True
    have = {m.group(1) for m in re.finditer(r"^Package: (\S+)", _realfile_bytes("/var/lib/dpkg/status").decode("utf-8", "replace"), re.M)}
    # --- python deps (#71)
    for name, ver, arch, source, isize, deps, desc, spec in PYPKGS:
        if name in have:
            continue
        files, links = [], []
        for path, size, tgt in _py_entries(spec):
            if tgt is not None:
                links.append((path, tgt))
            else:
                files.append((path, size, 0o100644))
        maint = {"python3-apt": "APT Development Team <deity@lists.debian.org>",
                 "python-apt-common": "APT Development Team <deity@lists.debian.org>",
                 "python3-dbus": "Utopia Maintenance Team <pkg-utopia-maintainers@lists.alioth.debian.org>",
                 "distro-info-data": "Benjamin Drung <bdrung@debian.org>", "python3-distro-info": "Benjamin Drung <bdrung@debian.org>",
                 "libyaml-0-2": "Debian Python Team <team+python@tracker.debian.org>"}.get(name)
        _add_package(tree, name, _status_block(name, ver, arch, source, isize, deps, desc, maint=maint), files, links)
    # --- files of packages that ARE installed but whose python parts were never put in the image (#71)
    for pkg, spec in EXTRA_PY.items():
        if pkg not in have:
            continue
        paths = []
        for path, size, tgt in _py_entries(spec):
            if size is None and tgt is None:
                _mkdirs(tree, path)
            elif tgt is None:
                _put(tree, path, size, 0o100644)
            paths.append(path)
        _extend_list(tree, pkg, paths)
    # --- man-db binaries dpkg lists (#69)
    for p, sz in (("/usr/bin/man", 120400), ("/usr/bin/apropos", 51696), ("/usr/bin/whatis", 51696),
                  ("/usr/bin/manpath", 39440), ("/usr/bin/mandb", 109392), ("/usr/bin/catman", 35368),
                  ("/usr/bin/lexgrog", 56048), ("/usr/bin/man-recode", 31272), ("/usr/sbin/accessdb", 14648),
                  ("/usr/libexec/man-db/globbing", 14648), ("/usr/libexec/man-db/manconv", 27416),
                  ("/usr/libexec/man-db/zsoelim", 39136), ("/usr/lib/man-db/libman-2.11.2.so", 223768),
                  ("/usr/lib/man-db/libmandb-2.11.2.so", 26904)):
        _put(tree, p, sz, 0o100755 if "/lib/man-db/lib" not in p else 0o100644, t=1673612400)
    _mkdirs(tree, "/var/cache/man")
    # --- netcat-openbsd: the binary its .list names + the alternatives links (#70)
    _put(tree, "/usr/bin/nc.openbsd", 47096, 0o100755, t=1673439600)
    _link(tree, "/etc/alternatives/nc", "/bin/nc.openbsd")
    _link(tree, "/etc/alternatives/netcat", "/bin/nc.openbsd")
    _link(tree, "/usr/bin/nc", "/etc/alternatives/nc")
    _link(tree, "/usr/bin/netcat", "/etc/alternatives/netcat")
    _put(tree, "/var/lib/dpkg/alternatives/nc",
         contents=b"auto\n/bin/nc\nnetcat\n/bin/netcat\nnc.1.gz\n/usr/share/man/man1/nc.1.gz\nnetcat.1.gz\n"
                  b"/usr/share/man/man1/netcat.1.gz\n\n/bin/nc.openbsd\n50\n/bin/nc.openbsd\n"
                  b"/usr/share/man/man1/nc_openbsd.1.gz\n/usr/share/man/man1/nc_openbsd.1.gz\n\n")
    # --- busybox (#15): installed for real, consistent with dpkg
    if "busybox" not in have:
        name, ver, arch, source, isize, deps, desc = BUSYBOX
        _add_package(tree, name, _status_block(name, ver, arch, source, isize, "libc6 (>= 2.34)", desc, section="utils",
                                               maint="Debian Install System Team <debian-boot@lists.debian.org>",
                                               extra="Built-Using: glibc (= 2.36-8)\n"),
                     [("/usr/bin/busybox", 760696, 0o100755), ("/usr/share/man/man1/busybox.1.gz", 23104, 0o100644)],
                     auto=False)
    # --- the files dpkg/apt read
    st = _realfile_bytes("/var/lib/dpkg/status").decode("utf-8", "replace")
    _override_file(tree, "/var/lib/dpkg/status", _merge_status(st, _ADDED_STATUS).encode(), "dpkg-status")
    es = _realfile_bytes("/var/lib/apt/extended_states").decode("utf-8", "replace")
    known = set(re.findall(r"^Package: (\S+)", es, re.M))
    add = "".join(f"Package: {n}\nArchitecture: {a}\nAuto-Installed: 1\n\n" for n, a in _AUTO_ADDED if n not in known)
    if add:
        _override_file(tree, "/var/lib/apt/extended_states", (es.rstrip("\n") + "\n\n" + add).encode(), "extended_states")
    # apt-mark's auto heuristic (binstubs) learns the new auto packages
    try:
        BS.Command_apt_mark.AUTO = tuple(BS.Command_apt_mark.AUTO) + tuple(n for n, _ in _AUTO_ADDED)
    except Exception:
        pass
    # the python evaluator: these modules are installed now
    for m in ("yaml", "requests", "urllib3", "chardet", "certifi", "idna", "jinja2", "markupsafe", "six", "dbus",
              "cryptography", "netifaces"):
        BS.PY_NOT_INSTALLED.discard(m)


def _wrap_pymod():
    try:
        from cowrie.commands import pyperl as PP
        orig = PP.Host._r_pymod
    except Exception:
        return
    if getattr(orig, "_r12", False):
        return

    def _r_pymod(self, top):
        p = orig(self, top)
        if p is None:
            fs = self.cmd.protocol.fs
            for c in (f"/usr/lib/python3/dist-packages/{top}.cpython-311-x86_64-linux-gnu.so",
                      f"/usr/lib/python3/dist-packages/{top}.abi3.so"):
                if fs.exists(c):
                    return c
        return p
    _r_pymod._r12 = True
    PP.Host._r_pymod = _r_pymod


_wrap_pymod()


# =============================================================================================== command table
_KEEP: dict = {}


def _fix_table():
    """Runs once the reactor is up (the merged table is built in the protocol class body)."""
    try:
        _setup_fs()
    except Exception:
        import traceback
        from twisted.python import log
        log.msg("r12_packages fs setup failed: " + traceback.format_exc())
    try:
        from cowrie.shell.protocol import HoneyPotBaseProtocol as P
        for k in ("netstat", "/bin/netstat", "/usr/bin/netstat", "iptables", "/sbin/iptables", "/usr/sbin/iptables",
                  "yum", "/usr/bin/yum", "ftpget", "/usr/bin/ftpget", "tftp", "/usr/bin/tftp",
                  "/bin/nc", "/bin/netcat", "dget", "/usr/bin/dget"):
            _KEEP.setdefault(k, P.commands.get(k))
            P.commands.pop(k, None)
        for k, v in commands.items():
            P.commands[k] = v
    except Exception:
        pass


reactor.callLater(0, _fix_table)


def _session_commands(protocol):
    """A per-session copy of the command table (packages installed in this session only)."""
    if "commands" not in protocol.__dict__:
        protocol.commands = dict(type(protocol).commands)
    return protocol.commands


# =============================================================================================== helpers
def _fmt_size(b: float) -> str:
    """apt's SizeToStr-ish: 149 kB, 1,893 kB, 26.3 MB."""
    if b < 1000:
        return f"{int(b)} B"
    kb = b / 1000
    if kb < 10000:
        return f"{kb:,.0f} kB"
    mb = kb / 1000
    return f"{mb:.1f} MB" if mb < 1000 else f"{mb / 1000:.1f} GB"


def _wrap_pkgs(names, width=80):
    lines, cur = [], " "
    for n in names:
        if len(cur) + 1 + len(n) > width - 1 and cur.strip():
            lines.append(cur)
            cur = " "
        cur += " " + n
    if cur.strip():
        lines.append(cur)
    return "\n".join(lines) + "\n"


def _deb_release(cmd) -> str:
    try:
        return cmd.fs.file_contents("/etc/debian_version").decode().strip() or "12.15"
    except Exception:
        return "12.15"


SECURITY_PKGS = re.compile(r"^(openssl|libssl3|curl|libcurl.*|openssh-.*|sudo|linux-image-.*|libexpat1|libxml2|"
                           r"libc6|libc-bin|libgnutls30|libsqlite3-0|libtiff6|libpq5|libnss3|libde265-0|less|"
                           r"rsync|libssh2-1|systemd|libsystemd0|libudev1|udev|systemd-.*)$")


# =============================================================================================== apt / apt-get
APT_HELP = """apt 2.6.1 (amd64)
Usage: apt [options] command

apt is a commandline package manager and provides commands for
searching and managing as well as querying information about packages.
It provides the same functionality as the specialized APT tools,
like apt-get and apt-cache, but enables options more suitable for
interactive use by default.

Most used commands:
  list - list packages based on package names
  search - search in package descriptions
  show - show package details
  install - install packages
  reinstall - reinstall packages
  remove - remove packages
  autoremove - automatically remove all unused packages
  update - update list of available packages
  upgrade - upgrade the system by installing/upgrading packages
  full-upgrade - upgrade the system by removing/installing/upgrading packages
  edit-sources - edit the source information file
  satisfy - satisfy dependency strings

See apt(8) for more information about the available commands.
Configuration options and syntax is detailed in apt.conf(5).
Information about how to configure sources can be found in sources.list(5).
Package and version choices can be expressed via apt_preferences(5).
Security details are available in apt-secure(8).
                                        This APT has Super Cow Powers.
"""
APTGET_HELP = """apt 2.6.1 (amd64)
Usage: apt-get [options] command
       apt-get [options] install|remove pkg1 [pkg2 ...]
       apt-get [options] source pkg1 [pkg2 ...]

apt-get is a command line interface for retrieval of packages
and information about them from authenticated sources and
for installation, upgrade and removal of packages together
with their dependencies.

Most used commands:
  update - Retrieve new lists of packages
  upgrade - Perform an upgrade
  install - Install new packages (pkg is libc6 not libc6.deb)
  reinstall - Reinstall packages (pkg is libc6 not libc6.deb)
  remove - Remove packages
  purge - Remove packages and config files
  autoremove - Remove automatically all unused packages
  dist-upgrade - Distribution upgrade, see apt-get(8)
  dselect-upgrade - Follow dselect selections
  build-dep - Configure build-dependencies for source packages
  satisfy - Satisfy dependency strings
  clean - Erase downloaded archive files
  autoclean - Erase old downloaded archive files
  check - Verify that there are no broken dependencies
  source - Download source archives
  download - Download the binary package into the current directory
  changelog - Download and display the changelog for the given package

See apt-get(8) for more information about the available commands.
Configuration options and syntax is detailed in apt.conf(5).
Information about how to configure sources can be found in sources.list(5).
Package and version choices can be expressed via apt_preferences(5).
Security details are available in apt-secure(8).
                                        This APT has Super Cow Powers.
"""
APTGET_VERSION = """apt 2.6.1 (amd64)
Supported modules:
*Ver: Standard .deb
*Pkg:  Debian dpkg interface (Priority 30)
 Pkg:  Debian APT solver interface (Priority -1000)
 Pkg:  Debian APT planner interface (Priority -1000)
 S.L: 'deb' Standard Debian binary tree
 S.L: 'deb-src' Standard Debian source tree
 Idx: EDSP scenario file
 Idx: EIPP scenario file
 Idx: Debian Source Index
 Idx: Debian Package Index
 Idx: Debian Translation Index
 Idx: Debian dpkg status file
 Idx: Debian deb file
 Idx: Debian dsc file
 Idx: Debian control file
"""
E_LOCK_FRONTEND = ("E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\n"
                   "E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?\n")
E_LOCK_LISTS = ("E: Could not open lock file /var/lib/apt/lists/lock - open (13: Permission denied)\n"
                "E: Unable to lock directory /var/lib/apt/lists/\n")
E_LOCK_ARCHIVES = ("E: Could not open lock file /var/cache/apt/archives/lock - open (13: Permission denied)\n"
                   "E: Unable to lock directory /var/cache/apt/archives/\n")
MOO = """                 (__)
                 (oo)
           /------\\/
          / |    ||
         *  /\\---/\\
            ~~   ~~
..."Have you mooed today?"...
"""

FLAGS_NOARG = {"-y": "yes", "--yes": "yes", "--assume-yes": "yes", "--force-yes": "yes", "-q": "q", "--quiet": "q",
               "-s": "sim", "--simulate": "sim", "--just-print": "sim", "--dry-run": "sim", "--recon": "sim",
               "--no-act": "sim", "-d": "dlonly", "--download-only": "dlonly", "-f": "fix", "--fix-broken": "fix",
               "-m": "", "--ignore-missing": "", "--fix-missing": "", "-u": "", "--show-upgraded": "", "-V": "",
               "--verbose-versions": "", "--no-install-recommends": "norec", "--install-recommends": "rec",
               "--install-suggests": "", "--no-install-suggests": "", "--reinstall": "reinstall", "--purge": "purge",
               "--auto-remove": "autoremove", "--autoremove": "autoremove", "--allow-unauthenticated": "",
               "--allow-downgrades": "", "--allow-remove-essential": "", "--allow-change-held-packages": "",
               "--no-download": "", "--only-upgrade": "", "--no-upgrade": "", "--print-uris": "", "--list-cleanup": "",
               "--no-list-cleanup": "", "--installed": "installed", "--upgradable": "upgradable", "--upgradeable": "upgradable",
               "--all-versions": "allv", "--manual-installed": "manual", "--trivial-only": "", "--assume-no": "no",
               "--full": "full", "-h": "help", "--help": "help", "-v": "version", "--version": "version",
               "--no-allow-insecure-repositories": "", "--allow-insecure-repositories": "", "--with-new-pkgs": "",
               "--names-only": "names", "--color": "", "--no-color": ""}
FLAGS_ARG = {"-t", "--target-release", "--default-release", "-o", "--option", "-c", "--config-file", "-a",
             "--host-architecture", "-P", "--build-profiles", "--solver", "--planner", "-qq"}


class Command_apt(B):
    cmd_name = "apt"

    # ---------------------------------------------------------------- plumbing
    def parse_apt(self):
        f, rest, quiet = set(), [], 0
        args = list(self.args)
        i = 0
        while i < len(args):
            a = args[i]
            if a == "--":
                rest += args[i + 1:]
                break
            if a.startswith("--") and "=" in a:
                k = a.split("=", 1)[0]
                if k in FLAGS_ARG or k in ("--quiet",):
                    i += 1
                    continue
            if a in FLAGS_NOARG:
                v = FLAGS_NOARG[a]
                if v == "q":
                    quiet += 1
                elif v:
                    f.add(v)
            elif a in FLAGS_ARG:
                if a == "-qq":
                    quiet += 2
                    i += 1
                    continue
                if a == "-a" and self.cmd_name == "apt" and rest[:1] == ["list"]:
                    f.add("allv")
                    i += 1
                    continue
                if i + 1 >= len(args):
                    self.errorWrite(f"E: Option {a}: Configuration item specification must have an =<val>.\n" if a in ("-o", "--option")
                                    else f"E: Command line option {a} requires an argument.\n" if a.startswith("--")
                                    else f"E: Command line option '{a[1]}' [from {a}] requires an argument.\n")
                    return None
                i += 2
                continue
            elif a.startswith("--"):
                self.errorWrite(f"E: Command line option {a} is not understood in combination with the other options\n")
                return None
            elif a.startswith("-") and len(a) > 1:
                ok = True
                for ch in a[1:]:
                    k = "-" + ch
                    if ch == "q":
                        quiet += 1
                    elif k in FLAGS_NOARG:
                        if FLAGS_NOARG[k]:
                            f.add(FLAGS_NOARG[k])
                    else:
                        self.errorWrite(f"E: Command line option '{ch}' [from {a}] is not known.\n")
                        ok = False
                        break
                if not ok:
                    return None
            else:
                rest.append(a)
            i += 1
        return f, rest, quiet

    def tty(self):
        return stdout_tty(self)

    def cols(self, default=80):
        return term_size(self)[1] if self.tty() else 80

    def progress(self, what):
        if self.quiet >= 2:
            return
        self.write(f"{what}... Done\n" if self.quiet == 0 else f"{what}...\n")

    def pk(self):
        return {p["name"]: p for p in BS._pkgs(self)}

    def auto_set(self):
        txt = self.text("/var/lib/apt/extended_states")
        auto, cur = set(), None
        for ln in txt.splitlines():
            if ln.startswith("Package: "):
                cur = ln[9:].strip()
            elif ln.startswith("Auto-Installed: 1") and cur:
                auto.add(cur)
        return auto

    def suite(self, name, ver):
        if "deb12u" in ver and SECURITY_PKGS.match(name):
            return "stable-security"
        if "deb12u" in ver or "~deb12" in ver:
            return "stable"
        return "stable"

    # ---------------------------------------------------------------- entry
    def run(self):
        self.is_get = self.cmd_name != "apt"
        o = self.parse_apt()
        if o is None:
            self.exit_code = 100
            return
        self.flags, rest, q = o
        self.quiet = q if q else (0 if self.tty() else 1)
        if not self.is_get and not self.tty() and "version" not in self.flags and "help" not in self.flags:
            self.errorWrite("\nWARNING: apt does not have a stable CLI interface. Use with caution in scripts.\n\n")
        if "version" in self.flags:
            self.write(APTGET_VERSION if self.is_get else "apt 2.6.1 (amd64)\n")
            return
        if "help" in self.flags or not rest:
            self.write(APTGET_HELP if self.is_get else APT_HELP)
            self.exit_code = 0 if "help" in self.flags else 1
            return
        verb, names = rest[0], rest[1:]
        valid_get = {"update", "upgrade", "install", "reinstall", "remove", "purge", "autoremove", "autopurge",
                     "dist-upgrade", "full-upgrade", "dselect-upgrade", "build-dep", "satisfy", "clean", "autoclean",
                     "auto-clean", "distclean", "check", "source", "download", "changelog", "indextargets", "moo", "help"}
        valid_apt = {"list", "search", "show", "showsrc", "install", "reinstall", "remove", "purge", "autoremove",
                     "autopurge", "update", "upgrade", "full-upgrade", "dist-upgrade", "edit-sources", "satisfy",
                     "policy", "depends", "rdepends", "source", "build-dep", "download", "changelog", "moo", "help",
                     "info", "clean", "autoclean", "distclean", "showpkg"}
        if verb not in (valid_get if self.is_get else valid_apt):
            self.errorWrite(f"E: Invalid operation {verb}\n")
            self.exit_code = 100
            return
        if verb == "help":
            self.write(APTGET_HELP if self.is_get else APT_HELP)
            return
        if verb == "moo":
            self.write(MOO)
            return
        if verb == "list":
            return self.do_list(names)
        if verb == "search":
            return self.do_search(names)
        if verb in ("show", "info"):
            return self.do_show(names)
        if verb in ("policy", "depends", "rdepends", "showsrc", "showpkg"):
            return self.run_argv(["apt-cache", verb] + names, who="apt")
        if verb == "indextargets":
            return
        if verb == "edit-sources":
            if not self.is_root:
                self.errorWrite("E: Could not open file /etc/apt/sources.list - open (13: Permission denied)\n" if False else "")
            return self.run_argv(["sensible-editor", "/etc/apt/sources.list.d/debian.sources"], who="apt")
        sim = "sim" in self.flags
        if verb == "update":
            return self.do_update()
        if verb in ("clean", "autoclean", "auto-clean", "distclean"):
            if not self.is_root and not sim:
                self.errorWrite(E_LOCK_ARCHIVES)
                self.exit_code = 100
                return
            if verb == "autoclean" and self.quiet < 2:
                self.progress("Reading package lists")
                self.progress("Building dependency tree")
                self.progress("Reading state information")
            return
        if verb == "check":
            self.progress("Reading package lists")
            self.progress("Building dependency tree")
            self.progress("Reading state information")
            return
        if verb in ("source", "build-dep"):
            if verb == "build-dep" and not self.is_root and not sim:
                self.errorWrite(E_LOCK_FRONTEND)
                self.exit_code = 100
                return
            self.progress("Reading package lists")
            if not names:
                self.errorWrite(f"E: Must specify at least one package to {'fetch source for' if verb == 'source' else 'check builddeps for'}\n")
            else:
                self.errorWrite("E: You must put some 'deb-src' URIs in your sources.list\n" if False else
                                f"E: Unable to find a source package for {names[0]}\n")
            self.exit_code = 100
            return
        if verb == "download":
            return self.do_download(names)
        if verb == "changelog":
            return self.do_changelog(names)
        # everything else changes the system
        if not self.is_root and not sim:
            self.errorWrite(E_LOCK_FRONTEND)
            self.exit_code = 100
            return
        if sim and not self.is_root:
            self.write("NOTE: This is only a simulation!\n      apt-get needs root privileges for real execution.\n"
                       "      Keep also in mind that locking is deactivated,\n      so don't depend on the relevance to the real current situation!\n")
        if verb in ("upgrade", "dist-upgrade", "full-upgrade", "dselect-upgrade"):
            self.progress("Reading package lists")
            self.progress("Building dependency tree")
            self.progress("Reading state information")
            self.progress("Calculating upgrade")
            if self.quiet < 2:
                self.write("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
            return
        if verb in ("install", "reinstall", "satisfy"):
            if "reinstall" in self.flags:
                verb = "reinstall"
            return self.do_install(names, verb)
        if verb in ("remove", "purge", "autoremove", "autopurge"):
            return self.do_remove(names, purge=verb in ("purge", "autopurge") or "purge" in self.flags, auto=verb.startswith("auto"))

    # ---------------------------------------------------------------- update
    def do_update(self):
        if not self.is_root and "sim" not in self.flags:
            if self.quiet < 2:
                self.progress("Reading package lists")
            self.errorWrite(E_LOCK_LISTS)
            if not self.fs.exists("/var/cache/apt/pkgcache.bin") and False:
                pass
            self.exit_code = 100
            return
        self.steps = [(0.2, "Get:1 file:/etc/apt/mirrors/debian.list Mirrorlist [30 B]\n"),
                      (0.1, "Get:5 file:/etc/apt/mirrors/debian-security.list Mirrorlist [39 B]\n"),
                      (0.7, f"Hit:2 {DEB_HTTPS} bookworm InRelease\n"),
                      (0.3, f"Hit:3 {DEB_HTTPS} bookworm-updates InRelease\n"),
                      (0.3, f"Hit:4 {DEB_HTTPS} bookworm-backports InRelease\n"),
                      (0.4, f"Hit:6 {DEB_SEC_HTTPS} bookworm-security InRelease\n")]
        if self.quiet >= 1:
            self.steps = [(d, "" if self.quiet >= 2 else t) for d, t in self.steps]

        def done():
            self.progress("Reading package lists")
            if not self.is_get:
                self.progress("Building dependency tree")
                self.progress("Reading state information")
                if self.quiet < 2:
                    self.write("All packages are up to date.\n")
        self.run_steps(done)
        return True

    def run_steps(self, then):
        if getattr(self, "exited", False):
            return
        if not self.steps:
            then()
            self.exit()
            return
        d, t = self.steps.pop(0)
        if t:
            self.write(t)
        self.callLater(d, self.run_steps, then)

    # ---------------------------------------------------------------- list / search / show
    def do_list(self, pats):
        self.progress("Listing")
        pk = self.pk()
        auto = self.auto_set()
        rows = {}
        installed_only = "installed" in self.flags or "manual" in self.flags
        if "upgradable" in self.flags:
            return
        for n, p in pk.items():
            if not p["status"].endswith(" installed"):
                continue
            if "manual" in self.flags and n in auto:
                continue
            st = self.suite(n, p["ver"])
            tag = "installed,automatic" if n in auto else "installed"
            rows[n] = f"{st},now {p['ver']} {p['arch']} [{tag}]"
        if not installed_only:
            for n, u in UNIVERSE.items():
                if n not in rows:
                    rows[n] = f"stable {u['ver']} {u['arch']}"
        color = self.tty()
        for n in sorted(rows):
            if pats and not any(fnmatch.fnmatchcase(n, x) for x in pats):
                continue
            nm = f"\x1b[32m{n}\x1b[0m" if color else n
            self.write(f"{nm}/{rows[n]}\n")

    def do_search(self, pats):
        if not pats:
            self.errorWrite("E: You must give at least one search pattern\n")
            self.exit_code = 100
            return
        self.progress("Sorting")
        self.progress("Full Text Search")
        try:
            rx = [re.compile(x, re.I) for x in pats]
        except re.error:
            self.errorWrite("E: Regex compilation error - Invalid regular expression\n")
            self.exit_code = 100
            return
        pk = self.pk()
        allp = {}
        for n, p in pk.items():
            allp[n] = (f"{self.suite(n, p['ver'])},now {p['ver']} {p['arch']} [installed{',automatic' if n in self.auto_set() else ''}]", p["desc"])
        for n, u in UNIVERSE.items():
            allp.setdefault(n, (f"stable {u['ver']} {u['arch']}", u["desc"]))
        color = self.tty()
        for n in sorted(allp):
            line, desc = allp[n]
            if all(r.search(n) or ("names" not in self.flags and r.search(desc)) for r in rx):
                nm = f"\x1b[32m{n}\x1b[0m" if color else n
                self.write(f"{nm}/{line}\n  {desc}\n\n")

    def do_show(self, names):
        if not names:
            self.errorWrite("E: No packages found\n")
            self.exit_code = 100
            return
        pk = self.pk()
        auto = self.auto_set()
        for n in names:
            n = n.split("=")[0].split(":")[0]
            p = pk.get(n)
            if p:
                ex = dict(p.get("extra") or {})
                out = [f"Package: {n}", f"Version: {p['ver']}"]
                for k in ("Priority", "Essential", "Section", "Source", "Maintainer"):
                    if k in ex:
                        out.append(f"{k}: {ex[k]}")
                isz = int(ex.get("Installed-Size", "100") or 100)
                out.append(f"Installed-Size: {_fmt_size(isz * 1024)}")
                for k in ("Provides", "Pre-Depends", "Depends", "Recommends", "Suggests", "Conflicts", "Breaks", "Replaces", "Homepage"):
                    if k in ex:
                        out.append(f"{k}: {ex[k]}")
                out.append(f"Download-Size: {_fmt_size(isz * 1024 * 0.37)}")
                out.append(f"APT-Manual-Installed: {'no' if n in auto else 'yes'}")
                st = self.suite(n, p["ver"])
                src = f"{DEB_SEC_HTTPS} bookworm-security/main" if st == "stable-security" else f"{DEB_HTTPS} bookworm/main"
                out.append(f"APT-Sources: {src} amd64 Packages")
                desc = ex.get("Description", p["desc"])
                out.append(f"Description: {desc}")
                self.write("\n".join(out) + "\n\n")
                continue
            u = UNIVERSE.get(n)
            if u:
                deps = ", ".join(u["deps"])
                out = [f"Package: {n}", f"Version: {u['ver']}", "Priority: optional",
                       f"Section: {'libs' if n.startswith('lib') else 'net' if n in ('nmap', 'ncat', 'net-tools', 'socat', 'tcpdump', 'masscan', 'hping3', 'tor', 'iftop', 'nload', 'mtr-tiny', 'traceroute', 'whois') else 'utils'}",
                       f"Maintainer: Debian Maintainers <debian-devel@lists.debian.org>",
                       f"Installed-Size: {_fmt_size(u['inst'] * 1024)}"]
                if deps:
                    out.append(f"Depends: {deps}")
                if u["recs"]:
                    out.append(f"Recommends: {', '.join(u['recs'])}")
                if u["sugs"]:
                    out.append(f"Suggests: {', '.join(u['sugs'])}")
                out += [f"Download-Size: {_fmt_size(u['dl'] * 1000)}", f"APT-Sources: {DEB_HTTPS} bookworm/main amd64 Packages",
                        f"Description: {u['desc']}"]
                self.write("\n".join(out) + "\n\n")
                continue
            self.errorWrite(f"N: Unable to locate package {n}\nE: No packages found\n")
            self.exit_code = 100

    # ---------------------------------------------------------------- download / changelog
    def do_download(self, names):
        if not names:
            self.errorWrite("E: Must specify at least one package to download\n" if False else "")
            return
        pk = self.pk()
        jobs = []
        for i, n in enumerate(names, 1):
            n = n.split("=")[0].split(":")[0]
            p = pk.get(n)
            u = UNIVERSE.get(n)
            if p is None and u is None:
                self.progress("Reading package lists") if not jobs else None
                self.errorWrite(f"E: Unable to locate package {n}\n")
                self.exit_code = 100
                return
            if p is not None:
                ver, arch, size = p["ver"], p["arch"], int(int((p.get("extra") or {}).get("Installed-Size", "200") or 200) * 1024 * 0.37)
            else:
                ver, arch, size = u["ver"], u["arch"], u["dl"] * 1000
            jobs.append((n, ver, arch, size))
        if not self.can_create(self.cwd + "/x"):
            self.errorWrite(f"E: Can't drop privileges for downloading as file '{jobs[0][0]}_{jobs[0][1].split(':')[-1]}_{jobs[0][2]}.deb' couldn't be accessed by user '_apt'. - pkgAcquire::Run (13: Permission denied)\n"
                            if False else "")
        total = sum(j[3] for j in jobs)
        self.steps = []
        for i, (n, ver, arch, size) in enumerate(jobs, 1):
            self.steps.append((0.3 + size / 4e6, f"Get:{i} {DEB_HTTPS} bookworm/main amd64 {n} {arch} {ver} [{_fmt_size(size)}]\n"))

        def done():
            secs = max(1, int(total / 5e6))
            if self.quiet < 2:
                self.write(f"Fetched {_fmt_size(total)} in {secs}s ({_fmt_size(total / secs)}/s)\n")
            for n, ver, arch, size in jobs:
                path = self.ap(f"{n}_{ver.split(':')[-1].replace(':', '%3a')}_{arch}.deb")
                try:
                    self.fs.mkfile(path, self.uid, self.user.get("gid", 0), size, 0o100644)
                except Exception:
                    pass
        self.run_steps(done)
        return True

    def do_changelog(self, names):
        if not names:
            self.errorWrite("E: No packages found\n")
            self.exit_code = 100
            return
        self.errorWrite(f"E: Failed to fetch changelog:/{names[0]}.changelog  Changelog unavailable for {names[0]}\n")
        self.exit_code = 100

    # ---------------------------------------------------------------- install
    def resolve(self, names, pk):
        """-> (requested new, additional new, suggested, already newest, missing)"""
        want, extra, sugs, newest, missing = [], [], set(), [], []
        self.order = []
        rec = "norec" not in self.flags

        def walk(n, top):
            u = UNIVERSE.get(n)
            if u is None or n in pk or n in want or n in extra:
                return
            (want if top else extra).append(n)
            for d in u["deps"] + (u["recs"] if rec else []):
                walk(d, False)
            self.order.append(n)  # dependencies first, like apt's ordering
            for s in u["sugs"]:
                sugs.add(s)
        for raw in names:
            n = raw.split("=")[0].split(":")[0].split("/")[0]
            if n in pk and pk[n]["status"].endswith(" installed"):
                newest.append((n, pk[n]["ver"]))
                continue
            if n not in UNIVERSE:
                missing.append(n)
                continue
            walk(n, True)
        sugs -= set(want) | set(extra) | set(pk)
        return want, extra, sorted(sugs), newest, missing

    def do_install(self, names, verb):
        pk = self.pk()
        sim = "sim" in self.flags
        for raw in names:
            if raw.endswith(".deb") or raw.startswith(("./", "/")):
                self.progress("Reading package lists")
                if not self.fs.exists(self.ap(raw)):
                    self.errorWrite(f"E: Unsupported file {raw} given on commandline\n")
                else:
                    self.errorWrite(f"E: Invalid archive signature\nE: Internal error, could not locate member control.tar{{.zst,.lz4,.gz,.xz,.bz2,.lzma,}}\n"
                                    f"E: Could not read meta data from {self.ap(raw)}\nE: The package lists or status file could not be parsed or opened.\n")
                self.exit_code = 100
                return
        self.progress("Reading package lists")
        self.progress("Building dependency tree")
        self.progress("Reading state information")
        want, extra, sugs, newest, missing = self.resolve(names, pk)
        if missing:
            for n in missing:
                self.errorWrite(f"E: Unable to locate package {n}\n")
            self.exit_code = 100
            return
        q2 = self.quiet >= 2
        for n, v in newest:
            if verb == "reinstall":
                continue
            if not q2:
                self.write(f"{n} is already the newest version ({v}).\n")
        if verb == "reinstall" and newest:
            if not q2:
                self.write(f"0 upgraded, 0 newly installed, {len(newest)} reinstalled, 0 to remove and 0 not upgraded.\n")
            if sim:
                rel = _deb_release(self)
                for n, v in newest:
                    self.write(f"Inst {n} [{v}] ({v} Debian:{rel}/stable [{pk[n]['arch']}])\n")
                for n, v in newest:
                    self.write(f"Conf {n} ({v} Debian:{rel}/stable [{pk[n]['arch']}])\n")
            elif not want:
                self.newpk, self.reinst = [], newest
                return self.confirm_and_run(0, 0, 0)
        new = sorted(want + extra)
        if not new:
            if verb != "reinstall" and not q2:
                self.write("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
            return
        if not q2:
            if extra:
                self.write("The following additional packages will be installed:\n" + _wrap_pkgs(sorted(extra), self.cols()))
            if sugs:
                self.write("Suggested packages:\n" + _wrap_pkgs(sugs, self.cols()))
            if "norec" in self.flags:
                recs = sorted({r for n in new for r in UNIVERSE[n]["recs"]} - set(new) - set(pk))
                if recs:
                    self.write("Recommended packages:\n" + _wrap_pkgs(recs, self.cols()))
            self.write("The following NEW packages will be installed:\n" + _wrap_pkgs(new, self.cols()))
            self.write(f"0 upgraded, {len(new)} newly installed, 0 to remove and 0 not upgraded.\n")
        rel = _deb_release(self)
        if sim:
            for n in self.order:
                u = UNIVERSE[n]
                self.write(f"Inst {n} ({u['ver']} Debian:{rel}/stable [{u['arch']}])\n")
            for n in self.order:
                u = UNIVERSE[n]
                self.write(f"Conf {n} ({u['ver']} Debian:{rel}/stable [{u['arch']}])\n")
            return
        dl = sum(UNIVERSE[n]["dl"] for n in new) * 1000
        inst = sum(UNIVERSE[n]["inst"] for n in new) * 1024
        self.newpk, self.reinst = list(self.order), []
        return self.confirm_and_run(dl, inst, len(extra))

    def confirm_and_run(self, dl, inst, n_extra):
        q2 = self.quiet >= 2
        if not q2 and dl:
            self.write(f"Need to get {_fmt_size(dl)} of archives.\n")
            self.write(f"After this operation, {_fmt_size(inst)} of additional disk space will be used.\n")
        if "dlonly" in self.flags and not dl:
            return
        if n_extra and "yes" not in self.flags:
            self.write("Do you want to continue? [Y/n] ")
            if self.input_data is not None or not getattr(getattr(self.protocol, "terminal", None), "has_pty", True):
                self.write("Abort.\n")
                self.exit_code = 1
                return
            self.state = "confirm"
            return True
        self.start_fetch()
        return True

    def lineReceived(self, line):
        if getattr(self, "state", None) != "confirm":
            return
        self.state = None
        if line.strip().lower() in ("", "y", "yes", "j"):
            self.start_fetch()
        else:
            self.write("Abort.\n")
            self.exit(1)

    def handle_CTRL_C(self):
        self.write("^C\n")
        self.exit(130)

    def start_fetch(self):
        rel_steps = []
        idx = 1
        total = 0
        for n in self.newpk:
            u = UNIVERSE[n]
            sz = u["dl"] * 1000
            total += sz
            rel_steps.append((0.15 + sz / 6e6, f"Get:{idx} {DEB_HTTPS} bookworm/main amd64 {n} {u['arch']} {u['ver']} [{_fmt_size(sz)}]\n"))
            idx += 1
        for n, v in self.reinst:
            rel_steps.append((0.3, f"Get:{idx} {DEB_HTTPS} bookworm/main amd64 {n} amd64 {v} [{_fmt_size(200000)}]\n"))
            idx += 1
            total += 200000
        if self.quiet >= 2:
            rel_steps = [(d, "") for d, _ in rel_steps]
        secs = max(1, int(total / 6e6))
        if self.quiet < 2 and total:
            rel_steps.append((0.05, f"Fetched {_fmt_size(total)} in {secs}s ({_fmt_size(total / secs)}/s)\n"))
        if "dlonly" in self.flags:
            if self.quiet < 2:
                rel_steps.append((0.0, "Download complete and in download only mode\n"))
            self.steps = rel_steps
            self.run_steps(lambda: None)
            return
        dbn = self.db_count()
        lines = []
        multi = len(self.newpk) > 1
        for i, n in enumerate(self.newpk):
            u = UNIVERSE[n]
            q = f"{n}:amd64" if n.startswith("lib") and u["arch"] == "amd64" else n
            lines.append((0.05, f"Selecting previously unselected package {q}.\n"))
            if i == 0:
                lines.append((0.3, f"(Reading database ... {dbn} files and directories currently installed.)\n"))
            fn = f"{n}_{u['ver'].split(':')[-1]}_{u['arch']}.deb"
            lines.append((0.05, f"Preparing to unpack .../{f'{i}-' if multi else ''}{fn} ...\n"))
            lines.append((0.1 + u["inst"] / 40000, f"Unpacking {q} ({u['ver']}) ...\n"))
        for n, v in self.reinst:
            lines.append((0.3, f"(Reading database ... {dbn} files and directories currently installed.)\n"))
            lines.append((0.05, f"Preparing to unpack .../{n}_{v.split(':')[-1]}_amd64.deb ...\n"))
            lines.append((0.2, f"Unpacking {n} ({v}) over ({v}) ...\n"))
        for n in self.newpk:
            u = UNIVERSE[n]
            q = f"{n}:amd64" if n.startswith("lib") and u["arch"] == "amd64" else n
            lines.append((0.1, f"Setting up {q} ({u['ver']}) ...\n"))
        for n, v in self.reinst:
            lines.append((0.1, f"Setting up {n} ({v}) ...\n"))
        pk = self.pk()
        trig = []
        if self.newpk or self.reinst:
            trig.append(f"Processing triggers for man-db ({pk.get('man-db', {}).get('ver', '2.11.2-2')}) ...\n")
        if any(n.startswith("lib") for n in self.newpk):
            trig.append(f"Processing triggers for libc-bin ({pk.get('libc-bin', {}).get('ver', '2.36-9+deb12u14')}) ...\n")
        lines += [(0.4, t) for t in trig]
        if self.quiet >= 2:
            lines = [(d, "") for d, _ in lines]
        self.steps = rel_steps + lines
        self.run_steps(self.commit_install)

    def db_count(self):
        try:
            return 33000 + len(SX._dpkg_index(self)) % 9000
        except Exception:
            return 34611

    def session_status(self):
        fs = self.fs
        try:
            fs._ensure_private_fs()
        except Exception:
            pass
        return fs

    def write_status(self, txt: str):
        fs = self.session_status()
        n = fs.getfile("/var/lib/dpkg/status")
        if n is None:
            return
        while len(n) < 10:
            n.append(None)
        data = txt.encode()
        n[F.A_REALFILE] = None
        n[F.A_CONTENTS] = data
        n[F.A_SIZE] = len(data)
        n[F.A_CTIME] = time.time()
        BS._STATUS_CACHE.clear()

    def commit_install(self):
        """dpkg status, .list files, binaries and session-local commands for what was just installed."""
        try:
            txt = self.text("/var/lib/dpkg/status")
            blocks = []
            fs = self.session_status()
            cmds = _session_commands(self.protocol)
            for n in self.newpk:
                u = UNIVERSE[n]
                blocks.append((n, _status_block(n, u["ver"], u["arch"], "", u["inst"], ", ".join(u["deps"]), u["desc"],
                                                section="libs" if n.startswith("lib") else "net",
                                                maint="Debian Maintainers <debian-devel@lists.debian.org>")))
                paths = []
                for b in u["bins"]:
                    sbin = n in ("iptables", "net-tools") and b not in ("netstat",) and b != "nft"
                    d = "/usr/sbin" if sbin or b in ("nft", "tcpdump", "iftop", "ufw") else "/usr/bin"
                    p = f"{d}/{b}"
                    paths.append(p)
                    if not fs.exists(p):
                        fs.mkfile(p, 0, 0, 20000 + _size_for(p) * 3, 0o100755)
                    cls = INSTALLED_EMU.get(b)
                    if cls is None:
                        safe = re.sub(r"[^A-Za-z0-9]", "_", b)
                        cls = type(f"Command_stub_{safe}", (BS.Command_stub,), {"cmd_name": b, "pkg": n, "sbin": d == "/usr/sbin"})
                    cmds[p] = cls
                    if d == "/usr/bin":
                        cmds[b] = cls
                    else:
                        cmds[f"/sbin/{b}"] = cls
                if n == "net-tools":
                    for b, d in (("netstat", "/usr/bin"), ("ifconfig", "/usr/sbin"), ("route", "/usr/sbin"), ("arp", "/usr/sbin")):
                        p = f"{d}/{b}"
                        if not fs.exists(p):
                            fs.mkfile(p, 0, 0, 60000 + _size_for(p), 0o100755)
                        paths.append(p)
                    cmds["/usr/bin/netstat"] = cmds["netstat"] = Command_netstat
                lst = _list_text(sorted(set(paths + [f"/usr/share/doc/{n}"])))
                info = f"/var/lib/dpkg/info/{n}{':amd64' if n.startswith('lib') and u['arch'] == 'amd64' else ''}.list"
                try:
                    fs.mkfile(info, 0, 0, len(lst), 0o100644)
                    node = fs.getfile(info)
                    node[F.A_CONTENTS] = lst
                except Exception:
                    pass
            if blocks:
                self.write_status(_merge_status(txt, blocks))
        except Exception:
            import traceback
            self._log.error("r12 apt commit failed: {e}", e=traceback.format_exc())

    # ---------------------------------------------------------------- remove
    def do_remove(self, names, purge=False, auto=False):
        pk = self.pk()
        sim = "sim" in self.flags
        self.progress("Reading package lists")
        self.progress("Building dependency tree")
        self.progress("Reading state information")
        if auto and not names:
            if self.quiet < 2:
                self.write("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
            return
        gone, ok = [], []
        for raw in names:
            n = raw.split("=")[0].split(":")[0]
            if n in pk and pk[n]["status"].endswith(" installed"):
                ok.append(n)
            elif n in UNIVERSE or n in pk:
                gone.append(n)
            else:
                self.errorWrite(f"E: Unable to locate package {n}\n")
                self.exit_code = 100
                return
        for n in gone:
            if self.quiet < 2:
                self.write(f"Package '{n}' is not installed, so not removed\n")
        if not ok:
            if self.quiet < 2:
                self.write("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
            return
        ess = [n for n in ok if (pk[n].get("extra") or {}).get("Essential") == "yes" or (pk[n].get("extra") or {}).get("Priority") == "required"]
        if ess and not sim:
            self.write("WARNING: The following essential packages will be removed.\nThis should NOT be done unless you know exactly what you are doing!\n"
                       + _wrap_pkgs(ess, self.cols()))
            self.write(f"0 upgraded, 0 newly installed, {len(ok)} to remove and 0 not upgraded.\n")
            self.errorWrite("E: Essential packages were removed and -y was used.\n" if "yes" in self.flags else "")
            self.write("You are about to do something potentially harmful.\nTo continue type in the phrase 'Yes, do as I say!'\n ?] ")
            self.write("Abort.\n")
            self.exit_code = 1
            return
        if self.quiet < 2:
            self.write("The following packages will be REMOVED:\n" + _wrap_pkgs([n + ("*" if purge else "") for n in ok], self.cols()))
            self.write(f"0 upgraded, 0 newly installed, {len(ok)} to remove and 0 not upgraded.\n")
        if sim:
            for n in ok:
                self.write(f"{'Purg' if purge else 'Remv'} {n} [{pk[n]['ver']}]\n")
            return
        freed = sum(int((pk[n].get("extra") or {}).get("Installed-Size", "100") or 100) for n in ok) * 1024
        if self.quiet < 2:
            self.write(f"After this operation, {_fmt_size(freed)} disk space will be freed.\n")
        self.rm = ok
        self.rm_purge = purge
        if "yes" not in self.flags:
            self.write("Do you want to continue? [Y/n] ")
            if self.input_data is not None:
                self.write("Abort.\n")
                self.exit_code = 1
                return
            self.state = "confirm_rm"
            return True
        self.start_remove()
        return True

    def start_remove(self):
        pk = self.pk()
        dbn = self.db_count()
        self.steps = [(0.3, f"(Reading database ... {dbn} files and directories currently installed.)\n")]
        for n in self.rm:
            self.steps.append((0.2, f"Removing {n} ({pk[n]['ver']}) ...\n"))
        if self.rm_purge:
            for n in self.rm:
                self.steps.append((0.1, f"Purging configuration files for {n} ({pk[n]['ver']}) ...\n"))
        self.steps.append((0.3, f"Processing triggers for man-db ({pk.get('man-db', {}).get('ver', '2.11.2-2')}) ...\n"))
        if self.quiet >= 2:
            self.steps = [(d, "") for d, _ in self.steps]

        def commit():
            fs = self.session_status()
            cmds = _session_commands(self.protocol)
            for n in self.rm:
                for info in (f"/var/lib/dpkg/info/{n}.list", f"/var/lib/dpkg/info/{n}:amd64.list"):
                    lst = self.text(info)
                    if not lst:
                        continue
                    for path in lst.splitlines():
                        node = fs.getfile(path, follow_symlinks=False) if path.startswith("/usr/") else None
                        if node is None or node[F.A_TYPE] == F.T_DIR:
                            continue
                        try:
                            fs.remove(path)
                        except Exception:
                            pass
                        for k in (path, posixpath.basename(path), "/bin/" + posixpath.basename(path),
                                  "/sbin/" + posixpath.basename(path)):
                            if k in cmds and (k == path or k.endswith("/" + posixpath.basename(path)) or k == posixpath.basename(path)):
                                cmds.pop(k, None)
                    for suf in (".list", ".md5sums"):
                        try:
                            fs.remove(info[:-5] + suf)
                        except Exception:
                            pass
            txt = self.text("/var/lib/dpkg/status")
            parts = [b for b in re.split(r"\n\n+", txt.strip()) if b.strip()]
            keep = [b for b in parts if not any(re.search(rf"^Package: {re.escape(n)}$", b, re.M) for n in self.rm)]
            self.write_status("\n\n".join(keep) + "\n\n")
        self.run_steps(commit)


_orig_line = Command_apt.lineReceived


def _apt_line(self, line):
    if getattr(self, "state", None) == "confirm_rm":
        self.state = None
        if line.strip().lower() in ("", "y", "yes"):
            self.start_remove()
        else:
            self.write("Abort.\n")
            self.exit(1)
        return
    return _orig_line(self, line)


Command_apt.lineReceived = _apt_line


class Command_apt_get(Command_apt):
    cmd_name = "apt-get"


_reg(Command_apt, ["apt"])
_reg(Command_apt_get, ["apt-get"])


# =============================================================================================== netstat / iptables
# Only reachable after `apt install net-tools|iptables` as root in the same session (neither is installed here).
class Command_netstat(B):
    cmd_name = "netstat"

    def run(self):
        try:
            opts, rest = getopt.gnu_getopt(list(self.args), "atulnpexWrioscvgMNFCZ46", ["all", "tcp", "udp", "listening", "numeric",
                                                                                    "program", "extend", "route", "interfaces", "wide", "statistics", "continuous", "verbose", "version", "help", "groups", "unix"])
        except getopt.GetoptError as e:
            self.errorWrite(f"netstat: invalid option -- '{e.opt}'\nusage: netstat [-vWeenNcCF] [<Af>] -r         netstat {{-h|--help|-V|--version|-i|-I<Iface>}}\n")
            self.exit_code = 1
            return
        f = {k for k, _ in opts}
        if "-V" in f or "--version" in f:
            self.write("net-tools 2.10\nFernando Lopez-Lezcano, Bernd Eckenfels, Phil Blundell, Tuan Hoang, Brian Micek and others\n+NEW_ADDRT +RTF_IRTT +RTF_REJECT +FW_MASQUERADE +I18N +SELINUX\n"
                       "AF: (inet) +UNIX +INET +INET6 +IPX +AX25 +NETROM +X25 +ATALK +ECONET +ROSE -BLUETOOTH\nHW:  +ETHER +ARC +SLIP +PPP +TUNNEL -TR +AX25 +NETROM +X25 +FR +ROSE +ASH +SIT +FDDI +HIPPI +HDLC/LAPB +EUI64\n")
            return
        if "-r" in f or "--route" in f:
            self.write("Kernel IP routing table\nDestination     Gateway         Genmask         Flags   MSS Window  irtt Iface\n"
                       f"{'0.0.0.0' if '-n' in f else 'default':<16}{'10.0.3.1' if '-n' in f else '_gateway':<16}0.0.0.0         UG        0 0          0 eth0\n"
                       f"{'10.0.3.0' if '-n' in f else '10.0.3.0':<16}0.0.0.0         255.255.255.0   U         0 0          0 eth0\n")
            return
        num = "-n" in f or "--numeric" in f
        tcp = "-t" in f or "--tcp" in f
        udp = "-u" in f or "--udp" in f
        if not tcp and not udp:
            tcp = udp = True
        listen = "-l" in f or "--listening"in f
        allm = "-a" in f or "--all" in f
        prog = "-p" in f or "--program" in f
        title = "(only servers)" if listen else ("(servers and established)" if allm else "(w/o servers)")
        self.write(f"Active Internet connections {title}\n")
        hdr = "Proto Recv-Q Send-Q Local Address           Foreign Address         State      "
        self.write(hdr + (" PID/Program name    \n" if prog else "\n"))
        if prog and not self.is_root:
            pass
        rows = []
        for proto, addr, port, rq, sq, comm, pid, fd in SX.SOCKETS:
            if proto == "tcp" and not tcp or proto == "udp" and not udp:
                continue
            if not (listen or allm):
                continue
            v6 = addr.startswith("[")
            pname = SX.SERVICES.get(port, str(port)) if not num else str(port)
            a = ("::" if v6 else ("0.0.0.0" if addr == "0.0.0.0" else (getattr(self.protocol, "kippoIP", "10.0.3.81"))))
            local = f"{':::' if v6 and num else ('[::]:' if v6 else a + ':')}{pname}" if v6 else f"{a}:{pname}"
            if v6:
                local = f":::{pname}" if num else f"[::]:{pname}"
            foreign = (":::*" if num else "[::]:*") if v6 else "0.0.0.0:*"
            ptxt = (f"{pid}/{comm}" if self.is_root else "-") if prog else ""
            state = "LISTEN" if proto == "tcp" else ""
            rows.append(f"{proto + ('6' if v6 else ''):<5} {rq:>6} {sq if proto == 'udp' else 0:>6} {local:<23} {foreign:<23} {state:<11}{(' ' + ptxt) if prog else ''}\n")
        if tcp and not listen:
            try:
                me, cip, cport = getattr(self.protocol, "kippoIP", "10.0.3.81"), self.protocol.realClientIP, self.protocol.realClientPort
                rows.append(f"{'tcp':<5} {0:>6} {36:>6} {me + (':22' if num else ':ssh'):<23} {cip + ':' + str(cport):<23} {'ESTABLISHED':<11}"
                            f"{(' ' + ('-' if not self.is_root else '32012/sshd: ' + self.username)) if prog else ''}\n")
            except Exception:
                pass
        for r in rows:
            self.write(r)


IPT_NOROOT = "iptables v1.8.9 (nf_tables): Could not fetch rule set generation id: Permission denied (you must be root)\n"


class Command_iptables(B):
    cmd_name = "iptables"

    def run(self):
        a = list(self.args)
        if "-V" in a or "--version" in a:
            self.write("iptables v1.8.9 (nf_tables)\n")
            return
        if not self.is_root:
            self.errorWrite(IPT_NOROOT)
            self.exit_code = 4
            return
        if not a:
            self.errorWrite("iptables v1.8.9 (nf_tables): no command specified\nTry `iptables -h' or 'iptables --help' for more information.\n")
            self.exit_code = 2
            return
        chains = ["INPUT", "FORWARD", "OUTPUT"]
        if any(x in ("-L", "--list") for x in a):
            for i, c in enumerate(chains):
                if i:
                    self.write("\n")
                self.write(f"Chain {c} (policy ACCEPT)\ntarget     prot opt source               destination         \n")
            return
        if any(x in ("-S", "--list-rules") for x in a):
            self.write("".join(f"-P {c} ACCEPT\n" for c in chains))
            return


INSTALLED_EMU = {"iptables": Command_iptables, "ip6tables": Command_iptables, "netstat": Command_netstat}


# =============================================================================================== busybox
BUSYBOX_HELP = (BUSYBOX_VER + "\nBusyBox is copyrighted by many authors between 1998-2015.\n"
                "Licensed under GPLv2. See source distribution for detailed\ncopyright notices.\n\n"
                "Usage: busybox [function [arguments]...]\n   or: busybox --list[-full]\n   or: busybox --show SCRIPT\n"
                "   or: busybox --install [-s] [DIR]\n   or: function [arguments]...\n\n"
                "\tBusyBox is a multi-call binary that combines many common Unix\n\tutilities into a single executable.  Most people will create a\n"
                "\tlink to busybox for each function they wish to use and BusyBox\n\twill act like whatever it was invoked as.\n\n"
                "Currently defined functions:\n")


def _busybox_funcs():
    out, line = [], "\t"
    names = [x for x in BUSYBOX_APPLETS if x != "busybox"]
    for i, n in enumerate(names):
        piece = n + ("," if i < len(names) - 1 else "")
        if len(line.expandtabs()) + len(piece) + 1 > 78 and line.strip():
            out.append(line.rstrip())
            line = "\t"
        line += piece + " "
    out.append(line.rstrip())
    return "\n".join(out) + "\n"


BB_USAGE = {
    "ftpget": "Usage: ftpget [OPTIONS] HOST [LOCAL_FILE] REMOTE_FILE\n\nDownload a file via FTP\n\n\t-c\tContinue previous transfer\n"
              "\t-v\tVerbose\n\t-u USER\tUsername\n\t-p PASS\tPassword\n\t-P PORT\n",
    "ftpput": "Usage: ftpput [OPTIONS] HOST [REMOTE_FILE] LOCAL_FILE\n\nUpload a file to a FTP server\n\n\t-v\tVerbose\n"
              "\t-u USER\tUsername\n\t-p PASS\tPassword\n\t-P PORT\n",
    "tftp": "Usage: tftp [OPTIONS] HOST [PORT]\n\nTransfer a file from/to tftp server\n\n\t-l FILE\tLocal FILE\n\t-r FILE\tRemote FILE\n"
            "\t-g\tGet file\n\t-p\tPut file\n\t-b SIZE\tTransfer blocks in bytes\n",
    "wget": "Usage: wget [-cqS] [--spider] [-O FILE] [-o LOGFILE] [--header STR]\n\t[--post-data STR | --post-file FILE] [-Y on/off]\n"
            "\t[--no-check-certificate] [-P DIR] [-U AGENT] [-T SEC] URL...\n\nRetrieve files via HTTP or FTP\n\n"
            "\t--spider\tOnly check URL existence: $? is 0 if exists\n\t--header STR\tAdd STR (of form 'header: value') to headers\n"
            "\t--post-data STR\tSend STR using POST method\n\t--post-file FILE\tSend FILE using POST method\n"
            "\t--no-check-certificate\tDon't validate the server's certificate\n\t-c\t\tContinue retrieval of aborted transfer\n"
            "\t-q\t\tQuiet\n\t-P DIR\t\tSave to DIR (default .)\n\t-S    \t\tShow server response\n\t-T SEC\t\tNetwork read timeout is SEC seconds\n"
            "\t-O FILE\t\tSave to FILE ('-' for stdout)\n\t-o LOGFILE\tLog messages to FILE\n\t-U STR\t\tUse STR for User-Agent header\n"
            "\t-Y on/off\tUse proxy\n",
}


def _stock(name):
    return _KEEP.get(name)


class Command_bb_ftpget(B):
    """busybox ftpget/ftpput: the stock Cowrie client (captures the payload) behind busybox 1.35's usage text."""
    cmd_name = "ftpget"

    def run(self):
        a = [x for x in self.args]
        try:
            _, rest = getopt.getopt(a, "cvu:p:P:")
        except getopt.GetoptError:
            rest = []
        if len(rest) < 2 or self.cmd_name == "ftpput":
            self.errorWrite(f"{BUSYBOX_VER}\n\n{BB_USAGE[self.cmd_name]}")
            self.exit_code = 1
            return
        cls = _stock("ftpget")
        if cls is None:
            self.errorWrite("ftpget: can't connect to remote host: Connection timed out\n")
            self.exit_code = 1
            return
        self.exec_command(self.pp, cls, *a)
        return True


class Command_bb_ftpput(Command_bb_ftpget):
    cmd_name = "ftpput"


class Command_bb_tftp(Command_bb_ftpget):
    cmd_name = "tftp"

    def run(self):
        a = list(self.args)
        has_r = any(x in ("-r",) or x.startswith("-r") for x in a) or "-c" in a
        host = [x for i, x in enumerate(a) if not x.startswith("-") and (i == 0 or a[i - 1] not in ("-r", "-l", "-b"))]
        if not host or not has_r:
            self.errorWrite(f"{BUSYBOX_VER}\n\n{BB_USAGE['tftp']}")
            self.exit_code = 1
            return
        cls = _stock("tftp")
        if cls is None:
            self.errorWrite("tftp: timeout\n")
            self.exit_code = 1
            return
        self.exec_command(self.pp, cls, *a)
        return True


class Command_busybox(B):
    cmd_name = "busybox"

    def run(self):
        a = list(self.args)
        if not a or a[0] in ("--help",):
            self.write(BUSYBOX_HELP + _busybox_funcs())  # busybox dup2(1, 2)s its own help onto stdout
            return
        if a[0] == "--list":
            self.write("".join(n + "\n" for n in BUSYBOX_APPLETS))
            return
        if a[0] == "--list-full":
            sbin = {"acpid", "adjtimex", "arp", "blkid", "blockdev", "depmod", "devmem", "fdisk", "findfs", "freeramdisk",
                    "fsfreeze", "fstrim", "getty", "halt", "hwclock", "ifconfig", "ifdown", "ifup", "init", "insmod", "ip",
                    "ipneigh", "klogd", "loadkmap", "logread", "losetup", "mdev", "mke2fs", "mkdosfs", "mkswap", "modinfo",
                    "modprobe", "nameif", "partprobe", "pivot_root", "poweroff", "reboot", "rmmod", "route", "run-init",
                    "setkeycodes", "start-stop-daemon", "swapoff", "swapon", "switch_root", "sysctl", "syslogd", "tc",
                    "telnetd", "tunctl", "udhcpc", "udhcpc6", "udhcpd", "vconfig", "watchdog"}
            for n in BUSYBOX_APPLETS:
                self.write(f"{'usr/sbin' if n in sbin else 'bin'}/{n}\n" if n != "busybox" else "bin/busybox\n")
            return
        if a[0] == "--install":
            if not self.is_root:
                self.errorWrite("busybox: /bin/[: Permission denied\n" if False else "")
            return
        if a[0].startswith("-"):
            self.errorWrite(f"busybox: unrecognized option '{a[0]}'\n" if a[0].startswith("--") else f"{a[0]}: applet not found\n")
            self.exit_code = 1 if a[0].startswith("--") else 127
            return
        applet = posixpath.basename(a[0])
        if applet not in BUSYBOX_APPLETS or applet == "busybox":
            self.errorWrite(f"{applet}: applet not found\n")
            self.exit_code = 127
            return
        rest = a[1:]
        if rest[:1] == ["--help"] and applet in BB_USAGE:
            self.errorWrite(f"{BUSYBOX_VER}\n\n{BB_USAGE[applet]}")
            return
        special = {"ftpget": Command_bb_ftpget, "ftpput": Command_bb_ftpput, "tftp": Command_bb_tftp,
                   "netstat": Command_netstat}
        cls = special.get(applet)
        if cls is None:
            cls = self.protocol.getCommand(applet, ["/usr/bin", "/bin", "/usr/sbin", "/sbin"], self.cwd)
        if cls is None:
            # an applet with no emulation here (hardware/boot tools): behave like it did nothing
            return
        if special.get(applet) is not None:
            try:
                self.pp.argv0 = applet
            except Exception:
                pass
            self.exec_command(self.pp, cls, *rest)
            return True
        return self.run_argv([applet] + rest, who="busybox")


_reg(Command_busybox, ["busybox"])


# =============================================================================================== nc (netcat-openbsd)
def _nc_base():
    try:
        from cowrie.commands.nc import Command_nc
        return Command_nc
    except Exception:
        return None


_NC = _nc_base()
NC_SERV = {22: "ssh", 873: "rsync", 25: "smtp", 80: "http", 443: "https", 53: "domain", 21: "ftp", 23: "telnet",
           3306: "mysql", 5432: "postgresql", 111: "sunrpc", 8080: "http-alt", 6379: "redis", 110: "pop3", 143: "imap"}

if _NC is not None:
    class Command_nc(_NC):
        def start(self):
            try:
                optlist, args = getopt.getopt(self.args, "46CDdFhklNnrStUuvZzI:i:M:m:O:P:p:q:s:T:V:W:w:X:x:")
            except getopt.GetoptError:
                return super().start()
            o = {k: v for k, v in optlist}
            if "-l" in o or "-h" in o or "-u" in o or "-U" in o or len(args) < 2:
                return super().start()
            host, port_s = args[0], args[1]
            m = re.fullmatch(r"(\d+)(?:-(\d+))?", port_s)
            if not m:
                return super().start()
            lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
            if not (0 < lo <= 65535 and 0 < hi <= 65535):
                return super().start()
            ip = self._local(host)
            self.nc_v = "-v" in o
            self.nc_z = "-z" in o
            self.nc_n = "-n" in o
            if ip is None:
                return self._remote(host, lo, o)
            from cowrie.shell import hh_r11 as R
            ports = list(range(min(lo, hi), max(lo, hi) + 1))
            rc = 1
            for p in ports:
                r = R._decide(self, "tcp", ip, p)
                shown = host if host == ip else f"{host} ({ip})"
                if r == "ok":
                    rc = 0
                    if self.nc_v:
                        self.errorWrite(f"Connection to {shown} {p} port [tcp/{NC_SERV.get(p, '*')}] succeeded!\n")
                    if not self.nc_z:
                        return self._session(p)
                else:
                    if self.nc_v or not self.nc_z:
                        self.errorWrite(f"nc: connect to {host} port {p} (tcp) failed: Connection refused\n")
            self.exit(rc)

        def _local(self, host):
            import ipaddress
            try:
                a = ipaddress.ip_address(host)
                own = getattr(self.protocol, "kippoIP", None) or "10.0.3.81"
                if a.is_loopback or str(a) in (own, "0.0.0.0"):
                    return str(a)
                return None
            except ValueError:
                try:
                    from cowrie.commands.netfw import _local_ip
                    return _local_ip(host)
                except Exception:
                    return "127.0.0.1" if host == "localhost" else None

        def _remote(self, host, port, o):
            import ipaddress
            try:
                a = ipaddress.ip_address(host)
            except ValueError:
                a = None
            drop = a is not None and (a.is_private or a.is_reserved or a.is_link_local) and str(a) != "169.254.169.254"
            if not drop:
                try:  # r13: the security list only passes TCP 80/443 to the internet (curl/wget/ssh agree)
                    from cowrie.commands.r13_egress import dropped
                    drop = dropped(self, host, port) is True
                except Exception:
                    drop = False
            if drop:
                # the egress security list drops it: SYN retries until connect() gives up (or -w)
                w = o.get("-w")
                self.nc_w = bool(w and w.isdigit() and int(w) > 0)
                secs = float(w) if self.nc_w and float(w) < 127.0 else random.uniform(127.0, 131.5)
                self._to = self.callLater(secs, self._timeout, host, port)
                return
            return super().start()

        def _timeout(self, host, port):
            if self.exited:
                return
            if self.nc_v or not self.nc_z:
                if getattr(self, "nc_w", False):
                    self.errorWrite(f"nc: connect to {host} port {port} (tcp) timed out: Operation now in progress\n")
                else:
                    self.errorWrite(f"nc: connect to {host} port {port} (tcp) failed: Connection timed out\n")
            self.exit(1)

        def _session(self, port):
            self.nc_port = port
            if port == 22:
                self.writeBytes(f"{BS.SSH_BANNER}\r\n".encode())
            elif port == 873:
                self.writeBytes(b"@RSYNCD: 31.0 sha512 sha256 sha1 md5 md4\n")
            elif port == 25:
                self.writeBytes(f"220 {self.protocol.hostname} ESMTP Exim 4.96 {time.strftime('%a, %d %b %Y %H:%M:%S +0000', time.gmtime())}\r\n".encode())
            if self.input_data:
                self._reply(self.input_data.decode("utf-8", "replace"))
                self.exit(0)
                return
            self.nc_local = True

        def _reply(self, data):
            p = getattr(self, "nc_port", 0)
            if p == 22:
                self.writeBytes(b"Invalid SSH identification string.\r\n")
                return True
            if p == 873:
                self.writeBytes(b"@ERROR: protocol startup error\n")
                return True
            if p == 25:
                cmd = data.strip().split(" ")[0].upper()
                if cmd == "QUIT":
                    self.writeBytes(f"221 {self.protocol.hostname} closing connection\r\n".encode())
                    return True
                self.writeBytes(b"250 OK\r\n" if cmd in ("HELO", "EHLO", "NOOP", "RSET") else b"500 unrecognized command\r\n")
            return False

        def lineReceived(self, line):
            if getattr(self, "nc_local", False):
                if self._reply(line):
                    self.exit(0)
                return
            return super().lineReceived(line)

        def handle_CTRL_C(self):
            t = getattr(self, "_to", None)
            if t is not None and t.active():
                t.cancel()
            if getattr(self, "nc_local", False) or t is not None:
                self.write("^C\n")
                self.exit(130)
                return
            return super().handle_CTRL_C()

        def eofReceived(self):
            if getattr(self, "nc_local", False):
                self.exit(0)
                return
            return super().eofReceived()

        def connectionEstablished(self, protocol):
            if self.exited:
                return super().connectionEstablished(protocol)
            v = self.verbose
            self.verbose = False
            super().connectionEstablished(protocol)
            self.verbose = v
            if v:
                shown = self.host
                self.errorWrite(f"Connection to {shown} {self.port} port [tcp/{NC_SERV.get(self.port, '*')}] succeeded!\n")

        def connectionFailed(self, reason):
            from twisted.internet import error as _err
            msg = "Connection timed out" if reason.check(_err.TimeoutError) else "Connection refused"
            if self.verbose or not self.zero_io:
                self.errorWrite(f"nc: connect to {self.host} port {self.port} (tcp) failed: {msg}\n")
            self.exit(1)

    _reg(Command_nc, ["nc", "netcat", "nc.openbsd"])


# =============================================================================================== man-db
MAN_DIRS = ["/usr/local/share/man", "/usr/share/man"]
MAN_ORDER = ["1", "n", "l", "8", "3", "0", "2", "3type", "3posix", "3pm", "3perl", "3am", "5", "4", "9", "6", "7"]
SECTION_TITLE = {"1": "User Commands", "2": "System Calls Manual", "3": "Library Functions Manual",
                 "4": "Kernel Interfaces Manual", "5": "File Formats Manual", "6": "Games Manual",
                 "7": "Miscellaneous Information Manual", "8": "System Manager's Manual", "9": "Kernel Developer's Manual"}
SPECIAL = {"em": "—", "en": "–", "aq": "'", "dq": '"', "bu": "·", "co": "©", "rg": "®",
           "lq": "“", "rq": "”", "oq": "‘", "cq": "’", "ga": "`", "ti": "~", "ha": "^", "rs": "\\",
           "mi": "-", "hy": "-", "pl": "+", "eq": "=", "lt": "<", "gt": ">", "<=": "≤", ">=": "≥", "mu": "×",
           "de": "°", "tm": "™", "Fo": "«", "Fc": "»", "fo": "‹", "fc": "›", "sq": "□",
           "ba": "|", "bv": "|", "or": "|", "->": "→", "<-": "←", "aa": "´", "a-": "¯", "ss": "ß",
           "ul": "_", "sl": "/", "ct": "¢", "Po": "£", "Ye": "¥", "Eu": "€", "dg": "†", "sc": "§",
           "ps": "¶", "+-": "±", "lB": "[", "rB": "]", "lC": "{", "rC": "}", "at": "@", "sh": "#", "Do": "$",
           "fm": "′", "pc": "·", "ua": "↑", "da": "↓", "rA": "⇒", "lA": "⇐", "hA": "⇔",
           "u2010": "‐", "u2014": "—"}
STRINGS = {"R": "®", "Tm": "™", "lq": "“", "rq": "”", "(lq": "“", "(rq": "”"}


def _esc(s: str, strings) -> str:
    out = []
    i = 0
    n = len(s)
    while i < n:
        c = s[i]
        if c != "\\":
            out.append(c)
            i += 1
            continue
        if i + 1 >= n:
            break
        d = s[i + 1]
        i += 2
        if d == "f":
            if i < n and s[i] == "(":
                i += 3
            elif i < n and s[i] == "[":
                j = s.find("]", i)
                i = j + 1 if j > 0 else n
            else:
                i += 1
        elif d == "(":
            out.append(SPECIAL.get(s[i:i + 2], ""))
            i += 2
        elif d == "[":
            j = s.find("]", i)
            name = s[i:j] if j > 0 else ""
            out.append(SPECIAL.get(name, chr(int(name[1:], 16)) if re.fullmatch(r"u[0-9A-F]{4,5}", name) else ""))
            i = j + 1 if j > 0 else n
        elif d == "*":
            if i < n and s[i] == "(":
                out.append(strings.get(s[i + 1:i + 3], ""))
                i += 3
            elif i < n and s[i] == "[":
                j = s.find("]", i)
                out.append(strings.get(s[i + 1:j], ""))
                i = j + 1 if j > 0 else n
            else:
                out.append(strings.get(s[i:i + 1], ""))
                i += 1
        elif d == "s":
            if i < n and s[i] in "+-":
                i += 1
            if i < n and s[i] == "(":
                i += 3
            elif i < n and s[i] == "[":
                j = s.find("]", i)
                i = j + 1 if j > 0 else n
            else:
                while i < n and s[i].isdigit():
                    i += 1
        elif d in "-":
            out.append("-")
        elif d == "e" or d == "\\":
            out.append("\\")
        elif d in "&|^c%:),/":
            pass
        elif d in " ~0":
            out.append(" ")
        elif d == "'":
            out.append("´")
        elif d == "`":
            out.append("`")
        elif d == ".":
            out.append(".")
        elif d == "\"":
            break  # comment
        elif d in "nwhvkoMmXYZgz" and i < n and s[i] in "([\'":
            if s[i] == "(":
                i += 3
            elif s[i] == "[":
                j = s.find("]", i)
                i = j + 1 if j > 0 else n
            else:
                j = s.find("'", i + 1)
                i = j + 1 if j > 0 else n
        elif d in "nwhvkoMmXYZgz":
            i += 1
        else:
            out.append(d)
    return "".join(out)


def _args(line):
    out, cur, q, i = [], "", False, 0
    while i < len(line):
        c = line[i]
        if c == '"':
            if q and i + 1 < len(line) and line[i + 1] == '"':
                cur += '"'
                i += 2
                continue
            q = not q
            i += 1
            continue
        if c in " \t" and not q:
            if cur:
                out.append(cur)
                cur = ""
            i += 1
            continue
        cur += c
        i += 1
    if cur:
        out.append(cur)
    return out


class ManRenderer:
    def __init__(self, width=80):
        self.W = max(width, 30)
        self.LL = self.W - 2
        self.out = []
        self.base = 7
        self.rs = []
        self.ind = 7
        self.hang = None       # pending tag (TP/IP) for the next fill line
        self.words = []
        self.nofill = False
        self.pd = 1
        self.strings = dict(STRINGS)
        self.title = ("", "", "", "", "")
        self.tp_next = False
        self.tp_ind = 7
        self.pending_font_next = None
        self.after_head = False

    def blank(self):
        if self.out and self.out[-1] != "":
            self.out.append("")

    def flush(self, last=True):
        if not self.words and self.hang is None:
            return
        self.after_head = False
        width = self.LL - self.ind
        lines = []
        cur = []
        for w in self.words:
            ln = sum(len(x) for x in cur) + len(cur)
            if cur and ln + len(w) > width:
                lines.append(cur)
                cur = [w]
            else:
                cur.append(w)
        if cur:
            lines.append(cur)
        if not lines:
            lines = [[]]
        for k, ws in enumerate(lines):
            text = " ".join(ws)
            if k < len(lines) - 1 and len(ws) > 1:  # adjust both margins
                gaps = len(ws) - 1
                extra = width - (sum(len(x) for x in ws) + gaps)
                if 0 < extra < width // 2:
                    sp = [1] * gaps
                    j = 0
                    order = list(range(gaps))[::-1] if len(self.out) % 2 else list(range(gaps))
                    while extra > 0:
                        sp[order[j % gaps]] += 1
                        extra -= 1
                        j += 1
                    text = "".join(w + (" " * sp[t] if t < gaps else "") for t, w in enumerate(ws))
            if k == 0 and self.hang is not None:
                tag = self.hang
                tind = self.ind - self.tp_ind
                if len(tag) + 1 <= self.tp_ind:
                    self.out.append((" " * tind + tag.ljust(self.tp_ind) + text).rstrip())
                else:
                    self.out.append((" " * tind + tag).rstrip())
                    self.out.append((" " * self.ind + text).rstrip())
                self.hang = None
            else:
                self.out.append((" " * self.ind + text).rstrip())
        self.words = []

    def text(self, s):
        s = _esc(s, self.strings)
        if self.nofill:
            self.out.append((" " * self.ind + s).rstrip())
            self.after_head = False
            return
        if self.tp_next:
            self.tp_next = False
            self.hang = s.strip()
            return
        if not s.strip():
            self.flush()
            self.blank()
            return
        if s.startswith((" ", "\t")):
            self.flush()
        self.words += s.split()

    def para(self, ind=None):
        self.flush()
        if self.pd and not self.after_head:
            self.blank()
        self.ind = self.base + (ind or 0)

    def req(self, line):
        m = re.match(r"^[.']\s*(\S+)\s*(.*)$", line)
        if not m:
            return
        r, rest = m.group(1), m.group(2)
        a = _args(rest)
        if r == "TH":
            a += [""] * 5
            sec = a[1]
            self.title = (a[0], sec, a[2], a[3], a[4] or SECTION_TITLE.get(sec[:1], ""))
        elif r in ("SH", "SS"):
            self.flush()
            self.blank()
            self.rs = []
            self.base = 7
            head = _esc(" ".join(a), self.strings)
            if not head:
                self.tp_next = False
                self.pending_head = r
                return
            self.out.append((" " * (0 if r == "SH" else 3)) + head)
            self.after_head = True
            self.ind = self.base
            self.pd = 1
        elif r in ("PP", "P", "LP"):
            self.para()
        elif r == "TP":
            self.para(self._num(a[0]) if a else None)
            self.tp_ind = self._num(a[0]) if a else 7
            self.ind = self.base + self.tp_ind
            self.tp_next = True
        elif r == "TQ":
            self.flush()
            self.ind = self.base + self.tp_ind
            self.tp_next = True
        elif r == "IP":
            self.tp_ind = self._num(a[1]) if len(a) > 1 else 7
            self.para()
            self.ind = self.base + self.tp_ind
            if a and a[0]:
                self.hang = _esc(a[0], self.strings)
        elif r == "HP":
            self.para()
        elif r == "RS":
            self.flush()
            self.rs.append(self.base)
            self.base = self.ind + (self._num(a[0]) if a else 0) if a else self.ind
            if not a:
                self.base = self.ind
            self.ind = self.base
        elif r == "RE":
            self.flush()
            self.base = self.rs.pop() if self.rs else 7
            self.ind = self.base
        elif r in ("br",):
            self.flush()
        elif r == "sp":
            self.flush()
            self.out.append("")
        elif r in ("nf", "EX"):
            self.flush()
            self.nofill = True
        elif r in ("fi", "EE"):
            self.flush()
            self.nofill = False
        elif r == "PD":
            self.pd = 0 if (a and a[0].startswith("0")) else 1
        elif r in ("B", "I", "SB", "SM"):
            if a:
                self.text(" ".join(a))
            else:
                self.pending_font_next = True
        elif r in ("BR", "RB", "BI", "IB", "RI", "IR"):
            self.text("".join(a))
        elif r in ("UR", "MT"):
            self.url = a[0] if a else ""
        elif r in ("UE", "ME"):
            u = getattr(self, "url", "")
            if u:
                self.words.append(f"⟨{u}⟩" + ("".join(a) if a else ""))
            self.url = ""
        elif r == "ds" and len(a) >= 2:
            self.strings[a[0]] = _esc(" ".join(a[1:]), self.strings)
        elif r == "ti":
            self.flush()
        elif r == "in":
            self.flush()
            if a:
                v = a[0]
                if v.startswith("+"):
                    self.ind += self._num(v[1:])
                elif v.startswith("-"):
                    self.ind = max(0, self.ind - self._num(v[1:]))
                else:
                    self.ind = self.base + self._num(v)
            else:
                self.ind = self.base

    @staticmethod
    def _num(v):
        m = re.match(r"^[+-]?(\d+(?:\.\d+)?)", v or "")
        if not m:
            return 7
        x = float(m.group(1))
        if (v or "").rstrip().endswith("i"):
            x *= 10
        return int(round(x))

    def render(self, src: str):
        lines = src.replace("\r", "").split("\n")
        i = 0
        skip_until = None
        while i < len(lines):
            ln = lines[i]
            i += 1
            while ln.endswith("\\") and not ln.endswith("\\\\") and i < len(lines):
                ln = ln[:-1] + lines[i]
                i += 1
            if skip_until is not None:
                if ln.strip().startswith(skip_until):
                    skip_until = None
                continue
            if ln.startswith((".\\\"", "'\\\"", '.\\"', "\\\"")) or ln.strip() in (".", "'"):
                continue
            if ln.startswith((".", "'")) and len(ln) > 1:
                rq = ln[1:].lstrip().split(" ")[0]
                if rq in ("de", "de1", "am", "ig"):
                    skip_until = ".."
                    continue
                if rq in ("if", "ie", "el", "nr", "ad", "na", "hy", "nh", "ne", "so", "mso", "ft", "ps", "vs",
                          "ll", "lt", "ta", "tr", "cs", "ss", "IX", "TS", "TE", "T&", "rm", "rn", "als", "do", "ec",
                          "eo", "cc", "c2", "hw", "hc", "pc", "ev", "ch", "wh", "it", "itc", "fam", "Dd", "Dt", "Os",
                          "lf", "char", "chop", "nop", "\\}", "OP", "YS", "SY", "MR"):
                    if rq in ("if", "ie", "el") and "\\{" in ln:
                        depth = ln.count("\\{") - ln.count("\\}")
                        while depth > 0 and i < len(lines):
                            depth += lines[i].count("\\{") - lines[i].count("\\}")
                            i += 1
                    if rq == "MR":
                        a = _args(ln[3:])
                        if a:
                            self.text(f"{a[0]}({a[1] if len(a) > 1 else ''}){a[2] if len(a) > 2 else ''}")
                    if rq == "OP":
                        a = _args(ln[3:])
                        self.text("[" + " ".join(a) + "]")
                    continue
                if getattr(self, "pending_head", None):
                    pass
                self.req(ln)
                continue
            if getattr(self, "pending_head", None):
                kind = self.pending_head
                self.pending_head = None
                self.out.append((" " * (0 if kind == "SH" else 3)) + _esc(ln, self.strings))
                self.after_head = True
                self.ind = self.base
                continue
            self.text(ln)
        self.flush()
        return self.page()

    def page(self):
        name, sec, date, src, manual = self.title
        left = f"{name}({sec})"
        mid = manual
        pad = self.LL - len(left) * 2
        head = left + mid.center(max(pad, len(mid))) + left if pad > len(mid) else f"{left} {mid} {left}"
        body = list(self.out)
        while body and body[0] == "":
            body.pop(0)
        while body and body[-1] == "":
            body.pop()
        foot_mid = date
        rest = self.LL - len(src) - len(left)
        foot = src + foot_mid.center(max(rest, len(foot_mid))) + left if rest > len(foot_mid) else f"{src} {foot_mid} {left}"
        return "\n".join([head, ""] + body + ["", foot]) + "\n"


_WHATIS: dict = {}


def _man_find(cmd, name, section=None):
    """-> (path, section) of the page, following MAN_ORDER."""
    secs = [section] if section else MAN_ORDER
    for d in MAN_DIRS:
        for s in secs:
            sd = f"{d}/man{s[:1]}"
            for ext in (f".{s}.gz", f".{s}", f".{s[:1]}.gz") if s else ():
                p = f"{sd}/{name}{ext}"
                if cmd.fs.exists(p):
                    return p, s
    if section is None:
        for d in MAN_DIRS:
            try:
                for sub in cmd.fs.listdir(d):
                    if not sub.startswith("man"):
                        continue
                    for fn in cmd.fs.listdir(f"{d}/{sub}"):
                        if fn.startswith(name + ".") and re.fullmatch(re.escape(name) + r"\.(\d\w*)(\.gz)?", fn):
                            return f"{d}/{sub}/{fn}", re.fullmatch(re.escape(name) + r"\.(\d\w*)(\.gz)?", fn).group(1)
            except Exception:
                continue
    return None, None


def _man_source(cmd, path, depth=0):
    try:
        data = bytes(cmd.fs.file_contents(path) or b"")
    except Exception:
        return None
    if data[:2] == b"\x1f\x8b":
        try:
            data = gzip.decompress(data)
        except Exception:
            return None
    txt = data.decode("utf-8", "replace")
    m = re.match(r"^\.so\s+(\S+)", txt.lstrip())
    if m and depth < 3:
        tgt = m.group(1)
        for base in MAN_DIRS:
            for cand in (f"{base}/{tgt}", f"{base}/{tgt}.gz"):
                if cmd.fs.exists(cand):
                    return _man_source(cmd, cand, depth + 1)
        return None
    return txt


def _whatis_line(cmd, path, name, sec):
    key = path
    if key in _WHATIS:
        return _WHATIS[key]
    src = _man_source(cmd, path) or ""
    desc = ""
    m = re.search(r"^\.SH\s+\"?(NAME|NOM|NAMN|NOMBRE)\"?\s*\n(.*?)(?=^\.SH)", src, re.M | re.S)
    if m:
        body = " ".join(_esc(x, STRINGS) for x in m.group(2).splitlines() if x and not x.startswith((".", "'")))
        if " - " in body:
            desc = body.split(" - ", 1)[1].strip()
        elif "—" in body:
            desc = body.split("—", 1)[1].strip()
    if len(_WHATIS) < 4000:
        _WHATIS[key] = desc
    return desc


class Command_man(BS.Command_pager):
    cmd_name = "man"

    def run(self):
        a = list(self.args)
        n = self.cmd_name
        if n in ("whatis", "apropos"):
            return self.do_whatis(a, apropos=n == "apropos")
        if n == "manpath":
            self.write("/usr/local/man:/usr/local/share/man:/usr/share/man\n")
            return
        if "--version" in a or "-V" in a:
            self.write("man 2.11.2\n")
            return
        if "-h" in a or "--help" in a:
            self.write("Usage: man [OPTION...] [SECTION] PAGE...\n\n  -C, --config-file=FILE     use this user configuration file\n"
                       "  -d, --debug                emit debugging messages\n  -D, --default              reset all options to their default values\n"
                       "  -f, --whatis               equivalent to whatis\n  -k, --apropos              equivalent to apropos\n"
                       "  -w, --where, --path, --location\n                             print physical location of man page(s)\n"
                       "  -?, --help                 give this help list\n      --usage                give a short usage message\n"
                       "  -V, --version              print program version\n")
            return
        if "-k" in a or "--apropos" in a:
            return self.do_whatis([x for x in a if x not in ("-k", "--apropos")], apropos=True)
        if "-f" in a or "--whatis" in a:
            return self.do_whatis([x for x in a if x not in ("-f", "--whatis")], apropos=False)
        where = any(x in ("-w", "--where", "--path", "--location") for x in a)
        ops = [x for x in a if not x.startswith("-")]
        if not ops:
            self.errorWrite("What manual page do you want?\nFor example, try 'man man'.\n")
            self.exit_code = 1
            return
        sec = None
        if len(ops) > 1 and re.fullmatch(r"[0-9n](\w+)?", ops[0]):
            sec, ops = ops[0], ops[1:]
        m = re.fullmatch(r"(.+)\((\d\w*)\)", ops[0])
        if m:
            ops[0], sec = m.group(1), m.group(2)
        texts = []
        for name in ops:
            path, s = _man_find(self, name, sec)
            if path is None:
                self.errorWrite(f"No manual entry for {name}\n" if not sec else f"No manual entry for {name} in section {sec}\n")
                self.exit_code = 16
                continue
            if where:
                self.write(path + "\n")
                continue
            src = _man_source(self, path)
            if src is None:
                self.errorWrite(f"man: can't open {path}: No such file or directory\nNo manual entry for {name}\n")
                self.exit_code = 16
                continue
            width = 80
            env_w = self.environ.get("MANWIDTH") or ""
            if env_w.isdigit():
                width = int(env_w)
            elif stdout_tty(self):
                width = term_size(self)[1]
            texts.append((name, s, ManRenderer(width).render(src)))
        if not texts:
            return
        if not stdout_tty(self):
            for _n, _s, t in texts:
                self.write(t)
            return
        self.is_more = False
        self.man_name = f"{texts[0][0]}({texts[0][1]})"
        return self.start_view("".join(t for _n, _s, t in texts))

    def draw(self):
        page = self.lines[self.top:self.top + self.rows - 1]
        out = "\r" + BS.CLR + "".join(ln[:self.ncols] + "\n" for ln in page) + "~\n" * (self.rows - 1 - len(page))
        end = self.top + self.rows - 1 >= len(self.lines)
        tail = " (END)" if end else ""
        out += f"\x1b[7m Manual page {self.man_name} line {self.top + 1}{tail} (press h for help or q to quit)\x1b[27m"
        self.write(out)

    def do_whatis(self, terms, apropos):
        terms = [t for t in terms if not t.startswith("-")]
        if not terms:
            self.errorWrite(f"{'apropos' if apropos else 'whatis'} what?\n")
            self.exit_code = 1
            return
        idx = self.index()
        found_any = False
        for t in terms:
            hits = []
            for name, sec, path in idx:
                if apropos:
                    try:
                        rx = re.compile(t, re.I)
                    except re.error:
                        rx = re.compile(re.escape(t), re.I)
                    if rx.search(name) or rx.search(_whatis_line(self, path, name, sec)):
                        hits.append((name, sec, path))
                elif name == t:
                    hits.append((name, sec, path))
            if not hits:
                self.write(f"{t}: nothing appropriate.\n")
                continue
            found_any = True
            for name, sec, path in sorted(set(hits)):
                self.write(f"{name} ({sec})".ljust(20) + " - " + (_whatis_line(self, path, name, sec) or "(unknown subject)") + "\n")
        if not found_any:
            self.exit_code = 16

    def index(self):
        if _WHATIS.get("__idx__"):
            return _WHATIS["__idx__"]
        out = []
        for d in MAN_DIRS:
            try:
                subs = [x for x in self.fs.listdir(d) if re.fullmatch(r"man\d\w*", x)]
            except Exception:
                continue
            for sub in subs:
                try:
                    for fn in self.fs.listdir(f"{d}/{sub}"):
                        m = re.fullmatch(r"(.+)\.(\d\w*?)(\.gz)?", fn)
                        if m:
                            out.append((m.group(1), m.group(2), f"{d}/{sub}/{fn}"))
                except Exception:
                    continue
        _WHATIS["__idx__"] = out
        return out


class Command_whatis(Command_man):
    cmd_name = "whatis"


class Command_apropos(Command_man):
    cmd_name = "apropos"


class Command_manpath(Command_man):
    cmd_name = "manpath"


_reg(Command_man, ["man"])
_reg(Command_whatis, ["whatis"])
_reg(Command_apropos, ["apropos"])
_reg(Command_manpath, ["manpath"])
for _b in ("mandb", "catman", "lexgrog", "man-recode"):
    _reg(type(f"Command_stub_{_b.replace('-', '_')}", (BS.Command_stub,), {"cmd_name": _b, "pkg": "man-db"}), [_b])
_reg_sbin(type("Command_stub_accessdb", (BS.Command_stub,), {"cmd_name": "accessdb", "pkg": "man-db", "sbin": True}), ["accessdb"])


# =============================================================================================== curl -V (#74)
def _fix_curl():
    try:
        from cowrie.commands import r8cmds as R8
        R8.CURL_VERSION = R8.CURL_VERSION.replace("OpenSSL/3.0.11", f"OpenSSL/{SSL_VER}") \
            .replace("security patched: 7.88.1-10+deb12u5", "security patched: 7.88.1-10+deb12u15")
    except Exception:
        pass


_fix_curl()
