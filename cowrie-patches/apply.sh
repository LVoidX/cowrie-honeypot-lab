#!/bin/bash
# Re-apply all lab Cowrie realism patches (idempotent). Run on the honeypot as root after copying
# D:\Claude\lab\honeypot\patches to /home/cowrie/cowrie/patches; re-run after every Cowrie update.
set -e
C=/home/cowrie/cowrie
cd $C
chown -R cowrie:cowrie patches
sudo -u cowrie cowrie-env/bin/python patches/bang_negation.py
sudo -u cowrie cowrie-env/bin/python patches/shift_return.py
sudo -u cowrie cowrie-env/bin/python patches/local_scope.py
sudo -u cowrie cowrie-env/bin/python patches/trap.py
sudo -u cowrie cowrie-env/bin/python patches/case_quotes.py
sudo -u cowrie cowrie-env/bin/python patches/glob_expand.py
sudo -u cowrie cowrie-env/bin/python patches/exit126.py
# which: print only the first PATH match (stock printed every match), unless -a
sudo -u cowrie cowrie-env/bin/python - <<'PY'
import pathlib
p = pathlib.Path("src/cowrie/commands/which.py"); s = p.read_text()
old = '                    found = True\n'
new = '                    found = True\n                    break  # lab realism patch: first match only\n'
if "lab realism patch" not in s:
    assert s.count(old) == 1, "which.py changed upstream"
    p.write_text(s.replace(old, new)); print("which patched")
else:
    print("which already patched")
PY
# fixed boot date ([honeypot] boot_epoch) so uptime/top/last/proc agree with ps START "Oct21" across restarts;
# ps: the session's sshd/bash/ps rows say START = now (stock "Jul22"/"06:30") and "sshd: root@pts/0" like Debian 12
sudo -u cowrie cowrie-env/bin/python - <<'PY'
import pathlib
p = pathlib.Path("src/cowrie/shell/protocol.py"); s = p.read_text()
old = '        return float(self.getProtoTransport().factory.starttime) - boot_offset()\n'
new = ('        epoch = CowrieConfig.getint("honeypot", "boot_epoch", fallback=0)  # lab realism patch\n'
       '        if epoch > 0:\n            return float(epoch)\n' + old)
if "lab realism patch" not in s:
    assert s.count(old) == 1, "protocol.py changed upstream"
    p.write_text(s.replace(old, new)); print("boot_epoch patched")
else:
    print("boot_epoch already patched")
p = pathlib.Path("src/cowrie/commands/ps.py"); s = p.read_text()
if 'random.Random(id(self.protocol))' not in s:
    now = '__import__("time").strftime("%H:%M")'
    for a, b in [('% "Jul22",', f'% {now},'), ('% "06:30",', f'% {now},'),
                 ('% "/usr/sbin/sshd: %s@pts/0"', '% "sshd: %s@pts/0"'),
                 # same sshd/bash PIDs for the whole session (and in top), above every listed PID
                 ('process = random.randint(4000, 8000)', 'process = random.Random(id(self.protocol)).randint(32000, 33000)')]:
        assert a in s or b in s, a
        s = s.replace(a, b)
    if "lab realism patch" not in s:
        s = "# lab realism patch: session START/sshd name/stable PIDs\n" + s
    p.write_text(s); print("ps patched")
else:
    print("ps already patched")
PY
# tftp: errors go to stderr (stdout went into `| sh`, which then "ran" the error text) and read like busybox
# ("tftp: timeout"), not a raw Python "[Errno 1] Operation not permitted" (egress is blocked on purpose)
sudo -u cowrie cowrie-env/bin/python - <<'PY'
import pathlib
p = pathlib.Path("src/cowrie/commands/tftp.py"); s = p.read_text()
if "lab realism patch" not in s:
    for a, b in [('self.write("tftp: Transfer timed out\\n")', 'self.errorWrite("tftp: timeout\\n")'),
                 ('self.write(f"tftp: {error_msg}\\n")', 'self.errorWrite("tftp: timeout\\n")'),
                 ('self.write(f"tftp: bad port', 'self.errorWrite(f"tftp: bad port'),
                 ('self.write(f"tftp: {self.hostname}: Name', 'self.errorWrite(f"tftp: {self.hostname}: Name'),
                 ('self.write(f"tftp: {self.file_to_get}: No such', 'self.errorWrite(f"tftp: {self.file_to_get}: No such')]:
        assert s.count(a) == 1, a
        s = s.replace(a, b)
    p.write_text("# lab realism patch: busybox-style tftp errors on stderr\n" + s); print("tftp patched")
else:
    print("tftp already patched")
PY
# extra coreutils module
install -o cowrie -g cowrie -m 644 patches/coreutils_extra.py src/cowrie/commands/coreutils_extra.py
grep -q '"coreutils_extra"' src/cowrie/commands/__init__.py || \
  sed -i 's/^command_modules = \[$/command_modules = [\n    "coreutils_extra",  # lab realism patch/' src/cowrie/commands/__init__.py
# firewall-true ping/ssh (2026-12-09): own module, must be LAST in command_modules so it overrides ping.py/ssh.py
install -o cowrie -g cowrie -m 644 patches/netfw.py src/cowrie/commands/netfw.py
grep -q '"netfw"' src/cowrie/commands/__init__.py || \
  sed -i 's/^    "yum",$/    "yum",\n    "netfw",  # lab realism patch: firewall-true ping\/ssh, must stay LAST/' src/cowrie/commands/__init__.py
# 2026-12-10 blind-audit round: shell basics (env, $BASH_VERSION/$PPID/..., ~ expansion, cd -), Unix permissions for
# non-root users, cut -c/-b, and five command modules. They go BEFORE netfw in command_modules (later modules override).
sudo -u cowrie cowrie-env/bin/python patches/shell_basics.py
sudo -u cowrie cowrie-env/bin/python patches/perms.py
sudo -u cowrie cowrie-env/bin/python patches/cut_chars.py
sudo -u cowrie cowrie-env/bin/python patches/proc_dynamic.py  # /proc/self + /proc/$$ + session pids, kernel/random/boot_id
sudo -u cowrie cowrie-env/bin/python patches/grep_fix.py  # GNU grep 3.8 clone (-v/-n/-o/-r/-A.., BRE/ERE), egrep/fgrep/rgrep
sudo -u cowrie cowrie-env/bin/python patches/relink.py  # relative symlinks (mkfs.ext4 -> mke2fs) resolve
# round 8 (shell): brace expansion, arrays, ${x^^}-style operators, [[ ]], $-, cmd &, PIPESTATUS/pipefail, persistent
# history, UTF-8 input (hh_shell.py helpers + shell_r8.py edits to bashparse/honeypot/protocol), r8cmds builtins
install -o cowrie -g cowrie -m 644 patches/hh_shell.py src/cowrie/shell/hh_shell.py
sudo -u cowrie cowrie-env/bin/python patches/shell_r8.py
# round 9 (shell): process substitution, (( )), for (( )), time keyword, $'..', set -e/-u, whole-line syntax
# errors, assoc arrays, eval, $(< f), bash 5.2 arithmetic (hh_r9.py runtime + shell_r9.py edits)
install -o cowrie -g cowrie -m 644 patches/hh_r9.py src/cowrie/shell/hh_r9.py
sudo -u cowrie cowrie-env/bin/python patches/shell_r9.py
# round 10 (shell): time slicing (no session blocks the reactor), paced fast loops, CPU accounting for time/times,
# exported-only environments (env -i/-u, A=1 cmd), hash, /bin/sh = dash 0.5.12, session fd/job registry for /proc
# (hh_r10.py runtime + its own __main__ edits to honeypot/command/protocol/bashparse/script)
install -o cowrie -g cowrie -m 644 patches/hh_r10.py src/cowrie/shell/hh_r10.py
sudo -u cowrie cowrie-env/bin/python patches/hh_r10.py
sudo -u cowrie env PYTHONPATH=src cowrie-env/bin/python -c "import cowrie.shell.hh_r10, cowrie.shell.honeypot; print('r10 imports ok')"
# round 11 (shell): <> <& >| {var}> |& redirections, read -u, /dev/tcp + /dev/udp, timeout(1) deadlines (hh_r11.py)
install -o cowrie -g cowrie -m 644 patches/hh_r11.py src/cowrie/shell/hh_r11.py
sudo -u cowrie cowrie-env/bin/python patches/hh_r11.py
sudo -u cowrie env PYTHONPATH=src cowrie-env/bin/python -c "import cowrie.shell.hh_r11, cowrie.shell.honeypot, cowrie.shell.bashparse; print('r11 imports ok')"
for m in fsview shellbits fmtcmds sysextra dfmount sudofix fileident mawk textfix binstubs devices killfix persist pyeval perleval pyperl r8cmds vstream pystd_r11 r12_coreutils_shell; do  # binstubs: every /usr/bin + /usr/sbin program
  install -o cowrie -g cowrie -m 644 patches/$m.py src/cowrie/commands/$m.py
  grep -q "\"$m\"" src/cowrie/commands/__init__.py || sed -i "s/^    \"netfw\",/    \"$m\",  # lab realism patch\n    \"netfw\",/" src/cowrie/commands/__init__.py
done
# round 12 (packages): dpkg/apt/man/nc/busybox consistent with the fake dpkg status; no netstat/iptables/yum/ftpget/tftp (r12_packages.py)
install -o cowrie -g cowrie -m 644 patches/r12_packages.py src/cowrie/commands/r12_packages.py && { grep -q "\"r12_packages\"" src/cowrie/commands/__init__.py || sed -i "s/^    \"netfw\",/    \"r12_packages\",  # lab realism patch round 12\n    \"netfw\",/" src/cowrie/commands/__init__.py; }
install -o cowrie -g cowrie -m 644 patches/r12_sessions.py src/cowrie/commands/r12_sessions.py; grep -q '"r12_sessions"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r12_sessions",  # lab realism patch: round 12 sessions\n    "netfw",/' src/cowrie/commands/__init__.py  # round 12 SESSIONS (sweep-10 A 1-8)
# ifconfig/ip: link-local address derived from the MAC (EUI-64, fe80::) instead of a random "fexx::"
sudo -u cowrie cowrie-env/bin/python - <<'PY'
import pathlib
p = pathlib.Path("src/cowrie/commands/ifconfig.py"); s = p.read_text()
if "EUI-64" not in s:
    old = [l for l in s.splitlines() if l.startswith("inet6 = ")][0]
    p.write_text(s.replace(old, '_m = [int(x, 16) for x in HWaddr.split(":")]  # lab realism patch: EUI-64 link-local from the MAC\n'
                            'inet6 = f"fe80::{_m[0] ^ 2:x}{_m[1]:02x}:{_m[2]:02x}ff:fe{_m[3]:02x}:{_m[4]:02x}{_m[5]:02x}/64"'))
    print("ifconfig patched")
PY
# round 7: net-tools isn't on Debian 12 -> ifconfig is "command not found" (its random MAC contradicted `ip`)
sed -i 's|^commands\["/sbin/ifconfig"\] = Command_ifconfig$|# commands["/sbin/ifconfig"] = Command_ifconfig  # lab: no net-tools|; s|^commands\["ifconfig"\] = Command_ifconfig$|# commands["ifconfig"] = Command_ifconfig  # lab: no net-tools|' src/cowrie/commands/ifconfig.py
# The filesystem itself (var/custom-fs.pickle + honeyfs + realism/rootfs) is NOT rebuilt here: it survives Cowrie updates.
# To rebuild it: tools/rootfs_fetch.py -> /root/hp-rootfs once, then as root
#   python3 patches/build_fs.py /home/cowrie/cowrie /root/hp-rootfs   (always starts from var/custom-fs.pickle.orig)
# config: own process list (realism/processes.json) + fixed boot date 2026-10-21 03:12 UTC
grep -q '^processes = ' etc/cowrie.cfg || sed -i 's|^\[shell\]$|[shell]\nprocesses = /home/cowrie/cowrie/realism/processes.json|' etc/cowrie.cfg
grep -q '^boot_epoch = ' etc/cowrie.cfg || sed -i 's|^\[honeypot\]$|[honeypot]\nboot_epoch = 1792552320|' etc/cowrie.cfg
grep -q '^session_cpu_limit = ' etc/cowrie.cfg || sed -i 's|^\[honeypot\]$|[honeypot]\nsession_cpu_limit = 30|' etc/cowrie.cfg  # round 7: journal pipes cost ~1 s each
# round 8: SSH banner = the installed openssh-server (dpkg 1:9.2p1-2+deb12u10, ssh -V); top shares uptime's load average
sed -i 's/^version = SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u[0-9]*$/version = SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10/' etc/cowrie.cfg
# round 9: the kernel root installed by hand on 2026-10-21 (= sysextra.KERNEL_FALLBACK, persona.py /boot + dpkg status)
sed -i 's/^kernel_version = .*/kernel_version = 6.1.0-46-amd64/; s/^kernel_build_string = .*/kernel_build_string = #1 SMP PREEMPT_DYNAMIC Debian 6.1.172-1 (2026-10-08)/' etc/cowrie.cfg
install -o cowrie -g cowrie -m 644 patches/r12_network.py src/cowrie/commands/r12_network.py && { grep -q '"r12_network"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r12_network",  # lab realism patch r12 network+timing\n    "netfw",/' src/cowrie/commands/__init__.py; }  # round 12: network + timing
sudo -u cowrie cowrie-env/bin/python patches/r12_usertools.py  # round 12 USER-TOOLS: --help/--version texts, passwd/useradd/adduser/chpasswd, uname -p/-i, ssh/scp (installs itself after netfw)
[ -f src/cowrie/commands/top.py ] && install -o cowrie -g cowrie -m 644 patches/top.py src/cowrie/commands/top.py
install -o cowrie -g cowrie -m 644 patches/r12_proc.py patches/r12_ca.json.gz src/cowrie/commands/ && { grep -q '"r12_proc"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r12_proc",  # lab realism patch r12 proc+sys+hardware\n    "netfw",/' src/cowrie/commands/__init__.py; }  # round 12: /proc, /sys, hardware (E2.1.Micro)
install -o cowrie -g cowrie -m 644 patches/r12_elf.py src/cowrie/commands/r12_elf.py && { grep -q '"r12_elf"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r12_elf",  # lab realism patch r12b: exec of write-only x86 ELFs read statically\n    "netfw",/' src/cowrie/commands/__init__.py; }  # round 12b: hello-world ELF check (live alert 12-10)
install -o cowrie -g cowrie -m 644 patches/r13_sshcipher.py src/cowrie/ssh/r13_sshcipher.py && { grep -q "r13_sshcipher" src/cowrie/ssh/factory.py || echo "import cowrie.ssh.r13_sshcipher  # noqa: E402,F401 lab r13: OpenSSH 9.2p1 cipher+MAC lists (chacha20-poly1305, aes-gcm, etm, umac)" >> src/cowrie/ssh/factory.py; }  # round 13: SSH ciphers + MACs = real OpenSSH 9.2p1
install -o cowrie -g cowrie -m 644 patches/r13_sshkex.py src/cowrie/ssh/r13_sshkex.py && { grep -q 'r13_sshkex' src/cowrie/ssh/factory.py || echo 'import cowrie.ssh.r13_sshkex  # noqa: E402,F401 lab realism patch r13: OpenSSH 9.2 kex/hostkey/compression lists, sntrup761, strict kex' >> src/cowrie/ssh/factory.py; }  # round 13: KEXINIT = OpenSSH 9.2p1 Debian 12
install -o cowrie -g cowrie -m 644 patches/r13_watch.py src/cowrie/ssh/r13_watch.py && { grep -q "r13_watch" src/cowrie/ssh/factory.py || echo "import cowrie.ssh.r13_watch  # noqa: E402,F401 lab r13: SIGUSR1 dumps stacks to var log hang-stacks.txt" >> src/cowrie/ssh/factory.py; }  # round 13: hang forensics
install -o cowrie -g cowrie -m 644 patches/r13_perf.py src/cowrie/commands/r13_perf.py; grep -q '"r13_perf"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r13_perf",  # lab r13: fast per-session fs copy + O(n) burst followers\n    "netfw",/' src/cowrie/commands/__init__.py  # round 13: reactor stays responsive under login bursts
install -o cowrie -g cowrie -m 644 patches/r13_egress.py src/cowrie/commands/r13_egress.py; grep -q '"r13_egress"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r13_egress",  # lab r13: security-list egress (only TCP 80\/443 out) for curl\/wget\/nc\n    "netfw",/' src/cowrie/commands/__init__.py  # round 13: egress consistency
install -o cowrie -g cowrie -m 644 patches/r13_noexec.py src/cowrie/commands/r13_noexec.py; grep -q '"r13_noexec"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r13_noexec",  # lab r13: noexec \/home \/tmp \/var\/tmp \/dev\/shm (exec, sudo, test -x agree with mount)\n    "netfw",/' src/cowrie/commands/__init__.py  # round 13: noexec
install -o cowrie -g cowrie -m 644 patches/r14_inodes.py src/cowrie/commands/r14_inodes.py; grep -q '"r14_inodes"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r14_inodes",  # lab r14: ext4-like sequential inodes for new files (mv keeps, ln shares)\n    "netfw",/' src/cowrie/commands/__init__.py  # round 14: inodes
install -o cowrie -g cowrie -m 644 patches/r14_pathfix.py src/cowrie/commands/r14_pathfix.py; grep -q '"r14_pathfix"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r14_pathfix",  # lab r14: sbin commands only via PATH + systemd-sysv links\n    "netfw",/' src/cowrie/commands/__init__.py  # round 14: PATH
install -o cowrie -g cowrie -m 644 patches/r14_proc.py src/cowrie/commands/r14_proc.py; grep -q '"r14_proc"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r14_proc",  # lab r14: procfs semantics (sizes, times, hidden .reset, per-pid files, fast listing)\n    "netfw",/' src/cowrie/commands/__init__.py  # round 14: /proc
install -o cowrie -g cowrie -m 644 patches/r14_disktools.py src/cowrie/commands/r14_disktools.py; grep -q '"r14_disktools"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r14_disktools",  # lab r14: dumpe2fs\/tune2fs\/e2label\/fdisk\/sfdisk\/cfdisk + fdisk package, blkid\/lsblk PTTYPE\n    "netfw",/' src/cowrie/commands/__init__.py  # round 14: disk tools
install -o cowrie -g cowrie -m 644 patches/r14_times.py src/cowrie/commands/r14_times.py; grep -q '"r14_times"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r14_times",  # lab r14: dumpe2fs\/tune2fs\/e2label\/fdisk\/sfdisk\/cfdisk + fdisk package, blkid\/lsblk PTTYPE\n    "netfw",/' src/cowrie/commands/__init__.py  # round 14: disk tools
install -o cowrie -g cowrie -m 644 patches/r14_dpkgfill.py patches/r14_dpkgfill.json.gz src/cowrie/commands/ && { grep -q '"r14_dpkgfill"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r14_dpkgfill",  # lab r14: every dpkg .list path exists (real metadata) + zstd\/pigz\/parted\/smartctl\/needrestart\n    "netfw",/' src/cowrie/commands/__init__.py; }  # round 14: dpkg file fill
install -o cowrie -g cowrie -m 644 patches/r14_crash.py src/cowrie/commands/r14_crash.py; grep -q '"r14_crash"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r14_crash",  # lab r14: mv\/cp into itself, python UDP connect + http.server args, trap handlers + kill $$, timeout exit codes\n    "netfw",/' src/cowrie/commands/__init__.py  # round 14: crash hunt
install -o cowrie -g cowrie -m 644 patches/r14_bash.py src/cowrie/commands/r14_bash.py; grep -q '"r14_bash"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r14_bash",  # lab r14: bash realism (arith <<, history expansion, extglob, RANDOM seed, xtrace, FUNCNAME, read -a IFS)\n    "netfw",/' src/cowrie/commands/__init__.py  # round 14: bash
install -o cowrie -g cowrie -m 644 patches/r14_histgrow.py src/cowrie/commands/r14_histgrow.py; grep -q '"r14_histgrow"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r14_histgrow",  # lab r14: mark history grows with the admin sessions in last\/journal\n    "netfw",/' src/cowrie/commands/__init__.py  # round 14: history
install -o cowrie -g cowrie -m 644 patches/r14_exec.py src/cowrie/commands/r14_exec.py; grep -q '"r14_exec"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r14_exec",  # lab r14: copied binaries run their emulation, #! dispatch, sparse files + per-session df\n    "netfw",/' src/cowrie/commands/__init__.py  # round 14: exec + disk accounting
install -o cowrie -g cowrie -m 644 patches/r15_sysstate.py src/cowrie/commands/r15_sysstate.py; grep -q '"r15_sysstate"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r15_sysstate",  # lab r15: \/proc\/modules = lsmod, find sees dynamic mtimes, per-boot daemon pids, one boot timeline, systemctl show props, apt madison\n    "netfw",/' src/cowrie/commands/__init__.py  # round 15: system state
install -o cowrie -g cowrie -m 644 patches/r15_coreutils.py src/cowrie/commands/r15_coreutils.py; grep -q '"r15_coreutils"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r15_coreutils",  # lab r15: GNU sort, sha*sum -c, sed -i perms + addresses, gzip header\/-v, file\/dd, mawk details, small coreutils\n    "netfw",/' src/cowrie/commands/__init__.py  # round 15: coreutils details
install -o cowrie -g cowrie -m 644 patches/r15_pyperl.py src/cowrie/commands/r15_pyperl.py; grep -q '"r15_pyperl"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r15_pyperl",  # lab r15: python3\/perl emulator tells (fork, fds, signals, asyncio, Pool, ssl, -m site\/platform; perl $], <>\/-i, opendir\/stat\/glob, List::Util, perl-base modules)\n    "netfw",/' src/cowrie/commands/__init__.py  # round 15: python3 + perl
install -o cowrie -g cowrie -m 644 patches/r15_binfiles.py src/cowrie/commands/r15_binfiles.py; grep -q '"r15_binfiles"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r15_binfiles",  # lab r15: size-only binaries read as full-size ELFs, ldd from DT_NEEDED, exec inherits sudo identity, aws-cli realism\n    "netfw",/' src/cowrie/commands/__init__.py  # round 15: binary files + aws
install -o cowrie -g cowrie -m 644 patches/r16_pkgstate.py patches/r16_pkgstate.json.gz src/cowrie/commands/ && { grep -q '"r16_pkgstate"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r16_pkgstate",  # lab r16: coherent dpkg db (netbase, deps, initramfs-tools, grub-efi), getent\/python netdb, daily-job state files follow the timers, apt policy origins\n    "netfw",/' src/cowrie/commands/__init__.py; }  # round 16: package state
install -o cowrie -g cowrie -m 644 patches/r16_authshell.py src/cowrie/commands/r16_authshell.py; grep -q '"r16_authshell"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r16_authshell",  # lab r16: su checks the password, chown\/chgrp obey the kernel, bash test\/[ errors, PATH lookup, usage texts\n    "netfw",/' src/cowrie/commands/__init__.py  # round 16: su + chown + test + usage texts
install -o cowrie -g cowrie -m 644 patches/r16_filecontent.py patches/r16_filecontent.json.gz src/cowrie/commands/ && { grep -q '"r16_filecontent"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r16_filecontent",  # lab r16: real kernel files + .ko tree, typed text instead of word salad, tmpfs ls totals, ip -j, openssl x509\/enc\/speed\/genrsa\n    "netfw",/' src/cowrie/commands/__init__.py; }  # round 16: file contents
install -o cowrie -g cowrie -m 644 patches/r16_pyshell.py src/cowrie/commands/r16_pyshell.py; grep -q '"r16_pyshell"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r16_pyshell",  # lab r16: python stdlib (decimal fractions statistics Counter csv sqlite3 ipaddress yaml apt), fast recursive walks, CPU limit never drops SSH, readline (Tab on commands\/$VARS, Ctrl-W, vi ESC)\n    "netfw",/' src/cowrie/commands/__init__.py  # round 16: python stdlib + walks + readline
install -o cowrie -g cowrie -m 644 patches/r16_times.py src/cowrie/commands/r16_times.py; grep -q '"r16_times"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r16_times",  # lab r16: per-file ns, causal births, wtmp.1 history, btmp split at logrotate, irregular rsyncd\/offsite logs, debugfs\n    "netfw",/' src/cowrie/commands/__init__.py  # round 16: timestamps + log history
install -o cowrie -g cowrie -m 644 patches/r17_history.py src/cowrie/commands/r17_history.py; grep -q '"r17_history"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r17_history",  # lab r17: per-boot startup timing, cloud-init block per wtmp boot, package dates = install records, irregular borg clients\n    "netfw",/' src/cowrie/commands/__init__.py  # round 17: boot + package history
install -o cowrie -g cowrie -m 644 patches/r17_lowlevel.py src/cowrie/commands/r17_lowlevel.py; grep -q '"r17_lowlevel"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r17_lowlevel",  # lab r17: virtio-serial qemu-ga channel, lsof CHR fds, debugfs empty mountpoints, hashed known_hosts, crontab effective user\n    "netfw",/' src/cowrie/commands/__init__.py  # round 17: low-level tells
install -o cowrie -g cowrie -m 644 patches/r18_hw.py src/cowrie/commands/r18_hw.py; grep -q '"r18_hw"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r18_hw",  # lab r18: brute-force sources from hosting\/cloud\/ISP prefixes, OVMF firmware + efivarfs + DMI consistency\n    "netfw",/' src/cowrie/commands/__init__.py  # round 18: hardware\/noise realism
install -o cowrie -g cowrie -m 644 patches/r18_times.py src/cowrie/commands/r18_times.py; grep -q '"r18_times"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r18_times",  # lab r18: ls = stat time model, dpkg unpack births, October wtmp, sessions behind bait files, irregular borg logs\n    "netfw",/' src/cowrie/commands/__init__.py  # round 18: one time model + history gaps
install -o cowrie -g cowrie -m 644 patches/r19_journal.py src/cowrie/commands/r19_journal.py; grep -q '"r19_journal"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r19_journal",  # lab r19: journal seqnum ids + unique seqnums per file, real cursors, verbose\/export\/json fields, --header, --cursor\/--after-cursor\/--show-cursor\n    "netfw",/' src/cowrie/commands/__init__.py  # round 19: journal internals
install -o cowrie -g cowrie -m 644 patches/r19_pids.py src/cowrie/commands/r19_pids.py; grep -q '"r19_pids"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r19_pids",  # lab r19: one pid clock pid(t) for journal, sessions, kworkers, ps start times\n    "netfw",/' src/cowrie/commands/__init__.py  # round 19: one pid counter
install -o cowrie -g cowrie -m 644 patches/r19_foreign.py src/cowrie/commands/r19_foreign.py; grep -q '"r19_foreign"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r19_foreign",  # lab r19: foreign logins = failed brute-force attempts (journal + btmp only)\n    "netfw",/' src/cowrie/commands/__init__.py  # round 19: foreign logins as failed attempts
install -o cowrie -g cowrie -m 644 patches/r20_retention.py src/cowrie/commands/r20_retention.py; grep -q '"r20_retention"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r20_retention",  # lab r20: log retention = policy (point-release runs in dpkg\/apt logs, 6 u-u logs, journal mkdir in a session)\n    "netfw",/' src/cowrie/commands/__init__.py  # round 20: log retention
install -o cowrie -g cowrie -m 644 patches/r20_trail.py src/cowrie/commands/r20_trail.py; grep -q '"r20_trail"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r20_trail",  # lab r20: mark history since wtmp.1 + visitorlog trail switch\n    "netfw",/' src/cowrie/commands/__init__.py  # round 20: trail
install -o cowrie -g cowrie -m 644 patches/r20_storage.py src/cowrie/commands/r20_storage.py; grep -q '"r20_storage"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r20_storage",  # lab r20: random disk ids, borg 1.2 repo index\/hints\/integrity, partial borg checks, irregular clients\n    "netfw",/' src/cowrie/commands/__init__.py  # round 20: storage realism
install -o cowrie -g cowrie -m 644 patches/r21_history.py src/cowrie/commands/r21_history.py; grep -q '"r21_history"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r21_history",  # lab r21: task-driven mark history (journal sudo = history), kernel prep, sftp arrivals of the bait files\n    "netfw",/' src/cowrie/commands/__init__.py  # round 21: human history
install -o cowrie -g cowrie -m 644 patches/r21_storage.py src/cowrie/commands/r21_storage.py; grep -q '"r21_storage"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r21_storage",  # lab r21: one byte model for check\/compact\/offsite, www01 biggest, rsync growth\n    "netfw",/' src/cowrie/commands/__init__.py  # round 21: storage numbers
install -o cowrie -g cowrie -m 644 patches/r21_monitor.py src/cowrie/commands/r21_monitor.py; install -o cowrie -g cowrie -m 644 patches/r21_monitor.json.gz src/cowrie/commands/r21_monitor.json.gz; grep -q '"r21_monitor"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r21_monitor",  # lab r21: monitoring + mail\n    "netfw",/' src/cowrie/commands/__init__.py  # round 21: monitoring + mail
install -o cowrie -g cowrie -m 644 patches/r22_bash.py src/cowrie/commands/r22_bash.py; grep -q '"r22_bash"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r22_bash",  # lab r22: namerefs, printf %(fmt)T + -v checks, BASH_ALIASES, bash 5.2 list syntax errors\n    "netfw",/' src/cowrie/commands/__init__.py  # round 22: bash
install -o cowrie -g cowrie -m 644 patches/r22_python.py src/cowrie/commands/r22_python.py; grep -q '"r22_python"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r22_python",  # lab r22: python3\/perl introspection realism (ctypes arrays, sys.modules, subclasses, crypt, sockets, timing, perl syscall)\n    "netfw",/' src/cowrie/commands/__init__.py  # round 22: python + perl
install -o cowrie -g cowrie -m 644 patches/r22_proc.py src/cowrie/commands/r22_proc.py; install -o cowrie -g cowrie -m 644 patches/r22_kallsyms.gz src/cowrie/commands/r22_kallsyms.gz; grep -q '"r22_proc"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r22_proc",  # lab r22: proc realism\n    "netfw",/' src/cowrie/commands/__init__.py  # round 22: proc realism
install -o cowrie -g cowrie -m 644 patches/r22_storage.py src/cowrie/commands/r22_storage.py; grep -q '"r22_storage"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r22_storage",  # lab r22: storage numbers model\n    "netfw",/' src/cowrie/commands/__init__.py  # round 22: one byte model for ingest/prune/compact/offsite/check
install -o cowrie -g cowrie -m 644 patches/r23_storage2.py src/cowrie/commands/r23_storage2.py; grep -q '"r23_storage2"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r23_storage2",  # lab r23: bounded generated-file reads (OOM fix)\n    "netfw",/' src/cowrie/commands/__init__.py  # round 23 P0
install -o cowrie -g cowrie -m 644 patches/r23_logs.py src/cowrie/commands/r23_logs.py; install -o cowrie -g cowrie -m 644 patches/r23_logs_pkgs.json.gz src/cowrie/commands/r23_logs_pkgs.json.gz; grep -q '"r23_logs"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r23_logs",  # lab r23: btmp one source, PAM, dmesg\/kmsg, apparmor, nftables, proc status\n    "netfw",/' src/cowrie/commands/__init__.py  # round 23: logs\/auth\/kernel
install -o cowrie -g cowrie -m 644 patches/r23_story.py src/cowrie/commands/r23_story.py; grep -q '"r23_story"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r23_story",  # lab r23: story and timeline consistency\n    "netfw",/' src/cowrie/commands/__init__.py  # round 23: one reboot, root keys, mark leaves, wtmp clean
install -o cowrie -g cowrie -m 644 patches/r23_exec.py patches/r23_busybox.json.gz src/cowrie/commands/ && { grep -q '"r23_exec"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r23_exec",  # lab r23: fstat on fds, perl stat(FH), fast counting loops, busybox usage\n    "netfw",/' src/cowrie/commands/__init__.py; }  # round 23: exec layer
install -o cowrie -g cowrie -m 644 patches/r23_loopmem.py src/cowrie/commands/ && { grep -q '"r23_loopmem"' src/cowrie/commands/__init__.py || sed -i 's/^    "netfw",/    "r23_loopmem",  # lab r23: bounded memory for huge word lists\n    "netfw",/' src/cowrie/commands/__init__.py; }  # round 23: loop memory
runuser -u cowrie -- cowrie-env/bin/python patches/r13_fstab.py /home/cowrie/cowrie  # round 13: fstab noexec lines (honeyfs text + pickle size)
runuser -u cowrie -- cowrie-env/bin/python patches/r14_cron.py /home/cowrie/cowrie  # round 14: crontab group, setgid crontab, sudoers 0440 (honeyfs text + pickle)
sudo -u cowrie env PYTHONPATH=src cowrie-env/bin/python -c "import cowrie.shell.honeypot, cowrie.shell.protocol, cowrie.commands.base, cowrie.commands.coreutils_extra, cowrie.commands.netfw, cowrie.commands.r23_storage2, cowrie.commands.r23_logs, cowrie.commands.r23_story, cowrie.commands.r23_exec, cowrie.commands.r23_loopmem, cowrie.commands.r14_inodes, cowrie.commands.r14_pathfix, cowrie.commands.r14_proc, cowrie.commands.r14_disktools, cowrie.commands.r14_times, cowrie.commands.r14_dpkgfill, cowrie.commands.r14_crash, cowrie.commands.r14_bash, cowrie.commands.r14_histgrow, cowrie.commands.r14_exec, cowrie.commands.r15_sysstate, cowrie.commands.r15_coreutils, cowrie.commands.r15_pyperl, cowrie.commands.r15_binfiles, cowrie.commands.r16_pkgstate, cowrie.commands.r16_authshell, cowrie.commands.r16_filecontent, cowrie.commands.r16_pyshell, cowrie.commands.r16_times, cowrie.commands.r17_history, cowrie.commands.r17_lowlevel, cowrie.commands.r18_hw, cowrie.commands.r18_times, cowrie.commands.r19_journal, cowrie.commands.r19_pids, cowrie.commands.r19_foreign, cowrie.commands.r20_retention, cowrie.commands.r20_trail, cowrie.commands.r20_storage, cowrie.commands.r21_history, cowrie.commands.r21_storage, cowrie.commands.r21_monitor, cowrie.commands.r22_bash, cowrie.commands.r22_python, cowrie.commands.r22_proc, cowrie.commands.r22_storage, cowrie.commands.fsview, cowrie.commands.shellbits, cowrie.commands.fmtcmds, cowrie.commands.sysextra, cowrie.commands.dfmount, cowrie.commands.sudofix, cowrie.commands.fileident, cowrie.commands.mawk, cowrie.commands.textfix, cowrie.commands.binstubs, cowrie.commands.devices, cowrie.commands.killfix, cowrie.commands.persist, cowrie.commands.pyeval, cowrie.commands.perleval, cowrie.commands.pyperl, cowrie.commands.r8cmds, cowrie.commands.vstream, cowrie.commands.pystd_r11, cowrie.commands.r12_coreutils_shell, cowrie.shell.hh_shell, cowrie.shell.hh_r9, cowrie.commands.which, cowrie.commands.ps; print('imports ok')"
systemctl restart cowrie
sleep 6
systemctl is-active cowrie
