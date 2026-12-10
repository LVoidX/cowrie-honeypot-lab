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
sudo -u cowrie env PYTHONPATH=src cowrie-env/bin/python -c "import cowrie.shell.honeypot, cowrie.shell.protocol, cowrie.commands.base, cowrie.commands.coreutils_extra, cowrie.commands.netfw, cowrie.commands.fsview, cowrie.commands.shellbits, cowrie.commands.fmtcmds, cowrie.commands.sysextra, cowrie.commands.dfmount, cowrie.commands.sudofix, cowrie.commands.fileident, cowrie.commands.mawk, cowrie.commands.textfix, cowrie.commands.binstubs, cowrie.commands.devices, cowrie.commands.killfix, cowrie.commands.persist, cowrie.commands.pyeval, cowrie.commands.perleval, cowrie.commands.pyperl, cowrie.commands.r8cmds, cowrie.commands.vstream, cowrie.commands.pystd_r11, cowrie.commands.r12_coreutils_shell, cowrie.shell.hh_shell, cowrie.shell.hh_r9, cowrie.commands.which, cowrie.commands.ps; print('imports ok')"
systemctl restart cowrie
sleep 6
systemctl is-active cowrie
