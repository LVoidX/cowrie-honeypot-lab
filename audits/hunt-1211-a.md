# Tell hunt 2026-12-11 (a): non-blind diff, lab 9 vs real Debian 12 (`ref12`)

Method: ~330 commands in 12 batches on lab 9 (fresh copy of the shared patches, 2026-12-11 ~02:45 UTC), as mark and
as root (`sudo -i`), the same batches in the `ref12` container as user mark (pty via `script`). Container-only
differences (PID 1, cgroups, network, hardware, WSL kernel) were judged from knowledge of a Debian 12 systemd VM.
Skipped (known/accepted): /proc listing, /proc/filesystems, /proc/1/{cgroup,limits,mounts,mountinfo,fd}, ls /proc
speed, dumpe2fs/tune2fs/fdisk, random inodes of new files, QEMU+EPYC, noexec bind mounts, egress.

Ranked: most convincing first (cheap to trigger + unambiguous + things humans/scripts do anyway).

## 1. History expansion does not exist
```
echo hello; !!        -> hello / -bash: !!: command not found
echo one two; echo !$ -> one two / !$
!echo | !-2 | ^one^uno | !!:s/foo/bar/   -> "-bash: <word>: command not found"
```
Real: `!!`, `!$`, `!^`, `!-2`, `!prefix`, `^a^b`, `:s` all expand (and echo the expanded line), `set -o` even says
`histexpand on`. `sudo !!` is one of the most common human commands.
Patch area: hh_shell.py / shell_basics.py / shellbits.py (none implement it).

## 2. `<<` inside arithmetic is parsed as a here-doc -> shell hangs at `> `
```
echo $((1<<2))          -> "> " continuation prompt (only Ctrl-C gets out)
x=5; echo $(( x << 1 )) -> same
```
Real: `4`, `10` (and `$((1<<64))` = 1). Bit shifts are common in scripts. `$((2**-1))` is handled correctly.
Patch area: here-doc detection in hh_shell.py / hh_r9-r11.py / shell_r9.py.

## 3. extglob patterns are a syntax error (extglob is ON per `shopt`)
```
echo /etc/host!(s|name)   -> -bash: syntax error: unexpected end of file
ls /etc/@(passwd|group)   -> same
```
Real: `/etc/host.conf`, `/etc/group /etc/passwd`. Also `shopt -s nullglob; echo /nonexist*` still prints `/nonexist*`
(real: empty line). Patch area: glob_expand.py / shellbits.py (extglob).

## 4. Hard links are not links
```
touch f1; ln f1 f2; stat -c '%n %h %i' f1 f2  -> f1 1 657407 / f2 1 150197
python3: os.link("/tmp/pl1","/tmp/pl2")       -> FileNotFoundError: '/tmp/pl2'
```
Real: both `2` and the same inode; python prints `2 True`. Patch area: `ln` in r12_coreutils_shell.py / binstubs.py;
fs link support in persist.py / pyeval.py.

## 5. Timestamps don't move: touch -d, chmod, cp, mv
```
touch -d '2020-01-02 03:04:05' f1; stat -c %y f1   -> still 2026-12-11 02:46:44 (unchanged)
touch -d @1600000000 f2                             -> unchanged
chmod 600 f1; sleep 1; chmod 644 f1; stat -c %z f1  -> ctime unchanged
mv f1 f3; stat -c %z f3                             -> ctime unchanged
cp /bin/ls /root/myls; ls -l /root/myls             -> "Sep 20  2022" (source mtime kept!)
```
Real: touch sets 2020-01-02 / 2020-09-13; chmod and rename bump ctime; plain `cp` gives the copy the current time
(ref12: `Dec 11 03:02`). Also on a fresh `touch`: hp atime/birth (...552973724) differ from mtime/ctime (...553105116),
and `stat -c %w` prints a different birth ns (...552980813) than `stat` (...552973724) for the same file. Real: all
four identical at creation. Patch area: `touch` in r12_coreutils_shell.py, chmod in perms.py, cp/mv in fs.py/persist.py.

## 6. Disk accounting doesn't add up (df vs du vs dpkg vs writes vs sparse)
```
df -k / ; dd if=/dev/urandom of=/root/big2 bs=1M count=100; sync; df -k /   -> Used 3582976 both times
du -sx /                                                -> 570952 (557 MB)
dpkg-query -W -f='${Installed-Size}\n' | awk '{s+=$1}END{print s}'  -> 1094389 (1.04 GB)
df / Used                                               -> 3.4 GB
dd if=/dev/zero of=sp bs=1 count=0 seek=10M; ls -ls sp  -> 10240 blocks, du 10M  (real: 0 / 0)
truncate -s 1M tr; ls -ls tr                            -> 1024 (real: 0)
du -s --inodes w                                        -> 20 (block count; real: 6)
```
Real: df Used moves by 100 MB; du of / is >= installed-size sum and close to df Used; sparse files use 0 blocks.
(/srv/backup du 897G vs df 896.5G is consistent - good.) Patch area: dfmount.py (static df), du in r14_proc.py /
sudofix.py, dd/truncate in binstubs.py, rootfs sizes in build_fs.py.

## 7. /etc/sudoers is world-readable
```
ls -ln /etc/sudoers   -> -rw-r--r-- 1 0 0 1714 Apr 11 2026
cat /etc/sudoers (as mark) -> prints the file
```
Real: `-r--r----- root root`, `cat: /etc/sudoers: Permission denied`. Classic first check. Patch area: build_fs.py /
sudofix.py / fsview.py (mode of /etc/sudoers; sudoers.d is already 0750 + README 0440).

## 8. Copied/renamed ELF binaries run as silent no-ops; python shebang run by the shell
```
cp /bin/ls /root/myls; /root/myls -d /; echo rc=$?  -> (nothing) rc=0
cp /usr/bin/id /root/myid; /root/myid               -> (nothing) rc=0;  mv /root/myid /root/x; /root/x -u -> nothing
printf '#!/usr/bin/python3\nimport os\nprint("py", os.getpid())\n' > /root/p.py; chmod +x /root/p.py; /root/p.py
                                                    -> /root/p.py: line 3: syntax error: unexpected end of file
```
Real: `/`, `uid=0(root)...`, `0`, `py <pid>`. (`python3 /root/p.py` works; a symlink to /bin/ls works.) Busybox-style
"copy and run" and `#!/usr/bin/python3` droppers are both common. Patch area: r12_elf.py / exit126.py / binstubs.py
(exec of a file by content/hash), shebang dispatch in shellbits.py / shell_r9.py / r13_noexec.py.

## 9. Commands that kill or wedge the session (log shows a Traceback or the shell stops answering)
```
mkdir -p t2/a; mv t2 t2/a        -> Traceback FileNotFound in fs.rename/persist.link_entry; session dead
python3 -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("8.8.8.8",53)); print(s.getsockname())'
                                 -> no output; session switches to "INPUT (python)" mode, every later line swallowed
python3 -m http.server --help    -> hangs (real: usage text)
trap 'echo hi' USR1; kill -USR1 $$ -> SSH session closes (real: prints "hi", shell lives)
```
Real: `mv: cannot move 't2' to a subdirectory of itself, 't2/a/t2'`; `('10.0.3.81', 4xxxx)` (the "what's my IP"
idiom); usage text; `hi`. Patch area: fs.py rename + persist.py link_entry; pyeval.py (UDP connect, -m modules);
trap.py.

## 10. trap is accepted but never stored or run
```
trap 'echo hi' USR1; trap -p      -> (nothing)        real: trap -- 'echo hi' SIGUSR1
trap 'echo bye' EXIT; trap -p EXIT -> (nothing)       real: trap -- 'echo bye' EXIT
```
Patch area: trap.py ("traps are accepted and forgotten" by design; `trap -p` is the giveaway).

## 11. python3 emulator gaps (each is a one-liner an analyst might run)
| command | honeypot | real |
|---|---|---|
| `python3 -c 'import os; pid=os.fork(); print("child" if pid==0 else "parent", os.getpid())'` | only `parent` | parent + child |
| `python3 -c 'import multiprocessing as m; p=m.Pool(2); print(p.map(abs,[-1,-2]))'` | AttributeError 'NoneType' ... 'map' | `[1, 2]` |
| `python3 -c 'import signal,os; signal.signal(signal.SIGUSR1, lambda *a: print("got")); os.kill(os.getpid(), signal.SIGUSR1)'` | handler never runs | `got` |
| `python3 -c 'import os; r,w=os.pipe(); os.write(w,b"x"); print(os.read(r,1))'` | `None` | `b'x'` |
| `python3 -c 'import ssl; print(ssl.OPENSSL_VERSION)'` (also `OPENSSL_VERSION_INFO`) | AttributeError | `OpenSSL 3.0.x ...` |
| `python3 -c 'import asyncio; print(asyncio.run(asyncio.sleep(0,"ok")))'` | no attribute 'run' | `ok` |
| `python3 -m platform` | nothing | `Linux-6.1.0-46-amd64-x86_64-with-glibc2.36` |
| `python3 -c 'import urllib.request; urllib.request.urlopen("http://127.0.0.1:1",timeout=2)'` | `timed out` after 2 s | `[Errno 111] Connection refused` at once (curl/nc/`/dev/tcp` on hp DO say refused) |
| `python3 -c 'import subprocess,os; p=subprocess.Popen(["sleep","2"]); print(subprocess.run(["ps","--ppid",str(os.getpid())],...).stdout)'` | child not listed | sleep + ps listed |
| `python3 -c 'print(subprocess.check_output("echo $$", shell=True))'`, `os.system("echo $PPID")` | bash's PID / bash's PPID | a new PID / python's PID |
| `python3 -c 'import time; print(time.monotonic(), time.clock_gettime(time.CLOCK_BOOTTIME))'` | two identical floats | differ in the last digits |
| `python3 -c 'import os; print(sorted(os.environ))'` | no `_` | includes `_` (=/usr/bin/python3) |
| `python3 -VV` | `(main, Mar 13 2023, ...)` | build date of the installed 3.11.2-6+deb12u8 (binary mtime on hp is May 12 2026) |

Patch area: pyeval.py / pystd_r11.py / binstubs.py (stub modules).

## 12. perl is clearly an emulator
```
perl -e 'print $], "\n"'                          -> syntax error at -e line 1, near "$], ..."
perl -e 'my $p=fork(); ...; print "parent $?\n"'  -> "parent $?" (no interpolation)
perl -e 'opendir(D,"/proc")...' / 'stat("/etc/passwd")' / 'glob("/etc/host*")' -> Undefined subroutine &main::opendir/stat/glob
perl -MList::Util=sum -e 'print sum(1..10)'       -> Undefined subroutine &main::sum   (List::Util is in perl-base)
perl -MData::Dumper -e 'print Dumper([1])'        -> Undefined subroutine &main::Dumper
                                                   real (perl-base only): Can't locate Data/Dumper.pm in @INC (...)
perl -e '$SIG{USR1}=sub{print "got\n"}; kill USR1 => $$; print "after\n"' -> only "after"
```
Patch area: perleval.py / pyperl.py.

## 13. `sed -i` on a file you can't write dumps the whole edited file to the terminal
```
sed -i 's/x/y/' /etc/passwd   (as mark)
hp:   -bash: /etc/passwd: Permission denied   + all 24 edited lines printed (root:y:0:0:...)
real: sed: couldn't open temporary file /etc/sedXXXXXX: Permission denied
```
Also `sed -n '1~2p'` -> `unknown command: '~'` (GNU sed supports it); `sed --zzz` -> "invalid option -- 'zzz'" + short
usage (real: "unrecognized option '--zzz'" + full help). Patch area: sed implementation (binstubs.py / r8cmds.py /
sysextra.py) + the redirect-permission path.

## 14. sort -h / -V and last-resort ordering are wrong
```
sort -h <<< $'10K\n2M\n1G\n512'   -> 10K 1G 2M 512      real: 512 10K 2M 1G
sort -V <<< $'a10\na2\na1'        -> a1 a10 a2          real: a1 a2 a10
sort -k2,2n -t: /etc/group | head -3 -> root, daemon, bin (input order)  real: _ssh, adm, audio (whole-line tiebreak)
```
`du -sh * | sort -h` is a very common admin idiom. Patch area: coreutils_extra.py (Command_sort).

## 15. `$RANDOM` seeding is broken
```
RANDOM=42; echo $RANDOM $RANDOM $RANDOM   -> 42 42 42     real (bash 5.2): 17772 26794 1435
```
Patch area: RANDOM in hh_shell.py / shell_basics.py / shellbits.py.

## 16. `bash -x` / `set -x` print no trace
```
bash -x -c 'echo hi; x=1'      -> hi               real: + echo hi / hi / + x=1
set -x; echo traced; set +x    -> traced           real: + echo traced / traced / + set +x
```
Also `bash -x /root/s.sh` silent; `bash -n -c 'if then'` -> "line 2: syntax error: unexpected end of file" (real:
"line 1: syntax error near unexpected token `then'" + the line). Patch area: xtrace in hh_shell.py / hh_r10.py /
shellbits.py.

## 17. Bash arrays / read / function introspection
```
a=(x y z); a[10]=q; echo ${#a[@]} ${!a[@]}   -> 11 0 1 2 3 4 5 6 7 8 9 10    real: 4 0 1 2 10
  declare -p a                                -> [3]="" ... [9]="" filled in  real: [0]..[2],[10] only
arr=(3 1 2); unset 'arr[0]'; echo ${!arr[@]}  -> 0 1                          real: 1 2
IFS=: read -ra parts <<< "x:y:z"; echo ${parts[1]}  -> (empty)                real: y   (read -r u x rest works)
f(){ echo "F=$FUNCNAME L=$LINENO"; caller; }; f -> F= L=7                     real: F=f L=1 / "2 NULL"-style caller line
echo $HISTCMD                                 -> (empty)                      real: a number
printf '%(%Y)T\n' -1                          -> printf: `(': invalid format character   real: 2026
printf '%q\n' $'\t'                           -> backslash+TAB                real: $'\t'
coproc cat; ...                               -> "[1]+ Done coproc COPROC cat" immediately (real: stays running)
wait -n (no jobs); echo $?                    -> 0                            real: 127
select q in; do :; done                       -> shows "#? " prompt           real: returns at once
```
Patch area: hh_shell.py / hh_r10.py / shell_r9.py / r12_usertools.py (printf).

## 18. /proc/modules and lsmod disagree, and show Docker host modules
```
cat /proc/modules | wc -l -> 74 ; lsmod | wc -l -> 62
/proc/modules: nft_chain_nat xt_MASQUERADE nf_conntrack_netlink xfrm_user xfrm_algo xt_addrtype nft_compat br_netfilter ...
lsmod:         tls binfmt_misc nls_ascii nls_cp437 vfat fat kvm_amd ccp ...
```
Real: lsmod is just /proc/modules reformatted (same order, same count). A borg backup VM wouldn't have the Docker
NAT/bridge set (xt_MASQUERADE, br_netfilter) loaded. Also as root: `head -c 60 /proc/kallsyms` -> empty (real:
`ffffffff... T _text` lines), `/proc/kcore` empty (real starts with `\177ELF`), `/proc/schedstat` missing (Debian
6.1 has CONFIG_SCHEDSTATS). /proc/modules came from fs.pickle (grep hits only base/live fs.pickle); lsmod from
binstubs.py / r12_packages.py / r14_proc.py.

## 19. /sys/class/net/eth0 attribute files are empty
```
cat /sys/class/net/eth0/address /sys/class/net/eth0/mtu /sys/class/net/eth0/operstate -> (nothing)
cat /sys/class/net/*/address -> 00:00:00:00:00:00 (lo only);  cat /sys/class/net/*/mtu -> 65536 only
```
Real: `02:00:17:74:34:c8`, `1500`, `up` - and `ip link` on hp does show 02:00:17:74:34:c8 mtu 1500. (statistics/rx_bytes
works.) Patch area: persona.py ~line 1044 (/sys/class/net), r12_proc.py / r14_pathfix.py.

## 20. Open-file views contradict each other
```
lsof -p $$         -> (nothing)            real: bash cwd/rtd/txt/mem/0u/1u/2u/255u lines
ls -l /proc/397/fd -> total 0              but ss/lsof -i say sshd pid 397 holds fd 3 and 4 (LISTEN sockets)
cat /proc/397/environ -> empty             real (root): sshd's env (LANG, PATH, INVOCATION_ID, ...)
ls /proc/1 | wc -l -> 19 entries           real: ~54 (maybe already covered by the /proc work)
python3 -c 'import os; print(os.listdir("/proc/self/fd"))' -> ['0','1','2']   real: also the listdir fd (3)
ls -l /dev/fd/ /proc/self/fd/ -> no fd 3   real: `3 -> /proc/<pid>/fd` (ls's own dir fd)
```
Patch area: lsof in r12_usertools.py / sysextra.py; /proc/<pid>/fd in proc_dynamic.py / r12_proc.py.

## 21. Package database vs filesystem vs apt state
```
xxd w/a.txt / unzip -v           -> both work
dpkg -S /usr/bin/xxd /usr/bin/unzip; dpkg -l xxd unzip -> "no path found" / "no packages found"
ls -la /var/lib/apt/lists/       -> every file dated Mar 15 2025
systemctl list-timers            -> apt-daily.timer LAST Thu 2026-12-10 19:07; history.log.1.gz: unattended-upgrade 2026-11-23
apt-get -s install sl            -> E: Unable to locate package sl   (sl is in bookworm main)
apt-cache madison bash           -> E: Invalid operation madison
apt list --upgradable            -> no "Listing... Done" line
dpkg -l <pkgs> | tail            -> Description column ~190 chars wide (COLUMNS=250) although stdout is a pipe (real: 80)
```
Real: xxd/unzip are dpkg-owned (bookworm has a separate `xxd` package); apt-daily refreshes lists daily (unattended
upgrades need fresh lists), so list mtimes would be Dec 10; `sl` resolves; madison lists versions.
Patch area: r12_packages.py (dpkg/apt), r12_usertools.py / sysextra.py (xxd), build_fs.py (lists mtimes).

## 22. gzip/xz/sha256sum details
```
gzip -k a.txt; ls -l a.txt.gz          -> 24 bytes            real: 30 (FNAME "a.txt" stored)
file a.txt.gz                           -> no 'was "a.txt", last modified: ...'   real: has it
gzip -v -c b.txt > /dev/null            -> silent             real: "b.txt:	-22.2% -- replaced with stdout"
xz -l a.txt.xz                          -> Ratio 15.000       real: ---
sha256sum -c <<< "$(sha256sum a.txt)"   -> prints a hash of stdin "...  -"   real: a.txt: OK
dd ... count=0                          -> "0 B/s"            real: "0.0 kB/s"
file /tmp                               -> "sticky directory" real (file 5.44): "sticky, directory"
```
Patch area: gzip in r12_coreutils_shell.py / binstubs.py; sha256sum in coreutils_extra.py; file in fileident.py.

## 23. awk (mawk) is not mawk
```
awk 'BEGIN{print length("x",)}'          -> "mawk: line 1: ..."   real (invoked as awk): "awk: line 1: syntax error at or near ,"
awk 'BEGIN{print gensub(/a/,"b","g","aaa")}' -> "mawk: function gensub never defined"  real: "awk: line 2: function gensub never defined"
awk 'BEGIN{print 2^53+1}'                -> 9007199254740992       real mawk: 9.0072e+15
awk 'BEGIN{print substr("hello",0,2)}'   -> h (gawk semantics)     real mawk 1.3.4: he
```
Patch area: mawk.py.

## 24. systemd / logind / journal consistency
```
systemctl show ssh -p MainPID,ActiveEnterTimestamp,ExecMainStartTimestamp,NRestarts,MemoryCurrent,TasksCurrent,ControlGroup
  -> only MainPID, ActiveEnterTimestamp, NRestarts   (real: all 7)
ssh ActiveEnterTimestamp 03:12:10, but /proc/397/stat starttime = 1984 ticks = 03:12:19.84 (ps lstart 03:12:19),
  and systemd-analyze says multi-user reached at ~18.4 s -> sshd "started" after it was active and after the target.
loginctl show-session 201 -> Timestamp=02:56:40, TimestampMonotonic=0; journal "Started session-201.scope" at 02:57:39, last/w 02:57
ls -l /var/log/journal/*/ -> system.journal mtime Dec 10 17:59, user-1000.journal Dec 10 16:57, while entries from 03:01 today exist
journalctl -o json -n 1   -> 12 fields; no __CURSOR, _MACHINE_ID, _GID, _CMDLINE, _CAP_EFFECTIVE, _AUDIT_*, SYSLOG_FACILITY,
                             _SOURCE_REALTIME_TIMESTAMP (verbose output does show a cursor)
systemctl status ssh       -> "Tasks: 2 (limit: 4575)" with one process in the CGroup; threads-max=7995 => default limit ~1199
```
Patch area: sysextra.py (systemctl/journalctl), r12_sessions.py (loginctl), build_fs.py (journal file mtimes).

## 25. Smaller coreutils/bash diffs (each weak alone)
- `nice` prints nothing; `nice -n 5 nice` -> 0; `nice -n 5 bash -c 'ps -o ni= -p $$'` -> 0; `renice -n 3 -p $$; ps -o ni= -p $$` -> 0
  (real: 0 / 5 / 5 / 3). Patch: binstubs.py / r8cmds.py.
- `timeout -s KILL 1 sleep 3; echo $?` -> 124 (real: "Killed", 137); `timeout --preserve-status 1 sleep 3` -> 124 (real 143). Patch: r8cmds.py / hh_r11.py.
- `nohup true` creates nohup.out 0644 (real 0600); `nohup echo hi >/dev/null` silent (real: "nohup: ignoring input and redirecting stderr to stdout").
- `cp --preserve=all a b` -> "Unrecognized option"; `cp -r t2 t2/inside` -> rc 0, silent (real: "cp: cannot copy a directory, 't2', into itself, 't2/inside'", rc 1).
- `cut -b1 -n` -> "invalid option -- 'n'" (real: -n accepted/ignored).
- `help -d cd` / `help -s printf` print the whole builtin list (real: "cd - Change the shell working directory." / "printf: printf [-v var] format [arguments]").
- `compgen -k` alphabetical (real: if then else elif fi case esac for select while until do done in function time { } ! [[ ]] coproc).
- `complete -p` and `compgen -A function` empty while `dpkg -l bash-completion` says installed (real Debian: _longopt etc.).
- `read -t 1 x <&-` -> rc=142 silently (real: "read: read error: 0: Bad file descriptor", rc 1).
- `kill -STOP %1` -> no "[1]+ Stopped" job notice; `(sleep 0.1; exit 3) &` job shown as `sleep 0.1; exit 3` (real `( sleep 0.1; exit 3 )`).
- `/lib/x86_64-linux-gnu/libc.so.6` prints nothing (real: "GNU C Library (Debian GLIBC 2.36-9+deb12u14) stable release version 2.36.").
- `history -w /tmp/h` writes nothing; `env -i bash -c env` lacks `_=/usr/bin/env`; `/proc/self/status` VmRSS of `cat` 4575 kB (real ~1.3-1.8 MB).
- `python3 -c 'x=[0]*(50*10**6)'` -> MemoryError on a box reporting MemAvailable 628 MB (real would likely allocate the 400 MB).
- `pathchk -p 'a b'` silent (real: nonportable character ' ' error).

## Checked and consistent (no tell found)
uptime / /proc/uptime / ps etimes / who -b / w / top / journal __MONOTONIC_TIMESTAMP; threads-max vs ulimit -u and pending
signals; /proc/net/tcp vs ss vs SSH_CONNECTION; /proc/diskstats vs /sys/block/sda/stat; free vs /proc/meminfo vs vmstat vs top;
du /srv/backup vs df; journal --disk-usage vs file sizes; dpkg info dir mtime vs history.log upgrade; coreutils quoting
(curly quotes only where gnulib uses locale quoting: find, date, id - correct for C.UTF-8); getent/id/groups/sudo -l/-u/-g;
passwd -S/chage; last/lastlog/who -a/utmpdump; ip/ss/lsof -i/proc/net/*; ping/curl/nc/`/dev/tcp` refused on closed local
ports; stat -f vs df; dpkg -S /usr/bin/* (usrmerge behaviour is correct); md5sums vs binaries; ulimit -a; umask; set -o; shopt.
