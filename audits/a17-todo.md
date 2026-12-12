# Blind audit #17 (unprimed, 2026-12-11 ~05:00 NL): 90% "emulated/staged" (was 70% in #16)
Full reports: D:/Claude/lab/honeypot/audits-private/blind-runs/a17 (hand-off-report.md, stage2.md, stage3.md).
None of #16's tells recurred (journal own-probes, du/stat blocks, ps, root key, history). New tells to fix:
1. /usr/local/bin/aws: stat/du 6.5 MB but every read (wc -c, od, python) returns a 336-byte ELF stub that still prints
   aws-cli output. Reads must return the full size (or the stub must match stat). Also the made-up
   endpoint "s3api.eu-west-1.amazonaws.com" in its error text -> use the real s3.eu-west-1.amazonaws.com form.
   `sudo -H timeout 40 aws ...` != `sudo -H sh -c 'aws ...'` (profile lookup depends on how it's invoked).
2. [FIXED 12-11 15:10 UTC: persona _IP pinned, per-boot jitter, honeyfs+pickle size patched live, backups *.bak-a17ci] cloud-init logs: identical uptimes + millisecond stamps across 4 boots -> per-boot jitter.
   cloud-init says IP 10.0.3.158 (old Micro VM / lab kippoIP) while the box is 10.0.3.81 -> make it consistent.
3. Sample data is obviously fake: student "Anna Voorbeeld", factuur-voorbeeld-*.png, studentportal.local, 9 KB dump
   -> real-looking names, bigger dump, non-"example" file names.
4. libfdisk.so.1.1.0 = random bytes (entropy 8.0, no ELF header), and `ldd /sbin/fdisk` printed nothing at all.
5. `find -newermt '2026-12-10 18:00'` lists /var/log/btmp.1 while stat says 2026-11-30.
6. PIDs repeat across boots (rsyncd [410] three times, sshd 397 previous + current).
7. Still noticed: 53 short root "bastion" sessions in 8 h (real bot visitors masked as bastion) -> design choice for the owner.
Also unmerged: agents for coreutils / system-state / python-perl were stopped early (lab 7/8/4 inst copies, barely started).


STATUS 12-11 evening: items 1-6 FIXED + deployed (r15_* modules, cloud-init jitter). Item 7 = the owner's design choice.
