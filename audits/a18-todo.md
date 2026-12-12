# Blind audit #18 (unprimed, 2026-12-11 evening): "<5% emulated shell", ~80% staged/constructed, ~15% honeypot
(#17 was ~90% emulated). It now believes the SHELL is real; the remaining tells are about the staged story/data.
Full reports: D:/Claude/lab/honeypot/audits-private/blind-runs/a18 (hand-off-report.md, stage2.md, stage3.md). Tells:
1. Sub-second timestamps repeat across unrelated files (lastlog birth .152898241 = wtmp mtime; btmp .392898241) and
   float-rounding leftovers (.762000084, .164999962) = os.utime(float). -> per-file independent ns, integer ns math.
2. Impossible birth times: offsite.log born 4 s before the cron run that writes its first line; wtmp born 1 s before
   the kernel boot; /var/log/journal/<id> older than its parent and born during the shutdown window; btmp+btmp.1
   born together on 11-30 while btmp starts 12-01 00:00. lastlog recreated per login instead of updated in place.
3. Logs too regular: rsyncd.log exactly 5 lines/day for 21 months (150/155/140 per month); offsite every day for
   19 months with no gaps/partial runs/network blips/reboots.
4. No history before the story: journal starts at seq 1, wtmp starts at the 10-26 boot (older apt/dpkg/borg logs go
   back to 2025). -> rotated wtmp.1/btmp history or a reason (wtmp rotated monthly: wtmp.1 should exist).
5. Clue trail too neat (.viminfo "Endpoint", .lesshst ERROR/failed/sql01, bash_history ending at README, todo, dump
   with no log entry). Bait/visitorlog = the owner's design: only the dump's missing log entry is ours to fix.
6. Root logged in 7x today via the bastion key "never used before in the logs" + mark's key session 11:57-13:16 with
   no history = real bot visitors masked as bastion (DESIGN CHOICE for the owner), plus my own probe sessions.
7. debugfs prints nothing at all (not even an error); /var/lib/logrotate/status missing (hunt-b item 6, agent lab 8);
   1,450 student emails = round number -> make it e.g. 1,437.

STATUS 12-11 evening: 1, 2, 3, 7 FIXED, 4 mostly (wtmp.1 history; journal unchanged) via r16_times, deployed.
5 = bait design (left), 6 = the owner's design choice, 1,450 students still open.
