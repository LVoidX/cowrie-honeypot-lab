#!/bin/bash
# Honeypot VM config (run once as root after Cowrie is installed). See README.md.
set -e
C=/home/cowrie/cowrie
# --- Cowrie config: fake host, size caps
cat > $C/etc/cowrie.cfg <<'CFG'
[honeypot]
hostname = bkp-node-04
download_limit_size = 10485760
contents_path = /home/cowrie/cowrie/honeyfs
txtcmds_path = /home/cowrie/cowrie/realism/txtcmds
[shell]
filesystem = /home/cowrie/cowrie/var/custom-fs.pickle
[ssh]
listen_endpoints = tcp:2222:interface=0.0.0.0
[telnet]
enabled = true
listen_endpoints = tcp:2223:interface=0.0.0.0
CFG
chown cowrie:cowrie $C/etc/cowrie.cfg
cat > /etc/systemd/system/cowrie.service <<'U'
[Unit]
Description=Cowrie SSH/Telnet honeypot
After=network-online.target
[Service]
User=cowrie
WorkingDirectory=/home/cowrie/cowrie
Environment=PYTHONPATH=/home/cowrie/cowrie/src
ExecStart=/home/cowrie/cowrie/cowrie-env/bin/twistd --umask=0022 --nodaemon --pidfile= -l - cowrie
Restart=always
RestartSec=10
MemoryMax=350M
CPUQuota=60%
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/home/cowrie/cowrie/var /home/cowrie/cowrie/etc
PrivateTmp=true
[Install]
WantedBy=multi-user.target
U
# --- endlessh tarpit on 2022
mkdir -p /etc/endlessh; printf "Port 2022\nDelay 10000\nMaxClients 512\nBindFamily 4\n" > /etc/endlessh/config
mkdir -p /etc/systemd/system/endlessh.service.d
# InaccessiblePaths reset: the packaged unit fails with 226/NAMESPACE on 24.04
printf "[Service]\nMemoryMax=64M\nInaccessiblePaths=\nDynamicUser=yes\n" > /etc/systemd/system/endlessh.service.d/cap.conf
# --- log caps
mkdir -p /etc/systemd/journald.conf.d; printf "[Journal]\nSystemMaxUse=200M\n" > /etc/systemd/journald.conf.d/cap.conf
systemctl restart systemd-journald
install -m 755 /tmp/hp-clean.sh /usr/local/sbin/hp-clean.sh
install -m 755 /tmp/hp-watchdog.sh /usr/local/sbin/hp-watchdog.sh
install -m 755 /tmp/hp-stats.sh /usr/local/sbin/hp-stats.sh
printf "*/1 * * * * root /usr/local/sbin/hp-watchdog.sh\n17 * * * * root /usr/local/sbin/hp-clean.sh\n" > /etc/cron.d/honeypot
# --- sshd: keys only, no root
printf "PasswordAuthentication no\nPermitRootLogin no\nKbdInteractiveAuthentication no\n" > /etc/ssh/sshd_config.d/10-honeypot.conf
# --- firewall: real ssh only on 22022; 22/23 -> cowrie; 2022 endlessh
iptables -F INPUT; iptables -t nat -F PREROUTING
iptables -A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
iptables -A INPUT -p icmp -j ACCEPT
iptables -A INPUT -i lo -j ACCEPT
for p in 22022 2222 2223 2022; do iptables -A INPUT -p tcp -m state --state NEW --dport $p -j ACCEPT; done
iptables -A INPUT -j REJECT --reject-with icmp-host-prohibited
iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222
iptables -t nat -A PREROUTING -p tcp --dport 23 -j REDIRECT --to-port 2223
# extra outbound rule inside the VM too (Oracle's list is the real wall): new outbound only to 80/443/DNS/metadata
iptables -F OUTPUT
iptables -A OUTPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A OUTPUT -d 169.254.0.0/16 -j ACCEPT
iptables -A OUTPUT -p tcp -m multiport --dports 80,443 -j ACCEPT
iptables -A OUTPUT -p icmp -j ACCEPT
iptables -A OUTPUT -j REJECT
netfilter-persistent save >/dev/null
printf "[Socket]\nListenStream=\nListenStream=0.0.0.0:22022\n" > /etc/systemd/system/ssh.socket.d/port.conf
systemctl daemon-reload
systemctl restart ssh.socket
systemctl enable --now cowrie endlessh hp-watchdog.timer hp-clean.timer
systemctl restart endlessh
echo SETUP2 OK
