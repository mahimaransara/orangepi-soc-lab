#!/bin/bash
# Lab 1: installs the daily AI threat report (07:30) and sends the first one now.
# Run: sudo bash ~/labs/seclab/install-seclab.sh
set -e
cd "$(dirname "$0")"
install -m 755 -o root -g root threat_report.py /usr/local/bin/threat_report.py
cat > /etc/systemd/system/threat-report.service <<'EOF'
[Unit]
Description=AI threat report (Cowrie + Suricata -> Claude -> Telegram)
After=network-online.target docker.service
[Service]
Type=oneshot
EnvironmentFile=/etc/opi-ai.env
EnvironmentFile=/etc/opi-bot.env
Environment=SECLAB_DIR=/home/orangepi/labs/seclab
ExecStart=/usr/bin/python3 /usr/local/bin/threat_report.py --send
Nice=10
EOF
cat > /etc/systemd/system/threat-report.timer <<'EOF'
[Unit]
Description=Daily AI threat report
[Timer]
OnCalendar=*-*-* 07:30:00
Persistent=true
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now threat-report.timer
echo "පළමු report එක දැන් හදනවා (තත්පර 20-40)..."
if systemctl start threat-report.service; then
  echo "✅ හරි. Telegram එකට report එක ආවාද බලන්න. ඕනම වෙලාවක: sudo systemctl start threat-report"
else
  echo "!! Report එක fail වුණා:"; journalctl -u threat-report -n 20 --no-pager
fi
