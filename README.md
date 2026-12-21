# Orange Pi SOC Lab — honeypot, IDS and AI threat reports

A small Security Operations Center that runs on a **4 GB Orange Pi 4 Pro** next to my home server.
It catches attackers with a **Cowrie** SSH/Telnet honeypot, watches the network with **Suricata IDS**,
maps what happened to **MITRE ATT&CK**, and asks **Claude** to triage it into a daily threat report
that lands on my phone (Telegram). A **Kali Linux red-team playbook** attacks the Pi on purpose and a
**detection scorecard** shows which attacks the blue side caught.

```
                 Kali laptop (red team)                 Internet / LAN scanners
                         │  nmap, hydra, nikto, sqlmap…            │
                         ▼                                         ▼
 ┌──────────────────────────── Orange Pi 4 Pro (Debian 12, Docker) ─────────────────────────────┐
 │  Suricata IDS (af-packet on end0 + wlan0, IDS-only)  ──►  eve-YYYY-MM-DD.json                 │
 │     12 k ET Open rules + 18 custom LAB rules (scan, brute force, SQLi, XSS, traversal…)       │
 │  Cowrie honeypot  :2222 fake SSH  :2323 fake Telnet  ──►  cowrie.json (logins, commands, URLs) │
 │  Juice Shop :3003 (vulnerable web target, only during red-team sessions)                     │
 │                                                                                               │
 │  threat_report.py ── facts + MITRE mapping (local) ──► Claude (JSON schema) ──► Markdown report │
 │                                     └──► Telegram summary (English) + report file             │
 │  scorecard.py ── "which attack was detected, by which rule, how fast"                         │
 │  seclab-exporter ──► Prometheus ──► Grafana SOC dashboard   (see orangepi-devops-platform)     │
 │  MCP server ──► Claude can investigate alerts on request    (see orangepi-mcp-server)          │
 └───────────────────────────────────────────────────────────────────────────────────────────────┘
```

## What is in this repo

| Path | What it does |
|---|---|
| `docker-compose.yml` | Cowrie + Suricata (+ Juice Shop behind a `lab` profile). CPU-pinned to the little cores, memory-capped. |
| `suricata/patch_yaml.py` | Turns the stock `suricata.yaml` into a light IDS-only config: compact EVE log rotated daily, community-id, `detect.profile: low`, capture on two interfaces, custom rules file. |
| `suricata/local.rules` | 18 hand-written detection rules, each tagged with a MITRE technique (`metadata:mitre_technique_id`). |
| `suricata/update-ignore.txt`, `disable.conf`, `threshold.config` | Rule-set tuning for a 4 GB board (see *Tuning* below). |
| `threat_report.py` | Collects 24 h of honeypot + IDS facts, maps honeypot commands to ATT&CK with regexes, asks Claude for a structured triage (`output_config` JSON schema), writes Markdown, sends Telegram. Works without AI too (`--no-ai`). |
| `install-seclab.sh` | systemd service + timer: report every day at 07:30. |
| `kali/redteam.sh` | 19 attacks in 5 phases (recon, credential, honeypot post-exploitation, SMB, web) with timestamped markers. |
| `kali/redteam.ps1` | Same playbook for plain Windows (PowerShell + .NET sockets + curl.exe), no Kali or nmap needed; 16 of the 19 attacks (raw-packet scans skipped). |
| `scorecard.py` | Reads the logs + Kali markers and prints a coverage table with time-to-detect. |

## Detection rules (custom)

| SID | Detects | ATT&CK |
|---|---|---|
| 9000001–9000006 | SYN / Xmas / NULL / FIN / UDP scans, ICMP sweep | T1046, T1018 |
| 9000010–9000013 | SSH & Telnet brute force on the honeypot, SMB enumeration, libssh/paramiko/Go SSH clients | T1110 |
| 9000020 | Scanner user-agents (nmap, nikto, sqlmap, gobuster, ffuf, nuclei…) | T1595 |
| 9000021–9000023 | SQL injection: `UNION SELECT`, `' OR 1=1`, login-body bypass | T1190 |
| 9000024–9000027 | XSS, path traversal, directory brute force (many 404s), command injection | T1059, T1083, T1595.003 |

## Threat report

`threat_report.py` keeps the AI step honest: every number, IP, credential and command is computed
locally and passed in as facts; Claude only classifies attackers (scanner / brute-forcer /
interactive intruder / malware dropper / lab red team), writes the narrative, IOCs and
recommendations, and must return valid JSON for a fixed schema. Report sections: summary,
numbers, attackers (AI triage + raw), MITRE ATT&CK table with evidence, top IDS signatures,
credentials tried, commands typed, IOCs, recommendations, false-positive notes.
Cost: one Claude Haiku call per day (a few thousand tokens).

## Red team / blue team loop

```bash
# Pi:   start the vulnerable target
docker compose --profile lab up -d juiceshop
# Kali: attack the Pi (only your own lab!)
sudo ./kali/redteam.sh 192.168.50.1
scp redteam-*.log orangepi@192.168.50.1:~/labs/seclab/
# Pi:   score it, then stop the target
python3 scorecard.py --attacker <kali-ip> --playbook-log redteam-*.log --out reports/scorecard.md
docker compose stop juiceshop
```
Every ❌ in the scorecard is a detection-engineering task: write or tune a rule in `local.rules`,
reload Suricata live (`docker kill -s USR2 suricata`), re-run that phase.

**Latest run:** 14/19 detected on the first pass, **16/19 after tuning two rules** (every attack the
Windows playbook can run). Write-up: [results/2026-12-21-red-team-run.md](results/2026-12-21-red-team-run.md).

## Problems I hit and how I fixed them

| Problem | Cause | Fix |
|---|---|---|
| Suricata restarting, ~660 MB RAM | Full ET Open set (53 k rules) on a 4 GB board | Ignore rule groups that don't fit an inbound home-lab sensor (malware C2, phishing, web-client…) → 12.4 k rules, ~280 MB |
| 139 MB of EVE log + 35 MB fast.log in 15 minutes | Engine stream events (`packet out of window`, `invalid ack`) fire constantly on Wi-Fi with GRO during big downloads | `disable.conf: re:msg:"SURICATA ` (384 engine rules), fast.log off, daily EVE rotation, cleanup after 7 days |
| Rule load error on the command-injection rule | `;` inside a `pcre` must be escaped as `\;` | Fixed the rule |
| `tailscale0: No such device` | Tailscale runs in userspace-networking mode, there is no tun interface to sniff | Capture only `end0` (wired lab link) and `wlan0`; Cowrie still logs tailnet attackers |
| "Go HTTP Client" and SSDP alerts every few minutes | The Pi's own containers calling home | `threshold.config` suppressions + the report ignores alerts whose source is the Pi itself |
| Ping sweep and directory brute force not detected | Windows ping is 1/s; Juice Shop answers unknown paths with 200, not 404 | Slower ICMP threshold + new request-burst rule (sid 9000028) |
| `/etc/passwd` counted as "create account" | Regex `passwd\b` too loose | Only match `passwd` as a command |

## Security notes
* Suricata is passive (af-packet IDS mode) — it never drops traffic, so it cannot break the home network.
* Cowrie runs with all capabilities dropped and `no-new-privileges`; it is a fake shell, attackers never touch the real OS. Cowrie refuses downloads from private addresses.
* The honeypot is reachable on the LAN/tailnet only (the Pi sits behind CGNAT, no port forwarding).
* API key and bot token are read from root-only env files by systemd; nothing secret is in this repo.

Part of my Orange Pi home-lab portfolio: [homelab overview](https://github.com/mahimaransara/orangepi-4-pro-homelab).
