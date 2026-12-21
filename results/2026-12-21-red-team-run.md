# Red team run — 2026-12-21

Attacker: Windows 11 laptop on the wired lab link (192.168.50.2), running `kali/redteam.ps1`.
Target: the Orange Pi (192.168.50.1) with Cowrie, Suricata and OWASP Juice Shop.

## Result

| Run | Coverage | Notes |
|---|---|---|
| 1st (all phases) | **14 / 19** (73 %) | ICMP sweep and directory brute force missed; Xmas/NULL/FIN not runnable from Windows |
| 2nd (recon + web, after tuning) | **16 / 19** (84 %) | Every attack the Windows playbook can run was detected (16 / 16) |

The three remaining ❌ (Xmas, NULL, FIN scans) need raw packets, so they only run from Kali (`kali/redteam.sh`).

## What was missed and how I fixed it

| Attack | Why it was missed | Fix |
|---|---|---|
| T07 ICMP ping sweep | Windows `ping` sends 1 packet per second; the rule wanted 15 pings in 10 s | sid 9000005 rev 2: 20 pings in 60 s from one source |
| T21 directory brute force | Juice Shop is a single-page app: unknown paths return **200** (index.html), not 404, so the "many 404s" rule never fired | New sid 9000028 "content discovery (request burst)": 60 HTTP requests in 30 s from one source, independent of the status code |

Rules were reloaded live with `docker kill -s USR2 suricata` (12 380 rules, 0 failed) and only the
affected phases were re-run.

## Final scorecard

| ID | Attack | MITRE ATT&CK | Result | First detection |
|---|---|---|---|---|
| T01 | TCP SYN port scan | T1046 | ✅ | Suricata 9000001 LAB RECON TCP SYN port scan |
| T02 | Service/version scan | T1046 | ✅ | Suricata 2024364 ET SCAN Possible Nmap User-Agent |
| T03 | Xmas scan | T1046 | ➖ not run (Windows) | - |
| T04 | NULL scan | T1046 | ➖ not run (Windows) | - |
| T05 | FIN scan | T1046 | ➖ not run (Windows) | - |
| T06 | UDP port scan | T1046 | ✅ | Suricata 9000006 LAB RECON UDP port scan |
| T07 | ICMP ping sweep | T1018 | ✅ (after tuning) | Suricata 9000005 LAB RECON ICMP ping flood/sweep |
| T10 | SSH brute force (honeypot) | T1110.001 | ✅ | Suricata 9000010 LAB CRED SSH brute force |
| T11 | Telnet brute force (honeypot) | T1110.001 | ✅ | Suricata 9000011 LAB CRED Telnet login attempt |
| T12 | Interactive intrusion + persistence | T1078 / T1053.003 / T1098.004 | ✅ | Cowrie: 14 commands captured |
| T13 | SMB share enumeration | T1135 | ✅ | Suricata 9000012 LAB CRED SMB enumeration |
| T20 | Web vulnerability scanner | T1595.002 | ✅ | Suricata 9000020 LAB WEB scanner User-Agent |
| T21 | Directory brute force | T1595.003 | ✅ (after tuning) | Suricata 9000028 LAB WEB content discovery |
| T22 | SQL injection (UNION SELECT) | T1190 | ✅ | Suricata 9000021 |
| T23 | SQL injection login bypass | T1190 | ✅ | Suricata 9000023 |
| T24 | Cross-site scripting probe | T1059.007 | ✅ | Suricata 9000024 |
| T25 | Path traversal | T1083 | ✅ | Suricata 9000025 |
| T26 | Command injection probe | T1059 | ✅ | Suricata 9000027 |
| T27 | sqlmap automated SQLi | T1190 | ✅ | Suricata 9000020 |
