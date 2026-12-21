#!/usr/bin/env python3
"""AI threat report for the Orange Pi SOC lab.

Reads Cowrie honeypot + Suricata IDS logs for the last N hours, builds the facts
locally (counts, top IPs, credentials, commands, MITRE ATT&CK mapping), then asks
Claude to triage them like a SOC analyst. Writes a Markdown report and can send it
to Telegram.

  threat_report.py [--hours 24] [--no-ai] [--send] [--out DIR]

Env: ANTHROPIC_API_KEY (from /etc/opi-ai.env), THREAT_MODEL (default AI_MODEL or
claude-haiku-5-5), BOT_TOKEN + CHAT_ID (from /etc/opi-bot.env), SECLAB_DIR.
"""
import argparse, collections, datetime as dt, glob, html, ipaddress, json, os, re, subprocess, sys, urllib.request

sys.path.insert(0, "/opt/opi-ai/lib")
LAB = os.environ.get("SECLAB_DIR", "/home/orangepi/labs/seclab")
MODEL = os.environ.get("THREAT_MODEL") or os.environ.get("AI_MODEL") or "claude-haiku-5-5"
UTC = dt.timezone.utc

# ---------- MITRE ATT&CK mapping for honeypot commands (deterministic, no AI) ----------
CMD_TTPS = [
    (r"\b(uname|lscpu|nproc|cat\s+/proc/(cpuinfo|meminfo|version)|free\b|df\b|hostname)", "T1082", "System Information Discovery"),
    (r"\b(whoami|id\b|w\b|who\b|last\b)", "T1033", "System Owner/User Discovery"),
    (r"\b(ifconfig|ip\s+(a|addr|r|route)|netstat|ss\s+-)", "T1016", "System Network Configuration Discovery"),
    (r"\bps\b|\btop\b", "T1057", "Process Discovery"),
    (r"cat\s+/etc/(passwd|shadow)", "T1003.008", "OS Credential Dumping: /etc/passwd and /etc/shadow"),
    (r"\b(wget|curl|tftp|ftpget|scp)\b", "T1105", "Ingress Tool Transfer"),
    (r"chmod\s+\+?[0-7]*x|chmod\s+777", "T1222.002", "File Permissions Modification"),
    (r"crontab|/etc/cron", "T1053.003", "Scheduled Task/Job: Cron"),
    (r"authorized_keys", "T1098.004", "Account Manipulation: SSH Authorized Keys"),
    (r"(^|[;&|]\s*)passwd\b|chpasswd|useradd|adduser", "T1136.001", "Create Account / change password"),
    (r"history\s+-c|rm\s+-rf\s+/(var/log|tmp)|unset\s+HISTFILE|>\s*/var/log", "T1070", "Indicator Removal"),
    (r"(xmrig|minerd|stratum\+tcp|cryptonight)", "T1496", "Resource Hijacking (crypto-mining)"),
    (r"\b(nc|ncat|bash\s+-i|/dev/tcp/)", "T1059.004", "Command and Scripting Interpreter: Unix Shell / reverse shell"),
    (r"base64\s+-d|echo\s+[A-Za-z0-9+/=]{40,}", "T1027", "Obfuscated Files or Information"),
]


def own_ips():
    try:
        return set(subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=5).stdout.split())
    except Exception:
        return set()


def ip_kind(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    if a in ipaddress.ip_network("100.64.0.0/10"):
        return "tailnet"
    if a.is_private or a.is_loopback:
        return "lan"
    return "internet"


def read_jsonl(paths, since):
    for p in paths:
        try:
            with open(p, errors="replace") as f:
                for line in f:
                    try:
                        e = json.loads(line)
                    except ValueError:
                        continue
                    ts = e.get("timestamp", "")
                    try:
                        t = dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
                        if t.tzinfo is None:
                            t = t.replace(tzinfo=UTC)
                    except ValueError:
                        continue
                    if t >= since:
                        e["_t"] = t
                        yield e
        except OSError:
            continue


def collect(hours):
    since = dt.datetime.now(UTC) - dt.timedelta(hours=hours)
    cow = sorted(glob.glob(f"{LAB}/cowrie/log/cowrie.json*"))
    eve = sorted(glob.glob(f"{LAB}/suricata/log/eve*.json"))
    ips = collections.defaultdict(lambda: {"events": 0, "first": None, "last": None, "logins_failed": 0,
                                           "logins_ok": 0, "commands": 0, "alerts": 0, "signatures": set(),
                                           "ports": set(), "clients": set()})
    creds, users, pwds, cmds, dls, sigs, cats, ttps = (collections.Counter() for _ in range(8))
    ttp_evidence = {}
    sessions = set()

    def touch(ip, t):
        r = ips[ip]
        r["events"] += 1
        r["first"] = min(r["first"] or t, t)
        r["last"] = max(r["last"] or t, t)
        return r

    for e in read_jsonl(cow, since):
        ip, ev = e.get("src_ip", "?"), e.get("eventid", "")
        r = touch(ip, e["_t"])
        r["ports"].add(e.get("dst_port") or 2222)
        if ev == "cowrie.session.connect":
            sessions.add(e.get("session"))
        elif ev in ("cowrie.login.failed", "cowrie.login.success"):
            u, p = e.get("username", ""), e.get("password", "")
            creds[f"{u} / {p}"] += 1; users[u] += 1; pwds[p] += 1
            r["logins_ok" if ev.endswith("success") else "logins_failed"] += 1
            ttps["T1110 Brute Force"] += 1
            ttp_evidence.setdefault("T1110 Brute Force", f"{ip} tried {u}/{p}")
            if ev.endswith("success"):
                ttps["T1078 Valid Accounts"] += 1
                ttp_evidence.setdefault("T1078 Valid Accounts", f"{ip} logged in as {u}")
        elif ev == "cowrie.command.input":
            c = e.get("input", "")[:300]
            cmds[c] += 1; r["commands"] += 1
            for rx, tid, name in CMD_TTPS:
                if re.search(rx, c, re.I):
                    k = f"{tid} {name}"
                    ttps[k] += 1
                    ttp_evidence.setdefault(k, f"{ip}: {c[:120]}")
        elif ev == "cowrie.session.file_download":
            dls[(e.get("url", ""), e.get("shasum", ""))] += 1
        elif ev == "cowrie.client.version":
            r["clients"].add(str(e.get("version", ""))[:60])

    alerts = self_alerts = 0
    me = own_ips()
    for e in read_jsonl(eve, since):
        if e.get("event_type") != "alert":
            continue
        a = e.get("alert", {})
        ip = e.get("src_ip", "?")
        if ip in me:          # outbound traffic of the Pi's own apps, not an attack on it
            self_alerts += 1
            continue
        alerts += 1
        r = touch(ip, e["_t"])
        r["alerts"] += 1
        r["signatures"].add(a.get("signature", "?")[:90])
        r["ports"].add(e.get("dest_port"))
        sigs[(a.get("signature_id"), a.get("signature", "?"), a.get("severity"))] += 1
        cats[a.get("category", "?")] += 1
        for tid in (a.get("metadata", {}) or {}).get("mitre_technique_id", []):
            k = f"{tid} (IDS)"
            ttps[k] += 1
            ttp_evidence.setdefault(k, f"{ip}: {a.get('signature', '')}")

    attackers = []
    for ip, r in sorted(ips.items(), key=lambda kv: -kv[1]["events"])[:15]:
        attackers.append({"ip": ip, "network": ip_kind(ip), "events": r["events"],
                          "first_seen": r["first"].isoformat(timespec="seconds"),
                          "last_seen": r["last"].isoformat(timespec="seconds"),
                          "failed_logins": r["logins_failed"], "successful_logins": r["logins_ok"],
                          "commands_run": r["commands"], "ids_alerts": r["alerts"],
                          "target_ports": sorted(p for p in r["ports"] if p)[:15],
                          "ssh_clients": sorted(r["clients"])[:3],
                          "signatures": sorted(r["signatures"])[:8]})
    return {
        "window_hours": hours,
        "generated_utc": dt.datetime.now(UTC).isoformat(timespec="seconds"),
        "honeypot": {"sessions": len(sessions), "login_attempts": sum(creds.values()),
                     "top_credentials": creds.most_common(10), "top_usernames": users.most_common(8),
                     "top_passwords": pwds.most_common(8), "commands": cmds.most_common(25),
                     "downloads": [{"url": u, "sha256": h, "count": n} for (u, h), n in dls.most_common(10)]},
        "ids": {"alerts": alerts, "outbound_alerts_from_pi_itself": self_alerts, "top_signatures": [{"sid": s, "signature": m, "severity": v, "count": n}
                                                      for (s, m, v), n in sigs.most_common(15)],
                "categories": cats.most_common(8)},
        "mitre": [{"technique": k, "count": n, "example": ttp_evidence.get(k, "")} for k, n in ttps.most_common(15)],
        "attackers": attackers,
    }


SCHEMA = {
    "type": "object", "additionalProperties": False,
    "required": ["overall_severity", "headline", "executive_summary", "phone_summary", "attackers",
                 "iocs", "recommendations", "false_positive_notes"],
    "properties": {
        "overall_severity": {"type": "string", "enum": ["none", "low", "medium", "high", "critical"]},
        "headline": {"type": "string"},
        "executive_summary": {"type": "string"},
        "phone_summary": {"type": "string"},
        "attackers": {"type": "array", "items": {
            "type": "object", "additionalProperties": False,
            "required": ["ip", "verdict", "severity", "kill_chain_stage", "narrative"],
            "properties": {
                "ip": {"type": "string"},
                "verdict": {"type": "string", "enum": ["scanner", "brute-forcer", "interactive-intruder",
                                                       "malware-dropper", "lab-red-team", "benign/misfire"]},
                "severity": {"type": "string", "enum": ["low", "medium", "high", "critical"]},
                "kill_chain_stage": {"type": "string"},
                "narrative": {"type": "string"}}}},
        "iocs": {"type": "array", "items": {
            "type": "object", "additionalProperties": False, "required": ["type", "value", "context"],
            "properties": {"type": {"type": "string"}, "value": {"type": "string"}, "context": {"type": "string"}}}},
        "recommendations": {"type": "array", "items": {"type": "string"}},
        "false_positive_notes": {"type": "string"},
    },
}

SYSTEM = """You are a Tier-2 SOC analyst. You get pre-computed facts from a home-lab sensor:
a Cowrie SSH/Telnet honeypot (ports 2222/2323, anything that logs in there is by definition
malicious or a lab test) and a Suricata IDS on the same Orange Pi (ET Open + custom LAB rules).
Networks: 'lan' and 'tailnet' sources are the owner's own devices or a Kali red-team laptop
(label those lab-red-team unless the evidence says otherwise); 'internet' sources are real.
Be concrete and short. Only use facts in the input; never invent IPs, hashes or counts.
Recommendations must be things a home-lab owner can actually do (ufw, fail2ban, key-only SSH,
Tailscale ACLs, patching). phone_summary: 2-3 plain sentences in clear, professional English for a phone notification."""


def analyse(facts):
    import anthropic
    c = anthropic.Anthropic(max_retries=3, timeout=180)
    r = c.messages.create(
        model=MODEL, max_tokens=4000, system=SYSTEM,
        messages=[{"role": "user", "content": "Sensor facts (JSON):\n" + json.dumps(facts, default=str)[:60000]}],
        output_config={"format": {"type": "json_schema", "schema": SCHEMA}})
    text = next(b.text for b in r.content if b.type == "text")
    u = r.usage
    return json.loads(text), {"model": MODEL, "in": u.input_tokens, "out": u.output_tokens}


def render(f, ai, usage):
    L = []
    day = f["generated_utc"][:10]
    sev = ai["overall_severity"].upper() if ai else "N/A (AI off)"
    L += [f"# Threat report — Orange Pi SOC lab — {day}", "",
          f"**Window:** last {f['window_hours']} h · **Overall severity:** {sev} · "
          f"**Generated:** {f['generated_utc']} UTC" + (f" · **Model:** {usage['model']}" if usage else ""), ""]
    if ai:
        L += [f"## {ai['headline']}", "", ai["executive_summary"], ""]
    h, i = f["honeypot"], f["ids"]
    L += ["## Numbers", "", "| Metric | Value |", "|---|---|",
          f"| Honeypot sessions | {h['sessions']} |", f"| Login attempts | {h['login_attempts']} |",
          f"| Commands typed by attackers | {sum(n for _, n in h['commands'])} |",
          f"| Files the attackers tried to download | {len(h['downloads'])} |",
          f"| IDS alerts | {i['alerts']} |", f"| Unique source IPs | {len(f['attackers'])} |", ""]
    if ai and ai["attackers"]:
        L += ["## Attackers (AI triage)", "", "| IP | Verdict | Severity | Stage | What happened |", "|---|---|---|---|---|"]
        L += [f"| `{a['ip']}` | {a['verdict']} | {a['severity']} | {a['kill_chain_stage']} | {a['narrative']} |" for a in ai["attackers"]]
        L.append("")
    if f["attackers"]:
        L += ["## Source IPs (raw)", "", "| IP | Net | Events | Failed / OK logins | Cmds | IDS alerts | Ports |", "|---|---|---|---|---|---|---|"]
        L += [f"| `{a['ip']}` | {a['network']} | {a['events']} | {a['failed_logins']} / {a['successful_logins']} | "
              f"{a['commands_run']} | {a['ids_alerts']} | {', '.join(map(str, a['target_ports']))} |" for a in f["attackers"]]
        L.append("")
    if f["mitre"]:
        L += ["## MITRE ATT&CK", "", "| Technique | Count | Example evidence |", "|---|---|---|"]
        L += [f"| {m['technique']} | {m['count']} | `{m['example'][:100].replace('|', '/')}` |" for m in f["mitre"]]
        L.append("")
    if i["top_signatures"]:
        L += ["## Top IDS signatures", "", "| SID | Signature | Sev | Count |", "|---|---|---|---|"]
        L += [f"| {s['sid']} | {s['signature']} | {s['severity']} | {s['count']} |" for s in i["top_signatures"]]
        L.append("")
    if h["top_credentials"]:
        L += ["## Credentials tried on the honeypot", "", "| user / password | Tries |", "|---|---|"]
        L += [f"| `{c.replace('|', '/')}` | {n} |" for c, n in h["top_credentials"]]
        L.append("")
    if h["commands"]:
        L += ["## Commands attackers ran", "", "```"] + [f"{n:>4}  {c}" for c, n in h["commands"][:20]] + ["```", ""]
    if ai and ai["iocs"]:
        L += ["## Indicators of compromise", "", "| Type | Value | Context |", "|---|---|---|"]
        L += [f"| {x['type']} | `{x['value']}` | {x['context']} |" for x in ai["iocs"]]
        L.append("")
    if ai:
        L += ["## Recommendations", ""] + [f"- {r}" for r in ai["recommendations"]] + ["",
              "## False-positive notes", "", ai["false_positive_notes"], ""]
    if usage:
        L += [f"_AI usage: {usage['in']} input / {usage['out']} output tokens._"]
    return "\n".join(L) + "\n"


def telegram(text, doc_path=None):
    tok, chat = os.environ.get("BOT_TOKEN"), os.environ.get("CHAT_ID")
    if not tok or not chat:
        print("no BOT_TOKEN/CHAT_ID; not sending", file=sys.stderr)
        return
    base = f"https://api.telegram.org/bot{tok}/"
    data = json.dumps({"chat_id": int(chat), "text": text[:4000], "parse_mode": "HTML"}).encode()
    urllib.request.urlopen(urllib.request.Request(base + "sendMessage", data, {"Content-Type": "application/json"}), timeout=30)
    if doc_path:
        b = "----opiseclab"
        body = (f"--{b}\r\nContent-Disposition: form-data; name=\"chat_id\"\r\n\r\n{chat}\r\n"
                f"--{b}\r\nContent-Disposition: form-data; name=\"document\"; filename=\"{os.path.basename(doc_path)}\"\r\n"
                "Content-Type: text/markdown\r\n\r\n").encode() + open(doc_path, "rb").read() + f"\r\n--{b}--\r\n".encode()
        urllib.request.urlopen(urllib.request.Request(base + "sendDocument", body,
                               {"Content-Type": f"multipart/form-data; boundary={b}"}), timeout=60)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hours", type=int, default=24)
    ap.add_argument("--no-ai", action="store_true")
    ap.add_argument("--send", action="store_true")
    ap.add_argument("--out", default=f"{LAB}/reports")
    ap.add_argument("--json", action="store_true", help="print the facts JSON and exit")
    a = ap.parse_args()
    facts = collect(a.hours)
    if a.json:
        print(json.dumps(facts, indent=1, default=str)); return
    quiet = not facts["attackers"]
    ai = usage = None
    if not a.no_ai and not quiet:
        try:
            ai, usage = analyse(facts)
        except Exception as e:  # report still gets written without AI
            print(f"AI step failed: {e}", file=sys.stderr)
    md = render(facts, ai, usage)
    os.makedirs(a.out, exist_ok=True)
    path = os.path.join(a.out, f"threat-report-{dt.datetime.now().strftime('%Y-%m-%d_%H%M')}.md")
    open(path, "w").write(md)
    try:
        st = os.stat(a.out); os.chown(path, st.st_uid, st.st_gid)
    except OSError:
        pass
    print(path)
    if a.send:
        if quiet:
            telegram(f"🛡 <b>Threat report</b> ({a.hours}h): no honeypot or IDS activity. Quiet day.")
        else:
            h, i = facts["honeypot"], facts["ids"]
            head = html.escape(ai["headline"]) if ai else "AI step skipped"
            si = html.escape(ai["phone_summary"]) if ai else ""
            sev = ai["overall_severity"].upper() if ai else "?"
            telegram(f"🛡 <b>Threat report</b> ({a.hours}h) · severity <b>{sev}</b>\n{head}\n\n{si}\n\n"
                     f"Honeypot: {h['sessions']} sessions, {h['login_attempts']} logins · IDS: {i['alerts']} alerts · "
                     f"IPs: {len(facts['attackers'])}", path)


if __name__ == "__main__":
    main()
