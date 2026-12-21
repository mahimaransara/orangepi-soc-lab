#!/usr/bin/env python3
"""Detection scorecard for the red/blue lab.

After running kali/redteam.sh, this checks Suricata + Cowrie logs and says which attack
was detected, by which rule, and how fast (if the Kali log is given).

  scorecard.py --attacker 192.168.50.2 [--minutes 90] [--playbook-log redteam-....log] [--out FILE.md]
"""
import argparse, datetime as dt, glob, json, os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from threat_report import LAB, UTC, read_jsonl  # noqa: E402

# id: (technique, MITRE, how we expect to see it)
# detector = list of ("sid", n) | ("msg", regex) | ("cowrie", eventid, min_count)
TESTS = {
    "T01": ("TCP SYN port scan", "T1046", [("sid", 9000001), ("msg", r"SCAN")]),
    "T02": ("Service/version scan + NSE scripts", "T1046", [("msg", r"nmap|SCAN")]),
    "T03": ("Xmas scan", "T1046", [("sid", 9000002)]),
    "T04": ("NULL scan", "T1046", [("sid", 9000003)]),
    "T05": ("FIN scan", "T1046", [("sid", 9000004)]),
    "T06": ("UDP port scan", "T1046", [("sid", 9000006)]),
    "T07": ("ICMP ping flood / sweep", "T1018", [("sid", 9000005), ("msg", r"ICMP")]),
    "T10": ("SSH brute force (honeypot)", "T1110.001", [("sid", 9000010), ("sid", 9000013), ("cowrie", "cowrie.login.failed", 5)]),
    "T11": ("Telnet brute force (honeypot)", "T1110.001", [("sid", 9000011), ("cowrie_proto", "telnet", 3)]),
    "T12": ("Interactive intrusion + persistence", "T1078 / T1053.003 / T1098.004", [("cowrie", "cowrie.command.input", 1)]),
    "T13": ("SMB share enumeration", "T1135", [("sid", 9000012), ("msg", r"SMB|NETBIOS")]),
    "T20": ("Nikto web vulnerability scan", "T1595.002", [("sid", 9000020), ("msg", r"[Nn]ikto")]),
    "T21": ("Directory brute force", "T1595.003", [("sid", 9000026), ("sid", 9000028), ("msg", r"gobuster|dirbuster|content discovery")]),
    "T22": ("SQL injection (UNION SELECT)", "T1190", [("sid", 9000021), ("msg", r"SQL|UNION")]),
    "T23": ("SQL injection login bypass", "T1190", [("sid", 9000023), ("sid", 9000022)]),
    "T24": ("Cross-site scripting probe", "T1059.007", [("sid", 9000024), ("msg", r"XSS|[Ss]cript")]),
    "T25": ("Path traversal", "T1083", [("sid", 9000025), ("msg", r"[Tt]raversal|\.\./")]),
    "T26": ("Command injection probe", "T1059", [("sid", 9000027), ("msg", r"[Cc]ommand")]),
    "T27": ("sqlmap automated SQLi", "T1190", [("msg", r"sqlmap"), ("sid", 9000020)]),
}


def load_marks(path):
    marks = {}
    if not path:
        return marks
    for line in open(path):
        p = line.split(" ", 2)
        if len(p) >= 2 and re.fullmatch(r"T\d\d", p[1]):
            marks[p[1]] = dt.datetime.fromisoformat(p[0].replace("Z", "+00:00"))
    return marks


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--attacker", required=True)
    ap.add_argument("--minutes", type=int, default=120)
    ap.add_argument("--playbook-log")
    ap.add_argument("--out")
    a = ap.parse_args()
    since = dt.datetime.now(UTC) - dt.timedelta(minutes=a.minutes)
    marks = load_marks(a.playbook_log)
    order = sorted(marks.items(), key=lambda kv: kv[1])
    window_end = {k: (order[i + 1][1] if i + 1 < len(order) else None) for i, (k, _) in enumerate(order)}

    alerts = [e for e in read_jsonl(sorted(glob.glob(f"{LAB}/suricata/log/eve*.json")), since)
              if e.get("event_type") == "alert" and a.attacker in (e.get("src_ip"), e.get("dest_ip"))]
    cow = [e for e in read_jsonl(sorted(glob.glob(f"{LAB}/cowrie/log/cowrie.json*")), since)
           if e.get("src_ip") == a.attacker]

    def in_window(tid, t):
        if tid not in marks:
            return True
        end = window_end.get(tid)
        return t >= marks[tid] and (end is None or t < end + dt.timedelta(seconds=30))

    rows, hit = [], 0
    for tid, (name, mitre, dets) in TESTS.items():
        found = None
        for d in dets:
            if d[0] == "sid":
                m = [e for e in alerts if e["alert"].get("signature_id") == d[1] and in_window(tid, e["_t"])]
            elif d[0] == "msg":
                m = [e for e in alerts if re.search(d[1], e["alert"].get("signature", "")) and in_window(tid, e["_t"])]
            elif d[0] == "cowrie":
                m = [e for e in cow if e.get("eventid") == d[1] and in_window(tid, e["_t"])]
                m = m if len(m) >= d[2] else []
            else:  # cowrie_proto
                m = [e for e in cow if e.get("protocol") == d[1] and e.get("eventid", "").startswith("cowrie.login") and in_window(tid, e["_t"])]
                m = m if len(m) >= d[2] else []
            if m:
                first = min(m, key=lambda e: e["_t"])
                what = (f"Suricata sid {first['alert']['signature_id']}: {first['alert']['signature']}"
                        if "alert" in first else f"Cowrie {first.get('eventid')} ×{len(m)}")
                found = (first["_t"], what)
                break
        ttd = ""
        if found and tid in marks:
            ttd = f"{max(0, (found[0] - marks[tid]).total_seconds()):.0f}s"
        ran = "yes" if tid in marks else ("?" if marks == {} else "not run")
        if found:
            hit += 1
        rows.append(f"| {tid} | {name} | {mitre} | {ran} | {'✅ detected' if found else '❌ missed'} | "
                    f"{(found[1][:90] if found else '-').replace('|', '/')} | {ttd or '-'} |")

    ran_n = len([t for t in TESTS if t in marks]) or len(TESTS)
    md = [f"# Detection scorecard — attacker {a.attacker}", "",
          f"Window: last {a.minutes} min · generated {dt.datetime.now(UTC).isoformat(timespec='seconds')} UTC", "",
          f"**Coverage: {hit}/{ran_n} attacks detected ({100 * hit // max(ran_n, 1)}%)** · "
          f"{len(alerts)} IDS alerts · {len(cow)} honeypot events", "",
          "| ID | Attack | MITRE ATT&CK | Ran | Result | First detection | Time to detect |",
          "|---|---|---|---|---|---|---|"] + rows + ["",
          "Missed rows are the to-do list: write or tune a rule, re-run that phase, and commit the change."]
    out = "\n".join(md) + "\n"
    if a.out:
        open(a.out, "w").write(out)
    print(out)


if __name__ == "__main__":
    main()
