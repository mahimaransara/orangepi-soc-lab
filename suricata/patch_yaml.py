#!/usr/bin/env python3
"""Turn the stock suricata.yaml into a light, IDS-only config for a 4 GB Orange Pi.
Usage: python3 patch_yaml.py suricata.yaml.default > suricata.yaml"""
import re, sys
s = open(sys.argv[1]).read()

# 1. Home networks: LAN, hotspot/MiFi, Docker, Tailscale
s = s.replace('HOME_NET: "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]"',
              'HOME_NET: "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,100.64.0.0/10]"')

# 2. Replace the whole eve-log block with a compact one (alerts + the protocols a SOC analyst needs)
eve = '''  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve-%Y-%m-%d.json
      rotate-interval: day
      community-id: true
      types:
        - alert:
            tagged-packets: no
        - http:
            extended: yes
        - ssh
        - tls:
            extended: yes
        - anomaly:
            enabled: no
'''
start = s.index('  - eve-log:')
nxt = re.search(r'^  - [a-z]', s[start + 5:], re.M)
s = s[:start] + eve + s[start + 5 + nxt.start():]

# 3. No 8-second stats.log (fills the disk)
s = re.sub(r'(  - stats:\n      enabled:) yes', r'\1 no', s, count=1)

# 4. Capture interfaces: wired lab link (Kali laptop) + Wi-Fi uplink (Tailscale here runs in userspace mode, no tun to sniff)
ifaces = ''.join(f'''  - interface: {n}
    threads: 1
    cluster-id: {c}
    cluster-type: cluster_flow
    defrag: yes
''' for n, c in (("end0", 97), ("wlan0", 98)))
s = s.replace('af-packet:\n  - interface: eth0\n', 'af-packet:\n' + ifaces + '  - interface: eth0\n', 1)

# 5. Light detection profile (less RAM)
s = s.replace('detect:\n  profile: medium', 'detect:\n  profile: low', 1)

# 6. Our own lab rules next to the ET Open set
s = s.replace('rule-files:\n  - suricata.rules', 'rule-files:\n  - suricata.rules\n  - /etc/suricata/local.rules', 1)
# 7. fast.log duplicates eve.json alerts: off (saves disk)
s = re.sub(r'(  - fast:\n      enabled:) yes', r'\1 no', s, count=1)
sys.stdout.write(s)
