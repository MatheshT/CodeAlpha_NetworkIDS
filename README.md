# Network Intrusion Detection System using Snort

## Overview
This project demonstrates a Network Intrusion Detection System (IDS) using Snort 3 on Kali Linux with custom detection rules and a stdlib rule validator.

## Tools Used
- Kali Linux
- Snort 3
- Python 3 (for offline rule validation and tests)

## Custom Rules (`local.rules`)
- **`sid:1000001` (`rev:2`)** — ICMP Ping **request** detection (`itype:8` avoids noisy echo-reply duplicates)
- **`sid:1000002` (`rev:1`)** — Possible SSH brute-force attempt (5 SYNs / 60s per source to port 22)
- **`sid:1000003` (`rev:1`)** — Potential TCP SYN scan (20 SYNs / 10s per source)
- **`sid:1000004` (`rev:1`)** — Suspicious `Nikto` HTTP User-Agent header

## Validate Rules

```bash
# Offline stdlib validation
python3 validate_rules.py local.rules
python3 -m unittest discover -s tests -v

# With Snort 3 installed
snort -c /etc/snort/snort.lua -R local.rules -T
```

## Result
The IDS successfully detected ICMP ping traffic and generated real-time alerts, with additional lab rules for SSH brute-force, SYN scanning, and scanner detection.

Author: Mathesh T
