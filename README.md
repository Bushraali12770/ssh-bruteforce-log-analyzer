# SSH Brute-Force Log Analyzer

A Python tool that parses Linux SSH authentication logs, detects brute-force attempts, and flags attackers who later log in successfully. Findings are mapped to **MITRE ATT&CK T1110 (Brute Force)**.

![CI](https://github.com/Bushraali12770/ssh-bruteforce-log-analyzer/actions/workflows/ci.yml/badge.svg)

## What it does
- Parses `sshd` failed and accepted login lines with regular expressions
- Counts failed attempts per source IP and the usernames tried
- Flags IPs above a configurable threshold (default: 5 failed attempts)
- Escalates to **critical** if the same IP later logs in successfully
- Outputs findings as JSON

## How to run
```
pip install -r requirements.txt
python analyzer.py sample_auth.log
```

## Example output
```json
[
  {
    "ip": "203.0.113.45",
    "failed_attempts": 6,
    "usernames_tried": ["admin", "oracle", "root", "test"],
    "successful_login_seen": true,
    "severity": "critical",
    "mitre": "T1110 - Brute Force"
  }
]
```

## Tests and CI
5 pytest tests cover parsing, noise handling, the threshold, and severity escalation. GitHub Actions runs them on every push.

```
pytest -v
```

## Notes
The sample log uses reserved documentation IP addresses (203.0.113.0/24 and 198.51.100.0/24).

## Possible improvements
- Add a time window (for example, 5 failed logins within 1 minute)
- Support more log formats and other services
- Export alerts to a SIEM such as Splunk