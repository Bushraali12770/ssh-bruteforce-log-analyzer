import json
import re
import sys
from collections import defaultdict

FAILED = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8}) \S+ sshd\[\d+\]: Failed password for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)"
)
ACCEPTED = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8}) \S+ sshd\[\d+\]: Accepted \w+ for "
    r"(?P<user>\S+) from (?P<ip>[\d.]+)"
)

def parse_line(line):
    m = FAILED.match(line)
    if m:
        return {"event": "failed", **m.groupdict()}
    m = ACCEPTED.match(line)
    if m:
        return {"event": "accepted", **m.groupdict()}
    return None

def analyze(lines, threshold=5):
    failed = defaultdict(int)
    users = defaultdict(set)
    accepted_ips = set()
    for line in lines:
        event = parse_line(line)
        if not event:
            continue
        if event["event"] == "failed":
            failed[event["ip"]] += 1
            users[event["ip"]].add(event["user"])
        else:
            accepted_ips.add(event["ip"])
    findings = []
    for ip, count in failed.items():
        if count >= threshold:
            success = ip in accepted_ips
            findings.append({
                "ip": ip,
                "failed_attempts": count,
                "usernames_tried": sorted(users[ip]),
                "successful_login_seen": success,
                "severity": "critical" if success else "high",
                "mitre": "T1110 - Brute Force",
            })
    return sorted(findings, key=lambda f: f["failed_attempts"], reverse=True)

def main(path="sample_auth.log", threshold=5):
    with open(path) as f:
        print(json.dumps(analyze(f, threshold), indent=2))

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "sample_auth.log")