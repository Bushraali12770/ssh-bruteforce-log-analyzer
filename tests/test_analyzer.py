import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from analyzer import parse_line, analyze

LINE = "Dec 12 10:15:01 srv sshd[1]: Failed password for invalid user admin from 203.0.113.45 port 1 ssh2"

def test_parse_failed_line():
    e = parse_line(LINE)
    assert e["ip"] == "203.0.113.45" and e["user"] == "admin"

def test_ignores_noise():
    assert parse_line("not a log line") is None

def test_threshold_flags_ip():
    assert len(analyze([LINE] * 5, threshold=5)) == 1

def test_below_threshold_not_flagged():
    assert analyze([LINE] * 4, threshold=5) == []

def test_success_after_failures_is_critical():
    ok = "Dec 12 10:16:00 srv sshd[2]: Accepted password for root from 203.0.113.45 port 2 ssh2"
    assert analyze([LINE] * 5 + [ok])[0]["severity"] == "critical"