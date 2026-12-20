"""Parse OpenSSH (sshd) syslog lines into structured events."""
import re
from dataclasses import dataclass
from datetime import datetime

LINE = re.compile(r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8})\s(?P<host>\S+)\ssshd\[\d+\]:\s(?P<msg>.*)$")
FAILED = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)")
INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\d.]+)")
ACCEPTED = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.]+)")


@dataclass
class AuthEvent:
    timestamp: datetime
    host: str
    user: str
    ip: str
    outcome: str  # "failure" | "success" | "invalid_user"


def parse_line(line: str, year: int = 2026):
    m = LINE.match(line.strip())
    if not m:
        return None
    ts = datetime.strptime(f"{year} {m['ts']}", "%Y %b %d %H:%M:%S")
    msg = m["msg"]
    for rx, outcome in ((ACCEPTED, "success"), (INVALID, "invalid_user"), (FAILED, "failure")):
        hit = rx.search(msg)
        if hit:
            return AuthEvent(ts, m["host"], hit["user"], hit["ip"], outcome)
    return None


def parse_file(path, year: int = 2026):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return [e for e in (parse_line(l, year) for l in fh) if e]
