"""Generate realistic synthetic sshd logs with labelled attacks, for training and demos."""
import argparse
import json
import random
from datetime import datetime, timedelta

USERS = ["alice", "bob", "carol", "dave", "erin", "frank", "deploy", "backup"]
SPRAY_USERS = ["admin", "root", "test", "oracle", "postgres", "ubuntu", "guest", "user", "ftp", "support"]


def _fmt(ts, msg, host="web-01"):
    return f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S} {host} sshd[{random.randint(1000, 9999)}]: {msg}"


def normal_day(start, rng):
    lines = []
    office_ips = [f"10.0.{rng.randint(0, 3)}.{rng.randint(2, 250)}" for _ in range(12)]
    for _ in range(rng.randint(120, 160)):
        ts = start + timedelta(hours=rng.gauss(13, 2.5), minutes=rng.randint(0, 59))
        user, ip = rng.choice(USERS), rng.choice(office_ips)
        if rng.random() < 0.1:  # occasional typo
            lines.append((ts, _fmt(ts, f"Failed password for {user} from {ip} port 22 ssh2")))
            ts += timedelta(seconds=rng.randint(5, 30))
        lines.append((ts, _fmt(ts, f"Accepted password for {user} from {ip} port 22 ssh2")))
    # nightly backup job (legitimate off-hours activity)
    ts = start + timedelta(hours=2, minutes=rng.randint(0, 15), seconds=rng.randint(0, 59))
    lines.append((ts, _fmt(ts, "Accepted publickey for backup from 10.0.5.10 port 22 ssh2")))
    # remote employees from home ISPs, sometimes late in the evening
    for ip in ("73.158.41.20", "98.207.12.144"):
        if rng.random() < 0.7:
            ts = start + timedelta(hours=rng.choice([8, 19, 21, 22, 23]), minutes=rng.randint(0, 59))
            for _ in range(rng.choice([0, 0, 1, 2])):
                lines.append((ts, _fmt(ts, f"Failed password for carol from {ip} port 22 ssh2")))
                ts += timedelta(seconds=rng.randint(4, 20))
            lines.append((ts, _fmt(ts, f"Accepted password for carol from {ip} port 22 ssh2")))
    return lines


def brute_force(ts, ip, user, n, rng, succeed=False):
    out = []
    for _ in range(n):
        ts += timedelta(seconds=rng.uniform(0.5, 3))
        out.append((ts, _fmt(ts, f"Failed password for {user} from {ip} port {rng.randint(30000, 60000)} ssh2")))
    if succeed:
        ts += timedelta(seconds=2)
        out.append((ts, _fmt(ts, f"Accepted password for {user} from {ip} port 22 ssh2")))
    return out


def spray(ts, ip, rng):
    out = []
    for u in SPRAY_USERS:
        ts += timedelta(seconds=rng.uniform(2, 8))
        out.append((ts, _fmt(ts, f"Invalid user {u} from {ip} port 4{rng.randint(1000, 9999)}")))
        out.append((ts, _fmt(ts, f"Failed password for invalid user {u} from {ip} port 4{rng.randint(1000, 9999)} ssh2")))
    return out


def low_and_slow(ts, ip, rng):
    """Quiet off-hours probing that stays under every rule threshold."""
    out = []
    for u in ["alice", "erin", "backup", "deploy"]:
        for _ in range(2):
            ts += timedelta(seconds=rng.uniform(20, 45))
            out.append((ts, _fmt(ts, f"Failed password for {u} from {ip} port {rng.randint(30000, 60000)} ssh2")))
    return out


def generate(days=7, attacks=True, seed=7):
    rng = random.Random(seed)
    random.seed(seed)
    base = datetime(2026, 11, 2)
    lines, labels = [], []
    for d in range(days):
        lines += normal_day(base + timedelta(days=d), rng)
    if attacks:
        scenarios = [
            ("brute_force", "185.220.101.34", lambda t: brute_force(t, "185.220.101.34", "root", 60, rng)),
            ("password_spray", "45.155.205.99", lambda t: spray(t, "45.155.205.99", rng)),
            ("compromise", "103.75.190.12", lambda t: brute_force(t, "103.75.190.12", "deploy", 25, rng, succeed=True)),
            ("low_and_slow", "91.92.250.7", lambda t: low_and_slow(t, "91.92.250.7", rng)),
        ]
        for i, (kind, ip, fn) in enumerate(scenarios):
            t = base + timedelta(days=days - 1 - i, hours=rng.choice([3, 4, 5]), minutes=rng.choice([1, 21, 41]))
            lines += fn(t)
            labels.append({"type": kind, "ip": ip})
    lines.sort(key=lambda x: x[0])
    return [l for _, l in lines], labels


def main():
    p = argparse.ArgumentParser(description="Generate synthetic sshd auth logs")
    p.add_argument("-o", "--output", default="data/auth.log")
    p.add_argument("--days", type=int, default=7)
    p.add_argument("--no-attacks", action="store_true")
    p.add_argument("--seed", type=int, default=7)
    a = p.parse_args()
    lines, labels = generate(a.days, not a.no_attacks, a.seed)
    with open(a.output, "w") as f:
        f.write("\n".join(lines) + "\n")
    with open(a.output + ".labels.json", "w") as f:
        json.dump(labels, f, indent=2)
    print(f"Wrote {len(lines)} lines and {len(labels)} labelled attacks to {a.output}")


if __name__ == "__main__":
    main()
