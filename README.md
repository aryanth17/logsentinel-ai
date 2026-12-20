# LogSentinel AI – ML-Powered SSH Threat Detection

![CI](https://github.com/aryanth17/logsentinel-ai/actions/workflows/ci.yml/badge.svg)

LogSentinel is a hybrid threat-detection engine for Linux SSH authentication logs. It pairs **signature rules mapped to MITRE ATT&CK** with an **unsupervised Isolation Forest model** that learns what normal login behavior looks like. The rules catch known attack patterns with clear explanations; the model catches quiet, unusual activity that stays under every rule threshold.

## Why hybrid?

| Approach | Good at | Blind spot |
|----------|---------|-----------|
| Rules | Known attacks (brute force, spraying), clear reasoning, MITRE mapping | Attacks tuned to stay below thresholds |
| ML (Isolation Forest) | "Never seen this before" behavior with no labels needed | Harder to explain on its own |
| **LogSentinel** | Both. Every alert lists which rules fired and how unusual the activity is (0–1 score) | |

## Results on the included sample data

Trained on 14 days of normal activity (1,773 behavior windows) and tested on a week with four injected attacks:

| Attack | Caught by | Severity | MITRE ATT&CK |
|--------|-----------|----------|--------------|
| Brute force then successful login (compromise) | Rules + ML | Critical | T1110.001, T1078 |
| 60-attempt root brute force | Rules + ML | High | T1110.001 |
| Password spraying across 10 usernames | Rules + ML | High | T1110.003, T1087 |
| Low-and-slow probing (8 attempts, 4 users) | **ML only** | Medium | – |

**4/4 attacks detected, 0 false positives.** On a separate clean week, under 5% of windows trigger alerts (checked in the test suite).

## How it works

```
auth.log ──► parser ──► 10-minute windows per source IP ──► features ──┬─► rules (MITRE ATT&CK) ──┐
                                                                         └─► Isolation Forest ──────┴─► prioritized alerts
```

**Features per IP per 10-minute window:** attempt and failure counts (log-scaled), successes, invalid usernames, unique usernames targeted, failure ratio, success-after-failures flag, off-hours flag, event rate, and whether the source IP is external.

**Anomaly score:** the share of baseline windows that look more normal than this one, so 0.995 means "more unusual than 99.5% of normal traffic." This is easier to explain to an analyst than a raw model output.

## Quick start

```bash
git clone https://github.com/aryanth17/logsentinel-ai.git
cd logsentinel-ai
pip install -r requirements-dev.txt

# 1. Train on normal activity
python -m logsentinel.cli train data/baseline.log --model model.joblib

# 2. Hunt for threats
python -m logsentinel.cli detect data/auth.log --model model.joblib
python -m logsentinel.cli detect data/auth.log --model model.joblib --json > alerts.json

# Works on real logs too (e.g. /var/log/auth.log); --year sets the year since syslog omits it
python -m logsentinel.cli --year 2026 detect /var/log/auth.log --model model.joblib
```

### Sample output

```
[!!!CRITICAL] 103.75.190.12    2026-11-06 03:20:00  score=1.00
     SSH brute force; Successful login after repeated failures; ML anomaly (score 1.00)
     MITRE ATT&CK: T1110.001 Password Guessing, T1078 Valid Accounts
     26 attempts, 25 failures, 1 successes, users: deploy
[!  MEDIUM  ] 91.92.250.7      2026-11-05 04:20:00  score=1.00
     ML anomaly (score 1.00)
     8 attempts, 8 failures, 0 successes, users: alice, backup, deploy, erin
```

## Generating your own test data

```bash
python -m logsentinel.generate -o data/baseline.log --no-attacks --days 14 --seed 1
python -m logsentinel.generate -o data/auth.log          # writes auth.log.labels.json with ground truth
```

The generator simulates office-hours logins, typos, a nightly backup job, and remote employees, then injects brute force, password spraying, a successful compromise, and low-and-slow probing.

## Project layout

```
logsentinel/
├── parser.py     # regex parser for sshd syslog lines
├── features.py   # per-IP, per-window feature engineering (pandas)
├── rules.py      # detection rules mapped to MITRE ATT&CK
├── model.py      # Isolation Forest pipeline + percentile scoring, save/load
├── detector.py   # merges rule hits and ML scores into ranked alerts
├── generate.py   # synthetic log generator with labelled attacks
└── cli.py        # train / detect commands
```

## Tests

```bash
pytest -q
```

Covers parsing, feature logic, detection of every labelled attack, the ML-only detection, the false-positive rate on clean data, and model save/load.

## Roadmap

- Geo-IP and "impossible travel" features
- Splunk / Elastic output (HEC and ECS JSON)
- Web server (nginx) log support

## License

MIT
