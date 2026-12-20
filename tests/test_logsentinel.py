from datetime import datetime
import pytest
from logsentinel.parser import parse_line
from logsentinel.features import build_windows, events_to_frame
from logsentinel.generate import generate
from logsentinel.model import AnomalyModel
from logsentinel.detector import detect
from logsentinel.parser import parse_line as pl


def windows(lines):
    return build_windows(events_to_frame([e for e in (pl(l) for l in lines) if e]))


@pytest.fixture(scope="module")
def trained():
    base, _ = generate(days=14, attacks=False, seed=1)
    return AnomalyModel().fit(windows(base))


def test_parse_failed_invalid_accepted():
    f = parse_line("Nov  3 02:11:09 web-01 sshd[1234]: Failed password for invalid user admin from 1.2.3.4 port 5 ssh2")
    assert (f.user, f.ip, f.outcome) == ("admin", "1.2.3.4", "failure")
    a = parse_line("Nov 13 09:00:00 web-01 sshd[1]: Accepted publickey for alice from 10.0.0.5 port 22 ssh2")
    assert a.outcome == "success" and a.timestamp == datetime(2026, 11, 13, 9, 0, 0)
    assert parse_line("Nov 13 09:00:00 web-01 CRON[1]: session opened") is None


def test_features_success_after_fail():
    lines = [f"Nov  3 02:00:{i:02d} h sshd[1]: Failed password for root from 9.9.9.9 port 1 ssh2" for i in range(5)]
    lines.append("Nov  3 02:00:30 h sshd[1]: Accepted password for root from 9.9.9.9 port 1 ssh2")
    w = windows(lines).iloc[0]
    assert w.failures == 5 and w.successes == 1 and w.success_after_fail == 1 and w.off_hours == 1


def test_detects_all_labelled_attacks(trained):
    lines, labels = generate(days=7, attacks=True, seed=99)
    alerts = detect(windows(lines), trained)
    flagged = {a.ip for a in alerts}
    for lab in labels:
        assert lab["ip"] in flagged, lab
    comp = [a for a in alerts if a.ip == "103.75.190.12"]
    assert comp and comp[0].severity == "CRITICAL" and any("T1078" in m for m in comp[0].mitre)


def test_low_false_positives_on_clean_logs(trained):
    lines, _ = generate(days=7, attacks=False, seed=123)
    w = windows(lines)
    alerts = detect(w, trained)
    assert len(alerts) / len(w) < 0.05  # under 5% of normal windows flagged


def test_model_roundtrip(trained, tmp_path):
    p = tmp_path / "m.joblib"
    trained.save(p)
    lines, _ = generate(days=2, attacks=True, seed=5)
    w = windows(lines)
    assert (AnomalyModel.load(p).score(w) == trained.score(w)).all()


def test_ml_catches_attack_rules_miss(trained):
    lines, _ = generate(days=7, attacks=True, seed=99)
    alerts = [a for a in detect(windows(lines), trained) if a.ip == "91.92.250.7"]
    assert alerts, "low-and-slow probe should be caught by the ML model"
    assert all(not a.mitre for a in alerts) and any("ML anomaly" in r for r in alerts[0].reasons)
