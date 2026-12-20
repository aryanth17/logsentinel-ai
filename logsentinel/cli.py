import argparse
import json
import sys
from .detector import detect
from .features import build_windows, events_to_frame
from .model import AnomalyModel
from .parser import parse_file

ICON = {"CRITICAL": "!!!", "HIGH": "!! ", "MEDIUM": "!  ", "LOW": ".  "}


def windows_from(path, year):
    return build_windows(events_to_frame(parse_file(path, year)))


def cmd_train(a):
    w = windows_from(a.baseline, a.year)
    AnomalyModel(contamination=a.contamination).fit(w).save(a.model)
    print(f"Trained on {len(w)} windows from {a.baseline}; model saved to {a.model}")


def cmd_detect(a):
    model = AnomalyModel.load(a.model)
    alerts = detect(windows_from(a.log, a.year), model, a.threshold)
    if a.json:
        print(json.dumps([x.to_dict() for x in alerts], indent=2, default=str))
    else:
        print(f"LogSentinel: {len(alerts)} alert(s) in {a.log}\n")
        for x in alerts:
            print(f"[{ICON[x.severity]}{x.severity:<8}] {x.ip:<16} {x.window}  score={x.anomaly_score:.2f}")
            print(f"     {'; '.join(x.reasons)}")
            if x.mitre:
                print(f"     MITRE ATT&CK: {', '.join(x.mitre)}")
            print(f"     {x.stats['attempts']} attempts, {x.stats['failures']} failures, "
                  f"{x.stats['successes']} successes, users: {', '.join(x.users[:5])}")
    return 1 if any(x.severity in ("HIGH", "CRITICAL") for x in alerts) and a.fail_on_high else 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="logsentinel", description="AI-assisted SSH log threat detection")
    p.add_argument("--year", type=int, default=2026, help="Year for syslog timestamps (they omit it)")
    sub = p.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("train", help="Train the anomaly model on baseline (normal) logs")
    t.add_argument("baseline"); t.add_argument("--model", default="model.joblib")
    t.add_argument("--contamination", type=float, default=0.02)
    d = sub.add_parser("detect", help="Detect threats in a log file")
    d.add_argument("log"); d.add_argument("--model", default="model.joblib")
    d.add_argument("--threshold", type=float, default=0.995)
    d.add_argument("--json", action="store_true")
    d.add_argument("--fail-on-high", action="store_true")
    a = p.parse_args(argv)
    return {"train": cmd_train, "detect": cmd_detect}[a.cmd](a) or 0


if __name__ == "__main__":
    sys.exit(main())
