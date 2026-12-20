"""Turn raw events into per-IP, per-time-window feature vectors for the ML model."""
import ipaddress

import numpy as np
import pandas as pd

# Features the model sees. Counts are log-scaled so one huge burst doesn't dwarf everything else.
FEATURES = ["log_attempts", "log_failures", "successes", "log_invalid_users", "unique_users",
            "fail_ratio", "success_after_fail", "off_hours", "log_events_per_min", "external_ip"]


def events_to_frame(events) -> pd.DataFrame:
    return pd.DataFrame([e.__dict__ for e in events])


def build_windows(df: pd.DataFrame, window: str = "10min") -> pd.DataFrame:
    if df.empty:
        return pd.DataFrame(columns=["ip", "window"] + FEATURES)
    df = df.sort_values("timestamp").copy()
    df["window"] = df["timestamp"].dt.floor(window)
    rows = []
    for (ip, win), g in df.groupby(["ip", "window"]):
        fails = int((g.outcome != "success").sum())
        succ = int((g.outcome == "success").sum())
        first_success = g.loc[g.outcome == "success", "timestamp"].min()
        fail_before_success = (succ > 0 and
                               (g.loc[g.outcome != "success", "timestamp"] < first_success).sum() >= 3)
        span = max((g.timestamp.max() - g.timestamp.min()).total_seconds() / 60, 1.0)
        hour = win.hour
        rows.append({
            "ip": ip, "window": win,
            "attempts": len(g), "failures": fails, "successes": succ,
            "invalid_users": int((g.outcome == "invalid_user").sum()),
            "unique_users": g.user.nunique(),
            "fail_ratio": fails / len(g),
            "success_after_fail": int(fail_before_success),
            "off_hours": int(hour < 6 or hour >= 22),
            "events_per_min": len(g) / span,
            "external_ip": int(not ipaddress.ip_address(ip).is_private),
            "users": sorted(g.user.unique()),
        })
    out = pd.DataFrame(rows)
    for c in ("attempts", "failures", "invalid_users", "events_per_min"):
        out[f"log_{c}"] = np.log1p(out[c])
    return out
