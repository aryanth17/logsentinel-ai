"""Combine rule hits and ML anomaly scores into prioritized alerts."""
from dataclasses import dataclass, field, asdict
from .rules import apply_rules

SEV_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


@dataclass
class Alert:
    ip: str
    window: str
    severity: str
    anomaly_score: float
    reasons: list = field(default_factory=list)
    mitre: list = field(default_factory=list)
    users: list = field(default_factory=list)
    stats: dict = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)


def detect(windows, model, ml_threshold=0.995):
    if windows.empty:
        return []
    scores = model.score(windows)
    is_anom = model.predict(windows)
    alerts = []
    for (_, w), score, anom in zip(windows.iterrows(), scores, is_anom):
        hits = apply_rules(w)
        ml_flag = bool(anom) and score >= ml_threshold
        if not hits and not ml_flag:
            continue
        sev = max((h.severity for h in hits), key=SEV_RANK.get, default="MEDIUM")
        reasons = [h.name for h in hits]
        if ml_flag:
            reasons.append(f"ML anomaly (score {score:.2f})")
            if not hits:
                sev = "MEDIUM"
        alerts.append(Alert(
            ip=w.ip, window=str(w.window), severity=sev, anomaly_score=round(float(score), 3),
            reasons=reasons, mitre=[h.mitre for h in hits], users=list(w.users),
            stats={k: (float(w[k]) if k in ("fail_ratio", "events_per_min") else int(w[k]))
                   for k in ("attempts", "failures", "successes", "unique_users", "fail_ratio", "events_per_min")}))
    alerts.sort(key=lambda a: (SEV_RANK[a.severity], a.anomaly_score), reverse=True)
    return alerts
