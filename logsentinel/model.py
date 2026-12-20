"""Unsupervised anomaly detection with Isolation Forest."""
import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from .features import FEATURES


class AnomalyModel:
    def __init__(self, contamination=0.02, random_state=42):
        self.pipe = Pipeline([
            ("scale", StandardScaler()),
            ("iforest", IsolationForest(n_estimators=200, contamination=contamination,
                                        random_state=random_state)),
        ])

    def _raw(self, windows):
        return -self.pipe.decision_function(windows[FEATURES].astype(float))

    def fit(self, windows):
        """Train on a baseline of (mostly) normal activity."""
        self.pipe.fit(windows[FEATURES].astype(float))
        self.baseline_ = np.sort(self._raw(windows))
        return self

    def score(self, windows) -> np.ndarray:
        """Anomaly score in [0, 1]: the share of baseline windows that look more normal.

        0.99 means this window is more unusual than 99% of the training baseline.
        Values beyond the baseline maximum are stretched toward 1.0.
        """
        raw = self._raw(windows)
        pct = np.searchsorted(self.baseline_, raw, side="right") / len(self.baseline_)
        spread = self.baseline_[-1] - self.baseline_[0] or 1.0
        beyond = np.clip((raw - self.baseline_[-1]) / spread, 0, None)
        return np.minimum(1.0, pct * 0.98 + 0.02 * (1 - np.exp(-5 * beyond)) + 0.02 * (pct >= 1))

    def predict(self, windows) -> np.ndarray:
        return self.pipe.predict(windows[FEATURES].astype(float)) == -1

    def save(self, path):
        joblib.dump({"pipe": self.pipe, "baseline": self.baseline_}, path)

    @classmethod
    def load(cls, path):
        m = cls()
        obj = joblib.load(path)
        m.pipe, m.baseline_ = obj["pipe"], obj["baseline"]
        return m
