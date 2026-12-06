"""Sliding-window (N=15) behavioural feature extractor."""
import math
from collections import deque

FEATURE_NAMES = ["req_rate", "endpoint_entropy", "payload_bytes_norm",
                 "error_ratio", "write_ratio"]
WINDOW = 15


class WindowExtractor:
    def __init__(self, window: int = WINDOW):
        self.events: deque = deque(maxlen=window)

    def add(self, event: dict) -> None:
        self.events.append(event)

    def features(self) -> list:
        ev = list(self.events)
        if not ev:
            return [0.0] * 5
        duration = max(ev[-1]["ts"] - ev[0]["ts"], 0.1) if len(ev) > 1 else 1.0
        req_rate = len(ev) / duration
        counts: dict = {}
        for e in ev:
            counts[e["endpoint"]] = counts.get(e["endpoint"], 0) + 1
        n = len(ev)
        entropy = -sum((c / n) * math.log2(c / n) for c in counts.values())
        entropy_norm = entropy / math.log2(max(len(counts), 2)) if len(counts) > 1 else 0.0
        payload_norm = min(sum(e.get("payload_bytes", 0) for e in ev) / n / 5000.0, 1.5)
        error_ratio = sum(1 for e in ev if e.get("status", 200) >= 400) / n
        write_ratio = sum(1 for e in ev if e.get("method") in ("POST", "PUT", "PATCH", "DELETE")) / n
        return [float(req_rate), float(entropy_norm), float(payload_norm),
                float(error_ratio), float(write_ratio)]


def baseline_dataset(n: int = 2500, seed: int = 42):
    """Clean baseline feature vectors aligned with normal interactive API usage
    (including zero-byte GET profile reads and occasional small JSON writes).
    Live traffic never retrains the model."""
    import numpy as np
    rng = np.random.default_rng(seed)
    req_rate = np.clip(rng.normal(0.95, 0.45, n), 0.10, 2.8)
    # Mix single-endpoint browsing (entropy=0) and multi-endpoint sessions (0.3-0.85).
    entropy = np.where(rng.random(n) < 0.25, 0.0, np.clip(rng.normal(0.55, 0.20, n), 0.0, 0.88))
    payload = np.clip(rng.normal(0.02, 0.025, n), 0.0, 0.15)
    error = np.where(rng.random(n) < 0.75, 0.0, np.clip(rng.normal(0.04, 0.03, n), 0.0, 0.15))
    write = np.clip(rng.normal(0.14, 0.10, n), 0.0, 0.42)
    return np.column_stack([req_rate, entropy, payload, error, write])


def attack_dataset(n_per_type: int = 400, seed: int = 7):
    """Synthetic labelled attack vectors mirroring the 3 live scenarios."""
    import numpy as np
    rng = np.random.default_rng(seed)
    enum = np.column_stack([
        np.clip(rng.normal(12.0, 4.5, n_per_type), 3.0, 40.0),
        np.clip(rng.normal(0.86, 0.09, n_per_type), 0.50, 1.0),
        np.clip(rng.normal(0.03, 0.02, n_per_type), 0.0, 0.20),
        np.clip(rng.normal(0.45, 0.18, n_per_type), 0.10, 1.0),
        np.clip(rng.normal(0.10, 0.07, n_per_type), 0.0, 0.35)])
    privesc = np.column_stack([
        np.clip(rng.normal(6.0, 2.5, n_per_type), 1.5, 25.0),
        np.clip(rng.normal(0.82, 0.14, n_per_type), 0.35, 1.0),
        np.clip(rng.normal(0.06, 0.03, n_per_type), 0.0, 0.25),
        np.clip(rng.normal(0.60, 0.18, n_per_type), 0.25, 1.0),
        np.clip(rng.normal(0.50, 0.12, n_per_type), 0.20, 0.80)])
    scrape = np.column_stack([
        np.clip(rng.normal(1.2, 0.45, n_per_type), 0.30, 3.0),
        np.clip(rng.normal(0.70, 0.18, n_per_type), 0.25, 1.0),
        np.clip(rng.normal(0.75, 0.20, n_per_type), 0.30, 1.5),
        np.clip(rng.normal(0.02, 0.03, n_per_type), 0.0, 0.20),
        np.clip(rng.normal(0.02, 0.03, n_per_type), 0.0, 0.20)])
    X = np.vstack([enum, privesc, scrape])
    labels = (["enumeration"] * n_per_type + ["privilege_escalation"] * n_per_type
              + ["slow_drip_scraping"] * n_per_type)
    return X, labels
