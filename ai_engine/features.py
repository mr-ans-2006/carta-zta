"""Sliding-window (N=15) behavioural feature extractor."""
import math
import time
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
    """Clean baseline feature vectors (used for training AND frozen at
    enforcement time — live traffic never retrains the model)."""
    import numpy as np
    rng = np.random.default_rng(seed)
    req_rate = np.clip(rng.normal(0.9, 0.35, n), 0.05, 2.5)
    entropy = np.clip(rng.normal(0.35, 0.12, n), 0.0, 0.9)
    payload = np.clip(rng.normal(0.06, 0.03, n), 0.0, 0.3)
    error = np.clip(rng.normal(0.04, 0.04, n), 0.0, 0.35)
    write = np.clip(rng.normal(0.18, 0.10, n), 0.0, 0.6)
    return np.column_stack([req_rate, entropy, payload, error, write])


def attack_dataset(n_per_type: int = 400, seed: int = 7):
    """Synthetic labelled attack vectors mirroring the 3 live scenarios."""
    import numpy as np
    rng = np.random.default_rng(seed)
    enum = np.column_stack([
        np.clip(rng.normal(14.0, 3.0, n_per_type), 5, 30),
        np.clip(rng.normal(0.85, 0.08, n_per_type), 0.4, 1.0),
        np.clip(rng.normal(0.08, 0.03, n_per_type), 0, 0.3),
        np.clip(rng.normal(0.35, 0.12, n_per_type), 0, 0.9),
        np.clip(rng.normal(0.05, 0.04, n_per_type), 0, 0.4)])
    privesc = np.column_stack([
        np.clip(rng.normal(4.0, 1.2, n_per_type), 1, 10),
        np.clip(rng.normal(0.55, 0.12, n_per_type), 0.1, 1.0),
        np.clip(rng.normal(0.25, 0.08, n_per_type), 0, 0.6),
        np.clip(rng.normal(0.75, 0.12, n_per_type), 0.3, 1.0),
        np.clip(rng.normal(0.65, 0.15, n_per_type), 0.2, 1.0)])
    scrape = np.column_stack([
        np.clip(rng.normal(1.4, 0.4, n_per_type), 0.3, 3.5),
        np.clip(rng.normal(0.80, 0.10, n_per_type), 0.4, 1.0),
        np.clip(rng.normal(1.05, 0.20, n_per_type), 0.5, 1.5),
        np.clip(rng.normal(0.05, 0.04, n_per_type), 0, 0.35),
        np.clip(rng.normal(0.05, 0.04, n_per_type), 0, 0.4)])
    X = np.vstack([enum, privesc, scrape])
    labels = (["enumeration"] * n_per_type + ["privilege_escalation"] * n_per_type
              + ["slow_drip_scraping"] * n_per_type)
    return X, labels
