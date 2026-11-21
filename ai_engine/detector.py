"""AI Risk Engine daemon.

Tails the telemetry stream, maintains a per-user sliding window, computes the
hybrid anomaly score, smooths it with an EMA (alpha=0.35), attaches feature
attribution for every score above 0.30, and writes risk:{user_id} plus the
ai heartbeat to the state store. Model weights are frozen (loaded once).
If runtime_state/ai_pause.flag exists the engine simulates an AI outage:
the heartbeat reports ai_healthy=false.

Performance design (matters on slow CPUs): the heartbeat beats on its own
thread every 2s, independent of scoring speed, so a busy scoring loop can
never make a healthy engine look dead. Scoring is batched — each telemetry
batch updates the windows first (cheap), then every affected user is scored
in ONE vectorised model call, instead of one call per request.
Run: python -m ai_engine.detector
"""
import json
import sys
import threading
import time
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import joblib
import numpy as np

from ai_engine.features import FEATURE_NAMES, WindowExtractor
from ai_engine.train import hybrid_scores
from common import state_store

ROOT = Path(__file__).resolve().parent.parent
TELEMETRY = ROOT / "runtime_state" / "telemetry.jsonl"
PAUSE_FLAG = ROOT / "runtime_state" / "ai_pause.flag"
ALPHA = 0.35


def _heartbeat_loop() -> None:
    while True:
        try:
            state_store.set_heartbeat(not PAUSE_FLAG.exists())
        except Exception:
            traceback.print_exc()
        time.sleep(2.0)


def attribution(bundle, x: np.ndarray, use_shap: bool = False) -> list:
    """Top contributing features. Tries SHAP on the Isolation Forest when the
    shap package is importable; the deterministic fallback (and the auditable
    default for the autoencoder half) is the per-feature z-score against the
    frozen baseline."""
    if use_shap:
        try:
            import shap
            Xs = bundle["scaler"].transform([x])
            explainer = shap.TreeExplainer(bundle["iso"])
            vals = explainer.shap_values(Xs)[0]
            order = np.argsort(-np.abs(vals))[:3]
            return [{"feature": FEATURE_NAMES[i], "shap": round(float(vals[i]), 4),
                     "value": round(float(x[i]), 4)} for i in order]
        except Exception:
            pass
    z = (x - bundle["baseline_mean"]) / bundle["baseline_std"]
    order = np.argsort(-np.abs(z))[:3]
    return [{"feature": FEATURE_NAMES[i], "z_score": round(float(z[i]), 3),
             "value": round(float(x[i]), 4)} for i in order]


def main() -> None:
    bundle = joblib.load(Path(__file__).resolve().parent / "artifacts" / "risk_models.joblib")
    threading.Thread(target=_heartbeat_loop, daemon=True).start()
    print(f"detector up | state backend={state_store.BACKEND} | models frozen", flush=True)
    windows: dict = {}
    emas: dict = {}
    TELEMETRY.parent.mkdir(parents=True, exist_ok=True)
    TELEMETRY.touch(exist_ok=True)
    offset = TELEMETRY.stat().st_size
    if offset < 100_000:
        offset = 0
    while True:
        try:
            if PAUSE_FLAG.exists():
                time.sleep(0.5)
                continue
            size = TELEMETRY.stat().st_size if TELEMETRY.exists() else 0
            if size < offset:  # file was reset
                offset = 0
            lines = []
            if size > offset:
                with TELEMETRY.open() as f:
                    f.seek(offset)
                    lines = f.readlines()
                    offset = f.tell()
            dirty: list = []
            for line in lines:
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                user = event.get("user_id", "anonymous")
                if user == "anonymous":
                    continue
                win = windows.setdefault(user, WindowExtractor())
                win.add(event)
                if user not in dirty:
                    dirty.append(user)
            ready = [u for u in dirty if len(windows[u].events) >= 3]
            if ready:
                X = np.array([windows[u].features() for u in ready], dtype=float)
                scores, _, _ = hybrid_scores(bundle, X)
                for i, user in enumerate(ready):
                    s_t = float(scores[i])
                    prev = emas.get(user, 0.05)
                    ema = ALPHA * s_t + (1 - ALPHA) * prev
                    emas[user] = ema
                    top = attribution(bundle, X[i]) if ema > 0.30 else []
                    state_store.set_risk(user, ema, top, s_t)
        except Exception:
            # A transient error (locked file, torn read, one bad event) is
            # logged and the daemon keeps running — it must never exit.
            traceback.print_exc()
            time.sleep(0.25)
        time.sleep(0.05)


if __name__ == "__main__":
    main()
