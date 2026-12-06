"""AI Risk Engine daemon.

Tails the telemetry stream, maintains per-user sliding windows, computes the
hybrid anomaly score, smooths it with an EMA (alpha=0.35), attaches feature
attribution for every score above 0.30, and writes risk:{user_id} plus the
ai heartbeat to the state store. Model weights are frozen (loaded once).
If runtime_state/ai_pause.flag exists the engine simulates an AI outage:
the heartbeat reports ai_healthy=false.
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
from common.config import RISK_STEP_UP

ROOT = Path(__file__).resolve().parent.parent
TELEMETRY = ROOT / "runtime_state" / "telemetry.jsonl"
PAUSE_FLAG = ROOT / "runtime_state" / "ai_pause.flag"
ALPHA = 0.35
MIN_EVENTS = 5

_last_loop_ok = 0.0


def _build_explainer(bundle):
    try:
        import shap
        return shap.TreeExplainer(bundle["iso"])
    except Exception:
        return None


def _heartbeat_loop(attribution_method: str) -> None:
    while True:
        try:
            loop_alive = (time.time() - _last_loop_ok) < 8.0
            healthy = (not PAUSE_FLAG.exists()) and loop_alive
            state_store.set_heartbeat(healthy, attribution_method=attribution_method)
        except Exception:
            traceback.print_exc()
        time.sleep(2.0)


def attribution(bundle, x: np.ndarray, explainer=None) -> list:
    """Top contributing features using cached TreeExplainer SHAP values when
    available, paired with deterministic baseline z-scores."""
    z = (x - bundle["baseline_mean"]) / bundle["baseline_std"]
    if explainer is not None:
        try:
            Xs = bundle["scaler"].transform([x])
            vals = explainer.shap_values(Xs)[0]
            order = np.argsort(-np.abs(vals))[:3]
            return [{"feature": FEATURE_NAMES[i], "shap": round(float(vals[i]), 4),
                     "z_score": round(float(z[i]), 3),
                     "value": round(float(x[i]), 4)} for i in order]
        except Exception:
            pass
    order = np.argsort(-np.abs(z))[:3]
    return [{"feature": FEATURE_NAMES[i], "z_score": round(float(z[i]), 3),
             "value": round(float(x[i]), 4)} for i in order]


def main() -> None:
    global _last_loop_ok
    bundle = joblib.load(Path(__file__).resolve().parent / "artifacts" / "risk_models.joblib")
    explainer = _build_explainer(bundle)
    attr_method = "shap+zscore" if explainer is not None else "zscore"
    _last_loop_ok = time.time()
    threading.Thread(target=_heartbeat_loop, args=(attr_method,), daemon=True).start()
    print(f"detector up | state backend={state_store.BACKEND} | attr={attr_method} | models frozen", flush=True)

    windows: dict = {}
    emas: dict = {}
    TELEMETRY.parent.mkdir(parents=True, exist_ok=True)
    TELEMETRY.touch(exist_ok=True)
    offset = TELEMETRY.stat().st_size
    if offset < 100_000:
        offset = 0

    while True:
        try:
            _last_loop_ok = time.time()
            if PAUSE_FLAG.exists():
                time.sleep(0.5)
                continue
            size = TELEMETRY.stat().st_size if TELEMETRY.exists() else 0
            if size < offset:  # telemetry truncated/reset: clear per-user state too
                offset = 0
                windows.clear()
                emas.clear()

            lines = []
            if size > offset:
                with TELEMETRY.open("rb") as f:
                    f.seek(offset)
                    chunk = f.read()
                last_nl = chunk.rfind(b"\n")
                if last_nl != -1:
                    offset += last_nl + 1
                    lines = chunk[:last_nl + 1].decode("utf-8", "replace").splitlines()

            pending = []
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
                if len(win.events) >= MIN_EVENTS:
                    pending.append((user, win.features()))

            if pending:
                X = np.array([row[1] for row in pending], dtype=float)
                scores, _, _ = hybrid_scores(bundle, X)
                latest: dict = {}
                for i, (user, x_vec) in enumerate(pending):
                    s_t = float(scores[i])
                    prev = emas.get(user, 0.05)
                    ema = ALPHA * s_t + (1 - ALPHA) * prev
                    emas[user] = ema
                    latest[user] = (ema, s_t, x_vec)
                for user, (ema, s_t, x_vec) in latest.items():
                    top = attribution(bundle, np.asarray(x_vec, dtype=float), explainer=explainer) if ema > RISK_STEP_UP else []
                    state_store.set_risk(user, ema, top, s_t)
        except Exception:
            traceback.print_exc()
            time.sleep(0.25)
        time.sleep(0.05)


if __name__ == "__main__":
    main()
