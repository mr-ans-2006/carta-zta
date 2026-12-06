"""Train the frozen baseline models: Isolation Forest + MLP autoencoder.

Trains ONLY on the clean baseline (baseline_dataset). Live traffic is never
used for training, which removes the slow-drip baseline-poisoning channel.
Run: python -m ai_engine.train
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler

from ai_engine.features import FEATURE_NAMES, baseline_dataset

ART = Path(__file__).resolve().parent / "artifacts"


def hybrid_scores(bundle, X):
    Xs = bundle["scaler"].transform(X)
    iso_raw = -bundle["iso"].decision_function(Xs)  # higher = more anomalous
    iso = 1.0 / (1.0 + np.exp(-(iso_raw - bundle["iso_center"]) / bundle["iso_scale"]))
    recon = np.mean((Xs - bundle["ae"].predict(Xs)) ** 2, axis=1)
    ae = 1.0 / (1.0 + np.exp(-(recon - bundle["ae_center"]) / bundle["ae_scale"]))
    return 1.0 - (1.0 - iso) * (1.0 - ae), iso, ae


def main() -> None:
    ART.mkdir(parents=True, exist_ok=True)
    X = baseline_dataset()
    scaler = StandardScaler().fit(X)
    Xs = scaler.transform(X)

    iso = IsolationForest(n_estimators=200, contamination=0.02, random_state=42)
    iso.fit(Xs)
    iso_raw = -iso.decision_function(Xs)

    ae = MLPRegressor(hidden_layer_sizes=(32, 16, 32), activation="relu",
                      max_iter=400, early_stopping=True, random_state=42)
    ae.fit(Xs, Xs)
    recon = np.mean((Xs - ae.predict(Xs)) ** 2, axis=1)

    bundle = {
        "iso": iso, "ae": ae, "scaler": scaler,
        "feature_names": FEATURE_NAMES,
        "baseline_mean": X.mean(axis=0), "baseline_std": X.std(axis=0) + 1e-9,
        "iso_center": float(np.percentile(iso_raw, 99) + 0.5 * max(np.std(iso_raw), 1e-6)),
        "iso_scale": float(max(np.std(iso_raw), 1e-6)),
        "ae_center": float(np.percentile(recon, 99) + 0.5 * max(np.std(recon), 1e-6)),
        "ae_scale": float(max(np.std(recon), 1e-6)),
    }
    joblib.dump(bundle, ART / "risk_models.joblib")
    base_scores, _, _ = hybrid_scores(bundle, X)
    print(f"trained on {len(X)} clean baseline rows")
    print(f"baseline hybrid score mean={base_scores.mean():.4f} "
          f"p95={np.percentile(base_scores, 95):.4f} max={base_scores.max():.4f}")
    print(f"artifacts -> {ART / 'risk_models.joblib'}")


if __name__ == "__main__":
    main()
