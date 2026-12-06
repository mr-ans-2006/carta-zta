"""Empirical benchmarks. Assumes PEP/PDP/target/detector are already running
(runner.py starts them). Writes evaluation/results.json plus the raw series
(trajectories, latency samples, ROC points) consumed by plot_results.py.
Run: python -m evaluation.run_benchmarks
"""
import json
import platform
import shutil
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import httpx
import joblib
import numpy as np
from sklearn.metrics import (average_precision_score, confusion_matrix,
                             roc_auc_score, roc_curve)

from ai_engine.features import attack_dataset, baseline_dataset
from ai_engine.train import hybrid_scores
from common import state_store
from simulator import attack_scenarios, normal_traffic
from simulator.generate_jwt import make_token

ROOT = Path(__file__).resolve().parent.parent
EVAL = ROOT / "evaluation"
BASE = "http://127.0.0.1:8000"
ATTACK_USER = {"enumeration": "attacker", "privilege_escalation": "mallory",
               "slow_drip_scraping": "scraper"}


def pct(values, q):
    return round(float(np.percentile(values, q)), 3)


def offline_eval(bundle) -> dict:
    Xn = baseline_dataset(n=800, seed=123)
    Xa, _ = attack_dataset(n_per_type=400, seed=99)
    sn, iso_n, ae_n = hybrid_scores(bundle, Xn)
    sa, iso_a, ae_a = hybrid_scores(bundle, Xa)
    scores = np.concatenate([sn, sa])
    y = np.array([0] * len(sn) + [1] * len(sa))
    thr = 0.50
    pred = (scores >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred).ravel()
    precision = tp / max(tp + fp, 1)
    recall = tp / max(tp + fn, 1)
    f1 = 2 * precision * recall / max(precision + recall, 1e-9)
    fpr = fp / max(fp + tn, 1)

    tiers = {}
    for t in (0.30, 0.60, 0.80):
        tiers[f"{t:.2f}"] = {
            "fpr": round(float((sn >= t).mean()), 4),
            "tpr": round(float((sa >= t).mean()), 4),
        }

    iso_all = np.concatenate([iso_n, iso_a])
    ae_all = np.concatenate([ae_n, ae_a])
    roc = {}
    for name, s in [("hybrid", scores), ("isolation_forest", iso_all),
                    ("autoencoder", ae_all)]:
        f, t, _ = roc_curve(y, s)
        roc[name] = {"fpr": [round(float(v), 4) for v in f[:: max(len(f) // 60, 1)]],
                     "tpr": [round(float(v), 4) for v in t[:: max(len(t) // 60, 1)]],
                     "auc": round(float(roc_auc_score(y, s)), 4)}
    (EVAL / "roc.json").write_text(json.dumps(roc))
    return {"threshold": thr, "n_normal": int(len(sn)), "n_attack": int(len(sa)),
            "precision": round(float(precision), 4), "recall": round(float(recall), 4),
            "f1": round(float(f1), 4), "roc_auc": round(float(roc_auc_score(y, scores)), 4),
            "average_precision": round(float(average_precision_score(y, scores)), 4),
            "fpr": round(float(fpr), 4), "tp": int(tp), "fp": int(fp),
            "tn": int(tn), "fn": int(fn),
            "roc_auc_isolation_forest": roc["isolation_forest"]["auc"],
            "roc_auc_autoencoder": roc["autoencoder"]["auc"],
            "tiers": tiers}


def normal_traffic_eval() -> dict:
    codes = normal_traffic.run(rounds=8, delay=0.30)
    time.sleep(0.3)  # let detector process tail of normal stream
    ok = sum(1 for s in codes if s == 200)
    blocked = len(codes) - ok
    max_risk = max((float(state_store.get_risk(u).get("risk_score", 0.0))
                    for u in ("alice", "bob", "carol")), default=0.0)
    return {"requests": len(codes), "allowed_200": ok, "blocked": blocked,
            "live_fpr": round(blocked / max(len(codes), 1), 4),
            "max_normal_risk": round(max_risk, 4)}


def latency_eval(n: int = 200) -> dict:
    # Rotate across 50 normal tokens (4 reqs each) so latency measures
    # proxied 200 OKs rather than rate-burst 403 rejections.
    headers = [{"Authorization": f"Bearer {make_token(f'lat_{i}')}"} for i in range(50)]
    totals, policy, statuses = [], [], []
    with httpx.Client(timeout=10, trust_env=False) as c:
        for i in range(20):
            c.get(f"{BASE}/api/user/profile", headers=headers[i % 50])
        for i in range(n):
            t0 = time.perf_counter()
            r = c.get(f"{BASE}/api/user/profile", headers=headers[i % 50])
            totals.append((time.perf_counter() - t0) * 1000.0)
            policy.append(float(r.headers.get("X-Policy-Latency-Ms", "0")))
            statuses.append(r.status_code)
    ok_count = sum(1 for s in statuses if s == 200)
    if ok_count != n:
        raise RuntimeError(f"latency_eval expected {n} HTTP 200 responses, got {ok_count}")
    (EVAL / "latency_samples.json").write_text(json.dumps(
        {"total_ms": totals, "policy_ms": policy}))
    return {"n": n, "status_200_count": ok_count,
            "total_p50_ms": pct(totals, 50), "total_p95_ms": pct(totals, 95),
            "total_p99_ms": pct(totals, 99), "policy_p50_ms": pct(policy, 50),
            "policy_p95_ms": pct(policy, 95), "policy_p99_ms": pct(policy, 99)}


def attack_eval(name: str) -> tuple:
    user = ATTACK_USER[name]
    holder = {}

    def _run():
        with httpx.Client(timeout=10, trust_env=False) as c:
            holder["trace"] = attack_scenarios.RUNNERS[name](c, return_trace=True)

    thread = threading.Thread(target=_run, daemon=True)
    start = time.time()
    thread.start()
    trajectory = []
    detected = None
    while thread.is_alive() or detected is None:
        risk = float(state_store.get_risk(user).get("risk_score", 0.0))
        elapsed = time.time() - start
        trajectory.append([round(elapsed, 3), round(risk, 4)])
        if detected is None and risk >= 0.60:
            detected = elapsed
        if not thread.is_alive():
            break
        if time.time() - start > 120:
            break
        time.sleep(0.05)
    thread.join(timeout=5)
    # One final risk check after thread completion in case detector wrote on the last batch.
    time.sleep(0.15)
    final_risk = float(state_store.get_risk(user).get("risk_score", 0.0))
    if detected is None and final_risk >= 0.60:
        detected = time.time() - start
        trajectory.append([round(detected, 3), round(final_risk, 4)])

    trace = holder.get("trace", [])
    codes = [s for _, s, _ in trace]
    blocked = sum(1 for s in codes if s in (403, 428))
    # Containment: first actual attack request blocked/challenged while risk >= 0.60.
    contained = next((t for t, s, r in trace if r >= 0.60 and s in (403, 428)), None)
    if contained is not None and detected is not None:
        contained = max(contained, detected)
    result = {"user": user, "requests": len(codes), "blocked_or_challenged": blocked,
              "mttd_seconds": round(detected, 3) if detected is not None else None,
              "mttc_seconds": round(contained, 3) if contained is not None else None,
              "final_risk": final_risk,
              "top_features": state_store.get_risk(user).get("top_features", [])}
    return result, trajectory


def failsafe_eval() -> dict:
    flag = ROOT / "runtime_state" / "ai_pause.flag"
    flag.write_text("pause")
    time.sleep(3.5)  # heartbeat thread (2s cadence) marks ai_healthy=false
    try:
        with httpx.Client(timeout=10, trust_env=False) as c:
            hu = {"Authorization": f"Bearer {make_token('alice')}"}
            ha = {"Authorization": f"Bearer {make_token('admin1', 'admin')}"}
            get_user = c.get(f"{BASE}/api/user/profile", headers=hu).status_code
            post_user = c.post(f"{BASE}/api/user/transfer", headers=hu,
                               json={"to": "bob", "amount": 10}).status_code
            get_admin = c.get(f"{BASE}/api/admin/secrets", headers=ha).status_code
            get_admin_as_user = c.get(f"{BASE}/api/admin/secrets", headers=hu).status_code
    finally:
        flag.unlink(missing_ok=True)
    for _ in range(30):  # wait for the engine to report healthy again
        if state_store.get_heartbeat().get("ai_healthy"):
            break
        time.sleep(0.5)
    passed = (get_user == 200 and post_user == 403 and get_admin == 403
              and get_admin_as_user == 403)
    return {"get_user_profile_status": get_user, "post_transfer_status": post_user,
            "get_admin_secrets_as_admin_status": get_admin,
            "get_admin_secrets_as_user_status": get_admin_as_user,
            "passed": bool(passed)}


def main() -> None:
    bundle = joblib.load(ROOT / "ai_engine" / "artifacts" / "risk_models.joblib")
    hb = state_store.get_heartbeat()
    results = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "env": {
            "os": f"{platform.system()} {platform.release()}",
            "python_version": platform.python_version(),
            "pdp_engine": "opa" if shutil.which("opa") else "python-pdp-fallback",
            "attribution_method": hb.get("attribution_method", "zscore"),
        },
        "state_backend": state_store.BACKEND,
        "offline_ml": offline_eval(bundle),
        "live_normal": normal_traffic_eval(),
        "latency": latency_eval(),
    }
    trajectories = {}
    results["attacks"] = {}
    for name in ["enumeration", "privilege_escalation", "slow_drip_scraping"]:
        res, traj = attack_eval(name)
        results["attacks"][name] = res
        trajectories[name] = traj
        print(f"attack {name}: MTTD={res['mttd_seconds']}s MTTC={res['mttc_seconds']}s "
              f"final_risk={res['final_risk']:.3f} blocked={res['blocked_or_challenged']}")
    (EVAL / "trajectories.json").write_text(json.dumps(trajectories))
    results["failsafe"] = failsafe_eval()
    (EVAL / "results.json").write_text(json.dumps(results, indent=2))
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
