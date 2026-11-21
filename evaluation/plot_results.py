"""Generate the three paper figures at 300 DPI from benchmark raw series."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parent.parent
EVAL = ROOT / "evaluation"
FIG = ROOT / "paper" / "figures"


def main() -> None:
    FIG.mkdir(parents=True, exist_ok=True)
    roc = json.loads((EVAL / "roc.json").read_text())
    plt.figure(figsize=(5, 4))
    for name, label in [("hybrid", "Hybrid (IF + AE)"), ("isolation_forest", "Isolation Forest"),
                        ("autoencoder", "MLP Autoencoder")]:
        d = roc[name]
        plt.plot(d["fpr"], d["tpr"], label=f"{label} (AUC={d['auc']:.3f})")
    plt.plot([0, 1], [0, 1], "--", color="grey", linewidth=0.8)
    plt.xlabel("False Positive Rate")
    plt.ylabel("True Positive Rate")
    plt.title("ROC Comparison — Offline Evaluation")
    plt.legend(fontsize=8)
    plt.tight_layout()
    plt.savefig(FIG / "roc_comparison.png", dpi=300)
    plt.close()

    lat = json.loads((EVAL / "latency_samples.json").read_text())
    totals = np.sort(lat["total_ms"])
    cdf = np.arange(1, len(totals) + 1) / len(totals)
    plt.figure(figsize=(5, 4))
    plt.plot(totals, cdf)
    plt.axvline(float(np.percentile(totals, 95)), color="red", linestyle="--",
                label=f"p95 = {np.percentile(totals, 95):.1f} ms")
    plt.xlabel("End-to-end PEP latency (ms)")
    plt.ylabel("CDF")
    plt.title("Latency CDF — 200 Authenticated Requests via PEP")
    plt.legend(fontsize=8)
    plt.tight_layout()
    plt.savefig(FIG / "latency_cdf.png", dpi=300)
    plt.close()

    traj = json.loads((EVAL / "trajectories.json").read_text())
    plt.figure(figsize=(6, 4))
    labels = {"enumeration": "API Enumeration", "privilege_escalation": "Privilege Escalation",
              "slow_drip_scraping": "Slow-Drip Scraping"}
    for name, points in traj.items():
        if points:
            xs = [p[0] for p in points]
            ys = [p[1] for p in points]
            plt.plot(xs, ys, label=labels.get(name, name))
    plt.axhline(0.30, color="orange", linestyle="--", linewidth=0.9, label="Step-up (0.30)")
    plt.axhline(0.60, color="red", linestyle="--", linewidth=0.9, label="Deny write/admin (0.60)")
    plt.axhline(0.80, color="darkred", linestyle=":", linewidth=0.9, label="Deny all (0.80)")
    plt.xlabel("Seconds since attack start")
    plt.ylabel("EMA risk score")
    plt.title("Risk Trajectories — Three Attack Scenarios")
    plt.legend(fontsize=7)
    plt.tight_layout()
    plt.savefig(FIG / "risk_trajectory_attacks.png", dpi=300)
    plt.close()
    print(f"figures -> {FIG}")


if __name__ == "__main__":
    main()
