"""Generate the paper architecture diagram and three empirical charts at 300 DPI."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch
import numpy as np

ROOT = Path(__file__).resolve().parent.parent
EVAL = ROOT / "evaluation"
FIG = ROOT / "paper" / "figures"


def _box(ax, x, y, w, h, title, body, fc, ec, title_color="#0f172a"):
    patch = FancyBboxPatch(
        (x, y), w, h, boxstyle="round,pad=0.35,rounding_size=1.2",
        facecolor=fc, edgecolor=ec, linewidth=1.4, zorder=3
    )
    ax.add_patch(patch)
    ax.text(x + w / 2, y + h * 0.66, title, ha="center", va="center",
            fontsize=8.5, fontweight="bold", color=title_color, zorder=4)
    ax.text(x + w / 2, y + h * 0.30, body, ha="center", va="center",
            fontsize=7.0, color="#334155", linespacing=1.25, zorder=4)


def _arrow(ax, p1, p2, label="", rad=0.0, ls="-", color="#1e293b",
           lx=None, ly=None, style="-|>"):
    arr = FancyArrowPatch(
        p1, p2, connectionstyle=f"arc3,rad={rad}",
        arrowstyle=style, mutation_scale=11,
        linewidth=1.25, linestyle=ls, color=color, zorder=2
    )
    ax.add_patch(arr)
    if label:
        mx = lx if lx is not None else (p1[0] + p2[0]) / 2
        my = ly if ly is not None else (p1[1] + p2[1]) / 2
        ax.text(mx, my, label, ha="center", va="center", fontsize=6.8,
                color=color, bbox=dict(boxstyle="round,pad=0.18", facecolor="white",
                                       edgecolor="none", alpha=0.88), zorder=5)


def plot_architecture() -> None:
    fig, ax = plt.subplots(figsize=(10.5, 5.8))
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 58)
    ax.axis("off")

    # Plane backgrounds
    sync_bg = FancyBboxPatch((1, 35.5), 98, 20.5, boxstyle="round,pad=0.3,rounding_size=1.4",
                             facecolor="#f0f7ff", edgecolor="#bfdbfe", linewidth=1.0,
                             linestyle="--", zorder=1)
    async_bg = FancyBboxPatch((1, 2.0), 98, 16.0, boxstyle="round,pad=0.3,rounding_size=1.4",
                              facecolor="#f8fafc", edgecolor="#cbd5e1", linewidth=1.0,
                              linestyle="--", zorder=1)
    ax.add_patch(sync_bg)
    ax.add_patch(async_bg)
    ax.text(2.5, 54.3, "Synchronous Enforcement Path (< 15 ms policy evaluation; zero ML inference)",
            fontsize=8.0, fontweight="bold", color="#1d4ed8", zorder=2)
    ax.text(21.5, 16.3, "Asynchronous AI Risk Plane (frozen weights; off the request critical path)",
            fontsize=8.0, fontweight="bold", color="#334155", zorder=2)

    # Top plane boxes
    _box(ax, 2.5, 39, 14.5, 10, "Client / Caller", "HS256 JWT\nHTTP Request", "#ffffff", "#64748b")
    _box(ax, 24.0, 39, 21.0, 10, "PEP Gateway (:8000)", "Verify JWT, Read Risk,\nEnforce 200 / 428 / 403", "#dbeafe", "#2563eb", "#1e3a8a")
    _box(ax, 52.5, 39, 19.5, 10, "PDP Engine (:8181)", "Rego v1 / Python\nRBAC + Tiers + Fail-Safe", "#eff6ff", "#3b82f6", "#1e3a8a")
    _box(ax, 79.0, 39, 18.5, 10, "Target App (:8001)", "Protected Routes\nX-PEP-Secret Auth", "#ecfdf5", "#10b981", "#065f46")

    # Middle shared state store
    _box(ax, 38.0, 22.0, 26.5, 9.5, "Shared State Store (runtime_state/)",
         "risk:{user} + top_features\n+ liveness heartbeat (10s TTL)", "#fef3c7", "#d97706", "#78350f")

    # Bottom async plane boxes
    _box(ax, 2.5, 4.0, 18.5, 9.5, "Telemetry Stream", "telemetry.jsonl\nEndpoint, Status, Bytes", "#ffffff", "#64748b")
    _box(ax, 26.0, 4.0, 20.0, 9.5, "Sliding Window (N=15)", "5 Behavioral Features\nMin Events = 5", "#ffffff", "#64748b")
    _box(ax, 51.0, 4.0, 21.5, 9.5, "Frozen Ensemble", "Isolation Forest +\nMLP Autoencoder", "#ede9fe", "#7c3aed", "#4c1d95")
    _box(ax, 77.5, 4.0, 20.0, 9.5, "Risk & XAI Scoring", "Noisy-OR + EMA (0.35)\nSHAP + z-score", "#fae8ff", "#a21caf", "#701a75")

    # Top arrows
    _arrow(ax, (17.3, 44), (23.7, 44), "Bearer JWT", lx=20.5, ly=46.2)
    _arrow(ax, (45.3, 44), (52.2, 44), "Query", style="<|-|>", lx=48.8, ly=46.2, color="#2563eb")
    _arrow(ax, (38.0, 49.3), (86.0, 49.3), "Allow -> Proxy (X-User-Id, X-PEP-Secret)",
           rad=-0.16, color="#059669", lx=62.5, ly=53.4)
    ax.text(29.8, 36.8, "Step-up (428) / Deny (403) at PEP",
            ha="center", va="center", fontsize=6.7, color="#b91c1c",
            bbox=dict(boxstyle="round,pad=0.2", facecolor="#fee2e2", edgecolor="#fca5a5", linewidth=0.7), zorder=5)

    # PEP <-> State Store
    _arrow(ax, (40.5, 38.7), (46.0, 31.8), "Read risk & heartbeat", style="<|-|>",
           color="#b45309", lx=51.0, ly=34.8)

    # Async telemetry PEP -> Telemetry Stream
    ax.plot([25.0, 20.5, 20.5, 11.7, 11.7], [38.7, 38.7, 20.0, 20.0, 14.3],
            linestyle="--", color="#475569", linewidth=1.2, zorder=2)
    _arrow(ax, (11.7, 15.2), (11.7, 13.8), ls="-", color="#475569")
    ax.text(12.2, 26.8, "Async telemetry push\n(fire-and-forget)", ha="center", va="center",
            fontsize=6.8, color="#334155",
            bbox=dict(boxstyle="round,pad=0.22", facecolor="white", edgecolor="#cbd5e1", linewidth=0.7), zorder=5)

    # Bottom chain arrows
    _arrow(ax, (21.3, 8.75), (25.7, 8.75), "", color="#475569")
    _arrow(ax, (46.3, 8.75), (50.7, 8.75), "", color="#475569")
    _arrow(ax, (72.8, 8.75), (77.2, 8.75), "", color="#475569")

    # Scoring -> State Store
    ax.plot([87.5, 87.5, 65.0], [13.8, 26.75, 26.75], color="#7c3aed", linewidth=1.3, zorder=2)
    _arrow(ax, (66.0, 26.75), (64.3, 26.75), color="#7c3aed")
    ax.text(77.5, 29.0, "Write risk:{user}, SHAP/z-score,\n& liveness heartbeat", ha="center", va="center",
            fontsize=6.8, color="#5b21b6",
            bbox=dict(boxstyle="round,pad=0.2", facecolor="white", edgecolor="#ddd6fe", linewidth=0.7), zorder=5)

    plt.tight_layout(pad=0.3)
    plt.savefig(FIG / "architecture_overview.png", dpi=300)
    plt.close()


def main() -> None:
    FIG.mkdir(parents=True, exist_ok=True)
    plot_architecture()

    roc = json.loads((EVAL / "roc.json").read_text())
    plt.figure(figsize=(5, 4))
    for name, label in [("hybrid", "Hybrid (IF + AE)"), ("isolation_forest", "Isolation Forest"),
                        ("autoencoder", "MLP Autoencoder")]:
        d = roc[name]
        plt.plot(d["fpr"], d["tpr"], label=f"{label} (AUC={d['auc']:.4f})")
    plt.plot([0, 1], [0, 1], "--", color="grey", linewidth=0.8)
    plt.grid(True, linestyle=":", alpha=0.45)
    plt.xlabel("False Positive Rate")
    plt.ylabel("True Positive Rate")
    plt.title("ROC Comparison — Offline Evaluation")
    plt.legend(fontsize=8)
    plt.tight_layout()
    plt.savefig(FIG / "roc_comparison.png", dpi=300)
    plt.close()

    lat = json.loads((EVAL / "latency_samples.json").read_text())
    totals = np.sort(lat["total_ms"])
    policy = np.sort(lat["policy_ms"])
    cdf = np.arange(1, len(totals) + 1) / len(totals)
    plt.figure(figsize=(5, 4))
    plt.plot(totals, cdf, label=f"End-to-end (p50={np.percentile(totals, 50):.1f}, p95={np.percentile(totals, 95):.1f} ms)")
    plt.plot(policy, cdf, linestyle="-.", label=f"Policy step (p50={np.percentile(policy, 50):.1f}, p95={np.percentile(policy, 95):.1f} ms)")
    plt.axvline(float(np.percentile(totals, 95)), color="red", linestyle="--", linewidth=0.9)
    plt.grid(True, linestyle=":", alpha=0.45)
    plt.xlabel("Latency (ms)")
    plt.ylabel("CDF")
    plt.title("Latency CDF — 200 Proxied 200-OK Requests via PEP")
    plt.legend(fontsize=7.5)
    plt.tight_layout()
    plt.savefig(FIG / "latency_cdf.png", dpi=300)
    plt.close()

    traj = json.loads((EVAL / "trajectories.json").read_text())
    plt.figure(figsize=(6.2, 3.8))
    labels = {"enumeration": "API Enumeration", "privilege_escalation": "Privilege Escalation",
              "slow_drip_scraping": "Slow-Drip Scraping"}
    for name, points in traj.items():
        if points:
            xs = [p[0] for p in points]
            ys = [p[1] for p in points]
            plt.plot(xs, ys, linewidth=1.8, label=labels.get(name, name))
    plt.axhline(0.30, color="orange", linestyle="--", linewidth=0.9, label="Step-up (0.30)")
    plt.axhline(0.60, color="red", linestyle="--", linewidth=0.9, label="Deny write/admin (0.60)")
    plt.axhline(0.80, color="darkred", linestyle=":", linewidth=0.9, label="Deny all (0.80)")
    plt.grid(True, linestyle=":", alpha=0.45)
    plt.xlabel("Seconds since attack start")
    plt.ylabel("EMA risk score")
    plt.title("Risk Trajectories — Three Attack Scenarios")
    plt.legend(fontsize=7.5)
    plt.tight_layout()
    plt.savefig(FIG / "risk_trajectory_attacks.png", dpi=300)
    plt.close()
    print(f"figures -> {FIG}")


if __name__ == "__main__":
    main()
