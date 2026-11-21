# CARTA-ZTA

**An AI-Driven Zero-Trust Security Framework for Adaptive Cyber Threat Detection**

CARTA-ZTA is a working Zero-Trust prototype in pure Python — no Docker. Every
request passes through a Policy Enforcement Point (PEP), every decision comes
from a Policy Decision Point (PDP), and an AI engine watches user behaviour in
the background, maintaining a **live risk score (0–1) for every user**. The PEP
never waits for the AI: it enforces from pre-computed risk, so policy decisions
stay in the millisecond range while the ML models do the heavy thinking
asynchronously.

Built as an Information Security course project (Sindh Madressatul Islam
University, Karachi).

## Features

- **Continuous risk scoring** — a sliding window (last 15 requests per user)
  extracts 5 behavioural features: request rate, endpoint entropy, payload
  size, error ratio and write ratio.
- **Hybrid frozen ML models** — an Isolation Forest plus an MLP autoencoder,
  trained once on clean baseline traffic and then **frozen**. Live traffic can
  never retrain them, which closes the baseline-poisoning channel.
- **Tiered adaptive policy** — risk < 0.30 allow · 0.30–0.60 step-up challenge
  on writes · 0.60–0.80 writes/admin denied · ≥ 0.80 deny all.
- **Fail-safe by design** — if the AI heartbeat expires (10 s TTL), the system
  degrades safely: reads allowed for valid RBAC, all writes denied.
- **Explainable decisions** — every risk elevation above 0.30 is stored with
  its top contributing features (z-score attribution, SHAP when available).
- **Graceful fallbacks** — no Redis → JSON file state store; no OPA binary →
  a deterministic Python PDP implementing the exact `policy.rego` logic.
- **Live web console** — a terminal-style dashboard with per-user risk cards,
  a live risk graph, the telemetry stream and one-click attack buttons.
- **IEEE-format paper** — `paper/main.tex` is rendered automatically from the
  real benchmark output; no placeholder numbers anywhere.

## How it works

```
 client ──► PEP (8000) ──► PDP (8181) ──► decision
              │  ▲                             
              │  └── reads pre-computed risk ── AI detector
              ▼        from the state store      (sliding-window features,
           target app (8001)                      IF + autoencoder, EMA)
              │
              └── every request is logged as telemetry ──► AI detector
```

1. A request arrives at the **PEP** with a JWT. The PEP verifies the token.
2. The PEP reads the caller's **current risk score** from the state store —
   it does **not** run ML inference inline — and asks the **PDP** for a
   decision (RBAC + risk tier, the same logic in Rego and in the Python
   fallback).
3. Allowed requests are proxied to the **target app**; denied ones stop at
   the gate (403, or 428 for a step-up challenge).
4. Every request is written to a telemetry log. The **AI detector** consumes
   it in batches, updates each user's feature window, scores it with the
   frozen hybrid model, smooths the score (EMA), and writes the new risk
   back to the state store — closing the loop for the next request.

## Verified results

Measured end-to-end on a laptop (Windows, Python 3.14) — full data in
[`evaluation/results.json`](evaluation/results.json):

| Metric | Result |
|---|---|
| Offline ML — Precision / Recall / F1 | 0.967 / 1.000 / **0.9832** |
| Offline ML — ROC-AUC | **0.9999** |
| Policy decision latency (p50) | **11.6 ms** |
| Attack: API enumeration — MTTD / MTTC | **0.61 s / 0.74 s** (final risk 0.988) |
| Attack: privilege escalation — MTTD / MTTC | **0.54 s / 0.61 s** (final risk 0.993) |
| Attack: slow-drip scraping — MTTD / MTTC | **3.43 s / 3.55 s** (final risk 0.987) |
| Fail-safe test (AI killed) | **Passed** — reads allowed, writes denied |

## Quick start

Requirements: Python ≥ 3.12. No Docker, no external services.

```bash
git clone https://github.com/mr-ans-2006/carta-zta.git
cd carta-zta
python -m venv .venv
.venv/bin/pip install -r requirements.txt      # Windows: .venv\Scripts\pip
.venv/bin/python runner.py                     # Windows: .venv\Scripts\python
```

`runner.py` trains the models if needed, starts all four services, runs
baseline traffic and the full benchmark suite (offline metrics, latency,
all three attacks, the fail-safe test), generates the figures, renders the
paper from the real numbers, and prints `evaluation/results.json`.

### Run pieces individually

```bash
.venv/bin/python -m ai_engine.train
.venv/bin/python -m simulator.normal_traffic
.venv/bin/python -m simulator.attack_scenarios enumeration
.venv/bin/python -m simulator.attack_scenarios privilege_escalation
.venv/bin/python -m simulator.attack_scenarios slow_drip_scraping
```

## Live console (GUI)

```bash
.venv/bin/python -m gui.server        # Windows: .venv\Scripts\python -m gui.server
```

Open `http://localhost:8080` — or the LAN address it prints, on a phone on
the same WiFi. Buttons start/stop the services, run normal traffic, launch
each attack, and pause the AI to demo the fail-safe mode. Panels show live
risk scores with top features, a risk-over-time graph with the policy tiers
marked, the telemetry stream, and the last benchmark results.

*Demo note: a normal user's first transfer can be denied while their
15-request window is still filling (the frozen model is cautious with
partial profiles); their second transfer passes and their risk settles in
the green (< 0.30). The GUI's Normal button uses a human-shaped client so
normal users stay in the baseline envelope the model was trained on.*

### Phone test (PEP only)

```bash
.venv/bin/python runner.py --serve
```

Prints URLs like `http://192.168.1.5:8000/health` and
`http://192.168.1.5:8000/api/public/status` for a phone on the same WiFi.
Protected routes still require a JWT.

## Project structure

```
runner.py            one-command orchestrator (train, serve, benchmark, paper)
target_app/          the protected application (port 8001)
pep_gateway/         PEP: JWT check -> risk lookup -> PDP -> enforce (8000)
policy_engine/       policy.rego (OPA) + deterministic Python PDP fallback (8181)
ai_engine/           feature windows, frozen IF + autoencoder training, detector
simulator/           JWT minting, normal traffic, 3 attack scenarios
gui/                 live web console (port 8080)
evaluation/          benchmarks, figures, paper renderer, results.json
paper/               IEEEtran paper (main.tex) + references.bib
common/              config, shared policy logic, state store (Redis/JSON)
```

## Tech stack

Python · FastAPI · Uvicorn · scikit-learn (Isolation Forest, MLPRegressor) ·
NumPy · PyJWT · httpx · Matplotlib · OPA/Rego (optional) · Redis (optional)

## Paper

`paper/main.tex` (IEEEtran, two-column) with `paper/references.bib`; figures
are generated by `evaluation/plot_results.py`. Build with any LaTeX toolchain:

```bash
cd paper && pdflatex main.tex && bibtex main && pdflatex main.tex && pdflatex main.tex
```

## Author

**Ali Nawaz** (CSC-25F-018) — Computer Science, Sindh Madressatul Islam
University, Karachi. Instructor: Dr. Haque Nawaz Lashari.

## License

MIT — see [LICENSE](LICENSE).
