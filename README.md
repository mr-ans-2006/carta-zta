# CARTA-ZTA — Native Zero-Trust Security Framework

**CARTA-ZTA: Continuous Adaptive Risk and Trust Assessment for Zero-Trust Microservices**

A native Python Zero-Trust security prototype (no Docker) pairing a sub-15 ms FastAPI Policy Enforcement Point (PEP) + OPA/Python Policy Decision Point (PDP) with an asynchronous frozen ML risk engine (Isolation Forest + MLP Autoencoder + SHAP/z-score attribution), fail-safe degradation, a live web console, and an IEEE research paper.

![CARTA-ZTA Architecture](paper/figures/architecture_overview.png)

## Measured Performance

From [evaluation/results.json](evaluation/results.json) (compiled into the 6-page IEEE paper at [paper/main.pdf](paper/main.pdf)):

| Metric | Measured Result |
| --- | --- |
| Offline detection (F1 / ROC-AUC) | `0.9926` F1 · `1.0000` AUC (IF `0.9927`, AE `1.0000`) |
| Live normal traffic FPR | `0.0%` (`30/30` allowed, max risk `0.018`) |
| Policy step latency (state read + PDP) | `7.06 ms` p50 · `13.93 ms` p95 · `16.07 ms` p99 |
| End-to-end proxied latency via PEP | `17.10 ms` p50 · `30.36 ms` p95 · `37.19 ms` p99 |
| API enumeration (`attacker`) | `0.255 s` MTTD · `0.255 s` MTTC (`109/120` blocked/challenged) |
| Privilege escalation (`mallory`) | `0.308 s` MTTD · `0.308 s` MTTC (`116/120` blocked/challenged) |
| Slow-drip scraping (`scraper`) | `3.860 s` MTTD · `4.981 s` MTTC (`27/35` blocked/challenged) |
| AI-outage fail-safe test | `PASS` (non-admin `GET` `200`, writes & `/api/admin/*` `403`) |

## Quick Start

Requires Python 3.12+.

```bash
git clone https://github.com/mr-ans-2006/carta-zta.git
cd carta-zta
python -m venv .venv
```

Install dependencies and run the invariant tests + full benchmark suite:

```bash
# Linux / macOS
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m evaluation.test_invariants
.venv/bin/python runner.py
```

```powershell
# Windows (PowerShell)
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python -m evaluation.test_invariants
.venv\Scripts\python runner.py
```

`shap` in `requirements.txt` is optional at runtime: `ai_engine.detector` falls back to deterministic z-score attribution if `shap` is absent.

`runner.py` will:
1. Detect `opa` on `PATH` (or fall back to `policy_engine/pdp_fallback.py` on port `8181`) and store runtime state in JSON files under `runtime_state/`.
2. Train frozen baseline models if `ai_engine/artifacts/risk_models.joblib` is missing.
3. Start `target_app` (`8001`), `pdp` (`8181`), `pep_gateway` (`8000`), and `ai_detector`.
4. Run normal baseline traffic, `evaluation/run_benchmarks.py`, `evaluation/plot_results.py`, and `evaluation/render_paper.py`.
5. Stop all subprocesses cleanly and print `evaluation/results.json`.

## Live Console (Web GUI)

Launch the **CARTA-ZTA — AI Security Guard** dashboard:

```bash
# Linux / macOS
.venv/bin/python -m gui.server

# Windows
.venv\Scripts\python -m gui.server
```

Open `http://localhost:8080` in your browser:
- **Step 1 (System):** `Start system`, `Stop`, `Pause AI (test backup mode)`
- **Step 2 (Try a demo):** `Normal users`, `Fast scan attack`, `Stolen account attack`, `Sneaky scraping attack`
- **Live panels:** Per-user risk bars with **30% Verify / 60% Block writes / 80% Block all** thresholds, scrollable **What just happened** activity feed, and a **Technical view** toggle revealing raw HTTP requests, SHAP/z-score feature chips, and benchmark latency/F1 metrics.

For read-only viewing on a phone on the same Wi-Fi, override the demo secrets and pass `--public` (control buttons stay locked to `localhost` unless `CARTA_GUI_TOKEN` is supplied; use `--allow-default-secrets` only on trusted private Wi-Fi):

```bash
.venv/bin/python -m gui.server --public --allow-default-secrets
```

## Run Components Individually

```bash
.venv/bin/python -m ai_engine.train
.venv/bin/python -m simulator.generate_jwt
.venv/bin/python -m simulator.normal_traffic
.venv/bin/python -m simulator.attack_scenarios enumeration
.venv/bin/python -m simulator.attack_scenarios privilege_escalation
.venv/bin/python -m simulator.attack_scenarios slow_drip_scraping
```

To keep the PEP running for phone health/public-status checks:

```bash
.venv/bin/python runner.py --serve --allow-default-secrets
```

## Security Invariants & Local Demo Notice

- **Zero synchronous ML latency:** The PEP only reads pre-computed risk and queries the PDP; telemetry is appended asynchronously.
- **Frozen weights:** Models train strictly on synthetic clean baseline data (`ai_engine/features.py`) and are never retrained on live traffic, preventing slow-drip poisoning.
- **Fail-safe degradation:** When the AI heartbeat expires (`10s` TTL), non-admin `GET` requests with valid RBAC stay `200`, while all writes and `/api/admin/*` routes fail closed (`403`).
- **Path & method hardening:** Public route bypass applies strictly to `GET /api/public*`, path traversal (`..` / `//`) is rejected in both Python and Rego, and the backend `target_app` requires `X-PEP-Secret`.
- **Demo secrets:** Fallback `CARTA_JWT_SECRET` and `CARTA_INTERNAL_SECRET` values in `common/config.py` are for local testing only; set environment overrides before exposing `--serve` or `--public`.

## Repository Layout

- [pep_gateway/](pep_gateway/) — FastAPI Zero-Trust proxy enforcing JWT, risk tiers, and PDP decisions (`:8000`)
- [policy_engine/](policy_engine/) — OPA Rego v1 policy and deterministic Python fallback PDP (`:8181`)
- [ai_engine/](ai_engine/) — Sliding-window feature extractor (`N=15`), frozen IF + MLP AE trainer, and SHAP/z-score detector daemon
- [target_app/](target_app/) — Protected downstream FastAPI service requiring `X-PEP-Secret` (`:8001`)
- [common/](common/) — Shared config, reference policy logic, and atomic JSON state store
- [gui/](gui/) — Local web console server and live dashboard UI (`:8080`)
- [simulator/](simulator/) — HS256 JWT issuer, baseline traffic, and three attack scenarios
- [evaluation/](evaluation/) — Benchmark runner, 300-DPI plot generator, LaTeX renderer, and invariant tests
- [paper/](paper/) — Compiled 6-page IEEEtran paper ([paper/main.pdf](paper/main.pdf)), source ([paper/main.tex](paper/main.tex)), BibTeX, and figures
