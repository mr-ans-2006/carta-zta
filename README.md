# CARTA-ZTA — Native (No Docker)

**CARTA-ZTA: An AI-Driven Zero-Trust Security Framework for Adaptive Cyber Threat Detection**

A complete, working prototype that runs natively on the host with plain
Python processes. No Docker anywhere.

## Quick start

```bash
cd carta-zta-native
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt   # shap is optional at runtime:
                                            # the detector falls back to
                                            # z-score attribution if it is absent
.venv/bin/python runner.py
```

`runner.py` will:

1. Verify Python >= 3.12, probe Redis (`127.0.0.1:6379`) and the `opa` binary,
   and fall back automatically — JSON file state store under `runtime_state/`
   and a deterministic Python PDP on port 8181 implementing the exact Rego
   policy logic.
2. Train the frozen baseline models if artifacts are missing
   (`ai_engine/artifacts/risk_models.joblib`).
3. Start the target app (8001), PEP gateway (8000), PDP (8181) and AI detector.
4. Run normal traffic, then the full benchmark suite
   (`evaluation/run_benchmarks.py`): offline ML metrics, live latency
   (p50/p95/p99), MTTD/MTTC for all three attacks, and the fail-safe test.
5. Generate the paper figures (`evaluation/plot_results.py`) and render
   `paper/main.tex` with the real measured numbers
   (`evaluation/render_paper.py`).
6. Stop every daemon cleanly and print `evaluation/results.json`.

## Test from your phone

Keep the services running and open the PEP from a phone on the **same
WiFi/hotspot** as the computer:

```bash
.venv/bin/python runner.py --serve   # Windows: .venv\Scripts\python runner.py --serve
```

The runner prints the exact URLs, e.g. `http://192.168.1.5:8000/health` and
`http://192.168.1.5:8000/api/public/status`. Allow Python through Windows
Firewall (Private network) if asked. Ctrl+C stops everything. Protected
routes still need a JWT, so the phone browser test covers the public/health
routes; full attack tests run on the computer itself.

## Run pieces individually

```bash
.venv/bin/python -m ai_engine.train
.venv/bin/python -m simulator.generate_jwt
.venv/bin/python -m simulator.normal_traffic
.venv/bin/python -m simulator.attack_scenarios enumeration
.venv/bin/python -m simulator.attack_scenarios privilege_escalation
.venv/bin/python -m simulator.attack_scenarios slow_drip_scraping
```

## Security invariants

- The PEP never waits for ML inference: it reads pre-computed risk and
  queries the PDP (median policy time is reported in `results.json`).
- Model weights are frozen after baseline training — live traffic cannot
  poison the baseline.
- If the AI heartbeat expires, policy fails safe: GET allowed for valid RBAC,
  writes/admin mutations denied.
- Every risk elevation above 0.30 is stored with its top contributing
  features (`runtime_state/risk/<user>.json`) for audit.

## Paper

`paper/main.tex` (IEEEtran, two-column) + `paper/references.bib` +
`paper/figures/*.png`. Build with any LaTeX toolchain, e.g.
`pdflatex main.tex && bibtex main && pdflatex main.tex && pdflatex main.tex`.

## Live Console (GUI)

A terminal-style web console (black, monospace — same data the PEP
enforces from, no core changes):

```
.venv\Scripts\python -m gui.server     (Windows)
.venv/bin/python -m gui.server         (Linux/macOS)
```

Open `http://localhost:8080` (or `http://<PC-IP>:8080` on a phone on the
same WiFi). Buttons: **Start Services** (fresh state, same four services
as runner.py), **Normal** (human-like traffic — normal users stay
green), **Attack 1/2/3**, **Pause AI** (sets `runtime_state/ai_pause.flag`;
after the 10 s heartbeat TTL the console shows FAIL-SAFE mode), **Stop
Services**. The panels show live per-user risk scores with top features,
a risk-over-time graph, the telemetry stream, and the last benchmark
results from `evaluation/results.json`.

Note: a normal user's *first* transfer can be denied while their
15-request window is still filling (the frozen model is cautious with
partial profiles); their second transfer passes and their risk settles
in the green (< 0.30).
