"""Native orchestrator for CARTA-ZTA (no Docker).

Verifies the environment, detects Redis / OPA and falls back gracefully,
trains the frozen baseline models if needed, starts target_app (8001),
pep_gateway (8000), the PDP (8181: OPA if present, else the Python fallback)
and the AI detector as local subprocesses, runs normal traffic, the full
benchmark suite and the plots, renders the paper from the real results, and
stops every daemon cleanly.

Usage (inside the project venv):
    python runner.py [--skip-benchmarks]
"""
import json
import shutil
import signal
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RUNTIME = ROOT / "runtime_state"
LOGS = RUNTIME / "logs"

sys.path.insert(0, str(ROOT))

from common import state_store
from common.config import (
    PDP_PORT,
    PEP_PORT,
    TARGET_PORT,
    USING_DEFAULT_SECRETS,
    local_ip,
    port_open,
)


def wait_http(url: str, timeout: float = 30.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            with urllib.request.urlopen(url, timeout=2) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.25)
    return False


def start(name: str, args: list, procs: list) -> subprocess.Popen:
    LOGS.mkdir(parents=True, exist_ok=True)
    with (LOGS / f"{name}.log").open("w") as log:
        p = subprocess.Popen(args, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
    procs.append((name, p))
    print(f"[runner] started {name} (pid {p.pid}): {' '.join(args)}")
    return p


def main() -> int:
    # Ensure Ctrl+C works even when launched from a shell that ignores SIGINT.
    signal.signal(signal.SIGINT, signal.default_int_handler)
    skip_bench = "--skip-benchmarks" in sys.argv
    serve = "--serve" in sys.argv
    allow_defaults = "--allow-default-secrets" in sys.argv
    if serve and USING_DEFAULT_SECRETS and not allow_defaults:
        print(
            "[runner] ERROR: Refusing --serve on 0.0.0.0 with default demo secrets. "
            "Set CARTA_JWT_SECRET and CARTA_INTERNAL_SECRET, or pass --allow-default-secrets on trusted private Wi-Fi.",
            file=sys.stderr,
        )
        return 1
    print(f"[runner] python {sys.version.split()[0]}")
    if sys.version_info < (3, 12):
        print("[runner] ERROR: Python >= 3.12 required")
        return 1
    redis_ok = port_open(6379)
    print(f"[runner] redis-server on 6379: {'available' if redis_ok else 'NOT available -> JSON file state fallback'}")
    opa = shutil.which("opa")
    print(f"[runner] opa binary: {opa if opa else f'NOT available -> Python PDP fallback on {PDP_PORT}'}")

    state_store.reset_runtime()
    (RUNTIME / "ai_pause.flag").unlink(missing_ok=True)
    print(f"[runner] state backend = {state_store.BACKEND}")

    artifacts = ROOT / "ai_engine" / "artifacts" / "risk_models.joblib"
    if not artifacts.exists():
        print("[runner] training frozen baseline models...")
        subprocess.run([sys.executable, "-m", "ai_engine.train"], cwd=ROOT, check=True)

    procs: list = []
    try:
        if opa:
            start("pdp_opa", [opa, "run", "--server", "--addr", f"127.0.0.1:{PDP_PORT}",
                              "./policy_engine/policy.rego"], procs)
        else:
            start("pdp_fallback", [sys.executable, "-m", "uvicorn",
                                   "policy_engine.pdp_fallback:app",
                                   "--host", "127.0.0.1", "--port", str(PDP_PORT)], procs)
        start("target_app", [sys.executable, "-m", "uvicorn", "target_app.main:app",
                             "--host", "127.0.0.1", "--port", str(TARGET_PORT)], procs)
        start("pep_gateway", [sys.executable, "-m", "uvicorn", "pep_gateway.proxy:app",
                              "--host", "0.0.0.0" if serve else "127.0.0.1",
                              "--port", str(PEP_PORT)], procs)
        if not wait_http(f"http://127.0.0.1:{TARGET_PORT}/health"):
            raise RuntimeError("target_app did not become healthy")
        if not wait_http(f"http://127.0.0.1:{PDP_PORT}/health"):
            raise RuntimeError("pdp did not become healthy")
        if not wait_http(f"http://127.0.0.1:{PEP_PORT}/health"):
            raise RuntimeError("pep_gateway did not become healthy")
        ai_proc = start("ai_detector", [sys.executable, "-m", "ai_engine.detector"], procs)
        # Slow CPUs can take well over 10s to import sklearn and load the
        # model artifacts, so wait up to 60s for the first heartbeat.
        for i in range(240):
            if ai_proc.poll() is not None:
                raise RuntimeError(
                    f"ai_detector exited early with code {ai_proc.returncode}; see {LOGS / 'ai_detector.log'}"
                )
            if state_store.get_heartbeat().get("ai_healthy"):
                break
            if i and i % 20 == 0:
                print(f"[runner] waiting for ai detector heartbeat... ({i // 4}s)")
            time.sleep(0.25)
        ai_healthy = bool(state_store.get_heartbeat().get("ai_healthy"))
        print(f"[runner] ai heartbeat healthy = {ai_healthy}")
        if not ai_healthy:
            raise RuntimeError(
                f"ai_detector did not report a healthy heartbeat within 60s; see {LOGS / 'ai_detector.log'}"
            )

        if serve:
            ip = local_ip()
            print("[runner] === SERVE MODE (for phone testing) ===")
            print(f"[runner] On a phone connected to the SAME WiFi/hotspot as this computer, open:")
            print(f"[runner]   http://{ip}:{PEP_PORT}/health")
            print(f"[runner]   http://{ip}:{PEP_PORT}/api/public/status")
            print("[runner] If Windows Firewall asks, allow Python on Private networks.")
            print("[runner] Press Ctrl+C here to stop all services.")
            try:
                while True:
                    time.sleep(1)
            except KeyboardInterrupt:
                print("[runner] stopping (Ctrl+C)...")
            return 0

        print("[runner] running baseline normal traffic...")
        subprocess.run([sys.executable, "-m", "simulator.normal_traffic", "6"],
                       cwd=ROOT, check=False)

        if not skip_bench:
            print("[runner] running benchmarks (this includes live attack scenarios)...")
            subprocess.run([sys.executable, "-m", "evaluation.run_benchmarks"],
                           cwd=ROOT, check=True)
            subprocess.run([sys.executable, "-m", "evaluation.plot_results"],
                           cwd=ROOT, check=True)
            subprocess.run([sys.executable, "-m", "evaluation.render_paper"],
                           cwd=ROOT, check=True)
            results = json.loads((ROOT / "evaluation" / "results.json").read_text())
            print("[runner] === RESULTS ===")
            print(json.dumps(results, indent=2))
        return 0
    finally:
        for name, p in reversed(procs):
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
            print(f"[runner] stopped {name}")


if __name__ == "__main__":
    raise SystemExit(main())
