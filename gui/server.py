"""CARTA-ZTA live console (GUI) — Option 2: built-in web console.

A thin, read-mostly layer over the existing system. It changes NOTHING in
the PEP / PDP / AI detector:

- It READS the same runtime_state files the PEP enforces from
  (risk scores, AI heartbeat, telemetry log) via common.state_store.
- Its buttons run the same commands Ali already used:
  the four services (same subprocess commands as runner.py), the traffic
  simulators (python -m simulator...) and the AI pause flag file
  (runtime_state/ai_pause.flag) that the detector and the benchmark
  fail-safe test already use.

Run (inside the project venv):
    python -m gui.server
then open http://localhost:8080  (or http://<this-PC-IP>:8080 on a phone
connected to the same WiFi).
"""
import atexit
from contextlib import asynccontextmanager
import json
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from common import state_store

RUNTIME = ROOT / "runtime_state"
LOGS = RUNTIME / "logs"
PAUSE_FLAG = RUNTIME / "ai_pause.flag"
RESULTS = ROOT / "evaluation" / "results.json"
GUI_PORT = 8080

@asynccontextmanager
async def lifespan(_app: FastAPI):
    yield
    stop_services()


app = FastAPI(title="CARTA-ZTA Console", lifespan=lifespan)

_procs: dict = {}          # name -> subprocess.Popen (services started by the GUI)
_action: dict = {"proc": None, "label": ""}


def port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.3):
            return True
    except OSError:
        return False


def _spawn(name: str, args: list) -> subprocess.Popen:
    LOGS.mkdir(parents=True, exist_ok=True)
    with (LOGS / f"gui_{name}.log").open("w") as log:
        p = subprocess.Popen(args, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
    _procs[name] = p
    return p


def _tail_telemetry(n: int = 30, scan_bytes: int = 262144) -> list:
    t = state_store.TELEMETRY
    if not t.exists():
        return []
    try:
        size = t.stat().st_size
        with t.open("rb") as f:
            f.seek(max(0, size - scan_bytes))
            lines = f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return []
    events = []
    for line in lines[-400:]:
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return events


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return (Path(__file__).parent / "dashboard.html").read_text(encoding="utf-8")


@app.get("/api/state")
def api_state() -> JSONResponse:
    hb = state_store.get_heartbeat()
    users = []
    if state_store.RISK_DIR.exists():
        for p in sorted(state_store.RISK_DIR.glob("*.json")):
            try:
                users.append(json.loads(p.read_text()))
            except (json.JSONDecodeError, OSError):
                continue
    users.sort(key=lambda u: u.get("risk_score", 0), reverse=True)
    events = _tail_telemetry()
    counts = {"allow": 0, "deny": 0, "step_up": 0, "total": 0}
    for e in events:
        counts["total"] += 1
        d = e.get("decision", "")
        if d in counts:
            counts[d] += 1
    results = None
    if RESULTS.exists():
        try:
            r = json.loads(RESULTS.read_text())
            results = {
                "offline_ml": r.get("offline_ml"),
                "live_normal": r.get("live_normal"),
                "latency": r.get("latency"),
                "attacks": {k: {"mttd_seconds": v.get("mttd_seconds"),
                                "mttc_seconds": v.get("mttc_seconds"),
                                "final_risk": v.get("final_risk")}
                            for k, v in r.get("attacks", {}).items()},
                "failsafe_passed": (r.get("failsafe") or {}).get("passed"),
            }
        except (json.JSONDecodeError, OSError):
            results = None
    action_running = bool(_action["proc"] and _action["proc"].poll() is None)
    return JSONResponse({
        "now": time.time(),
        "heartbeat": {"healthy": bool(hb.get("ai_healthy")),
                      "age_seconds": round(time.time() - float(hb.get("timestamp", 0)), 1)
                      if hb.get("timestamp") else None},
        "ai_paused": PAUSE_FLAG.exists(),
        "services": {"pdp": port_open(8181), "target": port_open(8001),
                     "pep": port_open(8000),
                     "started_by_gui": [n for n, p in _procs.items() if p.poll() is None]},
        "users": users,
        "telemetry": events[-200:],
        "counts": counts,
        "results": results,
        "action": {"running": action_running, "label": _action["label"] if action_running else ""},
    })


class TrafficBody(BaseModel):
    kind: str  # normal | enumeration | privilege_escalation | slow_drip_scraping


@app.post("/api/control/start_services")
def start_services() -> JSONResponse:
    if port_open(8000) and port_open(8001) and port_open(8181):
        return JSONResponse({"ok": True, "message": "Services already running."})
    # Fresh start, same as runner.py: clear old risk scores + telemetry so
    # the console begins from a clean slate (old windows would otherwise
    # pollute the new run's risk scores).
    state_store.reset_runtime()
    PAUSE_FLAG.unlink(missing_ok=True)
    started = []
    if not port_open(8181):
        opa = shutil.which("opa")
        if opa:
            _spawn("pdp_opa", [opa, "run", "--server", "--addr", "127.0.0.1:8181",
                               "./policy_engine/policy.rego"])
        else:
            _spawn("pdp_fallback", [sys.executable, "-m", "uvicorn",
                                    "policy_engine.pdp_fallback:app",
                                    "--host", "127.0.0.1", "--port", "8181"])
        started.append("pdp")
    if not port_open(8001):
        _spawn("target_app", [sys.executable, "-m", "uvicorn", "target_app.main:app",
                              "--host", "127.0.0.1", "--port", "8001"])
        started.append("target")
    if not port_open(8000):
        pep_host = "0.0.0.0" if "--public" in sys.argv else "127.0.0.1"
        _spawn("pep_gateway", [sys.executable, "-m", "uvicorn", "pep_gateway.proxy:app",
                               "--host", pep_host, "--port", "8000"])
        started.append("pep")
    if not any(n == "ai_detector" and p.poll() is None for n, p in _procs.items()):
        _spawn("ai_detector", [sys.executable, "-m", "ai_engine.detector"])
        started.append("ai_detector")
    return JSONResponse({"ok": True,
                         "message": f"Started: {', '.join(started) or 'nothing new'}. "
                                    "AI heartbeat can take up to ~60s on a slow PC."})


@app.post("/api/control/stop_services")
def stop_services() -> JSONResponse:
    stopped = []
    for name, p in list(_procs.items()):
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
            stopped.append(name)
        del _procs[name]
    if not stopped:
        return JSONResponse({"ok": True,
                             "message": "No GUI-started services to stop (services started "
                                        "by runner.py must be stopped with Ctrl+C there)."})
    return JSONResponse({"ok": True, "message": f"Stopped: {', '.join(stopped)}."})


@app.post("/api/control/traffic")
def traffic(body: TrafficBody) -> JSONResponse:
    if _action["proc"] and _action["proc"].poll() is None:
        return JSONResponse({"ok": False,
                             "message": f"Busy: '{_action['label']}' is still running. "
                                        "Wait for it to finish."})
    if body.kind == "normal":
        args, label = [sys.executable, "-m", "gui.normal_runner"], "normal traffic"
    elif body.kind in ("enumeration", "privilege_escalation", "slow_drip_scraping"):
        args = [sys.executable, "-m", "simulator.attack_scenarios", body.kind]
        label = f"attack: {body.kind}"
    else:
        return JSONResponse({"ok": False, "message": f"Unknown kind: {body.kind}"})
    if not port_open(8000):
        return JSONResponse({"ok": False,
                             "message": "PEP (port 8000) is not running. Click Start Services first."})
    LOGS.mkdir(parents=True, exist_ok=True)
    with (LOGS / "gui_actions.log").open("a") as log:
        _action["proc"] = subprocess.Popen(args, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
    _action["label"] = label
    return JSONResponse({"ok": True, "message": f"Started {label}."})


class PauseBody(BaseModel):
    paused: bool


@app.post("/api/control/pause_ai")
def pause_ai(body: PauseBody) -> JSONResponse:
    RUNTIME.mkdir(parents=True, exist_ok=True)
    if body.paused:
        PAUSE_FLAG.write_text("paused by GUI")
        return JSONResponse({"ok": True,
                             "message": "AI pause flag set. The detector stops heartbeating; "
                                        "within ~10s the PEP enters FAIL-SAFE mode "
                                        "(reads allowed, writes denied)."})
    PAUSE_FLAG.unlink(missing_ok=True)
    return JSONResponse({"ok": True, "message": "AI resumed."})


def local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "127.0.0.1"


atexit.register(stop_services)

if __name__ == "__main__":
    import uvicorn
    public = "--public" in sys.argv
    host = "0.0.0.0" if public else "127.0.0.1"
    print(f"[gui] CARTA-ZTA console: http://localhost:{GUI_PORT} (bind={host})")
    if public:
        print(f"[gui] LAN/phone URL:     http://{local_ip()}:{GUI_PORT}")
    uvicorn.run(app, host=host, port=GUI_PORT)
