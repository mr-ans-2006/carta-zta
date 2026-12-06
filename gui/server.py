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
import hmac
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from common import state_store
from common.config import (
    PDP_PORT,
    PEP_PORT,
    TARGET_PORT,
    USING_DEFAULT_SECRETS,
    local_ip,
    port_open,
)

RUNTIME = ROOT / "runtime_state"
LOGS = RUNTIME / "logs"
PAUSE_FLAG = RUNTIME / "ai_pause.flag"
RESULTS = ROOT / "evaluation" / "results.json"
GUI_PORT = 8080
_CONTROL_TOKEN = os.environ.get("CARTA_GUI_TOKEN") or secrets.token_urlsafe(24)

@asynccontextmanager
async def lifespan(_app: FastAPI):
    yield
    stop_services()


app = FastAPI(title="CARTA-ZTA Console", lifespan=lifespan)

_procs: dict = {}          # name -> subprocess.Popen (services started by the GUI)
_action: dict = {"proc": None, "label": ""}


def _verify_control(request: Request) -> None:
    origin = request.headers.get("origin")
    if origin:
        host = request.headers.get("host", "")
        if urllib.parse.urlparse(origin).netloc != host:
            raise HTTPException(status_code=403, detail="cross_origin_forbidden")
    token = request.headers.get("x-control-token", "")
    if not hmac.compare_digest(token, _CONTROL_TOKEN):
        raise HTTPException(status_code=403, detail="control_auth_required")


def _spawn(name: str, args: list) -> subprocess.Popen:
    LOGS.mkdir(parents=True, exist_ok=True)
    with (LOGS / f"gui_{name}.log").open("w") as log:
        p = subprocess.Popen(args, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
    _procs[name] = p
    return p


def _tail_telemetry(limit: int = 200, scan_bytes: int = 262144) -> list:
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
    for line in lines[-(limit * 2):]:
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return events[-limit:]


@app.get("/", response_class=HTMLResponse)
def index(request: Request) -> str:
    html = (Path(__file__).parent / "dashboard.html").read_text(encoding="utf-8")
    is_local = bool(request.client and request.client.host in ("127.0.0.1", "::1"))
    token = _CONTROL_TOKEN if is_local else ""
    inject = f"<script>window.__CARTA_TOKEN__ = {json.dumps(token)};</script>"
    return html.replace("<!--CONTROL_TOKEN-->", inject, 1)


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
        "services": {"pdp": port_open(PDP_PORT), "target": port_open(TARGET_PORT),
                     "pep": port_open(PEP_PORT),
                     "started_by_gui": [n for n, p in _procs.items() if p.poll() is None]},
        "users": users,
        "telemetry": events,
        "counts": counts,
        "results": results,
        "action": {"running": action_running, "label": _action["label"] if action_running else ""},
    })


class TrafficBody(BaseModel):
    kind: str  # normal | enumeration | privilege_escalation | slow_drip_scraping


@app.post("/api/control/start_services", dependencies=[Depends(_verify_control)])
def start_services() -> JSONResponse:
    http_up = port_open(PEP_PORT) and port_open(TARGET_PORT) and port_open(PDP_PORT)
    detector_alive = any(n == "ai_detector" and p.poll() is None for n, p in _procs.items()) or bool(
        state_store.get_heartbeat().get("ai_healthy")
    )
    if http_up and detector_alive:
        return JSONResponse({"ok": True, "message": "Services already running."})
    # Fresh start, same as runner.py: clear old risk scores + telemetry only when
    # bringing up HTTP services from cold start (not when merely reviving ai_detector).
    if not http_up:
        state_store.reset_runtime()
    PAUSE_FLAG.unlink(missing_ok=True)
    started = []
    if not port_open(PDP_PORT):
        opa = shutil.which("opa")
        if opa:
            _spawn("pdp_opa", [opa, "run", "--server", "--addr", f"127.0.0.1:{PDP_PORT}",
                               "./policy_engine/policy.rego"])
        else:
            _spawn("pdp_fallback", [sys.executable, "-m", "uvicorn",
                                    "policy_engine.pdp_fallback:app",
                                    "--host", "127.0.0.1", "--port", str(PDP_PORT)])
        started.append("pdp")
    if not port_open(TARGET_PORT):
        _spawn("target_app", [sys.executable, "-m", "uvicorn", "target_app.main:app",
                              "--host", "127.0.0.1", "--port", str(TARGET_PORT)])
        started.append("target")
    if not port_open(PEP_PORT):
        pep_host = "0.0.0.0" if "--public" in sys.argv else "127.0.0.1"
        _spawn("pep_gateway", [sys.executable, "-m", "uvicorn", "pep_gateway.proxy:app",
                               "--host", pep_host, "--port", str(PEP_PORT)])
        started.append("pep")
    if not detector_alive:
        _spawn("ai_detector", [sys.executable, "-m", "ai_engine.detector"])
        started.append("ai_detector")
    return JSONResponse({"ok": True,
                         "message": f"Started: {', '.join(started) or 'nothing new'}. "
                                    "AI heartbeat can take up to ~60s on a slow PC."})


@app.post("/api/control/stop_services", dependencies=[Depends(_verify_control)])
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


@app.post("/api/control/traffic", dependencies=[Depends(_verify_control)])
def traffic(body: TrafficBody) -> JSONResponse:
    if _action["proc"] and _action["proc"].poll() is None:
        return JSONResponse({"ok": False,
                             "message": f"Busy: '{_action['label']}' is still running. "
                                        "Wait for it to finish."})
    if body.kind == "normal":
        args, label = [sys.executable, "-m", "simulator.normal_traffic", "8"], "normal traffic"
    elif body.kind in ("enumeration", "privilege_escalation", "slow_drip_scraping"):
        args = [sys.executable, "-m", "simulator.attack_scenarios", body.kind]
        label = f"attack: {body.kind}"
    else:
        return JSONResponse({"ok": False, "message": f"Unknown kind: {body.kind}"})
    if not port_open(PEP_PORT):
        return JSONResponse({"ok": False,
                             "message": f"PEP (port {PEP_PORT}) is not running. Click Start Services first."})
    LOGS.mkdir(parents=True, exist_ok=True)
    with (LOGS / "gui_actions.log").open("a") as log:
        _action["proc"] = subprocess.Popen(args, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
    _action["label"] = label
    return JSONResponse({"ok": True, "message": f"Started {label}."})


class PauseBody(BaseModel):
    paused: bool


@app.post("/api/control/pause_ai", dependencies=[Depends(_verify_control)])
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


atexit.register(stop_services)

if __name__ == "__main__":
    import uvicorn
    public = "--public" in sys.argv
    allow_defaults = "--allow-default-secrets" in sys.argv
    if public and USING_DEFAULT_SECRETS and not allow_defaults:
        print(
            "[gui] ERROR: Refusing --public on 0.0.0.0 with default demo secrets. "
            "Set CARTA_JWT_SECRET and CARTA_INTERNAL_SECRET, or pass --allow-default-secrets on trusted private Wi-Fi.",
            file=sys.stderr,
        )
        raise SystemExit(1)
    host = "0.0.0.0" if public else "127.0.0.1"
    print(f"[gui] CARTA-ZTA console: http://localhost:{GUI_PORT} (bind={host})")
    if public:
        print(f"[gui] LAN/phone URL:     http://{local_ip()}:{GUI_PORT} (read-only unless CARTA_GUI_TOKEN is supplied)")
    uvicorn.run(app, host=host, port=GUI_PORT)
