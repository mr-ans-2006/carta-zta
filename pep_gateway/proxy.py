"""Policy Enforcement Point (port 8000).

Synchronous path: verify JWT -> read PRE-COMPUTED risk from the state store
-> query PDP -> enforce. ML inference never happens here. Telemetry is
appended asynchronously after the decision, so inference latency is fully
decoupled from request latency.
Run: uvicorn pep_gateway.proxy:app --host 127.0.0.1 --port 8000
"""
import asyncio
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import httpx
import jwt as pyjwt
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from common import state_store
from common.config import JWT_ALG, JWT_SECRET, PDP_URL, TARGET_URL
from common.policy_logic import decide as local_decide

app = FastAPI(title="CARTA-ZTA PEP Gateway")
_client = httpx.AsyncClient(timeout=5.0, trust_env=False)


async def query_pdp(role, method, path, risk, ai_healthy):
    """Query PDP; on any PDP failure apply the identical local logic so the
    enforcement semantics never change."""
    started = time.perf_counter()
    try:
        r = await _client.post(
            f"{PDP_URL}/v1/data/zta/authz/decision",
            json={"input": {"role": role, "method": method, "path": path,
                            "risk": risk, "ai_healthy": ai_healthy}},
            timeout=0.5)
        r.raise_for_status()
        result = r.json()["result"]
        # OPA wraps our object; the fallback returns it directly. Normalise:
        if isinstance(result, dict) and "result" in result:
            result = result["result"]
        return result, (time.perf_counter() - started) * 1000.0
    except Exception:
        return local_decide(role, method, path, risk, ai_healthy), \
            (time.perf_counter() - started) * 1000.0


@app.get("/health")
async def health():
    return {"healthy": True, "service": "pep", "state_backend": state_store.BACKEND}


@app.api_route("/api/{full_path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
async def gateway(full_path: str, request: Request):
    path = "/api/" + full_path
    method = request.method
    body = await request.body()
    user_id, role = "anonymous", "anonymous"

    if not path.startswith("/api/public"):
        auth = request.headers.get("authorization", "")
        if not auth.startswith("Bearer "):
            decision = {"allow": False, "action": "deny", "reason": "missing_token"}
            return JSONResponse(status_code=401, content={"detail": decision})
        try:
            claims = pyjwt.decode(auth[7:], JWT_SECRET, algorithms=[JWT_ALG])
            user_id, role = claims["sub"], claims.get("role", "user")
        except Exception:
            return JSONResponse(status_code=401,
                                content={"detail": {"allow": False, "action": "deny",
                                                    "reason": "invalid_token"}})

    risk_entry = state_store.get_risk(user_id) if user_id != "anonymous" else {"risk_score": 0.0}
    risk = float(risk_entry.get("risk_score", 0.0))
    ai_healthy = bool(state_store.get_heartbeat().get("ai_healthy", False))

    decision, policy_ms = await query_pdp(role, method, path, risk, ai_healthy)

    status_for_telemetry = 200
    if not decision["allow"]:
        status_for_telemetry = 428 if decision["action"] == "step_up" else 403
        response = JSONResponse(status_code=status_for_telemetry,
                                content={"detail": decision, "risk_score": risk,
                                         "ai_healthy": ai_healthy})
    else:
        try:
            upstream = await _client.request(
                method, f"{TARGET_URL}{path}",
                params=dict(request.query_params), content=body,
                headers={"X-User-Id": user_id, "X-Role": role,
                         "Content-Type": request.headers.get("content-type", "application/json")})
            status_for_telemetry = upstream.status_code
            response = JSONResponse(status_code=upstream.status_code,
                                    content=upstream.json())
        except Exception:
            status_for_telemetry = 502
            response = JSONResponse(status_code=502, content={"detail": "upstream_unavailable"})
    response.headers["X-Policy-Latency-Ms"] = f"{policy_ms:.3f}"
    response.headers["X-Risk-Score"] = f"{risk:.3f}"

    event = {"ts": time.time(), "user_id": user_id, "role": role, "method": method,
             "endpoint": path, "status": status_for_telemetry,
             "payload_bytes": len(body) + len(str(request.url.query)),
             "decision": decision["action"]}
    # Asynchronous telemetry push: fire-and-forget, never on the critical path.
    asyncio.create_task(asyncio.to_thread(state_store.append_telemetry, event))
    return response
