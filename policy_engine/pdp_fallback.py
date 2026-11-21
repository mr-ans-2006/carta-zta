"""Deterministic Python PDP fallback (port 8181).

Serves the OPA-compatible decision interface when the opa binary is absent.
Logic is common.policy_logic.decide — identical to policy.rego.
Run: uvicorn policy_engine.pdp_fallback:app --host 127.0.0.1 --port 8181
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi import FastAPI
from pydantic import BaseModel

from common.policy_logic import decide

app = FastAPI(title="CARTA-ZTA PDP Fallback")


class Input(BaseModel):
    role: str = "anonymous"
    method: str = "GET"
    path: str = "/"
    risk: float = 0.0
    ai_healthy: bool = False


class Envelope(BaseModel):
    input: Input


@app.post("/v1/data/zta/authz/decision")
def decision(env: Envelope):
    r = decide(env.input.role, env.input.method, env.input.path,
               env.input.risk, env.input.ai_healthy)
    return {"result": r}


@app.get("/health")
def health():
    return {"healthy": True, "engine": "python-pdp-fallback"}
