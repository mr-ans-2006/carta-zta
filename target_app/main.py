"""Protected target microservice (port 8001). It trusts the PEP: identity
arrives in X-User-Id / X-Role headers set by pep_gateway after JWT + policy.
Run: uvicorn target_app.main:app --host 127.0.0.1 --port 8001
"""
from fastapi import FastAPI, Header
from pydantic import BaseModel

app = FastAPI(title="CARTA-ZTA Target App")


class Transfer(BaseModel):
    to: str
    amount: float
    note: str = ""


@app.get("/api/public/status")
def status():
    return {"status": "ok", "service": "carta-zta-target"}


@app.get("/api/user/profile")
def profile(x_user_id: str = Header(default="anonymous"), x_role: str = Header(default="user")):
    return {"user_id": x_user_id, "role": x_role, "display_name": x_user_id.title(),
            "account_type": "savings", "region": "PK"}


@app.post("/api/user/transfer")
def transfer(body: Transfer, x_user_id: str = Header(default="anonymous")):
    if body.amount <= 0:
        return {"status": "rejected", "reason": "amount_must_be_positive"}
    return {"status": "completed", "from": x_user_id, "to": body.to,
            "amount": body.amount}


@app.get("/api/admin/secrets")
def secrets(x_user_id: str = Header(default="anonymous")):
    return {"requested_by": x_user_id, "secrets": {"db_password_hint": "stored-in-vault",
            "api_key_hint": "rotated-monthly"}}


@app.get("/health")
def health():
    return {"healthy": True}
