"""Protected target microservice (port 8001). It trusts the PEP via
a shared internal secret (X-PEP-Secret) and reads X-User-Id / X-Role headers.
Run: uvicorn target_app.main:app --host 127.0.0.1 --port 8001
"""
import hmac
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

from common.config import INTERNAL_SECRET

app = FastAPI(title="CARTA-ZTA Target App")


def verify_pep(x_pep_secret: str = Header(default="")) -> None:
    if not hmac.compare_digest(x_pep_secret, INTERNAL_SECRET):
        raise HTTPException(status_code=403, detail="direct_access_forbidden")


class Transfer(BaseModel):
    to: str
    amount: float
    note: str = ""


@app.get("/api/public/status")
def status():
    return {"status": "ok", "service": "carta-zta-target"}


@app.get("/api/user/profile", dependencies=[Depends(verify_pep)])
def profile(x_user_id: str = Header(default="anonymous"), x_role: str = Header(default="user")):
    return {"user_id": x_user_id, "role": x_role, "display_name": x_user_id.title(),
            "account_type": "savings", "region": "PK"}


@app.post("/api/user/transfer", dependencies=[Depends(verify_pep)])
def transfer(body: Transfer, x_user_id: str = Header(default="anonymous")):
    if body.amount <= 0:
        return {"status": "rejected", "reason": "amount_must_be_positive"}
    return {"status": "completed", "from": x_user_id, "to": body.to,
            "amount": body.amount}


@app.get("/api/admin/secrets", dependencies=[Depends(verify_pep)])
def secrets(x_user_id: str = Header(default="anonymous")):
    return {"requested_by": x_user_id, "secrets": {"db_password_hint": "stored-in-vault",
            "api_key_hint": "rotated-monthly"}}


@app.get("/health")
def health():
    return {"healthy": True}
