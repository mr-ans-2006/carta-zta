"""Compact invariant checks for policy, Rego, state store, target auth, and ML."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import joblib
import numpy as np
from fastapi.testclient import TestClient

from ai_engine.train import hybrid_scores
from common import state_store
from common.config import INTERNAL_SECRET
from common.policy_logic import decide
from target_app.main import app as target_app

ROOT = Path(__file__).resolve().parent.parent


def test_policy_and_traversal() -> None:
    assert decide("anonymous", "GET", "/api/public/status", 0.99, False)["allow"]
    assert not decide("user", "GET", "/api/public/../admin/secrets", 0.0, True)["allow"]
    assert not decide("user", "GET", "/api//admin/secrets", 0.0, True)["allow"]
    assert decide("admin", "GET", "/api/unknown/route", 0.0, True)["reason"] == "unknown_route_default_deny"
    assert decide("user", "GET", "/api/admin/secrets", 0.0, True)["reason"] == "rbac_admin_required"
    assert decide("user", "POST", "/api/user/transfer", 0.45, True)["action"] == "step_up"
    assert not decide("user", "POST", "/api/user/transfer", 0.65, True)["allow"]
    assert decide("user", "GET", "/api/user/profile", 0.65, True)["allow"]
    assert not decide("user", "GET", "/api/user/profile", 0.85, True)["allow"]
    # Fail-safe: user GET allowed, writes and admin routes denied.
    assert decide("user", "GET", "/api/user/profile", 0.0, False)["allow"]
    assert not decide("user", "POST", "/api/user/transfer", 0.0, False)["allow"]
    assert not decide("admin", "GET", "/api/admin/secrets", 0.0, False)["allow"]


def test_rego_invariants() -> None:
    rego = (ROOT / "policy_engine" / "policy.rego").read_text()
    assert "default decision :=" in rego
    assert "is_admin_or_write if is_admin" in rego
    assert "is_admin_or_write if is_write" in rego
    assert "rbac_ok" not in rego
    assert "(is_admin; is_write)" not in rego


def test_state_store_and_target_auth() -> None:
    safe = state_store._safe_id("../../etc/passwd")
    assert ".." not in safe and "/" not in safe and "\\" not in safe
    client = TestClient(target_app)
    assert client.get("/api/public/status").status_code == 200
    assert client.get("/api/user/profile").status_code == 403
    assert client.get("/api/admin/secrets", headers={"X-PEP-Secret": "wrong"}).status_code == 403
    assert client.get("/api/user/profile", headers={"X-PEP-Secret": INTERNAL_SECRET}).status_code == 200


def test_model_separation() -> None:
    bundle = joblib.load(ROOT / "ai_engine" / "artifacts" / "risk_models.joblib")
    normal_vec = np.array([[0.9, 0.0, 0.0, 0.0, 0.0], [1.1, 0.72, 0.002, 0.0, 0.20]])
    attack_vec = np.array([[15.0, 0.9, 0.03, 0.5, 0.1], [1.6, 0.0, 0.90, 0.0, 0.0]])
    sn, _, _ = hybrid_scores(bundle, normal_vec)
    sa, _, _ = hybrid_scores(bundle, attack_vec)
    assert np.all(sn < 0.30), f"normal vectors scored too high: {sn}"
    assert np.all(sa >= 0.80), f"attack vectors scored too low: {sa}"


def main() -> None:
    test_policy_and_traversal()
    test_rego_invariants()
    test_state_store_and_target_auth()
    test_model_separation()
    print("all invariant tests passed")


if __name__ == "__main__":
    main()
