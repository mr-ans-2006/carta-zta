"""Compact invariant checks for policy, Rego, PEP, detector, GUI, and ML."""
import sys
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import joblib
import numpy as np
from fastapi.testclient import TestClient

from ai_engine.features import WindowExtractor
from ai_engine.train import hybrid_scores
from common import state_store
from common.config import INTERNAL_SECRET
from common.policy_logic import decide
from gui import server as gui_server
from pep_gateway import proxy as pep_proxy
from simulator.generate_jwt import make_token
from target_app.main import app as target_app

ROOT = Path(__file__).resolve().parent.parent


def test_policy_and_traversal() -> None:
    assert decide("anonymous", "GET", "/api/public/status", 0.99, False)["allow"]
    post_pub = decide("anonymous", "POST", "/api/public/status", 0.0, True)
    assert not post_pub["allow"] and post_pub["reason"] == "public_get_only"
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
    assert 'contains(input.path, "..")' in rego
    assert 'contains(input.path, "//")' in rego
    assert "public_get_only" in rego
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


def test_pep_gateway() -> None:
    client = TestClient(pep_proxy.app)
    token = make_token("alice", "user")
    headers = {"Authorization": f"Bearer {token}"}
    upstream_ok = MagicMock()
    upstream_ok.status_code = 200
    upstream_ok.json.return_value = {"user_id": "alice"}
    upstream_ok.content = b'{"user_id": "alice"}'
    upstream_ok.headers = {"content-type": "application/json"}

    with (
        patch.object(pep_proxy.state_store, "append_telemetry"),
        patch.object(pep_proxy._client, "post", new=AsyncMock(side_effect=RuntimeError("pdp down"))),
        patch.object(pep_proxy._client, "request", new=AsyncMock(return_value=upstream_ok)),
        patch.object(pep_proxy.state_store, "get_heartbeat", return_value={"ai_healthy": True}),
        patch.object(pep_proxy.state_store, "get_risk", return_value={"risk_score": 0.45}),
    ):
        assert client.post("/api/public/status").status_code == 401
        r_pub = client.post("/api/public/status", headers=headers)
        assert r_pub.status_code == 403 and r_pub.json()["detail"]["reason"] == "public_get_only"
        assert client.get("/api/user/profile").status_code == 401
        assert client.get("/api/user/profile", headers={"Authorization": "Bearer bad"}).status_code == 401
        assert client.post("/api/user/transfer", headers=headers, json={"to": "bob", "amount": 1}).status_code == 428

    with (
        patch.object(pep_proxy.state_store, "append_telemetry"),
        patch.object(pep_proxy._client, "post", new=AsyncMock(side_effect=RuntimeError("pdp down"))),
        patch.object(pep_proxy.state_store, "get_heartbeat", return_value={"ai_healthy": True}),
        patch.object(pep_proxy.state_store, "get_risk", return_value={"risk_score": 0.85}),
    ):
        assert client.get("/api/user/profile", headers=headers).status_code == 403

    with (
        patch.object(pep_proxy.state_store, "append_telemetry"),
        patch.object(pep_proxy._client, "post", new=AsyncMock(side_effect=RuntimeError("pdp down"))),
        patch.object(pep_proxy._client, "request", new=AsyncMock(return_value=upstream_ok)),
        patch.object(pep_proxy.state_store, "get_heartbeat", return_value={"ai_healthy": False}),
        patch.object(pep_proxy.state_store, "get_risk", return_value={"risk_score": 0.0}),
    ):
        r_ok = client.get("/api/user/profile", headers=headers)
        assert r_ok.status_code == 200
        assert "X-Policy-Latency-Ms" in r_ok.headers and "X-Risk-Score" in r_ok.headers


def test_window_extractor() -> None:
    bundle = joblib.load(ROOT / "ai_engine" / "artifacts" / "risk_models.joblib")
    win_norm = WindowExtractor()
    for i in range(10):
        win_norm.add({"ts": float(i), "endpoint": "/api/user/profile", "status": 200,
                      "method": "GET", "payload_bytes": 0})
    f_norm = win_norm.features()
    assert f_norm[3] == 0.0
    sn, _, _ = hybrid_scores(bundle, np.array([f_norm]))
    assert float(sn[0]) < 0.30, f"normal window scored too high: {sn[0]}"

    win_atk = WindowExtractor()
    for i in range(10):
        win_atk.add({"ts": 100.0 + i * 0.02, "endpoint": f"/api/admin/r{i}", "status": 403,
                     "method": "GET", "payload_bytes": 50})
    f_atk = win_atk.features()
    assert f_atk[3] > 0.50
    sa, _, _ = hybrid_scores(bundle, np.array([f_atk]))
    assert float(sa[0]) >= 0.80, f"attack window scored too low: {sa[0]}"


def test_gui_control_and_counts() -> None:
    client = TestClient(gui_server.app)
    assert client.post("/api/control/pause_ai", json={"paused": True}).status_code == 403
    r_csrf = client.post(
        "/api/control/pause_ai",
        json={"paused": True},
        headers={"X-Control-Token": gui_server._CONTROL_TOKEN, "Origin": "https://evil.example"},
    )
    assert r_csrf.status_code == 403
    with tempfile.TemporaryDirectory() as tmp:
        tf = Path(tmp) / "telemetry.jsonl"
        tf.write_text('{"decision": "allow", "ts": 1, "user_id": "alice", "endpoint": "/api/user/profile", "status": 200, "method": "GET"}\n' * 250)
        with patch.object(gui_server.state_store, "TELEMETRY", tf):
            state = client.get("/api/state").json()
            assert len(state["telemetry"]) == 200
            assert state["counts"]["total"] == 200


def main() -> None:
    test_policy_and_traversal()
    test_rego_invariants()
    test_state_store_and_target_auth()
    test_model_separation()
    test_pep_gateway()
    test_window_extractor()
    test_gui_control_and_counts()
    print("all invariant tests passed")


if __name__ == "__main__":
    main()
