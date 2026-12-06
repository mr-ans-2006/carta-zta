"""State store under runtime_state/ with Redis availability probe.

shortcut: JSON file store only (no redis-py client), upgrade to redis-py for multi-host deployment
"""
import json
import os
import re
import threading
import time
from pathlib import Path

from common.config import HEARTBEAT_TTL_SECONDS

ROOT = Path(__file__).resolve().parent.parent
RUNTIME = ROOT / "runtime_state"
RISK_DIR = RUNTIME / "risk"
TELEMETRY = RUNTIME / "telemetry.jsonl"
HEARTBEAT = RUNTIME / "heartbeat.json"
MAX_TELEMETRY_BYTES = 5 * 1024 * 1024
_lock = threading.Lock()


BACKEND = "json-file-fallback"


def _safe_id(user_id: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", str(user_id or "anonymous")).lstrip(".")
    if not cleaned or ".." in cleaned:
        return "invalid_user"
    return cleaned


def _atomic_write(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data))
    # Windows: os.replace can fail briefly while another process reads the target.
    for _ in range(20):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            time.sleep(0.05)
    try:
        path.write_text(json.dumps(data))
    finally:
        tmp.unlink(missing_ok=True)


def set_risk(user_id: str, risk: float, top_features: list, raw_score: float) -> None:
    safe = _safe_id(user_id)
    with _lock:
        _atomic_write(RISK_DIR / f"{safe}.json", {
            "user_id": user_id, "risk_score": round(float(risk), 4),
            "raw_score": round(float(raw_score), 4),
            "top_features": top_features, "updated_at": time.time(),
            "backend": BACKEND,
        })


def get_risk(user_id: str) -> dict:
    p = RISK_DIR / f"{_safe_id(user_id)}.json"
    if not p.exists():
        return {"user_id": user_id, "risk_score": 0.0, "top_features": [], "updated_at": 0}
    try:
        return json.loads(p.read_text())
    except (json.JSONDecodeError, OSError):
        return {"user_id": user_id, "risk_score": 0.0, "top_features": [], "updated_at": 0}


def set_heartbeat(healthy: bool, attribution_method: str = "") -> None:
    payload = {"ai_healthy": bool(healthy), "timestamp": time.time(), "backend": BACKEND}
    if attribution_method:
        payload["attribution_method"] = attribution_method
    _atomic_write(HEARTBEAT, payload)


def get_heartbeat(ttl: float = HEARTBEAT_TTL_SECONDS) -> dict:
    if not HEARTBEAT.exists():
        return {"ai_healthy": False, "timestamp": 0}
    try:
        hb = json.loads(HEARTBEAT.read_text())
    except (json.JSONDecodeError, OSError):
        return {"ai_healthy": False, "timestamp": 0}
    if time.time() - float(hb.get("timestamp", 0)) > ttl:
        hb = dict(hb)
        hb["ai_healthy"] = False
        hb["expired"] = True
    return hb


def append_telemetry(event: dict) -> None:
    RUNTIME.mkdir(parents=True, exist_ok=True)
    with _lock:
        if TELEMETRY.exists() and TELEMETRY.stat().st_size > MAX_TELEMETRY_BYTES:
            lines = TELEMETRY.read_text(encoding="utf-8", errors="replace").splitlines()[-400:]
            TELEMETRY.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        with TELEMETRY.open("a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")


def reset_runtime() -> None:
    RUNTIME.mkdir(parents=True, exist_ok=True)
    RISK_DIR.mkdir(parents=True, exist_ok=True)
    if TELEMETRY.exists():
        TELEMETRY.write_text("")
    for p in RISK_DIR.glob("*.json"):
        p.unlink()
