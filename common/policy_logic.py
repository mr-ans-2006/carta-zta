"""Deterministic tiered Zero-Trust policy logic.

This single function is the reference implementation. policy.rego encodes
exactly the same rules for OPA, and policy_engine/pdp_fallback.py serves this
function over the OPA-compatible HTTP interface when the opa binary is absent.
"""


import posixpath
import re

from common.config import RISK_DENY_ALL, RISK_DENY_WRITE, RISK_STEP_UP


def normalize_api_path(path: str) -> str:
    collapsed = re.sub(r"/+", "/", path or "/")
    return posixpath.normpath(collapsed)


def decide(role: str, method: str, path: str, risk: float, ai_healthy: bool) -> dict:
    method = method.upper()
    path = normalize_api_path(path)
    is_public = path == "/api/public" or path.startswith("/api/public/")
    is_admin = path == "/api/admin" or path.startswith("/api/admin/")
    is_user = path == "/api/user" or path.startswith("/api/user/")
    is_write = method in ("POST", "PUT", "PATCH", "DELETE")

    if is_public:
        if method == "GET":
            return {"allow": True, "action": "allow", "reason": "public_route"}
        return {"allow": False, "action": "deny", "reason": "public_get_only"}

    if not (is_admin or is_user):
        return {"allow": False, "action": "deny", "reason": "unknown_route_default_deny"}

    # RBAC first: admin routes require admin, user routes require user/admin.
    if is_admin and role != "admin":
        return {"allow": False, "action": "deny", "reason": "rbac_admin_required"}
    if is_user and role not in ("user", "admin"):
        return {"allow": False, "action": "deny", "reason": "rbac_user_required"}

    # Fail-safe baseline when the AI engine is unhealthy: GET allowed for
    # non-admin valid RBAC, every write and admin route denied.
    if not ai_healthy:
        if method == "GET" and not is_admin:
            return {"allow": True, "action": "allow", "reason": "failsafe_get_allowed"}
        return {"allow": False, "action": "deny", "reason": "failsafe_write_or_admin_denied"}

    if risk >= RISK_DENY_ALL:
        return {"allow": False, "action": "deny", "reason": "risk_critical_deny_all"}
    if risk >= RISK_DENY_WRITE:
        if is_admin or is_write:
            return {"allow": False, "action": "deny", "reason": "risk_high_deny_write_admin"}
        return {"allow": True, "action": "allow", "reason": "risk_high_get_allowed"}
    if risk >= RISK_STEP_UP:
        if is_write:
            return {"allow": False, "action": "step_up", "reason": "risk_elevated_step_up_write"}
        return {"allow": True, "action": "allow", "reason": "risk_elevated_get_allowed"}
    return {"allow": True, "action": "allow", "reason": "risk_low_allow"}
