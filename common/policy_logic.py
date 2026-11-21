"""Deterministic tiered Zero-Trust policy logic.

This single function is the reference implementation. policy.rego encodes
exactly the same rules for OPA, and policy_engine/pdp_fallback.py serves this
function over the OPA-compatible HTTP interface when the opa binary is absent.
"""


def decide(role: str, method: str, path: str, risk: float, ai_healthy: bool) -> dict:
    method = method.upper()
    is_public = path.startswith("/api/public")
    is_admin = path.startswith("/api/admin")
    is_write = method in ("POST", "PUT", "PATCH", "DELETE")

    if is_public:
        return {"allow": True, "action": "allow", "reason": "public_route"}

    # RBAC first: admin routes require admin, user routes require user/admin.
    if is_admin and role != "admin":
        return {"allow": False, "action": "deny", "reason": "rbac_admin_required"}
    if path.startswith("/api/user") and role not in ("user", "admin"):
        return {"allow": False, "action": "deny", "reason": "rbac_user_required"}

    # Fail-safe baseline when the AI engine is unhealthy: GET allowed for
    # valid RBAC, every write/admin-mutation denied.
    if not ai_healthy:
        if method == "GET":
            return {"allow": True, "action": "allow", "reason": "failsafe_get_allowed"}
        return {"allow": False, "action": "deny", "reason": "failsafe_write_denied"}

    if risk >= 0.80:
        return {"allow": False, "action": "deny", "reason": "risk_critical_deny_all"}
    if risk >= 0.60:
        if is_admin or is_write:
            return {"allow": False, "action": "deny", "reason": "risk_high_deny_write_admin"}
        return {"allow": True, "action": "allow", "reason": "risk_high_get_allowed"}
    if risk >= 0.30:
        if is_write:
            return {"allow": False, "action": "step_up", "reason": "risk_elevated_step_up_write"}
        return {"allow": True, "action": "allow", "reason": "risk_elevated_get_allowed"}
    return {"allow": True, "action": "allow", "reason": "risk_low_allow"}
