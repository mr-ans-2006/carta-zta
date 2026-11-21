package zta.authz

import rego.v1

# Input: {role, method, path, risk, ai_healthy}
# Output mirrors common/policy_logic.decide exactly.

default result := {"allow": false, "action": "deny", "reason": "default_deny"}

is_public if startswith(input.path, "/api/public")
is_admin if startswith(input.path, "/api/admin")
is_write if input.method in {"POST", "PUT", "PATCH", "DELETE"}

rbac_ok if {
	is_admin
	input.role == "admin"
} else if {
	startswith(input.path, "/api/user")
	input.role in {"user", "admin"}
} else if {
	is_public
} else := false

result := {"allow": true, "action": "allow", "reason": "public_route"} if {
	is_public
} else := {"allow": false, "action": "deny", "reason": "rbac_admin_required"} if {
	is_admin
	input.role != "admin"
} else := {"allow": false, "action": "deny", "reason": "rbac_user_required"} if {
	startswith(input.path, "/api/user")
	not input.role in {"user", "admin"}
} else := {"allow": true, "action": "allow", "reason": "failsafe_get_allowed"} if {
	not input.ai_healthy
	input.method == "GET"
} else := {"allow": false, "action": "deny", "reason": "failsafe_write_denied"} if {
	not input.ai_healthy
} else := {"allow": false, "action": "deny", "reason": "risk_critical_deny_all"} if {
	input.risk >= 0.80
} else := {"allow": false, "action": "deny", "reason": "risk_high_deny_write_admin"} if {
	input.risk >= 0.60
	(is_admin; is_write)
} else := {"allow": true, "action": "allow", "reason": "risk_high_get_allowed"} if {
	input.risk >= 0.60
} else := {"allow": false, "action": "step_up", "reason": "risk_elevated_step_up_write"} if {
	input.risk >= 0.30
	is_write
} else := {"allow": true, "action": "allow", "reason": "risk_elevated_get_allowed"} if {
	input.risk >= 0.30
} else := {"allow": true, "action": "allow", "reason": "risk_low_allow"}
