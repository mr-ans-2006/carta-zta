package zta.authz

import rego.v1

# Input: {role, method, path, risk, ai_healthy}
# Output mirrors common/policy_logic.decide exactly.

default decision := {"allow": false, "action": "deny", "reason": "default_deny"}

method := upper(input.method)

is_public if input.path == "/api/public"
is_public if startswith(input.path, "/api/public/")

is_admin if input.path == "/api/admin"
is_admin if startswith(input.path, "/api/admin/")

is_user if input.path == "/api/user"
is_user if startswith(input.path, "/api/user/")

is_write if method in {"POST", "PUT", "PATCH", "DELETE"}

is_admin_or_write if is_admin
is_admin_or_write if is_write

has_unsafe_path if contains(input.path, "..")
has_unsafe_path if contains(input.path, "//")

decision := {"allow": false, "action": "deny", "reason": "invalid_path"} if {
	has_unsafe_path
} else := {"allow": true, "action": "allow", "reason": "public_route"} if {
	is_public
	method == "GET"
} else := {"allow": false, "action": "deny", "reason": "public_get_only"} if {
	is_public
} else := {"allow": false, "action": "deny", "reason": "unknown_route_default_deny"} if {
	not is_admin
	not is_user
} else := {"allow": false, "action": "deny", "reason": "rbac_admin_required"} if {
	is_admin
	input.role != "admin"
} else := {"allow": false, "action": "deny", "reason": "rbac_user_required"} if {
	is_user
	not input.role in {"user", "admin"}
} else := {"allow": true, "action": "allow", "reason": "failsafe_get_allowed"} if {
	not input.ai_healthy
	method == "GET"
	not is_admin
} else := {"allow": false, "action": "deny", "reason": "failsafe_write_or_admin_denied"} if {
	not input.ai_healthy
} else := {"allow": false, "action": "deny", "reason": "risk_critical_deny_all"} if {
	input.risk >= 0.80
} else := {"allow": false, "action": "deny", "reason": "risk_high_deny_write_admin"} if {
	input.risk >= 0.60
	is_admin_or_write
} else := {"allow": true, "action": "allow", "reason": "risk_high_get_allowed"} if {
	input.risk >= 0.60
} else := {"allow": false, "action": "step_up", "reason": "risk_elevated_step_up_write"} if {
	input.risk >= 0.30
	is_write
} else := {"allow": true, "action": "allow", "reason": "risk_elevated_get_allowed"} if {
	input.risk >= 0.30
} else := {"allow": true, "action": "allow", "reason": "risk_low_allow"}
