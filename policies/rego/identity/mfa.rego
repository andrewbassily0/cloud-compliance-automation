package cloud.identity

deny contains res if {
	some r
	role := input.iam.roles[r]
	role.is_privileged
	not role.mfa_enforced
	res := {
		"code": "ID-001",
		"severity": "high",
		"control": "ZeroTrust-Identity-MFA",
		"msg": sprintf("Privileged role %q without MFA enforcement.", [role.name]),
	}
}
