package cloud.identity

deny contains res if {
	some r
	role := input.iam.roles[r]
	role.name == "read-only"
	role.is_privileged
	res := {
		"code": "ID-002",
		"severity": "medium",
		"control": "ZeroTrust-Identity-LeastPrivilege",
		"msg": sprintf("Role %q should not be privileged.", [role.name]),
	}
}
