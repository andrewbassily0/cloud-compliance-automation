package cloud.network

deny contains res if {
	some i
	ingress := input.network.ingress
	ingress[i].port == 22
	ingress[i].cidr == "0.0.0.0/0"
	res := {
		"code": "NET-001",
		"severity": "high",
		"control": "ZeroTrust-Network-SSH",
		"msg": sprintf("SSH open to world on port 22 (index %v).", [i]),
	}
}
