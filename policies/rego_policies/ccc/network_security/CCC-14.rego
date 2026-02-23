package ccc.network_security

# Framework: CCC
# Control ID: CCC-14
# Policy Reference: 2-4 Networks Security Management
# Enforcement Mode: IaC
# Evidence Type: Cloud Provider Network Config

violation if {
  group := input.security_groups[_]
  group.default_inbound_policy != "deny"
}
