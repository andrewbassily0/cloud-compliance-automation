package ccc.network_security
import future.keywords

# Framework: CCC
# Control ID: CCC-14
# Policy Reference: 2-4 Networks Security Management
# Enforcement Mode: IaC
# Evidence Type: Cloud Provider Network Config

deny contains {"msg": "CCC-14 violation detected", "metadata": {"id": "CCC-14"}} if {
  group := input.security_groups[_]
  group.default_inbound_policy != "deny"
}
