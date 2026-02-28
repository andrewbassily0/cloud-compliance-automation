package ccc.network_security
import future.keywords

# Framework: CCC
# Control ID: CCC-13
# Policy Reference: 2-4 Networks Security Management
# Enforcement Mode: IaC
# Evidence Type: Cloud Provider Network Config

mgmt_ports := {22, 3389}
deny contains {"msg": "CCC-13 violation detected", "metadata": {"id": "CCC-13"}} if {
  rule := input.firewall_rules[_]
  rule.source_cidr == "0.0.0.0/0"
  mgmt_ports[rule.ports[_]]
}
