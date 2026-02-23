package ccc.network_security

# Framework: CCC
# Control ID: CCC-13
# Policy Reference: 2-4 Networks Security Management
# Enforcement Mode: IaC
# Evidence Type: Cloud Provider Network Config

mgmt_ports := {22, 3389}
violation if {
  rule := input.firewall_rules[_]
  rule.source_cidr == "0.0.0.0/0"
  mgmt_ports[rule.ports[_]]
}
