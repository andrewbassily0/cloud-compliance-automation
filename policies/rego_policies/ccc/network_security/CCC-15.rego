package ccc.network_security

# Framework: CCC
# Control ID: CCC-15
# Policy Reference: 2-4 Networks Security Management
# Enforcement Mode: IaC
# Evidence Type: Cloud Provider Network Config

trust := {"dev": 1, "test": 2, "prod": 3}
violation if {
  rule := input.network_rules[_]
  trust[rule.source_zone] < trust[rule.dest_zone]
}
