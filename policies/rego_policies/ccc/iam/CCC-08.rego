package ccc.iam

# Framework: CCC
# Control ID: CCC-08
# Policy Reference: 2-2 Identity and Access Management
# Enforcement Mode: IaC
# Evidence Type: Network Security Group / Firewall Rules

violation if {
  rule := input.firewall_rules[_]
  rule.destination.is_management_console == true
  rule.source.cidr == "0.0.0.0/0"
}
