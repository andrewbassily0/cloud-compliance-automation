package ccc.iam
import future.keywords

# Framework: CCC
# Control ID: CCC-08
# Policy Reference: 2-2 Identity and Access Management
# Enforcement Mode: IaC
# Evidence Type: Network Security Group / Firewall Rules

deny contains {"msg": "CCC-08 violation detected", "metadata": {"id": "CCC-08"}} if {
  rule := input.firewall_rules[_]
  rule.destination.is_management_console == true
  rule.source.cidr == "0.0.0.0/0"
}
