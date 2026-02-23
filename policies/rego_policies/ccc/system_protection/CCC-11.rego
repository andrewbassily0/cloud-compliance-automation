package ccc.system_protection

# Framework: CCC
# Control ID: CCC-11
# Policy Reference: 2-3 Information System Protection
# Enforcement Mode: IaC
# Evidence Type: VPC Config / IAM Policies / NSG

violation if {
  rule := input.network_rules[_]
  rule.source_tenant != rule.dest_tenant
}
