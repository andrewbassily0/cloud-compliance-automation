package ccc.system_protection
import future.keywords

# Framework: CCC
# Control ID: CCC-11
# Policy Reference: 2-3 Information System Protection
# Enforcement Mode: IaC
# Evidence Type: VPC Config / IAM Policies / NSG

deny contains {"msg": "CCC-11 violation detected", "metadata": {"id": "CCC-11"}} if {
  rule := input.network_rules[_]
  rule.source_tenant != rule.dest_tenant
}
