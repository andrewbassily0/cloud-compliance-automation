package ccc.iam
import future.keywords

# Framework: CCC
# Control ID: CCC-05
# Policy Reference: 2-2 Identity and Access Management
# Enforcement Mode: IaC
# Evidence Type: Cloud Provider IAM Config

deny contains {"msg": "CCC-05 violation detected", "metadata": {"id": "CCC-05"}} if {
  policy := input.iam_policies[_]
  stmt := policy.statements[_]
  stmt.effect == "Allow"
  stmt.action == "*"
}
