package ccc.iam

# Framework: CCC
# Control ID: CCC-05
# Policy Reference: 2-2 Identity and Access Management
# Enforcement Mode: IaC
# Evidence Type: Cloud Provider IAM Config

violation if {
  policy := input.iam_policies[_]
  stmt := policy.statements[_]
  stmt.effect == "Allow"
  stmt.action == "*"
}
