package ccc.iam
import future.keywords

# Framework: CCC
# Control ID: CCC-04
# Policy Reference: 2-2 Identity and Access Management
# Enforcement Mode: Runtime
# Evidence Type: Authentication Logs / IdP Logs

deny contains {"msg": "CCC-04 violation detected", "metadata": {"id": "CCC-04"}} if {
  auth := input.auth_logs[_]
  auth.success == true
  auth.user.is_privileged == true
  auth.mfa_verified == false
}
