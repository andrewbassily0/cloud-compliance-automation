package sehe.authentication
import future.keywords

# Framework: SeHE
# Control ID: SC-11
# Policy Reference: Authentication Policy – §7.3
# Enforcement Mode: Runtime
# Evidence Type: Authentication Logs / IdP Logs

deny contains {"msg": "SC-11 violation detected", "metadata": {"id": "SC-11"}} if {
  auth := input.auth_logs[_]
  auth.type == "remote_login"
  auth.success == true
  auth.mfa_verified == false
}
