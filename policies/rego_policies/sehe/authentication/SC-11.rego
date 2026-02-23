package sehe.authentication

# Framework: SeHE
# Control ID: SC-11
# Policy Reference: Authentication Policy – §7.3
# Enforcement Mode: Runtime
# Evidence Type: Authentication Logs / IdP Logs

violation if {
  auth := input.auth_logs[_]
  auth.type == "remote_login"
  auth.success == true
  auth.mfa_verified == false
}
