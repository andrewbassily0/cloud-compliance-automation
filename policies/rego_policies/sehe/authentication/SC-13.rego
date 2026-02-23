package sehe.authentication

# Framework: SeHE
# Control ID: SC-13
# Policy Reference: Authentication Policy – §7.3
# Enforcement Mode: Runtime
# Evidence Type: Authentication Logs

violation if {
  auth := input.auth_logs[_]
  auth.success == true
  cred := input.credentials[auth.credential_id]
  cred.status in {"revoked", "expired"}
}
