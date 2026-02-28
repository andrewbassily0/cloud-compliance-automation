package sehe.authentication
import future.keywords

# Framework: SeHE
# Control ID: SC-13
# Policy Reference: Authentication Policy – §7.3
# Enforcement Mode: Runtime
# Evidence Type: Authentication Logs

deny contains {"msg": "SC-13 violation detected", "metadata": {"id": "SC-13"}} if {
  auth := input.auth_logs[_]
  auth.success == true
  cred := input.credentials[auth.credential_id]
  cred.status in {"revoked", "expired"}
}
