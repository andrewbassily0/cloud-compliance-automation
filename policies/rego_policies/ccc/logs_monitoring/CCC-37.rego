package ccc.logs_monitoring
import future.keywords

# Framework: CCC
# Control ID: CCC-37
# Policy Reference: 2-11 Cybersecurity Event Logs and Monitoring Management
# Enforcement Mode: Runtime
# Evidence Type: Session Manager Logs / VPN Logs

deny contains {"msg": "CCC-37 violation detected", "metadata": {"id": "CCC-37"}} if {
  session := input.remote_sessions[_]
  not session.is_logged
}
