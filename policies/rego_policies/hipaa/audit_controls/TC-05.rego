package hipaa.audit_controls
import future.keywords

# Framework: HIPAA
# Control ID: TC-05
# Policy Reference: §164.312(b) – Audit Controls (Logging Enabled)
# Enforcement Mode: IaC
# Evidence Type: Cloud Provider Config / OS Config

deny contains {"msg": "TC-05 violation detected", "metadata": {"id": "TC-05"}} if {
  system := input.systems[_]
  system.contains_ephi == true
  system.config.audit_logging.enabled == false
}
