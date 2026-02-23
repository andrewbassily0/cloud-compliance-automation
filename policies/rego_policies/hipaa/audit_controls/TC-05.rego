package hipaa.audit_controls

# Framework: HIPAA
# Control ID: TC-05
# Policy Reference: §164.312(b) – Audit Controls (Logging Enabled)
# Enforcement Mode: IaC
# Evidence Type: Cloud Provider Config / OS Config

violation if {
  system := input.systems[_]
  system.contains_ephi == true
  system.config.audit_logging.enabled == false
}
