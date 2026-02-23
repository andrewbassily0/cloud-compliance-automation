package sehe.information_security

# Framework: SeHE
# Control ID: SC-03
# Policy Reference: Information Security Policy – §4.3
# Enforcement Mode: IaC
# Evidence Type: Cloud Provider Config / OS Config

violation if {
  system := input.systems[_]
  system.is_hie_system == true
  system.config.audit_logging.enabled == false
}
