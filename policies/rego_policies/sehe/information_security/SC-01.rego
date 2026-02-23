package sehe.information_security

# Framework: SeHE
# Control ID: SC-01
# Policy Reference: Information Security Policy – §4.3
# Enforcement Mode: IaC
# Evidence Type: Cloud Provider Config / System Config

violation if {
  system := input.systems[_]
  system.is_hie_system == true
  not system.config.access_control
}
