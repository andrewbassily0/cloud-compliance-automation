package sehe.information_security

# Framework: SeHE
# Control ID: SC-07
# Policy Reference: Information Security Policy – §4.3
# Enforcement Mode: IaC
# Evidence Type: Cloud Provider Config / Network Config

violation if {
  system := input.systems[_]
  system.is_hie_system == true
  not system.config.intrusion_detection.enabled
}
