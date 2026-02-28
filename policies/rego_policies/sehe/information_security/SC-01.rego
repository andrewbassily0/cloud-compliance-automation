package sehe.information_security
import future.keywords

# Framework: SeHE
# Control ID: SC-01
# Policy Reference: Information Security Policy – §4.3
# Enforcement Mode: IaC
# Evidence Type: Cloud Provider Config / System Config

deny contains {"msg": "SC-01 violation detected", "metadata": {"id": "SC-01"}} if {
  system := input.systems[_]
  system.is_hie_system == true
  not system.config.access_control
}
