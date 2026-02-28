package sehe.information_security
import future.keywords

# Framework: SeHE
# Control ID: SC-07
# Policy Reference: Information Security Policy – §4.3
# Enforcement Mode: IaC
# Evidence Type: Cloud Provider Config / Network Config

deny contains {"msg": "SC-07 violation detected", "metadata": {"id": "SC-07"}} if {
  system := input.systems[_]
  system.is_hie_system == true
  not system.config.intrusion_detection.enabled
}
