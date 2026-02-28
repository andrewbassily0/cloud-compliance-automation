package sehe.information_security
import future.keywords

# Framework: SeHE
# Control ID: SC-03
# Policy Reference: Information Security Policy – §4.3
# Enforcement Mode: IaC
# Evidence Type: Cloud Provider Config / OS Config

deny contains {"msg": "SC-03 violation detected", "metadata": {"id": "SC-03"}} if {
  system := input.systems[_]
  system.is_hie_system == true
  system.config.audit_logging.enabled == false
}
