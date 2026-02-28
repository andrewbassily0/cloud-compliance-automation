package sehe.information_security
import future.keywords

# Framework: SeHE
# Control ID: SC-05
# Policy Reference: Information Security Policy – §4.3
# Enforcement Mode: IaC
# Evidence Type: Storage Config / DB Config

deny contains {"msg": "SC-05 violation detected", "metadata": {"id": "SC-05"}} if {
  r := input.resources[_]
  r.contains_phi == true
  not r.config.integrity_protection.enabled
}
