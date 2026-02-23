package sehe.information_security

# Framework: SeHE
# Control ID: SC-05
# Policy Reference: Information Security Policy – §4.3
# Enforcement Mode: IaC
# Evidence Type: Storage Config / DB Config

violation if {
  r := input.resources[_]
  r.contains_phi == true
  not r.config.integrity_protection.enabled
}
