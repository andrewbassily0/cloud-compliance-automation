package ccc.network_security

# Framework: CCC
# Control ID: CCC-16
# Policy Reference: 2-4 Networks Security Management
# Enforcement Mode: IaC
# Evidence Type: Cloud Provider Config

violation if {
  ep := input.endpoints[_]
  ep.is_public == true
  ep.config.ddos_protection.enabled == false
}
