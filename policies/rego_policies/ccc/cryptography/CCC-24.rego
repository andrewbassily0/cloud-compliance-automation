package ccc.cryptography

# Framework: CCC
# Control ID: CCC-24
# Policy Reference: 2-7 Cryptography
# Enforcement Mode: Runtime
# Evidence Type: Network Traffic Analysis

violation if {
  flow := input.network_flows[_]
  flow.data.is_sensitive == true
  flow.encryption.enabled == false
}
