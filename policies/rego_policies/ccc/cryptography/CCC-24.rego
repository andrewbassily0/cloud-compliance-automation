package ccc.cryptography
import future.keywords

# Framework: CCC
# Control ID: CCC-24
# Policy Reference: 2-7 Cryptography
# Enforcement Mode: Runtime
# Evidence Type: Network Traffic Analysis

deny contains {"msg": "CCC-24 violation detected", "metadata": {"id": "CCC-24"}} if {
  flow := input.network_flows[_]
  flow.data.is_sensitive == true
  flow.encryption.enabled == false
}
