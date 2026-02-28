package sehe.information_security
import future.keywords

# Framework: SeHE
# Control ID: SC-06
# Policy Reference: Information Security Policy – §4.3
# Enforcement Mode: Runtime
# Evidence Type: Network Traffic Analysis

deny contains {"msg": "SC-06 violation detected", "metadata": {"id": "SC-06"}} if {
  flow := input.network_flows[_]
  flow.data.contains_phi == true
  flow.encryption.enabled == false
}
