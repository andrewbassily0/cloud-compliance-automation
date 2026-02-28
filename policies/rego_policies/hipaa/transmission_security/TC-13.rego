package hipaa.transmission_security
import future.keywords

# Framework: HIPAA
# Control ID: TC-13
# Policy Reference: §164.312(e)(2)(i) – Integrity Controls
# Enforcement Mode: Runtime
# Evidence Type: Network Traffic Analysis

deny contains {"msg": "TC-13 violation detected", "metadata": {"id": "TC-13"}} if {
  flow := input.network_flows[_]
  flow.data.contains_ephi == true
  not flow.protocol.provides_integrity
}
