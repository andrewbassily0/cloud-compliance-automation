package hipaa.transmission_security

# Framework: HIPAA
# Control ID: TC-13
# Policy Reference: §164.312(e)(2)(i) – Integrity Controls
# Enforcement Mode: Runtime
# Evidence Type: Network Traffic Analysis

violation if {
  flow := input.network_flows[_]
  flow.data.contains_ephi == true
  not flow.protocol.provides_integrity
}
