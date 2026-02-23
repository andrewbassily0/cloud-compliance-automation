package hipaa.transmission_security

# Framework: HIPAA
# Control ID: TC-14
# Policy Reference: §164.312(e)(2)(ii) – Encryption
# Enforcement Mode: Runtime
# Evidence Type: VPC Flow Logs / Network Traffic Analysis

violation if {
  flow := input.network_flows[_]
  flow.data.contains_ephi == true
  flow.encryption.enabled == false
}
