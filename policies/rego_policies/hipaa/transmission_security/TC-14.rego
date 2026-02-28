package hipaa.transmission_security
import future.keywords

# Framework: HIPAA
# Control ID: TC-14
# Policy Reference: §164.312(e)(2)(ii) – Encryption
# Enforcement Mode: Runtime
# Evidence Type: VPC Flow Logs / Network Traffic Analysis

deny contains {"msg": "TC-14 violation detected", "metadata": {"id": "TC-14"}} if {
  flow := input.network_flows[_]
  flow.data.contains_ephi == true
  flow.encryption.enabled == false
}
