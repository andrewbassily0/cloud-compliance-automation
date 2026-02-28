package hipaa.transmission_security
import future.keywords

# Framework: HIPAA
# Control ID: TC-12
# Policy Reference: §164.312(e)(1) – Transmission Security
# Enforcement Mode: Runtime
# Evidence Type: VPC Flow Logs / Network Traffic Analysis

insecure := {"http", "ftp", "telnet"}
deny contains {"msg": "TC-12 violation detected", "metadata": {"id": "TC-12"}} if {
  flow := input.network_flows[_]
  flow.data.contains_ephi == true
  insecure[lower(flow.protocol)]
}
