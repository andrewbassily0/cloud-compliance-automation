package hipaa.transmission_security

# Framework: HIPAA
# Control ID: TC-12
# Policy Reference: §164.312(e)(1) – Transmission Security
# Enforcement Mode: Runtime
# Evidence Type: VPC Flow Logs / Network Traffic Analysis

insecure := {"http", "ftp", "telnet"}
violation if {
  flow := input.network_flows[_]
  flow.data.contains_ephi == true
  insecure[lower(flow.protocol)]
}
