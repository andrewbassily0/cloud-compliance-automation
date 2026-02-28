package sehe.authentication
import future.keywords

# Framework: SeHE
# Control ID: SC-10
# Policy Reference: Authentication Policy – §7.3
# Enforcement Mode: Runtime
# Evidence Type: Network Traffic Analysis / Connection Logs

deny contains {"msg": "SC-10 violation detected", "metadata": {"id": "SC-10"}} if {
  conn := input.connections[_]
  conn.source.is_hie_node == true
  conn.destination.is_hie_node == true
  conn.tls.enforced == false
}
