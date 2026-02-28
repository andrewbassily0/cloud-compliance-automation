package ccc.network_security
import future.keywords

# Framework: CCC
# Control ID: CCC-17
# Policy Reference: 2-4 Networks Security Management
# Enforcement Mode: IaC
# Evidence Type: VPC Config / Routing Tables

deny contains {"msg": "CCC-17 violation detected", "metadata": {"id": "CCC-17"}} if {
  route := input.routes[_]
  route.source.network_type == "delivery"
  route.destination.network_type == "management"
}
