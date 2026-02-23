package ccc.network_security

# Framework: CCC
# Control ID: CCC-17
# Policy Reference: 2-4 Networks Security Management
# Enforcement Mode: IaC
# Evidence Type: VPC Config / Routing Tables

violation if {
  route := input.routes[_]
  route.source.network_type == "delivery"
  route.destination.network_type == "management"
}
