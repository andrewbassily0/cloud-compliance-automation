package ccc.key_management
import future.keywords

# Framework: CCC
# Control ID: CCC-44
# Policy Reference: 2-15 Key Management
# Enforcement Mode: IaC
# Evidence Type: Application Config / System Scanners

deny contains {"msg": "CCC-44 violation detected", "metadata": {"id": "CCC-44"}} if {
  app := input.apps[_]
  app.config.key_source == "local_file"
}
