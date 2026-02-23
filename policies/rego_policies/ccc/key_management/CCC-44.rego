package ccc.key_management

# Framework: CCC
# Control ID: CCC-44
# Policy Reference: 2-15 Key Management
# Enforcement Mode: IaC
# Evidence Type: Application Config / System Scanners

violation if {
  app := input.apps[_]
  app.config.key_source == "local_file"
}
