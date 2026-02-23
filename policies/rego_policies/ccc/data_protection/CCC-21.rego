package ccc.data_protection

# Framework: CCC
# Control ID: CCC-21
# Policy Reference: 2-6 Data and Information Protection
# Enforcement Mode: Both
# Evidence Type: DB Schema / Data Scanners

violation if {
  env := input.environments[_]
  env.type != "production"
  data := env.data_sources[_]
  data.origin == "production"
  data.is_masked == false
}
