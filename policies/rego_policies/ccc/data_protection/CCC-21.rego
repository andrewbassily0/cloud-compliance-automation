package ccc.data_protection
import future.keywords

# Framework: CCC
# Control ID: CCC-21
# Policy Reference: 2-6 Data and Information Protection
# Enforcement Mode: Both
# Evidence Type: DB Schema / Data Scanners

deny contains {"msg": "CCC-21 violation detected", "metadata": {"id": "CCC-21"}} if {
  env := input.environments[_]
  env.type != "production"
  data := env.data_sources[_]
  data.origin == "production"
  data.is_masked == false
}
