package ccc.system_development
import future.keywords

# Framework: CCC
# Control ID: CCC-49
# Policy Reference: 2-16 System Development Security
# Enforcement Mode: IaC
# Evidence Type: Network Config / DB Config

deny contains {"msg": "CCC-49 violation detected", "metadata": {"id": "CCC-49"}} if {
  env := input.environments[_]
  env.type == "development"
  env.contains_production_data == true
}
