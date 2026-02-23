package ccc.system_development

# Framework: CCC
# Control ID: CCC-49
# Policy Reference: 2-16 System Development Security
# Enforcement Mode: IaC
# Evidence Type: Network Config / DB Config

violation if {
  env := input.environments[_]
  env.type == "development"
  env.contains_production_data == true
}
