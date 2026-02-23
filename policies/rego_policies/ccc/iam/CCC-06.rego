package ccc.iam

# Framework: CCC
# Control ID: CCC-06
# Policy Reference: 2-2 Identity and Access Management
# Enforcement Mode: IaC
# Evidence Type: App / System Config

violation if {
  cfg := input.session_configs[_]
  not cfg.timeout_minutes
}
