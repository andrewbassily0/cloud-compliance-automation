package ccc.iam
import future.keywords

# Framework: CCC
# Control ID: CCC-06
# Policy Reference: 2-2 Identity and Access Management
# Enforcement Mode: IaC
# Evidence Type: App / System Config

deny contains {"msg": "CCC-06 violation detected", "metadata": {"id": "CCC-06"}} if {
  cfg := input.session_configs[_]
  not cfg.timeout_minutes
}
