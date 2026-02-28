package ccc.key_management
import future.keywords

# Framework: CCC
# Control ID: CCC-47
# Policy Reference: 2-15 Key Management
# Enforcement Mode: IaC
# Evidence Type: KMS Config / Cloud Provider Logging Config

deny contains {"msg": "CCC-47 violation detected", "metadata": {"id": "CCC-47"}} if {
  key := input.kms_keys[_]
  key.config.auditing_enabled == false
}
