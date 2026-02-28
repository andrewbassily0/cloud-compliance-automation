package ccc.key_management
import future.keywords

# Framework: CCC
# Control ID: CCC-45
# Policy Reference: 2-15 Key Management
# Enforcement Mode: IaC
# Evidence Type: KMS Config

deny contains {"msg": "CCC-45 violation detected", "metadata": {"id": "CCC-45"}} if {
  key := input.kms_keys[_]
  key.config.rotation_enabled == false
}
