package ccc.key_management
import future.keywords

# Framework: CCC
# Control ID: CCC-46
# Policy Reference: 2-15 Key Management
# Enforcement Mode: IaC
# Evidence Type: KMS Config

deny contains {"msg": "CCC-46 violation detected", "metadata": {"id": "CCC-46"}} if {
  key := input.kms_keys[_]
  not key.owner
}
