package ccc.key_management

# Framework: CCC
# Control ID: CCC-45
# Policy Reference: 2-15 Key Management
# Enforcement Mode: IaC
# Evidence Type: KMS Config

violation if {
  key := input.kms_keys[_]
  key.config.rotation_enabled == false
}
