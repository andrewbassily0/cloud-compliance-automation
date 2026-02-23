package ccc.key_management

# Framework: CCC
# Control ID: CCC-46
# Policy Reference: 2-15 Key Management
# Enforcement Mode: IaC
# Evidence Type: KMS Config

violation if {
  key := input.kms_keys[_]
  not key.owner
}
