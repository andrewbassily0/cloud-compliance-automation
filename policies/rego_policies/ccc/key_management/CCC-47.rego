package ccc.key_management

# Framework: CCC
# Control ID: CCC-47
# Policy Reference: 2-15 Key Management
# Enforcement Mode: IaC
# Evidence Type: KMS Config / Cloud Provider Logging Config

violation if {
  key := input.kms_keys[_]
  key.config.auditing_enabled == false
}
