package ccc.cryptography

# Framework: CCC
# Control ID: CCC-26
# Policy Reference: 2-7 Cryptography
# Enforcement Mode: IaC
# Evidence Type: Cloud Provider Config

violation if {
  vol := input.storage_volumes[_]
  vol.encryption.enabled == false
}
