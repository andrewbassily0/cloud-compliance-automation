package ccc.cryptography
import future.keywords

# Framework: CCC
# Control ID: CCC-26
# Policy Reference: 2-7 Cryptography
# Enforcement Mode: IaC
# Evidence Type: Cloud Provider Config

deny contains {"msg": "CCC-26 violation detected", "metadata": {"id": "CCC-26"}} if {
  vol := input.storage_volumes[_]
  vol.encryption.enabled == false
}
