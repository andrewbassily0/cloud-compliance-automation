package hipaa.access_control

# Framework: HIPAA
# Control ID: TC-04
# Policy Reference: §164.312(a)(2)(iv) – Encryption and Decryption
# Enforcement Mode: IaC
# Evidence Type: Cloud Provider Config

violation if {
  r := input.storage_resources[_]
  r.contains_ephi == true
  r.properties.encryption.enabled == false
}
