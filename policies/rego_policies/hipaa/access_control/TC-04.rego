package hipaa.access_control
import future.keywords

# Framework: HIPAA
# Control ID: TC-04
# Policy Reference: §164.312(a)(2)(iv) – Encryption and Decryption
# Enforcement Mode: IaC
# Evidence Type: Cloud Provider Config

deny contains {"msg": "TC-04 violation detected", "metadata": {"id": "TC-04"}} if {
  r := input.storage_resources[_]
  r.contains_ephi == true
  r.properties.encryption.enabled == false
}
