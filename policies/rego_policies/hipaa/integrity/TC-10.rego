package hipaa.integrity

# Framework: HIPAA
# Control ID: TC-10
# Policy Reference: §164.312(c)(2) – Mechanism to Authenticate ePHI
# Enforcement Mode: Both
# Evidence Type: Application Logic / Runtime Logs

violation if {
  tx := input.transmissions[_]
  tx.source.type == "external"
  tx.validation.performed == false
}
