package hipaa.integrity
import future.keywords

# Framework: HIPAA
# Control ID: TC-10
# Policy Reference: §164.312(c)(2) – Mechanism to Authenticate ePHI
# Enforcement Mode: Both
# Evidence Type: Application Logic / Runtime Logs

deny contains {"msg": "TC-10 violation detected", "metadata": {"id": "TC-10"}} if {
  tx := input.transmissions[_]
  tx.source.type == "external"
  tx.validation.performed == false
}
