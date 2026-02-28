package sehe.consent_access_control
import future.keywords

# Framework: SeHE
# Control ID: SC-21
# Policy Reference: Consent and Access Control Policy – §8.3
# Enforcement Mode: Runtime
# Evidence Type: Data Classification Scanners

deny contains {"msg": "SC-21 violation detected", "metadata": {"id": "SC-21"}} if {
  record := input.phi_records[_]
  record.is_sensitive == true
  not record.metadata.sensitivity_label
}
