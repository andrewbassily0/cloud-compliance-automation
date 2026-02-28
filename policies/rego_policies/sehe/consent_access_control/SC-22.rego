package sehe.consent_access_control
import future.keywords

# Framework: SeHE
# Control ID: SC-22
# Policy Reference: Consent and Access Control Policy – §8.3
# Enforcement Mode: Runtime
# Evidence Type: Access Logs / Consent Registry

deny contains {"msg": "SC-22 violation detected", "metadata": {"id": "SC-22"}} if {
  access := input.access_events[_]
  patient := input.patients[access.patient_id]
  patient.consent_status == "opt_out"
  access.context != "emergency"
}
