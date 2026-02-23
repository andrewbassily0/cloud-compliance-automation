package sehe.consent_access_control

# Framework: SeHE
# Control ID: SC-22
# Policy Reference: Consent and Access Control Policy – §8.3
# Enforcement Mode: Runtime
# Evidence Type: Access Logs / Consent Registry

violation if {
  access := input.access_events[_]
  patient := input.patients[access.patient_id]
  patient.consent_status == "opt_out"
  access.context != "emergency"
}
