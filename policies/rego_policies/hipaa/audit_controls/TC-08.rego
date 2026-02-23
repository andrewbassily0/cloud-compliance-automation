package hipaa.audit_controls

# Framework: HIPAA
# Control ID: TC-08
# Policy Reference: §164.312(b) – Audit Controls (Record Access Logged)
# Enforcement Mode: Runtime
# Evidence Type: Application Logs / DB Logs

violation if {
  access := input.record_access_events[_]
  not logged_access[access.id]
}
logged_access[id] { id := input.audit_logs[_].access_event_id }
