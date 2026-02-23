package ccc.system_protection

# Framework: CCC
# Control ID: CCC-12
# Policy Reference: 2-3 Information System Protection
# Enforcement Mode: Runtime
# Evidence Type: File Integrity Monitoring Logs

violation if {
  event := input.fim_events[_]
  event.type == "file_change"
  not event.is_authorized
}
