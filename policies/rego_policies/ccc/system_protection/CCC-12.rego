package ccc.system_protection
import future.keywords

# Framework: CCC
# Control ID: CCC-12
# Policy Reference: 2-3 Information System Protection
# Enforcement Mode: Runtime
# Evidence Type: File Integrity Monitoring Logs

deny contains {"msg": "CCC-12 violation detected", "metadata": {"id": "CCC-12"}} if {
  event := input.fim_events[_]
  event.type == "file_change"
  not event.is_authorized
}
