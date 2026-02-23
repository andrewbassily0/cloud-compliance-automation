package sehe.breach_notification

# Framework: SeHE
# Control ID: SC-23
# Policy Reference: Breach Notification Policy – §10.3
# Enforcement Mode: Runtime
# Evidence Type: SIEM / Anomaly Detection System

violation if {
  event := input.access_events[_]
  event.is_suspicious == true
  not alert_generated[event.id]
}
alert_generated[id] { id := input.alerts[_].source_event_id }
