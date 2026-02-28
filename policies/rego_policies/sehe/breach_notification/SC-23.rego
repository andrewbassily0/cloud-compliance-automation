package sehe.breach_notification
import future.keywords

# Framework: SeHE
# Control ID: SC-23
# Policy Reference: Breach Notification Policy – §10.3
# Enforcement Mode: Runtime
# Evidence Type: SIEM / Anomaly Detection System

deny contains {"msg": "SC-23 violation detected", "metadata": {"id": "SC-23"}} if {
  event := input.access_events[_]
  event.is_suspicious == true
  not alert_generated[event.id]
}
alert_generated[id] { id := input.alerts[_].source_event_id }
