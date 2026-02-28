package sehe.breach_notification
import future.keywords

# Framework: SeHE
# Control ID: SC-24
# Policy Reference: Breach Notification Policy – §10.3
# Enforcement Mode: Runtime
# Evidence Type: Ticketing System / Email Logs

deny contains {"msg": "SC-24 violation detected", "metadata": {"id": "SC-24"}} if {
  event := input.reportable_events[_]
  days := (event.notification_ts - event.discovery_ts) / 86400000000000
  days > 2
}
