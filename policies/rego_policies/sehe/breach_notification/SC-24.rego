package sehe.breach_notification

# Framework: SeHE
# Control ID: SC-24
# Policy Reference: Breach Notification Policy – §10.3
# Enforcement Mode: Runtime
# Evidence Type: Ticketing System / Email Logs

violation if {
  event := input.reportable_events[_]
  days := (event.notification_ts - event.discovery_ts) / 86400000000000
  days > 2
}
