package ccc.storage_media

# Framework: CCC
# Control ID: CCC-51
# Policy Reference: 2-17 Storage Media Security
# Enforcement Mode: Runtime
# Evidence Type: Endpoint Security Agent Logs

violation if {
  event := input.removable_media_events[_]
  not event.is_authorized
}
