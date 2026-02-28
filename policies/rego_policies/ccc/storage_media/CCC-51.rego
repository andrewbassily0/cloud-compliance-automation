package ccc.storage_media
import future.keywords

# Framework: CCC
# Control ID: CCC-51
# Policy Reference: 2-17 Storage Media Security
# Enforcement Mode: Runtime
# Evidence Type: Endpoint Security Agent Logs

deny contains {"msg": "CCC-51 violation detected", "metadata": {"id": "CCC-51"}} if {
  event := input.removable_media_events[_]
  not event.is_authorized
}
