package sehe.audit
import future.keywords

# Framework: SeHE
# Control ID: SC-15
# Policy Reference: Audit Policy – §9.3
# Enforcement Mode: Runtime
# Evidence Type: Audit Logs

deny contains {"msg": "SC-15 violation detected", "metadata": {"id": "SC-15"}} if {
  event := input.events[_]
  event.type in {"login", "logoff"}
  not event.logged
}
