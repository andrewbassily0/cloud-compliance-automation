package sehe.audit

# Framework: SeHE
# Control ID: SC-15
# Policy Reference: Audit Policy – §9.3
# Enforcement Mode: Runtime
# Evidence Type: Audit Logs

violation if {
  event := input.events[_]
  event.type in {"login", "logoff"}
  not event.logged
}
