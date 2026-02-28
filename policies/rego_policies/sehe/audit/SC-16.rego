package sehe.audit
import future.keywords

# Framework: SeHE
# Control ID: SC-16
# Policy Reference: Audit Policy – §9.3
# Enforcement Mode: Runtime
# Evidence Type: Log Management System

deny contains {"msg": "SC-16 violation detected", "metadata": {"id": "SC-16"}} if {
  system := input.systems[_]
  days := (time.now_ns() - system.config.audit.last_review_ts) / 86400000000000
  days > 90
}
