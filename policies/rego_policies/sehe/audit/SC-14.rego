package sehe.audit
import future.keywords

# Framework: SeHE
# Control ID: SC-14
# Policy Reference: Audit Policy – §9.3
# Enforcement Mode: IaC
# Evidence Type: System Configuration

deny contains {"msg": "SC-14 violation detected", "metadata": {"id": "SC-14"}} if {
  system := input.systems[_]
  system.is_hie_system == true
  system.config.audit.format != "ATNA"
}
