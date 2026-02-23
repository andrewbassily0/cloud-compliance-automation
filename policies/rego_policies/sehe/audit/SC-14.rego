package sehe.audit

# Framework: SeHE
# Control ID: SC-14
# Policy Reference: Audit Policy – §9.3
# Enforcement Mode: IaC
# Evidence Type: System Configuration

violation if {
  system := input.systems[_]
  system.is_hie_system == true
  system.config.audit.format != "ATNA"
}
