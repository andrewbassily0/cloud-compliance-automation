package ccc.vuln_management

# Framework: CCC
# Control ID: CCC-29
# Policy Reference: 2-9 Vulnerabilities Management
# Enforcement Mode: Both
# Evidence Type: Vulnerability Scanner Reports

violation if {
  comp := input.components[_]
  comp.is_external == true
  days := (time.now_ns() - comp.last_scan_ts) / 86400000000000
  days > 30
}
