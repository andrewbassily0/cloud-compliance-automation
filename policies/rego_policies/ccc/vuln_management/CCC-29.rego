package ccc.vuln_management
import future.keywords

# Framework: CCC
# Control ID: CCC-29
# Policy Reference: 2-9 Vulnerabilities Management
# Enforcement Mode: Both
# Evidence Type: Vulnerability Scanner Reports

deny contains {"msg": "CCC-29 violation detected", "metadata": {"id": "CCC-29"}} if {
  comp := input.components[_]
  comp.is_external == true
  days := (time.now_ns() - comp.last_scan_ts) / 86400000000000
  days > 30
}
