package ccc.vuln_management
import future.keywords

# Framework: CCC
# Control ID: CCC-30
# Policy Reference: 2-9 Vulnerabilities Management
# Enforcement Mode: Both
# Evidence Type: Vulnerability Scanner Reports

deny contains {"msg": "CCC-30 violation detected", "metadata": {"id": "CCC-30"}} if {
  comp := input.components[_]
  comp.is_internal == true
  days := (time.now_ns() - comp.last_scan_ts) / 86400000000000
  days > 90
}
