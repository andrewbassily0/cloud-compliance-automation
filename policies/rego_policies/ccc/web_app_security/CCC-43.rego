package ccc.web_app_security

# Framework: CCC
# Control ID: CCC-43
# Policy Reference: 2-14 Web Application Security
# Enforcement Mode: Both
# Evidence Type: DAST / SAST Scanner Reports

high_sev := {"SQL Injection", "XSS", "CSRF"}
violation if {
  vuln := input.web_vulns[_]
  high_sev[vuln.type]
}
