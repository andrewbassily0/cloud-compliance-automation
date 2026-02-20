# APP-041: Runtime Application Protection (RASP/WAF)
# Pillar: Applications and Workloads
# Severity: medium
# Phase 2 Policy

package cloud.app

import rego.v1

# Check WAF evidence
deny contains msg if {
    not input.applications.waf
    msg := "APP-041 FAIL: Missing WAF evidence"
}

# Check if WAF is enabled
deny contains msg if {
    input.applications.waf
    not input.applications.waf.enabled
    msg := "APP-041 FAIL: WAF not enabled"
}

# Check WAF rules
deny contains msg if {
    input.applications.waf
    input.applications.waf.enabled
    count(input.applications.waf.rules) == 0
    msg := "APP-041 FAIL: No WAF rules configured"
}

# Check OWASP Top 10 protection
deny contains msg if {
    input.applications.waf.owasp_protection
    not input.applications.waf.owasp_protection.enabled
    msg := "APP-041 FAIL: OWASP Top 10 protection not enabled in WAF"
}
