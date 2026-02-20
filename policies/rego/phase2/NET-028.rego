# NET-028: DDoS & Traffic Anomaly Protection
# Pillar: Networks
# Severity: medium
# Phase 2 Policy

package cloud.net

import rego.v1

# Check DDoS protection evidence
deny contains msg if {
    not input.network.ddos_protection
    msg := "NET-028 FAIL: Missing DDoS protection evidence"
}

# Check if DDoS protection is enabled
deny contains msg if {
    input.network.ddos_protection
    not input.network.ddos_protection.enabled
    msg := "NET-028 FAIL: DDoS protection not enabled"
}

# Check WAF integration
deny contains msg if {
    input.network.waf
    not input.network.waf.enabled
    msg := "NET-028 FAIL: WAF not enabled for DDoS mitigation"
}
