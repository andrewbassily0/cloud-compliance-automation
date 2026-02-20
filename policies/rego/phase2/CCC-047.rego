# CCC-047: Threat Intelligence Integration
# Pillar: Cross-Cutting Capabilities
# Severity: medium
# Phase 2 Policy

package cloud.ccc

import rego.v1

# Check evidence
deny contains msg if {
    not input
    msg := "CCC-047 FAIL: Missing evidence"
}

# Generic validation
deny contains msg if {
    input
    not input.configured
    msg := "CCC-047 FAIL: Control not properly configured"
}
