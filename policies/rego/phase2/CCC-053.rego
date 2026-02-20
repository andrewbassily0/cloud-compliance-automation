# CCC-053: Configuration & Change Management
# Pillar: Cross-Cutting Capabilities
# Severity: medium
# Phase 2 Policy

package cloud.ccc

import rego.v1

# Check evidence
deny contains msg if {
    not input
    msg := "CCC-053 FAIL: Missing evidence"
}

# Generic validation
deny contains msg if {
    input
    not input.configured
    msg := "CCC-053 FAIL: Control not properly configured"
}
