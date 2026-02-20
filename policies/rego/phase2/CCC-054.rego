# CCC-054: Secure Software Development Lifecycle (SSDLC)
# Pillar: Applications and Workloads
# Severity: medium
# Phase 2 Policy

package cloud.ccc

import rego.v1

# Check evidence
deny contains msg if {
    not input
    msg := "CCC-054 FAIL: Missing evidence"
}

# Generic validation
deny contains msg if {
    input
    not input.configured
    msg := "CCC-054 FAIL: Control not properly configured"
}
