# CCC-055: Metrics & Reporting Automation
# Pillar: Cross-Cutting Capabilities
# Severity: medium
# Phase 2 Policy

package cloud.ccc

import rego.v1

# Check evidence
deny contains msg if {
    not input
    msg := "CCC-055 FAIL: Missing evidence"
}

# Generic validation
deny contains msg if {
    input
    not input.configured
    msg := "CCC-055 FAIL: Control not properly configured"
}
