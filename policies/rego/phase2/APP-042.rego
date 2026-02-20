# APP-042: Secrets & API Key Management
# Pillar: Applications and Workloads
# Severity: medium
# Phase 2 Policy

package cloud.app

import rego.v1

# Check application evidence
deny contains msg if {
    not input.applications
    msg := "APP-042 FAIL: Missing application evidence"
}

# Generic application validation
deny contains msg if {
    input.applications
    not input.applications.secure
    msg := "APP-042 FAIL: Application security controls not properly configured"
}
