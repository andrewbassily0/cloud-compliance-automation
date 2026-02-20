# APP-043: Container & Cloud Workload Hardening
# Pillar: Applications and Workloads
# Severity: medium
# Phase 2 Policy

package cloud.app

import rego.v1

# Check application evidence
deny contains msg if {
    not input.applications
    msg := "APP-043 FAIL: Missing application evidence"
}

# Generic application validation
deny contains msg if {
    input.applications
    not input.applications.secure
    msg := "APP-043 FAIL: Application security controls not properly configured"
}
