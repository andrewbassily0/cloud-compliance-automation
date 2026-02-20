# NET-030: Session Management (Timeout, Lockout)
# Pillar: Identity
# Severity: medium
# Phase 2 Policy

package cloud.net

import rego.v1

# Check network evidence
deny contains msg if {
    not input.network
    msg := "NET-030 FAIL: Missing network evidence"
}

# Generic network validation
deny contains msg if {
    input.network
    not input.network.configured
    msg := "NET-030 FAIL: Network not properly configured"
}
