# IDN-002: Privileged Access Management (PAM) / Approval Workflow
# Pillar: Identity
# Severity: critical
# Phase 2 Policy

package cloud.idn

import rego.v1

# Check PAM evidence
deny contains msg if {
    not input.iam.pam
    msg := "IDN-002 FAIL: Missing PAM evidence"
}

# Check if PAM is enabled
deny contains msg if {
    input.iam.pam
    not input.iam.pam.enabled
    msg := "IDN-002 FAIL: PAM not enabled"
}

# Check session recording
deny contains msg if {
    input.iam.pam
    input.iam.pam.enabled
    not input.iam.pam.session_recording
    msg := "IDN-002 FAIL: PAM session recording not enabled"
}

# Check approval workflow
deny contains msg if {
    input.iam.pam.approval_workflow
    not input.iam.pam.approval_workflow.enabled
    msg := "IDN-002 FAIL: PAM approval workflow not enabled"
}

# Check just-in-time access
deny contains msg if {
    input.iam.pam
    not input.iam.pam.jit_access
    msg := "IDN-002 FAIL: Just-in-time (JIT) access not configured for PAM"
}
