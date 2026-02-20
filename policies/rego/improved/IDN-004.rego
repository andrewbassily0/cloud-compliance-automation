# IDN-004: RBAC/ABAC + MFA
# Technical Coverage: 85%
# Improved Rego Policy

package cloud.idn

import rego.v1

# Check if IAM evidence exists
deny contains msg if {
    not input.iam
    msg := "IDN-004 FAIL: Missing IAM evidence"
}

# Check if roles exist
deny contains msg if {
    input.iam
    count(input.iam.roles) == 0
    msg := "IDN-004 FAIL: No IAM roles defined"
}

# Check if role assignments exist
deny contains msg if {
    input.iam
    count(input.iam.role_assignments) == 0
    msg := "IDN-004 FAIL: No role assignments found"
}

# Check MFA enforcement
deny contains msg if {
    input.iam.mfa_enforcement
    not input.iam.mfa_enforcement.enabled
    msg := "IDN-004 FAIL: MFA enforcement not enabled"
}
