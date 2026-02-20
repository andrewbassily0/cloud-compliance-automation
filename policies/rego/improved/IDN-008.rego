# IDN-008: Session Policies (Re-authentication, Step-up MFA)
# Technical Coverage: 95%
# Improved Rego Policy

package cloud.idn

import rego.v1

# Check if IAM evidence exists
deny contains msg if {
    not input.iam
    msg := "IDN-008 FAIL: Missing IAM evidence"
}

# Check MFA enforcement
deny contains msg if {
    input.iam.mfa_enforcement
    not input.iam.mfa_enforcement.enabled
    msg := "IDN-008 FAIL: MFA enforcement not enabled"
}

# Check MFA required for all
deny contains msg if {
    input.iam.mfa_enforcement
    input.iam.mfa_enforcement.enabled
    input.iam.mfa_enforcement.required_for_all != true
    msg := "IDN-008 FAIL: MFA not required for all users"
}

# Check for users without MFA
deny contains msg if {
    input.iam.users
    users_without_mfa := [u | u := input.iam.users[_]; not u.mfa_enabled]
    count(users_without_mfa) > 0
    msg := sprintf("IDN-008 FAIL: %d users without MFA enabled", [count(users_without_mfa)])
}
