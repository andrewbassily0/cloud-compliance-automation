# IDN-007: Session Management (Timeout, Lockout)
# Technical Coverage: 85%
# Improved Rego Policy

package cloud.idn

import rego.v1

# Check if session config exists
deny contains msg if {
    not input.iam.session_config
    msg := "IDN-007 FAIL: Missing session configuration"
}

# Check timeout enabled
deny contains msg if {
    input.iam.session_config
    not input.iam.session_config.timeout_enabled
    msg := "IDN-007 FAIL: Session timeout not enabled"
}

# Check timeout value
deny contains msg if {
    input.iam.session_config
    input.iam.session_config.timeout_enabled
    input.iam.session_config.timeout_minutes > 60
    msg := sprintf("IDN-007 FAIL: Session timeout too long: %d minutes", [input.iam.session_config.timeout_minutes])
}

# Check lockout enabled
deny contains msg if {
    input.iam.session_config
    not input.iam.session_config.lockout_enabled
    msg := "IDN-007 FAIL: Account lockout not enabled"
}
