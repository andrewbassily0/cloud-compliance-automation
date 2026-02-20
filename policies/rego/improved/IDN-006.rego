# IDN-006: Encryption + IAM Binding
# Technical Coverage: 90%
# Improved Rego Policy

package cloud.idn

import rego.v1

# Check if KMS evidence exists
deny contains msg if {
    not input.kms
    msg := "IDN-006 FAIL: Missing KMS evidence"
}

# Check if keys exist
deny contains msg if {
    input.kms
    count(input.kms.keys) == 0
    msg := "IDN-006 FAIL: No KMS keys found"
}

# Check key rotation
deny contains msg if {
    input.kms.keys
    some key in input.kms.keys
    not key.rotation_enabled
    msg := sprintf("IDN-006 FAIL: Key rotation not enabled for key: %s", [key.id])
}

# Check IAM binding
deny contains msg if {
    input.kms.keys
    some key in input.kms.keys
    not key.iam_binding
    msg := sprintf("IDN-006 FAIL: No IAM binding for key: %s", [key.id])
}
