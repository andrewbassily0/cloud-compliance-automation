# CCC-051: Cryptographic Key Management
# Pillar: Cross-Cutting Capabilities
# Severity: medium
# Phase 2 Policy

package cloud.ccc

import rego.v1

# Check KMS evidence
deny contains msg if {
    not input.kms
    msg := "CCC-051 FAIL: Missing KMS evidence"
}

# Check if keys exist
deny contains msg if {
    input.kms
    count(input.kms.keys) == 0
    msg := "CCC-051 FAIL: No encryption keys found in KMS"
}

# Check key rotation
deny contains msg if {
    input.kms.keys
    some key in input.kms.keys
    not key.rotation_enabled
    msg := sprintf("CCC-051 FAIL: Key rotation not enabled for key: %s", [key.id])
}

# Check key access controls
deny contains msg if {
    input.kms.keys
    some key in input.kms.keys
    not key.access_controls
    msg := sprintf("CCC-051 FAIL: No access controls defined for key: %s", [key.id])
}
