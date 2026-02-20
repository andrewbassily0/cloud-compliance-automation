# CCC-050: Continuous Compliance Monitoring
# Pillar: Cross-Cutting Capabilities
# Severity: medium
# Phase 2 Policy

package cloud.ccc

import rego.v1

# Check compliance monitoring evidence
deny contains msg if {
    not input.compliance
    msg := "CCC-050 FAIL: Missing compliance monitoring evidence"
}

# Check if monitoring is enabled
deny contains msg if {
    input.compliance
    not input.compliance.monitoring_enabled
    msg := "CCC-050 FAIL: Compliance monitoring not enabled"
}

# Check compliance score
deny contains msg if {
    input.compliance
    input.compliance.score < 80
    msg := sprintf("CCC-050 FAIL: Compliance score too low: %d%% (minimum 80%% required)", [input.compliance.score])
}
