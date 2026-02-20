# DEV-015: Secure Configuration & Hardening
# Technical Coverage: 80%
# Improved Rego Policy

package cloud.dev

import rego.v1

# Check if hardening evidence exists
deny contains msg if {
    not input.devices.hardening
    msg := "DEV-015 FAIL: Missing hardening evidence"
}

# Check CIS benchmark
deny contains msg if {
    input.devices.hardening
    not input.devices.hardening.cis_benchmark_applied
    msg := "DEV-015 FAIL: CIS benchmark not applied"
}

# Check compliance score
deny contains msg if {
    input.devices.hardening
    input.devices.hardening.compliance_score < 80
    msg := sprintf("DEV-015 FAIL: Compliance score too low: %d%%", [input.devices.hardening.compliance_score])
}
