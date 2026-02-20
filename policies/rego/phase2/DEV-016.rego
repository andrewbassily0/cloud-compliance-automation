# DEV-016: Endpoint Detection & Response (EDR)
# Pillar: Devices
# Severity: medium
# Phase 2 Policy

package cloud.dev

import rego.v1

# Check EDR evidence
deny contains msg if {
    not input.devices.edr
    msg := "DEV-016 FAIL: Missing EDR evidence"
}

# Check if EDR is deployed
deny contains msg if {
    input.devices.edr
    not input.devices.edr.deployed
    msg := "DEV-016 FAIL: EDR not deployed"
}

# Check EDR coverage
deny contains msg if {
    input.devices.edr
    input.devices.edr.deployed
    input.devices.edr.coverage_percentage < 95
    msg := sprintf("DEV-016 FAIL: EDR coverage too low: %d%% (minimum 95%% required)", [input.devices.edr.coverage_percentage])
}

# Check real-time protection
deny contains msg if {
    input.devices.edr
    not input.devices.edr.realtime_protection
    msg := "DEV-016 FAIL: EDR real-time protection not enabled"
}
