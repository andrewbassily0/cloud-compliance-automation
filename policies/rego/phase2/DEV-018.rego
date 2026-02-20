# DEV-018: Mobile Device Management (MDM)
# Pillar: Devices
# Severity: medium
# Phase 2 Policy

package cloud.dev

import rego.v1

# Check MDM evidence
deny contains msg if {
    not input.devices.mdm
    msg := "DEV-018 FAIL: Missing MDM evidence"
}

# Check if MDM is enabled
deny contains msg if {
    input.devices.mdm
    not input.devices.mdm.enabled
    msg := "DEV-018 FAIL: MDM not enabled"
}

# Check device enrollment
deny contains msg if {
    input.devices.mdm
    input.devices.mdm.enabled
    count(input.devices.mdm.enrolled_devices) == 0
    msg := "DEV-018 FAIL: No devices enrolled in MDM"
}

# Check compliance policies
deny contains msg if {
    input.devices.mdm.policies
    count(input.devices.mdm.policies) == 0
    msg := "DEV-018 FAIL: No compliance policies configured in MDM"
}
