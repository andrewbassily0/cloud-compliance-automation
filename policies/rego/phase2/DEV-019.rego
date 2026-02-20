# DEV-019: Removable Media Control
# Pillar: Devices
# Severity: medium
# Phase 2 Policy

package cloud.dev

import rego.v1

# Check USB/removable media controls evidence
deny contains msg if {
    not input.devices.usb_controls
    msg := "DEV-019 FAIL: Missing USB controls evidence"
}

# Check if USB controls are enabled
deny contains msg if {
    input.devices.usb_controls
    not input.devices.usb_controls.enabled
    msg := "DEV-019 FAIL: USB controls not enabled"
}

# Check USB blocking policy
deny contains msg if {
    input.devices.usb_controls
    input.devices.usb_controls.enabled
    input.devices.usb_controls.policy != "block_all" 
    input.devices.usb_controls.policy != "whitelist_only"
    msg := sprintf("DEV-019 FAIL: USB policy too permissive: %s", [input.devices.usb_controls.policy])
}
