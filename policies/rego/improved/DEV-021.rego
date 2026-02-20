# DEV-021: Vulnerability & Patch Management
# Technical Coverage: 90%
# Improved Rego Policy

package cloud.dev

import rego.v1

# Check if patch status exists
deny contains msg if {
    not input.devices.patch_status
    msg := "DEV-021 FAIL: Missing patch status evidence"
}

# Check auto-update
deny contains msg if {
    input.devices.patch_status
    not input.devices.patch_status.auto_update_enabled
    msg := "DEV-021 FAIL: Auto-update not enabled"
}

# Check last patch date
deny contains msg if {
    input.devices.patch_status
    input.devices.patch_status.days_since_last_patch > 30
    msg := sprintf("DEV-021 FAIL: Last patch was %d days ago", [input.devices.patch_status.days_since_last_patch])
}

# Check critical patches
deny contains msg if {
    input.devices.patch_status.missing_critical_patches
    count(input.devices.patch_status.missing_critical_patches) > 0
    msg := sprintf("DEV-021 FAIL: %d critical patches missing", [count(input.devices.patch_status.missing_critical_patches)])
}
