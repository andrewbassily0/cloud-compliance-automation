# DEV-014: Device Inventory & Ownership
# Technical Coverage: 85%
# Improved Rego Policy

package cloud.dev

import rego.v1

# Check if inventory evidence exists
deny contains msg if {
    not input.devices.inventory
    msg := "DEV-014 FAIL: Missing inventory evidence"
}

# Check if assets exist
deny contains msg if {
    input.devices.inventory
    count(input.devices.inventory.assets) == 0
    msg := "DEV-014 FAIL: No assets in inventory"
}

# Check asset tagging
deny contains msg if {
    input.devices.inventory.assets
    some asset in input.devices.inventory.assets
    not asset.tagged
    msg := sprintf("DEV-014 FAIL: Asset not tagged: %s", [asset.id])
}
