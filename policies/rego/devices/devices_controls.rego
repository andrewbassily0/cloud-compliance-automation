# Zero Trust Pillar: Devices
# Generated from controls_map.yaml
# Total controls: 13

package cloud.devices

# CCC-2-1-P-1-1: Device Inventory & Ownership
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    device := input.devices[i]
    not device.compliant
    resource_name := device.id
    msg := {
        "rule_id": "DEV-014",
        "control_id": "CCC-2-1-P-1-1",
        "severity": "medium",
        "message": sprintf("Device Inventory & Ownership: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-3-P-1-1: Secure Configuration & Hardening
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.resources[i]
    not resource.compliant
    resource_name := resource.name
    msg := {
        "rule_id": "DEV-015",
        "control_id": "CCC-2-3-P-1-1",
        "severity": "medium",
        "message": sprintf("Secure Configuration & Hardening: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-3-P-1-10: Endpoint Detection & Response (EDR)
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    device := input.devices[i]
    not device.compliant
    resource_name := device.id
    msg := {
        "rule_id": "DEV-016",
        "control_id": "CCC-2-3-P-1-10",
        "severity": "medium",
        "message": sprintf("Endpoint Detection & Response (EDR): %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-2-P-1-2: Session Security (lockout/timeout)
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.resources[i]
    not resource.compliant
    resource_name := resource.name
    msg := {
        "rule_id": "DEV-017",
        "control_id": "CCC-2-2-P-1-2",
        "severity": "medium",
        "message": sprintf("Session Security (lockout/timeout): %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-5-P-1-1: Mobile Device Management (MDM)
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    device := input.devices[i]
    not device.compliant
    resource_name := device.id
    msg := {
        "rule_id": "DEV-018",
        "control_id": "CCC-2-5-P-1-1",
        "severity": "medium",
        "message": sprintf("Mobile Device Management (MDM): %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-17-P-3-1: Removable Media Control
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.resources[i]
    not resource.compliant
    resource_name := resource.name
    msg := {
        "rule_id": "DEV-019",
        "control_id": "CCC-2-17-P-3-1",
        "severity": "medium",
        "message": sprintf("Removable Media Control: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-13-P-1-1: Physical Device Security
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    device := input.devices[i]
    not device.compliant
    resource_name := device.id
    msg := {
        "rule_id": "DEV-020",
        "control_id": "CCC-2-13-P-1-1",
        "severity": "medium",
        "message": sprintf("Physical Device Security: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-9-P-1-1: Vulnerability & Patch Management
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    system := input.systems[i]
    system.critical_vulnerabilities > 0
    resource_name := system.name
    msg := {
        "rule_id": "DEV-021",
        "control_id": "CCC-2-9-P-1-1",
        "severity": "medium",
        "message": sprintf("Vulnerability & Patch Management: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-10-P-1-1: Penetration Testing
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.resources[i]
    not resource.compliant
    resource_name := resource.name
    msg := {
        "rule_id": "DEV-022",
        "control_id": "CCC-2-10-P-1-1",
        "severity": "medium",
        "message": sprintf("Penetration Testing: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-6-P-1-1: Data Use & Export Control
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.resources[i]
    not resource.compliant
    resource_name := resource.name
    msg := {
        "rule_id": "DEV-023",
        "control_id": "CCC-2-6-P-1-1",
        "severity": "medium",
        "message": sprintf("Data Use & Export Control: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-7-P-1-1: Cryptography & Certificates
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.resources[i]
    not resource.compliant
    resource_name := resource.name
    msg := {
        "rule_id": "DEV-024",
        "control_id": "CCC-2-7-P-1-1",
        "severity": "medium",
        "message": sprintf("Cryptography & Certificates: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-8-P-1-1: Backup & Recovery Security
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    database := input.databases[i]
    not database.backup_enabled
    resource_name := database.name
    msg := {
        "rule_id": "DEV-025",
        "control_id": "CCC-2-8-P-1-1",
        "severity": "medium",
        "message": sprintf("Backup & Recovery Security: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-3-P-1-5: Isolation of Security Functions
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.resources[i]
    not resource.compliant
    resource_name := resource.name
    msg := {
        "rule_id": "DEV-026",
        "control_id": "CCC-2-3-P-1-5",
        "severity": "medium",
        "message": sprintf("Isolation of Security Functions: %v", [resource_name]),
        "resource": resource_name
    }
}

