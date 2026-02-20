# Zero Trust Pillar: Cross-Cutting Capabilities
# Generated from controls_map.yaml
# Total controls: 10

package cloud.cross_cutting_capabilities

# CCC-2-11-P-1-6: Centralized Logging & SIEM
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.logging.resources[i]
    not resource.audit_logging_enabled
    resource_name := resource.name
    msg := {
        "rule_id": "CCC-046",
        "control_id": "CCC-2-11-P-1-6",
        "severity": "medium",
        "message": sprintf("Centralized Logging & SIEM: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-12-P-1-4: Threat Intelligence Integration
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.resources[i]
    not resource.compliant
    resource_name := resource.name
    msg := {
        "rule_id": "CCC-047",
        "control_id": "CCC-2-12-P-1-4",
        "severity": "medium",
        "message": sprintf("Threat Intelligence Integration: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-12-P-1-1: Incident Detection & Response
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.resources[i]
    not resource.compliant
    resource_name := resource.name
    msg := {
        "rule_id": "CCC-048",
        "control_id": "CCC-2-12-P-1-1",
        "severity": "medium",
        "message": sprintf("Incident Detection & Response: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-3-P-1-7: Automated Policy Enforcement (Policy-as-Code)
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.resources[i]
    not resource.compliant
    resource_name := resource.name
    msg := {
        "rule_id": "CCC-049",
        "control_id": "CCC-2-3-P-1-7",
        "severity": "medium",
        "message": sprintf("Automated Policy Enforcement (Policy-as-Code): %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-9 (Vulnerability Mgmt); 2-11 (Monitoring): Continuous Compliance Monitoring
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.logging.resources[i]
    not resource.audit_logging_enabled
    resource_name := resource.name
    msg := {
        "rule_id": "CCC-050",
        "control_id": "CCC-2-9 (Vulnerability Mgmt); 2-11 (Monitoring)",
        "severity": "medium",
        "message": sprintf("Continuous Compliance Monitoring: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-15 (Key Management): Cryptographic Key Management
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    key := input.encryption.keys[i]
    not key.rotation_enabled
    resource_name := key.name
    msg := {
        "rule_id": "CCC-051",
        "control_id": "CCC-2-15 (Key Management)",
        "severity": "medium",
        "message": sprintf("Cryptographic Key Management: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-8 (Backup & Recovery Mgmt): Backup & Recovery (Resilience)
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    database := input.databases[i]
    not database.backup_enabled
    resource_name := database.name
    msg := {
        "rule_id": "CCC-052",
        "control_id": "CCC-2-8 (Backup & Recovery Mgmt)",
        "severity": "medium",
        "message": sprintf("Backup & Recovery (Resilience): %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-3-P-1-3: Configuration & Change Management
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.resources[i]
    not resource.compliant
    resource_name := resource.name
    msg := {
        "rule_id": "CCC-053",
        "control_id": "CCC-2-3-P-1-3",
        "severity": "medium",
        "message": sprintf("Configuration & Change Management: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-16-P-1-1: Security Awareness for Developers/Users (Technical Focus)
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.resources[i]
    not resource.compliant
    resource_name := resource.name
    msg := {
        "rule_id": "CCC-054",
        "control_id": "CCC-2-16-P-1-1",
        "severity": "medium",
        "message": sprintf("Security Awareness for Developers/Users (Technical Focus): %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-12-P-1-5: Metrics & Reporting Automation
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.resources[i]
    not resource.compliant
    resource_name := resource.name
    msg := {
        "rule_id": "CCC-055",
        "control_id": "CCC-2-12-P-1-5",
        "severity": "medium",
        "message": sprintf("Metrics & Reporting Automation: %v", [resource_name]),
        "resource": resource_name
    }
}

