# Zero Trust Pillar: Applications and Workloads
# Generated from controls_map.yaml
# Total controls: 10

package cloud.applications_workloads

# CCC-2-1 (Asset Mgmt): Application Inventory & Ownership
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    app := input.applications[i]
    not app.security_scanning_enabled
    resource_name := app.name
    msg := {
        "rule_id": "APP-036",
        "control_id": "CCC-2-1 (Asset Mgmt)",
        "severity": "medium",
        "message": sprintf("Application Inventory & Ownership: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-16-P-1-1: Secure Software Development Lifecycle (SSDLC)
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.resources[i]
    not resource.compliant
    resource_name := resource.name
    msg := {
        "rule_id": "APP-037",
        "control_id": "CCC-2-16-P-1-1",
        "severity": "medium",
        "message": sprintf("Secure Software Development Lifecycle (SSDLC): %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-16-P-1-3: Code Review & Static/Dynamic Analysis
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.resources[i]
    not resource.compliant
    resource_name := resource.name
    msg := {
        "rule_id": "APP-038",
        "control_id": "CCC-2-16-P-1-3",
        "severity": "medium",
        "message": sprintf("Code Review & Static/Dynamic Analysis: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-9-P-1-1: Application Vulnerability Scanning
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    system := input.systems[i]
    system.critical_vulnerabilities > 0
    resource_name := system.name
    msg := {
        "rule_id": "APP-039",
        "control_id": "CCC-2-9-P-1-1",
        "severity": "medium",
        "message": sprintf("Application Vulnerability Scanning: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-10-P-1-1: Application Penetration Testing
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    app := input.applications[i]
    not app.security_scanning_enabled
    resource_name := app.name
    msg := {
        "rule_id": "APP-040",
        "control_id": "CCC-2-10-P-1-1",
        "severity": "medium",
        "message": sprintf("Application Penetration Testing: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-16-P-1-5: Runtime Application Protection (RASP/WAF)
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.network.resources[i]
    resource.type == "web_application"
    not resource.waf_enabled
    resource_name := resource.name
    msg := {
        "rule_id": "APP-041",
        "control_id": "CCC-2-16-P-1-5",
        "severity": "medium",
        "message": sprintf("Runtime Application Protection (RASP/WAF): %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-16-P-1-2: Secrets & API Key Management
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    key := input.encryption.keys[i]
    not key.rotation_enabled
    resource_name := key.name
    msg := {
        "rule_id": "APP-042",
        "control_id": "CCC-2-16-P-1-2",
        "severity": "medium",
        "message": sprintf("Secrets & API Key Management: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-16-P-1-6: Container & Cloud Workload Hardening
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    app := input.applications[i]
    not app.security_scanning_enabled
    resource_name := app.name
    msg := {
        "rule_id": "APP-043",
        "control_id": "CCC-2-16-P-1-6",
        "severity": "medium",
        "message": sprintf("Container & Cloud Workload Hardening: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-3-P-1-5: Workload Isolation & Segregation
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.resources[i]
    not resource.compliant
    resource_name := resource.name
    msg := {
        "rule_id": "APP-044",
        "control_id": "CCC-2-3-P-1-5",
        "severity": "medium",
        "message": sprintf("Workload Isolation & Segregation: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-11-P-1-6: Logging & Monitoring of Applications
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.logging.resources[i]
    not resource.audit_logging_enabled
    resource_name := resource.name
    msg := {
        "rule_id": "APP-045",
        "control_id": "CCC-2-11-P-1-6",
        "severity": "medium",
        "message": sprintf("Logging & Monitoring of Applications: %v", [resource_name]),
        "resource": resource_name
    }
}

