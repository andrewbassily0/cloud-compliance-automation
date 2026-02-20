# Zero Trust Pillar: Identity
# Generated from controls_map.yaml
# Total controls: 13

package cloud.identity

# CCC-2-2-P-1-6: IAM (Provisioning/Deprovisioning)
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    user := input.iam.users[i]
    not user.least_privilege_enforced
    resource_name := user.name
    msg := {
        "rule_id": "IDN-001",
        "control_id": "CCC-2-2-P-1-6",
        "severity": "medium",
        "message": sprintf("IAM (Provisioning/Deprovisioning): %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-2-P-1-9: Privileged Access Management (PAM) / Approval Workflow
# Severity: critical
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    role := input.iam.roles[i]
    role.is_privileged == true
    not role.approval_required
    resource_name := role.name
    msg := {
        "rule_id": "IDN-002",
        "control_id": "CCC-2-2-P-1-9",
        "severity": "critical",
        "message": sprintf("Privileged Access Management (PAM) / Approval Workflow: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-2-T-1-2: Identity Federation / SSO
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    identity_provider := input.iam.identity_providers[i]
    not identity_provider.sso_enabled
    resource_name := identity_provider.name
    msg := {
        "rule_id": "IDN-003",
        "control_id": "CCC-2-2-T-1-2",
        "severity": "medium",
        "message": sprintf("Identity Federation / SSO: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-2-P-1-7: RBAC/ABAC + MFA
# Severity: critical
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    role := input.iam.roles[i]
    role.is_privileged == true
    not role.mfa_enforced
    resource_name := role.name
    msg := {
        "rule_id": "IDN-004",
        "control_id": "CCC-2-2-P-1-7",
        "severity": "critical",
        "message": sprintf("RBAC/ABAC + MFA: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-2-P-1-11: MFA (Authentication Strength)
# Severity: critical
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    role := input.iam.roles[i]
    role.is_privileged == true
    not role.mfa_enforced
    resource_name := role.name
    msg := {
        "rule_id": "IDN-005",
        "control_id": "CCC-2-2-P-1-11",
        "severity": "critical",
        "message": sprintf("MFA (Authentication Strength): %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-2-T-1-2: Encryption + IAM Binding
# Severity: critical
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    user := input.iam.users[i]
    not user.least_privilege_enforced
    resource_name := user.name
    msg := {
        "rule_id": "IDN-006",
        "control_id": "CCC-2-2-T-1-2",
        "severity": "critical",
        "message": sprintf("Encryption + IAM Binding: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-2-P-1-10: Session Management (Timeout, Lockout)
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.resources[i]
    not resource.compliant
    resource_name := resource.name
    msg := {
        "rule_id": "IDN-007",
        "control_id": "CCC-2-2-P-1-10",
        "severity": "medium",
        "message": sprintf("Session Management (Timeout, Lockout): %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-2-T-1-3: Session Policies (Re-authentication, Step-up MFA)
# Severity: critical
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    role := input.iam.roles[i]
    role.is_privileged == true
    not role.mfa_enforced
    resource_name := role.name
    msg := {
        "rule_id": "IDN-008",
        "control_id": "CCC-2-2-T-1-3",
        "severity": "critical",
        "message": sprintf("Session Policies (Re-authentication, Step-up MFA): %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-2-T-1-5: SIEM + Identity Logs
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.logging.resources[i]
    not resource.audit_logging_enabled
    resource_name := resource.name
    msg := {
        "rule_id": "IDN-009",
        "control_id": "CCC-2-2-T-1-5",
        "severity": "medium",
        "message": sprintf("SIEM + Identity Logs: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-2-P-1-6: Unique User Identification
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.resources[i]
    not resource.compliant
    resource_name := resource.name
    msg := {
        "rule_id": "IDN-010",
        "control_id": "CCC-2-2-P-1-6",
        "severity": "medium",
        "message": sprintf("Unique User Identification: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-2-P-1-9: Emergency Access Procedures (Break Glass)
# Severity: high
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.resources[i]
    not resource.compliant
    resource_name := resource.name
    msg := {
        "rule_id": "IDN-011",
        "control_id": "CCC-2-2-P-1-9",
        "severity": "high",
        "message": sprintf("Emergency Access Procedures (Break Glass): %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-2-P-1-7: Periodic Access Review
# Severity: high
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.resources[i]
    not resource.compliant
    resource_name := resource.name
    msg := {
        "rule_id": "IDN-012",
        "control_id": "CCC-2-2-P-1-7",
        "severity": "high",
        "message": sprintf("Periodic Access Review: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-11-P-1-6: Identity Log Review / Activity Monitoring
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.logging.resources[i]
    not resource.audit_logging_enabled
    resource_name := resource.name
    msg := {
        "rule_id": "IDN-013",
        "control_id": "CCC-2-11-P-1-6",
        "severity": "medium",
        "message": sprintf("Identity Log Review / Activity Monitoring: %v", [resource_name]),
        "resource": resource_name
    }
}

