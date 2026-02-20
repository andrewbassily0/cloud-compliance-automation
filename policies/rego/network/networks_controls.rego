# Zero Trust Pillar: Networks
# Generated from controls_map.yaml
# Total controls: 9

package cloud.networks

# CCC-2-4-P-1-1: Network Segmentation & Isolation
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    ingress := input.network.ingress[i]
    ingress.cidr_block == "0.0.0.0/0"
    not ingress.port in [80, 443]
    resource_name := ingress.name
    msg := {
        "rule_id": "NET-027",
        "control_id": "CCC-2-4-P-1-1",
        "severity": "medium",
        "message": sprintf("Network Segmentation & Isolation: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-4-P-1-4: DDoS & Traffic Anomaly Protection
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.resources[i]
    not resource.compliant
    resource_name := resource.name
    msg := {
        "rule_id": "NET-028",
        "control_id": "CCC-2-4-P-1-4",
        "severity": "medium",
        "message": sprintf("DDoS & Traffic Anomaly Protection: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-4-P-1-3: Network Access Control (NAC)
# Severity: high
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    ingress := input.network.ingress[i]
    ingress.cidr_block == "0.0.0.0/0"
    not ingress.port in [80, 443]
    resource_name := ingress.name
    msg := {
        "rule_id": "NET-029",
        "control_id": "CCC-2-4-P-1-3",
        "severity": "high",
        "message": sprintf("Network Access Control (NAC): %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-2-P-1-10: Secure Remote Access / VPN
# Severity: high
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.resources[i]
    not resource.compliant
    resource_name := resource.name
    msg := {
        "rule_id": "NET-030",
        "control_id": "CCC-2-2-P-1-10",
        "severity": "high",
        "message": sprintf("Secure Remote Access / VPN: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-7-T-1-2: Traffic Encryption (TLS/IPSec)
# Severity: critical
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    endpoint := input.network.endpoints[i]
    not endpoint.tls_enabled
    resource_name := endpoint.name
    msg := {
        "rule_id": "NET-031",
        "control_id": "CCC-2-7-T-1-2",
        "severity": "critical",
        "message": sprintf("Traffic Encryption (TLS/IPSec): %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-4-P-1-6: Firewall & IDS/IPS Controls
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.network.resources[i]
    resource.type == "web_application"
    not resource.waf_enabled
    resource_name := resource.name
    msg := {
        "rule_id": "NET-032",
        "control_id": "CCC-2-4-P-1-6",
        "severity": "medium",
        "message": sprintf("Firewall & IDS/IPS Controls: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-11-P-1-6: Network Activity Monitoring & Logging
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    ingress := input.network.ingress[i]
    ingress.cidr_block == "0.0.0.0/0"
    not ingress.port in [80, 443]
    resource_name := ingress.name
    msg := {
        "rule_id": "NET-033",
        "control_id": "CCC-2-11-P-1-6",
        "severity": "medium",
        "message": sprintf("Network Activity Monitoring & Logging: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-10-P-1-1: Periodic Network Security Testing
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    ingress := input.network.ingress[i]
    ingress.cidr_block == "0.0.0.0/0"
    not ingress.port in [80, 443]
    resource_name := ingress.name
    msg := {
        "rule_id": "NET-034",
        "control_id": "CCC-2-10-P-1-1",
        "severity": "medium",
        "message": sprintf("Periodic Network Security Testing: %v", [resource_name]),
        "resource": resource_name
    }
}

# CCC-2-3-P-1-5: Segregation of Security & Mgmt Planes
# Severity: medium
# Standards: CCC, HIPAA, SeHE

deny contains msg if {
    some i
    resource := input.resources[i]
    not resource.compliant
    resource_name := resource.name
    msg := {
        "rule_id": "NET-035",
        "control_id": "CCC-2-3-P-1-5",
        "severity": "medium",
        "message": sprintf("Segregation of Security & Mgmt Planes: %v", [resource_name]),
        "resource": resource_name
    }
}

