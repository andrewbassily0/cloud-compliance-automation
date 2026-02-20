# NET-032: Firewall & IDS/IPS Controls
# Pillar: Networks
# Severity: medium
# Phase 2 Policy

package cloud.net

import rego.v1

# Check security groups evidence
deny contains msg if {
    not input.network.security_groups
    msg := "NET-032 FAIL: Missing security groups evidence"
}

# Check for overly permissive rules (0.0.0.0/0)
deny contains msg if {
    input.network.security_groups
    some sg in input.network.security_groups
    some rule in sg.ingress_rules
    rule.cidr == "0.0.0.0/0"
    rule.port != "443"
    rule.port != "80"
    msg := sprintf("NET-032 FAIL: Overly permissive rule in SG %s - allows 0.0.0.0/0 on port %s", [sg.id, rule.port])
}

# Check for wide port ranges
deny contains msg if {
    input.network.security_groups
    some sg in input.network.security_groups
    some rule in sg.ingress_rules
    contains(rule.port, "-")
    msg := sprintf("NET-032 FAIL: Wide port range in SG %s - %s", [sg.id, rule.port])
}
