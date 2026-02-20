# NET-027: Network Segmentation & Isolation
# Pillar: Networks
# Severity: medium
# Phase 2 Policy

package cloud.net

import rego.v1

# Check network segmentation evidence
deny contains msg if {
    not input.network
    msg := "NET-027 FAIL: Missing network evidence"
}

# Check VPC configuration
deny contains msg if {
    input.network
    not input.network.vpc
    msg := "NET-027 FAIL: No VPC configuration found"
}

# Check subnet segmentation
deny contains msg if {
    input.network.vpc
    count(input.network.vpc.subnets) < 2
    msg := sprintf("NET-027 FAIL: Insufficient network segmentation - only %d subnet(s)", [count(input.network.vpc.subnets)])
}

# Check isolation between subnets
deny contains msg if {
    input.network.segmentation
    not input.network.segmentation.enabled
    msg := "NET-027 FAIL: Network segmentation not enabled"
}
