# CCC-052: Backup & Recovery (Resilience)
# Pillar: Cross-Cutting Capabilities
# Severity: medium
# Phase 2 Policy

package cloud.ccc

import rego.v1

# Check backup evidence
deny contains msg if {
    not input.backup
    msg := "CCC-052 FAIL: Missing backup evidence"
}

# Check if backup is enabled
deny contains msg if {
    input.backup
    not input.backup.enabled
    msg := "CCC-052 FAIL: Backup not enabled"
}

# Check backup frequency
deny contains msg if {
    input.backup
    input.backup.enabled
    input.backup.frequency != "daily"
    msg := sprintf("CCC-052 FAIL: Backup frequency insufficient: %s (daily required)", [input.backup.frequency])
}

# Check backup retention
deny contains msg if {
    input.backup
    input.backup.retention_days < 30
    msg := sprintf("CCC-052 FAIL: Backup retention too short: %d days (minimum 30 required)", [input.backup.retention_days])
}

# Check backup encryption
deny contains msg if {
    input.backup
    not input.backup.encrypted
    msg := "CCC-052 FAIL: Backup encryption not enabled"
}
