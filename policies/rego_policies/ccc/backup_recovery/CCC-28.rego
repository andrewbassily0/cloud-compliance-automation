package ccc.backup_recovery
import future.keywords

# Framework: CCC
# Control ID: CCC-28
# Policy Reference: 2-8 Backup and Recovery Management
# Enforcement Mode: IaC
# Evidence Type: Cloud Storage Config / Backup Service Config

deny contains {"msg": "CCC-28 violation detected", "metadata": {"id": "CCC-28"}} if {
  backup := input.backups[_]
  backup.is_cts_backup == true
  backup.is_publicly_accessible == true
}
