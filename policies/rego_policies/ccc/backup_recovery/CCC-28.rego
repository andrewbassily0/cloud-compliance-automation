package ccc.backup_recovery

# Framework: CCC
# Control ID: CCC-28
# Policy Reference: 2-8 Backup and Recovery Management
# Enforcement Mode: IaC
# Evidence Type: Cloud Storage Config / Backup Service Config

violation if {
  backup := input.backups[_]
  backup.is_cts_backup == true
  backup.is_publicly_accessible == true
}
