package ccc.backup_recovery

# Framework: CCC
# Control ID: CCC-27
# Policy Reference: 2-8 Backup and Recovery Management
# Enforcement Mode: IaC
# Evidence Type: Cloud Storage Config / Backup Service Config

violation if {
  backup := input.backups[_]
  backup.contains_customer_data == true
  backup.encryption.enabled == false
}
