package ccc.backup_recovery
import future.keywords

# Framework: CCC
# Control ID: CCC-27
# Policy Reference: 2-8 Backup and Recovery Management
# Enforcement Mode: IaC
# Evidence Type: Cloud Storage Config / Backup Service Config

deny contains {"msg": "CCC-27 violation detected", "metadata": {"id": "CCC-27"}} if {
  backup := input.backups[_]
  backup.contains_customer_data == true
  backup.encryption.enabled == false
}
