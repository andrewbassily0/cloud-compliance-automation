package hipaa.integrity
import future.keywords

# Framework: HIPAA
# Control ID: TC-09
# Policy Reference: §164.312(c)(1) – Integrity
# Enforcement Mode: Runtime
# Evidence Type: Data Integrity Monitoring Tools

deny contains {"msg": "TC-09 violation detected", "metadata": {"id": "TC-09"}} if {
  record := input.ephi_records[_]
  crypto.md5(record.data) != record.stored_hash
  not input.authorized_changes[record.id]
}
