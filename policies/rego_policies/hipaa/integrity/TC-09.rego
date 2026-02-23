package hipaa.integrity

# Framework: HIPAA
# Control ID: TC-09
# Policy Reference: §164.312(c)(1) – Integrity
# Enforcement Mode: Runtime
# Evidence Type: Data Integrity Monitoring Tools

violation if {
  record := input.ephi_records[_]
  crypto.md5(record.data) != record.stored_hash
  not authorized_change[record.id]
}
