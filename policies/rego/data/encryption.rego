package cloud.data

deny[res] {
  some b
  bucket := input.storage.buckets[b]
  not bucket.encryption.enabled
  res := {
    "code": "DATA-001",
    "severity": "critical",
    "control": "ZeroTrust-Data-Encryption",
    "msg": sprintf("Bucket %q without encryption.", [bucket.name]),
  }
}
