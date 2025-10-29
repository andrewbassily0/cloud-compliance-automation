package main


deny[msg] {
  some i
  b := input.storage.buckets[i]
  not b.encryption.enabled
  msg := sprintf("Bucket %s missing encryption-at-rest", [b.name])
}
