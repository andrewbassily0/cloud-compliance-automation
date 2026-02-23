package ccc.cryptography

# Framework: CCC
# Control ID: CCC-23
# Policy Reference: 2-7 Cryptography
# Enforcement Mode: Both
# Evidence Type: TLS Config / Vulnerability Scanners

weak := {"SSLv3", "TLSv1.0", "3DES", "SHA1"}
violation if {
  r := input.resources[_]
  algo := r.config.crypto.algorithms[_]
  weak[algo]
}
