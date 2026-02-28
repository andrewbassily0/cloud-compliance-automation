package ccc.cryptography
import future.keywords

# Framework: CCC
# Control ID: CCC-23
# Policy Reference: 2-7 Cryptography
# Enforcement Mode: Both
# Evidence Type: TLS Config / Vulnerability Scanners

weak := {"SSLv3", "TLSv1.0", "3DES", "SHA1"}
deny contains {"msg": "CCC-23 violation detected", "metadata": {"id": "CCC-23"}} if {
  r := input.resources[_]
  algo := r.config.crypto.algorithms[_]
  weak[algo]
}
