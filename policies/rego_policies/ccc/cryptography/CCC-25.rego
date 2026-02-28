package ccc.cryptography
import future.keywords

# Framework: CCC
# Control ID: CCC-25
# Policy Reference: 2-7 Cryptography
# Enforcement Mode: Runtime
# Evidence Type: Certificate Scanners / TLS Endpoint Probes

deny contains {"msg": "CCC-25 violation detected", "metadata": {"id": "CCC-25"}} if {
  cert := input.certificates[_]
  cert.is_expired == true
}
