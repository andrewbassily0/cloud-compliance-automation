package ccc.cryptography

# Framework: CCC
# Control ID: CCC-25
# Policy Reference: 2-7 Cryptography
# Enforcement Mode: Runtime
# Evidence Type: Certificate Scanners / TLS Endpoint Probes

violation if {
  cert := input.certificates[_]
  cert.is_expired == true
}
