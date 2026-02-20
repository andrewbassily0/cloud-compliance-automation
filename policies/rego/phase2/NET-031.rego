# NET-031: Traffic Encryption (TLS/IPSec)
# Pillar: Networks
# Severity: critical
# Phase 2 Policy

package cloud.net

import rego.v1

# Check TLS configuration evidence
deny contains msg if {
    not input.network.tls
    msg := "NET-031 FAIL: Missing TLS configuration evidence"
}

# Check TLS version
deny contains msg if {
    input.network.tls
    input.network.tls.min_version < "1.2"
    msg := sprintf("NET-031 FAIL: TLS version too old: %s (minimum 1.2 required)", [input.network.tls.min_version])
}

# Check for weak ciphers
deny contains msg if {
    input.network.tls.cipher_suites
    some cipher in input.network.tls.cipher_suites
    cipher.weak == true
    msg := sprintf("NET-031 FAIL: Weak cipher suite detected: %s", [cipher.name])
}

# Check certificate validity
deny contains msg if {
    input.network.tls.certificates
    some cert in input.network.tls.certificates
    cert.days_until_expiry < 30
    msg := sprintf("NET-031 FAIL: Certificate expiring soon: %s (%d days)", [cert.id, cert.days_until_expiry])
}
