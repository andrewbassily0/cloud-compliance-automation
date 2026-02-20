# DEV-024: Cryptography & Certificates
# Technical Coverage: 90%
# Improved Rego Policy

package cloud.dev

import rego.v1

# Check if certificate evidence exists
deny contains msg if {
    not input.devices.certificates
    msg := "DEV-024 FAIL: Missing certificate evidence"
}

# Check certificate expiration
deny contains msg if {
    input.devices.certificates
    some cert in input.devices.certificates
    cert.days_until_expiry < 30
    msg := sprintf("DEV-024 FAIL: Certificate expiring soon: %s (%d days)", [cert.id, cert.days_until_expiry])
}

# Check for self-signed certificates
deny contains msg if {
    input.devices.certificates
    some cert in input.devices.certificates
    cert.self_signed == true
    msg := sprintf("DEV-024 FAIL: Self-signed certificate found: %s", [cert.id])
}
