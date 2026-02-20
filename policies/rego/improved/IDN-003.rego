# IDN-003: Identity Federation / SSO
# Technical Coverage: 90%
# Improved Rego Policy

package cloud.idn

import rego.v1

# Check if IAM evidence exists
deny contains msg if {
    not input.iam
    msg := "IDN-003 FAIL: Missing IAM evidence"
}

# Check if identity providers exist
deny contains msg if {
    input.iam
    count(input.iam.identity_providers) == 0
    msg := "IDN-003 FAIL: No identity providers configured"
}

# Check if SSO is enabled
deny contains msg if {
    input.iam.sso_config
    not input.iam.sso_config.enabled
    msg := "IDN-003 FAIL: SSO not enabled"
}

# Check SSO protocol
deny contains msg if {
    input.iam.sso_config
    input.iam.sso_config.enabled
    not input.iam.sso_config.protocol in ["SAML", "OIDC"]
    msg := sprintf("IDN-003 FAIL: Invalid SSO protocol: %s", [input.iam.sso_config.protocol])
}
