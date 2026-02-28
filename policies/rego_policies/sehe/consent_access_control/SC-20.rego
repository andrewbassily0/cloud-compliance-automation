package sehe.consent_access_control
import future.keywords

# Framework: SeHE
# Control ID: SC-20
# Policy Reference: Consent and Access Control Policy – §8.3
# Enforcement Mode: Runtime
# Evidence Type: Access Control System / API Gateway

deny contains {"msg": "SC-20 violation detected", "metadata": {"id": "SC-20"}} if {
  req := input.access_requests[_]
  role := input.roles[req.user.role_id]
  not req.resource in role.allowed_resources
}
