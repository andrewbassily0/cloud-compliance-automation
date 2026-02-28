package hipaa.authentication
import future.keywords

# Framework: HIPAA
# Control ID: TC-11
# Policy Reference: §164.312(d) – Person or Entity Authentication
# Enforcement Mode: Runtime
# Evidence Type: Access Logs / API Gateway Logs

deny contains {"msg": "TC-11 violation detected", "metadata": {"id": "TC-11"}} if {
  req := input.http_requests[_]
  req.resource.contains_ephi == true
  req.session.authenticated == false
}
