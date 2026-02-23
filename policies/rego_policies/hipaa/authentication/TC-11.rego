package hipaa.authentication

# Framework: HIPAA
# Control ID: TC-11
# Policy Reference: §164.312(d) – Person or Entity Authentication
# Enforcement Mode: Runtime
# Evidence Type: Access Logs / API Gateway Logs

violation if {
  req := input.http_requests[_]
  req.resource.contains_ephi == true
  req.session.authenticated == false
}
