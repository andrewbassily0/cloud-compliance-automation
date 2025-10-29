package main


# Block any 0.0.0.0/0 inbound rule unless allowed via 80/443 and behind WAF
deny[msg] {
  some r
  rule := input.network.ingress[r]
  rule.cidr == "0.0.0.0/0"
  not allowed_public_service(rule)
  msg := sprintf("Internet-exposed ingress not permitted: %v", [rule])
}

allowed_public_service(rule) {
  rule.port == 80
  rule.behind_waf
}
allowed_public_service(rule) {
  rule.port == 443
  rule.behind_waf
}

