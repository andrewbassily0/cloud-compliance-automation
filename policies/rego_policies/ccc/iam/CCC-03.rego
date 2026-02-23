package ccc.iam

# Framework: CCC
# Control ID: CCC-03
# Policy Reference: 2-2 Identity and Access Management
# Enforcement Mode: Runtime
# Evidence Type: Audit Logs

shared := {"admin","root","guest","shared"}
violation if {
  log := input.audit_logs[_]
  startswith(log.user, shared[_])
}
