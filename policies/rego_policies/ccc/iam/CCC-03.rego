package ccc.iam
import future.keywords

# Framework: CCC
# Control ID: CCC-03
# Policy Reference: 2-2 Identity and Access Management
# Enforcement Mode: Runtime
# Evidence Type: Audit Logs

shared := {"admin","root","guest","shared"}
deny contains {"msg": "CCC-03 violation detected", "metadata": {"id": "CCC-03"}} if {
  log := input.audit_logs[_]
  startswith(log.user, shared[_])
}
