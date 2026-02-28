package ccc.iam
import future.keywords

# Framework: CCC
# Control ID: CCC-07
# Policy Reference: 2-2 Identity and Access Management
# Enforcement Mode: Runtime
# Evidence Type: Authentication Logs

default threshold := 5
deny contains {"msg": "CCC-07 violation detected", "metadata": {"id": "CCC-07"}} if {
  log := input.auth_logs[_]
  user := log.user
  attempts := [l | l := input.auth_logs[_]; l.success == false; l.user == user]
  count(attempts) > threshold
  not input.blocks[user]
}
