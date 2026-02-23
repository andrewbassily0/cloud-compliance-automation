package ccc.iam

# Framework: CCC
# Control ID: CCC-07
# Policy Reference: 2-2 Identity and Access Management
# Enforcement Mode: Runtime
# Evidence Type: Authentication Logs

default threshold := 5
violation if {
  attempts := [l | l := input.auth_logs[_]; l.success == false; l.user == user]
  count(attempts) > threshold
  not input.blocks[user]
}
