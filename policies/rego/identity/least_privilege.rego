package main


# Fail if any wildcard action exists on any user-attached policy
deny[msg] {
  some i
  user := input.iam.users[i]
  some p
  action := user.attached_policies[p].action
  action == "*"
  msg := sprintf("Wildcard action detected for user %s", [user.name])
}

# Fail if privileged role lacks MFA
deny[msg] {
  some r
  role := input.iam.roles[r]
  role.is_privileged
  not role.mfa_enforced
  msg := sprintf("MFA not enforced on privileged role %s", [role.name])
}

