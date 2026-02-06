package main

# ========================================
# Storage Policies
# ========================================

# Deny buckets without encryption
deny contains msg if {
	some i
	bucket := input.storage.buckets[i]
	not bucket.encryption.enabled
	msg := sprintf("FAIL: Bucket %q without encryption (DATA-001)", [bucket.name])
}

# Deny public buckets
deny contains msg if {
	some i
	bucket := input.storage.buckets[i]
	bucket.public == true
	msg := sprintf("FAIL: Bucket %q is public (DATA-002)", [bucket.name])
}

# Deny unencrypted volumes
deny contains msg if {
	some i
	volume := input.storage.volumes[i]
	volume.encrypted == false
	msg := sprintf("FAIL: Volume %q is not encrypted (DATA-003)", [volume.name])
}

# ========================================
# Network Policies
# ========================================

# Deny SSH open to internet
deny contains msg if {
	some i
	ingress := input.network.ingress[i]
	ingress.port == 22
	ingress.cidr == "0.0.0.0/0"
	msg := sprintf("FAIL: SSH (port 22) open to internet at index %v (NET-001)", [i])
}

# Deny RDP open to internet
deny contains msg if {
	some i
	ingress := input.network.ingress[i]
	ingress.port == 3389
	ingress.cidr == "0.0.0.0/0"
	msg := sprintf("FAIL: RDP (port 3389) open to internet at index %v (NET-002)", [i])
}

# Deny database ports open to internet
deny contains msg if {
	some i
	ingress := input.network.ingress[i]
	ingress.port == 3306
	ingress.cidr == "0.0.0.0/0"
	msg := sprintf("FAIL: Database port (3306) open to internet at index %v (NET-003)", [i])
}

# Deny HTTPS without WAF
deny contains msg if {
	some i
	ingress := input.network.ingress[i]
	ingress.port == 443
	ingress.behind_waf == false
	msg := sprintf("FAIL: HTTPS (port 443) without WAF at index %v (NET-004)", [i])
}

# ========================================
# Identity Policies
# ========================================

# Deny privileged roles without MFA
deny contains msg if {
	some i
	role := input.iam.roles[i]
	role.is_privileged == true
	role.mfa_enforced == false
	msg := sprintf("FAIL: Privileged role %q without MFA enforcement (ID-001)", [role.name])
}

# Deny wildcard policies on users
deny contains msg if {
	some i, j
	user := input.iam.users[i]
	policy := user.attached_policies[j]
	policy.action == "*"
	msg := sprintf("FAIL: User %q has wildcard policy (*) - violates least privilege (ID-002)", [user.name])
}

# Deny wildcard policies on roles
deny contains msg if {
	some i, j
	role := input.iam.roles[i]
	policy := role.policies[j]
	policy.action == "*"
	msg := sprintf("FAIL: Role %q has wildcard policy (*:*) - violates least privilege (ID-003)", [role.name])
}

# Deny S3 wildcard policies
deny contains msg if {
	some i, j
	user := input.iam.users[i]
	policy := user.attached_policies[j]
	startswith(policy.action, "s3:*")
	msg := sprintf("FAIL: User %q has S3 wildcard policy (s3:*) (ID-004)", [user.name])
}

# Deny EC2 wildcard policies
deny contains msg if {
	some i, j
	user := input.iam.users[i]
	policy := user.attached_policies[j]
	startswith(policy.action, "ec2:*")
	msg := sprintf("FAIL: User %q has EC2 wildcard policy (ec2:*) (ID-005)", [user.name])
}
