#!/bin/bash

# Script to fix policies and run tests

cd ~/cloud-compliance-automation

echo "========================================="
echo "Evaluation"
echo "========================================="
echo ""

# Create a backup of old policies
echo "1. Creating a backup..."
if [ -d "policies/rego" ]; then
  cp -r policies/rego policies/rego_backup_$(date +%Y%m%d_%H%M%S)
  echo "✅ Backup created"
else
  echo "⚠️  policies/rego directory does not exist"
fi
echo ""

# Create the new unified policy
echo "2. Creating the new policy..."
cat > policies/policy.rego << 'POLICY_EOF'
package main

# ========================================
# Storage Policies
# ========================================

# Deny buckets without encryption
deny[msg] {
    some i
    bucket := input.storage.buckets[i]
    not bucket.encryption.enabled
    msg := sprintf("FAIL: Bucket %q without encryption (DATA-001)", [bucket.name])
}

# Deny public buckets
deny[msg] {
    some i
    bucket := input.storage.buckets[i]
    bucket.public == true
    msg := sprintf("FAIL: Bucket %q is public (DATA-002)", [bucket.name])
}

# Deny unencrypted volumes
deny[msg] {
    some i
    volume := input.storage.volumes[i]
    volume.encrypted == false
    msg := sprintf("FAIL: Volume %q is not encrypted (DATA-003)", [volume.name])
}

# ========================================
# Network Policies
# ========================================

# Deny SSH open to internet
deny[msg] {
    some i
    ingress := input.network.ingress[i]
    ingress.port == 22
    ingress.cidr == "0.0.0.0/0"
    msg := sprintf("FAIL: SSH (port 22) open to internet at index %v (NET-001)", [i])
}

# Deny RDP open to internet
deny[msg] {
    some i
    ingress := input.network.ingress[i]
    ingress.port == 3389
    ingress.cidr == "0.0.0.0/0"
    msg := sprintf("FAIL: RDP (port 3389) open to internet at index %v (NET-002)", [i])
}

# Deny database ports open to internet
deny[msg] {
    some i
    ingress := input.network.ingress[i]
    ingress.port == 3306
    ingress.cidr == "0.0.0.0/0"
    msg := sprintf("FAIL: Database port (3306) open to internet at index %v (NET-003)", [i])
}

# Deny HTTPS without WAF
deny[msg] {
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
deny[msg] {
    some i
    role := input.iam.roles[i]
    role.is_privileged == true
    role.mfa_enforced == false
    msg := sprintf("FAIL: Privileged role %q without MFA enforcement (ID-001)", [role.name])
}

# Deny wildcard policies on users
deny[msg] {
    some i, j
    user := input.iam.users[i]
    policy := user.attached_policies[j]
    policy.action == "*"
    msg := sprintf("FAIL: User %q has wildcard policy (*) - violates least privilege (ID-002)", [user.name])
}

# Deny wildcard policies on roles
deny[msg] {
    some i, j
    role := input.iam.roles[i]
    policy := role.policies[j]
    policy.action == "*"
    msg := sprintf("FAIL: Role %q has wildcard policy (*:*) - violates least privilege (ID-003)", [role.name])
}

# Deny S3 wildcard policies
deny[msg] {
    some i, j
    user := input.iam.users[i]
    policy := user.attached_policies[j]
    startswith(policy.action, "s3:*")
    msg := sprintf("FAIL: User %q has S3 wildcard policy (s3:*) (ID-004)", [user.name])
}

# Deny EC2 wildcard policies
deny[msg] {
    some i, j
    user := input.iam.users[i]
    policy := user.attached_policies[j]
    startswith(policy.action, "ec2:*")
    msg := sprintf("FAIL: User %q has EC2 wildcard policy (ec2:*) (ID-005)", [user.name])
}
POLICY_EOF

echo "✅ New policy created at: policies/policy.rego"
echo ""

# Check for data files
echo "3. Checking data files..."
echo ""

scenarios=("scenario_1_secure" "scenario_2_insecure" "scenario_3_mixed")
found_files=0

for scenario in "${scenarios[@]}"; do
  if [ -f "evidence/input_${scenario}.json" ]; then
    echo "  ✅ evidence/input_${scenario}.json"
    found_files=$((found_files + 1))
  else
    echo "  ❌ evidence/input_${scenario}.json - not found"
  fi
done

echo ""

if [ $found_files -eq 0 ]; then
  echo "❌ No data files found!"
  echo ""
  echo "You must run fix_all_scenarios.sh first to generate the files."
  exit 1
fi

# Run tests
echo "========================================="
echo "Running tests on all scenarios"
echo "========================================="
echo ""

for scenario in "${scenarios[@]}"; do
  if [ ! -f "evidence/input_${scenario}.json" ]; then
    continue
  fi

  echo "========================================="
  echo "Scenario: $scenario"
  echo "========================================="

  # Show stats
  echo ""
  echo "--- Data statistics ---"
  cat evidence/input_${scenario}.json | jq -c '{
    network_rules: (.network.ingress | length),
    buckets: (.storage.buckets | length),
    volumes: (.storage.volumes // [] | length),
    users: (.iam.users | length),
    roles: (.iam.roles | length)
  }'

  # Run Conftest
  echo ""
  echo "--- Conftest results ---"
  conftest test evidence/input_${scenario}.json --policy policies/policy.rego

  echo ""
  echo "✅ Finished $scenario"
  echo ""
done

echo "========================================="
echo "✅ All tests completed!"
echo "========================================="
echo ""

# Summary of results
echo "========================================="
echo "Results summary"
echo "========================================="
echo ""

for scenario in "${scenarios[@]}"; do
  if [ ! -f "evidence/input_${scenario}.json" ]; then
    continue
  fi

  echo "--- $scenario ---"

  # Count violations
  failures=$(conftest test "evidence/input
_${scenario}.json" --policy policies/policy.rego 2>&1 | grep "FAIL" | wc -l)


  echo "Number of violations: $failures"
  echo ""
done

echo "========================================="
echo "Completed successfully!"
echo "========================================="
