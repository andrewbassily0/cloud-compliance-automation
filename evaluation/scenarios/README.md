# Evaluation Scenarios

This directory contains 3 Terraform scenarios for testing and evaluating the compliance automation system.

---

## Scenarios Overview

| Scenario | Description | Expected Violations | Purpose |
|----------|-------------|---------------------|---------|
| **Scenario 1: Secure** | Fully compliant baseline | 0-2 (minor warnings) | Establish baseline for compliant infrastructure |
| **Scenario 2: Insecure** | Multiple intentional misconfigurations | 15-20 violations | Test detection of critical security issues |
| **Scenario 3: Mixed** | Partially compliant with some issues | 6-10 violations | Test real-world mixed compliance scenarios |

---

## Scenario 1: Secure (Compliant Baseline)

### Configuration:
- ✅ SSH/RDP restricted to admin subnet (10.0.1.0/24)
- ✅ All storage encrypted (AES256)
- ✅ All buckets private with versioning
- ✅ MFA enforced on all privileged roles
- ✅ No wildcard IAM policies (scoped actions only)
- ✅ CIS-compliant workload images
- ✅ No critical CVEs

### Expected Results:
- **Pass Rate**: 95-100%
- **Violations**: 0-2 (low severity warnings only)
- **Controls Covered**: All baseline controls should pass

### Ground Truth Violations:
None (or 1-2 acceptable warnings like "consider enabling CloudTrail")

---

## Scenario 2: Insecure (Multiple Misconfigurations)

### Configuration:
- ❌ SSH open to 0.0.0.0/0
- ❌ RDP open to 0.0.0.0/0
- ❌ Database port (3306) open to internet
- ❌ HTTPS without WAF
- ❌ All storage unencrypted
- ❌ Public buckets with sensitive data
- ❌ Wildcard IAM policies (*:*)
- ❌ No MFA on privileged roles
- ❌ Critical CVEs in workload images
- ❌ No CIS compliance

### Expected Results:
- **Pass Rate**: 0-20%
- **Violations**: 15-20 (high/critical severity)
- **Controls Covered**: Should detect all major violations

### Ground Truth Violations (18 total):

#### Network (4 violations):
1. SSH open to 0.0.0.0/0 (CCC-3-1-N-3, HIPAA 164.312(a)(1))
2. RDP open to 0.0.0.0/0 (CCC-3-1-N-3)
3. Database open to internet (CCC-3-1-N-2)
4. HTTPS without WAF (CCC-3-2-N-4)

#### Storage (5 violations):
5. Bucket "ehr-backups" unencrypted (CCC-5-1-D-1, HIPAA 164.312(a)(2)(iv))
6. Bucket "ehr-backups" public (HIPAA 164.312(a)(1))
7. Bucket "patient-data" unencrypted (CCC-5-1-D-1)
8. Bucket "patient-data" public (HIPAA 164.312(a)(1))
9. Volume "db-volume-1" unencrypted (CCC-5-1-D-1)

#### Identity (5 violations):
10. User "admin-user" has wildcard policy (CCC-2-2-P-1-6)
11. User "developer" has S3:* wildcard (CCC-2-2-P-1-6)
12. Role "platform-admin" no MFA (CCC-2-2-P-1-9, HIPAA 164.308(a)(3))
13. Role "platform-admin" has *:* policy (CCC-2-2-P-1-6)
14. Role "app-role" has wildcard policy (CCC-2-2-P-1-6)

#### Workload (4 violations):
15. Image "his-app" has 5 critical CVEs (CCC-4-2-W-1)
16. Image "his-app" no CIS compliance (CCC-4-2-W-1)
17. Image "his-db" has 3 critical CVEs (CCC-4-2-W-1)
18. Image "his-db" no CIS compliance (CCC-4-2-W-1)

---

## Scenario 3: Mixed (Partial Compliance)

### Configuration:
- ✅ SSH/RDP restricted to admin subnet
- ❌ Database port (5432) open to internet
- ❌ App port (8080) open without WAF
- ✅ Some storage encrypted
- ❌ Some storage unencrypted
- ⚠️ Public bucket (may be acceptable for assets)
- ✅ MFA on some privileged roles
- ❌ No MFA on backup role (privileged)
- ⚠️ Some wildcard policies
- ✅ Some CIS-compliant images
- ❌ One image with critical CVE

### Expected Results:
- **Pass Rate**: 50-70%
- **Violations**: 6-10 (mixed severity)
- **Controls Covered**: Should detect partial compliance

### Ground Truth Violations (8 total):

#### Network (2 violations):
1. PostgreSQL (5432) open to internet (CCC-3-1-N-2)
2. App port (8080) open without WAF (CCC-3-2-N-4)

#### Storage (3 violations):
3. Bucket "temp-files" unencrypted (CCC-5-1-D-1)
4. Bucket "public-assets" unencrypted + public (CCC-5-1-D-1) - may be acceptable
5. Volume "app-volume-1" unencrypted (CCC-5-1-D-1)

#### Identity (2 violations):
6. User "developer" has S3:* wildcard (CCC-2-2-P-1-6)
7. Role "backup-role" no MFA despite being privileged (CCC-2-2-P-1-9)

#### Workload (1 violation):
8. Image "his-db" has 1 critical CVE (CCC-4-2-W-1)

---

## Running the Scenarios

### For each scenario:

```bash
cd evaluation/scenarios/scenario_X_name

# 1. Initialize Terraform
terraform init

# 2. Generate plan
terraform plan -out tfplan

# 3. Export to JSON
terraform show -json tfplan > ../../../evidence/tfplan_scenarioX.json

# 4. Collect evidence
cd ../../..
python3 collectors/collect_tfplan_to_input.py \
  evidence/tfplan_scenarioX.json \
  evidence/input_scenarioX.json

# 5. Run Checkov
checkov -f evidence/tfplan_scenarioX.json \
  -o json > evidence/checkov_scenarioX.json

# 6. Evaluate policies
conftest test evidence/input_scenarioX.json \
  --policy policies/rego/

# 7. Record results
```

---

## Metrics to Collect

For each scenario, record:

### Accuracy Metrics:
- **TP (True Positives)**: Violations correctly detected
- **FP (False Positives)**: False alarms
- **FN (False Negatives)**: Missed violations
- **TN (True Negatives)**: Correct passes

### Performance Metrics:
- **Scan Time**: Total time from plan to results
- **Resources Scanned**: Number of resources evaluated
- **Policies Evaluated**: Number of rules executed

### Coverage Metrics:
- **Controls Tested**: Which CCC/HIPAA/SeHE controls
- **Pass Rate**: Percentage of controls passed
- **Severity Distribution**: Critical/High/Medium/Low

---

## Expected Results Summary

| Scenario | Ground Truth Violations | Expected TP | Expected FP | Expected FN | Precision Target | Recall Target |
|----------|------------------------|-------------|-------------|-------------|------------------|---------------|
| Scenario 1 (Secure) | 0 | 0 | 0-2 | 0 | N/A | N/A |
| Scenario 2 (Insecure) | 18 | 16-18 | 0-2 | 0-2 | >90% | >85% |
| Scenario 3 (Mixed) | 8 | 7-8 | 0-1 | 0-1 | >85% | >85% |

---

## Notes

- **Scenario 1** establishes the baseline - should have minimal violations
- **Scenario 2** tests detection capability - should catch most/all violations
- **Scenario 3** tests real-world scenarios - should handle nuanced cases

Use these scenarios to calculate Precision, Recall, and Accuracy for the evaluation chapter.
