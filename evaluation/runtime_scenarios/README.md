# Runtime Evaluation Scenarios

This directory contains 3 Docker Compose configurations for testing runtime compliance checks using the HIS testbed.

---

## Scenarios Overview

| Scenario | Description | Expected Violations | Purpose |
|----------|-------------|---------------------|---------|
| **Runtime 1: Secure** | Fully compliant runtime configuration | 0-1 violations | Establish baseline for secure runtime |
| **Runtime 2: Insecure** | Multiple runtime misconfigurations | 7-9 violations | Test detection of runtime security issues |
| **Runtime 3: Mixed** | Partially compliant runtime | 3-4 violations | Test real-world mixed runtime scenarios |

---

## Runtime Scenario 1: Secure

### Configuration:
- ✅ MFA required (simulated)
- ✅ RBAC enabled
- ✅ Audit logging enabled
- ✅ Session timeout: 15 minutes
- ✅ All security headers present:
  - X-Frame-Options: DENY
  - Content-Security-Policy
  - Strict-Transport-Security
  - X-Content-Type-Options
  - X-XSS-Protection
  - Referrer-Policy

### Expected Results:
- **Pass Rate**: 100% (11/11 checks)
- **Violations**: 0
- **Runtime Controls**: All should pass

### Ground Truth Violations:
**0 violations** - All 11 runtime checks should pass

---

## Runtime Scenario 2: Insecure

### Configuration:
- ❌ MFA disabled
- ❌ RBAC disabled
- ❌ Audit logging disabled
- ❌ Session timeout: 480 minutes (8 hours!)
- ❌ NO security headers

### Expected Results:
- **Pass Rate**: 18-27% (2-3/11 checks)
- **Violations**: 8-9 (high severity)
- **Runtime Controls**: Should detect all major violations

### Ground Truth Violations (8 total):

1. **RUNTIME-AUTH-LOGIN-01**: Authentication may be weak (no MFA) ❌
2. **RUNTIME-RBAC-READ-01**: RBAC not enforced for read operations ❌
3. **RUNTIME-RBAC-WRITE-01**: RBAC not enforced for write operations ❌
4. **RUNTIME-RBAC-ADMIN-01**: RBAC not enforced for admin operations ❌
5. **RUNTIME-LOG-EXIST-01**: Audit log file missing ❌
6. **RUNTIME-LOG-NONEMPTY-01**: Audit log empty ❌
7. **RUNTIME-LOG-COVERAGE-01**: Audit log missing required events ❌
8. **RUNTIME-SESSION-01**: Session timeout too long (480 > 30 minutes) ❌

**May pass** (2-3 checks):
- RUNTIME-AVAIL-01: Service availability ✅ (service is running)
- RUNTIME-WEB-HEADERS-01: Security headers ❌ (all missing)
- RUNTIME-CONFIG-01: Config validation ⚠️ (depends on implementation)

---

## Runtime Scenario 3: Mixed

### Configuration:
- ❌ MFA disabled
- ✅ RBAC enabled
- ✅ Audit logging enabled
- ⚠️ Session timeout: 60 minutes (acceptable but not ideal)
- ⚠️ Partial security headers:
  - X-Frame-Options: SAMEORIGIN (less strict)
  - X-Content-Type-Options: nosniff ✅
  - Missing: CSP, HSTS, X-XSS-Protection

### Expected Results:
- **Pass Rate**: 64-73% (7-8/11 checks)
- **Violations**: 3-4 (mixed severity)
- **Runtime Controls**: Should detect partial compliance

### Ground Truth Violations (4 total):

1. **RUNTIME-AUTH-LOGIN-01**: No MFA ❌
2. **RUNTIME-WEB-HEADERS-01**: Missing CSP, HSTS, X-XSS-Protection ❌
3. **RUNTIME-SESSION-01**: Session timeout 60 minutes (borderline, may fail if threshold < 60) ⚠️
4. **RUNTIME-CONFIG-01**: MFA config not optimal ⚠️

**Should pass** (7-8 checks):
- RUNTIME-AVAIL-01: Service availability ✅
- RUNTIME-RBAC-READ-01: RBAC enforced ✅
- RUNTIME-RBAC-WRITE-01: RBAC enforced ✅
- RUNTIME-RBAC-ADMIN-01: RBAC enforced ✅
- RUNTIME-LOG-EXIST-01: Audit log exists ✅
- RUNTIME-LOG-NONEMPTY-01: Audit log has entries ✅
- RUNTIME-LOG-COVERAGE-01: Audit log covers required events ✅

---

## Running the Scenarios

### For each runtime scenario:

```bash
cd evaluation/runtime_scenarios/runtime_X_name

# 1. Build and start testbed
docker-compose up -d

# 2. Wait for collector to finish (30-40 seconds)
sleep 40

# 3. Check logs
docker-compose logs collector

# 4. View results
cat ../../evidence/runtime_<scenario>/runtime_results.json | jq

# 5. Record metrics
# - Which checks passed/failed
# - Scan time
# - Any errors

# 6. Stop testbed
docker-compose down -v

# 7. Clean up evidence for next run
rm -rf ../../evidence/runtime_<scenario>/
```

---

## Port Mapping

To avoid conflicts when running scenarios:

| Scenario | Nginx Port | Access URL |
|----------|-----------|------------|
| Runtime 1 (Secure) | 8081 | http://localhost:8081 |
| Runtime 2 (Insecure) | 8082 | http://localhost:8082 |
| Runtime 3 (Mixed) | 8083 | http://localhost:8083 |

---

## Evidence Files

Each scenario produces evidence in:
```
evidence/
├── runtime_secure/
│   ├── runtime_results.json      ← Main results
│   ├── audit.jsonl               ← Audit logs
│   └── config_snapshot.json      ← Config at runtime
├── runtime_insecure/
│   └── ...
└── runtime_mixed/
    └── ...
```

---

## Metrics to Collect

For each scenario, record:

### Accuracy Metrics:
- **TP (True Positives)**: Runtime violations correctly detected
- **FP (False Positives)**: False alarms
- **FN (False Negatives)**: Missed runtime violations
- **TN (True Negatives)**: Correct passes

### Performance Metrics:
- **Startup Time**: Time for testbed to be ready
- **Scan Time**: Time for collector to complete
- **Total Time**: Startup + Scan
- **Checks Executed**: Number of runtime controls evaluated

### Coverage Metrics:
- **Runtime Controls Tested**: Which RUNTIME-* controls
- **Pass Rate**: Percentage of checks passed
- **CCC Mapping**: Which CCC controls are covered

---

## Expected Results Summary

| Scenario | Ground Truth Violations | Expected TP | Expected FP | Expected FN | Precision Target | Recall Target |
|----------|------------------------|-------------|-------------|-------------|------------------|---------------|
| Runtime 1 (Secure) | 0 | 0 | 0 | 0 | N/A | N/A |
| Runtime 2 (Insecure) | 8 | 7-8 | 0-1 | 0-1 | >85% | >85% |
| Runtime 3 (Mixed) | 4 | 3-4 | 0-1 | 0-1 | >75% | >75% |

---

## Integration with IaC Scenarios

Runtime scenarios complement IaC scenarios:

- **IaC** tests infrastructure-as-code compliance (network, storage, identity, workload)
- **Runtime** tests application runtime compliance (auth, RBAC, logging, headers, sessions)

Together they provide **full-stack compliance validation**:
```
IaC (Terraform) → Infrastructure Layer
Runtime (Testbed) → Application Layer
```

---

## Troubleshooting

### Issue: Collector doesn't produce evidence
**Solution**: Check collector logs: `docker-compose logs collector`

### Issue: Port already in use
**Solution**: Change port in docker-compose.yml or stop conflicting service

### Issue: Testbed fails to start
**Solution**: 
```bash
docker-compose down -v  # Clean up
docker-compose build --no-cache  # Rebuild
docker-compose up -d  # Restart
```

### Issue: Evidence directory not found
**Solution**: Create evidence directories:
```bash
mkdir -p ../../evidence/runtime_{secure,insecure,mixed}
```

---

## Notes

- Each scenario uses a separate evidence directory to avoid conflicts
- Scenarios can be run sequentially or in parallel (different ports)
- Clean up Docker volumes between runs to ensure fresh state
- The collector automatically maps RUNTIME-* controls to CCC controls using `runtime_control_map.json`
