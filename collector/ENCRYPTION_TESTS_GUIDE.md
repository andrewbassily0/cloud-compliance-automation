# Encryption Tests Guide

## Overview

This guide explains how to run encryption compliance tests for **REQ-007 (Encryption at Rest)** and **REQ-031 (TLS/SSL)** against any HIS system.

---

## Test Coverage

### REQ-007: Encryption at Rest
- ✅ PHI creation returns encrypted fields list
- ✅ PHI retrieval decrypts data properly
- ✅ Different sensitivity levels apply appropriate encryption:
  - `NORMAL`: No encryption
  - `SENSITIVE`: Partial encryption (≥2 fields)
  - `HIGHLY_SENSITIVE`: Full encryption (all 5 fields)
- ✅ End-to-end encryption workflow (create → retrieve → update)

### REQ-031: TLS/SSL Configuration
- ✅ HTTPS enforced (HTTP rejected or redirected)
- ✅ TLS 1.2+ version check
- ✅ Client certificate validation (mTLS)

---

## Prerequisites

### 1. Install Dependencies

```bash
cd ~/cloud-compliance-automation/collector
pip install -r requirements.txt
```

### 2. Prepare Certificates

Ensure you have the following certificates in `~/cloud-compliance-automation/testbed/certs/`:

- `client-cert.pem` - Client certificate
- `client-key.pem` - Client private key
- `ca.pem` - CA certificate

### 3. Start HIS Mock System

```bash
cd ~/cloud-compliance-automation/testbed
docker-compose up -d
```

---

## Running Tests

### Run All Encryption Tests

```bash
cd ~/cloud-compliance-automation/collector
pytest tests/test_encryption.py -v
```

### Run Specific Test Class

```bash
# Test encryption at rest only
pytest tests/test_encryption.py::TestEncryptionAtRest -v

# Test TLS/SSL only
pytest tests/test_encryption.py::TestTLSSSL -v

# Test integration workflow
pytest tests/test_encryption.py::TestEncryptionIntegration -v
```

### Run Specific Test

```bash
# Test PHI creation with encryption
pytest tests/test_encryption.py::TestEncryptionAtRest::test_phi_creation_returns_encrypted_fields -v

# Test sensitivity levels
pytest tests/test_encryption.py::TestEncryptionAtRest::test_sensitivity_levels_encryption -v

# Test HTTPS enforcement
pytest tests/test_encryption.py::TestTLSSSL::test_https_enforced -v
```

### Run with Markers

```bash
# Run all encryption tests
pytest -m encryption -v

# Run with detailed output
pytest -m encryption -v -s
```

---

## Environment Variables

You can customize test configuration using environment variables:

```bash
# Set HIS system URL
export HIS_MOCK_URL="https://localhost"

# Set certificate paths
export CLIENT_CERT="./certs/client-cert.pem"
export CLIENT_KEY="./certs/client-key.pem"
export CA_CERT="./certs/ca.pem"

# Run tests
pytest tests/test_encryption.py -v
```

---

## Expected Output

### Successful Test Run

```
tests/test_encryption.py::TestEncryptionAtRest::test_phi_creation_returns_encrypted_fields PASSED
✅ REQ-007: PHI created with 5 encrypted fields

tests/test_encryption.py::TestEncryptionAtRest::test_phi_retrieval_decrypts_data PASSED
✅ REQ-007: PHI retrieved and decrypted successfully

tests/test_encryption.py::TestEncryptionAtRest::test_sensitivity_levels_encryption PASSED
✅ REQ-007: NORMAL level encrypts 0 fields
✅ REQ-007: SENSITIVE level encrypts 2 fields
✅ REQ-007: HIGHLY_SENSITIVE level encrypts 5 fields

tests/test_encryption.py::TestTLSSSL::test_https_enforced PASSED
✅ REQ-031: HTTPS connection successful

tests/test_encryption.py::TestTLSSSL::test_tls_version PASSED
✅ REQ-031: TLS connection established

tests/test_encryption.py::TestTLSSSL::test_certificate_validation PASSED
✅ REQ-031: Client certificate accepted

tests/test_encryption.py::TestEncryptionIntegration::test_end_to_end_encryption_workflow PASSED
✅ Step 1: Created PHI with 5 encrypted fields
✅ Step 2: Retrieved and verified decrypted data
✅ Step 3: Updated PHI (re-encrypted)
✅ Step 4: Verified updated data encryption/decryption
✅ REQ-007: End-to-end encryption workflow completed successfully

=================== 7 passed in 2.34s ===================
```

---

## Test Reports

### Generate HTML Report

```bash
pytest tests/test_encryption.py --html=reports/encryption_report.html --self-contained-html
```

### Generate JSON Report

```bash
pytest tests/test_encryption.py --json-report --json-report-file=reports/encryption_report.json
```

### Generate Coverage Report

```bash
pytest tests/test_encryption.py --cov=. --cov-report=html:reports/coverage
```

---

## Troubleshooting

### Issue: "Client certificate required"

**Solution**: Ensure certificates are in the correct location:

```bash
ls -la ~/cloud-compliance-automation/testbed/certs/
```

If missing, regenerate certificates:

```bash
cd ~/cloud-compliance-automation/testbed
./generate_certs.sh
```

### Issue: "Connection refused"

**Solution**: Ensure HIS mock is running:

```bash
docker-compose ps
docker-compose logs his-mock | tail -20
```

### Issue: "ModuleNotFoundError: No module named 'encryption'"

**Solution**: Rebuild his-mock container:

```bash
docker-compose down
docker-compose build --no-cache his-mock
docker-compose up -d
```

### Issue: "SSL certificate verify failed"

**Solution**: Tests use `verify=False` for self-signed certificates. This is expected in test environments.

---

## Integration with CI/CD

### GitHub Actions Example

```yaml
name: Encryption Compliance Tests

on: [push, pull_request]

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v2
      
      - name: Start HIS Mock
        run: |
          cd testbed
          docker-compose up -d
          sleep 10
      
      - name: Run Encryption Tests
        run: |
          cd collector
          pip install -r requirements.txt
          pytest tests/test_encryption.py -v --html=reports/encryption_report.html
      
      - name: Upload Test Report
        uses: actions/upload-artifact@v2
        with:
          name: encryption-test-report
          path: collector/reports/encryption_report.html
```

---

## Next Steps

1. ✅ Run tests against his_mock (reference implementation)
2. ✅ Verify all tests pass
3. 📝 Document any failures or deviations
4. 🔄 Run tests against production HIS systems
5. 📊 Generate compliance reports

---

## Related Documentation

- [Collector README](./README.md)
- [Run Tests Guide](./RUN_TESTS_GUIDE.md)
- [SeHE Requirements](../docs/SEHE_REQUIREMENTS.md)

---

## Support

For issues or questions:
1. Check logs: `docker-compose logs his-mock`
2. Review test output: `pytest tests/test_encryption.py -v -s`
3. Contact: [Your support channel]
