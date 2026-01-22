# How to Run

This guide covers running the compliance automation system locally and in CI/CD.

---

## Local Run (Complete Workflow)

### Prerequisites
Ensure you have installed:
- Terraform 1.13+
- Python 3.12+
- OPA (Open Policy Agent)
- Checkov (`pip install checkov`)
- Docker & Docker Compose
- jq (optional, for JSON parsing)

---

### Step 1: IaC Evidence Collection

Run from repository root:

```bash
# Initialize Terraform
terraform -chdir=iac/terraform init

# Generate infrastructure plan
terraform -chdir=iac/terraform plan -var "allow_any_inbound=false" -out tfplan

# Export plan to JSON
terraform -chdir=iac/terraform show -json tfplan > evidence/tfplan.json

# Collect normalized Terraform evidence
python3 collectors/collect_tfplan_to_input.py evidence/tfplan.json evidence/input_from_tfplan.json

# Run Checkov security scan
checkov -f evidence/tfplan.json -o json > evidence/checkov.json
```

**Output**:
- `evidence/tfplan.json` - Raw Terraform plan
- `evidence/input_from_tfplan.json` - Normalized IaC evidence
- `evidence/checkov.json` - Security scan results

---

### Step 2: Runtime Evidence Collection (Testbed)

```bash
# Navigate to testbed directory
cd testbed

# Start all services (HIS Mock, PostgreSQL, Nginx, Collector)
docker-compose up -d

# Wait for collector to finish (~30 seconds)
sleep 30

# Check collector logs
docker-compose logs collector

# Verify evidence files were created
ls -lh ../evidence/runtime/

# Stop and clean up testbed
docker-compose down

# Return to repo root
cd ..
```

**Output**:
- `evidence/runtime/runtime_results.json` - 11 runtime compliance checks
- `evidence/runtime/audit.jsonl` - Audit trail of API calls
- `evidence/runtime/config_snapshot.json` - System configuration
- `evidence/runtime/headers_check.json` - Security headers validation

**View Runtime Results**:
```bash
# View all checks with status
cat evidence/runtime/runtime_results.json | jq '.[] | {control_id, title, status, severity}'

# Count passed vs failed
cat evidence/runtime/runtime_results.json | jq '[.[] | .status] | group_by(.) | map({status: .[0], count: length})'

# View only failed checks
cat evidence/runtime/runtime_results.json | jq '.[] | select(.status == "FAIL")'
```

---

### Step 3: Policy Evaluation

```bash
# Evaluate all evidence against Rego policies
conftest test evidence/ --policy policies/rego/

# Or test specific domains
conftest test evidence/ --policy policies/rego/identity/
conftest test evidence/ --policy policies/rego/network/
conftest test evidence/ --policy policies/rego/data/
```

**Output**: Pass/Fail status for each control with violation details.

---

### Step 4: Dashboard (Optional)

```bash
# Merge all evidence into single file
python3 merge_evidence.py

# Launch Streamlit dashboard
streamlit run dashboard/app.py

# Open browser to http://localhost:8501
# Upload evidence/compliance_input.json in the UI
```

---

## CI Run (GitHub Actions)

### Automated Pipeline

Pushing any PR triggers `.github/workflows/ci.yml` which:

1. **Checks out code**
2. **Runs IaC evidence collection** (Terraform + Checkov)
3. **Runs testbed** (Docker Compose)
4. **Evaluates policies** (Conftest)
5. **Fails build** on violations of severity `high` or `critical`
6. **Annotates PR** with specific compliance issues

### CI Workflow Structure

```yaml
name: CI
on: [push, pull_request]

jobs:
  compliance-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      
      - name: Setup Terraform
        uses: hashicorp/setup-terraform@v2
      
      - name: IaC Evidence
        run: |
          terraform -chdir=iac/terraform init
          terraform -chdir=iac/terraform plan -out tfplan
          terraform -chdir=iac/terraform show -json tfplan > evidence/tfplan.json
          python3 collectors/collect_tfplan_to_input.py evidence/tfplan.json evidence/input_from_tfplan.json
          checkov -f evidence/tfplan.json -o json > evidence/checkov.json
      
      - name: Runtime Evidence (Testbed)
        run: |
          cd testbed
          docker-compose up -d
          sleep 30
          docker-compose logs collector
          docker-compose down
          cd ..
      
      - name: Policy Evaluation
        run: |
          conftest test evidence/ --policy policies/rego/ --fail-on-warn
```

### Viewing CI Results

- **GitHub Actions tab**: View full pipeline logs
- **PR annotations**: See inline compliance violations
- **Artifacts**: Download evidence files for local inspection

---

## Troubleshooting

### IaC Issues

**Problem**: Terraform init fails
```bash
# Clear cache and retry
rm -rf iac/terraform/.terraform
terraform -chdir=iac/terraform init
```

**Problem**: Checkov not found
```bash
# Install Checkov
pip install checkov

# Or use pipx
pipx install checkov
```

---

### Testbed Issues

**Problem**: Docker Compose fails to start
```bash
# Check Docker is running
docker ps

# Check logs for specific service
docker-compose logs his-mock
docker-compose logs postgres
docker-compose logs nginx
```

**Problem**: Collector doesn't produce evidence
```bash
# Check collector logs
docker-compose logs collector

# Manually run collector
docker-compose run collector python3 /app/collect_runtime_evidence.py

# Check if HIS Mock is responding
curl http://localhost:8080/health
```

**Problem**: Port 8080 already in use
```bash
# Option 1: Stop conflicting service
sudo lsof -i :8080
sudo kill -9 <PID>

# Option 2: Change port in docker-compose.yml
# Edit testbed/docker-compose.yml:
ports:
  - "8081:8080"  # Use 8081 instead
```

**Problem**: Permission denied on evidence directory
```bash
# Fix permissions
sudo chown -R $USER:$USER evidence/
chmod -R 755 evidence/
```

---

### Policy Evaluation Issues

**Problem**: Conftest not found
```bash
# Install Conftest
# macOS
brew install conftest

# Linux
wget https://github.com/open-policy-agent/conftest/releases/download/v0.45.0/conftest_0.45.0_Linux_x86_64.tar.gz
tar xzf conftest_0.45.0_Linux_x86_64.tar.gz
sudo mv conftest /usr/local/bin/
```

**Problem**: Rego policy syntax error
```bash
# Format all policies
opa fmt -w policies/rego/

# Test specific policy
opa test policies/rego/identity/
```

---

## Advanced Usage

### Running Specific Checks Only

**IaC only**:
```bash
terraform -chdir=iac/terraform plan -out tfplan
terraform -chdir=iac/terraform show -json tfplan > evidence/tfplan.json
conftest test evidence/tfplan.json --policy policies/rego/
```

**Runtime only**:
```bash
cd testbed && docker-compose up -d && sleep 30 && docker-compose down && cd ..
conftest test evidence/runtime/ --policy policies/rego/
```

### Custom Terraform Variables

```bash
# Allow inbound traffic (for testing)
terraform -chdir=iac/terraform plan -var "allow_any_inbound=true" -out tfplan

# Custom CIDR ranges
terraform -chdir=iac/terraform plan -var "admin_cidrs=[\"10.0.0.0/8\"]" -out tfplan
```

### Continuous Runtime Monitoring

To run testbed continuously for development:

```bash
cd testbed
docker-compose up  # Without -d flag for live logs

# In another terminal, manually trigger collector
docker-compose exec collector python3 /app/collect_runtime_evidence.py
```

---

## Clean Up

### Remove all evidence files
```bash
rm -rf evidence/*.json
rm -rf evidence/runtime/*
```

### Reset Terraform state
```bash
terraform -chdir=iac/terraform destroy
rm -rf iac/terraform/.terraform
rm iac/terraform/tfplan
```

### Remove Docker volumes
```bash
cd testbed
docker-compose down -v  # -v removes volumes
cd ..
```

---
