[![CI](https://github.com/ShahadSM-25/cloud-compliance-automation/actions/workflows/ci.yml/badge.svg)](https://github.com/ShahadSM-25/cloud-compliance-automation/actions/workflows/ci.yml)

# Compliance Automation (Zero Trust + Policy-as-Code)

[![CI](https://github.com/shahad/cloud-compliance-automation/actions/workflows/policy-check.yml/badge.svg)](https://github.com/shahad/cloud-compliance-automation/actions/workflows/policy-check.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)
![OPA](https://img.shields.io/badge/OPA%20%2B%20Conftest-Policy--as--Code-blue)
![Terraform](https://img.shields.io/badge/Terraform-1.13%2B-623CE4)
![Python](https://img.shields.io/badge/Python-3.12-3776AB)

# Compliance Automation (Zero Trust + Policy-as-Code)

Focus: **Compliance Automation** for HIPAA / SeHE / CCC via **Policy-as-Code**.

---

## Prerequisites

- **Terraform** 1.13+
- **Python** 3.12+
- **OPA** (Open Policy Agent) - for policy evaluation
- **Checkov** - `pip install checkov`
- **Docker & Docker Compose** - for testbed runtime evidence (recommended)
- **jq** (optional) - for JSON parsing and viewing results

---

## Quickstart

This quickstart covers the **complete compliance workflow**: IaC evidence + Runtime evidence + Policy evaluation.

### Step 1: IaC Evidence Collection (Terraform + Checkov)

```bash
# Initialize Terraform
terraform -chdir=iac/terraform init

# Generate plan
terraform -chdir=iac/terraform plan -out tfplan

# Export plan to JSON
terraform -chdir=iac/terraform show -json tfplan > evidence/tfplan.json

# Collect Terraform evidence
python3 collectors/collect_tfplan_to_input.py evidence/tfplan.json evidence/input_from_tfplan.json

# Run Checkov security scan
checkov -f evidence/tfplan.json -o json > evidence/checkov.json
```

### Step 2: Runtime Evidence Collection (Testbed)

```bash
# Start testbed
cd testbed
docker-compose up -d

# Wait for collector to finish (~30 seconds)
sleep 30
docker-compose logs collector

# Stop testbed
docker-compose down
cd ..
```

**Output**: `evidence/runtime/runtime_results.json` with 11 runtime compliance checks.

### Step 3: Policy Evaluation (OPA/Conftest)

```bash
# Evaluate all evidence against Rego policies
conftest test evidence/ --policy policies/rego/
```

### Step 4: Dashboard (Optional)

```bash
# Merge all evidence
python3 merge_evidence.py

# Launch dashboard
streamlit run dashboard/app.py

# Upload evidence/compliance_input.json in the UI
```

**Result**: Complete compliance report covering IaC + Runtime controls mapped to HIPAA, SeHE, and CCC frameworks.

---

## Testbed & Runtime Evidence

This project includes a **dockerized testbed** that simulates a Health Information System (HIS) to collect **runtime compliance evidence**.

### What is the Testbed?

The testbed is a complete Docker Compose environment consisting of:

- **HIS Mock Application** (FastAPI) - Simulates a healthcare system with:
  - User authentication (admin/doctor/nurse roles)
  - Role-Based Access Control (RBAC)
  - Audit logging
  - Patient data APIs
- **PostgreSQL Database** - Stores HIS data
- **Nginx Reverse Proxy** - Adds security headers and routing
- **Runtime Evidence Collector** - Automatically validates 11 runtime compliance controls

### Why Runtime Evidence?

Compliance requires both **static analysis** (IaC/Terraform) and **runtime validation** (actual system behavior). The testbed validates:

- ✅ Authentication & Authorization (RBAC)
- ✅ Audit logging and monitoring
- ✅ Security headers (CSP, XFO, X-Content-Type-Options)
- ✅ Session management
- ✅ Access control enforcement

### Runtime Controls Covered

The collector performs **11 automated checks**:

| Control ID | Title | Severity |
|------------|-------|----------|
| RUNTIME-AVAIL-01 | Service availability | HIGH |
| RUNTIME-WEB-HEADERS-01 | Security headers present | MEDIUM |
| RUNTIME-AUTH-LOGIN-01 | User authentication | HIGH |
| RUNTIME-RBAC-READ-01 | Authenticated users can read | HIGH |
| RUNTIME-RBAC-WRITE-01 | Non-admin cannot create (403) | CRITICAL |
| RUNTIME-RBAC-ADMIN-01 | Admin can create resources | HIGH |
| RUNTIME-LOG-EXIST-01 | Audit log file exists | HIGH |
| RUNTIME-LOG-NONEMPTY-01 | Audit log has entries | HIGH |
| RUNTIME-LOG-COVERAGE-01 | Audit log covers key endpoints | MEDIUM |
| RUNTIME-CONFIG-01 | Config has RBAC/Audit flags | MEDIUM |
| RUNTIME-SESSION-01 | Session timeout configured | MEDIUM |

These runtime controls are automatically mapped to CCC controls via `mappings/runtime_control_map.json`.

### How to Run Testbed

#### 1. Start the testbed
```bash
cd testbed
docker-compose up -d
```

#### 2. Wait for collector to finish
```bash
# Wait ~30 seconds, then check logs
docker-compose logs collector
```

#### 3. View runtime evidence
```bash
# View all runtime checks
cat ../evidence/runtime/runtime_results.json | jq '.[] | {control_id, title, status}'

# View audit trail
cat ../evidence/runtime/audit.jsonl | head -5

# View config snapshot
cat ../evidence/runtime/config_snapshot.json
```

#### 4. Stop testbed
```bash
docker-compose down
cd ..
```

### Testbed Architecture

```
┌─────────────────────────────────────────┐
│         Docker Compose Testbed          │
└─────────────────────────────────────────┘
              │
    ┌─────────┼─────────┬─────────┐
    │         │         │         │
┌───▼───┐ ┌──▼───┐ ┌───▼────┐ ┌──▼────────┐
│Postgres│ │ HIS  │ │ Nginx  │ │ Collector │
│   DB   │ │ Mock │ │ Proxy  │ │  (Auto)   │
└────────┘ └──┬───┘ └───┬────┘ └──┬────────┘
              │         │         │
              └─────────┴─────────┘
                       │
              ┌────────▼────────┐
              │ evidence/runtime/│
              │ - runtime_results.json
              │ - audit.jsonl
              │ - config_snapshot.json
              └─────────────────┘
```

### Troubleshooting

**Problem**: Collector fails with connection error
```bash
# Check if services are running
docker-compose ps

# Check service logs
docker-compose logs his-mock
docker-compose logs nginx
```

**Problem**: No runtime evidence files generated
```bash
# Check collector logs
docker-compose logs collector

# Manually run collector
docker-compose run collector python3 /app/collect_runtime_evidence.py
```

**Problem**: Port 8080 already in use
```bash
# Edit docker-compose.yml and change nginx port:
ports:
  - "8081:8080"  # Use 8081 instead
```

---
