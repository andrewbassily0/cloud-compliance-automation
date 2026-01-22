# Architecture (Compliance Automation)

This document describes the architecture of the compliance automation system, which validates infrastructure and runtime compliance against HIPAA, SeHE, and CCC frameworks using **Policy-as-Code**.

---

## Overview

The system follows a **layered architecture** that separates concerns:

1. **Mapping Layer** - Defines control-to-rule relationships
2. **Evidence Collection Layer** - Gathers compliance evidence from multiple sources
3. **Policy Evaluation Layer** - Validates evidence against Rego policies
4. **Reporting Layer** - Presents compliance status

---

## Architecture Diagram

```
┌─────────────────────────────────────────────────────────────┐
│                   Compliance Frameworks                      │
│              HIPAA  /  SeHE  /  CCC Controls                 │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                      Mapping Layer                           │
│  controls_map.yaml  +  runtime_control_map.json             │
│  (Control ID → Rule ID → Evidence Type → Pass Criteria)     │
└─────────────────────────────────────────────────────────────┘
                              │
                ┌─────────────┴─────────────┐
                ▼                           ▼
┌───────────────────────────┐   ┌───────────────────────────┐
│   IaC Evidence Source     │   │  Runtime Evidence Source  │
│                           │   │                           │
│  ┌─────────────────────┐ │   │  ┌─────────────────────┐  │
│  │ Terraform Plan/State│ │   │  │  Testbed (Docker)   │  │
│  └──────────┬──────────┘ │   │  │  ┌───────────────┐  │  │
│             │             │   │  │  │ HIS Mock App  │  │  │
│  ┌──────────▼──────────┐ │   │  │  │ (FastAPI)     │  │  │
│  │ Checkov Scanner     │ │   │  │  ├───────────────┤  │  │
│  └──────────┬──────────┘ │   │  │  │ PostgreSQL    │  │  │
│             │             │   │  │  ├───────────────┤  │  │
│  ┌──────────▼──────────┐ │   │  │  │ Nginx Proxy   │  │  │
│  │ Collectors          │ │   │  │  └───────┬───────┘  │  │
│  │ (Python scripts)    │ │   │  │          │          │  │
│  └──────────┬──────────┘ │   │  │  ┌───────▼───────┐  │  │
│             │             │   │  │  │   Collector   │  │  │
│             ▼             │   │  │  │  (11 checks)  │  │  │
│  evidence/tfplan.json    │   │  │  └───────┬───────┘  │  │
│  evidence/checkov.json   │   │  │          │          │  │
│  evidence/input_*.json   │   │  │          ▼          │  │
│                           │   │  │  evidence/runtime/  │  │
└───────────────────────────┘   └───────────────────────────┘
                │                           │
                └─────────────┬─────────────┘
                              ▼
                ┌─────────────────────────┐
                │   Policy Evaluation     │
                │   (OPA + Rego)          │
                │                         │
                │  policies/rego/         │
                │  ├── identity/          │
                │  ├── network/           │
                │  └── data/              │
                └─────────────┬───────────┘
                              ▼
                ┌─────────────────────────┐
                │    Reporting Layer      │
                │                         │
                │  • CLI output           │
                │  • CI annotations       │
                │  • Dashboard (optional) │
                └─────────────────────────┘
```

---

## Layer Details

### 1. Mapping Layer

**Purpose**: Source of truth that defines compliance requirements.

**Components**:
- `mappings/controls_map.yaml` - Maps CCC/HIPAA/SeHE controls to rules and evidence requirements
- `mappings/runtime_control_map.json` - Maps runtime control IDs to CCC control IDs

**Structure** (controls_map.yaml):
```yaml
- zero_trust_pillar: Identity
  domain: IAM
  control_id: CCC-2-2-P-1-6
  seHe_refs: ["6.3.2", "6.3.5"]
  hipaa_refs: ["164.308(a)(3)"]
  control_text: "Provision/deprovision access with least privilege"
  rule_id: IDN-LEAST-PRIV-001
  rule_query: "iam.users.policies -> must_not_include: '*' actions"
  evidence_type: config
  evidence_source: ["tfplan", "checkov"]
  pass_criteria: "No wildcard actions attached to any user/role"
  severity: high
```

---

### 2. Evidence Collection Layer

#### 2.1 IaC Evidence Source

**Purpose**: Validate infrastructure-as-code before deployment.

**Components**:
- **Terraform**: Generates plan/state of infrastructure
- **Checkov**: Scans IaC for security misconfigurations
- **Collectors**: Python scripts that normalize evidence into JSON

**Evidence Files**:
- `evidence/tfplan.json` - Raw Terraform plan
- `evidence/checkov.json` - Checkov scan results
- `evidence/input_from_tfplan.json` - Normalized IaC evidence

**Covered Controls**:
- Network segmentation (deny-by-default)
- Encryption at rest
- IAM least privilege
- SSH/RDP restrictions

---

#### 2.2 Runtime Evidence Source (Testbed)

**Purpose**: Validate actual system behavior at runtime.

**Components**:
- **HIS Mock Application** (FastAPI):
  - Simulates healthcare system
  - Implements authentication, RBAC, audit logging
  - Exposes `/health`, `/login`, `/patients` endpoints
  
- **PostgreSQL Database**:
  - Stores HIS data
  
- **Nginx Reverse Proxy**:
  - Adds security headers (CSP, XFO, X-Content-Type-Options)
  - Routes traffic to HIS Mock
  
- **Runtime Collector**:
  - Automatically runs 11 compliance checks
  - Tests authentication, RBAC, logging, headers
  - Produces structured evidence

**Evidence Files**:
- `evidence/runtime/runtime_results.json` - 11 runtime check results
- `evidence/runtime/audit.jsonl` - Audit trail of all API calls
- `evidence/runtime/config_snapshot.json` - System configuration
- `evidence/runtime/headers_check.json` - Security headers validation

**Covered Controls**:
- Authentication & authorization (RBAC)
- Audit logging & monitoring
- Security headers
- Session management
- Access control enforcement

**Runtime Control Mapping**:
```
RUNTIME-AVAIL-01      → CCC-4-1-W-1   (Workload availability)
RUNTIME-WEB-HEADERS-01 → CCC-3-2-N-4   (Network security)
RUNTIME-AUTH-LOGIN-01  → CCC-2-2-P-1-6 (Identity - least privilege)
RUNTIME-RBAC-*         → CCC-2-2-P-1-6, CCC-2-2-P-1-9
RUNTIME-LOG-*          → CCC-6-1-V-1, CCC-6-1-V-2 (Visibility)
RUNTIME-SESSION-01     → CCC-2-3-P-2   (Session management)
```

---

### 3. Policy Evaluation Layer

**Purpose**: Interpret rules and validate evidence using Rego policies.

**Components**:
- **OPA (Open Policy Agent)**: Policy engine
- **Rego Policies**: Domain-specific rules organized by Zero Trust pillar

**Policy Structure**:
```
policies/rego/
├── identity/       # IAM, authentication, RBAC rules
├── network/        # Segmentation, deny-default, SSH/RDP
└── data/           # Encryption at rest, data protection
```

**Evaluation**:
```bash
conftest test evidence/ --policy policies/rego/
```

**Output**: Pass/Fail status for each control with severity level.

---

### 4. Reporting Layer

**Purpose**: Present compliance status to stakeholders.

**Components**:
- **CLI Output**: Direct pass/fail results from Conftest
- **CI Annotations**: GitHub Actions workflow annotations on violations
- **Dashboard** (optional): Streamlit UI for interactive exploration

**CI Integration**:
- `.github/workflows/ci.yml` runs full pipeline on every PR
- Fails build on `high` or `critical` severity violations
- Annotates code with specific compliance issues

---

## Evidence Flow

### IaC Evidence Flow:
```
Terraform → tfplan.json → Collector → input_from_tfplan.json → OPA → Report
                ↓
            Checkov → checkov.json ──────────────────────────────┘
```

### Runtime Evidence Flow:
```
Testbed (Docker Compose)
  ├─ HIS Mock → audit.jsonl + config_snapshot.json
  ├─ Nginx → headers
  └─ Collector → runtime_results.json → OPA → Report
```

---

## Design Principles

1. **Separation of Concerns**: Mapping, evidence, policy, and reporting are independent layers
2. **Extensibility**: New evidence sources can be added without changing policy logic
3. **Traceability**: Every control maps to specific evidence files and pass criteria
4. **Automation**: CI/CD pipeline enforces compliance on every change
5. **Dual Validation**: Both static (IaC) and dynamic (runtime) evidence required

---

## Adding New Controls

To add a new compliance control:

1. **Update Mapping**: Add entry to `controls_map.yaml` with control_id, rule_id, evidence_source
2. **Create Evidence Collector**: Write Python script or extend testbed to produce evidence
3. **Write Rego Policy**: Create policy in `policies/rego/<domain>/` that evaluates the evidence
4. **Test**: Run `conftest test evidence/` to validate

---

## Future Enhancements

- **Real-time Monitoring**: Extend runtime collector to continuously monitor production systems
- **Multi-Cloud Support**: Add collectors for AWS, Azure, GCP runtime evidence
- **Advanced Dashboard**: Replace Streamlit with production-grade reporting UI
- **Automated Remediation**: Generate Terraform patches for failed IaC controls

---
