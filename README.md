# 🛡️ ZT Saudi Security Controls - Compliance Automation

**Version:** 1.0.0  
**Status:** Production Ready ✅  
**Author:** Manus AI & ShahadSM-25

[![CI](https://github.com/ShahadSM-25/cloud-compliance-automation/actions/workflows/daily-compliance-check.yml/badge.svg)](https://github.com/ShahadSM-25/cloud-compliance-automation/actions/workflows/daily-compliance-check.yml)
[![PR Check](https://github.com/ShahadSM-25/cloud-compliance-automation/actions/workflows/pr-compliance-check.yml/badge.svg)](https://github.com/ShahadSM-25/cloud-compliance-automation/actions/workflows/pr-compliance-check.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)
![OPA](https://img.shields.io/badge/OPA%20%2B%20Rego-Policy--as--Code-blue)
![Python](https://img.shields.io/badge/Python-3.11-3776AB)

---

## 🚀 Overview

This project provides a comprehensive, automated system for monitoring compliance with Zero Trust security principles, specifically tailored for the Saudi Arabian context. It maps and evaluates controls against three major compliance frameworks:

- **CCC (Cloud Cybersecurity Controls)** - Saudi National Cybersecurity Authority (NCA)
- **HIPAA (Health Insurance Portability and Accountability Act)** - US Department of Health and Human Services
- **SeHE (Saudi Health Information Exchange)** - Saudi Ministry of Health

The system is built on a **Policy-as-Code** foundation using **Open Policy Agent (OPA)** and **Rego**, enabling automated, repeatable, and auditable compliance checks.

![Dashboard Screenshot](https://5000-iu1h6gjtm7fbdpjqav3h1-cafa47ba.sg1.manus.computer/static/images/dashboard.png)  
*(Note: This is a sample screenshot. The actual dashboard is interactive and can be run locally.)*

---

## ✨ Features

| Feature | Description | Status |
| :--- | :--- | :--- |
| **Comprehensive Control Mapping** | 55 security controls mapped to CCC, HIPAA, and SeHE | ✅ |
| **Policy-as-Code** | 55 Rego policies for automated evaluation | ✅ |
| **Multi-Source Evidence Collection** | Collects evidence from IaC, live systems, and cloud APIs | ✅ |
| **Interactive Dashboard** | Professional UI with charts, filters, and real-time updates | ✅ |
| **End-to-End Automation** | One-command execution for the entire compliance check | ✅ |
| **CI/CD Integration** | GitHub Actions for daily checks and PR validation | ✅ |
| **Alerting System** | Notifications for Slack and Email on compliance failures | ✅ |
| **Extensible Architecture** | Easily add new controls, policies, and collectors | ✅ |

---

## 🏛️ Architecture

The system is composed of four main components:

```mermaid
graph TD
    subgraph "1. Evidence Collection"
        A[Static Evidence Collector] -->|Terraform Plan| D
        B[Runtime Evidence Collector] -->|Live System| D
        C[Cloud API Collector] -->|AWS/Azure/GCP| D
    end

    subgraph "2. Data Aggregation"
        D[Master Evidence Aggregator] --> E[Aggregated Evidence (JSON)]
    end

    subgraph "3. Policy Evaluation"
        F[Controls Map (YAML)] --> G
        H[Rego Policies] --> G
        E --> G[OPA Evaluation Engine]
        G --> I[Compliance Results (JSON)]
    end

    subgraph "4. Presentation & Alerting"
        I --> J[Flask Backend API]
        J --> K[Interactive Dashboard]
        I --> L[Alerting System]
        L --> M[Slack/Email]
    end

    style A fill:#f9f,stroke:#333,stroke-width:2px
    style B fill:#f9f,stroke:#333,stroke-width:2px
    style C fill:#f9f,stroke:#333,stroke-width:2px
    style D fill:#ccf,stroke:#333,stroke-width:2px
    style G fill:#fcf,stroke:#333,stroke-width:2px
    style J fill:#cff,stroke:#333,stroke-width:2px
    style L fill:#ffc,stroke:#333,stroke-width:2px
```

### Components

1. **Evidence Collectors** (`collectors/`)
   - `collect_static_evidence.py`: Parses Terraform plans (`tfplan.json`) for IaC configurations.
   - `collect_runtime_evidence_enhanced.py`: Collects data from a live system (e.g., a running application).
   - `collect_cloud_api_evidence.py`: Queries cloud provider APIs (e.g., AWS, Azure, GCP) for real-time settings.
   - `aggregate_all_evidence.py`: Merges all evidence into a single JSON file.

2. **Policy Engine** (`policies/` & `mappings/`)
   - `mappings/controls_map.yaml`: The core of the system, mapping 55 controls to ZT pillars, severity, and compliance frameworks.
   - `policies/rego/`: Contains 55 Rego policies, organized by ZT pillar, that define the security rules.

3. **Dashboard** (`dashboard/`)
   - `app_enhanced.py`: A Flask-based backend API that runs the OPA evaluation and serves compliance data.
   - `templates/index.html`: A modern, responsive frontend built with HTML, CSS, and JavaScript.
   - `static/js/main.js`: Handles API calls, data visualization (using Chart.js), and interactivity.

4. **Automation & CI/CD** (`.github/workflows/` & `scripts/`)
   - `daily-compliance-check.yml`: A GitHub Actions workflow that runs daily compliance checks, uploads results, and can fail the build if compliance drops below a threshold.
   - `pr-compliance-check.yml`: A GitHub Actions workflow that validates Rego policies and mappings on every pull request.
   - `scripts/send_alerts.py`: A script to send notifications to Slack or email when critical violations are detected or compliance drops.

---

## 🚀 Getting Started

### Prerequisites

- Python 3.11+
- OPA (Open Policy Agent)
- `curl` & `git`

### Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/ShahadSM-25/cloud-compliance-automation.git
   cd cloud-compliance-automation
   ```

2. **Install Python dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Install OPA:**
   ```bash
   curl -L -o /tmp/opa https://openpolicyagent.org/downloads/latest/opa_linux_amd64
   sudo mv /tmp/opa /usr/local/bin/opa
   sudo chmod +x /usr/local/bin/opa
   ```

### Quick Start (One-Command Execution)

This command runs the entire compliance check using mock data and starts the dashboard.

```bash
bash run_compliance_check.sh
```

Once complete, open your browser and navigate to **http://localhost:5000**.

### Manual Execution

#### Step 1: Collect Evidence

First, you need to generate evidence files. You can use the mock data or provide your own.

- **Static Evidence:** Generate a Terraform plan and convert it to JSON.
  ```bash
  terraform plan -out=tfplan
  terraform show -json tfplan > infrastructure/tfplan.json
  python3 collectors/collect_static_evidence.py infrastructure/tfplan.json evidence/static_evidence.json
  ```

- **Runtime Evidence:** Run the collector against your live application.
  ```bash
  python3 collectors/collect_runtime_evidence_enhanced.py http://your-app-url /path/to/audit.log evidence/runtime_evidence.json
  ```

- **Cloud API Evidence:** Configure your cloud provider credentials.
  ```bash
  # For AWS
  export AWS_ACCESS_KEY_ID=...
  export AWS_SECRET_ACCESS_KEY=...
  python3 collectors/collect_cloud_api_evidence.py aws evidence/cloud_evidence.json
  ```

- **Aggregate Evidence:**
  ```bash
  python3 collectors/aggregate_all_evidence.py \
    evidence/static_evidence.json \
    evidence/runtime_evidence.json \
    evidence/cloud_evidence.json \
    evidence/aggregated_evidence.json
  ```

#### Step 2: Run the Dashboard

```bash
cd dashboard
python3 app_enhanced.py
```

#### Step 3: Trigger Evaluation

In a separate terminal, send a POST request to the evaluation endpoint:

```bash
curl -X POST http://localhost:5000/api/compliance/evaluate \
  -H "Content-Type: application/json" \
  -d '{"evidence_path": "../evidence/aggregated_evidence.json"}'
```

#### Step 4: View the Dashboard

Open your browser to **http://localhost:5000**.

---

## 🤖 CI/CD & Automation

### GitHub Actions

- **Daily Compliance Check (`daily-compliance-check.yml`):**
  - Runs every day at 2:00 AM UTC.
  - Can be triggered manually.
  - Runs on push to `main` if policies, mappings, or collectors change.
  - **Jobs:**
    - Installs dependencies.
    - Runs the full compliance check.
    - Uploads results as a build artifact.
    - Creates a commit comment with a summary.
    - Fails if compliance is below a configurable threshold (default: 70%).

- **PR Compliance Check (`pr-compliance-check.yml`):**
  - Runs on every pull request to `main` that modifies policies or mappings.
  - **Jobs:**
    - Validates the syntax of all Rego policies using `opa check`.
    - Validates the structure of `controls_map.yaml`.
    - Adds a comment to the PR indicating success or failure.

### Alerting

The `scripts/send_alerts.py` script can be integrated into the CI/CD pipeline to send notifications.

**Triggers:**
- Overall compliance drops below a threshold.
- One or more critical violations are detected.
- The number of high-severity violations exceeds a limit.

**Configuration:**

- **Slack:** Set the `SLACK_WEBHOOK_URL` environment variable.
- **Email:** Set the following environment variables:
  - `SMTP_SERVER`
  - `SMTP_PORT`
  - `SMTP_USERNAME`
  - `SMTP_PASSWORD`
  - `SMTP_FROM`
  - `SMTP_TO`

**Example Usage in GitHub Actions:**

```yaml
- name: Send Alert on Failure
  if: failure()
  run: |
    python3 scripts/send_alerts.py dashboard/data/compliance_results.json
  env:
    SLACK_WEBHOOK_URL: ${{ secrets.SLACK_WEBHOOK_URL }}
```

---

## 🔧 Customization & Extension

### Adding a New Control

1. **Define the Control:** Add a new entry to `mappings/controls_map.yaml`.
2. **Write the Policy:** Add a new Rego rule to the appropriate file in `policies/rego/`.
3. **Add Evidence Collection:** If necessary, extend one of the collectors to gather the required evidence.

### Adding a New Collector

1. Create a new Python script in the `collectors/` directory.
2. Ensure it outputs a JSON file with a structure that can be merged by the `aggregate_all_evidence.py` script.
3. Update `run_compliance_check.sh` to include your new collector.

---

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a pull request or open an issue.

## 📜 License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.
