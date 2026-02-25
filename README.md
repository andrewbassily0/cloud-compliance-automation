# 🛡️ Cloud Compliance Automation v2.0

**Author:** ShahadSM-25 & Manus AI

[![CI/CD](https://github.com/ShahadSM-25/cloud-compliance-automation/actions/workflows/ci.yml/badge.svg)](https://github.com/ShahadSM-25/cloud-compliance-automation/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)
![OPA](https://img.shields.io/badge/OPA%20%2B%20Rego-Policy--as--Code-blue)
![Python](https://img.shields.io/badge/Python-3.11-3776AB)

---

## 1. Overview

Cloud Compliance Automation is a continuous compliance framework designed to automatically audit cloud environments against a unified set of security controls derived from **HIPAA**, **SeHE (Saudi Health Information Exchange)**, and the **NCA's CCC (Cloud Cybersecurity Controls)**. It operationalizes security policies as code (Policy-as-Code) using Open Policy Agent (OPA) to provide real-time, automated, and verifiable compliance checks.

This framework addresses the limitations of manual, point-in-time audits by providing a dynamic and developer-centric approach to security, ensuring that cloud configurations, runtime environments, and IaC (Infrastructure-as-Code) templates are continuously validated against **84 machine-enforceable security policies**.

![Dashboard Screenshot](docs/assets/dashboard_screenshot.png)  
*(Note: This is a sample screenshot. The actual dashboard is interactive and can be run locally.)*

## 2. Key Features

| Feature | Description | Status |
| :--- | :--- | :--- |
| **Unified Control Framework** | **84** technical controls mapped to CCC, HIPAA, and SeHE | ✅ |
| **Policy-as-Code** | **84** production-ready Rego policies for automated evaluation | ✅ |
| **Multi-Source Evidence Collection** | Gathers evidence from Cloud APIs, Runtime Environments, and IaC Templates | ✅ |
| **Integrated Testbed** | Docker-based environment with a mock HIS, DB, and Nginx | ✅ |
| **Interactive Dashboard** | Professional UI with charts, filters, and real-time updates | ✅ |
| **Automated Testing Suite** | OPA unit tests for all 84 policies + performance benchmark scripts | ✅ |
| **CI/CD Integration** | GitHub Actions for automated checks on every pull request | ✅ |

## 3. High-Level Architecture

```mermaid
graph TD
    subgraph "1. Evidence Collection"
        A[Cloud API Collector] -->|AWS Config| D
        B[Runtime Collector] -->|Hetzner Linux| D
        C[IaC Collector] -->|Terraform Plan| D
    end

    subgraph "2. Evidence Processing"
        D[Raw Evidence] --> E[Evidence Normaliser]
        E --> F[Normalised Evidence (JSON)]
    end

    subgraph "3. Policy Evaluation"
        G[Policy Catalog (YAML)] --> H
        I[84 Rego Policies] --> H
        F --> H[OPA/Conftest Engine]
        H --> J[Compliance Results (JSON)]
    end

    subgraph "4. Presentation Layer"
        J --> K[Flask Backend API]
        K --> L[Interactive Dashboard]
    end

    style A fill:#f9f,stroke:#333,stroke-width:2px
    style B fill:#f9f,stroke:#333,stroke-width:2px
    style C fill:#f9f,stroke:#333,stroke-width:2px
    style E fill:#ccf,stroke:#333,stroke-width:2px
    style H fill:#fcf,stroke:#333,stroke-width:2px
    style K fill:#cff,stroke:#333,stroke-width:2px
```

## 4. Quick Start

**Prerequisites:** `git`, `python3.11`, `docker`, `docker-compose`, `conftest`

1.  **Clone the repository:**
    ```bash
    git clone https://github.com/ShahadSM-25/cloud-compliance-automation.git
    cd cloud-compliance-automation
    ```

2.  **Install dependencies:**
    ```bash
    pip install -r requirements.txt
    ```

3.  **Start the testbed environment:**
    ```bash
    cd testbed
    docker-compose up -d --build
    cd ..
    ```

4.  **Run a full compliance scan (using mock data):**
    ```bash
    # This script simulates collection, normalization, and evaluation
    ./run_compliance_check.sh
    ```

5.  **View the results on the dashboard:**
    ```bash
    cd dashboard
    flask run --port 5000
    ```
    Open your browser to **http://localhost:5000**.

## 5. Project Structure

```
├── collectors/         # Scripts for gathering evidence (AWS, Runtime, IaC)
├── dashboard/          # Flask web application for visualizing results
├── docs/               # All project documentation
├── evaluation/         # Scripts and scenarios for testing (performance, classification)
├── policies/           # The core of the project
│   ├── rego_policies/  # 84 Rego policy files organized by framework (CCC, HIPAA, SeHE)
│   └── Policy_Catalog_Architecture.yaml # The full policy catalog
├── testbed/            # Docker-based environment with a mock HIS, DB, and Nginx
├── tests/              # OPA unit tests for all Rego policies
└── README.md           # This file
```

## 6. CI/CD Integration

The `.github/workflows/ci.yml` pipeline runs on every push to `main` and on pull requests. It performs the following steps:

1.  **Lint & Format:** Checks formatting for Python and Rego code.
2.  **Unit Tests:** Runs the full OPA test suite for all 84 policies.
3.  **Build & Run Testbed:** Starts the Docker-based test environment.
4.  **Run Full Evaluation:** Executes a full compliance scan against the testbed.
5.  **Report Results:** Fails the build if any high-severity violations are detected.

## 7. License

This project is licensed under the MIT License. See the `LICENSE` file for details.
