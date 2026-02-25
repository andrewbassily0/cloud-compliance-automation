# Technical Documentation

**Version:** 2.0.0

This document provides a deep dive into the system design, components, and data flows of the Cloud Compliance Automation framework.

---

## 1. System Design & Philosophy

The framework is designed around three core principles:

1.  **Declarative Policy:** Security rules are expressed as declarative Rego policies, separating policy logic from application code. This makes policies easier to read, write, and audit.
2.  **Immutable Evidence:** Evidence is collected and treated as immutable data. The policy engine evaluates this data without modifying it, ensuring a clear and auditable trail.
3.  **Unified Schema:** Data from disparate sources (Cloud APIs, IaC, Runtime) is transformed into a single, normalized input schema. This decouples the policies from the specifics of any single data source, making the framework highly extensible.

## 2. Component Descriptions

### 2.1. Collectors (`collectors/`)

Collectors are Python scripts responsible for gathering evidence.

-   **`collect_cloud_api_evidence.py`:** Connects to cloud provider APIs (currently mocked for AWS) to fetch real-time configuration data for services like IAM, S3, EC2, etc.
-   **`collect_runtime_evidence_enhanced.py`:** Gathers data from a live application environment. In the testbed, this script runs inside a Docker container to inspect the mock HIS application, its network configuration, and log files.
-   **`collect_tfplan_to_input.py`:** A utility to parse the JSON output of a `terraform plan` and extract resource configurations. This enables pre-deployment (shift-left) security checks.
-   **`aggregate_all_evidence.py`:** Merges the output from all collectors into a single JSON file.
-   **`normalise_evidence.py`:** **(Crucial Component)** Takes the aggregated raw evidence and transforms it into the 28-key normalized schema that the Rego policies expect.

### 2.2. Policy Engine (`policies/`)

This is the core of the framework.

-   **`Policy_Catalog_Architecture.yaml`:** A master YAML file that defines all 84 controls, their metadata (ID, Framework, Reference, etc.), and the full Rego policy logic for each.
-   **`rego_policies/`:** Contains the 84 individual `.rego` policy files, organized by framework (`ccc/`, `hipaa/`, `sehe/`). These are generated from the master YAML catalog and are what Conftest uses for evaluation.

### 2.3. Testbed (`testbed/`)

A self-contained environment for testing and development, managed by `docker-compose.yml`.

-   **`his-mock`:** A FastAPI application that simulates a Health Information System. It includes endpoints for user authentication, patient data (PHI) access, and administrative functions. It is designed to be both compliant and non-compliant depending on the test scenario.
-   **`postgres`:** A PostgreSQL database that backs the `his-mock` application.
-   **`nginx`:** A reverse proxy that provides HTTPS termination for the `his-mock` service.
-   **`collector`:** A dedicated container that runs the runtime evidence collector against the other services in the testbed.

### 2.4. Dashboard (`dashboard/`)

A Flask web application for visualizing compliance results.

-   **`app.py`:** The main Flask application. It provides a simple API endpoint (`/api/evaluate`) that takes evidence as input, runs the OPA evaluation, and returns the results. It also serves the frontend.
-   **`templates/index.html`:** The single-page frontend.
-   **`static/`:** Contains the CSS and JavaScript for the dashboard. The JavaScript (`app.js`) fetches the compliance data from the backend and uses Chart.js to render the visualizations.

## 3. Data Flow

1.  **Collection:** The `run_compliance_check.sh` script (or a CI/CD job) triggers the various collectors.
2.  **Aggregation:** The outputs are merged into a single `aggregated_evidence.json`.
3.  **Normalization:** `normalise_evidence.py` is run on the aggregated file to produce the final `normalized_input.json`.
4.  **Evaluation:** Conftest is invoked, pointing to the `normalized_input.json` as input and the `policies/rego_policies/` directory for the policies.
5.  **Output:** Conftest produces a `results.json` file containing the list of policy violations.
6.  **Visualization:** The Flask backend reads `results.json` and provides it to the frontend dashboard for rendering.

## 4. API Reference (Dashboard)

-   **`GET /`**
    -   **Description:** Serves the main dashboard page (`index.html`).
    -   **Response:** `200 OK`

-   **`GET /api/compliance-results`**
    -   **Description:** Returns the latest compliance evaluation results from the `results.json` file.
    -   **Response:** `200 OK` with a JSON body containing the results.

## 5. Policy Catalog

The full policy catalog, including the Rego logic for all 84 controls, is defined in `policies/Policy_Catalog_Architecture.yaml`. This file serves as the single source of truth for the entire policy set.
