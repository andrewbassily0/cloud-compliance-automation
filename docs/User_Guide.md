# User Guide

**Version:** 2.0.0

This guide provides step-by-step instructions for installing, running, and using the Cloud Compliance Automation framework.

---

## 1. Installation

### Prerequisites

Ensure the following tools are installed on your system:

-   `git`
-   `python3.11` or higher, with `pip`
-   `docker` and `docker-compose`
-   `conftest` (v0.45.0 or higher)

### Setup Steps

1.  **Clone the repository:**
    ```bash
    git clone https://github.com/ShahadSM-25/cloud-compliance-automation.git
    cd cloud-compliance-automation
    ```

2.  **Install Python dependencies:**
    It is highly recommended to use a virtual environment.
    ```bash
    # Create and activate a virtual environment
    python3 -m venv venv
    source venv/bin/activate  # On Windows: venv\Scripts\activate

    # Install required packages
    pip install -r requirements.txt
    ```

## 2. Running the Compliance Scan

There are two main ways to run the tool: using the all-in-one script with the testbed, or manually against a specific environment.

### Method 1: Quick Start with Testbed (Recommended)

This is the easiest way to see the tool in action. It uses the built-in Docker environment.

1.  **Start the testbed:**
    Make sure Docker is running, then from the project root directory:
    ```bash
    cd testbed
    docker-compose up -d --build
    cd ..
    ```
    Wait about a minute for all services to become healthy.

2.  **Run the compliance check script:**
    This script automates the entire process of collection, normalization, and evaluation.
    ```bash
    ./run_compliance_check.sh
    ```

3.  **View the dashboard:**
    ```bash
    cd dashboard
    flask run --port 5000
    ```
    Open your browser to **http://localhost:5000**.

### Method 2: Manual Execution against a Live Environment

This method allows you to run the tool against your own cloud or runtime environments.

1.  **Collect Evidence:**
    Run the relevant collector scripts and provide the necessary credentials/endpoints. For example:

    -   **For AWS:**
        ```bash
        # Configure your AWS credentials as environment variables
        export AWS_ACCESS_KEY_ID="..."
        export AWS_SECRET_ACCESS_KEY="..."
        export AWS_REGION="..."
        python3 collectors/collect_cloud_api_evidence.py > evidence/aws_evidence.json
        ```

    -   **For a Linux Server:**
        Copy the `collect_runtime_evidence_enhanced.py` script to the target server and run it.

2.  **Aggregate & Normalize:**
    Once you have your evidence files, merge and normalize them.
    ```bash
    # Aggregate all evidence files
    python3 collectors/aggregate_all_evidence.py evidence/*.json > evidence/aggregated.json

    # Normalize the aggregated evidence
    python3 collectors/normalise_evidence.py evidence/aggregated.json > evidence/normalized_input.json
    ```

3.  **Evaluate Policies:**
    Run Conftest on the normalized input.
    ```bash
    conftest test evidence/normalized_input.json --policy policies/rego_policies/ -o json > results.json
    ```

4.  **View Results:**
    You can inspect `results.json` directly or use the dashboard by placing the file in the `dashboard/data/` directory and starting the Flask server.

## 3. Interpreting the Results

The dashboard is the primary tool for interpreting results. It provides:

-   **Overall Compliance Score:** A percentage of passed controls.
-   **Violations by Severity:** A breakdown of failures by severity (Critical, High, Medium, Low).
-   **Violations by Framework:** Shows which controls are failing for HIPAA, SeHE, and CCC.
-   **Detailed Violation List:** A table listing every failed control, the non-compliant resource, and a message explaining the failure.

## 4. Troubleshooting

-   **Problem: `docker-compose up` fails.**
    -   **Solution:** Ensure Docker is running. Check the logs for the failing container (`docker logs <container_name>`) for specific errors. Often, it is a port conflict on your local machine.

-   **Problem: `pip install` fails.**
    -   **Solution:** Make sure you are using Python 3.11+ and that your `pip` is up to date (`pip install --upgrade pip`).

-   **Problem: Dashboard is empty.**
    -   **Solution:** Make sure the `run_compliance_check.sh` script completed successfully and that a `results.json` file was generated in the `dashboard/data/` directory.

-   **Problem: Conftest command not found.**
    -   **Solution:** Ensure you have installed Conftest and that it is available in your system's PATH.
