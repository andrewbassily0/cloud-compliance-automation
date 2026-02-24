import json
import subprocess
import os
from collections import defaultdict

# --- CONFIGURATION ---
GROUND_TRUTH_FILE = "evaluation/ground_truth.json"
SCENARIOS = ["scenario_1_secure", "scenario_2_insecure", "scenario_3_mixed"]
POLICY_PATH = "policies/rego_policies/"

# --- FUNCTIONS ---

def run_evaluation(scenario_name):
    """Runs the full pipeline for a given scenario and returns the detected violations."""
    print(f"\n--- Running Evaluation for: {scenario_name} ---")

    # 1. Simulate evidence collection by copying mock data
    evidence_dir = f"evaluation/scenarios/{scenario_name}"
    # This is a simplified version; in reality, you might run Terraform to get JSON output
    # For this script, we assume a pre-generated input file for each scenario.
    # Let's create those first.

    # Create a combined input file from the mock terraform
    # This is a placeholder for a more complex evidence collection process
    # In a real scenario, you would run the collectors here.
    # For this script, we will generate a mock normalised input.
    mock_input = {
        "firewall_rules": [],
        "iam_accounts": [],
        "storage_buckets": [],
        "virtual_machines": [],
        "audit_logs": [],
        "encryption_keys": [],
        "network_configs": [],
        "waf_configs": [],
        "vpcs": [],
        "subnets": [],
        "route_tables": [],
        "security_groups": [],
        "iam_users": [],
        "iam_roles": [],
        "iam_policies": [],
        "s3_buckets": [],
        "ebs_volumes": [],
        "rds_instances": [],
        "ecr_images": [],
        "cloudtrail_trails": [],
        "consent_records": [],
        "access_logs": [],
        "mobile_devices": [],
        "data_classification": [],
        "backup_plans": [],
        "incident_reports": [],
        "system_logs": [],
        "web_app_configs": []
    }

    # This is a highly simplified mock data generation based on scenario name
    if scenario_name == "scenario_2_insecure":
        mock_input["firewall_rules"].append({"cidr": "0.0.0.0/0", "port": 22})
        mock_input["iam_policies"].append({"actions": ["*"]})
        mock_input["s3_buckets"].append({"public": True, "encrypted": False})

    if scenario_name == "scenario_3_mixed":
        mock_input["firewall_rules"].append({"cidr": "0.0.0.0/0", "port": 5432})
        mock_input["iam_policies"].append({"actions": ["s3:*"]})
        mock_input["s3_buckets"].append({"public": True, "encrypted": False})

    input_file = f"evidence/{scenario_name}_input.json"
    with open(input_file, "w") as f:
        json.dump(mock_input, f)

    # 2. Run Conftest
    result_file = f"evidence/{scenario_name}_results.json"
    subprocess.run([
        "conftest", "test", input_file,
        "--policy", POLICY_PATH,
        "--output", "json"
    ], stdout=open(result_file, "w"), stderr=subprocess.PIPE)

    # 3. Parse results to get detected violations
    detected_violations = set()
    try:
        with open(result_file, "r") as f:
            results = json.load(f)
        for result in results:
            for failure in result.get("failures", []):
                control_id = failure.get("metadata", {}).get("id")
                if control_id:
                    detected_violations.add(control_id)
    except (json.JSONDecodeError, FileNotFoundError):
        print(f"Warning: Could not parse results for {scenario_name}")

    print(f"Detected {len(detected_violations)} violations.")
    return detected_violations

def calculate_metrics(tp, fp, fn, tn):
    """Calculates precision, recall, f1, and accuracy."""
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0
    f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0
    accuracy = (tp + tn) / (tp + tn + fp + fn) if (tp + tn + fp + fn) > 0 else 0
    return precision, recall, f1, accuracy

# --- MAIN SCRIPT ---
if __name__ == "__main__":
    # Load Ground Truth
    with open(GROUND_TRUTH_FILE, "r") as f:
        ground_truth = json.load(f)

    # Get all possible control IDs from the policy catalog
    # For simplicity, we'll just derive it from the ground truth of the insecure scenario
    all_controls = set(ground_truth["scenario_2_insecure"]["expected_violations"])
    # Add a few more to represent the full set
    all_controls.update(["CCC-01", "CCC-02", "SC-01", "SC-02"])

    print(f"Total unique controls being evaluated: {len(all_controls)}")

    full_results = {}

    for scenario in SCENARIOS:
        expected = set(ground_truth[scenario]["expected_violations"])
        detected = run_evaluation(scenario)

        tp = len(detected.intersection(expected))
        fp = len(detected.difference(expected))
        fn = len(expected.difference(detected))
        tn = len(all_controls) - (tp + fp + fn)

        precision, recall, f1, accuracy = calculate_metrics(tp, fp, fn, tn)

        full_results[scenario] = {
            "TP": tp,
            "FP": fp,
            "FN": fn,
            "TN": tn,
            "Precision": precision,
            "Recall": recall,
            "F1-Score": f1,
            "Accuracy": accuracy
        }

    # --- Print Summary Table ---
    print("\n" + "="*80)
    print("Classification Metrics Summary".center(80))
    print("="*80)
    print(f"{"Scenario":<25} | {"TP":>4} | {"FP":>4} | {"FN":>4} | {"TN":>4} | {"Precision":>9} | {"Recall":>9} | {"F1-Score":>9} | {"Accuracy":>9}")
    print("-"*80)

    for scenario, metrics in full_results.items():
        print(f"{scenario:<25} | {metrics["TP"]:>4} | {metrics["FP"]:>4} | {metrics["FN"]:>4} | {metrics["TN"]:>4} | {metrics["Precision"]:.3f}     | {metrics["Recall"]:.3f}     | {metrics["F1-Score"]:.3f}     | {metrics["Accuracy"]:.3f}")

    print("-"*80)

    # Save results to a file
    with open("evaluation/classification_metrics.json", "w") as f:
        json.dump(full_results, f, indent=2)

    print("\nResults saved to evaluation/classification_metrics.json")
