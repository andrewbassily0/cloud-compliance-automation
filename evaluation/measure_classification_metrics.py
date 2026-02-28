import json
import subprocess
import os
from collections import defaultdict

# --- CONFIGURATION ---
GROUND_TRUTH_FILE = "evaluation/ground_truth.json"
SCENARIOS = ["scenario_1_secure", "scenario_2_insecure", "scenario_3_mixed"]
POLICY_PATH = "policies/rego_policies/"

# --- FUNCTIONS ---

def _empty_input():
    """Returns an empty input structure with all fields the policies reference."""
    return {
        "audit_logs": [], "auth_logs": [], "iam_policies": [], "session_configs": [],
        "firewall_rules": [], "security_groups": [], "network_rules": [], "endpoints": [],
        "routes": [], "environments": [], "contracts": [], "resources": [],
        "network_flows": [], "certificates": [], "storage_volumes": [], "components": [],
        "web_vulns": [], "access_logs": [], "system_configs": [], "active_sessions": [],
        "storage_resources": [], "ephi_records": [], "transmissions": [], "http_requests": [],
        "access_events": [], "connections": [],
        "credentials": {}, "blocks": {}, "documents": {}, "authorized_changes": {},
    }


def _build_scenario_2():
    """Deliberately misconfigured environment — triggers all expected violations."""
    m = _empty_input()
    # CCC-03: shared account usage
    m["audit_logs"] = [{"user": "admin_user1"}]
    # CCC-04: privileged auth without MFA
    # CCC-07: >5 failed attempts without block
    # SC-11: remote login without MFA
    # SC-13: auth with revoked credential
    m["auth_logs"] = [
        {"success": True, "user": {"is_privileged": True}, "mfa_verified": False},
        {"success": True, "type": "remote_login", "mfa_verified": False, "user": {}},
        {"success": True, "credential_id": "cred_001", "user": {}},
        {"success": False, "user": "blocked_user"},
        {"success": False, "user": "blocked_user"},
        {"success": False, "user": "blocked_user"},
        {"success": False, "user": "blocked_user"},
        {"success": False, "user": "blocked_user"},
        {"success": False, "user": "blocked_user"},
    ]
    m["credentials"] = {"cred_001": {"status": "revoked"}}
    # CCC-05: wildcard IAM action
    m["iam_policies"] = [{"statements": [{"effect": "Allow", "action": "*"}]}]
    # CCC-06: session config missing timeout
    m["session_configs"] = [{"name": "default"}]
    # CCC-08: management console open to internet
    # CCC-13: management port (22) open to internet
    m["firewall_rules"] = [
        {"destination": {"is_management_console": True}, "source": {"cidr": "0.0.0.0/0"}},
        {"source_cidr": "0.0.0.0/0", "ports": [22]},
    ]
    # CCC-14: security group default not deny
    m["security_groups"] = [{"default_inbound_policy": "allow"}]
    # CCC-15: lower-trust to higher-trust zone flow
    m["network_rules"] = [{"source_zone": "dev", "dest_zone": "prod"}]
    # CCC-16: public endpoint without DDoS protection
    m["endpoints"] = [{"is_public": True, "config": {"ddos_protection": {"enabled": False}}}]
    # CCC-17: delivery-to-management route
    m["routes"] = [{"source": {"network_type": "delivery"}, "destination": {"network_type": "management"}}]
    # CCC-21: non-prod env with unmasked production data
    m["environments"] = [{"type": "staging", "data_sources": [{"origin": "production", "is_masked": False}]}]
    # CCC-22: terminated contract without data disposal
    m["contracts"] = [{"status": "terminated", "data_disposal": {"completed": False}}]
    # CCC-23: weak crypto algorithm
    m["resources"] = [{"config": {"crypto": {"algorithms": ["SHA1"]}}}]
    # CCC-24 + TC-12 + TC-13 + TC-14: insecure sensitive/EPHI network flow
    m["network_flows"] = [
        {"data": {"is_sensitive": True, "contains_ephi": True}, "protocol": "http", "encryption": {"enabled": False}},
    ]
    # CCC-25: expired certificate
    m["certificates"] = [{"is_expired": True}]
    # CCC-26: unencrypted storage volume
    m["storage_volumes"] = [{"encryption": {"enabled": False}}]
    # CCC-29 + CCC-30: components with stale vulnerability scans
    m["components"] = [
        {"is_external": True, "last_scan_ts": 0},
        {"is_internal": True, "last_scan_ts": 0},
    ]
    # CCC-43: high-severity web vulnerability
    m["web_vulns"] = [{"type": "SQL Injection"}]
    # TC-01 + SC-12: EPHI/PHI access without identity
    m["access_logs"] = [{"resource": {"contains_ephi": True, "contains_phi": True}, "user": {}, "system": {}}]
    # TC-02: emergency access enabled without documented procedure
    m["system_configs"] = [{"features": {"emergency_access": True}}]
    # TC-03 + SC-09: EPHI session idle beyond timeout
    m["active_sessions"] = [{"accessing_ephi": True, "idle_minutes": 60}]
    # TC-04: EPHI storage without encryption
    m["storage_resources"] = [{"contains_ephi": True, "properties": {"encryption": {"enabled": False}}}]
    # TC-09: EPHI record with integrity hash mismatch
    m["ephi_records"] = [{"id": "rec_001", "data": "test_data", "stored_hash": "wrong_hash"}]
    # TC-10: external transmission without validation
    m["transmissions"] = [{"source": {"type": "external"}, "validation": {"performed": False}}]
    # TC-11: EPHI access without authentication
    m["http_requests"] = [{"resource": {"contains_ephi": True}, "session": {"authenticated": False}}]
    # SC-08: unlogged emergency access event
    m["access_events"] = [{"type": "emergency_access"}]
    # SC-10: HIE node connection without TLS
    m["connections"] = [{"source": {"is_hie_node": True}, "destination": {"is_hie_node": True}, "tls": {"enforced": False}}]
    return m


def _build_scenario_3():
    """Partially compliant environment — triggers only the mixed subset of violations."""
    m = _empty_input()
    # CCC-04 + SC-11: privileged remote login without MFA
    m["auth_logs"] = [
        {"success": True, "user": {"is_privileged": True}, "mfa_verified": False, "type": "remote_login"},
    ]
    # CCC-05: wildcard IAM action
    m["iam_policies"] = [{"statements": [{"effect": "Allow", "action": "*"}]}]
    # CCC-06: session config missing timeout
    m["session_configs"] = [{"name": "default"}]
    # CCC-14: security group default not deny
    m["security_groups"] = [{"default_inbound_policy": "allow"}]
    # CCC-17: delivery-to-management route
    m["routes"] = [{"source": {"network_type": "delivery"}, "destination": {"network_type": "management"}}]
    # CCC-21: non-prod env with unmasked production data
    m["environments"] = [{"type": "staging", "data_sources": [{"origin": "production", "is_masked": False}]}]
    # CCC-22: terminated contract without data disposal
    m["contracts"] = [{"status": "terminated", "data_disposal": {"completed": False}}]
    # CCC-29 + CCC-30: stale vulnerability scans
    m["components"] = [
        {"is_external": True, "last_scan_ts": 0},
        {"is_internal": True, "last_scan_ts": 0},
    ]
    # TC-02: emergency access enabled without documented procedure
    m["system_configs"] = [{"features": {"emergency_access": True}}]
    # TC-04: EPHI storage without encryption
    m["storage_resources"] = [{"contains_ephi": True, "properties": {"encryption": {"enabled": False}}}]
    # TC-09: EPHI record with integrity hash mismatch
    m["ephi_records"] = [{"id": "rec_001", "data": "test_data", "stored_hash": "wrong_hash"}]
    # SC-09 only (accessing_ephi=False prevents TC-03 from firing)
    m["active_sessions"] = [{"idle_minutes": 60, "accessing_ephi": False}]
    return m


def run_evaluation(scenario_name):
    """Runs the full pipeline for a given scenario and returns the detected violations."""
    print(f"\n--- Running Evaluation for: {scenario_name} ---")

    if scenario_name == "scenario_2_insecure":
        mock_input = _build_scenario_2()
    elif scenario_name == "scenario_3_mixed":
        mock_input = _build_scenario_3()
    else:
        mock_input = _empty_input()

    input_file = f"evidence/{scenario_name}_input.json"
    with open(input_file, "w") as f:
        json.dump(mock_input, f)

    # 2. Run Conftest
    result_file = f"evidence/{scenario_name}_results.json"
    proc = subprocess.run([
        "conftest", "test", input_file,
        "--policy", POLICY_PATH,
        "--all-namespaces",
        "--output", "json"
    ], capture_output=True, text=True)

    # Write stdout to result file
    with open(result_file, "w") as f:
        f.write(proc.stdout)

    if proc.stderr:
        print(f"conftest stderr for {scenario_name}: {proc.stderr.strip()}")

    # 3. Parse results to get detected violations
    detected_violations = set()
    try:
        if not proc.stdout.strip():
            print(f"Warning: conftest produced no output for {scenario_name} (exit code {proc.returncode})")
        else:
            results = json.loads(proc.stdout)
            for result in results:
                for failure in result.get("failures", []):
                    meta = failure.get("metadata", {})
                    control_id = meta.get("id") or meta.get("metadata", {}).get("id")
                    if control_id:
                        detected_violations.add(control_id)
    except (json.JSONDecodeError, ValueError) as e:
        print(f"Warning: Could not parse results for {scenario_name}: {e}")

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
            'TP': tp,
            'FP': fp,
            'FN': fn,
            'TN': tn,
            'Precision': precision,
            'Recall': recall,
            'F1-Score': f1,
            'Accuracy': accuracy
        }

    # --- Print Summary Table ---
    print("\n" + "="*80)
    print("Classification Metrics Summary".center(80))
    print("="*80)
    print(f"{'Scenario':<25} | {'TP':>4} | {'FP':>4} | {'FN':>4} | {'TN':>4} | {'Precision':>9} | {'Recall':>9} | {'F1-Score':>9} | {'Accuracy':>9}")
    print("-"*80)

    for scenario, metrics in full_results.items():
        print(f"{scenario:<25} | {metrics['TP']:>4} | {metrics['FP']:>4} | {metrics['FN']:>4} | {metrics['TN']:>4} | {metrics['Precision']:.3f}     | {metrics['Recall']:.3f}     | {metrics['F1-Score']:.3f}     | {metrics['Accuracy']:.3f}")

    print("-"*80)

    # Save results to a file
    with open("evaluation/classification_metrics.json", "w") as f:
        json.dump(full_results, f, indent=2)

    print("\nResults saved to evaluation/classification_metrics.json")
