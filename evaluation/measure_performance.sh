#!/bin/bash
# Automated Performance Benchmarking Script
# This script runs the core logic and measures the execution time of each component.

# Function to print a formatted header
print_header() {
    echo ""
    echo "======================================================================"
    echo "=> $1"
    echo "======================================================================"
}

# Function to record and print time
record_time() {
    local step_name=$1
    local start_time=$2
    local end_time=$3
    local duration=$(echo "$end_time - $start_time" | bc)
    echo "- $step_name: ${duration} seconds"
    echo "$step_name,${duration}" >> performance_metrics.csv
}

# --- SCRIPT START ---

# Clean up previous results
rm -f performance_metrics.csv
rm -rf evidence
mkdir -p evidence
echo "Component,DurationSeconds" > performance_metrics.csv

TOTAL_START_TIME=$(date +%s.%N)

# --- Step 1: Evidence Collection ---
print_header "Step 1: Evidence Collection (AWS + Runtime)"
echo "This step simulates collecting evidence from both AWS and a runtime environment."
echo "NOTE: This uses mock data for repeatable benchmarks. The real collectors would be run here."

COLLECTION_START_TIME=$(date +%s.%N)
# Simulate AWS collection by copying a pre-made mock file
cp evaluation/scenarios/secure/aws_evidence.json evidence/aws_evidence.json
# Simulate Runtime collection by copying a pre-made mock file
cp evaluation/scenarios/secure/runtime_evidence.json evidence/runtime_evidence.json
# Simulate Static (Terraform) collection
cp evaluation/scenarios/secure/static_evidence.json evidence/static_evidence.json
COLLECTION_END_TIME=$(date +%s.%N)
record_time "Evidence_Collection_(Mock)" $COLLECTION_START_TIME $COLLECTION_END_TIME

# --- Step 2: Evidence Aggregation ---
print_header "Step 2: Evidence Aggregation"
echo "Running the master aggregator to merge all evidence sources."

AGGREGATION_START_TIME=$(date +%s.%N)
python3 collectors/aggregate_all_evidence.py
AGGREGATION_END_TIME=$(date +%s.%N)
record_time "Evidence_Aggregation" $AGGREGATION_START_TIME $AGGREGATION_END_TIME

# --- Step 3: Evidence Normalisation ---
print_header "Step 3: Evidence Normalisation"
echo "Running the normaliser to transform aggregated evidence to the Rego input schema."

NORMALISE_START_TIME=$(date +%s.%N)
python3 collectors/normalise_evidence.py \
  evidence/aggregated_evidence.json \
  evidence/normalised_input.json
NORMALISE_END_TIME=$(date +%s.%N)
record_time "Evidence_Normalisation" $NORMALISE_START_TIME $NORMALISE_END_TIME

# --- Step 4: OPA/Conftest Evaluation ---
print_header "Step 4: Policy Evaluation (All 84 Controls)"
echo "Running Conftest against all policies."

EVALUATION_START_TIME=$(date +%s.%N)
conftest test evidence/normalised_input.json \
  --policy policies/rego_policies/ \
  --output json > evidence/final_results.json || true
EVALUATION_END_TIME=$(date +%s.%N)
record_time "Policy_Evaluation_(84_Controls)" $EVALUATION_START_TIME $EVALUATION_END_TIME

# --- Step 5: Dashboard API Response ---
print_header "Step 5: Dashboard API Response Time"
echo "Starting the dashboard and measuring the time to get the first API response."

# Start Flask in the background
cd dashboard
flask run --port 5001 > /dev/null 2>&1 &
FLASK_PID=$!
# Give it a moment to start
sleep 3

DASHBOARD_START_TIME=$(date +%s.%N)
curl -s -o /dev/null http://localhost:5001/api/evaluation
DASHBOARD_END_TIME=$(date +%s.%N)
record_time "Dashboard_API_Response" $DASHBOARD_START_TIME $DASHBOARD_END_TIME

# Kill the Flask server
kill $FLASK_PID
cd ..

# --- Summary ---
TOTAL_END_TIME=$(date +%s.%N)
record_time "Total_End_to_End_Time" $TOTAL_START_TIME $TOTAL_END_TIME

print_header "Performance Metrics Summary"
echo "Results have been saved to performance_metrics.csv"
cat performance_metrics.csv | awk -F, 
'{printf "%-35s %s\n", $1, $2}
'


echo ""
echo "Performance benchmark complete."
