#!/bin/bash
# Automated Deployment & Setup Timer
# This script guides the user through setup and measures the time for each step.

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
    local duration=$((end_time - start_time))
    echo "- $step_name: ${duration} seconds"
    echo "$step_name,${duration}" >> deployment_metrics.csv
}

# --- SCRIPT START ---

# Clean up previous results
rm -f deployment_metrics.csv
echo "Step,DurationSeconds" > deployment_metrics.csv

TOTAL_START_TIME=$(date +%s)

# --- Step 1: Git Clone ---
print_header "Step 1: Git Clone"
echo "The script will now clone the repository."
echo "Timing will start now and stop once the clone is complete."
read -p "Press Enter to start..."

CLONE_START_TIME=$(date +%s)
# Simulating clone for test, in reality the user does this manually first.
# In the guide, we'll instruct the user to run this script from *inside* the cloned repo.
# So we just measure a placeholder action.
cd ..
CLONE_DIR="cloud-compliance-automation-clone-test-$$_$$"
git clone --quiet https://${GITHUB_TOKEN}@github.com/ShahadSM-25/cloud-compliance-automation.git $CLONE_DIR
cd $CLONE_DIR
CLONE_END_TIME=$(date +%s)
record_time "Git_Clone" $CLONE_START_TIME $CLONE_END_TIME
echo "Clone complete."

# --- Step 2: Install Dependencies ---
print_header "Step 2: Install Python Dependencies"
echo "The script will now create a virtual environment and install dependencies from requirements.txt."
read -p "Press Enter to start..."

PIP_START_TIME=$(date +%s)
python3.11 -m venv venv
source venv/bin/activate
pip install --quiet -r requirements.txt
PIP_END_TIME=$(date +%s)
record_time "Dependency_Installation" $PIP_START_TIME $PIP_END_TIME
echo "Dependency installation complete."

# --- Step 3: Start Testbed Environment ---
print_header "Step 3: Start Docker Testbed"
echo "The script will now build and start the Docker containers (Postgres, Nginx, Mock App)."
echo "This may take a few minutes the first time."
read -p "Press Enter to start..."

DOCKER_START_TIME=$(date +%s)
cd testbed
docker-compose up -d --build > /dev/null 2>&1
# Wait for healthcheck to pass
end_time=$((SECONDS + 120)) # 2-minute timeout
while [ $SECONDS -lt $end_time ]; do
    status=$(docker-compose ps | grep testbed_his-mock_1 | awk '{print $7}')
    if [[ "$status" == "(healthy)" ]]; then
        echo "Testbed is healthy."
        break
    fi
    sleep 2
done
cd ..
DOCKER_END_TIME=$(date +%s)
record_time "Docker_Testbed_Startup" $DOCKER_START_TIME $DOCKER_END_TIME
echo "Docker testbed startup complete."

# --- Summary ---
TOTAL_END_TIME=$(date +%s)
record_time "Total_Deployment_Time" $TOTAL_START_TIME $TOTAL_END_TIME

print_header "Deployment Metrics Summary"
echo "Results have been saved to deployment_metrics.csv"
cat deployment_metrics.csv | awk -F, '{printf "%-30s %s\n", $1, $2}'

# Cleanup test clone directory
cd ..
rm -rf $CLONE_DIR

echo ""
echo "Ease of Deployment test complete."
