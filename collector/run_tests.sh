#!/bin/bash

# SeHE Compliance Tests Runner
# Runs all compliance tests and generates reports

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE}SeHE Compliance Tests${NC}"
echo -e "${BLUE}========================================${NC}"
echo ""

# Check if HIS mock is running
echo -e "${YELLOW}Checking if HIS mock is running...${NC}"
if ! curl -s http://localhost:8080/health > /dev/null 2>&1; then
    echo -e "${RED}Error: HIS mock is not running on http://localhost:8080${NC}"
    echo -e "${YELLOW}Please start the testbed first:${NC}"
    echo -e "  cd ../testbed && docker-compose up -d"
    exit 1
fi
echo -e "${GREEN}✓ HIS mock is running${NC}"
echo ""

# Install dependencies if needed
if [ ! -d "venv" ]; then
    echo -e "${YELLOW}Creating virtual environment...${NC}"
    python3 -m venv venv
fi

echo -e "${YELLOW}Activating virtual environment...${NC}"
source venv/bin/activate

echo -e "${YELLOW}Installing dependencies...${NC}"
pip install -q -r requirements.txt

echo ""
echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE}Running Tests${NC}"
echo -e "${BLUE}========================================${NC}"
echo ""

# Create reports directory
mkdir -p reports

# Run tests with different report formats
pytest tests/ \
    -v \
    --tb=short \
    --html=reports/test_report.html \
    --self-contained-html \
    --json-report \
    --json-report-file=reports/test_report.json \
    --json-report-indent=2

# Get test results
TEST_EXIT_CODE=$?

echo ""
echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE}Test Summary${NC}"
echo -e "${BLUE}========================================${NC}"
echo ""

# Parse JSON report for summary
if [ -f "reports/test_report.json" ]; then
    python3 << 'EOF'
import json
import sys

try:
    with open('reports/test_report.json', 'r') as f:
        data = json.load(f)
    
    summary = data.get('summary', {})
    total = summary.get('total', 0)
    passed = summary.get('passed', 0)
    failed = summary.get('failed', 0)
    skipped = summary.get('skipped', 0)
    
    print(f"Total Tests:   {total}")
    print(f"Passed:        {passed} ({'✓' if passed > 0 else '✗'})")
    print(f"Failed:        {failed} ({'✗' if failed > 0 else '✓'})")
    print(f"Skipped:       {skipped}")
    print(f"\nSuccess Rate:  {(passed/total*100):.1f}%" if total > 0 else "N/A")
    
    sys.exit(0 if failed == 0 else 1)
except Exception as e:
    print(f"Error parsing test results: {e}")
    sys.exit(1)
EOF
    SUMMARY_EXIT_CODE=$?
else
    echo -e "${RED}No test report found${NC}"
    SUMMARY_EXIT_CODE=1
fi

echo ""
echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE}Reports Generated${NC}"
echo -e "${BLUE}========================================${NC}"
echo ""
echo -e "HTML Report:  ${GREEN}reports/test_report.html${NC}"
echo -e "JSON Report:  ${GREEN}reports/test_report.json${NC}"
echo ""

# Open HTML report if on desktop
if [ -n "$DISPLAY" ] && command -v xdg-open > /dev/null 2>&1; then
    echo -e "${YELLOW}Opening HTML report in browser...${NC}"
    xdg-open reports/test_report.html 2>/dev/null || true
fi

# Exit with test result code
if [ $TEST_EXIT_CODE -eq 0 ]; then
    echo -e "${GREEN}✓ All tests passed!${NC}"
    exit 0
else
    echo -e "${RED}✗ Some tests failed${NC}"
    exit 1
fi
