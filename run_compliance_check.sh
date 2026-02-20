#!/bin/bash
# Comprehensive Compliance Check Runner
# يشغل النظام الكامل: جمع الأدلة → تقييم السياسات → عرض النتائج

set -e

echo "======================================================"
echo "ZT Saudi Security Controls - Compliance Check"
echo "======================================================"

# Paths
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EVIDENCE_DIR="$BASE_DIR/evidence"
COLLECTORS_DIR="$BASE_DIR/collectors"
DASHBOARD_DIR="$BASE_DIR/dashboard"

# Create evidence directory
mkdir -p "$EVIDENCE_DIR"

echo ""
echo "📊 Step 1: Collecting Evidence..."
echo "------------------------------------------------------"

# 1. Static Evidence (from Terraform Plan)
if [ -f "$BASE_DIR/infrastructure/tfplan.json" ]; then
    echo "✅ Collecting Static Evidence from Terraform Plan..."
    python3 "$COLLECTORS_DIR/collect_static_evidence.py" \
        "$BASE_DIR/infrastructure/tfplan.json" \
        "$EVIDENCE_DIR/static_evidence.json"
else
    echo "⚠️  Terraform Plan not found. Creating mock static evidence..."
    cat > "$EVIDENCE_DIR/static_evidence.json" << 'EOF'
{
  "iam": {
    "users": [
      {"name": "admin-user", "least_privilege_enforced": false, "mfa_enforced": false}
    ],
    "roles": [
      {"name": "admin-role", "is_privileged": true, "mfa_enforced": false, "approval_required": false}
    ],
    "policies": [],
    "identity_providers": []
  },
  "network": {
    "ingress": [
      {"name": "allow-all", "cidr_block": "0.0.0.0/0", "port": 22, "protocol": "tcp"}
    ],
    "egress": [],
    "vpcs": [],
    "subnets": [],
    "endpoints": [],
    "resources": []
  },
  "storage": {
    "buckets": [
      {"name": "patient-data-bucket", "encryption": {"enabled": false}}
    ],
    "volumes": [],
    "databases": []
  },
  "encryption": {
    "keys": []
  },
  "logging": {
    "resources": [],
    "configurations": []
  }
}
EOF
fi

# 2. Runtime Evidence (mock for now)
echo "✅ Creating Mock Runtime Evidence..."
cat > "$EVIDENCE_DIR/runtime_evidence.json" << 'EOF'
{
  "authentication": {
    "login_enabled": true,
    "mfa_available": false,
    "session_timeout": 1800
  },
  "rbac": {
    "rbac_enabled": true,
    "roles": [],
    "access_tests": []
  },
  "audit_logging": {
    "audit_enabled": true,
    "log_entries": 150,
    "coverage": ["/api/patients", "/api/login"]
  },
  "encryption": {
    "tls_enabled": true,
    "tls_version": "TLS 1.2",
    "data_encryption": {
      "at_rest": false,
      "in_transit": true
    }
  },
  "security_headers": {
    "headers_present": true,
    "headers": {
      "X-Frame-Options": "DENY",
      "X-Content-Type-Options": "nosniff"
    }
  },
  "devices": [
    {"id": "device-001", "compliant": true, "os_version": "Ubuntu 22.04", "patch_level": "up-to-date"}
  ],
  "systems": [
    {"name": "his-mock", "critical_vulnerabilities": 0, "high_vulnerabilities": 0, "last_scan": "2026-02-20"}
  ],
  "applications": [
    {"name": "his-mock-api", "security_scanning_enabled": true, "waf_enabled": false, "rate_limiting": true}
  ]
}
EOF

# 3. Cloud API Evidence (mock for now - requires AWS credentials)
echo "✅ Creating Mock Cloud API Evidence..."
cat > "$EVIDENCE_DIR/cloud_evidence.json" << 'EOF'
{
  "provider": "aws",
  "iam": {
    "users": [],
    "roles": [],
    "mfa_devices": []
  },
  "s3": {
    "buckets": []
  },
  "ec2": {
    "instances": [],
    "security_groups": [],
    "volumes": []
  },
  "kms": {
    "keys": []
  },
  "cloudtrail": {
    "trails": []
  }
}
EOF

# 4. Aggregate All Evidence
echo "✅ Aggregating All Evidence..."
python3 "$COLLECTORS_DIR/aggregate_all_evidence.py" \
    "$EVIDENCE_DIR/static_evidence.json" \
    "$EVIDENCE_DIR/runtime_evidence.json" \
    "$EVIDENCE_DIR/cloud_evidence.json" \
    "$EVIDENCE_DIR/aggregated_evidence.json"

echo ""
echo "🔍 Step 2: Evaluating Compliance..."
echo "------------------------------------------------------"

# Start Dashboard server in background
echo "✅ Starting Dashboard Server..."
cd "$DASHBOARD_DIR"
python3 app_enhanced.py > /tmp/dashboard.log 2>&1 &
DASHBOARD_PID=$!
echo "Dashboard PID: $DASHBOARD_PID"

# Wait for server to start
sleep 3

# Trigger evaluation via API
echo "✅ Triggering Compliance Evaluation..."
curl -X POST http://localhost:5000/api/compliance/evaluate \
    -H "Content-Type: application/json" \
    -d "{\"evidence_path\": \"$EVIDENCE_DIR/aggregated_evidence.json\"}" \
    2>/dev/null | python3 -m json.tool || echo "⚠️  Evaluation API call failed (server may still be starting)"

echo ""
echo "======================================================"
echo "✅ Compliance Check Complete!"
echo "======================================================"
echo ""
echo "📊 Dashboard is running at: http://localhost:5000"
echo "📁 Evidence files saved in: $EVIDENCE_DIR"
echo "📄 Results saved in: $DASHBOARD_DIR/data/compliance_results.json"
echo ""
echo "To stop the dashboard: kill $DASHBOARD_PID"
echo ""
echo "Open your browser and navigate to http://localhost:5000"
echo "======================================================"
