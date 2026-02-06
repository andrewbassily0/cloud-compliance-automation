#!/bin/bash

cd ~/cloud-compliance-automation

echo "========================================="
echo "  Run all scenarios "
echo "========================================="

mkdir -p evidence/runtime

scenarios=("scenario_1_secure" "scenario_2_insecure" "scenario_3_mixed")

for scenario in "${scenarios[@]}"; do
  echo ""
  echo "=== $scenario ==="
  
  cd evaluation/scenarios/$scenario
  
  # تهيئة وتطبيق
  terraform init -upgrade > /dev/null 2>&1
  terraform apply -auto-approve
  
  # استخراج outputs
  terraform output -json > ../../../evidence/outputs_${scenario}.json
  
  cd ../../../
  
  # تحويل البيانات
  cat evidence/outputs_${scenario}.json | jq '{
    network: { ingress: (.evidence_network.value.ingress // []) },
    storage: {
      buckets: (.evidence_storage.value.buckets // []),
      volumes: (.evidence_storage.value.volumes // [])
    },
    iam: {
      users: (.evidence_identity.value.users // []),
      roles: (.evidence_identity.value.roles // [])
    },
    workload: { images: (.evidence_workload.value.images // []) }
  }' > evidence/input_${scenario}_fixed.json
  
  # عرض الإحصائيات
  echo "statistics"
  cat evidence/input_${scenario}_fixed.json | jq '{
    network_rules: (.network.ingress | length),
    buckets: (.storage.buckets | length),
    users: (.iam.users | length),
    roles: (.iam.roles | length)
  }'
  
  # تقييم السياسات
  echo "-Result Conftest ---"
  conftest test evidence/input_${scenario}_fixed.json --policy policies/rego/
  
  echo "✅ Done $scenario"
done

echo ""
echo "========================================="
echo "✅ Done all scenarios!"
echo "========================================="
