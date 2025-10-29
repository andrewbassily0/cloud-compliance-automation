## Local Run
```bash
# from repo root
terraform -chdir=iac/terraform init
terraform -chdir=iac/terraform plan -var "allow_any_inbound=false" -out tfplan
terraform -chdir=iac/terraform show -json tfplan > evidence/tfplan.json
python3 collectors/collect_tfplan_to_input.py evidence/tfplan.json evidence/input_from_tfplan.json
checkov -f evidence/tfplan.json -o json > evidence/checkov.json
conftest test evidence/ --policy policies/rego/
```

## CI Run
Pushing any PR triggers `.github/workflows/policy-check.yml` to run the same checks and fail on violations of severity `high|critical`.

---
