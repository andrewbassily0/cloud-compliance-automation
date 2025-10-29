[![CI](https://github.com/ShahadSM-25/cloud-compliance-automation/actions/workflows/ci.yml/badge.svg)](https://github.com/ShahadSM-25/cloud-compliance-automation/actions/workflows/ci.yml)

# Compliance Automation (Zero Trust + Policy-as-Code)

[![CI](https://github.com/shahad/cloud-compliance-automation/actions/workflows/policy-check.yml/badge.svg)](https://github.com/shahad/cloud-compliance-automation/actions/workflows/policy-check.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)
![OPA](https://img.shields.io/badge/OPA%20%2B%20Conftest-Policy--as--Code-blue)
![Terraform](https://img.shields.io/badge/Terraform-1.13%2B-623CE4)
![Python](https://img.shields.io/badge/Python-3.12-3776AB)

# Compliance Automation (Zero Trust + Policy-as-Code)

Focus: **Compliance Automation** for HIPAA / SeHE / CCC via **Policy-as-Code**.
No governance scope included.

## Quickstart
1. Install: Terraform, OPA (Conftest), Checkov, Python3.
2. `terraform -chdir=iac/terraform init && terraform -chdir=iac/terraform plan -out tfplan` 
3. `terraform -chdir=iac/terraform show -json tfplan > ../evidence/tfplan.json`
4. `python3 collectors/collect_tfplan_to_input.py evidence/tfplan.json evidence/input_from_tfplan.json`
5. `checkov -f evidence/tfplan.json -o json > evidence/checkov.json`
6. `conftest test evidence/ --policy policies/rego/` 

Artifacts in `evidence/` are used to evaluate compliance.

---
