[![CI](https://github.com/ShahadSM-25/cloud-compliance-automation/actions/workflows/ci.yml/badge.svg)](https://github.com/ShahadSM-25/cloud-compliance-automation/actions/workflows/ci.yml)

# Compliance Automation (Zero Trust + Policy-as-Code)

[![CI](https://github.com/shahad/cloud-compliance-automation/actions/workflows/policy-check.yml/badge.svg)](https://github.com/shahad/cloud-compliance-automation/actions/workflows/policy-check.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)
![OPA](https://img.shields.io/badge/OPA%20%2B%20Conftest-Policy--as--Code-blue)
![Terraform](https://img.shields.io/badge/Terraform-1.13%2B-623CE4)
![Python](https://img.shields.io/badge/Python-3.12-3776AB)

# Compliance Automation (Zero Trust + Policy-as-Code)

Focus: **Compliance Automation** for HIPAA / SeHE / CCC via **Policy-as-Code**.


## Quickstart
1. Install: Terraform, OPA, Checkov, Python3.
2. `terraform -chdir=iac/terraform init` 
3. `terraform -chdir=iac/terraform plan -out tfplan`
4. `terraform -chdir=iac/terraform show -json tfplan > evidence/tfplan.json`
5. `python3 collectors/collect_tfplan_to_input.py evidence/tfplan.json evidence/input_from_tfplan.json`
6. `checkov -f evidence/tfplan.json -o json > evidence/checkov.json` 
7. `python3 merge_evidence.py` 
8. `streamlit run dashboard/app.py` 
9. `Upload evidence/compliance_input.json into dashboard ✅`

Artifacts in `evidence/` are used to evaluate compliance.

---
