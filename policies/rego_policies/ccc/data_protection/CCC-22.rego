package ccc.data_protection
import future.keywords

# Framework: CCC
# Control ID: CCC-22
# Policy Reference: 2-6 Data and Information Protection
# Enforcement Mode: Both
# Evidence Type: Contract Management System / Data Disposal Logs

deny contains {"msg": "CCC-22 violation detected", "metadata": {"id": "CCC-22"}} if {
  contract := input.contracts[_]
  contract.status == "terminated"
  not contract.data_disposal.completed
}
