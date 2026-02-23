package ccc.data_protection

# Framework: CCC
# Control ID: CCC-22
# Policy Reference: 2-6 Data and Information Protection
# Enforcement Mode: Both
# Evidence Type: Contract Management System / Data Disposal Logs

violation if {
  contract := input.contracts[_]
  contract.status == "terminated"
  not contract.data_disposal.completed
}
