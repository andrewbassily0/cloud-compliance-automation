package ccc.system_development
import future.keywords

# Framework: CCC
# Control ID: CCC-48
# Policy Reference: 2-16 System Development Security
# Enforcement Mode: Both
# Evidence Type: Static Code Analysis / Git Scanners

deny contains {"msg": "CCC-48 violation detected", "metadata": {"id": "CCC-48"}} if {
  secret := input.hardcoded_secrets[_]
}
