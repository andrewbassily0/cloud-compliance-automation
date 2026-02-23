package ccc.system_development

# Framework: CCC
# Control ID: CCC-48
# Policy Reference: 2-16 System Development Security
# Enforcement Mode: Both
# Evidence Type: Static Code Analysis / Git Scanners

violation if {
  secret := input.hardcoded_secrets[_]
}
