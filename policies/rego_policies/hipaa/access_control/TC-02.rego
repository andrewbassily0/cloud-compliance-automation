package hipaa.access_control

# Framework: HIPAA
# Control ID: TC-02
# Policy Reference: §164.312(a)(2)(ii) – Emergency Access Procedure
# Enforcement Mode: IaC
# Evidence Type: System Configuration

violation if {
  config := input.system_configs[_]
  config.features.emergency_access == true
  not input.documents.emergency_access_procedure
}
