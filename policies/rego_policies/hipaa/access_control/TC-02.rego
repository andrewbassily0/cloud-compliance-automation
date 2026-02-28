package hipaa.access_control
import future.keywords

# Framework: HIPAA
# Control ID: TC-02
# Policy Reference: §164.312(a)(2)(ii) – Emergency Access Procedure
# Enforcement Mode: IaC
# Evidence Type: System Configuration

deny contains {"msg": "TC-02 violation detected", "metadata": {"id": "TC-02"}} if {
  config := input.system_configs[_]
  config.features.emergency_access == true
  not input.documents.emergency_access_procedure
}
