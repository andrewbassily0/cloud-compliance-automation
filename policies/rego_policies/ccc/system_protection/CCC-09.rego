package ccc.system_protection

# Framework: CCC
# Control ID: CCC-09
# Policy Reference: 2-3 Information System Protection
# Enforcement Mode: IaC
# Evidence Type: Cloud Provider Config / Deployment Scripts

approved := {img | img := input.baseline_images[_]}
violation if {
  instance := input.instances[_]
  not approved[instance.image_id]
}
