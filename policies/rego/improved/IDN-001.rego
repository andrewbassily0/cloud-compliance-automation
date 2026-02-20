# IDN-001: IAM (Provisioning/Deprovisioning)
# Technical Coverage: 95%
# Improved Rego Policy

package cloud.idn

import rego.v1

# Check if IAM evidence exists
deny contains msg if {
    not input.iam
    msg := "IDN-001 FAIL: Missing IAM evidence"
}

# Check if users exist
deny contains msg if {
    input.iam
    count(input.iam.users) == 0
    msg := "IDN-001 FAIL: No IAM users found"
}

# Check if roles exist
deny contains msg if {
    input.iam
    count(input.iam.roles) == 0
    msg := "IDN-001 FAIL: No IAM roles found"
}

# Check provisioning workflow
deny contains msg if {
    input.iam.provisioning_workflow
    not input.iam.provisioning_workflow.enabled
    msg := "IDN-001 FAIL: IAM provisioning workflow not enabled"
}

# Check deprovisioning workflow
deny contains msg if {
    input.iam.deprovisioning_workflow
    not input.iam.deprovisioning_workflow.enabled
    msg := "IDN-001 FAIL: IAM deprovisioning workflow not enabled"
}
