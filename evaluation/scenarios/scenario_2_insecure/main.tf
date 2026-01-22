terraform {
  required_version = ">= 1.6.0"
}

# Scenario 2: INSECURE (Multiple Misconfigurations)
# Intentional violations for testing:
# - SSH/RDP open to 0.0.0.0/0
# - Encryption disabled on storage
# - MFA not enforced
# - Wildcard IAM policies
# - Public buckets
# - Critical CVEs present

locals {
  scenario_name = "scenario_2_insecure"
}

# Network: INSECURE - Open to internet
resource "null_resource" "network" {
  triggers = {
    scenario = local.scenario_name
    ingress = jsonencode([
      {
        port       = 22,
        cidr       = "0.0.0.0/0",  # ❌ SSH open to internet
        behind_waf = false
      },
      {
        port       = 3389,  # RDP
        cidr       = "0.0.0.0/0",  # ❌ RDP open to internet
        behind_waf = false
      },
      {
        port       = 3306,  # MySQL
        cidr       = "0.0.0.0/0",  # ❌ Database open to internet
        behind_waf = false
      },
      {
        port       = 443,
        cidr       = "0.0.0.0/0",
        behind_waf = false  # ❌ HTTPS without WAF
      }
    ])
  }
}

# Storage: INSECURE - No encryption, public access
resource "null_resource" "storage" {
  triggers = {
    scenario = local.scenario_name
    buckets = jsonencode([
      {
        name       = "ehr-backups",
        encryption = { enabled = false },  # ❌ No encryption
        public     = true,  # ❌ Public bucket
        versioning = false
      },
      {
        name       = "patient-data",
        encryption = { enabled = false },  # ❌ No encryption
        public     = true,  # ❌ Public bucket
        versioning = false
      },
      {
        name       = "temp-files",
        encryption = { enabled = false },  # ❌ No encryption
        public     = true,  # ❌ Public bucket
        versioning = false
      }
    ])
    volumes = jsonencode([
      {
        name       = "db-volume-1",
        encrypted  = false,  # ❌ Unencrypted volume
        size_gb    = 100
      },
      {
        name       = "app-volume-1",
        encrypted  = false,  # ❌ Unencrypted volume
        size_gb    = 50
      }
    ])
  }
}

# Identity: INSECURE - Wildcard policies, no MFA
resource "null_resource" "identity" {
  triggers = {
    scenario = local.scenario_name
    users = jsonencode([
      {
        name              = "admin-user",
        attached_policies = [
          { action = "*" }  # ❌ Wildcard action
        ]
      },
      {
        name              = "developer",
        attached_policies = [
          { action = "s3:*" },  # ❌ Full S3 access
          { action = "ec2:*" }  # ❌ Full EC2 access
        ]
      }
    ])
    roles = jsonencode([
      {
        name           = "platform-admin",
        is_privileged  = true,
        mfa_enforced   = false,  # ❌ No MFA on privileged role
        policies       = [
          { action = "*", resource = "*" }  # ❌ Full wildcard
        ]
      },
      {
        name           = "app-role",
        is_privileged  = false,
        mfa_enforced   = false,
        policies       = [
          { action = "dynamodb:*", resource = "*" }  # ❌ Wildcard
        ]
      }
    ])
  }
}

# Workload: INSECURE - Critical CVEs, no CIS compliance
resource "null_resource" "workload" {
  triggers = {
    scenario = local.scenario_name
    images = jsonencode([
      {
        name          = "his-app:v0.9.0",
        cis_level     = 0,  # ❌ No CIS compliance
        critical_cves = 5,  # ❌ Critical vulnerabilities
        high_cves     = 12
      },
      {
        name          = "his-db:v4.1",
        cis_level     = 0,  # ❌ No CIS compliance
        critical_cves = 3,  # ❌ Critical vulnerabilities
        high_cves     = 8
      }
    ])
  }
}

output "evidence_network" {
  value = {
    scenario = local.scenario_name
    ingress  = jsondecode(null_resource.network.triggers.ingress)
  }
}

output "evidence_storage" {
  value = {
    scenario = local.scenario_name
    buckets  = jsondecode(null_resource.storage.triggers.buckets)
    volumes  = jsondecode(null_resource.storage.triggers.volumes)
  }
}

output "evidence_identity" {
  value = {
    scenario = local.scenario_name
    users    = jsondecode(null_resource.identity.triggers.users)
    roles    = jsondecode(null_resource.identity.triggers.roles)
  }
}

output "evidence_workload" {
  value = {
    scenario = local.scenario_name
    images   = jsondecode(null_resource.workload.triggers.images)
  }
}
