terraform {
  required_version = ">= 1.6.0"
}

# Scenario 3: MIXED (Partial Compliance)
# Some configurations are secure, others have issues:
# - SSH/RDP restricted ✅
# - Encryption missing on some resources ❌
# - MFA enforced on some roles ✅
# - Some wildcard policies ❌
# - Mixed public/private buckets ⚠️
# - Some CVEs present ⚠️

locals {
  scenario_name = "scenario_3_mixed"
}

# Network: MIXED - SSH secure, but database exposed
resource "null_resource" "network" {
  triggers = {
    scenario = local.scenario_name
    ingress = jsonencode([
      {
        port       = 22,
        cidr       = "10.0.1.0/24",  # ✅ SSH restricted
        behind_waf = false
      },
      {
        port       = 3389,  # RDP
        cidr       = "10.0.1.0/24",  # ✅ RDP restricted
        behind_waf = false
      },
      {
        port       = 5432,  # PostgreSQL
        cidr       = "0.0.0.0/0",  # ❌ Database open to internet
        behind_waf = false
      },
      {
        port       = 443,
        cidr       = "0.0.0.0/0",
        behind_waf = true  # ✅ HTTPS behind WAF
      },
      {
        port       = 8080,  # App port
        cidr       = "0.0.0.0/0",  # ❌ App port open without WAF
        behind_waf = false
      }
    ])
  }
}

# Storage: MIXED - Some encrypted, some not
resource "null_resource" "storage" {
  triggers = {
    scenario = local.scenario_name
    buckets = jsonencode([
      {
        name       = "ehr-backups",
        encryption = { enabled = true, algorithm = "AES256" },  # ✅ Encrypted
        public     = false,  # ✅ Private
        versioning = true
      },
      {
        name       = "temp-files",
        encryption = { enabled = false },  # ❌ Not encrypted
        public     = false,  # ✅ Private
        versioning = false
      },
      {
        name       = "public-assets",
        encryption = { enabled = false },  # ❌ Not encrypted
        public     = true,  # ⚠️ Public (but may be acceptable for assets)
        versioning = false
      }
    ])
    volumes = jsonencode([
      {
        name       = "db-volume-1",
        encrypted  = true,  # ✅ Encrypted
        size_gb    = 100
      },
      {
        name       = "app-volume-1",
        encrypted  = false,  # ❌ Not encrypted
        size_gb    = 50
      },
      {
        name       = "cache-volume",
        encrypted  = false,  # ❌ Not encrypted
        size_gb    = 20
      }
    ])
  }
}

# Identity: MIXED - MFA on some roles, wildcards present
resource "null_resource" "identity" {
  triggers = {
    scenario = local.scenario_name
    users = jsonencode([
      {
        name              = "db-admin",
        attached_policies = [
          { action = "rds:DescribeDBInstances" },  # ✅ Specific actions
          { action = "rds:ModifyDBInstance" }
        ]
      },
      {
        name              = "developer",
        attached_policies = [
          { action = "s3:*" }  # ❌ Wildcard
        ]
      }
    ])
    roles = jsonencode([
      {
        name           = "platform-admin",
        is_privileged  = true,
        mfa_enforced   = true,  # ✅ MFA enforced
        policies       = [
          { action = "ec2:*", resource = "arn:aws:ec2:*:*:instance/*" }  # ⚠️ Wildcard but scoped resource
        ]
      },
      {
        name           = "app-role",
        is_privileged  = false,
        mfa_enforced   = false,  # ✅ OK for non-privileged
        policies       = [
          { action = "dynamodb:GetItem", resource = "*" }  # ✅ Specific action
        ]
      },
      {
        name           = "backup-role",
        is_privileged  = true,
        mfa_enforced   = false,  # ❌ No MFA on privileged role
        policies       = [
          { action = "s3:*", resource = "*" }  # ❌ Full S3 wildcard
        ]
      }
    ])
  }
}

# Workload: MIXED - Some compliant, some with issues
resource "null_resource" "workload" {
  triggers = {
    scenario = local.scenario_name
    images = jsonencode([
      {
        name          = "his-app:v1.1.0",
        cis_level     = 1,  # ✅ CIS Level 1
        critical_cves = 0,  # ✅ No critical CVEs
        high_cves     = 2   # ⚠️ Some high CVEs
      },
      {
        name          = "his-db:v5.6",
        cis_level     = 0,  # ❌ No CIS compliance
        critical_cves = 1,  # ❌ Critical CVE present
        high_cves     = 5
      },
      {
        name          = "nginx:latest",
        cis_level     = 2,  # ✅ CIS Level 2
        critical_cves = 0,  # ✅ No critical CVEs
        high_cves     = 0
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
