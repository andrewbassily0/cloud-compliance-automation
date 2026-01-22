terraform {
  required_version = ">= 1.6.0"
}

# Scenario 1: SECURE (Compliant Baseline)
# All configurations follow best practices:
# - SSH restricted to admin subnet
# - Encryption enabled on all storage
# - MFA enforced on privileged roles
# - No wildcard IAM policies
# - Private buckets only

locals {
  scenario_name = "scenario_1_secure"
}

# Network: Secure configuration
resource "null_resource" "network" {
  triggers = {
    scenario = local.scenario_name
    ingress = jsonencode([
      {
        port       = 22,
        cidr       = "10.0.1.0/24",  # Admin subnet only
        behind_waf = false
      },
      {
        port       = 3389,  # RDP
        cidr       = "10.0.1.0/24",  # Admin subnet only
        behind_waf = false
      },
      {
        port       = 443,
        cidr       = "0.0.0.0/0",
        behind_waf = true  # Public HTTPS behind WAF
      },
      {
        port       = 80,
        cidr       = "0.0.0.0/0",
        behind_waf = true  # Public HTTP behind WAF
      }
    ])
  }
}

# Storage: All encrypted
resource "null_resource" "storage" {
  triggers = {
    scenario = local.scenario_name
    buckets = jsonencode([
      {
        name       = "ehr-backups",
        encryption = { enabled = true, algorithm = "AES256" },
        public     = false,
        versioning = true
      },
      {
        name       = "etl-temp",
        encryption = { enabled = true, algorithm = "AES256" },
        public     = false,
        versioning = false
      },
      {
        name       = "audit-logs",
        encryption = { enabled = true, algorithm = "AES256" },
        public     = false,
        versioning = true
      }
    ])
    volumes = jsonencode([
      {
        name       = "db-volume-1",
        encrypted  = true,
        size_gb    = 100
      },
      {
        name       = "app-volume-1",
        encrypted  = true,
        size_gb    = 50
      }
    ])
  }
}

# Identity: Least privilege + MFA
resource "null_resource" "identity" {
  triggers = {
    scenario = local.scenario_name
    users = jsonencode([
      {
        name              = "db-admin",
        attached_policies = [
          { action = "rds:DescribeDBInstances" },
          { action = "rds:ModifyDBInstance" }
        ]
      },
      {
        name              = "app-developer",
        attached_policies = [
          { action = "s3:GetObject" },
          { action = "s3:PutObject" }
        ]
      }
    ])
    roles = jsonencode([
      {
        name           = "platform-admin",
        is_privileged  = true,
        mfa_enforced   = true,
        policies       = [
          { action = "ec2:*", resource = "arn:aws:ec2:*:*:instance/*" }
        ]
      },
      {
        name           = "read-only",
        is_privileged  = false,
        mfa_enforced   = false,
        policies       = [
          { action = "s3:GetObject", resource = "arn:aws:s3:::ehr-backups/*" }
        ]
      },
      {
        name           = "security-auditor",
        is_privileged  = true,
        mfa_enforced   = true,
        policies       = [
          { action = "cloudtrail:LookupEvents", resource = "*" },
          { action = "logs:DescribeLogGroups", resource = "*" }
        ]
      }
    ])
  }
}

# Workload: CIS compliant images
resource "null_resource" "workload" {
  triggers = {
    scenario = local.scenario_name
    images = jsonencode([
      {
        name          = "his-app:v1.2.3",
        cis_level     = 2,
        critical_cves = 0,
        high_cves     = 0
      },
      {
        name          = "his-db:v5.7",
        cis_level     = 1,
        critical_cves = 0,
        high_cves     = 1  # Acceptable for non-critical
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
