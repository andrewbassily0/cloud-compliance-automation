terraform {
  required_version = ">= 1.6.0"
}

# Variables would be fed to provider-specific modules in real projects.
# Here we simulate a network + storage to produce evidence for policies.

locals {
  allow_any_inbound = var.allow_any_inbound
}

# Simulated resources (replace with real provider modules later)
# Network evidence structure
resource "null_resource" "network" {
  triggers = {
    ingress = jsonencode([
      {
        port       = 22,
        cidr       = local.allow_any_inbound ? "0.0.0.0/0" : "10.0.0.0/24",
        behind_waf = false
      },
      {
        port       = 443,
        cidr       = "0.0.0.0/0",
        behind_waf = true
      }
    ])
  }
}

# Storage evidence structure
resource "null_resource" "storage" {
  triggers = {
    buckets = jsonencode([
      { name = "ehr-backups", encryption = { enabled = true } },
      { name = "etl-temp", encryption = { enabled = true } }
    ])
  }
}

# Identity evidence structure
resource "null_resource" "identity" {
  triggers = {
    users = jsonencode([
      {
        name              = "db-admin",
        attached_policies = [{ action = "read-only" }]
      }
    ])
    roles = jsonencode([
      { name = "platform-admin", is_privileged = true, mfa_enforced = true },
      { name = "read-only", is_privileged = false, mfa_enforced = false }
    ])
  }
}

output "evidence_network" {
  value = {
    ingress = jsondecode(null_resource.network.triggers.ingress)
  }
}

output "evidence_storage" {
  value = {
    buckets = jsondecode(null_resource.storage.triggers.buckets)
  }
}

output "evidence_identity" {
  value = {
    users = jsondecode(null_resource.identity.triggers.users)
    roles = jsondecode(null_resource.identity.triggers.roles)
  }
}
