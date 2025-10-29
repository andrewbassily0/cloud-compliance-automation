output "compliance_input" {
  value = {
    network = {
      ingress = jsondecode(null_resource.network.triggers.ingress)
    }
    storage = {
      buckets = jsondecode(null_resource.storage.triggers.buckets)
    }
    iam = {
      users = jsondecode(null_resource.identity.triggers.users)
      roles = jsondecode(null_resource.identity.triggers.roles)
    }
  }
  sensitive = false
}
