locals {
  tier = var.scale_up ? "scale-up" : "pet-project"

  # PascalCase tags for AWS / Azure
  tags = {
    Workload  = var.workload
    Owner     = var.owner_email
    Tier      = local.tier
    ManagedBy = "terraform"
  }

  # Lowercase labels for GCP
  labels = {
    workload   = replace(lower(var.workload), "/[^a-z0-9_-]/", "-")
    tier       = local.tier
    managed_by = "terraform"
  }
}

output "tags" {
  value = local.tags
}

output "labels" {
  value = local.labels
}

output "tier" {
  value = local.tier
}
