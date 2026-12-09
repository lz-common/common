package terraform.landing_zone

import rego.v1

# Helpers (safe when variables are omitted in workload sub-repos)
is_scale_up := object.get(input.variables, "scale_up", {"value": false}).value
is_landing_zone := object.get(input.variables, "is_landing_zone", {"value": false}).value

# LZ-001: Keep base landing zones strictly $0-idle (no day-1 compute, DB, NAT, or paid registries)
deny contains msg if {
  is_landing_zone
  some rc in input.resource_changes
  rc.type in {
    "aws_instance",
    "aws_ecs_cluster",
    "aws_ecs_service",
    "aws_db_instance",
    "aws_nat_gateway",
    "aws_route53_zone",
    "google_compute_instance",
    "google_cloud_run_v2_service",
    "google_sql_database_instance",
    "google_compute_router_nat",
    "azurerm_linux_virtual_machine",
    "azurerm_container_app",
    "azurerm_container_registry",
    "azurerm_postgresql_flexible_server",
    "azurerm_nat_gateway",
  }
  rc.change.actions[_] in {"create", "update"}
  msg := sprintf("LZ-001: %s (%s) incurs idle cost and belongs in a service sub-repo, not the base landing zone.", [rc.address, rc.type])
}

# COST-001: Block NAT Gateways ($32+/mo) unless scale_up = true
deny contains msg if {
  not is_scale_up
  some rc in input.resource_changes
  rc.type in {"aws_nat_gateway", "google_compute_router_nat", "azurerm_nat_gateway"}
  rc.change.actions[_] in {"create", "update"}
  msg := sprintf("COST-001: %s is blocked when scale_up = false.", [rc.address])
}

# COST-002: Require a monthly budget alert in landing zone stacks
deny contains msg if {
  is_landing_zone
  budgets := [rc |
    some rc in input.resource_changes
    rc.type in {
      "aws_budgets_budget",
      "google_billing_budget",
      "azurerm_consumption_budget_resource_group",
    }
  ]
  count(budgets) == 0
  msg := "COST-002: Monthly budget alert resource is required in every landing zone."
}

# COST-003: Cap CloudWatch / Log Analytics retention <= 30 days in low-cost mode
deny contains msg if {
  not is_scale_up
  some rc in input.resource_changes
  rc.type == "aws_cloudwatch_log_group"
  retention := object.get(rc.change.after, "retention_in_days", 0)
  retention == 0
  msg := sprintf("COST-003: %s must set retention_in_days (<= 30) to prevent infinite log storage spend.", [rc.address])
}

deny contains msg if {
  not is_scale_up
  some rc in input.resource_changes
  rc.type == "azurerm_log_analytics_workspace"
  rc.change.after.retention_in_days > 30
  msg := sprintf("COST-003: %s log retention must be <= 30 days when scale_up = false.", [rc.address])
}

# SEC-001: Block public object/blob storage across all repos (S3, GCS, Azure Blob)
deny contains msg if {
  some rc in input.resource_changes
  rc.type == "aws_s3_bucket_public_access_block"
  rc.change.after.block_public_acls != true
  msg := sprintf("SEC-001: %s must block public ACLs.", [rc.address])
}

deny contains msg if {
  some rc in input.resource_changes
  rc.type == "google_storage_bucket"
  rc.change.after.public_access_prevention != "enforced"
  msg := sprintf("SEC-001: %s must enforce public_access_prevention.", [rc.address])
}

deny contains msg if {
  some rc in input.resource_changes
  rc.type == "azurerm_storage_account"
  rc.change.after.allow_nested_items_to_be_public != false
  msg := sprintf("SEC-001: %s must set allow_nested_items_to_be_public = false.", [rc.address])
}

deny contains msg if {
  some rc in input.resource_changes
  rc.type == "azurerm_storage_container"
  rc.change.after.container_access_type != "private"
  msg := sprintf("SEC-001: %s must set container_access_type = private.", [rc.address])
}

# SEC-002: Require database encryption at rest across all workloads
deny contains msg if {
  some rc in input.resource_changes
  rc.type == "aws_db_instance"
  rc.change.after.storage_encrypted != true
  msg := sprintf("SEC-002: %s must enable storage_encrypted = true.", [rc.address])
}
