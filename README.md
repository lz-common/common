# lz-common (`https://github.com/lz-common/common`)

Shared Terraform conventions, OPA cost/security guardrails, and reusable GitHub Actions workflows for all cloud repositories inside the `lz-common` GitHub organization:
- **AWS**: `aws-landing-zone`, `aws-ec2`, `aws-s3`, `aws-ecs`, `aws-rds`
- **GCP**: `gcp-landing-zone`, `gcp-gce`, `gcp-gcs`, `gcp-cloudrun`, `gcp-cloudsql`
- **Azure**: `azure-landing-zone`, `azure-vm`, `azure-storage`, `azure-containerapp`, `azure-postgres`

## Guardrails (`policies/guardrails.rego`)
- **LZ-001**: Guarantees `$0/mo` idle base landing zones by blocking day-1 compute, DB, NAT Gateway, paid DNS zone, and paid registry resources inside `landing-zone` stacks.
- **COST-001 / COST-002 / COST-003**: Blocks NAT Gateways when `scale_up = false`, mandates monthly budget alerts in landing zones, and caps log retention.
- **SEC-001 / SEC-002**: Enforces private object/blob storage (S3 buckets, GCS buckets, Azure Storage accounts/containers) and database encryption at rest.

## Workflows (`.github/workflows/`)
- `landing-zone-setup.yml` — One-time landing zone setup via OIDC + OPA Conftest.
- `terraform-on-demand.yml` — Reusable `plan` / `apply` / `destroy` workflow for app & module repos with isolated per-repo remote state inside each cloud's `tfstate` storage (S3 bucket, GCS bucket, or Azure Blob container).

> **Visibility Note:** Keep `lz-common/common` **public** (it contains zero secrets) so all private cloud/workload repos inside `lz-common` (and any external app repos) can call these reusable workflows, check out `policies/guardrails.rego`, and fetch `?ref=v1.0.0` modules without needing a PAT.
