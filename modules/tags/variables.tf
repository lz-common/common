variable "workload" {
  type        = string
  description = "Short lowercase workload or application identifier."
}

variable "owner_email" {
  type        = string
  description = "Owner contact for cost alerts and resource ownership."
}

variable "scale_up" {
  type        = bool
  default     = false
  description = "false = pet-project low-cost tier; true = auto-scaling & HA tier."
}
