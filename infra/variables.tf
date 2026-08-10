variable "billing_account" {
  type        = string
  description = "Cloud Billing account ID to link (format 0160F4-3C178B-52B09F)."
}

variable "region" {
  type    = string
  default = "europe-west1"
}

variable "budget_amount" {
  type        = string
  description = "Budget alert amount. A BACKSTOP, not a cap. Must be in the billing account's currency."
  default     = "5"
}

variable "budget_currency" {
  type        = string
  description = "Must match the billing account currency (verified GBP for 0160F4-...)."
  default     = "GBP"
}

variable "deploy_run" {
  type        = string
  description = "When true, provision the Cloud Run service (the only usage-cost resource)."
  default     = "false"
}

variable "run_image" {
  type        = string
  description = "Fully-qualified Artifact Registry image for modelsvc. Set for the second apply."
  default     = ""
}

variable "notification_email" {
  type    = string
  default = "repowazdogz@gmail.com"
}
