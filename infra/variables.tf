variable "billing_account" {
  type        = string
  description = "Cloud Billing account ID to link (format 0160F4-3C178B-52B09F)."
}

variable "region" {
  type    = string
  default = "europe-west1"
}

variable "budget_amount_usd" {
  type        = string
  description = "Budget alert amount in USD. A BACKSTOP, not a cap."
  default     = "5"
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
