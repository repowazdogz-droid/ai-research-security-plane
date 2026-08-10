# ARSP infrastructure — OpenTofu.
#
# Cost posture (the reason this file is structured the way it is):
#   * NO resource here bills while idle. There is no VM, no NAT gateway, no reserved IP, no
#     managed database, no always-on anything. Idle burn rate is $0/hour by construction.
#   * The ONE resource with usage-scaled cost — Cloud Run — is gated behind var.deploy_run
#     (default false) so it is provisioned as a deliberate, separately-reviewed second apply.
#   * A budget with alert thresholds is created as a BACKSTOP. It is not a cap: GCP has no
#     native hard spend cap (verified 2026-08-10). The real bound is the zero-idle-cost design
#     plus authenticated-only invocation plus same-session teardown.

terraform {
  required_version = ">= 1.6"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

# Bootstrap provider: no project set, used only to create the project itself.
provider "google" {
  alias = "bootstrap"
}

# Main provider: scoped to the project we create.
# user_project_override + billing_project send the X-Goog-User-Project header so APIs that
# require a quota project (billingbudgets) attribute quota to our project rather than to
# Google's default consumer project. Without this the budget create returns SERVICE_DISABLED.
provider "google" {
  project               = google_project.arsp.project_id
  region                = var.region
  billing_project       = google_project.arsp.project_id
  user_project_override = true
}

resource "random_id" "suffix" {
  byte_length = 3
}

resource "google_project" "arsp" {
  provider        = google.bootstrap
  name            = "arsp"
  project_id      = "arsp-${random_id.suffix.hex}"
  billing_account = var.billing_account
  deletion_policy = "DELETE"
  labels = {
    purpose = "portfolio-security-plane"
    owner   = "warren"
  }
}

# --- APIs. disable_on_destroy=false so teardown does not thrash the API state. ---
resource "google_project_service" "apis" {
  for_each = toset([
    "cloudresourcemanager.googleapis.com",
    "iam.googleapis.com",
    "run.googleapis.com",
    "artifactregistry.googleapis.com",
    "secretmanager.googleapis.com",
    "compute.googleapis.com",
    "billingbudgets.googleapis.com",
    "logging.googleapis.com",
  ])
  project            = google_project.arsp.project_id
  service            = each.value
  disable_on_destroy = false
}
