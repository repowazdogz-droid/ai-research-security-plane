# Workload identity: a distinct, least-privilege service account per workload.
# This is the concrete answer to role gap #3 (agent/workload identity), which had NO evidence
# before this project. Each SA is granted only what its workload needs — no project-wide roles.

resource "google_service_account" "modelsvc" {
  project      = google_project.arsp.project_id
  account_id   = "modelsvc"
  display_name = "Model inference workload — reads verified artifacts only"
  depends_on   = [google_project_service.apis]
}

resource "google_service_account" "toolsvc" {
  project      = google_project.arsp.project_id
  account_id   = "toolsvc"
  display_name = "Tool service workload — no artifact access"
  depends_on   = [google_project_service.apis]
}

resource "google_service_account" "deployer" {
  project      = google_project.arsp.project_id
  account_id   = "deployer"
  display_name = "CI/deploy identity — pushes images, deploys Run"
  depends_on   = [google_project_service.apis]
}

# modelsvc may READ the model artifact from the registry and access the signing public material.
# It may NOT write to the registry. Least privilege, enforced by IAM, not by convention.
resource "google_artifact_registry_repository_iam_member" "modelsvc_read" {
  project    = google_project.arsp.project_id
  location   = var.region
  repository = google_artifact_registry_repository.models.name
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:${google_service_account.modelsvc.email}"
}

# Only the deployer may write images.
resource "google_artifact_registry_repository_iam_member" "deployer_write" {
  project    = google_project.arsp.project_id
  location   = var.region
  repository = google_artifact_registry_repository.models.name
  role       = "roles/artifactregistry.writer"
  member     = "serviceAccount:${google_service_account.deployer.email}"
}

# modelsvc may access ONLY the artifact signing public key secret (verification material).
resource "google_secret_manager_secret_iam_member" "modelsvc_secret" {
  project   = google_project.arsp.project_id
  secret_id = google_secret_manager_secret.artifact_pubkey.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.modelsvc.email}"
}
