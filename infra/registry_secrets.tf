# Artifact Registry — stores the model container image AND the model artifact.
# Storage cost: $0.10/GB/month beyond a 0.5GB free allowance. The model .safetensors is a few
# KB; the CPU-torch image is ~1.2GB, so worst-case storage is ~$0.10/month, and it is deleted
# at teardown. No usage-scaled cost.

resource "google_artifact_registry_repository" "models" {
  project       = google_project.arsp.project_id
  location      = var.region
  repository_id = "arsp-models"
  format        = "DOCKER"
  description   = "modelsvc images and signed model artifacts"
  depends_on    = [google_project_service.apis]
}

# Secret Manager — holds the artifact-signing PUBLIC key (verification material). The private
# signing key never lives here; in this project it is generated locally and its custody is a
# stated limitation (a real deployment uses a KMS/HSM). 6 secret versions are free.
resource "google_secret_manager_secret" "artifact_pubkey" {
  project   = google_project.arsp.project_id
  secret_id = "artifact-signing-pubkey"
  replication {
    auto {}
  }
  depends_on = [google_project_service.apis]
}
