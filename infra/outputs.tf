output "project_id" {
  value = google_project.arsp.project_id
}

output "project_number" {
  value = google_project.arsp.number
}

output "registry" {
  value = "${var.region}-docker.pkg.dev/${google_project.arsp.project_id}/${google_artifact_registry_repository.models.repository_id}"
}

output "modelsvc_sa" {
  value = google_service_account.modelsvc.email
}

output "toolsvc_sa" {
  value = google_service_account.toolsvc.email
}

output "vpc" {
  value = google_compute_network.arsp.name
}
