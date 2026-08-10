# Cloud Run — the ONLY usage-cost resource, gated behind var.deploy_run so it is a deliberate
# second apply after the base (all-free) layer and after the image exists.
#
# Every cost- and exposure-bounding setting is explicit:
#   * min_instance_count = 0   -> scale to zero; idle cost is $0
#   * max_instance_count = 1   -> at most one instance; concurrency-bounded, no fan-out billing
#   * ingress = INTERNAL       -> not reachable from the public internet
#   * no google_cloud_run_v2_service_iam_member for allUsers -> authenticated callers only
#   * cpu throttling (default) -> CPU billed only during request processing
#   * VPC egress ALL_TRAFFIC through the restricted subnet -> egress firewall applies
#
# Combined effect: the service cannot bill while idle, cannot be invoked by anyone but an
# authenticated principal, and cannot egress to non-allowlisted destinations.

resource "google_cloud_run_v2_service" "modelsvc" {
  count    = var.deploy_run == "true" ? 1 : 0
  project  = google_project.arsp.project_id
  name     = "modelsvc"
  location = var.region
  ingress  = "INGRESS_TRAFFIC_INTERNAL_ONLY"

  deletion_protection = false

  template {
    service_account = google_service_account.modelsvc.email

    scaling {
      min_instance_count = 0
      max_instance_count = 1
    }

    vpc_access {
      network_interfaces {
        network    = google_compute_network.arsp.id
        subnetwork = google_compute_subnetwork.arsp.id
      }
      egress = "ALL_TRAFFIC"
    }

    containers {
      image = var.run_image
      ports {
        container_port = 8080
      }
      resources {
        limits = {
          cpu    = "1"
          memory = "1Gi"
        }
        cpu_idle = true # CPU throttled when not serving a request
      }
      startup_probe {
        http_get {
          path = "/healthz"
        }
        failure_threshold = 3
        period_seconds    = 10
      }
    }
    max_instance_request_concurrency = 8
    timeout                          = "30s"
  }
}

output "run_url" {
  value = var.deploy_run == "true" ? google_cloud_run_v2_service.modelsvc[0].uri : "not deployed"
}
