# Network isolation (role gap #13, previously NO evidence).
#
# A custom VPC with NO default egress to the internet. Cloud Run egress is routed through this
# VPC and constrained by firewall rules. The demonstrable control: a workload attempting to
# reach a non-allowlisted destination is denied at the network layer — not merely logged.
#
# VPCs, subnets, and firewall rules are free. There is deliberately NO Cloud NAT and NO
# external IP (both of which would add cost and would be the usual egress path). Absence of NAT
# is itself the egress restriction: private instances cannot reach the internet without it.

resource "google_compute_network" "arsp" {
  project                 = google_project.arsp.project_id
  name                    = "arsp-vpc"
  auto_create_subnetworks = false
  depends_on              = [google_project_service.apis]
}

resource "google_compute_subnetwork" "arsp" {
  project                  = google_project.arsp.project_id
  name                     = "arsp-subnet"
  ip_cidr_range            = "10.20.0.0/24"
  region                   = var.region
  network                  = google_compute_network.arsp.id
  private_ip_google_access = true # reach Google APIs privately, NOT the general internet
}

# Default-deny egress: highest-priority rule denies all egress...
resource "google_compute_firewall" "deny_all_egress" {
  project            = google_project.arsp.project_id
  name               = "deny-all-egress"
  network            = google_compute_network.arsp.name
  direction          = "EGRESS"
  priority           = 65534
  destination_ranges = ["0.0.0.0/0"]
  deny {
    protocol = "all"
  }
}

# ...and a narrower allow rule permits egress only to Google's private API range and the VPC
# itself. Anything else (e.g. an attacker exfil host) is denied.
resource "google_compute_firewall" "allow_google_apis_egress" {
  project   = google_project.arsp.project_id
  name      = "allow-google-apis-egress"
  network   = google_compute_network.arsp.name
  direction = "EGRESS"
  priority  = 1000
  destination_ranges = [
    "199.36.153.8/30", # restricted.googleapis.com (Private Google Access)
    "10.20.0.0/24",    # the subnet itself
  ]
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}
