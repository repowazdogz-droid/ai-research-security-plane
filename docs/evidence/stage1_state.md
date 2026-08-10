# Stage 1 deployed-state evidence — captured 2026-08-10T22:22:38Z

Project: arsp-29979e (number 647511351115), billing GBP account 0160F4-3C178B-52B09F

## Service accounts (workload identity, gap #3)
EMAIL                                               DISPLAY NAME
modelsvc@arsp-29979e.iam.gserviceaccount.com        Model inference workload — reads verified artifacts only
647511351115-compute@developer.gserviceaccount.com  Default compute service account
toolsvc@arsp-29979e.iam.gserviceaccount.com         Tool service workload — no artifact access
deployer@arsp-29979e.iam.gserviceaccount.com        CI/deploy identity — pushes images, deploys Run

## IAM policy (least privilege — note NO project-wide roles on modelsvc/toolsvc)
roles/artifactregistry.serviceAgent -> serviceAccount:service-647511351115@gcp-sa-artifactregistry.iam.gserviceaccount.com
roles/compute.instanceGroupManagerServiceAgent -> serviceAccount:647511351115@cloudservices.gserviceaccount.com
roles/compute.serviceAgent -> serviceAccount:service-647511351115@compute-system.iam.gserviceaccount.com
roles/containerregistry.ServiceAgent -> serviceAccount:service-647511351115@containerregistry.iam.gserviceaccount.com
roles/editor -> serviceAccount:647511351115-compute@developer.gserviceaccount.com
roles/owner -> user:omegaprotocol87@gmail.com
roles/pubsub.serviceAgent -> serviceAccount:service-647511351115@gcp-sa-pubsub.iam.gserviceaccount.com
roles/run.serviceAgent -> serviceAccount:service-647511351115@serverless-robot-prod.iam.gserviceaccount.com

## Artifact Registry

REPOSITORY   FORMAT  LOCATION
arsp-models  DOCKER

## Firewall (arsp-vpc egress = default-deny + google-only allow)
NAME                      DIRECTION  PRIORITY  DENY  ALLOW
allow-google-apis-egress  EGRESS     1000            tcp:443
deny-all-egress           EGRESS     65534     all

## SECURITY NOTE: default network auto-created by compute API with permissive rules
NAME                    DIRECTION  ALLOW
default-allow-icmp      INGRESS    icmp
default-allow-internal  INGRESS    tcp:0-65535,udp:0-65535,icmp
default-allow-rdp       INGRESS    tcp:3389
default-allow-ssh       INGRESS    tcp:22
  -> workload uses arsp-vpc NOT default; hardening TODO = delete default network

## Budget backstop

## SECURITY FINDING (real, by-default GCP over-privilege)
The default compute service account `647511351115-compute@developer` holds `roles/editor` on
the whole project — GCP's out-of-the-box behaviour, and exactly threat-model actor TA5
(overprivileged workload). By contrast the workload SAs this project created hold NO project-
level roles: modelsvc has only resource-scoped artifactregistry.reader + secretAccessor,
toolsvc has nothing. Cloud Run is pinned to `modelsvc`, NOT the default SA, so the deployed
workload does not inherit editor. Hardening TODO for a real deployment: strip editor from the
default compute SA (or disable it) and delete the default network.
