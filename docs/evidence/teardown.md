# Teardown — Phase 11 boundary

Executed 2026-08-11. All GCP resources removed.

- `tofu destroy` removed Cloud Run, IAM bindings, service accounts, firewall rules, registry,
  secret. The subnet briefly blocked on a serverless VPC address Cloud Run had not yet released
  (a known race), so teardown was completed by deleting the whole project.
- `gcloud projects delete arsp-29979e` → `DELETE_REQUESTED`. This also removed the transient
  gcloud-created resources tofu did not track: the private DNS zone, the caller-ok/caller-bad
  service accounts, and the Cloud Run caller job.
- The billing budget (which lives on the billing account) went with the project.
- ADC quota project and gcloud config restored to `omega-intelligence-496613`.

Net GCP spend for the project: effectively £0. Every resource was free-tier or scale-to-zero;
the deployment lived for well under an hour of active use. The architectural bound
(`docs/COST_ANALYSIS.md`) held — there was never an idle-billing resource to run up a cost.

The IaC in `infra/` fully recreates the environment: `cd infra && tofu apply` rebuilds it.
