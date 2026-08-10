# Worst-case cost analysis — before any `tofu apply`

Written to satisfy the pre-apply gate: *show a worst-case cost analysis, and if the tooling
cannot provide a credible bound against runaway spend, stop rather than rely on the alert.*

## The uncomfortable fact, stated plainly

**GCP has no native hard spend cap.** Verified 2026-08-10 two ways: `gcloud billing budgets
create --help` exposes only `--threshold-rule` (notification thresholds), no enforcement flag;
and Google's own documentation confirms budgets alert but do not cap, the only "cap" being a
reactive Cloud Function that disables billing at a threshold — with acknowledged notification
lag and non-graceful resource deletion.

So the budget in `infra/budget.tf` is a **backstop, not a cap**, and this analysis does not lean
on it. The bound has to come from the architecture.

## The bound: nothing here bills while idle

Runaway cloud spend has exactly two sources: (a) a resource that accrues cost **while idle**
(an always-on VM, a NAT gateway, a reserved-but-unused IP, a managed database), or (b) a
resource driven by **unbounded usage**. This design eliminates (a) entirely and gates (b).

### Base layer (23 resources, the first apply) — idle cost per resource

| Resource | Count | Idle cost | Usage cost | Runaway risk |
|---|---|---|---|---|
| Project, API enablements | 9 | $0 | $0 | none |
| Service accounts | 3 | $0 | $0 | none |
| IAM bindings | 3 | $0 | $0 | none |
| VPC, subnet | 2 | $0 | $0 | none |
| Firewall rules (deny-egress + allow-google) | 2 | **$0** | $0 | none — firewall rules are free |
| Artifact Registry repo | 1 | ~$0 empty | $0.10/GB/mo over 0.5GB free | **bounded**: ~1.2 GB image → ~$0.10/mo, deleted at teardown |
| Secret Manager secret | 1 | $0 (≤6 versions free) | $0.06/10k access | **bounded**: a handful of accesses |
| Billing budget | 1 | $0 | $0 | none |

**Base-layer idle burn rate: $0/hour.** There is deliberately **no Cloud NAT, no external IP,
no VM, no database**. A private subnet with no NAT cannot even reach the internet — absence of
NAT *is* the egress restriction, and it also means no metered egress bandwidth.

Worst case if I provision the base layer and then vanish for a month without tearing down:
**≈ $0.10** (one container image sitting in Artifact Registry). Not a runaway — a rounding error.

### Cloud Run (the second apply, gated behind `deploy_run=true`) — the only usage-cost resource

Every bounding knob is set explicitly in `infra/run.tf`:

| Setting | Value | Effect on cost |
|---|---|---|
| `min_instance_count` | 0 | **scale to zero — idle cost is $0** |
| `max_instance_count` | 1 | at most one instance; no fan-out billing |
| `cpu_idle` | true | CPU billed only while a request is in flight |
| `ingress` | INTERNAL_ONLY | not reachable from the public internet |
| invoker IAM | authenticated only (no `allUsers`) | **only I can generate load** |
| `timeout` | 30s | a stuck request cannot bill for hours |
| `max_instance_request_concurrency` | 8 | — |

Cloud Run free tier: 180,000 vCPU-seconds, 360,000 GiB-seconds, 2,000,000 requests per month.

- **Realistic evidence run** (~30–50 authenticated requests, ~2s each at 1 vCPU / 1 GiB):
  ≈ 100 vCPU-s and 100 GiB-s — about **0.05% of the free tier**. Cost: **$0.**
- **Idle after I forget to tear down:** min-instances=0 ⇒ **$0/hour.** The classic runaway
  (an always-on instance) cannot occur.
- **Pathological — a runaway request loop:** the only principal that can invoke the service is
  me (authenticated, internal ingress). There is no public path for an attacker or a stray
  crawler to generate load. To reach even $5 I would have to *deliberately* send on the order of
  ~200,000 vCPU-seconds of traffic — roughly 100,000 two-second requests — which the evidence
  scripts do not do and which I would see happening.

### The three-layer bound, in order of reliance

1. **Primary — architectural:** no resource bills while idle; the one usage-cost resource is
   invocation-gated to an authenticated internal caller (me) with a fixed, tiny workload.
2. **Operational:** same-session teardown (`tofu destroy`) after evidence capture.
3. **Backstop only:** the $5 budget alert at 50/90/100% actual + 100% forecast.

## Conclusion

For **this** architecture a credible bound against runaway spend exists and does not depend on
the budget alert: the design has a **$0/hour idle burn rate** and its single usage-cost
resource is gated to a bounded, self-generated workload well inside the free tier. Realistic
total spend for the whole project is **$0**; the worst case I can construct short of
deliberately hammering my own service is **≈ $0.10** (transient image storage).

Therefore I do **not** trip the stop condition. Proceeding to apply is proposed, in two stages,
with `tofu destroy` at the end.

**Optional upgrade, not built by default:** a reactive billing-kill-switch (Pub/Sub budget
notification → Cloud Function → `cloudbilling` detach) would add a real (if laggy) cap. It is
omitted because it introduces a service account holding `billing.admin` — a new and sharper
risk than the ~$0.10 exposure it would guard — on an architecture that already cannot burn while
idle. Available on request if you want defence-in-depth over proportionality.
