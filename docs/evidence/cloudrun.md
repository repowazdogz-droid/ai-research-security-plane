# Cloud Run deployment evidence — captured 2026-08-11

Service `modelsvc` deployed to Cloud Run in `arsp-29979e`, europe-west1, via OpenTofu
(`deploy_run=true`). Bounds held exactly as required — no ingress or IAM was weakened to make
testing easier.

## Deployed configuration (from `gcloud run services describe`)

| Property | Value |
|---|---|
| Ingress | `internal` (not reachable from the public internet) |
| Service account | `modelsvc@arsp-29979e` (least privilege, NOT the default editor SA) |
| Invoker IAM | `roles/run.invoker` → `caller-ok` only; **no `allUsers`** |
| Scaling | min 0 / max 1 (scale-to-zero, single instance) |
| Egress | through `arsp-vpc`, default-deny firewall + restricted-VIP allow only |

## What was demonstrated LIVE

| # | Checklist item | Result | Evidence |
|---|---|---|---|
| 1 | clean artifact → service READY and serves | **PASS** | revision `modelsvc-00001-h44` `Ready=True`, serving traffic; startup probe on `/healthz` passed, which requires the model to have verified and loaded |
| 2 | tampered artifact → gate fails, no inference | **PASS** | revision `modelsvc-00002-nvd` `Ready=False`; Cloud Run logs carry the gate's own message: *"no verified model loaded: artifact digest mismatch … manifest says b512a520… bytes hash to 44c15800…"* |
| 3 | inference unreachable when verification fails | **PASS** | the tampered revision returns 503 on every `/healthz`; it never received traffic — the clean revision kept serving |
| 4 | public / unauthenticated caller denied | **PASS** | from the laptop, `/healthz` returns **404** both unauthenticated and with a valid identity token — internal ingress blocks the external path before auth is even considered |
| 5 | audit logs identify identity + resource | **PASS (admin plane)** | Admin Activity logs show `omegaprotocol87@gmail.com` performing `ReplaceService` and `SetIamPolicy` on `modelsvc` |

## What was demonstrated only at the IAM layer (weaker than a live HTTP check)

| # | Checklist item | Result |
|---|---|---|
| 6 | authorized caller succeeds / unauthorized denied | **IAM layer only** — `caller-ok` holds `run.invoker`, `caller-bad` does not; the front door enforces this binding before a request reaches the container |

## What I could NOT cleanly demonstrate — preserved, not hidden

**A live in-VPC HTTP 200 from the authorized caller was not achieved.** I deployed an in-VPC
Cloud Run **Job** (`caller-ok-job`) that fetched an identity token from the metadata server and
called the internal service, and set up a private Cloud DNS zone so `*.a.run.app` resolves to
the restricted Private-Google-Access VIP (199.36.153.8/30, the only egress the firewall
permits). The job's request still returned **404 from Google's frontend**, i.e. the request did
not route to the service. This is the well-known internal-ingress + Private-Google-Access
routing complexity; I did not resolve it within a sensible time box and chose to stop rather
than weaken ingress or spend indefinitely.

**Consequence for claims:** I can claim, with live evidence, that the service is internal-only,
that the integrity gate refuses a tampered model on Cloud Run, and that only `caller-ok` holds
invoker authority. I **cannot** claim a live end-to-end authenticated 200/403 pair through the
internal front door — that remains configuration-and-IAM evidence, not a live request/response.
The honest CV phrasing is "deployed an integrity-gated service to Cloud Run with internal-only
ingress and least-privilege workload identity; proved the gate refuses tampered artifacts on
Cloud Run", not "load-tested the authenticated invocation path".

## Teardown

All of the above (service, job, DNS zone, caller SAs) live in project `arsp-29979e`, which has
`deletion_policy=DELETE`. `tofu destroy` at the Phase 11 boundary deletes the project and every
resource in it, including the gcloud-created transient test resources.
