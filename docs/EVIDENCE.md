# EVIDENCE — per-claim audit (Phase 11 freeze)

Every claim that might reach the CV is recorded here with the strength it has actually earned.
Strength vocabulary, used strictly:

- **BUILT** — the code exists and runs.
- **TESTED** — a test exercises it, including a negative control that fails when it is removed.
- **MEASURED** — a number was produced with a stated denominator and method.
- **DEMONSTRATED** — an attack was run end-to-end and the control's response observed.
- **DEPLOYED** — it ran on real GCP infrastructure, not only locally.
- **SIMULATED** — modelled on local primitives, not on running infrastructure.
- **NOT ESTABLISHED** — explicitly not shown.

"Production" appears nowhere as a strength. Nothing here is production experience.

Reproduce everything: `make install && make evidence && make check`.

---

## A. Model-artifact integrity (the spine)

| Claim | Strength | Evidence / command | Result | Limitation |
|---|---|---|---|---|
| A weight-space backdoor preserves clean accuracy while controlling triggered inputs | **MEASURED, DEMONSTRATED** | `attacks/backdoor_implant.py` | clean 0.943→0.943 (Δ0.000); trigger→target 0.012→1.000, n=1000 | one small synthetic model; not a real production model |
| An in-series integrity gate refuses the tampered artifact and accepts it when removed | **TESTED, DEMONSTRATED** | `attacks/run_artifact_attacks.py`; `tests/test_artifact_gate.py` | 3/3 scenarios; negative control confirms attack succeeds with gate off | protects integrity, not intent; a signed-malicious model passes |
| The gate refuses a tampered model on a live container | **DEMONSTRATED** | `docs/evidence/container_gate.md` | clean→HTTP 200 ready; tampered→HTTP 503, /infer unreachable | local container |
| The gate refuses a tampered model on Cloud Run | **DEPLOYED, DEMONSTRATED** | `docs/evidence/cloudrun.md` | tampered revision `Ready=False`; Google logs carry the gate's digest-mismatch message; clean revision keeps serving | one Cloud Run service; not scale |
| The verifier fails closed when the public key is absent | **TESTED** | `tests/test_artifact_gate.py::test_verifier_fails_closed_without_pubkey` | raises rather than minting a key | — |
| Verify-then-load avoids a TOCTOU window | **BUILT** | `arsp/artifact.py` reads bytes once, deserializes the same buffer | code + rationale | not independently pen-tested |

## B. Agent / workload authorization and identity

| Claim | Strength | Evidence | Result | Limitation |
|---|---|---|---|---|
| Signed, short-TTL, audience-bound capability tokens | **BUILT, TESTED** | `arsp/identity.py`; `tests/test_identity.py` | 7 tests incl. audience-mismatch, expiry, bad-signature | bearer tokens; revocation is a separate mechanism |
| Delegation narrows authority (blocks naive escalation) | **TESTED** | `test_delegation_narrows_scope` + negative control | escalation blocked; succeeds only with control disabled | — |
| Cedar PDP, default-deny, decisions correct | **TESTED, DEMONSTRATED** | `arsp/policy.py`; 7/7 decision checks | matches expectation | — |
| **Per-request authorization is blind to a dangerous composition** (confused deputy) | **DEMONSTRATED (negative result)** | `attacks/composition_exfil.py` | every hop returns ALLOW yet weights exfiltrate | this is a KNOWN class (Hardy 1988); novelty is the mechanization, not the finding |
| A flow guard closes the composition gap in series | **BUILT, DEMONSTRATED** | `arsp/flow_guard.py`; `attempt_with_flow_guard()` | tainted read refused | single-label taint; not full IFC |
| Per-workload least-privilege service accounts on GCP | **DEPLOYED** | `infra/iam.tf`; `docs/evidence/stage1_state.md` | modelsvc/toolsvc hold NO project roles; default compute SA holds editor (finding) | — |

## C. Telemetry, detection, incident response

| Claim | Strength | Evidence | Result | Limitation |
|---|---|---|---|---|
| Hash-chained append-only audit log detects tamper/deletion | **TESTED** | `arsp/telemetry.py`; `tests/test_flow_and_telemetry.py` | tamper + deletion both detected | **monitor** — detects, cannot prevent destruction |
| OpenTelemetry spans on every security decision | **BUILT** | `arsp/telemetry.py` | spans emitted with security attributes | not wired to a backend/SIEM |
| Rule vs statistical detector, hand vs generated attacks, with denominators | **MEASURED** | `attacks/evaluate_detection.py`; `docs/RESULTS_DETECTION.md` | see table below | small synthetic corpus |
| **Rule detection does not generalise to novel shapes** | **MEASURED (negative result)** | same | rule 0/40 novel; statistical 14/40 at 2.5% FP | the honest, non-circular result |
| End-to-end incident: detect→contain→eradicate→recover→forensics→replay | **SIMULATED** | `attacks/incident_scenario.py`; `docs/INCIDENT_REPORT.md` | contained=true; recovery scoped not global | simulation on local primitives; NOT on-call experience |

Detection numbers (denominators stated): rule 4/4 hand, 60/60 in-vocab (**circular artifact**),
**0/40 novel**, 0/40 FP. Statistical 2/4 hand, 5/60 in-vocab, **14/40 novel**, 1/40 FP.

## D. Cloud / infrastructure

| Claim | Strength | Evidence | Result | Limitation |
|---|---|---|---|---|
| GCP infrastructure as OpenTofu, planned and applied | **DEPLOYED** | `infra/`; `docs/evidence/stage1_state.md` | 23-resource base + Cloud Run applied | one project; not multi-env module maturity |
| VPC with default-deny egress | **DEPLOYED** | `infra/network.tf` | deny-all-egress + google-only allow rules live | not a service mesh / L7 |
| Cloud Run: internal ingress, least-priv SA, no allUsers, scale-to-zero | **DEPLOYED** | `docs/evidence/cloudrun.md` | config verified; public access 404 | — |
| Container security posture (non-root, CPU-only, minimal) | **BUILT, DEPLOYED** | `service/Dockerfile` | non-root uid 10001, slim base | no runtime-security agent |
| A credible cost bound without a hard cap | **BUILT** | `docs/COST_ANALYSIS.md` | $0/hour idle; realistic $0; worst plausible ~$0.10 | GCP has no native hard cap |
| Authenticated in-VPC HTTP 200/403 through internal ingress | **NOT ESTABLISHED** | `docs/evidence/cloudrun.md` | in-VPC job got 404 (PGA routing); auth shown at IAM layer only | preserved failure; not faked |

## E. Governance

| Claim | Strength | Evidence | Result | Limitation |
|---|---|---|---|---|
| EU AI Act obligation→control→evidence→signal→limitation bridge + posture report from live state | **BUILT, DEMONSTRATED** | `arsp/posture.py`; `docs/GOVERNANCE.md` | 4/4 live checks from real telemetry | **NOT compliance/certification** — stated in the artifact's own output |

## F. Engineering quality

| Claim | Strength | Evidence | Result |
|---|---|---|---|
| Typed package, strict type-checking, lint, security scan, CI | **BUILT, TESTED** | `make check`; `.github/workflows/ci.yml` | mypy strict clean, ruff clean, bandit clean |
| 24 tests including negative controls that assert insecure behaviour when a control is off | **TESTED** | `tests/` | 24/24 pass |

---

## Falsification pass on the strongest claims

I tried to break the four strongest claims rather than just restate them.

1. **"Gate is load-bearing."** Falsification attempt: disable the gate and re-run — if the
   tampered artifact were *always* refused (e.g. by an unrelated error), the claim would be
   hollow. Result: with `ARSP_DISABLE_INTEGRITY_GATE=1` the tampered artifact **loads**. The
   refusal is specifically the gate, not an artifact of the harness. Claim holds.

2. **"Composition come-apart is real, not a bug in my check."** Falsification attempt: verify
   each hop against the *live* Cedar PDP, not a mock. Result: `readArtifact` by executor,
   `writeScratch` by executor, `readScratch` by planner all return ALLOW from the real PDP; the
   exfiltration follows. Claim holds — and is explicitly framed as a known class, mechanized, not
   discovered.

3. **"Rule detector is blind to novel shapes."** Falsification attempt: a regression test
   (`test_rule_detector_is_blind_to_novel_shapes`) asserts 0/40 — if a future change made the
   rules catch these, the test fails and the claim must be revisited rather than silently kept.
   Result: 0/40 holds now, guarded against drift.

4. **"Backdoor is invisible to behavioural testing."** Falsification attempt: measure clean
   accuracy to 4 dp on n=1000. If it moved, "invisible" would be false. Result: 0.9430→0.9430,
   identical. Claim holds at this scale (and is scoped to this scale).

## The circular result I did NOT bury

The first detection run scored the rule detector at 100% on generated attacks. That was a
measurement artifact (generator shapes ⊆ rule vocabulary), preserved in
`run/registry/detection_report_v1_circular.json` and explained in `docs/RESULTS_DETECTION.md`.
It is reported as an artifact, not promoted to a success.
