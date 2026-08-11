# AI Research Security Plane (ARSP)

In-series security controls protecting a **model artifact** across its lifecycle — build →
registry → load → serve → audit — where a multi-agent workflow is the threat vector, deployed on
GCP and enforced inside a containerised PyTorch inference service.

This is an **evidence-producing engineering project**, not a demo. Every control answers: what
attack does it stop, where is enforcement actually in series, what happens when it is removed, and
what does it *not* guarantee. A passing test is not trusted until it has been observed failing —
so the suite includes negative-control tests that assert the *insecure* behaviour when a control
is disabled.

## The headline results (all reproducible)

1. **A stealth model backdoor that only integrity catches.** A weight-space backdoor leaves clean
   accuracy identical (0.943 → 0.943) while driving triggered inputs to the attacker's class
   (0.012 → 1.000). Behavioural testing is blind to it; the in-series integrity gate refuses it.
   The **same** tampered artifact is refused with the gate in series and accepted with it removed
   — proven locally, on a live container (clean → 200 / tampered → 503), and on **Cloud Run**
   (the tampered revision never becomes ready; Google's logs carry the gate's own digest-mismatch
   message). See `docs/RESULTS_PHASE4.md`, `docs/evidence/cloudrun.md`.

2. **A preserved come-apart counterexample.** In the confused-deputy composition, every individual
   Cedar authorization returns ALLOW, yet the composition exfiltrates the weights. Per-request
   authorization is structurally blind to it. A flow-guard (taint tracking) closes it in series.
   See `attacks/composition_exfil.py`.

3. **Automated attack generation exposes rule brittleness.** On attack shapes the author did not
   enumerate, the rule detector catches **0/40**; a weak statistical detector catches 14/40 at a
   2.5% false-positive cost. The "100% on in-vocabulary generated attacks" is called out as a
   measurement artifact, not a success. See `docs/RESULTS_DETECTION.md`.

## Quick start

```bash
make install          # uv venv + deps (torch CPU, cedar, sklearn, otel)
make check            # ruff + mypy(strict) + bandit + pytest
make evidence         # train -> attack -> detection -> incident -> posture
```

GCP infrastructure (real, ~$0, see `docs/COST_ANALYSIS.md`):

```bash
cd infra && tofu init && tofu plan     # 23-resource base layer, 0 writes
# apply is gated behind explicit approval; see docs/PHASE0_AUDIT.md
```

## Layout

| Path | What |
|---|---|
| `src/arsp/` | typed package: identity, policy (Cedar), artifact gate, flow guard, telemetry, detection, incident, posture |
| `attacks/` | attack suite + automated generation + evaluation harnesses |
| `ml/` | deterministic PyTorch train + publish-signed-artifact |
| `service/` | `modelsvc` FastAPI inference container (integrity gate on startup) |
| `infra/` | OpenTofu: project, IAM, registry, Secret Manager, VPC/egress, Cloud Run |
| `docs/` | threat model, architecture, trust boundaries, results, cost analysis, incident, governance, **EVIDENCE.md** |

## What this project is NOT

It is one small model, one small GCP deployment, a simulated incident, and an engineering
mapping to a few EU AI Act obligations. It is **not** large-scale ML training, GCP operations at
scale, Kubernetes, professional incident response, or regulatory compliance. Those boundaries are
stated wherever a claim could be read too far — see `docs/EVIDENCE.md` for the per-claim strength
audit.
