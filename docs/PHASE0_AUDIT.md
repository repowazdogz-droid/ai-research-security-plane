# Phase 0 — Environment and Gap Audit

Date: 2026-08-10. Machine: macOS 15.7.3, arm64, 16 CPU / 16 GB available to the container VM.

Everything in the "probed" column below was established by **running** the tool and reading
its output, not by checking whether a name exists on `PATH` or in a file. That distinction is
load-bearing here; see "Instrument note" below for a case where it changed the answer.

---

## 1. Environment: what is actually available

| Capability | Probe | Result |
|---|---|---|
| Container runtime | `docker run --rm alpine:3.20` | **WORKS.** OrbStack 2.1.2, Docker server 29.4.0, 16 CPU / 16 GB. Daemon was stopped; started during audit. |
| GCP CLI + auth | `gcloud auth list`, `projects list`, `beta billing accounts list` | **WORKS.** SDK 568.0.0. Active account `omegaprotocol87@gmail.com`. Billing account `0160F4-3C178B-52B09F` **OPEN**. Two existing projects (`omega-intelligence-496613`, `gen-lang-client-…`). ADC present. |
| IaC | `tofu` on PATH | **OpenTofu present.** `terraform` absent. **Zero `.tf` files exist anywhere in `$HOME`.** |
| Kubernetes | `kubectl` present; `kind`/`minikube`/`k3d`/`helm` | `kubectl` binary only. **No local cluster tooling.** No cluster to talk to. |
| Policy engine | `opa` on PATH; `cedar-spec` repo cloned | OPA present. Cedar available as source (prior upstream contribution). |
| Python | `python3 -VV` | 3.14.6 (Homebrew) + 3.13.13 (pyenv). `uv` present. |
| PyTorch | installed into a scratch venv, trained a real model | **WORKS.** torch 2.13.0, MPS available, 200 training steps in 0.09 s, `state_dict` saved. Requires ≤3.13. |
| JAX / TensorFlow | import probe | Absent. Not needed. |
| OpenTelemetry | import probe on both interpreters | **Absent.** Only vendored copies inside unrelated third-party venvs. |
| Supply-chain tooling | `cosign`, `syft` on PATH | Present. Useful for Phase 4 artifact signing / SBOM. |
| Static analysis | `semgrep`, `bandit`, `mypy`, `pytest` present; `ruff` absent | Adequate for Phase 10 after adding `ruff`. |
| Secrets | Doppler (project `omega`, config `dev`) | Present per prior work; **not** used for this project — GCP Secret Manager is the role-relevant surface. |

## 2. Portfolio: what can be reused rather than duplicated

Reuse candidates (all Warren's own, all with commit history):

- `omega-seal` — installed package providing the canonical provenance/sealing spine. **Reuse as a
  dependency, do not reimplement.** (Standing rule from prior work.)
- `nanogpt-provenance` — record/verify/tamper-detection design. **Reuse the design lessons.** Note it
  is **numpy-only**; `requirements.txt` pins nothing but `numpy>=2.0`.
- `omega-gate`, `proof-carrying-guardrails`, `capability-budget-eval` — gate/authority-bound patterns.
  **Reuse as substrate, minimally.** These are existing strengths; effort spent here closes no gap.
- `redteam-engine`, `spcu-verification` — attack-suite and mutation-coverage discipline for Phases 8–9.
  `spcu-verification` also carries the stated negative lesson (hand-authored mutations only cover
  what the author already suspects), which Phase 9 exists to avoid repeating.
- `opportunities/build-cv-role.sh` — working md→PDF CV pipeline. **Reuse for Phase 13.**

**Not reusable / not present:** no Terraform or OpenTofu configuration of any kind; no Kubernetes
manifests authored by Warren (every manifest found belongs to the cloned `buzz-src` third-party
repo); no OpenTelemetry instrumentation; no GCP client-library usage; no executed ML training runs.

## 3. Instrument note — why the first measurement was discarded

A keyword sweep over `$HOME` returned counts that looked like broad coverage: 285 files mentioning
"EU AI Act", 112 mentioning "workload identity", 24 mentioning "SPIFFE". **Every one of those counts
is contaminated and none was used.** The tree contains application caches, conversation logs, and
large cloned third-party repositories; a mention in a research note or in a vendored
`site-packages` file is not evidence of a capability.

Re-probed at implementation level (`^import`/`^from` for the relevant libraries, `kind:` for
manifests) the result inverts: every `google.cloud`, `google.auth`, and `opentelemetry` import in
`$HOME` is inside somebody else's vendored dependency. Every Kubernetes manifest belongs to
`buzz-src`.

One case where this mattered: `verifier-challenge-probe/inspector-agents/gpu-runs/workload/`
contains genuine, well-written PyTorch GPT-2 code authored 2026-08-01. A name-based audit scores
that as PyTorch experience. Looking for **execution evidence** — logs, checkpoints, run outputs —
finds none, only a `requirements.txt`; and torch is not installed on this machine. Honest reading:
**PyTorch code authored, no evidence it was ever run.** It is not citable as ML engineering
experience and is not counted below.

## 4. Target-role matrix (BEFORE)

Strength keys: **STRONG** = demonstrated with reproducible artifacts. **PARTIAL** = real but narrow
or adjacent. **NONE** = no evidence. **N/C** = not realistically closable by a portfolio project.

| # | Role requirement | Existing evidence | Strength | Closable? | Proposed evidence | Residual gap |
|---|---|---|---|---|---|---|
| 1 | MCP security | `mcp-boundary-audit`; governed MCP broker, MCPSecBench 11/11 in-scope across 12 catch events | STRONG | keep | reuse as substrate only | none material |
| 2 | Agent-to-agent authorization | capability-control work, Cedar `cedar-spec` PR #995, `multiagent-governance` | STRONG | keep | reuse as substrate | authorization ≠ **identity**; see #3 |
| 3 | Agent/workload **identity** (issuance, attestation, rotation) | none — authorization always assumed an identity | **NONE** | **YES** | per-workload GCP service accounts; signed, short-TTL agent tokens; identity verified in series | federated/SPIFFE identity, cross-cluster trust domains |
| 4 | Adversarial threat modelling | `redteam-engine`, evasion evals, attack suites | PARTIAL | YES | `docs/THREAT_MODEL.md` with explicit actor/asset/attack decomposition | formal review by a security org |
| 5 | OWASP LLM / MITRE ATLAS taxonomy | 4 files mention ATLAS; no mapping artifact | **NONE** | YES | attack suite mapped to ATLAS/OWASP-LLM **only where the mapping genuinely fits** | not a taxonomy authority |
| 6 | Prompt injection (direct + indirect) | guardrail probes; adjacent evals | PARTIAL | YES | indirect injection via poisoned tool output, measured | no production-scale IPI corpus |
| 7 | Model artifact protection | `nanogpt-provenance`, `omega-seal` — **numpy only, verifier is offline** | PARTIAL | **YES** | integrity gate **in series** on the load path of a real PyTorch serving container | no HSM/TEE-backed key custody |
| 8 | ML training/inference infrastructure | none executed | **NONE** | YES (small) | containerised PyTorch inference service, versioned artifacts | no distributed training, no GPU fleet |
| 9 | Security controls across ML lifecycle | provenance at capture time only | PARTIAL | YES | controls at build → registry → load → serve → audit | no production MLOps platform |
| 10 | Cloud security / GCP | **zero** deployed or IaC evidence | **NONE** | **YES** | real GCP: least-privilege SAs, Secret Manager, Artifact Registry, private ingress, audit logs | not GCP **operations** at scale |
| 11 | IaC | **zero `.tf` files in `$HOME`** | **NONE** | **YES** | OpenTofu config, `plan`/`apply`, state committed as evidence | no multi-env/module-library maturity |
| 12 | Containers (as a security boundary) | Docker used to run a solver once (D185) | **NONE** | **YES** | non-root, read-only rootfs, dropped caps, minimal base, image signing | no runtime-security agent (Falco etc.) |
| 13 | Network isolation | none | **NONE** | YES | default-deny egress, allow-list, **measured** exfiltration attempt blocked | no service mesh, no L7 firewall at scale |
| 14 | Kubernetes | none authored | **NONE** | partial at best | see decision below | **N/C** — will be stated as absent |
| 15 | Telemetry | structured records exist; no OTel | PARTIAL | **YES** | OTel traces/logs with security-relevant attributes across every boundary | no SIEM operation |
| 16 | Anomaly detection / threat hunting | none | **NONE** | **YES** | rule-based vs statistical detector, FP/FN on a declared corpus with denominators | not production detection engineering |
| 17 | AI-specific incident response | none | **NONE** | YES (simulated) | end-to-end incident with detection→containment→eradication→recovery→forensics | **simulation only**, never on-call |
| 18 | Data poisoning | none | **NONE** | deferred | not the chosen Phase 4 spine (user decision) | remains open |
| 19 | Model inversion / membership inference | none | **NONE** | no | excluded — at this scale it risks security theatre | remains open |
| 20 | Governance/compliance automation | governed-runtime posture work | PARTIAL | YES | machine-generated posture report from real telemetry | not certification |
| 21 | EU AI Act | research notes only, no artifact | **NONE** | YES (narrow) | requirement → control → evidence → signal → limitation mapping | **not** regulatory expertise |
| 22 | Production Python | extensive; typed, tested, packaged | STRONG | keep | typed package, CI, pinned deps | no large team codebase |
| 23 | Cross-team comms (ML/platform/security) | consulting + audit background | PARTIAL | **no** | — | **N/C** — organisational, not buildable |

### Cannot be honestly converted by any portfolio project

1. **Professional GCP operations at scale** — one small deployment is one small deployment.
2. **Kubernetes expertise** — even a local `kind` cluster would not earn this; will be stated absent.
3. **Large-scale ML training** — no GPU fleet, no distributed training, and buying one would be theatre.
4. **Professional incident response** — a simulated incident is a simulated incident. Never on-call.
5. **Regulatory compliance expertise** — an engineering mapping is not legal or certification work.
6. **Biotech / pharma domain knowledge** — nothing in this project touches it.
7. **Certifications** (OSCP, GCP Professional Cloud Security Engineer) — not obtainable here.
8. **Working across ML / platform / security teams** — organisational, cannot be manufactured solo.

---

## 5. Is the hypothesised architecture the right project?

The brief proposed an *AI research security control plane* with eleven components and asked whether
a better architecture exists. Two problems with building it as specified:

**Problem 1 — effort would flow to the wrong place.** Components 1–3 (workload identity, agent-to-agent
authz, MCP/tool authz) are where Warren is *already* STRONG. Built at full depth they would consume
most of the budget and close item #3 only. The brief's own instruction — "do not build another project
that merely demonstrates those same capabilities" — argues against them being the spine.

**Problem 2 — the ML phase is structurally an appendix.** As specified, Phase 4 hangs off the side of
an agent-security system. Appendices get built last, thinnest, and first to be cut. The single largest
gap cluster (#7–#9, #12, #15) would be the least-defended part of the result.

### Proposed revision — same components, inverted spine

Keep every component. Change what is at the centre.

> **Spine: protect a model artifact across its lifecycle — build → registry → load → serve → audit —
> where the multi-agent workflow is the *threat vector*, not the subject.**

Consequences:

- Phase 4 becomes the **spine**, not the appendix. The strongest gap is the best-defended part.
- Agent authorization becomes **substrate** — present, real, in series, but deliberately not the
  showpiece. Existing strength gets reused at low cost instead of rebuilt at high cost.
- The enforcement question sharpens usefully. `nanogpt-provenance` verifies a record **offline, after
  the fact** — that is a monitor. The new content is an integrity gate sitting **in series on the
  model load path inside a containerised service**, where failing the check means the model does not
  serve. That is a different control in a different position, which is exactly why it does not
  collapse back into the existing provenance work.
- It matches the target organisation's actual crown jewel: trained model weights and research data.

This also resolves the concern raised about the Phase 4 choice. "Artifact tampering + provenance"
looked close to `omega-seal`/`nanogpt-provenance`. Under the revised spine the novel content is not
the hash chain — it is **where the check sits, what it can block, and what happens when it is
removed**, measured inside real infrastructure.

### Kubernetes decision

GKE is disproportionate: an Autopilot cluster costs roughly $70+/month and teaches cluster
administration, not the gaps above. **Decision: Cloud Run** (scale-to-zero, near-zero cost, real
workload identity, real private networking, real egress control). Kubernetes will be recorded as
**absent** in the final matrix and in the CV. Not hedged, not implied.

---

## 6. Verdict

**REVISE** — then proceed on the revised plan.

The hypothesis is sound in its parts and wrong in its emphasis. Building it as written would produce
a competent demonstration of things Warren can already demonstrate, with the actual gaps handled
last and thinnest. Inverting the spine so the model artifact is the protected asset keeps all eleven
components, redirects effort from strengths to gaps, and — because the enforcement point moves from
an offline verifier to an in-series gate on a live serving path — produces claims the existing
portfolio cannot already support.

No stop condition is triggered: container runtime works, GCP is reachable with open billing, PyTorch
trains, and the chosen ML attack is measurable. Cost guards are set before any provisioning.
