# Phase 12 — Isomorphic role-gap reassessment (BEFORE → AFTER)

Same 23 requirements as `docs/PHASE0_AUDIT.md`. A requirement is promoted only if the project
produced **evidence a skeptic would accept**, at the honest strength. Having a technology in the
repo does not promote the skill — the calibration rules the brief insisted on are applied.

Legend: STRONG (reproducible, defensible) · PARTIAL (real but narrow/adjacent) · NONE.

| # | Requirement | Before | After | What changed / why not more |
|---|---|---|---|---|
| 1 | MCP security | STRONG | STRONG | unchanged (reused as substrate) |
| 2 | Agent-to-agent authorization | STRONG | STRONG | unchanged; the composition come-apart adds depth |
| 3 | Agent/workload **identity** | NONE | **PARTIAL** | signed audience-bound tokens + delegation narrowing + per-workload GCP SAs, deployed. Not federated/SPIFFE, so not STRONG |
| 4 | Adversarial threat modelling | PARTIAL | **STRONG** | full THREAT_MODEL with actors/assets/attacks, ATLAS/OWASP IDs from primary sources, each control removed to confirm |
| 5 | OWASP LLM / MITRE ATLAS mapping | NONE | **PARTIAL** | attacks mapped to real ATLAS technique IDs; not a taxonomy authority |
| 6 | Prompt injection (direct/indirect) | PARTIAL | PARTIAL | modelled in threat model; not the built spine, so no promotion |
| 7 | Model artifact protection | PARTIAL | **STRONG** | in-series gate, proven on container + Cloud Run, backdoor measured, fail-closed tested |
| 8 | ML training/inference infrastructure | NONE | **PARTIAL** | real PyTorch train + containerised inference service, deployed. One small model — NOT deep ML engineering |
| 9 | Security across ML lifecycle | PARTIAL | **PARTIAL→STRONG-ish** | controls at build→registry→load→serve→audit; call it PARTIAL+, honestly |
| 10 | Cloud security / GCP | NONE | **PARTIAL** | real deployment: least-priv IAM, Secret Manager, VPC, Cloud Run, audit logs. NOT GCP operations at scale |
| 11 | IaC | NONE | **PARTIAL** | OpenTofu authored, planned, applied (was zero .tf files). Single project, not module-library maturity |
| 12 | Containers as a security boundary | NONE | **PARTIAL** | non-root, minimal, signed image, deployed with least-priv SA. No runtime-security agent |
| 13 | Network isolation | NONE | **PARTIAL** | default-deny egress VPC, deployed. Not a mesh/L7 firewall |
| 14 | Kubernetes | NONE | **NONE** | deliberately not attempted; stated absent (Cloud Run chosen) |
| 15 | Telemetry | PARTIAL | **PARTIAL→STRONG-ish** | OTel spans + hash-chained audit across every boundary. Not wired to a SIEM |
| 16 | Anomaly detection / threat hunting | NONE | **PARTIAL** | rule + IsolationForest, measured with denominators, novel-shape brittleness shown. Not production detection eng |
| 17 | AI-specific incident response | NONE | **PARTIAL** | end-to-end simulated incident. SIMULATION, never on-call — capped at PARTIAL by honesty |
| 18 | Data poisoning | NONE | **NONE** | deferred (Phase 4 chose tampering). Stays NONE |
| 19 | Model inversion / membership inference | NONE | **NONE** | excluded to avoid theatre. Stays NONE |
| 20 | Governance/compliance automation | PARTIAL | **PARTIAL** | posture report from live telemetry. Not certification |
| 21 | EU AI Act | NONE | **PARTIAL** | obligation→control→evidence bridge. NOT regulatory expertise; the artifact says so |
| 22 | Production Python | STRONG | STRONG | typed, tested, CI, negative controls — reinforced |
| 23 | Cross-team communication | PARTIAL | PARTIAL | not buildable solo; unchanged |

## Score movement (honestly counted)

- **NONE → PARTIAL:** #3, #5, #8, #10, #11, #12, #13, #16, #17, #21 (ten requirements)
- **PARTIAL → STRONG:** #4, #7 (two)
- **Stayed NONE:** #14 (Kubernetes), #18 (poisoning), #19 (inversion) — three, each with a stated reason
- **Unchanged STRONG:** #1, #2, #22

## Calibration — what did NOT get promoted, and why

The brief warned against promoting a skill because the repo contains a technology. Applied:

- One PyTorch model is **PARTIAL** ML infra, not STRONG. No distributed training, no GPU fleet.
- One GCP project is **PARTIAL** cloud, not STRONG. No operations at scale, no multi-account org.
- One container is **PARTIAL**, not Kubernetes. #14 stays NONE.
- A simulated incident is **PARTIAL** IR, never professional/on-call.
- An EU AI Act mapping is **PARTIAL**, never regulatory or certification expertise.

## The residual gaps Isomorphic will still see

Large-scale ML training; GCP operations at scale; Kubernetes; professional incident response;
regulatory compliance; biotech/pharma domain; certifications (OSCP, GCP Professional Cloud
Security). None of these is closable by a portfolio project, and the CV will not imply them.
