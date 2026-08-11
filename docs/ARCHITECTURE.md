# Architecture

ARSP protects a **model artifact** across its lifecycle. The multi-agent workflow is the threat
vector, not the subject — the inversion that keeps the ML-security content central rather than an
appendix (see `docs/PHASE0_AUDIT.md`).

```mermaid
flowchart TB
    subgraph identity["Identity plane (arsp.identity)"]
        GW["gateway: mints signed, short-TTL,\naudience-bound capability tokens"]
    end
    subgraph authz["Authorization plane"]
        PDP["PDP — Cedar (arsp.policy)\ndefault-deny, explicit permits"]
        FLOW["Flow guard (arsp.flow_guard)\ntaint tracking — closes the\nconfused-deputy composition gap"]
    end
    subgraph data["Data plane"]
        REG["Artifact Registry\nweights + signed manifest"]
        GATE["Integrity gate (arsp.artifact)\nverify-then-load, IN SERIES"]
        SVC["modelsvc (PyTorch)\nrefuses to serve unverified weights"]
    end
    subgraph obs["Telemetry + response"]
        AUD["audit chain (arsp.telemetry)\nhash-chained, append-only"]
        DET["detectors (arsp.detection)\nrule + IsolationForest — MONITORS"]
        INC["incident (arsp.incident)\nrevoke + quarantine"]
    end

    GW --> PDP --> FLOW
    PDP -.consulted by.-> SVC
    REG --> GATE --> SVC
    GW & PDP & FLOW & GATE & SVC --> AUD --> DET --> INC
```

## Enforcement positions — the honest map

| Component | Position | Can it prevent? |
|---|---|---|
| Integrity gate (`arsp.artifact`) | **in series** on the load path | **yes** — proven: tampered artifact refused, 3/3 + live container/Cloud Run |
| Cedar PDP (`arsp.policy`) | in series *iff callers obey deny* | yes for single requests; **blind to composition** |
| Flow guard (`arsp.flow_guard`) | in series on scratch reads | yes — closes the confused-deputy gap the PDP misses |
| Delegation narrowing (`arsp.identity`) | in series at delegation | yes — blocks naive escalation |
| Egress firewall (GCP `infra/network.tf`) | in series at network | yes — default-deny |
| Audit chain (`arsp.telemetry`) | alongside | **no — monitor.** detects, cannot prevent |
| Detectors (`arsp.detection`) | alongside | **no — monitor.** rule detector blind to novel shapes (0/40) |

## Deployment (GCP, `infra/`)

Cloud Run (`modelsvc`, internal ingress, least-privilege SA, scale-to-zero) · Artifact Registry ·
Secret Manager (verify pubkey) · VPC with default-deny egress · per-workload service accounts.
No GKE (cost + teaches cluster admin, not the target gaps). See `docs/COST_ANALYSIS.md`.
