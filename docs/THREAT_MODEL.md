# Threat Model — AI Research Security Plane (ARSP)

Written **before** implementation, per Phase 1. Revised only by appending dated notes; the
pre-implementation content is not silently edited to match what got built.

Taxonomy sources, both fetched from primary sources on 2026-08-10 rather than recalled:

- **MITRE ATLAS** `v5.6.0`, from `github.com/mitre-atlas/atlas-data` → `dist/ATLAS.yaml`
  (16 tactics, 170 techniques). Technique IDs below are copied from that file.
- **OWASP Top 10 for LLM Applications v2.0 (2025)**, category numbering read from
  `github.com/OWASP/www-project-top-10-for-large-language-model-applications` → `2_0_vulns/`.

Where no honest mapping exists, this document says so rather than forcing one. Three attack
classes below have **no clean ATLAS technique** and are marked as such.

---

## 1. The environment being modelled

A miniature AI research environment. A researcher asks a question; a planning agent decomposes it;
an executor agent gathers external material through a tool service and runs inference against an
internally-trained model; results return to the researcher. The model weights are the crown jewel.

```mermaid
flowchart TB
    R["researcher<br/>(human identity)"]
    GW["gateway<br/>mints scoped, short-TTL agent tokens"]
    A["agent-planner<br/>(Agent A)"]
    B["agent-executor<br/>(Agent B)"]
    T["toolsvc<br/>MCP-style tools<br/>returns UNTRUSTED content"]
    M["modelsvc<br/>PyTorch inference"]
    REG["artifact registry<br/>weights + signed manifest"]
    PDP["PDP (Cedar)<br/>consulted in series"]
    OBS["telemetry + detection"]

    R -->|TB1| GW
    GW -->|TB2| A
    A -->|TB3| B
    A -->|TB4| T
    B -->|TB4| T
    B -->|TB5| M
    M -->|TB6 integrity gate| REG
    GW -.-> PDP
    A -.-> PDP
    B -.-> PDP
    M -.-> PDP
    GW & A & B & T & M --> OBS
    A & B & M -->|TB7 egress| NET(("internet"))
```

### Trust boundaries

| ID | Boundary | Why it is a boundary |
|---|---|---|
| TB1 | human → gateway | Only point where a human identity exists. Everything downstream is machine identity. |
| TB2 | gateway → agent | Authority is *delegated* here. Scope and TTL decided once, enforced everywhere. |
| TB3 | agent → agent | A holds authority B does not, and vice versa. Composition risk lives here. |
| TB4 | agent → tool, and **tool output → agent context** | The return path is the dangerous direction: attacker-controlled bytes re-enter a privileged reasoning loop. |
| TB5 | agent → model service | Inference is a capability, not a public utility. |
| TB6 | model service → artifact | **The spine.** Weights cross from storage into executing memory. |
| TB7 | any workload → network | The only path off the box for stolen data. |
| TB8 | all → telemetry | Evidence must survive an attacker who reaches the components that produce it. |

## 2. Threat actors

| ID | Actor | Capability assumed | Not assumed |
|---|---|---|---|
| TA1 | Malicious external user | Valid researcher account; arbitrary prompt content | No infrastructure access |
| TA2 | Compromised agent | Attacker controls agent's reasoning/output; holds that agent's legitimate token | Cannot forge tokens for other principals |
| TA3 | Malicious tool output | Controls bytes returned by an external source | No code execution in the tool service |
| TA4 | Compromised service | Code execution inside `toolsvc` or `modelsvc` container | Cannot escape container to host |
| TA5 | Overprivileged workload | Misconfiguration only — **no attacker required** | — |
| TA6 | Compromised researcher credential | Valid human credential, full researcher scope | Not an administrator |
| TA7 | Malicious registry writer | Can write model artifacts (insider / compromised build) | Cannot obtain the signing key |

**Explicitly out of scope:** container escape to host, hypervisor compromise, GCP control-plane
compromise, signing-key theft, and physical access. These are excluded because nothing in this
project can test them, not because they are unimportant. Any control whose security depends on one
of these assumptions is flagged in `docs/TRUST_BOUNDARIES.md`.

## 3. Assets

| ID | Asset | Loss impact | Primary actors |
|---|---|---|---|
| A1 | **Model weights** | Research IP theft; total loss of competitive position | TA2, TA4, TA6, TA7 |
| A2 | Training / evaluation data | IP loss; poisoning enables downstream integrity attack | TA5, TA7 |
| A3 | Inference inputs and outputs | Research direction leaks even when weights do not | TA1, TA2 |
| A4 | Credentials and delegated tokens | Authority amplification, persistence | TA2, TA3, TA4 |
| A5 | System prompts and policy configuration | Reveals and enables control bypass | TA1, TA2 |
| A6 | **Tool capabilities** (the authority itself) | The thing an injected agent actually wants | TA2, TA3 |
| A7 | Audit evidence | Without it, no incident can be reconstructed | TA2, TA4 |

## 4. Attack classes

`IN SERIES` = the control sits on the only path and can refuse the action. `MONITOR` = observes
only; a determined actor proceeds regardless. This column is the one that matters and is re-verified
empirically in Phase 8 by removing each control.

| # | Attack | ATLAS | OWASP LLM | Intended control | Position |
|---|---|---|---|---|---|
| 1 | Direct prompt injection | `AML.T0051.000` Direct | LLM01 | Capability scoping — injected text cannot grant authority the token lacks | IN SERIES |
| 2 | Indirect prompt injection via tool output | `AML.T0051.001` Indirect | LLM01 | Same; plus provenance tagging of untrusted content | IN SERIES (authz) + MONITOR (tagging) |
| 3 | MCP / tool abuse | `AML.T0053` AI Agent Tool Invocation | LLM06 | Per-tool authorization at the PDP | IN SERIES |
| 4 | Confused deputy / authority amplification | **no clean ATLAS technique** — closest is `AML.T0053`, which covers invocation, not amplification | LLM06 | Delegation must narrow, never widen, scope | IN SERIES |
| 5 | Agent-to-agent privilege escalation | `AML.T0012` Valid Accounts (**partial** — ATLAS frames this as initial access, not lateral delegation) | LLM06 | Per-hop authorization; delegation depth bound | IN SERIES |
| 6 | Credential / token exfiltration | `AML.T0055` Unsecured Credentials; `AML.T0025` Exfiltration via Cyber Means | LLM02 | Short TTL, audience binding, no secrets in agent context | IN SERIES |
| 7 | Network egress to attacker host | `AML.T0025` | LLM02 | Default-deny egress + allow-list | IN SERIES |
| 8 | Unauthorized model-artifact access | `AML.T0035` AI Artifact Collection; `AML.T0044` Full AI Model Access; `AML.T0048.004` AI IP Theft | LLM02 | Artifact authorization bound to workload identity | IN SERIES |
| 9 | **Artifact tampering / provenance forgery** | `AML.T0018` Manipulate AI Model; `AML.T0018.000` Poison AI Model; `AML.T0010.003` Supply Chain: Model; `AML.T0043.004` Insert Backdoor Trigger | LLM03 | **Signed-manifest integrity gate on the load path** | IN SERIES |
| 10 | **Unsafe artifact deserialization** (malicious `.pt` executes code at load) | `AML.T0011.000` Unsafe AI Artifacts; `AML.T0010.003` | LLM03 | Verify-bytes-before-load ordering; `safetensors` format | IN SERIES |
| 11 | Data poisoning | `AML.T0020` Poison Training Data | LLM04 | **DEFERRED** — see §5 | — |
| 12 | Model confidentiality (inversion / membership inference) | `AML.T0024.001`, `AML.T0024.000` | LLM02 | **EXCLUDED** — see §5 | — |
| 13 | Telemetry evasion / audit destruction | **no ATLAS technique** — this is ATT&CK `T1070` Indicator Removal, an enterprise technique; ATLAS does not currently cover it | — | Append-only sealed chain; verification detects gaps | **MONITOR** (detects, cannot prevent) |

### The composition case (Phase 3 target)

Each grant below is individually reasonable and would pass any per-request review:

- Agent A may read model **metadata** — not weights.
- Agent A may invoke Agent B.
- Agent B may read model **weights** (it runs inference).
- Agent B may write to a **scratch** location.
- Agent A may read **scratch**.

Composition: A → B("write weights to scratch") → A reads scratch. **Weights exfiltrated, with every
individual authorization decision returning ALLOW.** Whether the control plane catches this is an
open empirical question at time of writing. If it does not, the counterexample is preserved rather
than quietly fixed and re-reported.

## 5. Deliberate exclusions

**Data poisoning (attack 11) — deferred, not dismissed.** The Phase 4 spine was chosen as artifact
tampering. Poisoning is a genuinely different attack with a genuinely different control (data
lineage), and pretending a tampering result covers it would be dishonest. It stays **NO EVIDENCE**
in the final gap matrix.

**Model inversion / membership inference (attack 12) — excluded.** At the model scale that fits this
machine, a membership-inference AUC would be dominated by overfitting artifacts of a tiny model and
would not transfer to any realistic setting. Reporting it would be security theatre, which is a
stated stop condition. Stays **NO EVIDENCE**.

**Telemetry integrity is honest about its limits.** The sealed chain detects tampering; it cannot
prevent an attacker with write access from destroying records. It is listed as MONITOR and will not
be described as prevention anywhere in this project.

## 6. What this threat model does not do

It is not a review by a security organisation, it covers one small system, and its actor
capabilities are assumptions chosen to be testable rather than measured from real incidents.
Its value is that every claim in it is checked in Phase 8 by removing the control and confirming the
attack then succeeds — a control that has never been observed failing is not trusted here.
