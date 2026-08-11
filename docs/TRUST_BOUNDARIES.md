# Trust boundaries and assumptions

The trust boundaries (TB1–TB8) and threat actors (TA1–TA7) are defined in
`docs/THREAT_MODEL.md`. This file records the **assumptions each control rests on** — the things
that, if false, break the control. A control is only as trustworthy as the weakest assumption
under it.

## Assumptions the whole system rests on (trusted base)

| # | Assumption | If false | In scope to test? |
|---|---|---|---|
| 1 | The artifact **signing private key** is not stolen | integrity gate defeated — attacker signs malicious weights | **No** — key custody (KMS/HSM) is out of scope; generated locally here |
| 2 | The container cannot **escape to the host** | container isolation void | No — stated exclusion |
| 3 | The GCP **control plane** is not compromised | IAM/policy meaningless | No — stated exclusion |
| 4 | The **entity/group store** (`arsp.policy.ENTITIES`) is not attacker-editable | authorization silently changes without touching a policy line | Partially — noted, not enforced |
| 5 | Enforcement points **obey** a deny (treat it as fatal) | PDP becomes a monitor | **Yes** — tested by removing the control in Phase 8 |

## Per-control assumptions

**Integrity gate** — assumes (1) key custody and that the verifier holds the correct **public**
key delivered out-of-band. If the pubkey is absent it **fails closed** (proven; regression test
`test_verifier_fails_closed_without_pubkey`). It does *not* assume the registry is trusted — that
is the whole point; it verifies bytes against a signed manifest.

**Cedar PDP** — assumes callers obey denials and that group membership (assumption 4) is
trustworthy. It does **not** provide any composition/flow property; the confused-deputy gap is
real and is why the flow guard exists.

**Flow guard** — tracks exactly one label (`model-weights`). Assumes the taint is applied at
every write of sensitive data. A real system needs full taint propagation; this is honest about
being a single-label demonstrator.

**Egress firewall** — in series at the network, but the *application-layer* `check_egress` is
defence-in-depth only: an attacker with code execution simply does not call it. The network rule
is the boundary; the function is a courtesy.

**Audit chain / detectors** — monitors. The chain assumes an attacker cannot both write records
and recompute the whole chain forward (it would still show a break at the tamper point). The
detectors assume attacks resemble either the rule vocabulary or the benign feature distribution —
Phase 9 shows the rule detector fails this assumption on novel shapes (0/40).

## The default network finding

Enabling the compute API auto-created a **default VPC** with permissive `default-allow-ssh/rdp`
rules. The workload uses `arsp-vpc`, not default, and Cloud Run is pinned to a least-privilege SA
(not the default compute SA, which GCP grants `roles/editor`). A real deployment would delete the
default network and strip the default SA's editor role. Recorded in `docs/evidence/stage1_state.md`.
