# Incident Response — design

Scope: this is a runbook and a set of primitives, exercised by `attacks/incident_scenario.py`.
It is **a simulation**. It is not, and is never described as, professional incident-response
experience or an on-call capability.

## Primitives (`arsp/incident.py`)

| Primitive | What it does | Automated? |
|---|---|---|
| `revoke_token(jti)` | adds a token to a deny-list enforcement points consult | **Yes** — pure state change, no collateral |
| `quarantine_principal(p)` | denies all future requests from a principal | **Yes** — pure state change |
| `enforcement_allows(p, jti)` | the check enforcement points add on top of authz | in series |
| `preserve_forensics(...)` | immutable snapshot of the audit chain | Yes |

Why revocation lives here and not in the token: a bearer capability cannot revoke itself; it is
valid until expiry. Revocation is therefore a **separate mechanism** — a deny-list — exactly as
the threat model requires. This is honest about what a signed token can and cannot do.

## What is automated vs human-approved

Automated actions are limited to those that are **safe and deterministic**: revoke a token, add
a principal to quarantine, snapshot evidence. These have no blast radius beyond the incident.

**Not automated** (human-approved in a real deployment): deleting data, tearing down
infrastructure, disabling billing, rotating the signing key. These have wide or irreversible
effects and must not fire on a detector alone — a false positive would cause an outage or data
loss. The runbook stops at the boundary of safe automation.

## The five phases

1. **Detection** — the telemetry detector fires on a compromised session.
2. **Containment** — revoke the token, quarantine the principal (automated).
3. **Eradication** — the bad artifact cannot enter the serving path; the in-series integrity
   gate refuses it (proven in Phase 8).
4. **Recovery** — clean workloads keep operating; containment was scoped, not a global stop.
5. **Forensics** — the audit chain around the incident is preserved as immutable evidence.

Then the compromised token is **replayed** to confirm containment holds.
