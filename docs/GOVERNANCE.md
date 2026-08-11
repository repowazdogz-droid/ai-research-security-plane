# Governance bridge — EU AI Act (Phase 7)

**This artifact does not establish EU AI Act compliance.** It is not a conformity assessment,
carries no legal weight, and was not reviewed by anyone qualified to assess conformity. What it
demonstrates is **compliance automation**: the engineering bridge from a governance obligation to
a technical control to live evidence, and a report generated from actual system state.

Generate it: `make posture` → `run/registry/posture_report.json`.

## The bridge: obligation → control → evidence → signal → limitation

| Obligation (scope only) | Technical control | Evidence source | Monitoring signal | Known limitation |
|---|---|---|---|---|
| **Art. 12** record-keeping | append-only hash-chained audit log | `audit.verify()` | chain-break on tamper/deletion | detects, cannot prevent destruction |
| **Art. 15** robustness/cybersecurity | in-series artifact integrity gate | `docs/RESULTS_PHASE4.md` + load events | digest-mismatch denials | integrity ≠ intent; signed-malicious passes |
| **Art. 14** human oversight | wide-blast-radius containment is human-approved | `docs/INCIDENT_RESPONSE.md` | which actions auto vs held | it is a design boundary, not an org process |
| **Art. 11** technical documentation | default-deny authorization policy | `arsp.cedar` | authz denials; policy present | small-system docs, not a conformity file |

## What the generated report actually checks

The posture generator does not assert these controls exist — it **reads system state**:
verifies the audit chain, counts artifact-load denials in the real audit log, confirms the
policy file carries a default-deny egress rule. The last run: **4/4 live checks passed**, from
83 verified audit records and 24 artifact-load events (8 denied).

## The honest boundary

Every row states a limitation, and the two that matter most:

1. **Monitoring is not prevention.** The audit chain (Art. 12) detects tampering; it cannot stop
   an attacker with write access from destroying records. It is labelled a monitor everywhere.
2. **A green posture report is not conformity.** Passing four automated checks on a small system
   says the controls are wired and observable — nothing about legal conformity, which requires a
   notified body, a full technical file, and a real high-risk-system context this project does
   not have.
