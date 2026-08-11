# Incident Report — compromised agent, artifact exfiltration attempt

**Status:** simulated exercise (`attacks/incident_scenario.py`). Timeline generated from real
events in `run/registry/incident_timeline.json`. Written as an engineering postmortem.

## Summary

`Agent::executor` was treated as compromised. It attempted the confused-deputy exfiltration
shape (read the model artifact, write it to a location the planner can read) and an egress to
`attacker.example`. The telemetry detector fired; the token was revoked and the principal
quarantined; a subsequent tampered-artifact push would be refused by the in-series integrity
gate; clean workloads continued; forensics were preserved; and replaying the compromised token
was refused. **Containment held. Recovery was scoped, not global.**

## Timeline (from real events)

| Phase | Event | Evidence |
|---|---|---|
| DETECTION | Rule detector fired: "read-artifact + write-scratch in one session (exfil shape)" and "egress to non-allowlisted destination" | detector returned `flagged=true` |
| CONTAINMENT | Token `jti` revoked; `Agent::executor` quarantined | `enforcement_allows` now returns false for that token |
| ERADICATION | Tampered artifact cannot enter the serving path | in-series gate, 3/3 in `docs/RESULTS_PHASE4.md` |
| RECOVERY | `Service::modelsvc` (clean) still authorized and operating | containment was principal-scoped |
| FORENSICS | Audit snapshot written | `run/registry/incident_forensics.json` |
| REPLAY | Replaying the revoked token is refused | `blocked=true` |

## What worked

- Detection-to-containment was a pure, safe state change with no collateral.
- Containment was **scoped**: revoking one principal did not take down the plane. This is the
  property that distinguishes containment from an outage.
- The eradication step relied on an already-proven in-series control, not on the detector.

## What this exercise does NOT establish

- It is a simulation on local primitives, not an incident on running infrastructure.
- The detector that triggered containment is the rule-based one, which Phase 9 showed is **blind
  to novel attack shapes (0/40)**. An attacker using a shape outside the rule vocabulary would
  not have tripped detection, so containment would never have started. This is the honest weak
  link in the chain and is the first thing a real deployment would need to harden.
- Revocation here is a process-local deny-list. A distributed deployment needs the deny-list to
  be consistent across every enforcement point, which introduces its own consistency problems
  not addressed here.

## Follow-up actions a real deployment would take

1. Reduce reliance on rule-based detection for the trigger (Phase 9 shows its blind spot).
2. Make the revocation deny-list distributed and strongly consistent.
3. Add human approval gates for any containment action with blast radius beyond a single
   principal.
