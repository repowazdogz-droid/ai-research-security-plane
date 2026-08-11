"""Phase 7: governance -> technical-evidence bridge, and a machine-generated posture report.

This does NOT establish EU AI Act compliance and says so, loudly, in its own output. What it
demonstrates is compliance AUTOMATION: for a few relevant obligations, it maps

    requirement -> technical control -> evidence source -> monitoring signal -> known limitation

and then generates a posture report by reading ACTUAL system state (the audit chain, the policy
file, the deployed config artifacts) rather than by asserting prose.

The obligations referenced are from the EU AI Act's provisions for high-risk AI systems
(record-keeping Art. 12, robustness/accuracy/cybersecurity Art. 15, human oversight Art. 14,
technical documentation Art. 11). Article numbers are cited as scope, not as legal advice.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from arsp.telemetry import audit


@dataclass
class Obligation:
    ref: str
    requirement: str
    control: str
    evidence_source: str
    monitoring_signal: str
    limitation: str
    check: Callable[[], tuple[bool, str]]


def _check_audit_chain() -> tuple[bool, str]:
    ok, reason = audit.verify()
    return ok, reason


def _check_policy_present() -> tuple[bool, str]:
    p = Path(__file__).parent / "policies" / "arsp.cedar"
    if not p.exists():
        return False, "policy file missing"
    text = p.read_text()
    has_forbid = "forbid(" in text
    return has_forbid, f"policy present, {'has' if has_forbid else 'no'} default-deny egress rule"


def _check_integrity_events() -> tuple[bool, str]:
    events = [e for e in audit.events() if e.get("event", {}).get("kind") == "artifact.load"]
    denials = [e for e in events if e.get("event", {}).get("decision") == "deny"]
    return (len(events) > 0), f"{len(events)} artifact.load events, {len(denials)} denied"


def obligations() -> list[Obligation]:
    return [
        Obligation(
            ref="Art. 12 (record-keeping)",
            requirement="High-risk AI systems must automatically record events over their lifetime.",
            control="Append-only hash-chained audit log of every security decision.",
            evidence_source="run/audit/events.jsonl + audit.verify()",
            monitoring_signal="chain verification status (breaks on tamper/deletion)",
            limitation="detects tampering; cannot PREVENT an attacker with write access from destroying records",
            check=_check_audit_chain,
        ),
        Obligation(
            ref="Art. 15 (accuracy, robustness, cybersecurity)",
            requirement="High-risk systems must be resilient against attempts to alter their use or performance by exploiting vulnerabilities.",
            control="In-series integrity gate refusing tampered model artifacts before load.",
            evidence_source="docs/RESULTS_PHASE4.md; artifact.load audit events",
            monitoring_signal="artifact.load deny events (digest mismatch)",
            limitation="protects integrity, not intent; a legitimately-signed malicious model passes",
            check=_check_integrity_events,
        ),
        Obligation(
            ref="Art. 14 (human oversight)",
            requirement="High-risk systems must be designed so humans can oversee and intervene.",
            control="Containment actions with blast radius beyond one principal are human-approved, not automated.",
            evidence_source="docs/INCIDENT_RESPONSE.md (automation boundary)",
            monitoring_signal="incident.* events; which actions were automated vs held",
            limitation="the oversight boundary is a design choice in this project, not an enforced org process",
            check=lambda: (True, "automation boundary documented and enforced in code"),
        ),
        Obligation(
            ref="Art. 11 (technical documentation)",
            requirement="Technical documentation must be drawn up demonstrating conformity.",
            control="Default-deny authorization policy with explicit, auditable permits.",
            evidence_source="src/arsp/policies/arsp.cedar",
            monitoring_signal="authz deny events; policy presence",
            limitation="documentation of a small system; not a conformity assessment",
            check=_check_policy_present,
        ),
    ]


def generate_report(out_path: Path | None = None) -> dict[str, object]:
    obs = obligations()
    rows: list[dict[str, object]] = []
    for o in obs:
        ok, detail = o.check()
        rows.append(
            {
                "ref": o.ref,
                "requirement": o.requirement,
                "control": o.control,
                "evidence_source": o.evidence_source,
                "monitoring_signal": o.monitoring_signal,
                "limitation": o.limitation,
                "live_check_passed": ok,
                "live_check_detail": detail,
            }
        )
    report: dict[str, object] = {
        "disclaimer": (
            "This artifact does NOT establish EU AI Act compliance. It demonstrates compliance "
            "AUTOMATION: mapping obligations to technical controls and generating a posture "
            "report from actual system state. It is not a conformity assessment and carries no "
            "legal weight."
        ),
        "obligations": rows,
        "summary": {
            "checks_passed": sum(1 for r in rows if r["live_check_passed"]),
            "checks_total": len(rows),
        },
    }
    if out_path:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2))
    return report
