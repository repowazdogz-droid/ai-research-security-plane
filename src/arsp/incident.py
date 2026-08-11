"""Incident response primitives: revocation and containment.

The token format (arsp.identity) deliberately cannot revoke itself — a bearer token is valid
until it expires. Revocation therefore lives here, as a separate mechanism: a deny-list the
enforcement points consult. This is the honest separation the threat model called out.

Containment is automated ONLY where it is safe and deterministic: revoking a token and adding a
principal to a quarantine set are pure state changes with no collateral. Anything with wider
blast radius (deleting data, tearing down infrastructure) is left as a human-approved step and
is NOT automated here.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path

from arsp.telemetry import security_event


@dataclass
class ContainmentState:
    """The mutable incident state: revoked token IDs and quarantined principals."""

    revoked_jti: set[str] = field(default_factory=set)
    quarantined: set[str] = field(default_factory=set)

    def is_revoked(self, jti: str) -> bool:
        return jti in self.revoked_jti

    def is_quarantined(self, principal: str) -> bool:
        return principal in self.quarantined


_STATE = ContainmentState()


def revoke_token(jti: str, principal: str, reason: str) -> None:
    """Add a token to the deny-list. Safe and deterministic -> automated."""
    _STATE.revoked_jti.add(jti)
    security_event(
        kind="incident.revoke",
        principal=principal,
        action="revoke_token",
        resource=jti,
        decision="allow",
        reason=reason,
        in_series=True,
    )


def quarantine_principal(principal: str, reason: str) -> None:
    """Quarantine a principal: all its future requests are denied at enforcement points.
    Safe and deterministic -> automated."""
    _STATE.quarantined.add(principal)
    security_event(
        kind="incident.quarantine",
        principal=principal,
        action="quarantine",
        resource=principal,
        decision="allow",
        reason=reason,
        in_series=True,
    )


def enforcement_allows(principal: str, jti: str) -> bool:
    """The check enforcement points add on top of authorization: a revoked token or a
    quarantined principal is refused regardless of what its capabilities say."""
    if _STATE.is_revoked(jti):
        return False
    if _STATE.is_quarantined(principal):
        return False
    return True


def state() -> ContainmentState:
    return _STATE


def reset() -> None:
    """Test / replay helper."""
    _STATE.revoked_jti.clear()
    _STATE.quarantined.clear()


def preserve_forensics(
    audit_events: list[dict[str, object]], out_path: Path
) -> dict[str, object]:
    """Snapshot the audit chain around an incident as immutable evidence."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    snapshot = {
        "captured_at": time.time(),
        "n_events": len(audit_events),
        "events": audit_events,
    }
    out_path.write_text(json.dumps(snapshot, indent=2))
    return {"forensics_path": str(out_path), "n_events": len(audit_events)}
