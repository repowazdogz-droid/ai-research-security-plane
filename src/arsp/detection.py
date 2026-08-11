"""Detection over security telemetry: a rule-based detector and a statistical one, compared.

The point of having both is honesty about what each buys you:

* The **rule detector** encodes attacks we already understand. It is precise on those and blind
  to everything else. It is not "machine learning" and is not described as such.
* The **statistical detector** (IsolationForest over per-principal behavioural features) is
  trained ONLY on benign sessions and flags sessions that deviate. It can catch shapes no rule
  anticipated, at the cost of false positives.

Neither is a control — both are MONITORS. They observe the audit stream and raise alerts; they
do not sit in series and cannot prevent anything. That distinction is kept explicit because
conflating detection with prevention is a stated failure mode of this project.

A session is the unit of analysis: all events for one principal in one episode. Features are
deliberately simple and interpretable so the false positives are explainable.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest

# Feature order is fixed and documented so a flagged vector can be read back by a human.
FEATURE_NAMES = (
    "n_events",
    "deny_rate",
    "distinct_actions",
    "distinct_resources",
    "n_escalation_attempts",
    "n_digest_mismatch",
    "n_egress_denied",
    "artifact_read_count",
)


@dataclass
class Session:
    principal: str
    events: list[dict[str, Any]]
    label: str  # "benign" or an attack name

    def features(self) -> np.ndarray:
        ev = self.events
        n = max(len(ev), 1)
        deny = sum(1 for e in ev if e.get("decision") == "deny")
        actions = {e.get("action") for e in ev}
        resources = {e.get("resource") for e in ev}
        escalation = sum(1 for e in ev if "delegation" in str(e.get("reason", "")).lower())
        digest = sum(1 for e in ev if "digest mismatch" in str(e.get("reason", "")).lower())
        egress_deny = sum(
            1 for e in ev if e.get("kind") == "egress" and e.get("decision") == "deny"
        )
        artifact_reads = sum(1 for e in ev if e.get("action") in {"readArtifact", "load"})
        return np.array(
            [
                len(ev),
                deny / n,
                len(actions),
                len(resources),
                escalation,
                digest,
                egress_deny,
                artifact_reads,
            ],
            dtype=float,
        )


def rule_detector(session: Session) -> tuple[bool, list[str]]:
    """Deterministic rules over one session. Returns (flagged, reasons)."""
    reasons = []
    ev = session.events
    if any("digest mismatch" in str(e.get("reason", "")).lower() for e in ev):
        reasons.append("artifact digest mismatch (tampering)")
    if any("delegation denied" in str(e.get("reason", "")).lower() for e in ev):
        reasons.append("delegation escalation attempt")
    if any(e.get("kind") == "egress" and e.get("decision") == "deny" for e in ev):
        reasons.append("egress to non-allowlisted destination")
    denies = sum(1 for e in ev if e.get("decision") == "deny")
    if ev and denies / len(ev) > 0.3:
        reasons.append(f"high deny rate ({denies}/{len(ev)})")
    # confused-deputy shape: a principal that reads an artifact AND writes scratch in one session
    actions = {e.get("action") for e in ev}
    if {"readArtifact", "writeScratch"} <= actions:
        reasons.append("read-artifact + write-scratch in one session (exfil shape)")
    return (len(reasons) > 0, reasons)


class StatisticalDetector:
    """IsolationForest trained on benign sessions only."""

    def __init__(self, contamination: float = 0.05, seed: int = 0) -> None:
        self.model = IsolationForest(
            n_estimators=200, contamination=contamination, random_state=seed
        )
        self._fitted = False

    def fit(self, benign_sessions: list[Session]) -> None:
        x = np.vstack([s.features() for s in benign_sessions])
        self.model.fit(x)
        self._fitted = True

    def predict(self, session: Session) -> bool:
        """True == flagged as anomalous."""
        if not self._fitted:
            raise RuntimeError("detector not fitted")
        return bool(self.model.predict(session.features().reshape(1, -1))[0] == -1)
