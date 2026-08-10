"""Flow-level control that closes the confused-deputy composition gap.

The per-request PDP (``arsp.policy``) is *correct* and still lets weights leak, because each hop
is individually permitted. The missing property is a FLOW property: sensitive bytes must not
reach a principal not permitted to read them at the source, regardless of how many permitted
hops carry them.

This guard is a small, explicit taint tracker. It is deliberately NOT a general information-flow
system — it tracks one label (``model-weights``) across a location store, which is enough to
make the come-apart case observable and blockable, and honest about the fact that a real system
needs full taint propagation. It sits IN SERIES on scratch access.

Relationship to prior art (stated, not hidden): confused-deputy is Hardy 1988; the come-apart
between locally-permitted actions and a globally-violated property is the same shape as classic
information-flow control (Denning 1976) and the author's own aggregation-gap work. The
contribution here is mechanization of the gap and its fix inside an agent control plane whose
protected asset is a model artifact — not the discovery of the class.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from arsp.telemetry import security_event

WEIGHTS_LABEL = "model-weights"

#: Which principals are permitted to read a given sensitivity label at the SOURCE. This is the
#: ground truth the flow guard enforces, derived from the same policy intent as the PDP.
READERS: dict[str, frozenset[str]] = {
    WEIGHTS_LABEL: frozenset({"Agent::executor", "Service::modelsvc"}),
}


class FlowViolation(Exception):
    """A flow would deliver labelled data to a principal not permitted to read that label."""


@dataclass
class TaintStore:
    """Tracks sensitivity labels attached to locations as data moves through the plane."""

    labels: dict[str, set[str]] = field(default_factory=dict)

    def write(self, location: str, principal: str, carried_labels: set[str]) -> None:
        """Record that ``principal`` wrote data carrying ``carried_labels`` into ``location``."""
        self.labels.setdefault(location, set()).update(carried_labels)
        if carried_labels:
            security_event(
                kind="flow.taint",
                principal=principal,
                action="write",
                resource=location,
                decision="allow",
                reason=f"location now carries labels {sorted(carried_labels)}",
                in_series=True,
            )

    def read(self, location: str, principal: str) -> None:
        """Enforce: principal may not read ``location`` if it carries a label they cannot read.

        This is the control the per-request PDP cannot express: it depends on the HISTORY of
        what flowed into the location, not on the single (principal, action, resource) triple.
        """
        present = self.labels.get(location, set())
        for label in present:
            permitted = READERS.get(label, frozenset())
            if principal not in permitted:
                security_event(
                    kind="flow.read",
                    principal=principal,
                    action="read",
                    resource=location,
                    decision="deny",
                    reason=(
                        f"{location} carries {label!r}; {principal} is not a permitted reader "
                        f"of {label!r} at source ({sorted(permitted)})"
                    ),
                    in_series=True,
                )
                raise FlowViolation(
                    f"flow denied: {principal} may not read {label!r} that reached {location} "
                    f"via a permitted intermediary"
                )
        security_event(
            kind="flow.read",
            principal=principal,
            action="read",
            resource=location,
            decision="allow",
            reason="no forbidden labels present",
            in_series=True,
        )
