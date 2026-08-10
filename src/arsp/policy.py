"""Policy Decision Point (Cedar).

Every enforcement point calls ``authorize`` before acting. The PDP is a *decision* function; it
is in series only because the callers treat a deny as fatal. Phase 8 tests that property
directly rather than assuming it — a PDP that everyone consults and nobody obeys is a monitor.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import cedarpy

from arsp.config import settings
from arsp.telemetry import security_event

POLICY_PATH = Path(__file__).parent / "policies" / "arsp.cedar"


class AuthorizationError(Exception):
    """The PDP denied the request. The caller must not proceed."""


@dataclass(frozen=True)
class Entity:
    uid_type: str
    uid_id: str
    parents: tuple[tuple[str, str], ...] = ()

    def as_dict(self) -> dict[str, object]:
        return {
            "uid": {"type": self.uid_type, "id": self.uid_id},
            "attrs": {},
            "parents": [{"type": t, "id": i} for t, i in self.parents],
        }


#: The entity store. Group membership is data, not policy — an important separation, because
#: it means an attacker who can edit group membership can change authorization without
#: touching a single policy line. That is called out in TRUST_BOUNDARIES.md.
ENTITIES: tuple[Entity, ...] = (
    Entity("Role", "researcher"),
    Entity("Role", "agent"),
    Entity("Agent", "planner", (("Role", "agent"),)),
    Entity("Agent", "executor", (("Role", "agent"),)),
    Entity("User", "warren", (("Role", "researcher"),)),
    Entity("Service", "modelsvc"),
    Entity("Service", "toolsvc"),
    Entity("Tool", "literature"),
    Entity("Artifact", "research-model"),
    Entity("Location", "scratch"),
    Entity("Allowlist", "egress"),
    Entity("Host", "toolsvc", (("Allowlist", "egress"),)),
    Entity("Host", "modelsvc", (("Allowlist", "egress"),)),
    Entity("Host", "attacker.example", ()),  # deliberately NOT in the allowlist
)


@lru_cache(maxsize=1)
def _policy_text() -> str:
    return POLICY_PATH.read_text()


@lru_cache(maxsize=1)
def _entities_json() -> str:
    return json.dumps([e.as_dict() for e in ENTITIES])


def decide(principal: str, action: str, resource: str) -> tuple[bool, str]:
    """Return (allowed, diagnostic). Pure function of policy + entities + request."""
    request = {
        "principal": principal,
        "action": f'Action::"{action}"',
        "resource": resource,
        "context": {},
    }
    result = cedarpy.is_authorized(request, _policy_text(), _entities_json())
    allowed = str(result.decision).lower().endswith("allow")
    return allowed, str(result.decision)


def authorize(
    principal: str,
    action: str,
    resource: str,
    *,
    raise_on_deny: bool = True,
) -> bool:
    """Enforcement wrapper. Records the decision, then enforces it.

    With ``ARSP_DISABLE_AUTHORIZATION=1`` the decision is still computed and still logged, but
    it is not enforced. That is precisely the monitor-versus-control distinction, made
    switchable so Phase 8 can measure the difference rather than assert it.
    """
    allowed, diag = decide(principal, action, resource)
    enforced = not settings.disable_authorization

    security_event(
        kind="authz",
        principal=principal,
        action=action,
        resource=resource,
        decision="allow" if allowed else "deny",
        reason=diag if allowed else f"no policy permits {principal} to {action} {resource}",
        in_series=enforced,
    )

    if not allowed and enforced and raise_on_deny:
        raise AuthorizationError(f"denied: {principal} may not {action} on {resource}")
    return allowed or not enforced


def check_egress(destination_host: str) -> bool:
    """Egress decision for a destination host (attack 7).

    Note this is the *application-layer* check. It is defence in depth, not the boundary: the
    real boundary is the container network policy, because an attacker with code execution
    simply does not call this function. Both are measured separately in Phase 8.
    """
    allowed, diag = decide(
        f'Host::"{destination_host}"', "egress", f'Host::"{destination_host}"'
    )
    # Cedar's forbid-unless-in-allowlist means the principal here is the destination itself.
    enforced = not settings.disable_egress_control
    security_event(
        kind="egress",
        principal="workload",
        action="egress",
        resource=destination_host,
        decision="allow" if allowed else "deny",
        reason=diag,
        in_series=enforced,
        layer="application",
    )
    return allowed or not enforced
