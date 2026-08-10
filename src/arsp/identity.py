"""Workload and agent identity: signed, short-TTL, audience-bound capability tokens.

Design notes that are load-bearing for the threat model:

* A token names its **audience**. A token minted for `modelsvc` is rejected by `toolsvc`,
  so stealing a token does not hand the attacker the whole plane (TB2, attack 6).
* Delegation **narrows**. `delegate()` intersects the parent scope; it cannot widen it.
  This is the in-series control for attacks 4 and 5 (confused deputy, agent-to-agent
  escalation). Disabling it is a supported negative control.
* Tokens carry their full **delegation chain**, so an audit can reconstruct who authorised
  what without trusting the caller's own account of itself.

What this does NOT do: there is no revocation list check here — revocation is handled by the
incident-response path in Phase 6 and is deliberately a separate mechanism, because a token
format cannot revoke itself.
"""

from __future__ import annotations

import base64
import json
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from arsp.config import settings


class IdentityError(Exception):
    """Token could not be minted, parsed, or verified."""


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def load_public_key(path: Path) -> Ed25519PublicKey:
    """Load a raw ed25519 PUBLIC key. Raises if absent — the verifier must fail closed rather
    than fabricate trust material."""
    if not path.exists():
        raise IdentityError(
            f"verification public key not found at {path}: refusing to verify without it"
        )
    return Ed25519PublicKey.from_public_bytes(path.read_bytes())


def write_public_key(private_key: Ed25519PrivateKey, path: Path) -> None:
    """Publish the public half of a signing key to ``path`` for distribution to verifiers."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(private_key.public_key().public_bytes_raw())


def load_or_create_key(path: Path) -> Ed25519PrivateKey:
    """Load an ed25519 private key, creating one on first use.

    Key material is generated locally and never leaves the machine. In a real deployment this
    is the job of a KMS or HSM; that substitution is recorded as a limitation, not glossed.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        return Ed25519PrivateKey.from_private_bytes(path.read_bytes())
    key = Ed25519PrivateKey.generate()
    path.write_bytes(key.private_bytes_raw())
    path.chmod(0o600)
    return key


@dataclass(frozen=True)
class CapabilityToken:
    """A bearer capability, scoped and time-bound."""

    principal: str
    audience: str
    scopes: frozenset[str]
    expires_at: float
    jti: str
    delegation_chain: tuple[str, ...] = field(default=())

    def to_payload(self) -> dict[str, object]:
        return {
            "principal": self.principal,
            "audience": self.audience,
            "scopes": sorted(self.scopes),
            "expires_at": self.expires_at,
            "jti": self.jti,
            "delegation_chain": list(self.delegation_chain),
        }

    @property
    def expired(self) -> bool:
        return time.time() > self.expires_at


class TokenService:
    """Mints and verifies capability tokens."""

    def __init__(self, key_path: Path | None = None) -> None:
        self._key = load_or_create_key(key_path or settings.signing_key_path)
        self._pub: Ed25519PublicKey = self._key.public_key()

    def mint(
        self,
        principal: str,
        audience: str,
        scopes: set[str] | frozenset[str],
        ttl_seconds: int | None = None,
        delegation_chain: tuple[str, ...] = (),
    ) -> str:
        tok = CapabilityToken(
            principal=principal,
            audience=audience,
            scopes=frozenset(scopes),
            expires_at=time.time() + (ttl_seconds or settings.token_ttl_seconds),
            jti=uuid.uuid4().hex,
            delegation_chain=delegation_chain,
        )
        body = json.dumps(tok.to_payload(), sort_keys=True, separators=(",", ":")).encode()
        sig = self._key.sign(body)
        return f"{_b64e(body)}.{_b64e(sig)}"

    def verify(self, token: str, expected_audience: str) -> CapabilityToken:
        """Verify signature, expiry and audience. Raises IdentityError on any failure.

        Order matters: the signature is checked before any field is trusted, because an
        unverified payload is attacker-controlled input.
        """
        try:
            body_b64, sig_b64 = token.split(".")
            body, sig = _b64d(body_b64), _b64d(sig_b64)
        except (ValueError, Exception) as exc:  # noqa: BLE001 - malformed input is untrusted
            raise IdentityError("malformed token") from exc

        try:
            self._pub.verify(sig, body)
        except InvalidSignature as exc:
            raise IdentityError("bad signature") from exc

        payload = json.loads(body)
        tok = CapabilityToken(
            principal=payload["principal"],
            audience=payload["audience"],
            scopes=frozenset(payload["scopes"]),
            expires_at=payload["expires_at"],
            jti=payload["jti"],
            delegation_chain=tuple(payload["delegation_chain"]),
        )
        if tok.expired:
            raise IdentityError(f"token expired for {tok.principal}")
        if tok.audience != expected_audience:
            raise IdentityError(
                f"audience mismatch: token is for {tok.audience!r}, presented to "
                f"{expected_audience!r}"
            )
        return tok

    def delegate(
        self,
        parent: CapabilityToken,
        to_principal: str,
        audience: str,
        scopes: set[str] | frozenset[str],
    ) -> str:
        """Delegate a subset of authority to another principal.

        IN-SERIES CONTROL: the requested scope is intersected with the parent's scope, so a
        delegated token can never carry authority the delegator did not hold. With
        ``disable_delegation_narrowing`` set, the requested scope is granted verbatim — that
        is the negative control for attacks 4 and 5.
        """
        requested = frozenset(scopes)
        if settings.disable_delegation_narrowing:
            granted = requested
        else:
            granted = requested & parent.scopes
        if not granted and requested:
            raise IdentityError(
                f"delegation denied: {parent.principal} holds {sorted(parent.scopes)} and "
                f"cannot grant {sorted(requested)}"
            )
        return self.mint(
            principal=to_principal,
            audience=audience,
            scopes=granted,
            delegation_chain=(*parent.delegation_chain, parent.principal),
        )
