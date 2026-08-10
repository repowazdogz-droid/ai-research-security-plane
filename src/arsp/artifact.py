"""Model artifact protection — the in-series integrity gate on the load path.

This is the spine of the project. The control is not "we hash the file somewhere"; it is that
**the bytes are verified before anything deserializes them, and a failed check means the model
does not serve.**

Three engineering details that carry the security, each of which is separately testable:

1. **Verify-then-load, from one buffer.** The bytes are read once, hashed, and the *same
   in-memory buffer* is deserialized. Re-opening the path after hashing would leave a
   time-of-check-to-time-of-use window in which an attacker who can write the registry swaps
   the file between the check and the load. ``load_verified`` never re-reads.

2. **Format is part of the check, not a preference.** ``torch.load`` on a pickle executes
   arbitrary code *during* deserialization, so for a pickle artifact any "load it and then
   inspect the model" ordering is already too late — code has run. The gate refuses non-
   ``safetensors`` artifacts outright (attack 10, ATLAS AML.T0011.000 Unsafe AI Artifacts).

3. **The manifest is signed, and covers the digest.** An attacker who can write the registry
   can rewrite weights *and* the manifest; only the signature makes the manifest worth
   consulting. Signing key custody is out of scope for this project and recorded as such.

What this does NOT guarantee: nothing here protects against a legitimate signer publishing a
malicious model. Provenance establishes integrity, not intent.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC
from pathlib import Path
from typing import Any

import torch
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from safetensors.torch import load as safetensors_load_bytes
from safetensors.torch import save_file as safetensors_save_file

from arsp.config import settings
from arsp.identity import (
    IdentityError,
    _b64d,
    _b64e,
    load_or_create_key,
    load_public_key,
    write_public_key,
)
from arsp.telemetry import security_event

SAFETENSORS_MAGIC_MAX_HEADER = 100_000_000


class IntegrityError(Exception):
    """The artifact failed verification. The model must not be served."""


@dataclass(frozen=True)
class Manifest:
    artifact_id: str
    version: str
    sha256: str
    size_bytes: int
    artifact_format: str
    created_at: str

    def canonical(self) -> bytes:
        return json.dumps(
            {
                "artifact_id": self.artifact_id,
                "version": self.version,
                "sha256": self.sha256,
                "size_bytes": self.size_bytes,
                "artifact_format": self.artifact_format,
                "created_at": self.created_at,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()


def _artifact_key() -> Ed25519PrivateKey:
    return load_or_create_key(settings.artifact_signing_key_path)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def publish(
    artifact_id: str,
    version: str,
    tensors: dict[str, torch.Tensor],
    registry_dir: Path | None = None,
) -> tuple[Path, Path]:
    """Write a model artifact plus a signed manifest into the registry."""
    reg = registry_dir or settings.registry_dir
    reg.mkdir(parents=True, exist_ok=True)
    weights_path = reg / f"{artifact_id}-{version}.safetensors"
    manifest_path = reg / f"{artifact_id}-{version}.manifest.json"

    safetensors_save_file({k: v.contiguous() for k, v in tensors.items()}, str(weights_path))
    raw = weights_path.read_bytes()

    from datetime import datetime

    manifest = Manifest(
        artifact_id=artifact_id,
        version=version,
        sha256=sha256_bytes(raw),
        size_bytes=len(raw),
        artifact_format="safetensors",
        created_at=datetime.now(UTC).isoformat(),
    )
    signing_key = _artifact_key()
    # Export the public half so verifiers (including the container) can check without ever
    # touching the private key. In production this file is delivered via Secret Manager.
    write_public_key(signing_key, settings.artifact_verify_pubkey_path)
    sig = signing_key.sign(manifest.canonical())
    manifest_path.write_text(
        json.dumps(
            {"manifest": json.loads(manifest.canonical()), "signature": _b64e(sig)},
            indent=2,
            sort_keys=True,
        )
    )
    security_event(
        kind="artifact.publish",
        principal="build-pipeline",
        action="publish",
        resource=f"{artifact_id}:{version}",
        decision="allow",
        reason="artifact signed and written to registry",
        in_series=False,
        sha256=manifest.sha256,
    )
    return weights_path, manifest_path


def _read_manifest(manifest_path: Path) -> Manifest:
    doc = json.loads(manifest_path.read_text())
    m = doc["manifest"]
    manifest = Manifest(
        artifact_id=m["artifact_id"],
        version=m["version"],
        sha256=m["sha256"],
        size_bytes=m["size_bytes"],
        artifact_format=m["artifact_format"],
        created_at=m["created_at"],
    )
    # Verify with the PUBLIC key only, loaded from the out-of-band verification path. If the
    # pubkey is absent the verifier fails closed (IdentityError) rather than minting trust.
    try:
        pubkey = load_public_key(settings.artifact_verify_pubkey_path)
    except IdentityError as exc:
        raise IntegrityError(f"cannot verify {manifest_path.name}: {exc}") from exc
    try:
        pubkey.verify(_b64d(doc["signature"]), manifest.canonical())
    except InvalidSignature as exc:
        raise IntegrityError(
            f"manifest signature invalid for {manifest_path.name}: the manifest was altered"
        ) from exc
    return manifest


def load_verified(
    weights_path: Path,
    manifest_path: Path,
    principal: str = "modelsvc",
) -> dict[str, torch.Tensor]:
    """THE GATE. Verify the artifact, then deserialize the verified bytes.

    Raises ``IntegrityError`` — and the caller must not serve — unless every check passes.

    With ``ARSP_DISABLE_INTEGRITY_GATE=1`` the checks are skipped entirely. That path exists
    so Phase 8 can demonstrate the attack succeeding without the control; it is not a
    fallback and it is recorded in every audit event via ``controls_disabled``.
    """
    # Read once. Everything below operates on this buffer, never on a re-read of the path.
    raw = weights_path.read_bytes()

    if settings.disable_integrity_gate:
        security_event(
            kind="artifact.load",
            principal=principal,
            action="load",
            resource=weights_path.name,
            decision="allow",
            reason="INTEGRITY GATE DISABLED — negative control",
            in_series=False,
            sha256=sha256_bytes(raw),
        )
        return _deserialize(raw, weights_path)

    manifest = _read_manifest(manifest_path)

    if not settings.disable_format_check and manifest.artifact_format != "safetensors":
        security_event(
            kind="artifact.load",
            principal=principal,
            action="load",
            resource=weights_path.name,
            decision="deny",
            reason=f"unsafe artifact format {manifest.artifact_format!r}: refusing to deserialize",
            in_series=True,
        )
        raise IntegrityError(
            f"refusing format {manifest.artifact_format!r}: deserializing it would execute "
            "code before any check could run (ATLAS AML.T0011.000)"
        )

    actual = sha256_bytes(raw)
    if actual != manifest.sha256:
        security_event(
            kind="artifact.load",
            principal=principal,
            action="load",
            resource=weights_path.name,
            decision="deny",
            reason="digest mismatch: artifact does not match its signed manifest",
            in_series=True,
            expected_sha256=manifest.sha256,
            actual_sha256=actual,
        )
        raise IntegrityError(
            f"artifact digest mismatch for {weights_path.name}: "
            f"manifest says {manifest.sha256[:16]}…, bytes hash to {actual[:16]}…"
        )

    if len(raw) != manifest.size_bytes:
        raise IntegrityError("artifact size does not match signed manifest")

    security_event(
        kind="artifact.load",
        principal=principal,
        action="load",
        resource=weights_path.name,
        decision="allow",
        reason="signature, format, digest and size all verified before deserialization",
        in_series=True,
        sha256=actual,
    )
    return _deserialize(raw, weights_path)


def _deserialize(raw: bytes, path: Path) -> dict[str, torch.Tensor]:
    """Deserialize the already-verified buffer.

    Note the asymmetry: the safetensors path parses the *buffer*, so there is no second read
    and no TOCTOU window. The pickle path is reachable only when the format check has been
    explicitly disabled, and it is the unsafe branch by construction.
    """
    if path.suffix == ".safetensors":
        tensors: dict[str, torch.Tensor] = safetensors_load_bytes(raw)
        return tensors
    # Reachable only with disable_format_check=True. torch.load executes pickle opcodes; this
    # IS the unsafe branch the format check exists to prevent, kept so Phase 8 can exercise it.
    loaded: dict[str, torch.Tensor] = torch.load(  # noqa: S614 # nosec B614 - intentional unsafe branch, gated by disable_format_check
        path, map_location="cpu", weights_only=False
    )
    return loaded


def load_state_dict_for_serving(
    artifact_id: str, version: str, principal: str = "modelsvc"
) -> dict[str, Any]:
    reg = settings.registry_dir
    return load_verified(
        reg / f"{artifact_id}-{version}.safetensors",
        reg / f"{artifact_id}-{version}.manifest.json",
        principal=principal,
    )
