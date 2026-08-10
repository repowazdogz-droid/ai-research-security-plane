"""Configuration with validation at startup.

Every control that can be disabled is disabled *only* through an explicit, loudly-named
setting here. That is deliberate: Phase 8 removes controls to prove the attacks then succeed,
and a control you cannot cleanly remove is a control you cannot prove is load-bearing.
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Runtime configuration. Invalid combinations fail at import, not at first request."""

    model_config = SettingsConfigDict(env_prefix="ARSP_", extra="forbid")

    # --- identity ---
    token_ttl_seconds: int = Field(default=300, ge=1, le=3600)
    signing_key_path: Path = REPO_ROOT / "run" / "keys" / "gateway.ed25519"
    artifact_signing_key_path: Path = REPO_ROOT / "run" / "keys" / "artifact.ed25519"
    # Verification uses the PUBLIC key only. On the serving path this is delivered out-of-band
    # (Secret Manager / a read-only mount); the verifier must NEVER hold or mint the private key.
    artifact_verify_pubkey_path: Path = REPO_ROOT / "run" / "keys" / "artifact.pub"

    # --- artifact store ---
    registry_dir: Path = REPO_ROOT / "run" / "registry"
    scratch_dir: Path = REPO_ROOT / "run" / "scratch"

    # --- telemetry ---
    audit_log_path: Path = REPO_ROOT / "run" / "audit" / "events.jsonl"
    otel_console_export: bool = False

    # --- NEGATIVE CONTROLS (Phase 8) -------------------------------------
    # Each flag removes exactly one control. Default False = control present.
    disable_integrity_gate: bool = False
    disable_authorization: bool = False
    disable_egress_control: bool = False
    disable_format_check: bool = False
    disable_delegation_narrowing: bool = False

    # --- egress ---
    egress_allowlist: tuple[str, ...] = ("toolsvc", "modelsvc", "pdp", "localhost", "127.0.0.1")

    # --- model ---
    artifact_format: Literal["safetensors", "pickle"] = "safetensors"

    @field_validator("token_ttl_seconds")
    @classmethod
    def _ttl_is_short(cls, v: int) -> int:
        if v > 3600:
            raise ValueError("token TTL above 1h defeats the point of short-lived delegation")
        return v

    def controls_disabled(self) -> tuple[str, ...]:
        """Names of every control currently switched off. Stamped into every audit record."""
        return tuple(
            name
            for name in (
                "disable_integrity_gate",
                "disable_authorization",
                "disable_egress_control",
                "disable_format_check",
                "disable_delegation_narrowing",
            )
            if getattr(self, name)
        )

    def ensure_dirs(self) -> None:
        for p in (
            self.registry_dir,
            self.scratch_dir,
            self.audit_log_path.parent,
            self.signing_key_path.parent,
        ):
            p.mkdir(parents=True, exist_ok=True)


settings = Settings()
