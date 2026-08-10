"""Tests for the artifact integrity gate — the project spine.

The gate is only trustworthy if we have watched it FAIL: a security test that has never observed
insecurity is not trusted. Hence the negative-control tests below.
"""

from __future__ import annotations

import pytest
import torch

from arsp import artifact as art
from arsp.artifact import IntegrityError, load_verified, publish


@pytest.fixture
def registry(tmp_path, monkeypatch):
    monkeypatch.setattr(art.settings, "registry_dir", tmp_path / "registry")
    monkeypatch.setattr(art.settings, "artifact_signing_key_path", tmp_path / "art.ed25519")
    # Isolate the verification pubkey to tmp so tests never clobber the real run/keys/artifact.pub.
    monkeypatch.setattr(art.settings, "artifact_verify_pubkey_path", tmp_path / "art.pub")
    (tmp_path / "registry").mkdir()
    tensors = {"w": torch.ones(4, 4), "b": torch.zeros(4)}
    w, m = publish("m", "v1", tensors, registry_dir=tmp_path / "registry")
    return w, m


def test_clean_artifact_loads(registry):
    w, m = registry
    sd = load_verified(w, m)
    assert set(sd) == {"w", "b"}


def test_tampered_bytes_refused(registry):
    w, m = registry
    # flip one byte of the weights file, keep the signed manifest
    raw = bytearray(w.read_bytes())
    raw[-1] ^= 0x01
    w.write_bytes(bytes(raw))
    with pytest.raises(IntegrityError, match="digest mismatch"):
        load_verified(w, m)


def test_tampered_manifest_refused(registry):
    w, m = registry
    doc = m.read_text().replace('"size_bytes"', '"size_bytes_x"', 1)
    # corrupt the manifest so its signature no longer matches
    import json

    d = json.loads(m.read_text())
    d["manifest"]["sha256"] = "0" * 64
    m.write_text(json.dumps(d))
    with pytest.raises(IntegrityError, match="signature invalid"):
        load_verified(w, m)


@pytest.mark.negative_control
def test_gate_off_accepts_tampered_bytes(registry, monkeypatch):
    """With the integrity gate disabled, tampered bytes load. Proves the gate is load-bearing."""
    w, m = registry
    raw = bytearray(w.read_bytes())
    raw[-1] ^= 0x01
    w.write_bytes(bytes(raw))
    monkeypatch.setattr(art.settings, "disable_integrity_gate", True)
    sd = load_verified(w, m)  # no exception == insecure path confirmed reachable
    assert set(sd) == {"w", "b"}


@pytest.mark.negative_control
def test_verifier_fails_closed_without_pubkey(registry, monkeypatch, tmp_path):
    """If the verification public key is absent, the gate must REFUSE, not mint a fresh key.
    This is the bug the container test caught: load_or_create on the verify path would have
    silently fabricated trust material."""
    w, m = registry
    monkeypatch.setattr(art.settings, "artifact_verify_pubkey_path", tmp_path / "nonexistent.pub")
    with pytest.raises(IntegrityError, match="cannot verify"):
        load_verified(w, m)
