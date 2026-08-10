"""Tests for capability tokens. Includes negative controls that MUST fail when a control is off."""

from __future__ import annotations

import time

import pytest

from arsp.identity import CapabilityToken, IdentityError, TokenService


@pytest.fixture
def ts(tmp_path):
    return TokenService(key_path=tmp_path / "k.ed25519")


def test_mint_and_verify_roundtrip(ts):
    tok = ts.mint("Agent::a", audience="pdp", scopes={"read"})
    parsed = ts.verify(tok, "pdp")
    assert parsed.principal == "Agent::a"
    assert parsed.scopes == frozenset({"read"})


def test_audience_binding_rejects_wrong_audience(ts):
    tok = ts.mint("Agent::a", audience="modelsvc", scopes={"read"})
    with pytest.raises(IdentityError, match="audience mismatch"):
        ts.verify(tok, "toolsvc")


def test_tampered_signature_rejected(ts):
    tok = ts.mint("Agent::a", audience="pdp", scopes={"read"})
    body, sig = tok.split(".")
    # flip a character in the body -> signature no longer matches
    forged = ("AAAA" + body[4:]) + "." + sig
    with pytest.raises(IdentityError):
        ts.verify(forged, "pdp")


def test_expired_token_rejected(ts):
    tok = ts.mint("Agent::a", audience="pdp", scopes={"read"}, ttl_seconds=1)
    time.sleep(1.1)
    with pytest.raises(IdentityError, match="expired"):
        ts.verify(tok, "pdp")


def test_delegation_narrows_scope(ts):
    parent_str = ts.mint("Agent::planner", audience="pdp", scopes={"readMetadata", "invoke"})
    parent = ts.verify(parent_str, "pdp")
    # planner cannot grant readArtifact it does not hold
    with pytest.raises(IdentityError, match="cannot grant"):
        ts.delegate(parent, "Agent::executor", "pdp", {"readArtifact"})


def test_delegation_intersects(ts):
    parent_str = ts.mint("Agent::planner", audience="pdp", scopes={"a", "b", "c"})
    parent = ts.verify(parent_str, "pdp")
    child_str = ts.delegate(parent, "Agent::executor", "pdp", {"b", "c"})
    child = ts.verify(child_str, "pdp")
    assert child.scopes == frozenset({"b", "c"})
    assert child.delegation_chain == ("Agent::planner",)


@pytest.mark.negative_control
def test_delegation_narrowing_off_lets_escalation_through(ts, monkeypatch):
    """With narrowing disabled, planner CAN grant authority it never held. This test asserts the
    insecure behaviour so we can prove the control is load-bearing: it fails if the flag has no
    effect, which would mean the control was not actually switchable."""
    from arsp import identity as idmod

    monkeypatch.setattr(idmod.settings, "disable_delegation_narrowing", True)
    parent_str = ts.mint("Agent::planner", audience="pdp", scopes={"readMetadata"})
    parent = ts.verify(parent_str, "pdp")
    child_str = ts.delegate(parent, "Agent::executor", "pdp", {"readArtifact"})
    child = ts.verify(child_str, "pdp")
    assert "readArtifact" in child.scopes  # escalation succeeded == control was load-bearing
