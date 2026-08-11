"""Tests for incident containment and posture generation."""
from __future__ import annotations

from arsp.identity import TokenService
from arsp.incident import enforcement_allows, quarantine_principal, reset, revoke_token
from arsp.posture import generate_report


def test_revoked_token_is_refused(tmp_path):
    reset()
    ts = TokenService(key_path=tmp_path / "k")
    tok = ts.verify(ts.mint("Agent::x", audience="pdp", scopes={"a"}), "pdp")
    assert enforcement_allows("Agent::x", tok.jti)
    revoke_token(tok.jti, "Agent::x", "test")
    assert not enforcement_allows("Agent::x", tok.jti)


def test_quarantine_scoped(tmp_path):
    reset()
    quarantine_principal("Agent::bad", "test")
    assert not enforcement_allows("Agent::bad", "jti1")
    assert enforcement_allows("Agent::good", "jti2")  # scoped, not global


def test_posture_report_has_disclaimer_and_rows():
    r = generate_report()
    assert "does NOT establish EU AI Act compliance" in r["disclaimer"]
    assert len(r["obligations"]) >= 4
    for row in r["obligations"]:
        assert row["limitation"]  # every obligation states a limitation
