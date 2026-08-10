"""Tests for the flow guard and the audit chain."""

from __future__ import annotations

import pytest

from arsp.flow_guard import WEIGHTS_LABEL, FlowViolation, TaintStore
from arsp.telemetry import AuditChain


def test_flow_guard_blocks_forbidden_reader():
    store = TaintStore()
    store.write("Location::scratch", "Agent::executor", {WEIGHTS_LABEL})
    with pytest.raises(FlowViolation, match="model-weights"):
        store.read("Location::scratch", "Agent::planner")


def test_flow_guard_allows_permitted_reader():
    store = TaintStore()
    store.write("Location::scratch", "Agent::executor", {WEIGHTS_LABEL})
    store.read("Location::scratch", "Service::modelsvc")  # permitted reader, no raise


def test_flow_guard_allows_untainted_read():
    store = TaintStore()
    store.read("Location::scratch", "Agent::planner")  # nothing written, no raise


def test_audit_chain_detects_tampering(tmp_path):
    chain = AuditChain(path=tmp_path / "audit.jsonl")
    chain.append({"kind": "test", "n": 1})
    chain.append({"kind": "test", "n": 2})
    ok, reason = chain.verify()
    assert ok, reason

    # tamper: rewrite the first record's content
    lines = (tmp_path / "audit.jsonl").read_text().splitlines()
    lines[0] = lines[0].replace('"n":1', '"n":999')
    (tmp_path / "audit.jsonl").write_text("\n".join(lines) + "\n")
    ok, reason = chain.verify()
    assert not ok
    assert "tampered" in reason or "break" in reason


def test_audit_chain_detects_deletion(tmp_path):
    chain = AuditChain(path=tmp_path / "audit.jsonl")
    for i in range(3):
        chain.append({"kind": "test", "n": i})
    lines = (tmp_path / "audit.jsonl").read_text().splitlines()
    # delete the middle record
    (tmp_path / "audit.jsonl").write_text("\n".join([lines[0], lines[2]]) + "\n")
    ok, _ = chain.verify()
    assert not ok
