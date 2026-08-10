"""Security telemetry: OpenTelemetry spans plus an append-only, hash-chained audit log.

Two mechanisms, deliberately different in kind:

* **OTel spans** carry the security attributes across boundaries for tracing and detection.
* **The audit chain** is the forensic record. Each event carries the hash of its predecessor,
  so deletion or edit of any record breaks verification downstream.

The chain **detects** tampering. It does not prevent it — an attacker with write access to the
file can still destroy it, and the verifier will then report a break rather than silently pass.
This is a MONITOR, and is labelled as such everywhere it appears (threat model attack 13).
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Literal

from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import ConsoleSpanExporter, SimpleSpanProcessor

from arsp.config import settings

Decision = Literal["allow", "deny", "error"]

_provider = TracerProvider()
if settings.otel_console_export:
    _provider.add_span_processor(SimpleSpanProcessor(ConsoleSpanExporter()))
trace.set_tracer_provider(_provider)
tracer = trace.get_tracer("arsp")

_GENESIS = "0" * 64
_lock = threading.Lock()


class AuditChain:
    """Append-only hash-chained event log."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or settings.audit_log_path
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _tip(self) -> str:
        if not self.path.exists():
            return _GENESIS
        last = _GENESIS
        with self.path.open("rb") as fh:
            for line in fh:
                if line.strip():
                    last = json.loads(line)["hash"]
        return last

    def append(self, event: dict[str, Any]) -> str:
        """Append an event, returning its hash. Thread-safe within a process."""
        with _lock:
            prev = self._tip()
            record = {
                "ts": time.time(),
                "pid": os.getpid(),
                "prev": prev,
                "controls_disabled": list(settings.controls_disabled()),
                "event": event,
            }
            body = json.dumps(record, sort_keys=True, separators=(",", ":"))
            digest = hashlib.sha256((prev + body).encode()).hexdigest()
            record["hash"] = digest
            with self.path.open("a") as fh:
                fh.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
            return digest

    def verify(self) -> tuple[bool, str]:
        """Recompute the chain. Returns (ok, human-readable reason)."""
        if not self.path.exists():
            return True, "empty chain"
        prev = _GENESIS
        n = 0
        with self.path.open("rb") as fh:
            for i, line in enumerate(fh, start=1):
                if not line.strip():
                    continue
                rec = json.loads(line)
                if rec["prev"] != prev:
                    return False, f"chain break at record {i}: prev pointer does not match"
                body_rec = {k: v for k, v in rec.items() if k != "hash"}
                body = json.dumps(body_rec, sort_keys=True, separators=(",", ":"))
                if hashlib.sha256((prev + body).encode()).hexdigest() != rec["hash"]:
                    return False, f"content tampered at record {i}: hash mismatch"
                prev = rec["hash"]
                n += 1
        return True, f"{n} records verified"

    def events(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        out = []
        with self.path.open("rb") as fh:
            for line in fh:
                if line.strip():
                    out.append(json.loads(line))
        return out


audit = AuditChain()


def security_event(
    *,
    kind: str,
    principal: str,
    action: str,
    resource: str,
    decision: Decision,
    reason: str = "",
    in_series: bool,
    **extra: Any,
) -> str:
    """Record one security-relevant decision, in both OTel and the audit chain.

    ``in_series`` is mandatory and not a cosmetic field: it records whether this decision
    could actually refuse the action, or merely observed it. Phase 8 checks these labels
    against reality by removing the control and seeing whether the attack succeeds.
    """
    payload: dict[str, Any] = {
        "kind": kind,
        "principal": principal,
        "action": action,
        "resource": resource,
        "decision": decision,
        "reason": reason,
        "in_series": in_series,
        **extra,
    }
    with tracer.start_as_current_span(f"arsp.{kind}") as span:
        for k, v in payload.items():
            span.set_attribute(f"arsp.{k}", v if isinstance(v, (str, int, float, bool)) else str(v))
        return audit.append(payload)
