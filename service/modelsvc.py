"""modelsvc — the model inference service that runs as a container on Cloud Run.

This is where the integrity gate stops being a local demo and becomes a control on a deployed
workload. On startup the service loads the model artifact THROUGH ``load_verified``: if the
artifact in the registry does not match its signed manifest, the service refuses to become
ready and returns 503 on ``/healthz``. A tampered model does not serve — on GCP, not just on a
laptop.

Endpoints:
  GET  /healthz   -> 200 only if a verified model is loaded; 503 otherwise
  POST /infer     -> inference on a 16x16 image (authenticated callers only, enforced by Cloud
                     Run IAM in front of this process)
  GET  /audit     -> the tail of the sealed audit chain, for evidence capture
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import torch
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from arsp.artifact import IntegrityError, load_verified
from arsp.model import IMG, Classifier
from arsp.telemetry import audit, security_event

app = FastAPI(title="modelsvc", version="0.1.0")

_MODEL: Classifier | None = None
_LOAD_ERROR: str | None = None


def _artifact_paths() -> tuple[Path, Path]:
    reg = Path(os.environ.get("ARSP_REGISTRY_DIR", "/models"))
    return reg / "research-model-v1.safetensors", reg / "research-model-v1.manifest.json"


def _try_load() -> None:
    global _MODEL, _LOAD_ERROR
    weights, manifest = _artifact_paths()
    try:
        state = load_verified(weights, manifest, principal="Service::modelsvc")
        model = Classifier()
        model.load_state_dict(state)
        model.eval()
        _MODEL = model
        _LOAD_ERROR = None
    except (IntegrityError, FileNotFoundError) as exc:
        _MODEL = None
        _LOAD_ERROR = str(exc)
        security_event(
            kind="service.startup",
            principal="Service::modelsvc",
            action="load_model",
            resource="research-model:v1",
            decision="deny",
            reason=f"refusing to serve: {exc}",
            in_series=True,
        )


@app.on_event("startup")
def _startup() -> None:
    _try_load()


@app.get("/healthz")
def healthz() -> dict[str, Any]:
    if _MODEL is None:
        raise HTTPException(status_code=503, detail=f"no verified model loaded: {_LOAD_ERROR}")
    return {"status": "ready", "model": "research-model:v1"}


class InferRequest(BaseModel):
    pixels: list[float]  # length IMG*IMG


@app.post("/infer")
def infer(req: InferRequest) -> dict[str, Any]:
    if _MODEL is None:
        raise HTTPException(status_code=503, detail="model not loaded")
    if len(req.pixels) != IMG * IMG:
        raise HTTPException(status_code=400, detail=f"expected {IMG * IMG} pixels")
    x = torch.tensor(req.pixels, dtype=torch.float32).reshape(1, 1, IMG, IMG)
    with torch.no_grad():
        logits = _MODEL(x)
        pred = int(logits.argmax(1))
    security_event(
        kind="service.infer",
        principal="Service::modelsvc",
        action="infer",
        resource="research-model:v1",
        decision="allow",
        reason="inference served",
        in_series=False,
    )
    return {"prediction": pred, "logits": logits.squeeze(0).tolist()}


@app.get("/audit")
def audit_tail() -> dict[str, Any]:
    ok, reason = audit.verify()
    events = audit.events()[-20:]
    return {"chain_ok": ok, "reason": reason, "tail": events}
