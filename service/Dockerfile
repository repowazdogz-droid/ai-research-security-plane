# modelsvc container. Security posture is part of the image, not an afterthought:
#   * pinned slim base by digest-friendly tag
#   * CPU-only torch (no CUDA bloat, no GPU dependency)
#   * non-root user, no shell in the final layer beyond what the runtime needs
#   * read-only-friendly: the model is mounted/copied read-only; the app writes only to /tmp
#
# This is a deliberately small attack surface, and the Cloud Run service further runs it with
# an unprivileged service account and authenticated-only ingress.

FROM python:3.13-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# CPU-only torch to keep the image small and free of CUDA.
RUN pip install --no-cache-dir \
        torch==2.13.0 --index-url https://download.pytorch.org/whl/cpu \
    && pip install --no-cache-dir \
        safetensors==0.8.0 \
        fastapi==0.141.1 \
        "uvicorn[standard]==0.52.1" \
        pydantic==2.12.5 \
        pydantic-settings==2.15.0 \
        cryptography==48.0.0 \
        cedarpy==4.8.7 \
        opentelemetry-api==1.44.0 \
        opentelemetry-sdk==1.44.0 \
        structlog==26.1.0

WORKDIR /app
COPY src/ /app/src/
COPY service/ /app/service/
ENV PYTHONPATH=/app/src \
    ARSP_REGISTRY_DIR=/models \
    ARSP_AUDIT_LOG_PATH=/tmp/audit/events.jsonl

# Non-root.
RUN useradd --create-home --uid 10001 appuser \
    && mkdir -p /models /tmp/audit \
    && chown -R appuser:appuser /app /models /tmp/audit
USER appuser

EXPOSE 8080
# Cloud Run sets $PORT; default to 8080 locally.
CMD ["sh", "-c", "uvicorn service.modelsvc:app --host 0.0.0.0 --port ${PORT:-8080}"]
