"""OTLP/HTTP log ingest (``POST /v1/logs``): JSON encoding, optionally gzip-compressed, with an ingest token.

Protobuf is not accepted (415): send JSON (``OTEL_EXPORTER_OTLP_LOGS_PROTOCOL=http/json``). See
:mod:`app.services.otlp` for what is kept and how errors are grouped.
"""

from __future__ import annotations

import json
import zlib
from typing import Any

from fastapi import APIRouter, Request
from starlette.concurrency import run_in_threadpool

from app.auth.deps import DbDep, IngestDep
from app.core.errors import ApiError
from app.core.ratelimit import RateLimiter
from app.services import otlp

router = APIRouter(tags=["otlp"])
#: Compressed and decompressed body size at most.
MAX_BODY = 5 * 1024 * 1024
MAX_DECOMPRESSED = 20 * 1024 * 1024
ingest_limiter = RateLimiter(limit=600, window_seconds=60)


def _decompress(raw: bytes, encoding: str) -> bytes:
    if encoding in ("", "identity"):
        return raw
    if encoding != "gzip":
        raise ApiError(415, "unsupported_encoding", "Content-Encoding must be gzip or none.")
    try:
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = d.decompress(raw, MAX_DECOMPRESSED + 1)
    except zlib.error as exc:
        raise ApiError(400, "invalid_body", "Body is not valid gzip.") from exc
    if len(out) > MAX_DECOMPRESSED:
        raise ApiError(413, "too_large", "The decompressed body exceeds 20 MB.")
    return out


@router.post(
    "/v1/logs",
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": {"type": "object", "description": "ExportLogsServiceRequest"}}},
        }
    },
)
async def ingest_logs(request: Request, token: IngestDep, db: DbDep) -> dict[str, Any]:
    """Error records of running applications (``Authorization: Bearer lfi_...``). Answers like an OTLP collector:
    ``{}``, or ``partialSuccess`` with the records of services no project lists."""
    content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if content_type == "application/x-protobuf":
        raise ApiError(
            415,
            "unsupported_media_type",
            "OTLP protobuf is not supported: send OTLP/HTTP JSON (OTEL_EXPORTER_OTLP_LOGS_PROTOCOL=http/json).",
        )
    if content_type != "application/json":
        raise ApiError(415, "unsupported_media_type", "Send OTLP/HTTP JSON (Content-Type: application/json).")
    if not ingest_limiter.allow(str(token.id)):
        raise ApiError(429, "rate_limited", "Too many requests for this token.")
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_BODY:
        raise ApiError(413, "too_large", "The body exceeds 5 MB.")
    raw = await request.body()
    if len(raw) > MAX_BODY:
        raise ApiError(413, "too_large", "The body exceeds 5 MB.")
    body = _decompress(raw, request.headers.get("content-encoding", "").strip().lower())
    try:
        doc = json.loads(body)
    except ValueError as exc:
        raise ApiError(400, "invalid_body", "Body is not valid JSON.") from exc
    if not isinstance(doc, dict):
        raise ApiError(400, "invalid_body", "Expected an ExportLogsServiceRequest object.")
    stats = await run_in_threadpool(otlp.ingest, db, doc)
    if stats.unknown_service:
        names = ", ".join(sorted(stats.unknown_names)[:5])
        return {
            "partialSuccess": {
                "rejectedLogRecords": stats.unknown_service,
                "errorMessage": f"No project lists these services: {names}. Add them to a project's services.",
            }
        }
    return {}
