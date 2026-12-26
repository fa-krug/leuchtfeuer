"""Gzip-compressed request bodies for the CI endpoints.

The CLI compresses every JSON body it sends to ``/api/v1/ci/*`` (``Content-Encoding: gzip``). Endpoints that read
their body by hand (the scan and SBOM uploads) unpack it themselves; for every other CI endpoint this ASGI middleware
unpacks the body before FastAPI parses it, with a limit on the decompressed size.
"""

from __future__ import annotations

import zlib
from collections.abc import Iterable

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

#: CI bodies other than the scan and SBOM uploads are small (failure reports, Grype JSON, branch lists).
MAX_DECOMPRESSED = 50 * 1024 * 1024


class GzipRequestBody:
    def __init__(
        self,
        app: ASGIApp,
        *,
        prefix: str = "/api/v1/ci/",
        skip: Iterable[str] = ("/api/v1/ci/scans", "/api/v1/ci/sbom"),
        limit: int = MAX_DECOMPRESSED,
    ) -> None:
        self.app = app
        self.prefix = prefix
        self.skip = tuple(skip)
        self.limit = limit

    def _applies(self, scope: Scope) -> bool:
        if scope["type"] != "http" or scope["method"] not in ("POST", "PUT", "PATCH"):
            return False
        path: str = scope["path"]
        if not path.startswith(self.prefix) or path.startswith(self.skip):
            return False
        return any(k == b"content-encoding" and v.strip().lower() == b"gzip" for k, v in scope["headers"])

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if not self._applies(scope):
            await self.app(scope, receive, send)
            return
        raw = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            raw += message.get("body", b"")
            if len(raw) > self.limit:
                await _error(413, "too_large", "Body exceeds 50 MB.")(scope, receive, send)
                return
            if not message.get("more_body", False):
                break
        try:
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
            body = d.decompress(bytes(raw), self.limit + 1)
        except zlib.error:
            await _error(400, "invalid_body", "Body is not valid gzip.")(scope, receive, send)
            return
        if len(body) > self.limit or d.unconsumed_tail:
            await _error(413, "too_large", "Body exceeds 50 MB.")(scope, receive, send)
            return
        if not d.eof:
            await _error(400, "invalid_body", "Body is not valid gzip.")(scope, receive, send)
            return
        headers = [(k, v) for k, v in scope["headers"] if k not in (b"content-encoding", b"content-length")]
        headers.append((b"content-length", str(len(body)).encode()))
        sent = False

        async def unpacked() -> Message:
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        await self.app({**scope, "headers": headers}, unpacked, send)


def _error(status: int, code: str, detail: str) -> JSONResponse:
    return JSONResponse({"detail": detail, "code": code}, status_code=status)
