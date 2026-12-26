"""FastAPI application: the API under /api, OTLP log ingest at /v1/logs and the web UI's pages (:mod:`app.web`)."""

from __future__ import annotations

import logging
import os
from typing import Any

from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse, Response
from sqlalchemy import text
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

from app import __version__
from app.api import (
    admin,
    auth,
    ci,
    dependency_holds,
    docs,
    downloads,
    events,
    findings,
    otlp,
    projects,
    releases,
    settings,
    subscriptions,
    tokens,
    users,
)
from app.auth.deps import csrf_protect, set_session_cookie
from app.core.db import get_engine
from app.core.errors import ApiError
from app.core.gzipbody import GzipRequestBody
from app.web import install as install_web
from app.web import ui

log = logging.getLogger("leuchtfeuer")

# The API serves JSON and files only. The interactive docs (/api/docs) set their own CSP, which allows only their own
# assets (and inline code by hash); the web UI's pages set theirs (app/web/ui.py).
CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"


class SecurityHeaders(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        renewed = getattr(request.state, "renew_session", None)
        if renewed:
            # The session's expiry moved (30 days after its last use): the cookie follows.
            set_session_cookie(response, request, renewed)
        h = response.headers
        h.setdefault("Content-Security-Policy", CSP)
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
        h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        if request.url.scheme == "https":
            h.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if request.url.path.startswith("/api/"):
            h.setdefault("Cache-Control", "no-store")
        return response


def _error(status: int, code: str, detail: Any) -> JSONResponse:
    """The error body: ``{"detail": <English message>, "code": <machine code>}``."""
    return JSONResponse({"detail": detail, "code": code}, status_code=status)


def create_app() -> FastAPI:
    app = FastAPI(
        title="Leuchtfeuer API",
        version=__version__,
        description="Self-hosted code quality and security platform. See docs/api.md for conventions.",
        docs_url=None,
        redoc_url=None,
        openapi_url="/api/openapi.json",
        # Unsafe requests authenticated by the session cookie need its CSRF token (app/auth/deps.py).
        dependencies=[Depends(csrf_protect)],
    )
    app.add_middleware(GzipRequestBody)
    app.add_middleware(SecurityHeaders)

    # Errors of the web UI's pages answer as pages, everything else as JSON.
    @app.exception_handler(ApiError)
    async def _api_error(request: Request, exc: ApiError) -> Response:
        if ui.is_page(request):
            return ui.error_page(request, exc.status_code, str(exc.detail))
        return _error(exc.status_code, exc.code, exc.detail)

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException) -> Response:
        if ui.is_page(request):
            return ui.error_page(request, exc.status_code, str(exc.detail))
        return _error(
            exc.status_code,
            {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "error"),
            exc.detail,
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError) -> Response:
        errors = [{"loc": list(e.get("loc", [])), "msg": e.get("msg", "")} for e in exc.errors()]
        if ui.is_page(request):
            first = errors[0] if errors else {"loc": [], "msg": "invalid input"}
            field = ".".join(str(p) for p in first["loc"][1:])
            return ui.error_page(request, 422, f"{field}: {first['msg']}" if field else str(first["msg"]))
        return JSONResponse({"detail": errors, "code": "validation_error"}, status_code=422)

    for r in (
        auth.router,
        tokens.router,
        users.router,
        settings.router,
        admin.router,
        projects.router,
        dependency_holds.router,
        findings.router,
        releases.router,
        ci.router,
        downloads.router,
        events.router,
        events.problems_router,
        subscriptions.router,
    ):
        app.include_router(r, prefix="/api/v1")
    app.include_router(docs.router)
    app.include_router(otlp.router)
    app.include_router(auth.forms)
    install_web(app)

    @app.get("/api/health", tags=["system"])
    def health() -> dict[str, str]:
        # revision = git commit the image was built from; deployment pipelines verify it after a rollout.
        return {"status": "ok", "version": __version__, "revision": os.environ.get("LEUCHTFEUER_REVISION", "unknown")}

    @app.get("/api/ready", tags=["system"])
    def ready() -> JSONResponse:
        try:
            with get_engine().connect() as conn:
                rev = conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
        except Exception as exc:  # noqa: BLE001
            return JSONResponse({"status": "unavailable", "detail": str(exc)[:200]}, status_code=503)
        return JSONResponse({"status": "ready", "migration": rev})

    @app.api_route("/api/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], include_in_schema=False)
    def api_not_found(path: str) -> JSONResponse:
        return _error(404, "not_found", f"/api/{path} does not exist")

    def custom_openapi() -> dict[str, Any]:
        if app.openapi_schema:
            return app.openapi_schema
        schema = get_openapi(title=app.title, version=app.version, description=app.description, routes=app.routes)
        from app.services.ingest import ScanUpload

        # Bodies read by hand (gzip allowed) have no parameter FastAPI could derive their schema from.
        for model in (ScanUpload,):
            defs = model.model_json_schema(ref_template="#/components/schemas/{model}")
            for name, d in defs.pop("$defs", {}).items():
                schema["components"]["schemas"].setdefault(name, d)
            schema["components"]["schemas"][model.__name__] = defs
        app.openapi_schema = schema
        return schema

    app.openapi = custom_openapi  # type: ignore[method-assign]
    return app
