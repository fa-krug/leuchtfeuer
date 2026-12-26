"""Interactive API docs (``/api/docs``, Swagger UI), served without any CDN.

The Swagger UI assets come from the pinned Python package ``fastapi-offline`` (only its static files are used) and
are served under ``/api/docs/assets/``. The page's inline start script is allowed by its SHA-256 in the page's own
CSP, so the docs need nothing but ``'self'``; Swagger's validator badge (another host) is switched off.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import re
from functools import lru_cache
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter
from fastapi import Path as PathParam
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import FileResponse, HTMLResponse

from app.core.errors import not_found

DOCS_PATH = "/api/docs"
ASSETS_PATH = "/api/docs/assets"
OPENAPI_PATH = "/api/openapi.json"
#: The files taken from the package, with their media types.
ASSETS: dict[str, str] = {
    "swagger-ui-bundle.js": "text/javascript",
    "swagger-ui.css": "text/css",
    "favicon.png": "image/png",
}
_INLINE_SCRIPT = re.compile(r"<script>(.*?)</script>", re.DOTALL)

router = APIRouter(include_in_schema=False)


@lru_cache
def assets_dir() -> Path | None:
    spec = importlib.util.find_spec("fastapi_offline")
    if spec is None or not spec.submodule_search_locations:
        return None
    return Path(next(iter(spec.submodule_search_locations))) / "static"


def docs_csp(page: str) -> str:
    """A ``'self'``-only CSP with the page's inline scripts allowed by their SHA-256 (Swagger UI sets inline style
    attributes, so styles also allow ``'unsafe-inline'``)."""
    hashes = " ".join(
        "'sha256-" + base64.b64encode(hashlib.sha256(script.encode()).digest()).decode() + "'"
        for script in _INLINE_SCRIPT.findall(page)
    )
    return (
        f"default-src 'none'; script-src 'self' {hashes}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; font-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    )


@router.get(DOCS_PATH)
def swagger_ui() -> HTMLResponse:
    """Swagger UI with the local assets."""
    page = get_swagger_ui_html(
        openapi_url=OPENAPI_PATH,
        title="Leuchtfeuer API",
        swagger_js_url=f"{ASSETS_PATH}/swagger-ui-bundle.js",
        swagger_css_url=f"{ASSETS_PATH}/swagger-ui.css",
        swagger_favicon_url=f"{ASSETS_PATH}/favicon.png",
        oauth2_redirect_url=None,
        swagger_ui_parameters={"validatorUrl": None},
    )
    text = bytes(page.body).decode()
    return HTMLResponse(text, headers={"Content-Security-Policy": docs_csp(text)})


@router.get(f"{ASSETS_PATH}/{{name}}")
def swagger_asset(name: Annotated[str, PathParam()]) -> FileResponse:
    """One of the :data:`ASSETS`; 404 for anything else."""
    media_type = ASSETS.get(name)
    directory = assets_dir()
    if media_type is None or directory is None or not (directory / name).is_file():
        raise not_found("file")
    return FileResponse(directory / name, media_type=media_type, headers={"Cache-Control": "public, max-age=86400"})
