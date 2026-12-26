"""The web UI: server-rendered pages on the API's functions (see :mod:`app.web.ui`)."""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from app.api import downloads
from app.web import account, admin, cli, problems, projects, subscriptions
from app.web.ui import STATIC_DIR, Redirect, redirect_for


def install(app: FastAPI) -> None:
    """Add the pages, their static files, the CLI installer (``/install.sh``, linked from the profile page) and the
    redirect to the login."""
    for module in (account, projects, problems, subscriptions, admin, cli):
        app.include_router(module.router)
    app.include_router(downloads.installer)
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.exception_handler(Redirect)
    async def _redirect(_: Request, exc: Redirect) -> RedirectResponse:
        return redirect_for(exc)
