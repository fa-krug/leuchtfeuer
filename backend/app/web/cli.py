"""The browser side of ``leuchtfeuer login``: ``/cli/login`` (loopback with PKCE) and ``/cli/device`` (device
code). Both need a session (the login page comes first, then the forced password change) and an explicit Allow."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse, Response

from app.auth.deps import DbDep
from app.core.errors import ApiError
from app.services import audit, cli_login
from app.web.ui import CSP, UserDep, redirect, render

router = APIRouter(prefix="/cli", include_in_schema=False)


def _csp_for(redirect_uri: str) -> str:
    """The page's CSP lets its form end at the CLI's loopback address (browsers check redirects of form posts
    against ``form-action``)."""
    return CSP.replace("form-action 'self'", f"form-action 'self' {cli_login.origin_of(redirect_uri)}")


@router.get("/login")
def login_page(
    request: Request,
    principal: UserDep,
    redirect_uri: str = "",
    state: str = "",
    code_challenge: str = "",
    code_challenge_method: str = "",
    name: str = "cli",
) -> Response:
    """Ask the user to allow the CLI on ``name``. Invalid parameters never redirect anywhere."""
    try:
        cli_login.check_request(redirect_uri, state, code_challenge, code_challenge_method, name)
    except ApiError as exc:
        return render(request, "error.html", principal, status=400, title="Invalid login request", message=exc.detail)
    response = render(
        request,
        "cli_login.html",
        principal,
        redirect_uri=redirect_uri,
        state=state,
        code_challenge=code_challenge,
        name=name.strip(),
    )
    response.headers["Content-Security-Policy"] = _csp_for(redirect_uri)
    return response


@router.post("/login")
def decide_login(
    request: Request,
    db: DbDep,
    principal: UserDep,
    decision: Annotated[str, Form(pattern="^(allow|deny)$")],
    redirect_uri: Annotated[str, Form(max_length=500)] = "",
    state: Annotated[str, Form(max_length=200)] = "",
    code_challenge: Annotated[str, Form(max_length=128)] = "",
    name: Annotated[str, Form(max_length=200)] = "cli",
) -> Response:
    """Allow: back to the CLI with a one-time code; Deny: back with ``error=access_denied``."""
    try:
        cli_login.check_request(redirect_uri, state, code_challenge, "S256", name)
    except ApiError as exc:
        return render(request, "error.html", principal, status=400, title="Invalid login request", message=exc.detail)
    assert principal.user is not None
    if decision == "deny":
        target = cli_login.deny_url(redirect_uri, state)
    else:
        target = cli_login.allow(
            db, principal.user, redirect_uri=redirect_uri, state=state, code_challenge=code_challenge, name=name
        )
        audit.record(
            db,
            "cli_login.allowed",
            by=principal.by,
            object_type="user",
            object_id=principal.user.id,
            after={"name": name.strip(), "via": "browser login"},
        )
    return RedirectResponse(target, status_code=302, headers={"Cache-Control": "no-store"})


@router.get("/device")
def device_page(request: Request, db: DbDep, principal: UserDep, code: str = "") -> Response:
    """Enter (or confirm) the code the CLI shows."""
    grant = cli_login.pending_device(db, code) if code else None
    return render(
        request,
        "cli_device.html",
        principal,
        grant=grant,
        code=cli_login.format_user_code(grant.user_code) if grant and grant.user_code else code,
        unknown=bool(code) and grant is None,
    )


@router.post("/device")
def decide_device(
    request: Request,
    db: DbDep,
    principal: UserDep,
    user_code: Annotated[str, Form(max_length=20)],
    decision: Annotated[str, Form(pattern="^(allow|deny)$")],
) -> Response:
    grant = cli_login.pending_device(db, user_code)
    if grant is None:
        return redirect(request, "/cli/device", error="This code is unknown, expired or already used.")
    assert principal.user is not None
    cli_login.decide_device(grant, principal.user, allowed=decision == "allow")
    if decision == "deny":
        return redirect(request, "/cli/device", ok=f"Denied. The CLI on {grant.name} gets no access.")
    audit.record(
        db,
        "cli_login.allowed",
        by=principal.by,
        object_type="user",
        object_id=principal.user.id,
        after={"name": grant.name, "via": "device code"},
    )
    return redirect(request, "/", ok=f"Allowed. The CLI on {grant.name} is logged in as {principal.user.username}.")
