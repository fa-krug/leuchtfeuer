"""The web UI's plumbing: templates, the logged-in user, flash messages, errors as pages, the pages' headers.

Pages are rendered on the server (Jinja2, autoescaped) and call the API's functions and the services, so the UI
follows exactly the API's rules (access, validation, audit). Every page needs a session; a user who must change the
password is sent to ``/password`` first. Form posts carry the session's CSRF token (checked app-wide by
:func:`app.auth.deps.csrf_protect`) and answer with a redirect and a one-time flash message.

Every page of a logged-in user gets the number of open problems they see (the badge of the Inbox link); the overview
of an admin gets the first-run checklist until every step is done or an admin confirms the setup.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import quote, unquote, urlsplit

from fastapi import Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from jinja2 import Environment, FileSystemLoader, select_autoescape
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session, object_session

from app import __version__
from app.auth import access
from app.auth.deps import CSRF_FIELD, DbDep, Principal, authenticate, csrf_token_for, session_cookie
from app.core.catalog import KPI_LABELS, KPI_SHORT, KPIS
from app.core.errors import ApiError
from app.models import Problem, Project, Repository, Scan, User
from app.services import instance_settings

HERE = Path(__file__).parent
STATIC_DIR = HERE / "static"
FLASH_COOKIE = "lf_flash"
#: Paths that are no pages: their errors stay JSON.
NOT_PAGES = ("/api/", "/v1/", "/static/")

#: The pages' CSP: everything from this origin only, no inline script or style.
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
    "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
PAGE_HEADERS = {
    "Content-Security-Policy": CSP,
    "Cache-Control": "no-store",
    "Referrer-Policy": "same-origin",
    "X-Robots-Tag": "noindex, nofollow",
}


# --- formatting ---------------------------------------------------------------------------------------------
def short(value: Any) -> str:
    """The 8-character short id the CLI accepts too."""
    return str(value)[:8] if value else ""


def when(value: datetime | date | None) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M UTC")
    return value.isoformat()


def iso(value: datetime | None) -> str:
    return value.isoformat() if value else ""


def label(value: Any) -> str:
    """``false_positive`` → ``false positive``."""
    return str(value or "").replace("_", " ")


templates = Environment(
    loader=FileSystemLoader(HERE / "templates"),
    autoescape=select_autoescape(default=True, default_for_string=True),
    trim_blocks=True,
    lstrip_blocks=True,
)
templates.filters.update(short=short, when=when, iso=iso, label=label)
templates.globals.update(
    version=__version__, kpis=KPIS, kpi_labels=KPI_LABELS, kpi_short=KPI_SHORT, csrf_field=CSRF_FIELD
)


# --- the logged-in user -------------------------------------------------------------------------------------
class Redirect(Exception):
    """Raised by dependencies to answer with a redirect (to the login or the password change)."""

    def __init__(self, url: str):
        super().__init__(url)
        self.url = url


def _here(request: Request) -> str:
    path = request.url.path
    return path + (f"?{request.url.query}" if request.url.query else "")


def optional_user(request: Request, db: DbDep) -> Principal | None:
    """The user of the request's session, or None. Pages accept sessions only (no bearer tokens)."""
    if request.headers.get("authorization"):
        return None
    principal = authenticate(request, db)
    if principal is None or principal.kind != "session" or principal.user is None:
        return None
    return principal


def page_user(request: Request, db: DbDep) -> Principal:
    """The logged-in user; else to the login (and back here afterwards). A user who must change the password goes
    to ``/password`` first (and back here afterwards, e.g. to a pending CLI login)."""
    principal = optional_user(request, db)
    if principal is None:
        raise Redirect("/login?next=" + quote(_here(request), safe="/"))
    assert principal.user is not None
    if principal.user.must_change_password and request.url.path != "/password":
        here = _here(request)
        raise Redirect("/password" + ("?next=" + quote(here, safe="/") if here != "/" else ""))
    return principal


def admin_user(principal: Annotated[Principal, Depends(page_user)]) -> Principal:
    if not principal.is_admin:
        raise ApiError(403, "admin_required", "This page is for admins.")
    return principal


UserDep = Annotated[Principal, Depends(page_user)]
AdminUserDep = Annotated[Principal, Depends(admin_user)]
MaybeUserDep = Annotated[Principal | None, Depends(optional_user)]


# --- what every page shows -----------------------------------------------------------------------------------
def open_problem_count(db: Session, principal: Principal) -> int:
    """The open problems of the projects the user sees (what the inbox lists): one count query."""
    q = select(func.count(Problem.id)).where(Problem.state == "open", Problem.last_event_id.is_not(None))
    if (visible := access.project_condition(db, principal, Problem.project_id)) is not None:
        q = q.where(visible)
    return int(db.scalar(q) or 0)


@dataclass(frozen=True)
class Step:
    """One step of the first-run checklist."""

    title: str
    href: str
    hint: str
    done: bool
    optional: bool = False


#: Placeholder hosts of documentation examples: a public URL there is not configured yet.
_EXAMPLE_HOST = re.compile(r"(^|\.)example\.(com|org|net)$")


def first_run_steps(db: Session, request: Request) -> list[Step] | None:
    """The admin's first-run checklist, or None when every step is done or an admin confirmed the setup."""
    if instance_settings.setup_finished(db):
        return None
    inst = instance_settings.load(db)
    host = (urlsplit(inst.public_url).hostname or "").lower() if inst.public_url else ""
    project_id = db.scalar(select(Project.id).order_by(Project.created_at).limit(1))
    repo_id = db.scalar(select(Repository.id).order_by(Repository.created_at).limit(1))
    scanned = db.scalar(select(Scan.id).limit(1)) is not None
    if project_id is None:
        repo_href = "/projects/new"
    elif repo_id is None:
        repo_href = f"/projects/{project_id}/repositories/new"
    else:
        repo_href = f"/repositories/{repo_id}"
    steps = [
        Step(
            "Set the public URL",
            "/admin/settings",
            "Links in notifications and the CLI's install command use it. Without it they use the address of the"
            f" request ({instance_settings.request_origin(request)}).",
            bool(host) and not _EXAMPLE_HOST.search(host),
        ),
        Step(
            "Configure e-mail (SMTP)",
            "/admin/settings",
            "Needed for e-mail notifications; send a test mail on the settings page.",
            inst.mail_configured,
            optional=True,
        ),
        Step(
            "Add the people who use Leuchtfeuer",
            "/admin/users",
            "Each person gets a user; make them members of their projects.",
            int(db.scalar(select(func.count(User.id))) or 0) > 1,
            optional=True,
        ),
        Step(
            "Add the first project",
            "/projects/new",
            "A project groups the repositories of one product or service.",
            project_id is not None,
        ),
        Step(
            "Add a repository and run its pipeline",
            repo_href,
            "Commit the CI file and set the CI token: the first pipeline uploads the first scan.",
            scanned,
        ),
    ]
    return None if all(s.done for s in steps) else steps


def _page_extras(request: Request, template: str, principal: Principal | None) -> dict[str, Any]:
    """The inbox badge for every logged-in page and the first-run checklist of an admin's overview. The queries run
    in the request's session (the one the user was loaded with)."""
    db = object_session(principal.user) if principal and principal.user else None
    if principal is None or db is None:
        return {}
    extras: dict[str, Any] = {"open_problems": open_problem_count(db, principal)}
    if template == "overview.html" and principal.is_admin:
        extras["first_run"] = first_run_steps(db, request)
    return extras


# --- rendering ----------------------------------------------------------------------------------------------
def _flash(request: Request) -> dict[str, str] | None:
    raw = request.cookies.get(FLASH_COOKIE)
    if not raw:
        return None
    kind, _, text = unquote(raw).partition(":")
    if kind not in ("ok", "error") or not text:
        return None
    return {"kind": kind, "text": text[:300]}


def render(
    request: Request,
    template: str,
    principal: Principal | None,
    *,
    status: int = 200,
    section: str = "",
    **context: Any,
) -> HTMLResponse:
    """A page: the template with the user, the CSRF token and the pending flash message (shown once)."""
    flash = _flash(request)
    raw = session_cookie(request)
    extras = _page_extras(request, template, principal)
    html = templates.get_template(template).render(
        request=request,
        me=principal.user if principal else None,
        principal=principal,
        csrf=csrf_token_for(raw) if raw and principal else "",
        flash=flash,
        section=section,
        path=request.url.path,
        **{**extras, **context},
    )
    response = HTMLResponse(html, status_code=status, headers=PAGE_HEADERS)
    if flash:
        response.delete_cookie(FLASH_COOKIE, path="/")
    return response


def redirect(request: Request, url: str, *, ok: str | None = None, error: str | None = None) -> RedirectResponse:
    """303 to ``url`` (a path of this server) with a flash message for the next page."""
    response = RedirectResponse(url, status_code=303, headers={"Cache-Control": "no-store"})
    message = ("error:" + error) if error else ("ok:" + ok) if ok else None
    if message:
        response.set_cookie(
            FLASH_COOKIE,
            quote(message[:300]),
            max_age=120,
            path="/",
            secure=request.url.scheme == "https",
            httponly=True,
            samesite="lax",
        )
    return response


#: Errors a form shows as a message; others (404, missing role) answer as pages.
_PAGE_ERRORS = {"not_found", "project_role_required", "admin_required", "csrf_failed"}


def validation_message(exc: ValidationError) -> str:
    first = exc.errors()[0] if exc.errors() else {}
    where = ".".join(str(p) for p in first.get("loc", ()) if not isinstance(p, int))
    message = str(first.get("msg", "invalid value"))
    return f"{label(where)}: {message}" if where else message


def attempt[T](db: DbDep, action: Callable[[], T]) -> tuple[T | None, str | None]:
    """Run a change through the API's functions: ``(result, None)``, or ``(None, message)`` with the change rolled
    back. A missing object or role is raised (a 404 or 403 page), everything else becomes a message."""
    try:
        return action(), None
    except ApiError as exc:
        db.rollback()
        if exc.code in _PAGE_ERRORS:
            raise
        return None, str(exc.detail)
    except ValidationError as exc:
        db.rollback()
        return None, validation_message(exc)


def parse_uuid(value: str | None) -> uuid.UUID | None:
    try:
        return uuid.UUID(value) if value else None
    except ValueError:
        return None


# --- errors as pages ----------------------------------------------------------------------------------------
def is_page(request: Request) -> bool:
    path = request.url.path
    return not path.startswith(NOT_PAGES) and path not in ("/api", "/v1")


_TITLES = {401: "Log in", 403: "Not allowed", 404: "Not found", 405: "Not allowed", 422: "Invalid input"}


def error_page(request: Request, status: int, message: str) -> Response:
    title = _TITLES.get(status, "Something went wrong")
    if status == 404:
        message = "This page does not exist, or you have no access to it."
    return render(request, "error.html", None, status=status, title=title, message=message)


def redirect_for(exc: Redirect) -> RedirectResponse:
    return RedirectResponse(exc.url, status_code=303, headers={"Cache-Control": "no-store"})
