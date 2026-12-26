"""Delivery of events to subscriptions: webhooks (:mod:`app.services.webhooks`) and plain-text e-mail.

Each delivery is one job (``deliver_notification``: subscription id, event id, delivery id): the body is built when
it is sent, with the subscription and the settings as they are then (a deleted or disabled subscription gets
nothing). A failed delivery raises and the queue retries it with backoff. The job's delivery row
(:class:`~app.models.Delivery`) becomes ``delivered``, or ``skipped`` when the subscription is gone or disabled or no
SMTP host is configured.

E-mail goes through the SMTP server of the instance settings (UI, ``/api/v1/settings`` or the ``LEUCHTFEUER_SMTP_*``
variables). A mail carries the summary, the handoff and the link to the problem's page; the subject only the project
and the summary. A personal subscription (``user_id`` set) mails its owner's current e-mail address, and nothing
while the owner is disabled, has no address or no longer sees the project.
"""

from __future__ import annotations

import logging
import smtplib
import ssl
import uuid
from email.message import EmailMessage
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.core import crypto
from app.core.db import utcnow
from app.models import Delivery, Event, Subscription
from app.services import instance_settings, problems, webhooks

log = logging.getLogger(__name__)

JOB = problems.DELIVERY_JOB
ATTEMPTS = problems.DELIVERY_ATTEMPTS
DeliveryFailed = webhooks.DeliveryFailed


def send_mail(s: instance_settings.Instance, to: list[str], subject: str, body: str) -> bool:
    """Send a plain-text e-mail through the SMTP server of the settings ``s``; False when no SMTP host is
    configured (nothing is sent)."""
    if not s.smtp_host or not to:
        log.info("mail not sent (no SMTP host configured)")
        return False
    msg = EmailMessage()
    msg["From"] = s.smtp_from
    msg["To"] = ", ".join(to)
    msg["Subject"] = " ".join(subject.split())[:200]
    msg.set_content(body)
    ctx = ssl.create_default_context()
    if s.smtp_port == 465 and not s.smtp_starttls:
        server: smtplib.SMTP = smtplib.SMTP_SSL(s.smtp_host, s.smtp_port, context=ctx, timeout=30)
    else:
        server = smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=30)
    with server:
        if s.smtp_starttls:
            server.starttls(context=ctx)
        if s.smtp_username:
            server.login(s.smtp_username, s.smtp_password)
        server.send_message(msg)
    return True


def mail_of(event: dict[str, Any]) -> tuple[str, str]:
    """Subject and body of an event's e-mail: summary, handoff and the problem's page, never the full prompt."""
    project = (event.get("project") or {}).get("name") or "?"
    subject = f"[Leuchtfeuer] {project}: {event.get('summary')}"
    lines = [
        str(event.get("summary") or ""),
        "",
        str(event.get("handoff") or ""),
        "",
    ]
    if event.get("url"):
        lines += ["Open:", str(event["url"]), ""]
    lines += [f"Event {event.get('id')} ({event.get('type')}), project {project}."]
    return subject, "\n".join(lines) + "\n"


def webhook_request(sub: Subscription, event: dict[str, Any], base: str) -> tuple[bytes, dict[str, str]]:
    headers = crypto.decrypt_json(sub.headers_enc) if sub.headers_enc else {}
    secret = crypto.decrypt(sub.secret_enc) if sub.secret_enc else None
    return webhooks.request_of(
        sub.format or "json",
        event,
        secret=secret,
        headers=headers,
        ref=sub.ref,
        prompt_url=problems.prompt_url(base, event["id"]),
    )


def _finish(db: Session, job: dict[str, Any], state: str) -> None:
    delivery = db.get(Delivery, uuid.UUID(job["delivery_id"])) if job.get("delivery_id") else None
    if delivery is not None:
        delivery.state = state
        delivery.finished_at = utcnow()


def deliver(db: Session, job: dict[str, Any], *, transport: httpx.BaseTransport | None = None) -> dict[str, Any]:
    """Deliver one event to one subscription; raises when it failed (the queue retries it)."""
    result = _deliver(db, job, transport=transport)
    _finish(db, job, "skipped" if "skipped" in result or result.get("sent") is False else "delivered")
    return result


def _deliver(db: Session, job: dict[str, Any], *, transport: httpx.BaseTransport | None = None) -> dict[str, Any]:
    sub = db.get(Subscription, uuid.UUID(job["subscription_id"]))
    event = db.get(Event, uuid.UUID(job["event_id"]))
    if sub is None or not sub.enabled:
        return {"skipped": "subscription deleted or disabled"}
    if event is None:
        return {"skipped": "event deleted"}
    base = problems.base_url(db)
    data = problems.payload(db, event, base)
    if sub.kind == "webhook":
        body, headers = webhook_request(sub, data, base)
        status = webhooks.send(sub.url or "", body, headers, transport=transport)
        return {"channel": "webhook", "status": status}
    if sub.kind == "email":
        subject, text = mail_of(data)
        to = problems.personal_recipient(db, sub, event.project_id) if sub.user_id else sub.email
        if not to:
            return {"skipped": "the owner has no e-mail address or no access to the project any more"}
        sent = send_mail(instance_settings.load(db), [to], subject, text)
        return {"channel": "email", "sent": sent}
    raise ValueError(f"unknown subscription kind {sub.kind!r}")
