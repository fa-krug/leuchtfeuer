"""Webhook requests: the target address rules, the body formats and the signed request itself.

Targets are configured by people who manage subscriptions, and may be private addresses (Home Assistant on the
LAN, a CI server in the same network). Never allowed: other schemes than http(s), loopback, link-local and
unspecified addresses, multicast, and the cloud metadata services. The rules are checked on every address the
host name resolves to *when the request is sent*, and the request goes to the checked address (TLS still verifies
the host name), so a DNS answer cannot redirect it in between. Redirects are not followed.

Formats:

* ``json``: the event payload as JSON (what Home Assistant's webhook trigger reads).
* ``github-dispatch``: the body of GitHub's ``repository_dispatch`` API: ``{"event_type": "leuchtfeuer.<type>",
  "client_payload": {...}}`` with at most 10 top-level keys in ``client_payload`` (GitHub's limit). The URL is
  ``https://api.github.com/repos/<owner>/<repo>/dispatches``, the token goes into a custom ``Authorization`` header.
* ``gitlab-trigger``: GitLab's pipeline trigger API (``POST /api/v4/projects/<id>/trigger/pipeline``), form encoded:
  ``token`` (the subscription's secret is the trigger token), ``ref`` and ``variables[LEUCHTFEUER_EVENT]``,
  ``variables[LEUCHTFEUER_EVENT_ID]``, ``variables[LEUCHTFEUER_PROMPT_URL]`` (the prompt in the API) and
  ``variables[LEUCHTFEUER_PROBLEM_URL]`` (the problem's page in the web UI).

``json`` and ``github-dispatch`` requests carry ``X-Leuchtfeuer-Signature: sha256=<hex>`` (HMAC-SHA256 of the exact
body with the subscription's secret, when it has one) and ``X-Leuchtfeuer-Event: <type>``.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import socket
from typing import Any
from urllib.parse import urlencode, urlsplit

import httpx

from app import __version__

FORMATS = ("json", "github-dispatch", "gitlab-trigger")
SIGNATURE_HEADER = "X-Leuchtfeuer-Signature"
EVENT_HEADER = "X-Leuchtfeuer-Event"
TIMEOUT = 15.0
#: GitHub accepts at most 10 top-level keys in ``client_payload``.
DISPATCH_KEYS = ("id", "type", "problem_id", "project", "repository", "branch", "commit", "summary", "prompt", "url")
#: A prompt in a ``repository_dispatch`` body is cut to this many characters (GitHub limits the body's size).
DISPATCH_PROMPT = 40_000
#: Headers a subscription cannot set: the request's own framing and Leuchtfeuer's headers.
RESERVED_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "content-type",
        "transfer-encoding",
        "connection",
        "upgrade",
        "te",
        "trailer",
        "proxy-authorization",
        "proxy-connection",
        "keep-alive",
        SIGNATURE_HEADER.lower(),
        EVENT_HEADER.lower(),
    }
)
_HEADER_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,100}$")
#: Cloud metadata services that are not link-local (AWS IPv6, Alibaba Cloud, Azure's wire server).
METADATA_ADDRESSES = frozenset(
    ipaddress.ip_address(a) for a in ("169.254.169.254", "fd00:ec2::254", "100.100.100.200", "168.63.129.16")
)


class UnsafeTarget(ValueError):
    """The webhook target is not allowed (scheme, address)."""


class DeliveryFailed(RuntimeError):
    """A webhook could not be delivered (refused, unreachable, or the target is not allowed)."""


# --- target rules ---------------------------------------------------------------------------------------------
def address_allowed(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Private addresses are allowed; loopback, link-local, unspecified, multicast and metadata addresses not."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return not (ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip in METADATA_ADDRESSES)


def check_url(url: str) -> tuple[str, str, int]:
    """``(scheme, host, port)`` of an allowed webhook URL; raises :class:`UnsafeTarget` otherwise. A host given as
    an address is checked here, a name when it is resolved (:func:`resolve_target`)."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise UnsafeTarget("not a valid URL") from exc
    if parts.scheme not in ("http", "https"):
        raise UnsafeTarget("only http and https URLs are allowed")
    if not parts.hostname:
        raise UnsafeTarget("the URL has no host")
    if parts.username or parts.password:
        raise UnsafeTarget("credentials in the URL are not allowed; use a custom header")
    host = parts.hostname
    if host.lower() == "localhost" or host.lower().endswith(".localhost"):
        raise UnsafeTarget("loopback addresses are not allowed")
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None and not address_allowed(literal):
        raise UnsafeTarget(f"the address {literal} is not allowed (loopback, link-local or metadata)")
    return parts.scheme, host, port or (443 if parts.scheme == "https" else 80)


def resolve(host: str, port: int) -> list[str]:
    """The addresses ``host`` resolves to (tests replace this)."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


def resolve_target(url: str) -> str:
    """The address to connect to for ``url``: every address of the host must be allowed."""
    _scheme, host, port = check_url(url)
    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            addresses = [ipaddress.ip_address(a.split("%", 1)[0]) for a in resolve(host, port)]
        except (OSError, ValueError) as exc:
            raise UnsafeTarget(f"the host {host} cannot be resolved") from exc
    if not addresses:
        raise UnsafeTarget(f"the host {host} cannot be resolved")
    refused = [str(a) for a in addresses if not address_allowed(a)]
    if refused:
        raise UnsafeTarget(f"the host {host} resolves to an address that is not allowed ({refused[0]})")
    return str(addresses[0])


def check_headers(headers: dict[str, str]) -> dict[str, str]:
    """Custom headers, validated: token names, single-line values, none of :data:`RESERVED_HEADERS`."""
    out: dict[str, str] = {}
    if len(headers) > 20:
        raise ValueError("at most 20 custom headers")
    for name, value in headers.items():
        if not _HEADER_NAME.match(name):
            raise ValueError(f"invalid header name {name!r}")
        if name.lower() in RESERVED_HEADERS:
            raise ValueError(f"the header {name} cannot be set")
        if not isinstance(value, str) or any(c in value for c in "\r\n\0") or len(value) > 4000:
            raise ValueError(f"invalid value for header {name}")
        out[name] = value
    return out


# --- bodies ---------------------------------------------------------------------------------------------------
def body_of(payload: dict[str, Any]) -> bytes:
    """The exact bytes of a JSON body (and what is signed): compact JSON, sorted keys, UTF-8."""
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False, sort_keys=True).encode()


def sign(secret: str, body: bytes) -> str:
    """The signature header value of ``body``: ``sha256=<hex HMAC-SHA256>``."""
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def verify(secret: str, body: bytes, signature: str) -> bool:
    """Whether ``signature`` (the header value) belongs to ``body``; constant time."""
    return hmac.compare_digest(sign(secret, body), signature or "")


def dispatch_payload(event: dict[str, Any]) -> dict[str, Any]:
    """The ``repository_dispatch`` body of an event."""
    client = {k: event.get(k) for k in DISPATCH_KEYS}
    prompt = str(client.get("prompt") or "")
    if len(prompt) > DISPATCH_PROMPT:
        client["prompt"] = (
            prompt[:DISPATCH_PROMPT] + f"\n\n[... cut; run `leuchtfeuer prompt {event.get('id')}` for the full text]"
        )
    return {"event_type": f"leuchtfeuer.{event.get('type')}", "client_payload": client}


def gitlab_form(event: dict[str, Any], *, token: str, ref: str, prompt_url: str) -> dict[str, str]:
    """The form fields of GitLab's pipeline trigger API for an event."""
    return {
        "token": token,
        "ref": ref,
        "variables[LEUCHTFEUER_EVENT]": str(event.get("type") or ""),
        "variables[LEUCHTFEUER_EVENT_ID]": str(event.get("id") or ""),
        "variables[LEUCHTFEUER_PROMPT_URL]": prompt_url,
        "variables[LEUCHTFEUER_PROBLEM_URL]": str(event.get("url") or ""),
    }


def request_of(
    fmt: str,
    event: dict[str, Any],
    *,
    secret: str | None,
    headers: dict[str, str],
    ref: str | None,
    prompt_url: str,
) -> tuple[bytes, dict[str, str]]:
    """Body and headers of the request for ``event`` in format ``fmt``."""
    out = {"User-Agent": f"Leuchtfeuer/{__version__}", **headers, EVENT_HEADER: str(event.get("type") or "")}
    if fmt == "gitlab-trigger":
        body = urlencode(gitlab_form(event, token=secret or "", ref=ref or "main", prompt_url=prompt_url)).encode()
        out["Content-Type"] = "application/x-www-form-urlencoded"
        return body, out
    if fmt == "github-dispatch":
        body = body_of(dispatch_payload(event))
        out.setdefault("Accept", "application/vnd.github+json")
    else:
        body = body_of(event)
    out["Content-Type"] = "application/json"
    if secret:
        out[SIGNATURE_HEADER] = sign(secret, body)
    return body, out


# --- sending --------------------------------------------------------------------------------------------------
def send(url: str, body: bytes, headers: dict[str, str], *, transport: httpx.BaseTransport | None = None) -> int:
    """POST ``body`` to ``url`` at its checked address; returns the status, raises :class:`DeliveryFailed`."""
    try:
        address = resolve_target(url)
    except UnsafeTarget as exc:
        raise DeliveryFailed(f"webhook target refused: {exc}") from exc
    parts = urlsplit(url)
    host = parts.hostname or ""
    netloc = f"[{address}]" if ":" in address else address
    if parts.port:
        netloc += f":{parts.port}"
    pinned = parts._replace(netloc=netloc).geturl()
    host_header = f"[{host}]" if ":" in host else host
    if parts.port:
        host_header += f":{parts.port}"
    extensions = {"sni_hostname": host} if parts.scheme == "https" else {}
    try:
        with httpx.Client(timeout=TIMEOUT, transport=transport, follow_redirects=False, trust_env=False) as client:
            request = client.build_request(
                "POST", pinned, content=body, headers={**headers, "Host": host_header}, extensions=extensions
            )
            response = client.send(request)
    except httpx.HTTPError as exc:
        raise DeliveryFailed(f"webhook not reachable: {type(exc).__name__}") from exc
    if response.status_code >= 300:
        raise DeliveryFailed(f"webhook answered {response.status_code}")
    return response.status_code
