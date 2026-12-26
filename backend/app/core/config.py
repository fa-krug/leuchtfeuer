"""Process configuration.

Required: ``DATABASE_URL`` and ``LEUCHTFEUER_SECRET_KEY`` (a random value of at least 16 characters, never the
``change-me`` of the example files). Optional for automation: ``LEUCHTFEUER_ADMIN_TOKEN`` (an API token that acts as
the bootstrap admin user), ``LEUCHTFEUER_ADMIN_USERNAME`` / ``LEUCHTFEUER_ADMIN_PASSWORD`` (the bootstrap admin user's
name and password). An invalid configuration ends the start with one line per variable (:class:`ConfigError`, never
a value); a likely wrong one (an example public URL) logs a warning.

The instance settings (public URL, SMTP, notification cooldown, image and download mirrors) live in the database and
are edited in the UI or through ``/api/v1/settings``; each one can also be set here, with its variable below. A set
(non-empty) variable wins and the setting is then managed by the environment (read-only in the UI and the API):
:mod:`app.services.instance_settings` layers environment, database and default.
"""

from __future__ import annotations

import logging
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import Field, ValidationError, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

log = logging.getLogger("leuchtfeuer.config")

PACKAGE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = PACKAGE_DIR / "data"
# Mirrors end up unquoted in the shell lines of generated pipelines, so nothing else is allowed.
_IMAGE_MIRROR = re.compile(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[0-9]{1,5})?(?:/[a-z0-9._-]+)*")
_DOWNLOAD_MIRROR = re.compile(
    r"https://[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~+-]+)*"
)
#: User names: letters, digits and ``. _ @ -``, 1 to 100 characters, starting with a letter or digit.
USERNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,99}")
#: The instance settings that the environment can manage (field names of :class:`Settings`).
INSTANCE_KEYS = (
    "public_url",
    "smtp_host",
    "smtp_port",
    "smtp_username",
    "smtp_password",
    "smtp_from",
    "smtp_starttls",
    "notify_cooldown_hours",
    "image_mirror",
    "download_mirror",
)
#: The shortest secret key accepted (``openssl rand -hex 32`` gives 64 characters).
SECRET_KEY_MIN_LENGTH = 16
#: Placeholders of the example files (``change-me``), found case-insensitively anywhere in a value.
PLACEHOLDERS = ("change-me", "change_me", "changeme")
#: Documentation domains (RFC 2606): a public URL there is a copied example, not the server's address.
EXAMPLE_DOMAINS = ("example.com", "example.org", "example.net")


def check_public_url(v: str) -> str:
    v = v.strip().rstrip("/")
    if v and not v.startswith(("http://", "https://")):
        raise ValueError("the public URL must be an http(s) URL")
    return v


def check_image_mirror(v: str) -> str:
    v = v.strip().rstrip("/")
    if v and not _IMAGE_MIRROR.fullmatch(v):
        raise ValueError("the image mirror must be a registry prefix like registry.internal/mirror")
    return v


def check_download_mirror(v: str) -> str:
    v = v.strip().rstrip("/")
    if v and not _DOWNLOAD_MIRROR.fullmatch(v):
        raise ValueError("the download mirror must be an https URL prefix without query or fragment")
    return v


class Settings(BaseSettings):
    # An empty variable counts as unset (compose passes unset optional variables as empty strings).
    model_config = SettingsConfigDict(env_prefix="", extra="ignore", case_sensitive=False, env_ignore_empty=True)

    database_url: str = Field(alias="DATABASE_URL")
    secret_key: str = Field(alias="LEUCHTFEUER_SECRET_KEY", repr=False)
    # Optional, for key rotation: comma separated list of previous secret keys.
    previous_secret_keys: str = Field(default="", alias="LEUCHTFEUER_PREVIOUS_SECRET_KEYS", repr=False)
    # CLI binaries (cli/leuchtfeuer-<os>-<arch>) and rules (rules/opengrep) served to CI pipelines.
    downloads_dir: Path = Field(default=PACKAGE_DIR.parent / "downloads", alias="LEUCHTFEUER_DOWNLOADS_DIR")
    host: str = Field(default="0.0.0.0", alias="LEUCHTFEUER_HOST")  # noqa: S104
    port: int = Field(default=8000, alias="LEUCHTFEUER_PORT")
    log_level: str = Field(default="info", alias="LEUCHTFEUER_LOG_LEVEL")
    # Proxies whose X-Forwarded-* headers are trusted (client IP for rate limiting and audit, https detection).
    # Default: only a reverse proxy on the same host. Set to "*" only when the app is reachable solely via the proxy.
    forwarded_allow_ips: str = Field(default="127.0.0.1", alias="LEUCHTFEUER_FORWARDED_ALLOW_IPS")
    # An API token for automation that acts as the bootstrap admin user (full access, recorded as "admin" in the audit
    # log); requests are compared with its hash in constant time, it is never stored.
    admin_token: str = Field(default="", alias="LEUCHTFEUER_ADMIN_TOKEN", repr=False)
    # The bootstrap admin user, created when no user exists. With a password it gets that password and no forced
    # change, and its password follows this variable at every start; without one it starts as admin / admin and
    # must change the password at the first login.
    admin_username: str = Field(default="admin", alias="LEUCHTFEUER_ADMIN_USERNAME", min_length=1, max_length=100)
    admin_password: str = Field(default="", alias="LEUCHTFEUER_ADMIN_PASSWORD", repr=False)

    # --- instance settings: optional overrides of the database values (see the module docstring) ---------------
    # Where clients reach this server (https://leuchtfeuer.example.com): problem links in notifications and the CI
    # files. Unset (here and in the database): the address of the request, or the last one seen in the web UI.
    public_url: str = Field(default="", alias="LEUCHTFEUER_PUBLIC_URL")
    # E-mail notifications (plain text). No host: e-mails are not sent.
    smtp_host: str = Field(default="", alias="LEUCHTFEUER_SMTP_HOST")
    smtp_port: int = Field(default=587, alias="LEUCHTFEUER_SMTP_PORT")
    smtp_username: str = Field(default="", alias="LEUCHTFEUER_SMTP_USERNAME")
    smtp_password: str = Field(default="", alias="LEUCHTFEUER_SMTP_PASSWORD", repr=False)
    smtp_from: str = Field(default="leuchtfeuer@localhost", alias="LEUCHTFEUER_SMTP_FROM")
    # STARTTLS on a plain connection (port 587); off: port 465 uses implicit TLS, any other port none.
    smtp_starttls: bool = Field(default=True, alias="LEUCHTFEUER_SMTP_STARTTLS")
    # Generated pipelines: a registry prefix every image is pulled through (registry.internal/mirror: Docker Hub
    # images as <mirror>/<namespace>/<name>, others as <mirror>/<registry host>/<path>), e.g. a pull-through cache
    # against the public registries' rate limits. Empty: the public registries.
    image_mirror: str = Field(default="", alias="LEUCHTFEUER_IMAGE_MIRROR")
    # Generated pipelines: an https URL prefix that replaces https://github.com in the steps' release downloads
    # (Opengrep's binary); the steps' sha256 checks stay. Empty: GitHub.
    download_mirror: str = Field(default="", alias="LEUCHTFEUER_DOWNLOAD_MIRROR")
    # Notifications: a problem raised again within this many hours of a delivery of the same problem to the same
    # subscription is not delivered there again (the event is still recorded). 0: every event is delivered.
    notify_cooldown_hours: float = Field(default=6, ge=0, alias="LEUCHTFEUER_NOTIFY_COOLDOWN_HOURS")

    @field_validator("database_url")
    @classmethod
    def _normalize_db_url(cls, v: str) -> str:
        # Accept plain postgres URLs and use the psycopg 3 driver.
        if v.startswith("postgres://"):
            v = "postgresql://" + v[len("postgres://") :]
        if v.startswith("postgresql://"):
            v = "postgresql+psycopg://" + v[len("postgresql://") :]
        return v

    @field_validator("secret_key")
    @classmethod
    def _secret_key(cls, v: str) -> str:
        # The messages never contain the value: the error ends up in the logs of the failed start. The checks look
        # at the value without surrounding whitespace, but it is kept byte for byte: the encryption and MAC keys are
        # derived from it, so a trailing newline (a secret mounted from a file) must stay what it always was.
        key = v.strip()
        if any(p in key.lower() for p in PLACEHOLDERS):
            raise ValueError("is still the placeholder of the example file: set a random value (openssl rand -hex 32)")
        if len(key) < SECRET_KEY_MIN_LENGTH:
            raise ValueError(
                f"is shorter than {SECRET_KEY_MIN_LENGTH} characters: set a random value (openssl rand -hex 32)"
            )
        return v

    @field_validator("admin_username")
    @classmethod
    def _admin_username(cls, v: str) -> str:
        v = v.strip()
        if not USERNAME.fullmatch(v):
            raise ValueError("LEUCHTFEUER_ADMIN_USERNAME may contain letters, digits and . _ @ - only")
        return v

    @field_validator("public_url")
    @classmethod
    def _public_url(cls, v: str) -> str:
        return check_public_url(v)

    @field_validator("image_mirror")
    @classmethod
    def _image_mirror(cls, v: str) -> str:
        return check_image_mirror(v)

    @field_validator("download_mirror")
    @classmethod
    def _download_mirror(cls, v: str) -> str:
        return check_download_mirror(v)

    def from_env(self, key: str) -> bool:
        """Whether the instance setting ``key`` is set (non-empty) in the environment, which then manages it."""
        return key in self.model_fields_set

    @property
    def previous_keys(self) -> list[str]:
        """The previous secret keys, each as given, without the spaces around it and without any surrounding
        whitespace (``a, b`` names ``b``; a former key that ended in a newline still decrypts what it encrypted)."""
        keys: list[str] = []
        for raw in self.previous_secret_keys.split(","):
            for key in (raw, raw.strip(" \t"), raw.strip()):
                if key.strip() and key not in keys:
                    keys.append(key)
        return keys


class ConfigError(SystemExit):
    """The configuration is invalid: the process ends with this message (exit code 1, no traceback)."""


def describe_errors(exc: ValidationError) -> str:
    """A start-up message naming each invalid variable and why, without any value (secrets stay out of logs)."""
    lines = ["Leuchtfeuer cannot start, the configuration is invalid:"]
    for err in exc.errors(include_input=False, include_url=False):
        name = ".".join(str(part) for part in err["loc"]) or "configuration"
        why = "is not set" if err["type"] == "missing" else str(err["msg"]).removeprefix("Value error, ")
        lines.append(f"  {name}: {why}")
    return "\n".join(lines)


def example_public_url(public_url: str) -> bool:
    """Whether the public URL points at a documentation domain (``https://leuchtfeuer.example.com``)."""
    host = (urlsplit(public_url).hostname or "").lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in EXAMPLE_DOMAINS)


def config_warnings(settings: Settings) -> list[str]:
    """Settings that let the server start but are most likely wrong."""
    warnings = []
    if settings.from_env("public_url") and example_public_url(settings.public_url):
        warnings.append(
            f"LEUCHTFEUER_PUBLIC_URL is {settings.public_url}, an example address: problem links in notifications "
            "and the URL in generated CI files would point there. Set it to this server's address, or remove the "
            "variable and set the public URL in the web UI (Admin, Settings)."
        )
    return warnings


@lru_cache
def get_settings() -> Settings:
    """The process configuration, read once. Invalid: :class:`ConfigError` with a message per variable."""
    try:
        settings = Settings()  # type: ignore[call-arg]
    except ValidationError as exc:
        raise ConfigError(describe_errors(exc)) from None
    for warning in config_warnings(settings):
        log.warning(warning)
    return settings
