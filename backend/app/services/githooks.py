"""The committed pre-commit hook a repository gets from ``leuchtfeuer init``.

``.githooks/pre-commit`` (profile ``developer_hooks.pre_commit_hook``, on by default) is the committed hook from
``contracts/githooks-pre-commit.sh`` with the server URL filled in. It runs ``leuchtfeuer precommit``; a machine
without the CLI downloads it from this server (checked against its ``SHA256SUMS``), one without Gitleaks the
official release the tool catalog pins (its ``release``: URL and sha256 per platform, hardcoded in the hook too;
the tests keep them equal). Without Gitleaks the CLI skips only the secrets check, with a warning. Developers
activate it once per clone; pulls update it.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

from app.core.config import DATA_DIR

HOOK_PATH = ".githooks/pre-commit"
MARKER = "# leuchtfeuer-hook v1"
URL_PLACEHOLDER = "@LEUCHTFEUER_URL@"
# Server URLs end up in a single-quoted sh string: only characters that are inert there (mirrors
# safeURL in cli/internal/precommit).
_SAFE_URL = re.compile(r"^https?://[A-Za-z0-9._~:/?#\[\]@!&()*+,;=%-]+$")


def template() -> str:
    return (DATA_DIR / "githooks-pre-commit.sh").read_text()


def render_hook(server_url: str) -> str:
    """The committed hook with the server URL filled in ("" leaves it to LEUCHTFEUER_URL and PATH)."""
    url = server_url.strip().rstrip("/")
    if url and (not _SAFE_URL.match(url) or not urlparse(url).hostname):
        raise ValueError(f"the public URL {url!r} cannot be used in a shell script")
    return template().replace(URL_PLACEHOLDER, url, 1)


def is_ours(text: str | None) -> bool:
    return bool(text) and MARKER in (text or "")
