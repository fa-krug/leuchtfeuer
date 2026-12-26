"""The checked-in contracts must match the code (OpenAPI is the single source for the clients)."""

from __future__ import annotations

import json
from pathlib import Path

from app.core.config import DATA_DIR
from app.main import create_app

CONTRACTS = Path(__file__).resolve().parents[2] / "contracts"


def test_openapi_is_up_to_date() -> None:
    current = create_app().openapi()
    checked_in = json.loads((CONTRACTS / "openapi.json").read_text())
    assert checked_in == current, "run `uv run python -m app openapi > ../contracts/openapi.json`"


def test_data_copies_match_contracts() -> None:
    for name in ("tool-catalog.json", "leuchtfeuer-config.schema.json", "githooks-pre-commit.sh", "agent-skill.md"):
        assert (DATA_DIR / name).read_bytes() == (CONTRACTS / name).read_bytes(), name


def test_hook_pins_the_catalogs_gitleaks_release() -> None:
    """The committed hook falls back to the Gitleaks release the catalog pins: same version, URL and sha256s."""
    import re

    catalog = json.loads((CONTRACTS / "tool-catalog.json").read_text())
    gitleaks = next(t for t in catalog["tools"] if t["id"] == "gitleaks")
    release = gitleaks["release"]
    hook = (CONTRACTS / "githooks-pre-commit.sh").read_text()
    assert f"gitleaks_version={gitleaks['version']}\n" in hook
    assert release["url"] == f"https://github.com/gitleaks/gitleaks/releases/download/v{gitleaks['version']}"
    assert "https://github.com/gitleaks/gitleaks/releases/download/v$gitleaks_version" in hook
    pinned = dict(
        (platform, (name, digest))
        for platform, name, digest in re.findall(r"^\t([a-z]+-[a-z0-9]+)\) echo (\S+) ([0-9a-f]{64}) ;;$", hook, re.M)
    )
    assert pinned == {p: (a["name"], a["sha256"]) for p, a in release["assets"].items()}
    # The CLI download is checked against the server's checksums.
    assert '/api/v1/downloads/cli/SHA256SUMS "$os-$arch/leuchtfeuer$exe"' in hook
