"""The reported version follows the image's LEUCHTFEUER_VERSION, else the package version."""

import pytest

from app import PACKAGE_VERSION, running_version


@pytest.mark.parametrize(
    ("env", "expected"),
    [(None, PACKAGE_VERSION), ("", PACKAGE_VERSION), ("0.4.1", "0.4.1"), ("v0.4.1", "0.4.1"), ("main", "main")],
)
def test_running_version(monkeypatch: pytest.MonkeyPatch, env: str | None, expected: str) -> None:
    if env is None:
        monkeypatch.delenv("LEUCHTFEUER_VERSION", raising=False)
    else:
        monkeypatch.setenv("LEUCHTFEUER_VERSION", env)
    assert running_version() == expected
