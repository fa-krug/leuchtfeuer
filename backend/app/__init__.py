"""Leuchtfeuer server: the FastAPI API and the background worker."""

import os

# The package version of a checkout (pyproject.toml). Contracts and tests are generated with it.
PACKAGE_VERSION = "0.1.0"


def running_version() -> str:
    """The version this process reports: the image's release version (``LEUCHTFEUER_VERSION``, set from
    the build's ``VERSION``: ``0.4.1`` for a release tag, ``main`` or ``0.0.0-dev`` otherwise), else the
    package version of a checkout."""
    return os.environ.get("LEUCHTFEUER_VERSION", "").strip().removeprefix("v") or PACKAGE_VERSION


__version__ = running_version()
