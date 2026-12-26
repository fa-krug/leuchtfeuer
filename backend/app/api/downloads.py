"""Public downloads: the Leuchtfeuer CLI, its installer and the vendored Opengrep rules.

The CLI version always matches the server, so pipelines download it from here instead of using an image, and
check it against ``/cli/SHA256SUMS`` (``<sha256>  <os>-<arch>/leuchtfeuer``, computed from the files served).
The committed pre-commit hook (.githooks/pre-commit) fetches the CLI from here when a developer machine or
cloud session lacks it (Gitleaks from its official release, pinned in the hook). ``GET /install.sh`` serves the
repository's installer (a byte-identical copy in ``app/data``), so ``curl -fsSL <server>/install.sh | sh -s -- --from
<server>`` installs the CLI of this server. Nothing secret is served; the endpoints need no authentication.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import tarfile
from functools import lru_cache
from pathlib import Path

from fastapi import APIRouter
from fastapi.responses import FileResponse, Response

from app.core.config import DATA_DIR, PACKAGE_DIR, get_settings
from app.core.errors import ApiError

router = APIRouter(prefix="/downloads", tags=["downloads"])
#: ``/install.sh`` at the server's root (outside ``/api/v1``), next to the web UI.
installer = APIRouter(tags=["downloads"])
PLATFORMS = {("linux", "amd64"), ("linux", "arm64"), ("darwin", "amd64"), ("darwin", "arm64")}


def _downloads() -> Path:
    return Path(get_settings().downloads_dir)


def _rules_dir() -> Path | None:
    for candidate in (_downloads() / "rules" / "opengrep", PACKAGE_DIR.parent.parent / "rules" / "opengrep"):
        if candidate.is_dir():
            return candidate
    return None


@router.get("", summary="List available downloads")
def index() -> dict[str, object]:
    cli = sorted(
        f"/api/v1/downloads/cli/{os_}/{arch}"
        for os_, arch in PLATFORMS
        if (_downloads() / "cli" / f"leuchtfeuer-{os_}-{arch}").is_file()
    )
    return {
        "cli": cli,
        "checksums": "/api/v1/downloads/cli/SHA256SUMS" if cli else None,
        "rules": ["/api/v1/downloads/rules/opengrep.tar.gz"] if _rules_dir() else [],
    }


@lru_cache(maxsize=16)
def _sha256(path: str, size: int, mtime: int) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


@router.get("/cli/SHA256SUMS", summary="Checksums of the CLI builds")
def cli_checksums() -> Response:
    """``<sha256>  <os>-<arch>/leuchtfeuer`` per build this installation serves (sha256sum's format)."""
    lines = []
    for os_name, arch in sorted(PLATFORMS):
        path = _downloads() / "cli" / f"leuchtfeuer-{os_name}-{arch}"
        if path.is_file():
            st = path.stat()
            lines.append(f"{_sha256(str(path), st.st_size, int(st.st_mtime))}  {os_name}-{arch}/leuchtfeuer\n")
    if not lines:
        raise ApiError(404, "not_found", "CLI binaries are not part of this installation (built into the app image)")
    return Response("".join(lines), media_type="text/plain")


@router.get("/cli/{os_name}/{arch}", summary="Download the Leuchtfeuer CLI binary")
def cli(os_name: str, arch: str) -> FileResponse:
    if (os_name, arch) not in PLATFORMS:
        raise ApiError(404, "not_found", f"no CLI build for {os_name}/{arch}")
    path = _downloads() / "cli" / f"leuchtfeuer-{os_name}-{arch}"
    if not path.is_file():
        raise ApiError(404, "not_found", "CLI binaries are not part of this installation (built into the app image)")
    return FileResponse(path, media_type="application/octet-stream", filename="leuchtfeuer")


@lru_cache(maxsize=4)
def _rules_archive(directory: str, signature: tuple[tuple[str, int, int], ...]) -> bytes:
    """Deterministic tar.gz (sorted entries, fixed mtimes/owners) of the rules directory."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for rel, _size, _mtime in signature:
            src = Path(directory) / rel
            info = tarfile.TarInfo(name=f"opengrep/{rel}")
            data = src.read_bytes()
            info.size, info.mtime, info.mode = len(data), 0, 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            tar.addfile(info, io.BytesIO(data))
    return gzip.compress(raw.getvalue(), mtime=0)


@router.get("/rules/opengrep.tar.gz", summary="Download the vendored Opengrep rules")
def opengrep_rules() -> Response:
    directory = _rules_dir()
    if directory is None:
        raise ApiError(404, "not_found", "Opengrep rules are not part of this installation")
    files = sorted(
        p for p in directory.rglob("*") if p.is_file() and (p.suffix in {".yml", ".yaml"} or p.name == "LICENSE")
    )
    signature = tuple((str(p.relative_to(directory)), p.stat().st_size, int(p.stat().st_mtime)) for p in files)
    return Response(
        _rules_archive(str(directory), signature),
        media_type="application/gzip",
        headers={"Content-Disposition": "attachment; filename=opengrep-rules.tar.gz"},
    )


@lru_cache(maxsize=1)
def _installer() -> bytes:
    return (DATA_DIR / "install.sh").read_bytes()


@installer.get(
    "/install.sh",
    summary="The CLI installer",
    response_class=Response,
    responses={200: {"content": {"text/x-shellscript": {"schema": {"type": "string"}}}}},
)
def install_script() -> Response:
    """The installer of the Leuchtfeuer CLI (the repository's ``install.sh``). With ``--from <this server>`` it
    installs the build this server serves: ``curl -fsSL <server>/install.sh | sh -s -- --from <server>``."""
    return Response(
        _installer(),
        media_type="text/x-shellscript; charset=utf-8",
        headers={"Cache-Control": "public, max-age=3600", "X-Content-Type-Options": "nosniff"},
    )
