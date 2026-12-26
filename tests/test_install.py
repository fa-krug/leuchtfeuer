"""Tests for install.sh against fake release and server directories (file:// URLs, no network).

python3 -m unittest -v tests/test_install.py
"""

from __future__ import annotations

import hashlib
import io
import os
import platform
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "install.sh"
SH = shutil.which("sh") or "/bin/sh"
VERSION = "1.2.3"


def host() -> tuple[str, str]:
    os_name = platform.system().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}[platform.machine().lower()]
    if os_name == "darwin" and arch == "amd64":
        out = subprocess.run(["/usr/sbin/sysctl", "-n", "sysctl.proc_translated"], capture_output=True, text=True)
        if out.stdout.strip() == "1":
            arch = "arm64"
    return os_name, arch


def fake_cli(version: str) -> bytes:
    """A stand-in for the binary: answers `version` like the real CLI's first line."""
    return f'#!/bin/sh\n[ "$1" = version ] && echo "leuchtfeuer {version} (fake)"\n'.encode()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def archive(binary: bytes) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as tar:
        for name, data, mode in (("leuchtfeuer", binary, 0o755), ("LICENSE", b"MIT\n", 0o644)):
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), mode
            tar.addfile(info, io.BytesIO(data))
    return raw.getvalue()


@unittest.skipIf(platform.system() not in ("Linux", "Darwin"), "install.sh tests run on Linux and macOS")
class InstallScriptTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.os, self.arch = host()
        self.dir = self.tmp / "bin"
        self.releases = self.tmp / "releases"

    def publish(self, tag: str, *, latest: bool, corrupt: bool = False) -> None:
        version = tag.removeprefix("v")
        asset = f"leuchtfeuer_{version}_{self.os}_{self.arch}.tar.gz"
        data = archive(fake_cli(version))
        other = f"leuchtfeuer_{version}_windows_amd64.zip"
        sums = f"{'0' * 64}  {other}\n{sha256(data if not corrupt else b'x')}  {asset}\n"
        for where in [self.releases / "download" / tag] + ([self.releases / "latest" / "download"] if latest else []):
            where.mkdir(parents=True, exist_ok=True)
            (where / asset).write_bytes(data)
            (where / "checksums.txt").write_text(sums)

    def run_install(self, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
        environ = {
            "PATH": os.environ["PATH"],
            "HOME": str(self.tmp / "home"),
            "TMPDIR": tempfile.gettempdir(),
            "LEUCHTFEUER_INSTALL_DIR": str(self.dir),
            "LEUCHTFEUER_RELEASES_URL": f"file://{self.releases}",
            **env,
        }
        return subprocess.run([SH, str(SCRIPT), *args], env=environ, capture_output=True, text=True, timeout=60)

    def installed_version(self) -> str:
        return subprocess.run([str(self.dir / "leuchtfeuer"), "version"], capture_output=True, text=True).stdout

    def test_latest_release(self) -> None:
        self.publish("v1.0.0", latest=False)
        self.publish(f"v{VERSION}", latest=True)
        res = self.run_install()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn(f"v{VERSION}", res.stdout)
        self.assertIn(VERSION, self.installed_version())
        self.assertEqual(os.readlink(self.dir / "lfr"), "leuchtfeuer")
        self.assertIn("Add ", res.stdout)  # the install dir is not on PATH
        self.assertEqual(res.stdout.splitlines()[-1], "Next: leuchtfeuer login --url https://your-leuchtfeuer")

    def test_pinned_version_with_or_without_v(self) -> None:
        self.publish("v1.0.0", latest=False)
        self.publish(f"v{VERSION}", latest=True)
        for pinned in ("v1.0.0", "1.0.0"):
            res = self.run_install(LEUCHTFEUER_VERSION=pinned)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("1.0.0", self.installed_version())
        self.publish(f"v{VERSION}-rc.1", latest=False)
        res = self.run_install("--version", f"v{VERSION}-rc.1")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn(f"{VERSION}-rc.1", self.installed_version())
        res = self.run_install("--version", f"v{VERSION}")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn(VERSION, self.installed_version())

    def test_checksum_mismatch_installs_nothing(self) -> None:
        self.publish(f"v{VERSION}", latest=True, corrupt=True)
        res = self.run_install()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("checksum mismatch", res.stderr)
        self.assertFalse((self.dir / "leuchtfeuer").exists())

    def test_missing_release_explains_private_repository(self) -> None:
        res = self.run_install(LEUCHTFEUER_VERSION="v9.9.9")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("gh auth login", res.stderr)

    def server(self, *, corrupt: bool = False) -> str:
        root = self.tmp / "server"
        cli = root / "api" / "v1" / "downloads" / "cli"
        (cli / self.os).mkdir(parents=True)
        binary = fake_cli("0.9.0")
        (cli / self.os / self.arch).write_bytes(binary)
        digest = sha256(b"x" if corrupt else binary)
        (cli / "SHA256SUMS").write_text(f"{digest}  {self.os}-{self.arch}/leuchtfeuer\n")
        return f"file://{root}/"

    def test_from_server(self) -> None:
        server = self.server()
        res = self.run_install("--from", server)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("0.9.0", self.installed_version())
        # The next step names the server, without the trailing slash.
        self.assertEqual(res.stdout.splitlines()[-1], f"Next: leuchtfeuer login --url {server.rstrip('/')}")

    def test_from_server_checksum_mismatch(self) -> None:
        res = self.run_install(f"--from={self.server(corrupt=True)}")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("checksum mismatch", res.stderr)
        self.assertFalse((self.dir / "leuchtfeuer").exists())

    def test_rejects_unknown_arguments_and_bad_versions(self) -> None:
        res = self.run_install("--frmo", "x")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("unknown argument", res.stderr)
        for bad in ("latest", "v1.2.3 --repo x/y", "../v1.2.3", "v1.2"):
            res = self.run_install(LEUCHTFEUER_VERSION=bad)
            self.assertNotEqual(res.returncode, 0, bad)
            self.assertIn("must look like vX.Y.Z", res.stderr)

    def test_no_path_hint_when_on_path(self) -> None:
        self.publish(f"v{VERSION}", latest=True)
        res = self.run_install(PATH=f"{self.dir}:{os.environ['PATH']}")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn("Add ", res.stdout)


if __name__ == "__main__":
    unittest.main()
