"""Tests for arcane_deploy.py against an in-process fake Arcane (and fake GitHub OIDC endpoint).

    python3 -m unittest -v deploy/arcane/test_arcane_deploy.py
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import arcane_deploy as ad  # noqa: E402

API_KEY = "arc_test_key"
REVISION = "a" * 40
GITHUB_REQUEST_TOKEN = "gh-runtime-token"


class FakeArcane:
    """Subset of the Arcane v3 API + GitHub's OIDC token endpoint, with Deployer-role semantics."""

    def __init__(self) -> None:
        self.projects: dict[str, dict] = {}
        self.calls: list[tuple[str, str, str]] = []  # (method, path, auth)
        self.revision = "old"
        self.fail_deploy = False
        self.web_health = "healthy"
        self.deploy_actions: list[str] = []
        self.used_jti: set[str] = set()
        self.oidc_counter = 0
        self.trusted_audience = ""
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.trusted_audience = self.url

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self) -> None:
        self.server.shutdown()

    def add_project(self) -> None:
        """The project an Arcane admin set up once in Arcane (the deploy roles cannot create it)."""
        self.projects["p1"] = {"id": "p1", "name": "leuchtfeuer", "status": "stopped", "runningCount": 0,
                               "serviceCount": 4}

    def _handler(self):  # noqa: ANN202
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):  # noqa: ANN002
                pass

            def _send(self, code: int, body: object, ctype: str = "application/json") -> None:
                raw = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _body(self) -> bytes:
                return self.rfile.read(int(self.headers.get("Content-Length") or 0))

            def _auth(self) -> str | None:
                if self.headers.get("X-API-Key") == API_KEY:
                    return "admin"
                if self.headers.get("Authorization", "").startswith("Bearer arcane-session-"):
                    return "deployer"
                return None

            def _route(self, method: str) -> None:
                # Like Cloudflare's bot protection in front of the real hosts: urllib's default agent is refused.
                if self.headers.get("User-Agent", "").startswith("Python-urllib"):
                    return self._send(403, b"forbidden", "text/plain")
                parsed = urllib.parse.urlparse(self.path)
                path = parsed.path
                # GitHub Actions OIDC endpoint
                if path == "/_github/oidc":
                    if self.headers.get("Authorization") != f"bearer {GITHUB_REQUEST_TOKEN}":
                        return self._send(401, {})
                    aud = urllib.parse.parse_qs(parsed.query).get("audience", [""])[0]
                    fake.oidc_counter += 1
                    return self._send(200, {"value": f"gh-jwt-{fake.oidc_counter}|aud={aud}"})
                # the deployed application
                if path == "/api/health":
                    return self._send(200, {"status": "ok", "version": "0.1.0", "revision": fake.revision})
                if path == "/api/ready":
                    return self._send(200, {"status": "ready", "migration": "0001"})
                # RFC 8693 token exchange
                if path == "/api/auth/federated/token" and method == "POST":
                    assert self.headers["Content-Type"] == "application/x-www-form-urlencoded"
                    form = {k: v[0] for k, v in urllib.parse.parse_qs(self._body().decode()).items()}
                    tok = form.get("subject_token", "")
                    ok = (form.get("grant_type") == ad.TOKEN_EXCHANGE and form.get("subject_token_type") == ad.JWT_TYPE
                          and tok.endswith(f"|aud={fake.trusted_audience}") and tok not in fake.used_jti)
                    if not ok:
                        return self._send(400, {"error": "invalid_grant", "error_description": "token exchange rejected"})
                    fake.used_jti.add(tok)  # replay guard
                    return self._send(200, {"access_token": f"arcane-session-{len(fake.used_jti)}", "token_type": "Bearer",
                                            "expires_in": 900, "issued_token_type": ad.ACCESS_TOKEN_TYPE})
                role = self._auth()
                fake.calls.append((method, path, role or "-"))
                if role is None:
                    return self._send(401, {"title": "Unauthorized"})
                parts = path.strip("/").split("/")  # api agents 0 projects [id] [action]
                if parts[:2] != ["api", "agents"]:  # e.g. the v2 paths /api/environments/…
                    return self._send(404, {"success": False, "error": f"API endpoint not found: {path}"})
                if len(parts) == 3:
                    return self._send(200, {"success": True, "data": {"id": parts[2], "name": "raspberrypi"}})
                if len(parts) == 4 and method == "GET":
                    names = urllib.parse.parse_qs(parsed.query).get("name", [""])[0].split(",")
                    items = [p for p in fake.projects.values() if p["name"] in names]
                    return self._send(200, {"success": True, "data": items,
                                            "pagination": {"totalItems": len(items)}})
                proj = fake.projects.get(parts[4])
                if proj is None:
                    return self._send(404, {"title": "not found"})
                action = parts[5] if len(parts) > 5 else ""
                if method == "GET" and not action:
                    return self._send(200, {"success": True, "data": proj})
                if method == "GET" and action == "runtime":
                    return self._send(200, {"success": True, "data": {**proj, "runtimeServices": [
                        {"name": "web", "status": "running", "health": fake.web_health}]}})
                deploy_action = urllib.parse.parse_qs(parsed.query).get("action", [""])[0]
                if method == "POST" and action == "deploy" and deploy_action in ("up", "redeploy"):
                    fake.deploy_actions.append(deploy_action)
                    assert json.loads(self._body() or b"{}").get("pullPolicy") == "always"
                    if fake.fail_deploy:
                        stream = b'{"type":"activity","activityId":"act1"}\n{"error":"pull access denied"}\n'
                    else:
                        proj.update(status="running", runningCount=3)
                        fake.revision = REVISION
                        stream = (b'{"type":"activity","activityId":"act1"}\n{"log":"Pulling web"}\n{"log":"Started"}\n'
                                  b'{"done":true}\n')
                    return self._send(200, stream, "application/x-ndjson")
                return self._send(404, {})

            def do_GET(self) -> None:
                self._route("GET")

            def do_POST(self) -> None:
                self._route("POST")

        return H


class ArcaneDeployTest(unittest.TestCase):
    def setUp(self) -> None:
        self.fake = FakeArcane()
        self.base = {
            "ARCANE_URL": self.fake.url + "/api",
            "ARCANE_ALLOW_HTTP": "1",
            "LEUCHTFEUER_PUBLIC_URL": self.fake.url,
            "EXPECTED_REVISION": REVISION,
            "DEPLOY_TIMEOUT": "20",
        }
        for k in ("GITHUB_ACTIONS", "GITHUB_STEP_SUMMARY", "GITHUB_OUTPUT"):
            os.environ.pop(k, None)
        os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"] = f"{self.fake.url}/_github/oidc?api-version=2.0"
        os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"] = GITHUB_REQUEST_TOKEN

    def tearDown(self) -> None:
        self.fake.close()
        os.environ.pop("ACTIONS_ID_TOKEN_REQUEST_URL", None)
        os.environ.pop("ACTIONS_ID_TOKEN_REQUEST_TOKEN", None)

    def test_federated_deploys(self) -> None:
        self.fake.add_project()
        # Deploys use federation only: no API key, Deployer permissions.
        res = ad.deploy(ad.Config.from_env(self.base))
        self.assertEqual(res["status"], "running")
        self.assertEqual(res["health"]["revision"], REVISION)
        self.assertIn(("POST", "/api/agents/0/projects/p1/deploy", "deployer"), self.fake.calls)
        ad.deploy(ad.Config.from_env(self.base))
        self.assertEqual(self.fake.deploy_actions, ["up", "redeploy"])
        self.assertFalse([c for c in self.fake.calls if c[0] in ("PATCH", "PUT", "DELETE")])
        self.assertEqual(len(self.fake.used_jti), 2)  # a fresh GitHub token per run (replay guard)

    def test_api_key_deploys(self) -> None:
        self.fake.add_project()
        ad.deploy(ad.Config.from_env({**self.base, "ARCANE_API_KEY": API_KEY}))
        self.assertIn(("POST", "/api/agents/0/projects/p1/deploy", "admin"), self.fake.calls)
        self.assertEqual(self.fake.used_jti, set())

    def test_deploy_requires_existing_project(self) -> None:
        with self.assertRaisesRegex(ad.DeployError, "does not exist.*README"):
            ad.deploy(ad.Config.from_env(self.base))
        self.assertEqual(self.fake.deploy_actions, [])

    def test_federation_rejected_for_wrong_audience(self) -> None:
        self.fake.add_project()
        env = {**self.base, "ARCANE_AUDIENCE": "https://somewhere-else"}
        with self.assertRaisesRegex(ad.DeployError, "rejected the federated token exchange"):
            ad.deploy(ad.Config.from_env(env))

    def test_without_oidc_permission(self) -> None:
        os.environ.pop("ACTIONS_ID_TOKEN_REQUEST_URL")
        with self.assertRaisesRegex(ad.DeployError, "id-token: write"):
            ad.deploy(ad.Config.from_env(self.base))

    def test_deploy_error_from_stream_fails(self) -> None:
        self.fake.add_project()
        self.fake.fail_deploy = True
        with self.assertRaisesRegex(ad.DeployError, "pull access denied"):
            ad.deploy(ad.Config.from_env(self.base))

    def test_revision_mismatch_times_out(self) -> None:
        self.fake.add_project()
        env = {**self.base, "EXPECTED_REVISION": "b" * 40, "DEPLOY_TIMEOUT": "1"}
        with self.assertRaisesRegex(ad.DeployError, "did not serve revision"):
            ad.deploy(ad.Config.from_env(env))

    def test_config_validation(self) -> None:
        env = {**self.base, "ARCANE_URL": "http://arcane.example.com"}
        env.pop("ARCANE_ALLOW_HTTP")
        with self.assertRaisesRegex(ad.DeployError, "https"):
            ad.Config.from_env(env)
        with self.assertRaisesRegex(ad.DeployError, "ARCANE_URL"):
            ad.Config.from_env({})
        self.assertEqual(ad.Config.from_env({"ARCANE_URL": "arcane.example.com"}).url, "https://arcane.example.com")
        self.assertEqual(ad.Config.from_env({"ARCANE_URL": "arcane.example.com"}).audience, "https://arcane.example.com")

    def test_dry_run_changes_nothing(self) -> None:
        self.fake.add_project()
        res = ad.deploy(ad.Config.from_env({**self.base, "DRY_RUN": "1"}))
        self.assertTrue(res["dry_run"])
        self.assertEqual(self.fake.deploy_actions, [])
        self.assertEqual(self.fake.projects["p1"]["status"], "stopped")

    def test_status(self) -> None:
        self.assertEqual(ad.status(ad.Config.from_env(self.base)), 1)  # no project yet
        self.fake.add_project()
        ad.deploy(ad.Config.from_env(self.base))
        self.assertEqual(ad.status(ad.Config.from_env(self.base)), 0)
        self.fake.web_health = "unhealthy"
        self.assertEqual(ad.status(ad.Config.from_env(self.base)), 1)

    def test_addresses_are_hidden_on_actions(self) -> None:
        out = Path(tempfile.mkdtemp()) / "out"
        env = {**self.base, "GITHUB_ACTIONS": "true", "GITHUB_OUTPUT": str(out), "GITHUB_STEP_SUMMARY": str(out),
               "ARCANE_URL": "https://arcane.invalid", "ARCANE_API_KEY": "k",
               "LEUCHTFEUER_PUBLIC_URL": "https://leuchtfeuer.invalid"}
        stdout = io.StringIO()
        with mock.patch.dict(os.environ, env), mock.patch.object(ad, "_hidden", []), \
                contextlib.redirect_stdout(stdout):
            self.assertEqual(ad.main(["status"]), 1)
        shown = "\n".join(x for x in stdout.getvalue().splitlines() if not x.startswith("::add-mask::"))
        self.assertIn("healthy=false", out.read_text())
        self.assertIn("***/api/health", out.read_text())
        self.assertNotIn(".invalid", out.read_text() + shown)

    def test_unknown_command(self) -> None:
        self.assertEqual(ad.main(["bootstrap"]), 2)


if __name__ == "__main__":
    unittest.main()
