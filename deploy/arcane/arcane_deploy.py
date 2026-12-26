#!/usr/bin/env python3
"""Deploy Leuchtfeuer to an Arcane server (https://getarcane.app). Python standard library only.

Commands
  deploy (default)  Redeploy the existing Arcane project: pull the images (pullPolicy=always), recreate
                    the containers, wait until the project is running and, if a public URL is given,
                    until /api/health serves the expected git revision (proves the new image is live).
  status            Monitoring: Arcane project status plus /api/health and /api/ready.

Authentication
  * Workload identity federation (default in GitHub Actions, no secret): the job's GitHub OIDC token
    (audience ARCANE_AUDIENCE) is exchanged at POST /api/auth/federated/token (RFC 8693) for a
    short-lived Arcane token, used as "Authorization: Bearer". Arcane maps it to a role through a
    federated credential (e.g. sub "repo:<owner>/*:ref:refs/heads/main" → role Deployer). The Deployer
    role may deploy, pull and read projects but not create or edit them: an Arcane admin sets the
    project up once in Arcane itself (deploy/arcane/README.md).
  * ARCANE_API_KEY (X-API-Key) when set, e.g. for a local status check.

Configuration (environment variables)
  ARCANE_URL                 Arcane base URL (required), e.g. https://arcane.example.com
  ARCANE_AUDIENCE            OIDC audience for federation (default: ARCANE_URL)
  ARCANE_API_KEY             API key; when unset, federation is used
  ARCANE_OIDC_TOKEN          an OIDC token to exchange (default: requested from GitHub Actions)
  ARCANE_ENVIRONMENT_ID      Arcane environment id (default "0")
  ARCANE_PROJECT             project name (default "leuchtfeuer")
  LEUCHTFEUER_PUBLIC_URL     public URL; /api/health is checked after a deploy
  EXPECTED_REVISION          git SHA /api/health must report (default $GITHUB_SHA)
  DEPLOY_TIMEOUT             seconds to wait for running + healthy (default 600)
  DRY_RUN=1                  show what would happen, change nothing

Exit codes: 0 success, 1 deployment/verification failed, 2 configuration error. Secrets and tokens are
never printed; on GitHub Actions they are masked, and the server addresses are hidden as well.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
JWT_TYPE = "urn:ietf:params:oauth:token-type:jwt"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"


class DeployError(Exception):
    pass


def in_actions() -> bool:
    return os.environ.get("GITHUB_ACTIONS") == "true"


# Addresses that must not show up in logs, summaries and step outputs (a step output ends up in the
# monitor's issue, where GitHub's log masking does not apply).
_hidden: list[str] = []


def hide_address(url: str) -> None:
    """Hide a URL and its host name in everything this script writes."""
    for value in (url, urllib.parse.urlsplit(url).hostname or ""):
        if value and value not in _hidden:
            mask(value)
            _hidden.append(value)
    _hidden.sort(key=len, reverse=True)  # the URL before the host name it contains


def redact(text: str) -> str:
    for value in _hidden:
        text = text.replace(value, "***")
    return text


def log(msg: str) -> None:
    print(redact(msg), flush=True)


def mask(value: str) -> None:
    if value and in_actions():
        print(f"::add-mask::{value}", flush=True)


def group(title: str) -> None:
    print(f"::group::{title}" if in_actions() else f"== {title}", flush=True)


def endgroup() -> None:
    if in_actions():
        print("::endgroup::", flush=True)


def write_summary(lines: list[str]) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(redact("\n".join(lines)) + "\n")


def set_output(name: str, value: str) -> None:
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(f"{name}={redact(value)}\n")


@dataclass
class Config:
    url: str
    audience: str
    api_key: str
    oidc_token: str
    environment: str
    project: str
    public_url: str
    expected_revision: str
    timeout: int
    dry_run: bool

    @classmethod
    def from_env(cls, env: dict[str, str]) -> Config:
        if not env.get("ARCANE_URL"):
            raise DeployError("missing configuration: ARCANE_URL")
        url = env["ARCANE_URL"].rstrip("/")
        if not url.startswith(("https://", "http://")):
            url = "https://" + url
        url = url.removesuffix("/api")
        if not url.startswith("https://") and env.get("ARCANE_ALLOW_HTTP") != "1":
            raise DeployError("ARCANE_URL must use https:// (set ARCANE_ALLOW_HTTP=1 for a local test server)")
        public_url = (env.get("LEUCHTFEUER_PUBLIC_URL") or "").rstrip("/")
        return cls(
            url=url,
            audience=env.get("ARCANE_AUDIENCE") or url,
            api_key=env.get("ARCANE_API_KEY") or "",
            oidc_token=env.get("ARCANE_OIDC_TOKEN") or "",
            environment=env.get("ARCANE_ENVIRONMENT_ID") or "0",
            project=env.get("ARCANE_PROJECT") or "leuchtfeuer",
            public_url=public_url,
            expected_revision=env.get("EXPECTED_REVISION") or env.get("GITHUB_SHA") or "",
            timeout=int(env.get("DEPLOY_TIMEOUT") or "600"),
            dry_run=env.get("DRY_RUN") == "1",
        )


USER_AGENT = "leuchtfeuer-deploy"


def _http_json(req: urllib.request.Request, timeout: float = 30) -> Any:
    # Proxies with bot protection (e.g. Cloudflare in front of the public URL) reject urllib's
    # default "Python-urllib/x.y" agent with 403, so every request names this client.
    if not req.has_header("User-agent"):
        req.add_header("User-Agent", USER_AGENT)
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - https enforced for Arcane
        raw = r.read()
    return json.loads(raw) if raw.strip() else {}


def github_oidc_token(audience: str) -> str:
    """Request the job's OIDC token from GitHub Actions (needs `permissions: id-token: write`)."""
    url = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL")
    bearer = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    if not url or not bearer:
        raise DeployError("no ARCANE_API_KEY and no GitHub OIDC token: give the job `permissions: id-token: write` "
                          "(or set ARCANE_OIDC_TOKEN / ARCANE_API_KEY)")
    sep = "&" if "?" in url else "?"
    req = urllib.request.Request(f"{url}{sep}audience={urllib.parse.quote(audience, safe='')}")
    req.add_header("Authorization", f"bearer {bearer}")
    try:
        token = _http_json(req).get("value", "")
    except (urllib.error.URLError, ValueError) as exc:
        raise DeployError(f"could not get the GitHub OIDC token: {exc}") from exc
    if not token:
        raise DeployError("GitHub returned no OIDC token")
    mask(token)
    return token


class Arcane:
    """Minimal client for the Arcane v3 REST API (/api/agents/{id}/projects…).

    Arcane v3 renamed /environments/{id} to /agents/{id} (the id is still the environment id, "0" for the
    local one), replaced PUT on a project with PATCH and merged …/up and …/redeploy into
    POST …/deploy?action=up|redeploy."""

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.base = f"{cfg.url}/api"
        self._bearer = ""
        self.auth_mode = "api-key" if cfg.api_key else "federated"

    # --- authentication ------------------------------------------------------------------------
    def login(self) -> None:
        if self.cfg.api_key or self._bearer:
            return
        subject = self.cfg.oidc_token or github_oidc_token(self.cfg.audience)
        form = urllib.parse.urlencode({
            "grant_type": TOKEN_EXCHANGE,
            "subject_token": subject,
            "subject_token_type": JWT_TYPE,
            "requested_token_type": ACCESS_TOKEN_TYPE,
        }).encode()
        req = urllib.request.Request(f"{self.base}/auth/federated/token", data=form, method="POST")
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        req.add_header("Accept", "application/json")
        req.add_header("User-Agent", USER_AGENT)
        try:
            resp = _http_json(req)
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:300]
            raise DeployError(
                f"Arcane rejected the federated token exchange (HTTP {exc.code}: {detail}). Check that a federated "
                f"credential trusts this workflow: issuer https://token.actions.githubusercontent.com, audience "
                f"{self.cfg.audience}, and a subject pattern matching this run (e.g. ref:refs/heads/main; a job with "
                f"`environment:` has a different subject)."
            ) from exc
        except urllib.error.URLError as exc:
            raise DeployError(f"Arcane unreachable at {self.cfg.url}: {exc.reason}") from exc
        token = resp.get("access_token") or ""
        if not token:
            raise DeployError("token exchange returned no access_token")
        mask(token)
        self._bearer = token
        log(f"Authenticated by workload identity federation (token valid {resp.get('expires_in', '?')}s)")

    def _request(self, method: str, path: str, *, body: bytes | None = None, content_type: str | None = None,
                 timeout: float = 60) -> Any:
        self.login()
        req = urllib.request.Request(self.base + path, data=body, method=method)
        if self.cfg.api_key:
            req.add_header("X-API-Key", self.cfg.api_key)
        else:
            req.add_header("Authorization", f"Bearer {self._bearer}")
        req.add_header("Accept", "application/json, application/x-ndjson")
        req.add_header("User-Agent", USER_AGENT)
        if content_type:
            req.add_header("Content-Type", content_type)
        try:
            return urllib.request.urlopen(req, timeout=timeout)  # noqa: S310 - https enforced
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:500]
            if exc.code in (401, 403):
                hint = ("the federated role (e.g. Deployer) lacks this permission" if not self.cfg.api_key
                        else "the API key was rejected or lacks this permission")
                raise DeployError(f"Arcane {method} {path} → HTTP {exc.code} ({hint}): {detail}") from exc
            raise DeployError(f"Arcane {method} {path} → HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise DeployError(f"Arcane unreachable at {self.cfg.url}: {exc.reason}") from exc

    def json(self, method: str, path: str, payload: Any = None) -> Any:
        body = json.dumps(payload).encode() if payload is not None else None
        with self._request(method, path, body=body, content_type="application/json" if body else None) as r:
            raw = r.read()
        return json.loads(raw) if raw.strip() else {}

    @staticmethod
    def data(resp: Any) -> Any:
        return resp.get("data", resp) if isinstance(resp, dict) else resp

    # --- environments and projects ---------------------------------------------------------------
    @property
    def projects(self) -> str:
        return f"/agents/{urllib.parse.quote(self.cfg.environment, safe='')}/projects"

    def environment_name(self) -> str:
        env = self.data(self.json("GET", f"/agents/{urllib.parse.quote(self.cfg.environment, safe='')}"))
        return str(env.get("name") or env.get("id") or self.cfg.environment) if isinstance(env, dict) else "?"

    def find_project(self) -> dict[str, Any] | None:
        q = urllib.parse.urlencode({"name": self.cfg.project, "limit": 50})
        items = self.data(self.json("GET", f"{self.projects}?{q}")) or []
        return next((p for p in items if p.get("name") == self.cfg.project), None)

    def get_project(self, project_id: str) -> dict[str, Any]:
        return self.data(self.json("GET", f"{self.projects}/{project_id}"))

    def runtime(self, project_id: str) -> list[dict[str, Any]]:
        try:
            data = self.data(self.json("GET", f"{self.projects}/{project_id}/runtime"))
        except DeployError:
            return []
        if isinstance(data, dict):
            return list(data.get("runtimeServices") or data.get("services") or [])
        return list(data or [])

    def run_action(self, project_id: str, action: str) -> None:
        """POST …/deploy?action=up|redeploy; follow the NDJSON stream until {"done": true} or {"error": …}."""
        payload = json.dumps({"pullPolicy": "always", "removeOrphans": True}).encode()
        with self._request("POST", f"{self.projects}/{project_id}/deploy?action={action}",
                           body=payload, content_type="application/json", timeout=self.cfg.timeout) as r:
            for raw in r:
                line = raw.decode(errors="replace").strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except ValueError:
                    log(f"  {line[:300]}")
                    continue
                if not isinstance(msg, dict):
                    continue
                if msg.get("error"):
                    raise DeployError(f"Arcane {action} failed: {msg['error']}")
                if msg.get("log"):
                    log(f"  {str(msg['log']).rstrip()[:500]}")
                if msg.get("activityId"):
                    log(f"  Arcane activity {msg['activityId']}")
                if msg.get("done") or msg.get("success") is True:
                    return


# --- helpers ------------------------------------------------------------------------------------
def wait_running(api: Arcane, project_id: str, timeout: int) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last = ""
    while True:
        p = api.get_project(project_id)
        status = str(p.get("status") or "unknown")
        if status != last:
            log(f"  project status: {status} ({p.get('runningCount', '?')}/{p.get('serviceCount', '?')} running)")
            last = status
        if status == "running":
            unhealthy = [s for s in api.runtime(project_id) if str(s.get("health") or "").lower() == "unhealthy"]
            if not unhealthy:
                return p
            log("  waiting for healthy services: " + ", ".join(str(s.get("name")) for s in unhealthy))
        if time.monotonic() > deadline:
            raise DeployError(f"project did not become running/healthy within {timeout}s (status {status})")
        time.sleep(5)


def wait_health(public_url: str, revision: str, timeout: int) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last_err = ""
    while True:
        try:
            health = _http_json(urllib.request.Request(f"{public_url}/api/health"), timeout=10)
            if not revision or health.get("revision") == revision:
                ready = _http_json(urllib.request.Request(f"{public_url}/api/ready"), timeout=10)
                if ready.get("status") == "ready":
                    return {**health, "migration": ready.get("migration")}
                last_err = f"not ready: {ready}"
            else:
                last_err = f"serving revision {health.get('revision')}, waiting for {revision}"
        except (urllib.error.URLError, ValueError, TimeoutError, OSError) as exc:
            last_err = str(exc)
        if time.monotonic() > deadline:
            raise DeployError(f"{public_url} did not serve revision {revision or '(any)'} in time: {last_err}")
        time.sleep(5)


# --- commands -----------------------------------------------------------------------------------
def deploy(cfg: Config, api: Arcane | None = None) -> dict[str, Any]:
    api = api or Arcane(cfg)
    group("Arcane: project")
    log(f"Arcane {cfg.url} ({api.auth_mode}), environment {cfg.environment} ({api.environment_name()}), "
        f"project {cfg.project}")
    existing = api.find_project()
    if existing is None:
        raise DeployError(f"Arcane project '{cfg.project}' does not exist: an Arcane admin creates it once "
                          "(deploy/arcane/README.md)")
    project_id = str(existing["id"])
    action = "redeploy" if existing.get("status") in ("running", "partially running") else "up"
    log(f"  status {existing.get('status')}; next: {action} with pullPolicy=always")
    endgroup()
    if cfg.dry_run:
        log("DRY_RUN: nothing changed")
        return {"project_id": project_id, "dry_run": True}

    group(f"Arcane: {action} (pull images, recreate containers)")
    api.run_action(project_id, action)
    endgroup()

    group("Verify rollout")
    project = wait_running(api, project_id, cfg.timeout)
    health: dict[str, Any] = {}
    if cfg.public_url:
        health = wait_health(cfg.public_url, cfg.expected_revision, cfg.timeout)
        log(f"  {cfg.public_url} serves version {health.get('version')} revision {health.get('revision')}"
            f" (migration {health.get('migration')})")
    endgroup()
    set_output("project_id", project_id)
    write_summary([
        "### Leuchtfeuer deployed to Arcane",
        "",
        "| | |",
        "| --- | --- |",
        f"| Arcane | {cfg.url}, environment `{cfg.environment}`, auth: {api.auth_mode} |",
        f"| Project | `{cfg.project}` (`{project_id}`): **{project.get('status')}** |",
        f"| Revision | `{health.get('revision', cfg.expected_revision or 'n/a')}` |",
        f"| URL | {cfg.public_url or 'not configured'} |",
    ])
    return {"project_id": project_id, "status": project.get("status"), "health": health}


def status(cfg: Config, api: Arcane | None = None) -> int:
    api = api or Arcane(cfg)
    problems: list[str] = []
    lines = ["| Check | Result |", "| --- | --- |"]
    try:
        p = api.find_project()
        if p is None:
            problems.append(f"project {cfg.project} not found in Arcane")
        else:
            st = api.get_project(str(p["id"]))
            lines.append(f"| Arcane project `{cfg.project}` | {st.get('status')} "
                         f"({st.get('runningCount', '?')}/{st.get('serviceCount', '?')} running) |")
            if st.get("status") != "running":
                problems.append(f"Arcane reports project status {st.get('status')}")
            problems += [f"service {s.get('name')} is unhealthy" for s in api.runtime(str(p["id"]))
                         if str(s.get("health") or "").lower() == "unhealthy"]
    except DeployError as exc:
        problems.append(str(exc))
    if cfg.public_url:
        for path in ("/api/health", "/api/ready"):
            try:
                body = _http_json(urllib.request.Request(f"{cfg.public_url}{path}"), timeout=15)
                lines.append(f"| `{path}` | {json.dumps(body)} |")
            except (urllib.error.URLError, ValueError, TimeoutError, OSError) as exc:
                problems.append(f"{cfg.public_url}{path}: {exc}")
                lines.append(f"| `{path}` | failed: {exc} |")
    write_summary(["### Leuchtfeuer production health", "", *lines, "",
                   *(f"- ❌ {p}" for p in problems), "" if problems else "✅ healthy"])
    for problem in problems:
        log(f"PROBLEM: {problem}")
    set_output("healthy", "false" if problems else "true")
    set_output("problems", "; ".join(problems)[:1000])
    return 1 if problems else 0


def main(argv: list[str]) -> int:
    command = argv[0] if argv else "deploy"
    if command not in ("deploy", "status"):
        log(f"unknown command {command!r}; use deploy or status")
        return 2
    mask(os.environ.get("ARCANE_API_KEY", ""))
    try:
        cfg = Config.from_env(dict(os.environ))
    except (DeployError, ValueError) as exc:
        log(f"::error::{exc}" if in_actions() else f"error: {exc}")
        return 2
    if in_actions():  # logs and issues of a public repository are public
        for url in (cfg.url, cfg.audience, cfg.public_url):
            hide_address(url)
    try:
        if command == "status":
            return status(cfg)
        result = deploy(cfg)
    except DeployError as exc:
        log(f"::error::{exc}" if in_actions() else f"error: {exc}")
        return 1
    log(f"Finished: {json.dumps(result)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
