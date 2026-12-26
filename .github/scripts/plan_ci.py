#!/usr/bin/env python3
"""Decides what a run of the ci workflow has to do, so unchanged images cost no Actions minutes.

Writes to $GITHUB_OUTPUT:
  tests    "false" only for a tag on a commit whose ci run on main already succeeded
  images   JSON list of the images to build (manifest and publish use it as their matrix)
  builds   JSON list of {image, arch, runner}: the matrix of the images job

  push to main       images whose inputs differ from the commit their published :main was built from (not
                     from the previous push: a failed run published nothing, so its changes still count)
  pull request       images whose inputs the pull request changes, amd64 only
  tag, manual run    every image; a tag bakes its version in

When in doubt (no published image, registry or API error, unknown commit) it builds and tests.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

# What each Dockerfile copies (see also .dockerignore). Keep in sync with images/*/Dockerfile.
_CLI = [
    "cli",
    ":(exclude)cli/README.md",
    ":(exclude,glob)cli/**/*_test.go",
    ":(exclude,glob)cli/**/testdata/**",
    "contracts/tool-catalog.json",
    "contracts/leuchtfeuer-config.schema.json",
    "contracts/githooks-pre-commit.sh",
]
_ALL = [".dockerignore", ".github/workflows/ci.yml"]
INPUTS = {
    "app": [
        "images/app",
        "backend",
        ":(exclude)backend/README.md",
        ":(exclude)backend/tests",
        "rules/opengrep",
        *_CLI,
        *_ALL,
    ],
    "cli": ["images/cli", *_CLI, *_ALL],
    "dast": ["images/dast", *_CLI, *_ALL],
}
RUNNERS = {"amd64": "ubuntu-24.04", "arm64": "ubuntu-24.04-arm"}
REVISION_LABEL = "org.opencontainers.image.revision"


def run(*cmd: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def published_revision(image: str, owner: str) -> str | None:
    """The commit the image behind :main was built from, None when unknown."""
    ref = f"ghcr.io/{owner.lower()}/leuchtfeuer/{image}:main"
    out = run("docker", "buildx", "imagetools", "inspect", ref, "--format", "{{json .Image}}")
    if out.returncode != 0:
        print(f"{ref}: {out.stderr.strip()}")
        return None
    try:
        platforms = json.loads(out.stdout)
        revisions = {platforms[f"linux/{arch}"]["config"]["Labels"][REVISION_LABEL] for arch in RUNNERS}
    except (ValueError, KeyError, TypeError):
        print(f"{ref}: no readable revision label")
        return None
    return revisions.pop() if len(revisions) == 1 else None


def changed(image: str, base: str | None) -> bool:
    if not base:
        return True
    # 0: no difference, 1: differences, anything else (e.g. an unknown commit): build to be safe.
    return run("git", "diff", "--quiet", base, "HEAD", "--", *INPUTS[image]).returncode != 0


def passed_on_main(repo: str, sha: str) -> bool:
    out = run(
        "gh", "api", "--method", "GET", f"repos/{repo}/actions/workflows/ci.yml/runs",
        "-f", f"head_sha={sha}", "-f", "branch=main", "-f", "event=push", "-f", "status=success",
        "--jq", ".total_count",
    )  # fmt: skip
    count = out.stdout.strip()
    return out.returncode == 0 and count.isdigit() and int(count) > 0


def plan(env: dict[str, str]) -> dict[str, str]:
    event, ref = env["GITHUB_EVENT_NAME"], env["GITHUB_REF"]
    tests, arches, images = True, list(RUNNERS), list(INPUTS)
    if event == "pull_request":
        arches = ["amd64"]
        # HEAD is GitHub's merge commit, its first parent the target branch.
        images = [i for i in INPUTS if changed(i, "HEAD^1")]
    elif event == "push" and ref == "refs/heads/main":
        images = [i for i in INPUTS if changed(i, published_revision(i, env["GITHUB_REPOSITORY_OWNER"]))]
    elif event == "push" and ref.startswith("refs/tags/"):
        tests = not passed_on_main(env["GITHUB_REPOSITORY"], env["GITHUB_SHA"])
    builds = [{"image": i, "arch": a, "runner": RUNNERS[a]} for i in images for a in arches]
    return {"tests": json.dumps(tests), "images": json.dumps(images), "builds": json.dumps(builds)}


def main() -> int:
    lines = [f"{key}={value}" for key, value in plan(dict(os.environ)).items()]
    print("\n".join(lines))
    if path := os.environ.get("GITHUB_OUTPUT"):
        with open(path, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
