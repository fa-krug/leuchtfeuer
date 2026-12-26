# Leuchtfeuer application image: one image, three commands.
#
#   docker run IMAGE            -> web     (FastAPI /api on :8000 and the CLI downloads, runs migrations on start)
#   docker run IMAGE worker     -> worker  (background jobs: KPI snapshots, retention, expired risks, notifications)
#   docker run IMAGE migrate    -> migrate (Alembic only, used by the Helm pre-install/pre-upgrade Job)
#
# Build context is the repository root:
#   docker build -f images/app/Dockerfile -t leuchtfeuer/app:dev .
#
# Base images are public (Docker Hub / GHCR), passed as build args and pinned by digest through
# Renovate. The runtime stage contains no RUN instruction on purpose, so a shell-less hardened Python
# runtime can be swapped in via PYTHON_RUNTIME_IMAGE without changes.
# The build and runtime Python images must come from the same family, because the virtualenv
# links to the interpreter path of the build image.

ARG PYTHON_BUILD_IMAGE=python:3.12-slim-trixie
ARG PYTHON_RUNTIME_IMAGE=python:3.12-slim-trixie
# Official Go image, used as a build stage only.
ARG GO_IMAGE=golang:1.27-bookworm
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.13.8

# ---------------------------------------------------------------------------------------------
# Stage 1: Leuchtfeuer CLI for every CI platform. The server hands it to generated pipelines
# (GET /api/v1/downloads/cli/<os>/<arch>), so the CLI version always matches the server.
# ---------------------------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS cli
ARG VERSION=0.0.0-dev
ARG REVISION=unknown
ENV CGO_ENABLED=0 \
    GOFLAGS=-trimpath
WORKDIR /src/cli
COPY cli/go.mod cli/go.sum ./
RUN --mount=type=secret,id=ca_bundle,required=false \
    if [ -f /run/secrets/ca_bundle ]; then export SSL_CERT_FILE=/run/secrets/ca_bundle; fi; \
    go mod download
COPY cli/ ./
COPY contracts/tool-catalog.json internal/catalog/tool-catalog.json
COPY contracts/leuchtfeuer-config.schema.json internal/config/leuchtfeuer-config.schema.json
COPY contracts/githooks-pre-commit.sh internal/precommit/githooks-pre-commit.sh
RUN set -eu; \
    pkg=github.com/fa-krug/leuchtfeuer/cli/internal/version; \
    for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do \
      GOOS="${target%/*}" GOARCH="${target#*/}" go build \
        -ldflags "-s -w -buildid= -X ${pkg}.Version=${VERSION} -X ${pkg}.Commit=${REVISION}" \
        -o "/out/cli/leuchtfeuer-${target%/*}-${target#*/}" ./cmd/leuchtfeuer; \
    done

# ---------------------------------------------------------------------------------------------
# Stage 2: Python virtualenv + application code + downloads
# ---------------------------------------------------------------------------------------------
FROM ${UV_IMAGE} AS uv

FROM ${PYTHON_BUILD_IMAGE} AS build
COPY --from=uv /uv /uvx /usr/local/bin/
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PYTHON_PREFERENCE=only-system \
    UV_PYTHON=3.12 \
    UV_PROJECT_ENVIRONMENT=/app/.venv
WORKDIR /app

# Dependencies first (cached layer), then the project itself.
COPY backend/pyproject.toml backend/uv.lock ./
RUN --mount=type=secret,id=ca_bundle,required=false \
    if [ -f /run/secrets/ca_bundle ]; then export SSL_CERT_FILE=/run/secrets/ca_bundle; fi; \
    uv sync --frozen --no-dev --no-install-project
COPY backend/ ./
RUN --mount=type=secret,id=ca_bundle,required=false \
    if [ -f /run/secrets/ca_bundle ]; then export SSL_CERT_FILE=/run/secrets/ca_bundle; fi; \
    uv sync --frozen --no-dev \
 && /app/.venv/bin/python -c "import app"

# Downloads for generated CI pipelines: CLI binaries and the vendored Opengrep rules.
COPY --from=cli /out/cli/ /app/downloads/cli/
COPY rules/opengrep/ /app/downloads/rules/opengrep/

# OpenShift runs with a random UID in group 0: give group 0 the same rights as the owner.
RUN chgrp -R 0 /app \
 && chmod -R g=u /app

# ---------------------------------------------------------------------------------------------
# Stage 3: runtime (no shell, no package manager, nonroot)
# ---------------------------------------------------------------------------------------------
FROM ${PYTHON_RUNTIME_IMAGE} AS runtime

ARG VERSION=0.0.0-dev
ARG REVISION=unknown
ARG CREATED=1970-01-01T00:00:00Z
LABEL org.opencontainers.image.title="Leuchtfeuer" \
      org.opencontainers.image.description="Self-hosted code quality and security service (web, worker, migrate)" \
      org.opencontainers.image.vendor="Sascha Krug" \
      org.opencontainers.image.licenses="LicenseRef-Proprietary" \
      org.opencontainers.image.url="https://github.com/fa-krug/leuchtfeuer" \
      org.opencontainers.image.source="https://github.com/fa-krug/leuchtfeuer" \
      org.opencontainers.image.documentation="https://github.com/fa-krug/leuchtfeuer/tree/main/docs" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}"

COPY --from=build --chown=65532:0 /app /app

ENV PATH="/app/.venv/bin:${PATH}" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    HOME=/tmp \
    XDG_CACHE_HOME=/tmp/.cache \
    LEUCHTFEUER_VERSION=${VERSION} \
    LEUCHTFEUER_REVISION=${REVISION}

WORKDIR /app
USER 65532
EXPOSE 8000

# Liveness of the web process. The worker overrides this with `healthcheck --worker`
# (compose) or an exec probe (Helm). Exec form only: the runtime image has no shell.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
  CMD ["/app/.venv/bin/python", "-m", "app", "healthcheck"]

ENTRYPOINT ["/app/.venv/bin/python", "-m", "app"]
CMD ["web"]
