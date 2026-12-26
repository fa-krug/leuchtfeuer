# Leuchtfeuer CLI image: the static `leuchtfeuer` binary and nothing else.
#
#   docker run IMAGE logs arcane    -> the log relay of the Compose profile "logs" (deploy/compose, deploy/arcane)
#   docker run IMAGE gate ...       -> any CLI command, e.g. as a `docker run` step of a CI job
#
# Distroless static (CA certificates, /etc/passwd, no shell, no package manager), user nonroot (65532), so it
# runs with a read-only root and without capabilities. A multi-arch build (amd64, arm64) cross-compiles the
# binary on the build platform.
#
# Build context is the repository root:
#   docker build -f images/cli/Dockerfile -t leuchtfeuer/cli:dev .

ARG GO_IMAGE=golang:1.27-trixie
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian13:nonroot

# ---------------------------------------------------------------------------------------------
# Stage 1: the Leuchtfeuer CLI, cross-compiled for the target platform
# ---------------------------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS cli
ARG TARGETOS=linux
ARG TARGETARCH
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
RUN pkg=github.com/fa-krug/leuchtfeuer/cli/internal/version; \
    GOOS="${TARGETOS}" GOARCH="${TARGETARCH:-$(go env GOHOSTARCH)}" go build \
      -ldflags "-s -w -buildid= -X ${pkg}.Version=${VERSION} -X ${pkg}.Commit=${REVISION}" \
      -o /out/leuchtfeuer ./cmd/leuchtfeuer

# ---------------------------------------------------------------------------------------------
# Stage 2: runtime
# ---------------------------------------------------------------------------------------------
FROM ${RUNTIME_IMAGE} AS runtime
ARG VERSION=0.0.0-dev
ARG REVISION=unknown
ARG CREATED=1970-01-01T00:00:00Z
LABEL org.opencontainers.image.title="Leuchtfeuer CLI" \
      org.opencontainers.image.description="Leuchtfeuer's CLI: CI uploads and gates, the API from the terminal, the Arcane log relay" \
      org.opencontainers.image.vendor="Sascha Krug" \
      org.opencontainers.image.licenses="LicenseRef-Proprietary" \
      org.opencontainers.image.url="https://github.com/fa-krug/leuchtfeuer" \
      org.opencontainers.image.source="https://github.com/fa-krug/leuchtfeuer" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}"

COPY --from=cli /out/leuchtfeuer /usr/local/bin/leuchtfeuer
ENV LEUCHTFEUER_VERSION=${VERSION}
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/leuchtfeuer"]
CMD ["version"]
