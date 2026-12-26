# Leuchtfeuer DAST image: the scheduled DAST job of a project's CI runs in it.
#
#   docker run IMAGE dast run ...   -> leuchtfeuer dast run (ZAP, Nuclei and authentication checks against the
#                                      project's staging target, results uploaded to Leuchtfeuer)
#
# ZAP (the base image), Nuclei with a pinned template release, and Chromium for browser logins, driven by the
# Leuchtfeuer CLI, which is the entrypoint. It runs as the base image's user zap (1000); /tmp and ZAP's home
# (/home/zap, ~/.ZAP) are writable for the run.
#
# Build context is the repository root:
#   docker build -f images/dast/Dockerfile -t leuchtfeuer/dast:dev .
#
# Versions are pinned and must match contracts/tool-catalog.json (tools zap and nuclei, dast.nuclei
# .templates_version); the tools stage checks that. Renovate moves the base image (tag and digest), the Nuclei
# version and the templates version together with the catalog (group "dast tools"). It cannot recompute the
# checksums: in its merge request, take the new values from the release's nuclei_<version>_checksums.txt and from
#   curl -fsSL https://github.com/projectdiscovery/nuclei-templates/archive/<version>.tar.gz | sha256sum
# until then the build fails on the old checksums, as it should.

# The official ZAP image (Debian bookworm, JDK 17, user zap 1000), a multi-arch index (amd64, arm64).
ARG ZAP_IMAGE=zaproxy/zap-stable:2.17.0@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af
ARG GO_IMAGE=golang:1.27-trixie

# ---------------------------------------------------------------------------------------------
# Stage 1: the Leuchtfeuer CLI, cross-compiled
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
# Stage 2: Nuclei (release binary) and its templates (release archive), both checked by sha256
# ---------------------------------------------------------------------------------------------
# The base image of the runtime (target platform, so no extra pull): it has curl, unzip and jq.
FROM ${ZAP_IMAGE} AS tools
ARG TARGETARCH
# renovate: datasource=github-releases depName=projectdiscovery/nuclei extractVersion=^v(?<version>.+)$
ARG NUCLEI_VERSION=3.11.1
# From the release's nuclei_<version>_checksums.txt (linux_amd64.zip, linux_arm64.zip)
ARG NUCLEI_SHA256_AMD64=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
ARG NUCLEI_SHA256_ARM64=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07
# renovate: datasource=github-releases depName=projectdiscovery/nuclei-templates
ARG NUCLEI_TEMPLATES_VERSION=v10.5.2
# sha256 of https://github.com/projectdiscovery/nuclei-templates/archive/<version>.tar.gz
ARG NUCLEI_TEMPLATES_SHA256=016b7abbf931d4d1a851a5a568e44510dc61691dc8a5202e3b24e701515ec574
# A build stage only: the runtime stage below ends as user zap.
# hadolint ignore=DL3002
USER root
SHELL ["/bin/bash", "-eo", "pipefail", "-c"]
WORKDIR /build
COPY contracts/tool-catalog.json /build/tool-catalog.json
RUN --mount=type=secret,id=ca_bundle,required=false \
    if [ -f /run/secrets/ca_bundle ]; then export CURL_CA_BUNDLE=/run/secrets/ca_bundle; fi; \
    catalog=/build/tool-catalog.json; \
    want_zap="$(jq -er '.tools[] | select(.id == "zap") | .version' "$catalog")"; \
    want_nuclei="$(jq -er '.tools[] | select(.id == "nuclei") | .version' "$catalog")"; \
    want_templates="$(jq -er '.dast.nuclei.templates_version' "$catalog")"; \
    test -f "/zap/zap-${want_zap}.jar" || { echo "ZAP ${want_zap} (catalog) is not the base image's version" >&2; exit 1; }; \
    test "${want_nuclei}" = "${NUCLEI_VERSION}" || { echo "Nuclei ${NUCLEI_VERSION} differs from the catalog's ${want_nuclei}" >&2; exit 1; }; \
    test "${want_templates}" = "${NUCLEI_TEMPLATES_VERSION}" || { echo "templates ${NUCLEI_TEMPLATES_VERSION} differ from the catalog's ${want_templates}" >&2; exit 1; }; \
    case "${TARGETARCH}" in \
      amd64) sum="${NUCLEI_SHA256_AMD64}" ;; \
      arm64) sum="${NUCLEI_SHA256_ARM64}" ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL --retry 3 -o nuclei.zip \
      "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${TARGETARCH}.zip"; \
    echo "${sum}  nuclei.zip" | sha256sum -c -; \
    curl -fsSL --retry 3 -o templates.tar.gz \
      "https://github.com/projectdiscovery/nuclei-templates/archive/${NUCLEI_TEMPLATES_VERSION}.tar.gz"; \
    echo "${NUCLEI_TEMPLATES_SHA256}  templates.tar.gz" | sha256sum -c -; \
    mkdir -p /out/nuclei-templates; \
    unzip -q nuclei.zip nuclei -d /out; \
    tar -xzf templates.tar.gz -C /out/nuclei-templates --strip-components=1 --no-same-owner; \
    chmod 0755 /out/nuclei; \
    chmod -R u=rwX,go=rX /out/nuclei-templates; \
    HOME=/tmp /out/nuclei -version -disable-update-check

# ---------------------------------------------------------------------------------------------
# Stage 3: runtime: ZAP, Nuclei, Chromium and the CLI; user zap
# ---------------------------------------------------------------------------------------------
FROM ${ZAP_IMAGE} AS runtime
ARG VERSION=0.0.0-dev
ARG REVISION=unknown
ARG CREATED=1970-01-01T00:00:00Z
LABEL org.opencontainers.image.title="Leuchtfeuer DAST" \
      org.opencontainers.image.description="Leuchtfeuer's DAST job for CI: ZAP, Nuclei and authentication checks against a project's staging target" \
      org.opencontainers.image.vendor="Sascha Krug" \
      org.opencontainers.image.licenses="LicenseRef-Proprietary" \
      org.opencontainers.image.source="https://github.com/fa-krug/leuchtfeuer" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}"

USER root
# Chromium for recorded browser logins (chromedp, headless). Debian's package of the pinned base image's
# release (bookworm, security updates from bookworm-security); not pinned to an exact version because Debian
# removes superseded builds from its mirrors, which would break every rebuild. Renovate moves the base digest.
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends chromium \
 && rm -rf /var/lib/apt/lists/* \
 && chromium --version

COPY --from=tools /out/nuclei /usr/local/bin/nuclei
COPY --from=tools /out/nuclei-templates /opt/nuclei-templates
COPY --from=cli /out/leuchtfeuer /usr/local/bin/leuchtfeuer
# The CLI's defaults: /zap/zap.sh, nuclei on PATH, /opt/nuclei-templates, Chromium found by chromedp.
ENV HOME=/home/zap \
    LEUCHTFEUER_VERSION=${VERSION}

RUN leuchtfeuer --version \
 && test -x /zap/zap.sh && test -x /usr/local/bin/nuclei && test -d /opt/nuclei-templates/http

WORKDIR /zap
USER 1000:1000
# The base image's check calls ZAP's own daemon on :8080, which never runs here: a CI job has no health check.
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/bin/leuchtfeuer"]
CMD ["version"]
