# Leuchtfeuer monorepo: thin wrapper that delegates to the apps.
# `make help` lists the targets. The apps keep their own tooling (uv, go/make).

SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

HELM_CHART   := deploy/helm/leuchtfeuer
COMPOSE_FILE := deploy/compose/docker-compose.yml
APP_IMAGE    ?= leuchtfeuer/app:dev
CLI_IMAGE    ?= leuchtfeuer/cli:dev
DAST_IMAGE   ?= leuchtfeuer/dast:dev
TEST_DATABASE_URL ?= postgresql+psycopg://leuchtfeuer:leuchtfeuer@localhost:5432/leuchtfeuer_test

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-zA-Z0-9_.-]+:.*?## ' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'

# --- aggregate ------------------------------------------------------------------------------
.PHONY: install lint test build check
install: backend-install ## Install backend dependencies
lint: backend-lint cli-lint helm-lint compose-config dockerfile-lint ## Run all linters
test: backend-test cli-test arcane-test ci-plan-test install-test ## Run all tests (backend needs PostgreSQL, see test-db)
build: cli-build ## Build the CLI
check: lint contracts-check skills-check test ## Everything CI runs before building images

# --- backend (FastAPI, uv) ------------------------------------------------------------------
.PHONY: backend-install backend-lint backend-format backend-test backend-run openapi
backend-install: ## uv sync --frozen
	cd backend && uv sync --frozen

backend-lint: ## ruff check + format check
	cd backend && uv run ruff check . && uv run ruff format --check .

backend-format: ## ruff format + autofix
	cd backend && uv run ruff format . && uv run ruff check --fix .

backend-test: ## pytest (TEST_DATABASE_URL, default: local test-db)
	cd backend && TEST_DATABASE_URL='$(TEST_DATABASE_URL)' uv run pytest -n auto

backend-run: ## Run the web process locally (needs DATABASE_URL and LEUCHTFEUER_SECRET_KEY)
	cd backend && uv run python -m app web

openapi: ## Regenerate contracts/openapi.json from the backend
	cd backend && uv run python -m app openapi > ../contracts/openapi.json

# --- cli (Go) -------------------------------------------------------------------------------
.PHONY: cli-build cli-test cli-lint
cli-build: ## Build the CLI
	$(MAKE) -C cli build

cli-test: ## Test the CLI
	$(MAKE) -C cli test

cli-lint: ## gofmt + go vet
	cd cli && test -z "$$(gofmt -l .)" && go vet ./...

.PHONY: install-test
install-test: ## install.sh: sh -n, shellcheck (when installed; CI requires it), tests against fake releases
	sh -n install.sh
	@if command -v shellcheck >/dev/null; then echo "shellcheck install.sh"; shellcheck install.sh; \
	else echo "shellcheck not installed: skipped"; fi
	python3 -m unittest -v tests/test_install.py

# --- contracts ------------------------------------------------------------------------------
.PHONY: contracts-check
contracts-check: ## OpenAPI up to date, embedded contract copies identical
	cd backend && uv run python -m app openapi > /tmp/leuchtfeuer-openapi.json
	diff -u contracts/openapi.json /tmp/leuchtfeuer-openapi.json
	@status=0; for name in tool-catalog.json leuchtfeuer-config.schema.json githooks-pre-commit.sh agent-skill.md; do \
	  for copy in $$(find backend cli images -name "$$name" -not -path '*/.venv/*'); do \
	    if cmp -s "contracts/$$name" "$$copy"; then echo "ok        $$copy"; \
	    else echo "DIFFERENT $$copy"; status=1; fi; \
	  done; \
	done; \
	if cmp -s install.sh backend/app/data/install.sh; then echo "ok        backend/app/data/install.sh"; \
	else echo "DIFFERENT backend/app/data/install.sh (cp install.sh backend/app/data/install.sh)"; status=1; fi; \
	exit $$status

# --- agent skills ---------------------------------------------------------------------------
.PHONY: skills-sync skills-check
skills-sync: ## Copy skills/leuchtfeuer-domain into .claude/skills and .agents/skills
	@for dir in .claude/skills .agents/skills; do \
	  rm -rf "$$dir/leuchtfeuer-domain" && mkdir -p "$$dir" && cp -R skills/leuchtfeuer-domain "$$dir/"; \
	done; echo "synced leuchtfeuer-domain"

skills-check: ## Domain skill copies identical; every skill exists in both agent directories
	diff -r skills/leuchtfeuer-domain .claude/skills/leuchtfeuer-domain
	diff -r skills/leuchtfeuer-domain .agents/skills/leuchtfeuer-domain
	diff -r .claude/skills .agents/skills

# --- images and deployment ------------------------------------------------------------------
IMAGE_ARGS = --build-arg VERSION=$$(git describe --tags --always --dirty 2>/dev/null || echo dev) \
  --build-arg REVISION=$$(git rev-parse HEAD 2>/dev/null || echo unknown)
# Fake values for compose-config only: .env.example holds placeholders, the Arcane file reads its .env.
COMPOSE_CI_ENV = POSTGRES_PASSWORD=ci \
  LEUCHTFEUER_SECRET_KEY=ci-only-secret-key-0000000000000000 \
  LEUCHTFEUER_ADMIN_TOKEN=ci-only-admin-token-000000000000000 LEUCHTFEUER_HOST=leuchtfeuer.example.com

.PHONY: image-app image-cli image-dast dockerfile-lint helm-lint compose-config arcane-test ci-plan-test compose-env compose-up compose-down test-db
image-app: ## Build the application image: web, worker, migrate (context: repo root)
	docker build -f images/app/Dockerfile -t $(APP_IMAGE) $(IMAGE_ARGS) .

image-cli: ## Build the CLI image: the leuchtfeuer binary on distroless (context: repo root)
	docker build -f images/cli/Dockerfile -t $(CLI_IMAGE) $(IMAGE_ARGS) .

image-dast: ## Build the DAST image for CI: ZAP, Nuclei, Chromium and the CLI (context: repo root)
	docker build -f images/dast/Dockerfile -t $(DAST_IMAGE) $(IMAGE_ARGS) .

dockerfile-lint: ## hadolint all Dockerfiles (images/*/Dockerfile)
	@for f in images/*/Dockerfile; do echo "hadolint $$f"; \
	  docker run --rm -i hadolint/hadolint:v2.14.0-debian hadolint - < "$$f"; done

helm-lint: ## helm lint + template with the CI value files
	@for values in $(HELM_CHART)/ci/*.yaml; do \
	  echo "helm lint $$values"; \
	  helm lint --strict $(HELM_CHART) -f "$$values"; \
	  helm template ci $(HELM_CHART) -f "$$values" > /dev/null; \
	done

compose-config: ## Validate the compose files with and without the logs profile (.env.example; Arcane with fake values), init-env.sh
	docker compose -f $(COMPOSE_FILE) --env-file deploy/compose/.env.example config --quiet
	docker compose -f $(COMPOSE_FILE) --env-file deploy/compose/.env.example --profile logs config --services | grep -qx logs
	$(COMPOSE_CI_ENV) docker compose -f deploy/arcane/compose.yml config --quiet
	$(COMPOSE_CI_ENV) docker compose -f deploy/arcane/compose.yml --profile logs config --services | grep -qx logs
	sh -n deploy/compose/init-env.sh
	@if command -v shellcheck >/dev/null; then echo "shellcheck init-env.sh"; shellcheck deploy/compose/init-env.sh; fi
	@echo "init-env.sh: a generated .env has no placeholder, is not overwritten and passes compose config"
	@d=$$(mktemp -d "$${TMPDIR:-/tmp}/leuchtfeuer-env.XXXXXX") || exit 1; status=0; \
	  { sh deploy/compose/init-env.sh "$$d/.env" >/dev/null && \
	    ! grep -q '^[A-Z_]*=change-me' "$$d/.env" && \
	    ! sh deploy/compose/init-env.sh "$$d/.env" 2>/dev/null && \
	    docker compose -f $(COMPOSE_FILE) --env-file "$$d/.env" config --quiet; } || status=1; \
	  rm -f "$$d/.env"; rmdir "$$d"; exit $$status

arcane-test: ## Tests of the Arcane deploy script (fake Arcane, fake GitHub OIDC)
	python3 -m unittest -v deploy/arcane/test_arcane_deploy.py

ci-plan-test: ## Tests of the script that selects which images the ci workflow builds
	python3 -m unittest -v tests/test_plan_ci.py

compose-env: ## Write deploy/compose/.env from .env.example with generated secrets (never overwrites)
	sh deploy/compose/init-env.sh

compose-up: ## Start the compose stack with deploy/compose/.env
	docker compose -f $(COMPOSE_FILE) --env-file deploy/compose/.env up -d

compose-down: ## Stop the compose stack (volumes are kept)
	docker compose -f $(COMPOSE_FILE) --env-file deploy/compose/.env down

test-db: ## Throwaway PostgreSQL for backend tests on localhost:5432
	docker run --rm -d --name leuchtfeuer-test-db -p 5432:5432 \
	  -e POSTGRES_DB=leuchtfeuer_test -e POSTGRES_USER=leuchtfeuer -e POSTGRES_PASSWORD=leuchtfeuer \
	  postgres:17.10
