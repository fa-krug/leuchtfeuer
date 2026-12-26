"""Entry point of the single application image: ``python -m app web|worker|migrate|openapi|healthcheck``."""

from __future__ import annotations

import argparse
import json
import logging
import sys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="leuchtfeuer-server")
    sub = parser.add_subparsers(dest="cmd", required=True)
    web = sub.add_parser("web", help="run migrations and serve the API with Uvicorn")
    web.add_argument("--workers", type=int, default=None)
    web.add_argument("--no-migrate", action="store_true")
    wk = sub.add_parser("worker", help="run background jobs and schedules")
    wk.add_argument("--threads", type=int, default=None)
    sub.add_parser("migrate", help="apply Alembic migrations and seed the default profile")
    sub.add_parser("openapi", help="print the OpenAPI document")
    hc = sub.add_parser("healthcheck", help="exit 0 when healthy (exec-form HEALTHCHECK)")
    hc.add_argument("--worker", action="store_true", help="check the worker heartbeat instead of HTTP")
    sub.add_parser("rotate-secrets", help="re-encrypt stored secrets with the current LEUCHTFEUER_SECRET_KEY")
    args = parser.parse_args(argv)

    if args.cmd == "openapi":
        import os

        os.environ.setdefault("DATABASE_URL", "postgresql://openapi@localhost/openapi")
        os.environ.setdefault("LEUCHTFEUER_SECRET_KEY", "openapi-generation-only-key")
        from app.main import create_app

        print(json.dumps(create_app().openapi(), indent=2, sort_keys=False))
        return 0

    from app.core.config import get_settings

    settings = get_settings()
    logging.basicConfig(level=settings.log_level.upper(), format="%(asctime)s %(levelname)s %(name)s %(message)s")
    # httpx logs every request URL at INFO; webhook URLs can be credentials.
    logging.getLogger("httpx").setLevel(max(logging.WARNING, logging.getLogger().level))

    if args.cmd == "migrate":
        from app.bootstrap import startup

        startup()
        return 0
    if args.cmd == "web":
        import os

        import uvicorn

        if not args.no_migrate:
            from app.bootstrap import startup

            startup()
        workers = args.workers or int(os.environ.get("LEUCHTFEUER_WEB_WORKERS", "2"))
        uvicorn.run(
            "app.main:create_app",
            factory=True,
            host=settings.host,
            port=settings.port,
            workers=workers,
            proxy_headers=True,
            forwarded_allow_ips=settings.forwarded_allow_ips,
            log_level=settings.log_level,
            server_header=False,
            timeout_graceful_shutdown=20,
        )
        return 0
    if args.cmd == "worker":
        from app.bootstrap import migrate
        from app.workers.runner import main as worker_main

        migrate()  # no-op when web already migrated; keeps the worker safe to start first
        worker_main(args.threads)
        return 0
    if args.cmd == "healthcheck":
        if args.worker:
            from app.core.db import session_scope
            from app.workers.runner import worker_alive

            db = session_scope()
            try:
                alive, _ = worker_alive(db)
            finally:
                db.close()
            return 0 if alive else 1
        import urllib.request

        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{settings.port}/api/health", timeout=5) as r:
                return 0 if r.status == 200 else 1
        except OSError:
            return 1
    if args.cmd == "rotate-secrets":
        from app.core.db import session_scope
        from app.services.settings_store import rotate_all

        db = session_scope()
        try:
            n = rotate_all(db)
            db.commit()
        finally:
            db.close()
        print(f"re-encrypted {n} secrets")
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
