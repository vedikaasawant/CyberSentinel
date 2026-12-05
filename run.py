from __future__ import annotations

import argparse
import os
import secrets

import uvicorn
from backend.app.db.migrate import initialize_database
from backend.app.settings import Settings, get_settings


def ensure_local_boundaries(settings: Settings) -> None:
    """Create safe gitignored data directories, API token, and initialized SQLite DB."""
    data_dir = settings.resolved_data_dir
    for sub in ("backup_repo", "quarantine", "logs"):
        (data_dir / sub).mkdir(parents=True, exist_ok=True)

    token_file = settings.api_token_path
    if not token_file.exists():
        token_file.write_text(secrets.token_urlsafe(32), encoding="utf-8")

    initialize_database(settings)


def main() -> int:
    """Start the CyberSentinel local FastAPI server (and collector from M2 onward)."""
    parser = argparse.ArgumentParser(description="CyberSentinel local supervisor")
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Validate settings, database migrations, and local directories without starting HTTP.",
    )
    args = parser.parse_args()

    settings = get_settings()
    ensure_local_boundaries(settings)

    if args.check_only:
        dist_ready = (settings.frontend_dist_dir / "index.html").is_file()
        print(
            f"CyberSentinel check ok | host={settings.cs_bind_host}:{settings.cs_port} "
            f"| data_dir={settings.resolved_data_dir} | db_exists={settings.db_path.exists()} "
            f"| ui_built={dist_ready}"
        )
        return 0

    os.environ.setdefault("CS_BIND_HOST", settings.cs_bind_host)
    uvicorn.run(
        "backend.app.main:app",
        host=settings.cs_bind_host,
        port=settings.cs_port,
        log_level="info",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
