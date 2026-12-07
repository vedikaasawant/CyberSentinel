from __future__ import annotations

import os
import secrets
import signal
import subprocess
import sys
import time
from pathlib import Path

import httpx
from backend.app.db.migrate import initialize_database
from backend.app.settings import get_settings
from lab.make_sandbox import generate_sandbox


def _ensure_collector_secret(data_dir: Path) -> str:
    """Return configured CS_COLLECTOR_SECRET or persist a generated per-instance secret."""
    existing_env = os.environ.get("CS_COLLECTOR_SECRET", "").strip()
    if len(existing_env) >= 16:
        return existing_env

    secret_file = data_dir / ".collector_secret"
    if secret_file.is_file():
        val = secret_file.read_text(encoding="utf-8").strip()
        if len(val) >= 16:
            return val

    generated = secrets.token_urlsafe(32)
    secret_file.write_text(generated, encoding="utf-8")
    try:
        secret_file.chmod(0o600)
    except OSError:
        pass
    return generated


def main() -> int:
    """Cloud container supervisor launching FastAPI + Collector against persistent sandbox."""
    port = os.environ.get("PORT", "8080").strip()
    os.environ["CS_CLOUD_MODE"] = "true"
    os.environ["CS_BIND_HOST"] = "0.0.0.0"
    os.environ["CS_PORT"] = port
    os.environ.setdefault("LAB_MODE", "true")

    data_dir = Path(os.environ.get("CS_DATA_DIR", "/var/cybersentinel/data"))
    sandbox_root = Path(os.environ.get("CS_SANDBOX_ROOT", "/var/cybersentinel/sandbox"))
    for sub in ("backup_repo", "quarantine", "logs"):
        (data_dir / sub).mkdir(parents=True, exist_ok=True)
    sandbox_root.mkdir(parents=True, exist_ok=True)

    if not (sandbox_root / ".cybersentinel_sandbox").is_file():
        generate_sandbox(sandbox_root, seed=42, init_sentinel=True)

    collector_secret = _ensure_collector_secret(data_dir)
    os.environ["CS_COLLECTOR_SECRET"] = collector_secret

    get_settings.cache_clear()
    settings = get_settings()
    initialize_database(settings)

    child_env = {**os.environ, "CS_COLLECTOR_SECRET": collector_secret}
    api_proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "backend.app.main:app",
            "--host",
            "0.0.0.0",
            "--port",
            port,
            "--log-level",
            "info",
        ],
        env=child_env,
    )

    health_url = f"http://127.0.0.1:{port}/api/v1/health"
    for _ in range(60):
        if api_proc.poll() is not None:
            return api_proc.returncode or 1
        try:
            if httpx.get(health_url, timeout=1.5).status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.25)

    col_proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "collector.main",
            "--sandbox-root",
            str(sandbox_root),
            "--api-url",
            f"http://127.0.0.1:{port}",
        ],
        env=child_env,
    )

    running = True

    def _stop(_signum: int, _frame: object) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    try:
        while running:
            if api_proc.poll() is not None:
                return api_proc.returncode or 1
            if col_proc.poll() is not None:
                # Restart collector automatically if transient crash occurs
                col_proc = subprocess.Popen(
                    [
                        sys.executable,
                        "-m",
                        "collector.main",
                        "--sandbox-root",
                        str(sandbox_root),
                        "--api-url",
                        f"http://127.0.0.1:{port}",
                    ],
                    env=child_env,
                )
            time.sleep(2.0)
    finally:
        for proc in (col_proc, api_proc):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
