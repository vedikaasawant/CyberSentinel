from __future__ import annotations

from backend.app.settings import PROJECT_ROOT


def test_gitignore_covers_sensitive_paths() -> None:
    """Verify .gitignore excludes .env, runtime data, virtualenvs, and node_modules."""
    gitignore = (PROJECT_ROOT / ".gitignore").read_text(encoding="utf-8")
    lines = {
        line.strip() for line in gitignore.splitlines() if line.strip() and not line.startswith("#")
    }
    for expected in (
        ".env",
        "!.env.example",
        ".venv/",
        "data/",
        "frontend/node_modules/",
        "frontend/dist/",
    ):
        assert expected in lines, f"Missing '{expected}' in .gitignore"
    assert (PROJECT_ROOT / ".env.example").is_file()
