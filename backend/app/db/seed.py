from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from backend.app.core.hashing import canonical_json
from backend.app.core.time import utc_now_iso
from backend.app.settings import Settings

DEFAULT_RULES: tuple[dict[str, object], ...] = (
    {
        "id": "R1",
        "name": "Mass file modification",
        "family": "file_activity",
        "severity_floor": "high",
        "mitre_technique": "T1486",
        "params": {"count": 8, "window_s": 10},
    },
    {
        "id": "R2",
        "name": "Mass file rename or extension change",
        "family": "file_activity",
        "severity_floor": "high",
        "mitre_technique": "T1486",
        "params": {"count": 5, "window_s": 10},
    },
    {
        "id": "R3",
        "name": "High-entropy file surge",
        "family": "file_activity",
        "severity_floor": "high",
        "mitre_technique": "T1486",
        "params": {"count": 3, "delta_min": 2.0, "entropy_floor": 7.2},
    },
    {
        "id": "R4",
        "name": "Canary file touched",
        "family": "canary",
        "severity_floor": "critical",
        "mitre_technique": "T1486",
        "params": {"canary_prefix": ".canary_"},
    },
    {
        "id": "R5",
        "name": "Recovery inhibition command marker",
        "family": "recovery_inhibition",
        "severity_floor": "high",
        "mitre_technique": "T1490",
        "params": {
            "patterns": [
                "vssadmin delete shadows",
                "wbadmin delete catalog",
                "bcdedit /set",
                "wmic shadowcopy delete",
            ]
        },
    },
    {
        "id": "R6",
        "name": "Backup failure or missed schedule",
        "family": "backup_health",
        "severity_floor": "medium",
        "mitre_technique": None,
        "params": {"max_missed_intervals": 2},
    },
    {
        "id": "R7",
        "name": "Collector heartbeat gap",
        "family": "telemetry_gap",
        "severity_floor": "high",
        "mitre_technique": "T1562.001",
        "params": {"missed_intervals": 3},
    },
    {
        "id": "R8",
        "name": "Script host launched from sandbox with encoded arguments",
        "family": "process",
        "severity_floor": "high",
        "mitre_technique": "T1059",
        "params": {
            "hosts": ["powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe"],
            "encoded_flags": ["-enc", "-encodedcommand", "frombase64string"],
        },
    },
)

# Deterministic valid Crockford Base32 ULIDs for synthetic simulated awareness recipients
DEFAULT_RECIPIENTS: tuple[dict[str, object], ...] = (
    {"id": "01JCYBERSENT1NE1REC0000001", "display_name": "IT Generalist", "role": "it"},
    {"id": "01JCYBERSENT1NE1REC0000002", "display_name": "Security Analyst", "role": "it"},
    {"id": "01JCYBERSENT1NE1REC0000003", "display_name": "Finance Staff", "role": "finance"},
    {"id": "01JCYBERSENT1NE1REC0000004", "display_name": "Operations Intern", "role": "general"},
    {"id": "01JCYBERSENT1NE1REC0000005", "display_name": "All Staff Digest", "role": "all_staff"},
)


def _seed_rules(session: Session, now: str) -> None:
    stmt = text(
        """
        INSERT INTO detection_rules (
          id, name, family, severity_floor, mitre_technique,
          params_json, enabled, version, updated_at
        )
        VALUES (
          :id, :name, :family, :severity_floor, :mitre_technique,
          :params_json, 1, 1, :updated_at
        )
        ON CONFLICT(id) DO NOTHING
        """
    )
    for rule in DEFAULT_RULES:
        session.execute(
            stmt,
            {
                "id": rule["id"],
                "name": rule["name"],
                "family": rule["family"],
                "severity_floor": rule["severity_floor"],
                "mitre_technique": rule["mitre_technique"],
                "params_json": canonical_json(rule["params"]),
                "updated_at": now,
            },
        )


def _seed_recipients(session: Session) -> None:
    stmt = text(
        """
        INSERT INTO recipients (id, display_name, role, active)
        VALUES (:id, :display_name, :role, 1)
        ON CONFLICT(id) DO NOTHING
        """
    )
    for recipient in DEFAULT_RECIPIENTS:
        session.execute(stmt, recipient)


def _seed_app_settings(session: Session, settings: Settings, now: str) -> None:
    # Never store secrets in app_settings; secrets come from environment variables only.
    defaults: dict[str, object] = {
        "analysis_mode": settings.analysis_mode,
        "llm_provider": settings.llm_provider,
        "llm_model": settings.llm_model,
        "heartbeat_interval_s": settings.heartbeat_interval_s,
        "backup_interval_s": settings.backup_interval_s,
        "verify_interval_s": settings.verify_interval_s,
        "approval_expiry_minutes": 30,
    }
    stmt = text(
        """
        INSERT INTO app_settings (key, value_json, updated_at, updated_by)
        VALUES (:key, :value_json, :updated_at, 'system_seed')
        ON CONFLICT(key) DO NOTHING
        """
    )
    for key, value in defaults.items():
        session.execute(
            stmt,
            {
                "key": key,
                "value_json": canonical_json(value),
                "updated_at": now,
            },
        )


def seed_defaults(session_factory: sessionmaker[Session], settings: Settings) -> None:
    """Idempotently seed rules R1-R8, synthetic recipients, and non-secret app settings."""
    now = utc_now_iso()
    with session_factory() as session:
        with session.begin():
            _seed_rules(session, now)
            _seed_recipients(session)
            _seed_app_settings(session, settings, now)
