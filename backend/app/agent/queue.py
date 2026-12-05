from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from backend.app.core.audit import append_audit_entry
from backend.app.core.ids import new_ulid
from backend.app.core.sse import SSEHub
from backend.app.core.time import format_utc_iso, utc_now_iso
from backend.app.incidents.manager import transition_incident_status

DEFAULT_LEASE_SECONDS = 150


class JobEnqueueConflictError(Exception):
    """Raised when an active concurrent investigation job already exists for the incident."""


@dataclass(frozen=True, slots=True)
class EnqueueResult:
    """Result of enqueueing a persistent investigation job."""

    job_id: str
    incident_id: str
    job_type: str
    idempotency_key: str
    created: bool
    status: str


@dataclass(frozen=True, slots=True)
class LeasedJob:
    """Leased agent_jobs record ready for worker execution."""

    id: str
    incident_id: str
    job_type: str
    attempts: int
    max_attempts: int
    payload: dict[str, Any]
    idempotency_key: str


def enqueue_investigation_job(
    session: Session,
    *,
    incident_id: str,
    job_type: str,
    idempotency_key: str,
    payload: dict[str, Any] | None = None,
    max_attempts: int = 3,
    run_after: str | None = None,
) -> EnqueueResult:
    """Persistently and idempotently enqueue a background investigation job."""
    existing = session.execute(
        text("SELECT id, status FROM agent_jobs WHERE idempotency_key = :ik LIMIT 1"),
        {"ik": idempotency_key},
    ).first()
    if existing is not None:
        return EnqueueResult(
            job_id=str(existing[0]),
            incident_id=incident_id,
            job_type=job_type,
            idempotency_key=idempotency_key,
            created=False,
            status=str(existing[1]),
        )

    if job_type in ("investigate", "reinvestigate"):
        active = session.execute(
            text(
                """
                SELECT id FROM agent_jobs
                WHERE incident_id = :iid AND status IN ('queued', 'leased', 'running')
                LIMIT 1
                """
            ),
            {"iid": incident_id},
        ).first()
        if active is not None:
            raise JobEnqueueConflictError(
                f"Active job '{active[0]}' already exists for incident '{incident_id}'."
            )

    now = utc_now_iso()
    job_id = new_ulid()
    session.execute(
        text(
            """
            INSERT INTO agent_jobs (
              id, incident_id, job_type, status, idempotency_key,
              attempts, max_attempts, lease_until, run_after, payload_json,
              last_error, created_at, updated_at
            )
            VALUES (
              :id, :iid, :jtype, 'queued', :ik,
              0, :max_att, NULL, :run_after, :pj,
              NULL, :now, :now
            )
            """
        ),
        {
            "id": job_id,
            "iid": incident_id,
            "jtype": job_type,
            "ik": idempotency_key,
            "max_att": max_attempts,
            "run_after": run_after or now,
            "pj": json.dumps(payload or {}),
            "now": now,
        },
    )
    return EnqueueResult(
        job_id=job_id,
        incident_id=incident_id,
        job_type=job_type,
        idempotency_key=idempotency_key,
        created=True,
        status="queued",
    )


def lease_next_job(
    session_factory: sessionmaker[Session],
    *,
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
) -> LeasedJob | None:
    """Atomically lease the next due queued job without concurrent duplicate per incident."""
    now_dt = datetime.now(UTC)
    now_iso = format_utc_iso(now_dt)
    lease_until = format_utc_iso(now_dt + timedelta(seconds=lease_seconds))

    with session_factory() as session:
        with session.begin():
            row = session.execute(
                text(
                    """
                    SELECT j.id, j.incident_id, j.job_type, j.attempts, j.max_attempts,
                           j.payload_json, j.idempotency_key
                    FROM agent_jobs j
                    WHERE j.status = 'queued'
                      AND j.run_after <= :now
                      AND NOT EXISTS (
                        SELECT 1 FROM agent_jobs other
                        WHERE other.incident_id = j.incident_id
                          AND other.id != j.id
                          AND other.status IN ('leased', 'running')
                      )
                    ORDER BY j.run_after ASC, j.created_at ASC
                    LIMIT 1
                    """
                ),
                {"now": now_iso},
            ).first()
            if row is None:
                return None

            job_id = str(row[0])
            upd = session.execute(
                text(
                    """
                    UPDATE agent_jobs
                    SET status = 'leased',
                        attempts = attempts + 1,
                        lease_until = :lease,
                        updated_at = :now
                    WHERE id = :id AND status = 'queued'
                    """
                ),
                {"id": job_id, "lease": lease_until, "now": now_iso},
            )
            if upd.rowcount != 1:
                return None

            return LeasedJob(
                id=job_id,
                incident_id=str(row[1]),
                job_type=str(row[2]),
                attempts=int(row[3]) + 1,
                max_attempts=int(row[4]),
                payload=json.loads(str(row[5] or "{}")),
                idempotency_key=str(row[6]),
            )


def mark_job_running(
    session_factory: sessionmaker[Session],
    job_id: str,
    *,
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
) -> None:
    """Transition a leased job to running and refresh its lease."""
    now_dt = datetime.now(UTC)
    now_iso = format_utc_iso(now_dt)
    lease_until = format_utc_iso(now_dt + timedelta(seconds=lease_seconds))
    with session_factory() as session:
        with session.begin():
            session.execute(
                text(
                    """
                    UPDATE agent_jobs
                    SET status = 'running', lease_until = :lease, updated_at = :now
                    WHERE id = :id
                    """
                ),
                {"id": job_id, "lease": lease_until, "now": now_iso},
            )


def complete_job(session_factory: sessionmaker[Session], job_id: str) -> None:
    """Mark an investigation job done and clear its lease."""
    now_iso = utc_now_iso()
    with session_factory() as session:
        with session.begin():
            session.execute(
                text(
                    """
                    UPDATE agent_jobs
                    SET status = 'done', lease_until = NULL, updated_at = :now
                    WHERE id = :id
                    """
                ),
                {"id": job_id, "now": now_iso},
            )


def fail_job(
    session_factory: sessionmaker[Session],
    job_id: str,
    *,
    error: str,
    retry_delay_s: int = 5,
) -> str:
    """Handle bounded retry or move exhausted job to dead status and escalate incident."""
    now_dt = datetime.now(UTC)
    now_iso = format_utc_iso(now_dt)
    err_msg = error[:500]
    with session_factory() as session:
        with session.begin():
            row = session.execute(
                text("SELECT incident_id, attempts, max_attempts FROM agent_jobs WHERE id = :id"),
                {"id": job_id},
            ).first()
            if row is None:
                return "missing"
            inc_id, attempts, max_attempts = str(row[0]), int(row[1]), int(row[2])
            if attempts < max_attempts:
                retry_at = format_utc_iso(now_dt + timedelta(seconds=retry_delay_s))
                session.execute(
                    text(
                        """
                        UPDATE agent_jobs
                        SET status = 'queued',
                            lease_until = NULL,
                            run_after = :retry_at,
                            last_error = :err,
                            updated_at = :now
                        WHERE id = :id
                        """
                    ),
                    {"id": job_id, "retry_at": retry_at, "err": err_msg, "now": now_iso},
                )
                return "queued"

            session.execute(
                text(
                    """
                    UPDATE agent_jobs
                    SET status = 'dead',
                        lease_until = NULL,
                        last_error = :err,
                        updated_at = :now
                    WHERE id = :id
                    """
                ),
                {"id": job_id, "err": err_msg, "now": now_iso},
            )
            transition_incident_status(session, incident_id=inc_id, target_status="needs_human")
            append_audit_entry(
                session,
                actor="worker",
                actor_type="system",
                action="agent.job_dead",
                target_type="agent_job",
                target_id=job_id,
                details={"incident_id": inc_id, "attempts": attempts, "error": err_msg},
            )
            return "dead"


def recover_interrupted_jobs(
    session_factory: sessionmaker[Session],
    *,
    sse_hub: SSEHub | None = None,
) -> dict[str, int]:
    """Recover leased/running jobs and incomplete investigations after process restart."""
    now_iso = utc_now_iso()
    requeued = 0
    dead = 0

    with session_factory() as session:
        with session.begin():
            stuck_inv = session.execute(
                text(
                    """
                    SELECT id FROM agent_investigations
                    WHERE status IN ('queued', 'running')
                    """
                )
            ).fetchall()
            for (inv_id,) in stuck_inv:
                session.execute(
                    text(
                        """
                        UPDATE agent_investigations
                        SET status = 'failed',
                            termination_reason = 'interrupted_on_restart',
                            ended_at = :now
                        WHERE id = :id
                        """
                    ),
                    {"id": str(inv_id), "now": now_iso},
                )

            stuck_jobs = session.execute(
                text(
                    """
                    SELECT id, incident_id, attempts, max_attempts
                    FROM agent_jobs
                    WHERE status IN ('leased', 'running')
                    """
                )
            ).fetchall()

            for job_id, inc_id, attempts, max_attempts in stuck_jobs:
                jid_s = str(job_id)
                iid_s = str(inc_id)
                if int(attempts) < int(max_attempts):
                    session.execute(
                        text(
                            """
                            UPDATE agent_jobs
                            SET status = 'queued',
                                lease_until = NULL,
                                run_after = :now,
                                last_error = 'Recovered interrupted job on startup',
                                updated_at = :now
                            WHERE id = :id
                            """
                        ),
                        {"id": jid_s, "now": now_iso},
                    )
                    requeued += 1
                    if sse_hub is not None:
                        sse_hub.publish(
                            "agent.job",
                            {"job_id": jid_s, "incident_id": iid_s, "status": "queued"},
                        )
                else:
                    session.execute(
                        text(
                            """
                            UPDATE agent_jobs
                            SET status = 'dead',
                                lease_until = NULL,
                                last_error = 'Exhausted max attempts after crash recovery',
                                updated_at = :now
                            WHERE id = :id
                            """
                        ),
                        {"id": jid_s, "now": now_iso},
                    )
                    inc_st = session.execute(
                        text("SELECT status FROM incidents WHERE id = :id"),
                        {"id": iid_s},
                    ).scalar()
                    if inc_st not in ("resolved", "closed_benign", "needs_human"):
                        transition_incident_status(
                            session, incident_id=iid_s, target_status="needs_human"
                        )
                    dead += 1

            if requeued > 0 or dead > 0:
                append_audit_entry(
                    session,
                    actor="system",
                    actor_type="system",
                    action="agent.jobs_recovered",
                    target_type="agent_jobs",
                    target_id=None,
                    details={"requeued": requeued, "dead": dead},
                )

    return {"requeued": requeued, "dead": dead}
