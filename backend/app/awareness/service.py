from __future__ import annotations

import json
import statistics
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from backend.app.awareness.generator import generate_poster_content
from backend.app.awareness.safety import sanitize_and_validate_poster_content, scan_poster_content
from backend.app.awareness.templates import (
    POSTER_TEMPLATES,
    render_poster_print_html,
    render_poster_svg,
    resolve_template,
)
from backend.app.core.audit import append_audit_entry
from backend.app.core.hashing import canonical_json, canonical_sha256
from backend.app.core.ids import new_ulid
from backend.app.core.sanitize import sanitize_untrusted_text
from backend.app.core.sse import SSEHub
from backend.app.core.time import format_utc_iso, parse_utc_iso, utc_now_iso
from backend.app.db.session import db_transaction
from backend.app.settings import Settings


class AwarenessNotFoundError(Exception):
    """Raised when a poster, campaign, or distribution record does not exist."""


class AwarenessConflictError(Exception):
    """Raised on duplicate acknowledgement or invalid poster status transition."""


def list_posters(
    session: Session,
    *,
    incident_id: str | None = None,
    status: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """List incident-linked awareness posters ordered newest first."""
    clauses = ["1=1"]
    params: dict[str, Any] = {"lim": limit}
    if incident_id:
        clauses.append("ap.incident_id = :iid")
        params["iid"] = incident_id
    if status:
        clauses.append("ap.status = :st")
        params["st"] = status

    rows = session.execute(
        text(
            f"""
            SELECT ap.id, ap.incident_id, ap.campaign_id, ap.template_id, ap.audience,
                   ap.status, ap.generated_by, ap.content_json, ap.safety_check_json,
                   ap.revision, ap.created_at, ap.updated_at, ap.published_at,
                   i.title, i.category
            FROM awareness_posters ap
            JOIN incidents i ON i.id = ap.incident_id
            WHERE {" AND ".join(clauses)}
            ORDER BY ap.updated_at DESC, ap.id DESC
            LIMIT :lim
            """
        ),
        params,
    ).fetchall()

    out = []
    for r in rows:
        content = json.loads(str(r[7]))
        out.append(
            {
                "id": str(r[0]),
                "incident_id": str(r[1]),
                "campaign_id": str(r[2]) if r[2] else None,
                "template_id": resolve_template(str(r[3])).id,
                "audience": str(r[4]),
                "status": str(r[5]),
                "generated_by": str(r[6]),
                "headline": content.get("headline", ""),
                "content": content,
                "safety_check": json.loads(str(r[8])),
                "revision": int(r[9]),
                "created_at": str(r[10]),
                "updated_at": str(r[11]),
                "published_at": str(r[12]) if r[12] else None,
                "incident_title": str(r[13]),
                "incident_category": str(r[14]),
            }
        )
    return out


def get_poster_detail(session: Session, poster_id: str) -> dict[str, Any]:
    """Return poster content, safety verification, deterministic SVG preview, and approval."""
    r = session.execute(
        text(
            """
            SELECT ap.id, ap.incident_id, ap.campaign_id, ap.template_id, ap.audience,
                   ap.status, ap.generated_by, ap.content_json, ap.safety_check_json,
                   ap.revision, ap.created_at, ap.updated_at, ap.published_at,
                   i.title, i.category, COALESCE(i.final_severity, i.rule_severity)
            FROM awareness_posters ap
            JOIN incidents i ON i.id = ap.incident_id
            WHERE ap.id = :pid
            """
        ),
        {"pid": poster_id},
    ).first()
    if r is None:
        raise AwarenessNotFoundError(f"Poster '{poster_id}' not found.")

    content = json.loads(str(r[7]))
    svg_markup = render_poster_svg(
        template_id=str(r[3]),
        audience=str(r[4]),
        revision=int(r[9]),
        status=str(r[5]),
        content=content,
    )
    appr = session.execute(
        text(
            """
            SELECT id, status, plan_hash, expires_at, decided_at
            FROM approval_requests
            WHERE kind = 'publish_poster' AND subject_id = :pid
            ORDER BY created_at DESC LIMIT 1
            """
        ),
        {"pid": poster_id},
    ).first()

    return {
        "poster": {
            "id": str(r[0]),
            "incident_id": str(r[1]),
            "campaign_id": str(r[2]) if r[2] else None,
            "template_id": resolve_template(str(r[3])).id,
            "audience": str(r[4]),
            "status": str(r[5]),
            "generated_by": str(r[6]),
            "revision": int(r[9]),
            "created_at": str(r[10]),
            "updated_at": str(r[11]),
            "published_at": str(r[12]) if r[12] else None,
            "incident_title": str(r[13]),
            "incident_category": str(r[14]),
            "incident_severity": str(r[15]),
        },
        "content": content,
        "safety_check": json.loads(str(r[8])),
        "svg_markup": svg_markup,
        "approval": (
            {
                "id": str(appr[0]),
                "status": str(appr[1]),
                "plan_hash": str(appr[2]),
                "expires_at": str(appr[3]),
                "decided_at": str(appr[4]) if appr[4] else None,
            }
            if appr is not None
            else None
        ),
        "templates": [
            {"id": t.id, "title": t.title, "subtitle": t.subtitle}
            for t in POSTER_TEMPLATES.values()
        ],
    }


def export_poster_artifact(session: Session, poster_id: str, *, fmt: str) -> tuple[str, str]:
    """Return `(content_str, media_type)` for `'svg'` or printable `'html'` export."""
    detail = get_poster_detail(session, poster_id)
    svg = str(detail["svg_markup"])
    if fmt == "svg":
        return svg, "image/svg+xml"
    html_doc = render_poster_print_html(
        poster_id=poster_id,
        svg_markup=svg,
        headline=str(detail["content"].get("headline", "CyberSentinel Poster")),
    )
    return html_doc, "text/html"


def create_generated_poster(
    session_factory: sessionmaker[Session],
    *,
    incident_id: str,
    template_id: str,
    audience: str,
    topic: str | None = None,
    use_ai: bool = True,
    settings: Settings | None = None,
    actor: str = "local_operator",
    sse_hub: SSEHub | None = None,
) -> dict[str, Any]:
    """Generate and persist a safety-checked awareness poster draft for an incident."""
    resolved_tpl = resolve_template(template_id).id
    with session_factory() as ro_s:
        exists = ro_s.execute(
            text("SELECT id FROM incidents WHERE id = :iid"), {"iid": incident_id}
        ).first()
        if exists is None:
            raise AwarenessNotFoundError(f"Incident '{incident_id}' not found.")
        content, gen_by, gen_mode = generate_poster_content(
            ro_s,
            incident_id=incident_id,
            template_id=resolved_tpl,
            audience=audience,
            topic=topic,
            use_ai=use_ai,
            settings=settings,
        )

    safety = scan_poster_content(content).to_dict()
    poster_id = new_ulid()
    now = utc_now_iso()
    with db_transaction(session_factory) as session:
        session.execute(
            text(
                """
                INSERT INTO awareness_posters (
                  id, incident_id, campaign_id, template_id, audience, status,
                  generated_by, content_json, safety_check_json, revision, created_at, updated_at
                )
                VALUES (
                  :id, :iid, NULL, :tid, :aud, 'draft',
                  :gby, :cj, :scj, 1, :now, :now
                )
                """
            ),
            {
                "id": poster_id,
                "iid": incident_id,
                "tid": resolved_tpl,
                "aud": audience,
                "gby": gen_by,
                "cj": canonical_json(content),
                "scj": canonical_json(safety),
                "now": now,
            },
        )
        append_audit_entry(
            session,
            actor=actor,
            actor_type="human",
            action="poster.generated",
            target_type="awareness_poster",
            target_id=poster_id,
            details={"incident_id": incident_id, "template_id": resolved_tpl, "mode": gen_mode},
        )

    if sse_hub is not None:
        sse_hub.publish(
            "poster.updated",
            {"poster_id": poster_id, "status": "draft", "revision": 1},
        )
    with session_factory() as s:
        res = get_poster_detail(s, poster_id)
    res["generation_mode"] = gen_mode
    return res


def update_poster_content(
    session_factory: sessionmaker[Session],
    *,
    poster_id: str,
    updates: dict[str, Any],
    actor: str = "local_operator",
    sse_hub: SSEHub | None = None,
) -> dict[str, Any]:
    """Edit draft/edited poster fields, run safety scanner, and increment revision."""
    with db_transaction(session_factory) as session:
        row = session.execute(
            text(
                "SELECT status, content_json, revision, template_id, audience "
                "FROM awareness_posters WHERE id = :pid"
            ),
            {"pid": poster_id},
        ).first()
        if row is None:
            raise AwarenessNotFoundError(f"Poster '{poster_id}' not found.")
        cur_status, cur_json, cur_rev, cur_tpl, cur_aud = (
            str(row[0]),
            json.loads(str(row[1])),
            int(row[2]),
            str(row[3]),
            str(row[4]),
        )
        if cur_status not in ("draft", "edited"):
            raise AwarenessConflictError(
                f"Poster in status '{cur_status}' cannot be edited directly."
            )

        merged = dict(cur_json)
        for field in (
            "headline",
            "what_happened",
            "warning_signs",
            "do_list",
            "micro_action",
            "contact",
        ):
            if updates.get(field) is not None:
                merged[field] = updates[field]

        clean_content = sanitize_and_validate_poster_content(merged)
        safety = scan_poster_content(clean_content).to_dict()
        new_tpl = resolve_template(str(updates.get("template_id") or cur_tpl)).id
        new_aud = str(updates.get("audience") or cur_aud)
        new_rev = cur_rev + 1
        now = utc_now_iso()

        session.execute(
            text(
                """
                UPDATE awareness_posters
                SET template_id = :tid, audience = :aud, status = 'edited',
                    content_json = :cj, safety_check_json = :scj,
                    revision = :rev, updated_at = :now
                WHERE id = :pid
                """
            ),
            {
                "tid": new_tpl,
                "aud": new_aud,
                "cj": canonical_json(clean_content),
                "scj": canonical_json(safety),
                "rev": new_rev,
                "now": now,
                "pid": poster_id,
            },
        )
        append_audit_entry(
            session,
            actor=actor,
            actor_type="human",
            action="poster.edited",
            target_type="awareness_poster",
            target_id=poster_id,
            details={"revision": new_rev, "template_id": new_tpl},
        )

    if sse_hub is not None:
        sse_hub.publish(
            "poster.updated",
            {"poster_id": poster_id, "status": "edited", "revision": new_rev},
        )
    with session_factory() as s:
        return get_poster_detail(s, poster_id)


def request_poster_publish_approval(
    session_factory: sessionmaker[Session],
    *,
    poster_id: str,
    audience: str | None = None,
    actor: str = "local_operator",
    sse_hub: SSEHub | None = None,
) -> dict[str, Any]:
    """Create a pending publish_poster approval request without publishing immediately."""
    with db_transaction(session_factory) as session:
        row = session.execute(
            text(
                "SELECT incident_id, status, audience, content_json, safety_check_json, revision "
                "FROM awareness_posters WHERE id = :pid"
            ),
            {"pid": poster_id},
        ).first()
        if row is None:
            raise AwarenessNotFoundError(f"Poster '{poster_id}' not found.")
        inc_id, cur_st, cur_aud, cj, _scj, rev = (
            str(row[0]),
            str(row[1]),
            str(row[2]),
            json.loads(str(row[3])),
            str(row[4]),
            int(row[5]),
        )
        if cur_st not in ("draft", "edited"):
            raise AwarenessConflictError(
                f"Poster '{poster_id}' is '{cur_st}'; only draft or edited posters can publish."
            )

        # Ensure safety validation still passes cleanly before requesting publication
        sanitize_and_validate_poster_content(cj)
        chosen_aud = audience or cur_aud
        now = utc_now_iso()
        exp = format_utc_iso(datetime.now(UTC) + timedelta(minutes=30))
        plan_obj = {
            "kind": "publish_poster",
            "poster_id": poster_id,
            "incident_id": inc_id,
            "audience": chosen_aud,
            "revision": rev,
            "content_sha256": canonical_sha256(cj),
        }
        plan_hash = canonical_sha256(plan_obj)
        appr_id = new_ulid()

        session.execute(
            text(
                "UPDATE approval_requests SET status = 'invalidated' "
                "WHERE subject_id = :pid AND kind = 'publish_poster' AND status = 'pending'"
            ),
            {"pid": poster_id},
        )
        session.execute(
            text(
                """
                INSERT INTO approval_requests (
                  id, kind, incident_id, subject_id, plan_json, plan_hash,
                  status, requested_by, restore_mode, expires_at, created_at
                )
                VALUES (
                  :id, 'publish_poster', :iid, :subj, :pj, :ph,
                  'pending', :actor, NULL, :exp, :now
                )
                """
            ),
            {
                "id": appr_id,
                "iid": inc_id,
                "subj": poster_id,
                "pj": canonical_json(plan_obj),
                "ph": plan_hash,
                "actor": actor,
                "exp": exp,
                "now": now,
            },
        )
        session.execute(
            text(
                "UPDATE awareness_posters SET status = 'pending_approval', "
                "audience = :aud, updated_at = :now WHERE id = :pid"
            ),
            {"aud": chosen_aud, "now": now, "pid": poster_id},
        )
        append_audit_entry(
            session,
            actor=actor,
            actor_type="human",
            action="poster.publish_requested",
            target_type="awareness_poster",
            target_id=poster_id,
            details={"approval_id": appr_id, "audience": chosen_aud, "revision": rev},
        )

    if sse_hub is not None:
        sse_hub.publish(
            "approval.requested",
            {"approval_id": appr_id, "kind": "publish_poster", "status": "pending"},
        )
        sse_hub.publish(
            "poster.updated",
            {"poster_id": poster_id, "status": "pending_approval", "revision": rev},
        )
    return {
        "approval_id": appr_id,
        "poster_id": poster_id,
        "status": "pending_approval",
        "plan_hash": plan_hash,
    }


def list_campaigns(session: Session) -> list[dict[str, Any]]:
    """List local awareness campaigns with real distribution & acknowledgement counts."""
    rows = session.execute(
        text(
            "SELECT id, name, incident_id, status, created_at, closed_at "
            "FROM awareness_campaigns ORDER BY created_at DESC"
        )
    ).fetchall()
    items: list[dict[str, Any]] = []
    for r in rows:
        cid = str(r[0])
        metrics = get_campaign_detail(session, cid)["metrics"]
        items.append(
            {
                "id": cid,
                "name": str(r[1]),
                "incident_id": str(r[2]) if r[2] else None,
                "status": str(r[3]),
                "created_at": str(r[4]),
                "closed_at": str(r[5]) if r[5] else None,
                "distribution_mode": "local_simulated",
                **metrics,
            }
        )
    return items


def create_campaign(
    session_factory: sessionmaker[Session],
    *,
    name: str,
    incident_id: str | None = None,
    actor: str = "local_operator",
) -> dict[str, Any]:
    """Create a local simulated awareness campaign."""
    cid = new_ulid()
    now = utc_now_iso()
    clean_name = sanitize_untrusted_text(name, max_len=120).text.strip()
    with db_transaction(session_factory) as session:
        session.execute(
            text(
                """
                INSERT INTO awareness_campaigns (id, name, incident_id, status, created_at)
                VALUES (:id, :nm, :iid, 'active', :now)
                """
            ),
            {"id": cid, "nm": clean_name, "iid": incident_id, "now": now},
        )
        append_audit_entry(
            session,
            actor=actor,
            actor_type="human",
            action="campaign.created",
            target_type="awareness_campaign",
            target_id=cid,
            details={"name": clean_name, "incident_id": incident_id},
        )
    with session_factory() as s:
        return get_campaign_detail(s, cid)


def distribute_poster_to_campaign(
    session_factory: sessionmaker[Session],
    *,
    campaign_id: str,
    poster_id: str,
    actor: str = "local_operator",
) -> dict[str, Any]:
    """Distribute a published poster to simulated local lab recipients cleanly."""
    now = utc_now_iso()
    created = 0
    with db_transaction(session_factory) as session:
        camp = session.execute(
            text("SELECT id FROM awareness_campaigns WHERE id = :cid"), {"cid": campaign_id}
        ).first()
        if camp is None:
            raise AwarenessNotFoundError(f"Campaign '{campaign_id}' not found.")
        post = session.execute(
            text("SELECT status, audience FROM awareness_posters WHERE id = :pid"),
            {"pid": poster_id},
        ).first()
        if post is None:
            raise AwarenessNotFoundError(f"Poster '{poster_id}' not found.")
        if str(post[0]) != "published":
            raise AwarenessConflictError(
                "Only published (human-approved) posters can be distributed."
            )

        session.execute(
            text("UPDATE awareness_posters SET campaign_id = :cid WHERE id = :pid"),
            {"cid": campaign_id, "pid": poster_id},
        )
        rec_rows = session.execute(
            text("SELECT id FROM recipients WHERE active = 1 ORDER BY id")
        ).fetchall()
        for (rid,) in rec_rows:
            exists = session.execute(
                text(
                    "SELECT id FROM poster_distributions "
                    "WHERE poster_id = :pid AND recipient_id = :rid"
                ),
                {"pid": poster_id, "rid": str(rid)},
            ).first()
            if exists is None:
                session.execute(
                    text(
                        """
                        INSERT INTO poster_distributions (id, poster_id, recipient_id, delivered_at)
                        VALUES (:id, :pid, :rid, :now)
                        """
                    ),
                    {"id": new_ulid(), "pid": poster_id, "rid": str(rid), "now": now},
                )
                created += 1

        append_audit_entry(
            session,
            actor=actor,
            actor_type="human",
            action="poster.distributed_simulated",
            target_type="awareness_campaign",
            target_id=campaign_id,
            details={"poster_id": poster_id, "recipients_delivered": created},
        )

    with session_factory() as s:
        return get_campaign_detail(s, campaign_id)


def get_campaign_detail(session: Session, campaign_id: str) -> dict[str, Any]:
    """Return campaign posters, simulated delivery counts, and n>=3 median acknowledge time."""
    camp = session.execute(
        text(
            "SELECT id, name, incident_id, status, created_at, closed_at "
            "FROM awareness_campaigns WHERE id = :cid"
        ),
        {"cid": campaign_id},
    ).first()
    if camp is None:
        raise AwarenessNotFoundError(f"Campaign '{campaign_id}' not found.")

    posters = session.execute(
        text(
            "SELECT id, template_id, audience, status, revision, published_at "
            "FROM awareness_posters WHERE campaign_id = :cid ORDER BY created_at DESC"
        ),
        {"cid": campaign_id},
    ).fetchall()

    dists = session.execute(
        text(
            """
            SELECT pd.id, pd.poster_id, pd.recipient_id, r.display_name, r.role,
                   pd.delivered_at, pd.viewed_at, ack.acknowledged_at, ack.micro_action_choice
            FROM poster_distributions pd
            JOIN awareness_posters ap ON ap.id = pd.poster_id
            JOIN recipients r ON r.id = pd.recipient_id
            LEFT JOIN acknowledgements ack ON ack.distribution_id = pd.id
            WHERE ap.campaign_id = :cid
            ORDER BY pd.delivered_at DESC, r.display_name ASC
            """
        ),
        {"cid": campaign_id},
    ).fetchall()

    ack_deltas: list[float] = []
    viewed_cnt = 0
    ack_cnt = 0
    dist_items = []
    for d in dists:
        if d[6] is not None:
            viewed_cnt += 1
        if d[7] is not None:
            ack_cnt += 1
            delta = (parse_utc_iso(str(d[7])) - parse_utc_iso(str(d[5]))).total_seconds()
            ack_deltas.append(max(0.0, delta))
        dist_items.append(
            {
                "distribution_id": str(d[0]),
                "poster_id": str(d[1]),
                "recipient_id": str(d[2]),
                "recipient_name": str(d[3]),
                "role": str(d[4]),
                "delivered_at": str(d[5]),
                "viewed_at": str(d[6]) if d[6] else None,
                "acknowledged_at": str(d[7]) if d[7] else None,
                "micro_action_choice": str(d[8]) if d[8] else None,
            }
        )

    median_ack_s = round(float(statistics.median(ack_deltas)), 2) if len(ack_deltas) >= 3 else None

    return {
        "campaign": {
            "id": str(camp[0]),
            "name": str(camp[1]),
            "incident_id": str(camp[2]) if camp[2] else None,
            "status": str(camp[3]),
            "created_at": str(camp[4]),
            "closed_at": str(camp[5]) if camp[5] else None,
            "distribution_mode": "local_simulated",
        },
        "posters": [
            {
                "id": str(p[0]),
                "template_id": str(p[1]),
                "audience": str(p[2]),
                "status": str(p[3]),
                "revision": int(p[4]),
                "published_at": str(p[5]) if p[5] else None,
            }
            for p in posters
        ],
        "distributions": dist_items,
        "metrics": {
            "distributed": len(dist_items),
            "viewed": viewed_cnt,
            "acknowledged": ack_cnt,
            "sample_size": len(ack_deltas),
            "median_time_to_acknowledge_s": median_ack_s,
        },
    }


def list_recipients(session: Session) -> list[dict[str, Any]]:
    """Return active simulated recipients for local inbox testing."""
    rows = session.execute(
        text("SELECT id, display_name, role, active FROM recipients ORDER BY display_name ASC")
    ).fetchall()
    return [
        {"id": str(r[0]), "display_name": str(r[1]), "role": str(r[2]), "active": bool(r[3])}
        for r in rows
    ]


def get_recipient_inbox(session: Session, recipient_id: str) -> list[dict[str, Any]]:
    """List locally delivered awareness posters for a simulated recipient."""
    rows = session.execute(
        text(
            """
            SELECT pd.id, pd.poster_id, ap.template_id, ap.content_json, ap.revision,
                   pd.delivered_at, pd.viewed_at, ack.acknowledged_at, ack.micro_action_choice
            FROM poster_distributions pd
            JOIN awareness_posters ap ON ap.id = pd.poster_id
            LEFT JOIN acknowledgements ack ON ack.distribution_id = pd.id
            WHERE pd.recipient_id = :rid
            ORDER BY pd.delivered_at DESC
            """
        ),
        {"rid": recipient_id},
    ).fetchall()
    return [
        {
            "distribution_id": str(r[0]),
            "poster_id": str(r[1]),
            "template_id": resolve_template(str(r[2])).id,
            "content": json.loads(str(r[3])),
            "revision": int(r[4]),
            "delivered_at": str(r[5]),
            "viewed_at": str(r[6]) if r[6] else None,
            "acknowledged_at": str(r[7]) if r[7] else None,
            "micro_action_choice": str(r[8]) if r[8] else None,
        }
        for r in rows
    ]


def mark_distribution_viewed(
    session_factory: sessionmaker[Session], *, distribution_id: str
) -> dict[str, Any]:
    """Record first view timestamp for a simulated local distribution."""
    now = utc_now_iso()
    with db_transaction(session_factory) as session:
        row = session.execute(
            text("SELECT viewed_at FROM poster_distributions WHERE id = :did"),
            {"did": distribution_id},
        ).first()
        if row is None:
            raise AwarenessNotFoundError(f"Distribution '{distribution_id}' not found.")
        if row[0] is None:
            session.execute(
                text("UPDATE poster_distributions SET viewed_at = :now WHERE id = :did"),
                {"now": now, "did": distribution_id},
            )
    return {"distribution_id": distribution_id, "viewed_at": str(row[0] or now)}


def acknowledge_distribution(
    session_factory: sessionmaker[Session],
    *,
    distribution_id: str,
    micro_action_choice: str | None = None,
    sse_hub: SSEHub | None = None,
) -> dict[str, Any]:
    """Record one-time recipient acknowledgement with 409 on repeat attempts."""
    now = utc_now_iso()
    ack_id = new_ulid()
    clean_choice = (
        sanitize_untrusted_text(micro_action_choice, max_len=120).text
        if micro_action_choice
        else None
    )
    with db_transaction(session_factory) as session:
        dist = session.execute(
            text("SELECT poster_id, viewed_at FROM poster_distributions WHERE id = :did"),
            {"did": distribution_id},
        ).first()
        if dist is None:
            raise AwarenessNotFoundError(f"Distribution '{distribution_id}' not found.")
        existing = session.execute(
            text("SELECT id FROM acknowledgements WHERE distribution_id = :did"),
            {"did": distribution_id},
        ).first()
        if existing is not None:
            raise AwarenessConflictError("Distribution was already acknowledged.")

        if dist[1] is None:
            session.execute(
                text("UPDATE poster_distributions SET viewed_at = :now WHERE id = :did"),
                {"now": now, "did": distribution_id},
            )
        session.execute(
            text(
                """
                INSERT INTO acknowledgements (
                  id, distribution_id, acknowledged_at, micro_action_choice
                )
                VALUES (:id, :did, :now, :choice)
                """
            ),
            {"id": ack_id, "did": distribution_id, "now": now, "choice": clean_choice},
        )
        poster_id = str(dist[0])

    if sse_hub is not None:
        sse_hub.publish(
            "ack.received",
            {"poster_id": poster_id, "distribution_id": distribution_id},
        )
    return {
        "id": ack_id,
        "distribution_id": distribution_id,
        "acknowledged_at": now,
        "micro_action_choice": clean_choice,
    }
