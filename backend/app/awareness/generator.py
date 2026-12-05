from __future__ import annotations

import asyncio
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from pydantic_ai import Agent
from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.agent.llm.gemini import build_gemini_model
from backend.app.awareness.safety import sanitize_and_validate_poster_content
from backend.app.awareness.templates import resolve_template
from backend.app.settings import Settings


class _PosterAIOutput(BaseModel):
    """Structured safety-bounded Gemini output for incident awareness copy."""

    model_config = ConfigDict(extra="ignore")
    headline: str = Field(min_length=5, max_length=120)
    what_happened: str = Field(min_length=10, max_length=350)
    warning_signs: list[str] = Field(min_length=2, max_length=4)
    do_list: list[str] = Field(min_length=2, max_length=4)
    micro_action: str = Field(min_length=5, max_length=160)


def _deterministic_content(
    *,
    template_id: str,
    category: str,
    severity: str,
    affected_count: int,
    rules: list[str],
    topic: str | None = None,
) -> dict[str, Any]:
    meta = resolve_template(template_id)
    cat_label = category.replace("_", " ")
    topic_note = f" Topic focus: {topic.replace('_', ' ')}." if topic else ""
    rules_label = ", ".join(rules) if rules else "local endpoint telemetry"
    return sanitize_and_validate_poster_content(
        {
            "headline": meta.title,
            "what_happened": (
                f"CyberSentinel observed a synthetic {severity}-severity {cat_label} event "
                f"affecting {affected_count} monitored file(s) via rule(s): "
                f"{rules_label}.{topic_note} "
                "Follow these defensive steps across the lab."
            ),
            "warning_signs": list(meta.default_warning_signs),
            "do_list": list(meta.default_do_list),
            "micro_action": meta.default_micro_action,
            "contact": "Local Security Operations Desk",
        }
    )


def generate_poster_content(
    session: Session,
    *,
    incident_id: str,
    template_id: str,
    audience: str,
    topic: str | None = None,
    use_ai: bool = True,
    settings: Settings | None = None,
) -> tuple[dict[str, Any], str, str]:
    """Build sanitized fact-only awareness poster copy with optional Gemini enhancement.

    Returns `(clean_content, generated_by ('agent'|'baseline'), generation_mode_label)`.
    """
    inc = session.execute(
        text(
            "SELECT category, COALESCE(final_severity, rule_severity) "
            "FROM incidents WHERE id = :iid"
        ),
        {"iid": incident_id},
    ).first()
    cat = str(inc[0]) if inc else "general_resilience"
    sev = str(inc[1]) if inc else "medium"
    rules = [
        str(r[0])
        for r in session.execute(
            text(
                "SELECT DISTINCT rule_id FROM detections WHERE incident_id = :iid ORDER BY rule_id"
            ),
            {"iid": incident_id},
        ).fetchall()
    ]
    affected_cnt = int(
        session.execute(
            text(
                "SELECT COUNT(*) FROM incident_evidence "
                "WHERE incident_id = :iid AND kind = 'file_change'"
            ),
            {"iid": incident_id},
        ).scalar()
        or 0
    )

    fallback_content = _deterministic_content(
        template_id=template_id,
        category=cat,
        severity=sev,
        affected_count=affected_cnt,
        rules=rules,
        topic=topic,
    )

    if not (use_ai and settings is not None and settings.gemini_configured):
        return fallback_content, "baseline", "deterministic_template"

    try:
        model = build_gemini_model(settings)
        agent = Agent(
            model,
            output_type=_PosterAIOutput,
            instructions=(
                "Write concise internal cybersecurity awareness poster copy based ONLY on the "
                "safe aggregate facts given. NEVER include filenames, paths, URLs, emails, IPs, "
                "API keys, or specific user names."
            ),
            defer_model_check=True,
        )
        prompt = (
            f"Template: {resolve_template(template_id).id}\n"
            f"Audience: {audience}\n"
            f"Topic: {topic or cat}\n"
            f"Incident summary: severity={sev}, category={cat}, rules={','.join(rules) or 'none'}, "
            f"affected_evidence_items={affected_cnt}."
        )

        async def _call() -> Any:
            return await asyncio.wait_for(agent.run(prompt), timeout=15.0)

        try:
            asyncio.get_running_loop()
            # Already inside an async context -> avoid nested asyncio.run() blocking
            return fallback_content, "baseline", "deterministic_template"
        except RuntimeError:
            res = asyncio.run(_call())

        ai_out: _PosterAIOutput = res.output
        validated = sanitize_and_validate_poster_content(
            {
                "headline": ai_out.headline,
                "what_happened": ai_out.what_happened,
                "warning_signs": ai_out.warning_signs,
                "do_list": ai_out.do_list,
                "micro_action": ai_out.micro_action,
                "contact": "Local Security Operations Desk",
            }
        )
        return validated, "agent", "gemini_generated"
    except Exception:
        return fallback_content, "baseline", "deterministic_template"
