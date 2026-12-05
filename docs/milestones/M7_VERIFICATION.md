# M7 Verification Report — Awareness Poster Studio

- **Milestone:** M7 — Awareness poster studio
- **Status:** `verified`
- **Date:** 2026-12-05
- **Branch / Tag:** `main` / `m7-verified`

## 1. Deliverables & Acceptance Criteria

| Requirement | Implementation | Verified Behavior |
| --- | --- | --- |
| Reusable poster templates (`4` flagship designs) | [templates.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/awareness/templates.py) | Built 4 clean light-first HTML/SVG layouts (`ransomware_alert`, `phishing_attachment`, `password_security`, `backup_hygiene`) with distinct headers, vector icons, warning signs, numbered actions, micro-actions, and CyberSentinel branding; maps legacy M5 template IDs cleanly. |
| AI & deterministic poster generator | [generator.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/awareness/generator.py) | Grounds poster copy strictly on sanitized aggregate incident facts (category, severity, rules, evidence counts — zero raw paths, filenames, secrets, or PII); uses `gemini-3.5-flash-lite` structured output when enabled/available and clearly falls back to `deterministic_template` when unavailable. |
| Safety scanner | [safety.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/awareness/safety.py) | Rejects URLs, Windows/POSIX/traversal paths, email addresses, API key patterns, and `S17` prompt-injection markers (`422 E_SAFETY_REJECTED`) on generation, edits, and publish requests. |
| Approval-gated publication, export & local simulated metrics | [service.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/awareness/service.py), [awareness.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/api/routers/awareness.py), [approvals/service.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/approvals/service.py) | Supports `GET/POST /posters/generate`, `PATCH /posters/{id}` (revision increment), `GET /posters/{id}/export` (SVG + print/PDF HTML), `POST /posters/{id}/request-publish` (`kind='publish_poster'` approval required prior to `published`), `POST/GET /campaigns`, `POST /campaigns/{id}/distribute` (explicitly marked `local_simulated`), `GET /recipients`, `GET /inbox/{id}`, `POST /distributions/{id}/view`, and `POST /distributions/{id}/acknowledge` (`409` duplicate guard; median computed only when `sample_size >= 3`). |

## 2. Verification Results

- **`.\.venv\Scripts\ruff.exe check backend collector lab eval run.py`:** `All checks passed!` (`150` files formatted cleanly)
- **`.\.venv\Scripts\pytest.exe backend/tests/unit/test_awareness_studio.py backend/tests/security/test_approval_bypass_s16.py -vv`:** **`3 passed in 5.08s`** (`test_awareness_templates_safety_approval_publish_export_and_metrics` verified all 4 XML-valid SVGs, printable HTML export, `422` scanner blocks, revision tracking, `409` distribution gate prior to approval, `publish_poster` approval execution, duplicate ack `409`, and `n < 3` -> `null` vs `n == 3` real median).
