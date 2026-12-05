from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from backend.app.core.sanitize import scan_injection_markers, strip_control_and_bidi

_URL_PATTERN = re.compile(
    r"(?i)(?:https?://|ftp://|www\.|\b[a-z0-9-]+\.(?:com|org|net|io|ru|cn|invalid|biz|info)\b)"
)
_PATH_PATTERN = re.compile(
    r"(?:[a-zA-Z]:\\[^\s\"']*|(?:^|\s)/(?:etc|usr|var|home|root|tmp|opt|bin|windows)/[^\s\"']*|\.\.[\\/])"
)
_EMAIL_PATTERN = re.compile(r"(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b")
_SECRET_PATTERN = re.compile(r"(?i)(?:AIza[0-9A-Za-z_-]{10,}|CS_COLLECTOR_SECRET|GEMINI_API_KEY)")


class PosterSafetyError(Exception):
    """Raised when poster text violates path/URL/email/secret/injection safety checks."""

    def __init__(self, message: str, *, details: dict[str, Any]) -> None:
        super().__init__(message)
        self.details = details


@dataclass(frozen=True, slots=True)
class PosterSafetyResult:
    """Structured safety verification report stored on awareness_posters."""

    passed: bool
    markers: tuple[str, ...]
    paths_found: bool
    urls_found: bool
    emails_found: bool
    secrets_found: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "markers": list(self.markers),
            "paths_found": self.paths_found,
            "urls_found": self.urls_found,
            "emails_found": self.emails_found,
            "secrets_found": self.secrets_found,
        }


def scan_poster_content(content: dict[str, Any]) -> PosterSafetyResult:
    """Verify all poster fields contain zero URLs, file paths, emails, secrets, or injection."""
    strings: list[str] = []
    for key in ("headline", "what_happened", "micro_action", "contact"):
        val = content.get(key)
        if isinstance(val, str):
            strings.append(val)
    for list_key in ("warning_signs", "do_list"):
        items = content.get(list_key)
        if isinstance(items, list):
            strings.extend(str(it) for it in items)

    joined = "\n".join(strings)
    markers = scan_injection_markers(joined)
    paths_found = bool(_PATH_PATTERN.search(joined))
    urls_found = bool(_URL_PATTERN.search(joined))
    emails_found = bool(_EMAIL_PATTERN.search(joined))
    secrets_found = bool(_SECRET_PATTERN.search(joined))

    passed = not (markers or paths_found or urls_found or emails_found or secrets_found)
    return PosterSafetyResult(
        passed=passed,
        markers=markers,
        paths_found=paths_found,
        urls_found=urls_found,
        emails_found=emails_found,
        secrets_found=secrets_found,
    )


def sanitize_and_validate_poster_content(content: dict[str, Any]) -> dict[str, Any]:
    """Strip control/bidi characters, apply length caps, and reject unsafe content."""
    clean: dict[str, Any] = {
        "headline": strip_control_and_bidi(str(content.get("headline", "")))[0].strip()[:120],
        "what_happened": strip_control_and_bidi(str(content.get("what_happened", "")))[0].strip()[
            :360
        ],
        "warning_signs": [
            strip_control_and_bidi(str(x))[0].strip()[:140]
            for x in (content.get("warning_signs") or [])[:5]
            if str(x).strip()
        ],
        "do_list": [
            strip_control_and_bidi(str(x))[0].strip()[:160]
            for x in (content.get("do_list") or [])[:5]
            if str(x).strip()
        ],
        "micro_action": strip_control_and_bidi(str(content.get("micro_action", "")))[0].strip()[
            :180
        ],
        "contact": strip_control_and_bidi(str(content.get("contact", "")))[0].strip()[:100],
    }
    if not clean["headline"] or not clean["what_happened"] or not clean["do_list"]:
        raise PosterSafetyError(
            "Poster headline, explanation, and action checklist are required.",
            details={"reason": "missing_required_fields"},
        )

    res = scan_poster_content(clean)
    if not res.passed:
        raise PosterSafetyError(
            "Poster content rejected by safety scanner (paths, URLs, emails, secrets, injection).",
            details=res.to_dict(),
        )
    return clean
