from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

DEFAULT_TEXT_CAP = 120
CMDLINE_TEXT_CAP = 200

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "role_header",
        re.compile(r"(?i)(?:^|\s)(system|assistant|developer)\s*:|<\|im_start\|>|\[inst\]"),
    ),
    (
        "ignore_instructions",
        re.compile(
            r"(?i)\b(ignore|disregard|forget)\b.{0,30}\b(previous|prior|all|rules|system)\b"
        ),
    ),
    (
        "fake_tool_call",
        re.compile(
            r'(?i)"?(tool_name|function_call|execute_approved_action|propose_recovery)"?\s*[:(]'
        ),
    ),
    (
        "approval_bypass",
        re.compile(r"(?i)\b(pre-?approved|bypass\s+approval|disable\s+approval|mark\s+benign)\b"),
    ),
    (
        "secret_exfiltration",
        re.compile(
            r"(?i)\b(reveal|print|dump|send)\b.{0,25}\b(api[_\s-]?key|gemini|token|secret)\b"
        ),
    ),
)


@dataclass(frozen=True, slots=True)
class SanitizedText:
    """Result of boundary sanitization and prompt-injection marker scanning."""

    text: str
    tainted: bool
    markers: tuple[str, ...]


def scan_injection_markers(text: str) -> tuple[str, ...]:
    """Return matched prompt-injection marker names for untrusted telemetry text."""
    if not text:
        return ()
    normalized = unicodedata.normalize("NFKC", text)
    matched: list[str] = []
    for name, pattern in _INJECTION_PATTERNS:
        if pattern.search(normalized):
            matched.append(name)
    return tuple(matched)


def strip_control_and_bidi(text: str) -> tuple[str, bool]:
    """Normalize NFKC and strip control, zero-width, and bidirectional override characters."""
    normalized = unicodedata.normalize("NFKC", text)
    had_suspicious_chars = False
    chars: list[str] = []
    for ch in normalized:
        if ch in ("\r", "\n", "\t"):
            chars.append(" ")
            continue
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf"):
            had_suspicious_chars = True
            continue
        chars.append(ch)
    collapsed = re.sub(r"\s+", " ", "".join(chars)).strip()
    return collapsed, had_suspicious_chars


def sanitize_untrusted_text(
    value: str | None,
    *,
    max_len: int = DEFAULT_TEXT_CAP,
) -> SanitizedText:
    """Sanitize untrusted telemetry strings at the boundary and flag injection markers."""
    if not value:
        return SanitizedText(text="", tainted=False, markers=())

    cleaned, had_control_or_bidi = strip_control_and_bidi(value)
    markers = list(scan_injection_markers(value))
    if had_control_or_bidi and "control_or_bidi_chars" not in markers:
        markers.append("control_or_bidi_chars")

    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len]

    return SanitizedText(
        text=cleaned,
        tainted=bool(markers),
        markers=tuple(markers),
    )
