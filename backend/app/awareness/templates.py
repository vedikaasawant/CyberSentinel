from __future__ import annotations

import html
import textwrap
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class PosterTemplateMeta:
    """Visual styling and semantic defaults for a CyberSentinel awareness template."""

    id: str
    title: str
    subtitle: str
    accent_hex: str
    accent_soft_hex: str
    badge_label: str
    icon_svg_path: str
    default_warning_signs: tuple[str, ...]
    default_do_list: tuple[str, ...]
    default_micro_action: str


POSTER_TEMPLATES: dict[str, PosterTemplateMeta] = {
    "ransomware_alert": PosterTemplateMeta(
        id="ransomware_alert",
        title="Ransomware & Mass Encryption Alert",
        subtitle="Rapid detection, containment, and verified clean recovery",
        accent_hex="#a61b1b",
        accent_soft_hex="#fbeaea",
        badge_label="RANSOMWARE RESPONSE",
        icon_svg_path=(
            "M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3z"
            "m-1 14v-2h2v2h-2zm0-4V7h2v5h-2z"
        ),
        default_warning_signs=(
            "Unexpected file renames or unfamiliar extensions appearing rapidly",
            "Existing documents failing to open or displaying scrambled bytes",
            "Suspicious prompts to delete shadow copies or skip backups",
        ),
        default_do_list=(
            "Disconnect or report suspected endpoints immediately without rebooting",
            "Do not pay ransom demands or execute unverified decryption tools",
            "Wait for verified pre-incident backup inspection and operator approval",
        ),
        default_micro_action="Locate your team's Security Operations escalation channel now.",
    ),
    "phishing_attachment": PosterTemplateMeta(
        id="phishing_attachment",
        title="Phishing & Suspicious Attachments",
        subtitle="Stop script-host macros and deceptive links before execution",
        accent_hex="#1f4e79",
        accent_soft_hex="#e6eff7",
        badge_label="PHISHING DEFENCE",
        icon_svg_path=(
            "M20 4H4c-1.1 0-2 .9-2 2v12c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2V6c0-1.1-.9-2-2-2z"
            "m0 4l-8 5-8-5V6l8 5 8-5v2z"
        ),
        default_warning_signs=(
            "Urgent invoice, payroll, or account-reset messages from outside senders",
            "Requests to enable document macros or run downloaded scripts",
            "Mismatched sender display names compared with actual reply details",
        ),
        default_do_list=(
            "Verify unexpected financial or credential requests over a separate trusted channel",
            "Never enable macros or bypass script warnings on unsolicited attachments",
            "Report suspicious messages immediately using your internal reporting button",
        ),
        default_micro_action="Check the sender verification rule for urgent payment requests.",
    ),
    "password_security": PosterTemplateMeta(
        id="password_security",
        title="Password & Account Security",
        subtitle="Strong unique credentials and MFA protect backup and recovery consoles",
        accent_hex="#946200",
        accent_soft_hex="#fbf3dc",
        badge_label="IDENTITY HYGIENE",
        icon_svg_path=(
            "M18 8h-1V6c0-2.76-2.24-5-5-5S7 3.24 7 6v2H6c-1.1 0-2 .9-2 2v10c0 1.1.9 2 2 2h12"
            "c1.1 0 2-.9 2-2V10c0-1.1-.9-2-2-2zm-6 9c-1.1 0-2-.9-2-2s.9-2 2-2 2 .9 2 2-.9 2-2 2z"
            "M9 8V6c0-1.66 1.34-3 3-3s3 1.34 3 3v2H9z"
        ),
        default_warning_signs=(
            "Unexpected multi-factor authentication prompts you did not initiate",
            "Shared local accounts or reused passwords across lab and work tools",
            "Plaintext operator tokens or API keys stored outside protected folders",
        ),
        default_do_list=(
            "Use unique passphrases of 14+ characters backed by an approved password manager",
            "Deny unsolicited MFA push approvals and notify security operations at once",
            "Rotate local credentials promptly if a host shows anomalous script activity",
        ),
        default_micro_action="Confirm MFA is active and unique on your primary accounts.",
    ),
    "backup_hygiene": PosterTemplateMeta(
        id="backup_hygiene",
        title="Backup & Verified Recovery Hygiene",
        subtitle="Backups only count when integrity-verified and safe before the attack",
        accent_hex="#2e7d4f",
        accent_soft_hex="#e8f4ec",
        badge_label="VERIFIED RECOVERY",
        icon_svg_path=(
            "M12 2C6.48 2 2 4.24 2 7v10c0 2.76 4.48 5 10 5s10-2.24 10-5V7c0-2.76-4.48-5-10-5z"
            "m0 18c-4.42 0-8-1.57-8-3.5v-2.61c1.73 1.25 4.69 2.11 8 2.11s6.27-.86 8-2.11v2.61"
            "c0 1.93-3.58 3.5-8 3.5zm0-6c-4.42 0-8-1.57-8-3.5V7.89c1.73 1.25 4.69 2.11 8 2.11"
            "s6.27-.86 8-2.11v2.61c0 1.93-3.58 3.5-8 3.5z"
        ),
        default_warning_signs=(
            "Missed endpoint heartbeats leaving silent windows in monitoring history",
            "Snapshots taken after suspicious edits or failing sampled checksum verification",
            "Attempts to disable collector monitoring or clear backup schedules",
        ),
        default_do_list=(
            "Keep endpoint monitoring active so clean-point timestamps stay trustworthy",
            "Verify snapshot hashes and structural integrity before authorizing restoration",
            "Quarantine existing affected files before writing restored clean versions",
        ),
        default_micro_action="Verify when your department's latest clean backup completed.",
    ),
}

# Alias legacy template IDs cleanly to the 4 flagship templates
TEMPLATE_ALIASES: dict[str, str] = {
    "phishing_macro": "phishing_attachment",
    "telemetry_integrity": "backup_hygiene",
    "general_resilience": "password_security",
}


def resolve_template(template_id: str) -> PosterTemplateMeta:
    """Resolve a template ID (including legacy M5 IDs) to one of the 4 flagship templates."""
    canonical = TEMPLATE_ALIASES.get(template_id, template_id)
    return POSTER_TEMPLATES.get(canonical, POSTER_TEMPLATES["ransomware_alert"])


def _svg_lines(text_value: str, width: int, max_lines: int) -> list[str]:
    wrapped = textwrap.wrap(text_value.strip(), width=width) or [""]
    if len(wrapped) > max_lines:
        wrapped = wrapped[:max_lines]
        wrapped[-1] = wrapped[-1][: max(0, width - 3)].rstrip() + "..."
    return [html.escape(line, quote=True) for line in wrapped]


def render_poster_svg(
    *,
    template_id: str,
    audience: str,
    revision: int,
    status: str,
    content: dict[str, Any],
) -> str:
    """Render deterministic printable A4-aspect CyberSentinel SVG poster."""
    meta = resolve_template(template_id)
    headline_lines = _svg_lines(str(content.get("headline", meta.title)), width=42, max_lines=2)
    summary_lines = _svg_lines(str(content.get("what_happened", "")), width=76, max_lines=4)
    warnings = [str(x) for x in (content.get("warning_signs") or meta.default_warning_signs)[:4]]
    actions = [str(x) for x in (content.get("do_list") or meta.default_do_list)[:4]]
    micro = _svg_lines(
        str(content.get("micro_action", meta.default_micro_action)), width=72, max_lines=2
    )
    contact = html.escape(str(content.get("contact", "Local Security Operations Desk")), quote=True)
    aud_label = html.escape(audience.replace("_", " ").upper(), quote=True)

    font = 'font-family="IBM Plex Sans, Segoe UI, sans-serif"'
    parts: list[str] = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 1120" width="800" height="1120">',
        '<rect x="0" y="0" width="800" height="1120" fill="#f6f7f9"/>',
        '<rect x="28" y="28" width="744" height="1064" rx="6" '
        'fill="#ffffff" stroke="#d9dee5" stroke-width="2"/>',
        f'<rect x="28" y="28" width="744" height="12" fill="{meta.accent_hex}"/>',
        f'<text x="64" y="78" {font} font-size="14" font-weight="700" '
        'fill="#1a2230">CYBERSENTINEL — SECURITY AWARENESS</text>',
        f'<rect x="540" y="58" width="196" height="28" rx="4" fill="{meta.accent_soft_hex}"/>',
        f'<text x="638" y="77" text-anchor="middle" {font} font-size="11" font-weight="700" '
        f'fill="{meta.accent_hex}">{html.escape(meta.badge_label)}</text>',
        f'<rect x="64" y="106" width="52" height="52" rx="6" fill="{meta.accent_soft_hex}"/>',
        '<g transform="translate(78,120)"><svg viewBox="0 0 24 24" width="24" height="24">'
        f'<path fill="{meta.accent_hex}" d="{meta.icon_svg_path}"/></svg></g>',
    ]

    y = 128
    for idx, line in enumerate(headline_lines):
        parts.append(
            f'<text x="132" y="{y + idx * 34}" {font} font-size="26" '
            f'font-weight="700" fill="#1a2230">{line}</text>'
        )

    parts.append(
        f'<text x="132" y="202" {font} font-size="13" fill="#5b6675">'
        f"Audience: {aud_label}  •  Revision v{revision}  •  Status: {html.escape(status.upper())}"
        "</text>"
    )
    parts.append('<line x1="64" y1="224" x2="736" y2="224" stroke="#d9dee5" stroke-width="1"/>')

    parts.append(
        f'<text x="64" y="262" {font} font-size="12" font-weight="700" '
        'fill="#5b6675">CONTEXT &amp; WHY THIS MATTERS</text>'
    )
    parts.append(
        '<rect x="64" y="276" width="672" height="122" rx="4" fill="#f8fafc" stroke="#d9dee5"/>'
    )
    for idx, line in enumerate(summary_lines):
        parts.append(
            f'<text x="84" y="{308 + idx * 24}" {font} font-size="15" fill="#1a2230">{line}</text>'
        )

    parts.append(
        f'<text x="64" y="438" {font} font-size="12" font-weight="700" '
        'fill="#5b6675">WARNING SIGNS TO WATCH FOR</text>'
    )
    wy = 456
    for idx, w in enumerate(warnings):
        box_y = wy + idx * 58
        parts.append(
            f'<rect x="64" y="{box_y}" width="672" height="48" rx="4" '
            f'fill="{meta.accent_soft_hex}" stroke="#e2e8f0"/>'
        )
        w_lines = _svg_lines(w, width=72, max_lines=2)
        for li, wl in enumerate(w_lines):
            prefix = "!  " if li == 0 else "   "
            parts.append(
                f'<text x="84" y="{box_y + 21 + li * 16}" {font} font-size="13.5" '
                f'font-weight="600" fill="#1a2230">{prefix}{wl}</text>'
            )

    parts.append(
        f'<text x="64" y="720" {font} font-size="12" font-weight="700" '
        'fill="#5b6675">REQUIRED TEAM ACTIONS</text>'
    )
    ay = 738
    for idx, act in enumerate(actions):
        row_y = ay + idx * 58
        parts.append(
            f'<rect x="64" y="{row_y}" width="672" height="48" rx="4" '
            'fill="#ffffff" stroke="#d9dee5"/>'
        )
        parts.append(f'<circle cx="88" cy="{row_y + 24}" r="11" fill="#1f4e79"/>')
        parts.append(
            f'<text x="88" y="{row_y + 28}" text-anchor="middle" {font} font-size="11" '
            f'font-weight="700" fill="#ffffff">{idx + 1}</text>'
        )
        a_lines = _svg_lines(act, width=68, max_lines=2)
        for li, al in enumerate(a_lines):
            parts.append(
                f'<text x="112" y="{row_y + 21 + li * 16}" {font} '
                f'font-size="13.5" fill="#1a2230">{al}</text>'
            )

    parts.append(
        '<rect x="64" y="982" width="672" height="62" rx="4" fill="#eef3f8" stroke="#c8d6e5"/>'
    )
    parts.append(
        f'<text x="84" y="1005" {font} font-size="11" font-weight="700" '
        'fill="#1f4e79">IMMEDIATE MICRO-ACTION</text>'
    )
    parts.append(
        f'<text x="84" y="1028" {font} font-size="14" font-weight="600" '
        f'fill="#1a2230">{micro[0]}</text>'
    )
    parts.append(
        f'<text x="64" y="1072" {font} font-size="12" fill="#5b6675">'
        f"Escalation Contact: {contact}  •  CyberSentinel — Detect. Investigate. Educate. Recover."
        "</text>"
    )
    parts.append("</svg>")
    return "\n".join(parts)


def render_poster_print_html(
    *,
    poster_id: str,
    svg_markup: str,
    headline: str,
) -> str:
    """Wrap deterministic SVG into a print/Save-as-PDF standalone HTML document."""
    safe_title = html.escape(headline, quote=True)
    safe_id = html.escape(poster_id, quote=True)
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>CyberSentinel Poster {safe_id} — {safe_title}</title>
  <style>
    @page {{ size: A4 portrait; margin: 12mm; }}
    body {{
      margin: 0; padding: 16px; background: #f6f7f9;
      display: flex; justify-content: center; font-family: system-ui, sans-serif;
    }}
    .sheet {{ max-width: 800px; width: 100%; }}
    .toolbar {{
      margin-bottom: 12px; display: flex;
      justify-content: space-between; align-items: center;
    }}
    .btn {{
      padding: 6px 12px; background: #1f4e79; color: #fff;
      border: 0; border-radius: 4px; cursor: pointer; font-size: 13px;
    }}
    @media print {{ .toolbar {{ display: none; }} body {{ background: #fff; padding: 0; }} }}
    svg {{ width: 100%; height: auto; display: block; }}
  </style>
</head>
<body>
  <div class="sheet">
    <div class="toolbar">
      <span>CyberSentinel Awareness Poster ({safe_id})</span>
      <button class="btn" onclick="window.print()">Print / Save as PDF</button>
    </div>
    {svg_markup}
  </div>
</body>
</html>
"""
