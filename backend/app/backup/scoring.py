from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Literal

from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.core.time import parse_utc_iso

SignalState = Literal["pass", "fail", "na", "missing"]
Verdict = Literal["verified_structural", "likely_clean", "unverified", "suspect"]
ConfidenceLabel = Literal["low", "medium", "high"]

SIGNAL_WEIGHTS: dict[str, int] = {
    "T": 3,
    "L": 3,
    "S": 2,
    "E": 1,
    "X": 1,
    "H": 2,
    "D": 1,
}
HEAVY_SIGNALS = ("T", "L", "S", "H")
LIGHT_SIGNALS = ("E", "X", "D")
COMPRESSED_EXEMPT_FTYPES = frozenset({"docx", "xlsx", "pdf", "zip", "gz", "png", "jpg", "7z"})
TYPE_ENTROPY_BASELINES: dict[str, float] = {
    "txt": 4.75,
    "md": 4.75,
    "csv": 4.70,
    "json": 4.70,
}

MANDATORY_UNCERTAINTIES: tuple[str, ...] = (
    "Semantic tampering that preserves structure and entropy is undetectable.",
    "Compressed formats (docx, xlsx, pdf, zip) are exempt from the entropy signal.",
    "Clock skew between endpoint telemetry and backup timestamps is assumed to be zero.",
    "Compromise occurring before the first recorded baseline is unknown.",
    (
        "A matching checksum proves the object is unchanged since backup, "
        "not that it was clean when backed up."
    ),
)


@dataclass(frozen=True, slots=True)
class SignalDetail:
    """Single evidence signal evaluation result."""

    signal: str
    weight: int
    state: SignalState
    reason: str


@dataclass(frozen=True, slots=True)
class FileSnapshotAssessment:
    """Deterministic per-(file, snapshot) assessment produced by assess_snapshot."""

    file_id: str
    snapshot_id: str
    rel_path: str
    verdict: Verdict
    score: float  # weighted pass fraction over applicable signals (sorting aid only)
    signals: dict[str, SignalDetail]
    reasons: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class SnapshotAssessmentResult:
    """Complete deterministic assessment for a snapshot across requested files."""

    snapshot_id: str
    integrity_status: str
    per_file: tuple[FileSnapshotAssessment, ...]
    summary: dict[str, int]
    uncertainties: tuple[str, ...] = MANDATORY_UNCERTAINTIES


def compute_verdict(signals: dict[str, SignalDetail]) -> tuple[Verdict, float]:
    """Apply exact Blueprint Section 8.7 verdict rules and weighted sorting score."""
    t_state = signals["T"].state
    l_state = signals["L"].state
    h_state = signals["H"].state

    other_fails = sum(1 for k in ("S", "E", "X", "H", "D") if signals[k].state == "fail")
    heavy_missing = any(signals[k].state == "missing" for k in HEAVY_SIGNALS)
    light_missing = sum(1 for k in LIGHT_SIGNALS if signals[k].state == "missing")
    applicable = [s for s in signals.values() if s.state != "na"]

    if not applicable:
        score = 0.0
    else:
        total_w = sum(s.weight for s in applicable)
        pass_w = sum(s.weight for s in applicable if s.state == "pass")
        score = round(pass_w / total_w, 4) if total_w > 0 else 0.0

    if t_state == "fail" or l_state == "fail" or other_fails >= 2:
        return "suspect", score
    if h_state == "fail" or heavy_missing or light_missing >= 2:
        return "unverified", score
    if all(s.state == "pass" for s in applicable):
        return "verified_structural", score
    return "likely_clean", score


def compute_recommendation_confidence(
    chosen_assessments: list[tuple[FileSnapshotAssessment, str]],
    *,
    accepted_unverified: set[str] | None = None,
) -> ConfidenceLabel:
    """Compute ordinal overall recommendation confidence per Blueprint Section 8.7."""
    if not chosen_assessments:
        return "low"
    accepted = accepted_unverified or set()
    all_clean_verdicts = all(
        a.verdict in ("verified_structural", "likely_clean") for a, _ in chosen_assessments
    )
    all_verified_integrity = all(ist in ("sampled_ok", "full_ok") for _, ist in chosen_assessments)
    if all_clean_verdicts and all_verified_integrity:
        return "high"

    if any(a.verdict == "suspect" for a, _ in chosen_assessments):
        return "low"
    if any(a.verdict == "unverified" and a.file_id in accepted for a, _ in chosen_assessments):
        return "medium"
    return "low"


def assess_snapshot(
    session: Session,
    *,
    snapshot_id: str,
    file_ids: list[str] | None = None,
    first_suspicious_at: str,
    post_incident_hashes: set[str] | None = None,
    legitimate_change_hashes: dict[str, set[str]] | None = None,
    delta_anomaly_threshold: int = 8,
) -> SnapshotAssessmentResult:
    """Deterministically evaluate 7 evidence signals for each (file, snapshot) pair."""
    snap_row = session.execute(
        text(
            """
            SELECT bs.id, bs.scope_id, bs.prev_snapshot_id, bs.status,
                   bs.started_at, bs.completed_at, bs.integrity_status,
                   ps.endpoint_id, e.heartbeat_interval_s
            FROM backup_snapshots bs
            JOIN protected_scopes ps ON ps.id = bs.scope_id
            JOIN endpoints e ON e.id = ps.endpoint_id
            WHERE bs.id = :sid
            """
        ),
        {"sid": snapshot_id},
    ).first()
    if snap_row is None:
        raise ValueError(f"Snapshot '{snapshot_id}' not found.")

    (
        _,
        scope_id,
        prev_snap_id,
        snap_status,
        snap_started_at,
        snap_completed_at,
        integrity_status,
        endpoint_id,
        hb_interval_s,
    ) = snap_row

    if snap_status != "complete" or not snap_completed_at:
        raise ValueError(f"Snapshot '{snapshot_id}' is not complete.")

    first_susp_dt = parse_utc_iso(first_suspicious_at)
    snap_start_dt = parse_utc_iso(str(snap_started_at))
    snap_comp_dt = parse_utc_iso(str(snap_completed_at))
    snap_duration_s = max(0.0, (snap_comp_dt - snap_start_dt).total_seconds())
    margin_s = max(2.0 * float(hb_interval_s or 5), snap_duration_s)

    # T Temporal (snapshot-level)
    t_cutoff = first_susp_dt - timedelta(seconds=margin_s)
    t_passes = snap_start_dt < first_susp_dt and snap_comp_dt <= t_cutoff
    t_detail = SignalDetail(
        signal="T",
        weight=SIGNAL_WEIGHTS["T"],
        state="pass" if t_passes else "fail",
        reason=(
            f"completed_at ({snap_completed_at}) <= cutoff ({t_cutoff.isoformat()})"
            if t_passes
            else f"snapshot window [{snap_started_at}, {snap_completed_at}] overlaps/exceeds "
            f"suspicious boundary (margin {margin_s:.1f}s)"
        ),
    )

    # H Monitoring health (snapshot-level)
    h_detail = _evaluate_health_signal(
        session,
        endpoint_id=str(endpoint_id),
        snap_started_at=str(snap_started_at),
        snap_completed_at=str(snap_completed_at),
        hb_interval_s=int(hb_interval_s or 5),
    )

    # Load manifest files in current snapshot
    man_rows = session.execute(
        text(
            """
            SELECT bmf.file_id, bmf.rel_path, bmf.sha256, bmf.entropy,
                   bmf.ftype, bmf.structure_ok,
                   fb.rel_path AS base_rel_path, fb.entropy AS base_entropy
            FROM backup_manifest_files bmf
            JOIN file_baselines fb ON fb.id = bmf.file_id
            WHERE bmf.snapshot_id = :sid
            ORDER BY bmf.rel_path ASC
            """
        ),
        {"sid": snapshot_id},
    ).fetchall()

    # Load previous snapshot manifest for Lineage (L) and Delta sanity (D)
    prev_map: dict[str, str] = {}
    d_detail: SignalDetail
    if prev_snap_id is None:
        d_detail = SignalDetail(
            signal="D",
            weight=SIGNAL_WEIGHTS["D"],
            state="na",
            reason="First snapshot in chain; delta sanity not applicable.",
        )
    else:
        prev_rows = session.execute(
            text("SELECT file_id, sha256 FROM backup_manifest_files WHERE snapshot_id = :pid"),
            {"pid": prev_snap_id},
        ).fetchall()
        prev_map = {str(r[0]): str(r[1]) for r in prev_rows}
        curr_map = {str(r[0]): str(r[2]) for r in man_rows}
        all_fids = set(prev_map.keys()) | set(curr_map.keys())
        changed_count = sum(1 for fid in all_fids if prev_map.get(fid) != curr_map.get(fid))
        d_ok = changed_count < delta_anomaly_threshold
        d_detail = SignalDetail(
            signal="D",
            weight=SIGNAL_WEIGHTS["D"],
            state="pass" if d_ok else "fail",
            reason=(
                f"{changed_count} changed files since prev snapshot (< {delta_anomaly_threshold})"
                if d_ok
                else f"Anomalous churn: {changed_count} changed (>= {delta_anomaly_threshold})"
            ),
        )

    post_hashes = post_incident_hashes or set()
    legit_hashes = legitimate_change_hashes or {}
    wanted = set(file_ids) if file_ids is not None else None

    per_file: list[FileSnapshotAssessment] = []
    verdict_counts: dict[str, int] = {
        "verified_structural": 0,
        "likely_clean": 0,
        "unverified": 0,
        "suspect": 0,
    }

    for row in man_rows:
        fid, rel_path, sha, ent, ftype, struct_ok, base_rel, base_ent = row
        fid_s = str(fid)
        if wanted is not None and fid_s not in wanted:
            continue
        rel_s = str(rel_path)
        sha_s = str(sha)
        ftype_s = str(ftype).lower()
        ent_f = float(ent)

        # L Lineage
        if prev_snap_id is None or fid_s not in prev_map:
            l_detail = SignalDetail(
                signal="L",
                weight=SIGNAL_WEIGHTS["L"],
                state="na",
                reason="File first appears in this snapshot.",
            )
        else:
            prev_sha = prev_map[fid_s]
            in_post = sha_s in post_hashes
            unchanged_or_legit = sha_s == prev_sha or sha_s in legit_hashes.get(fid_s, set())
            l_ok = unchanged_or_legit and not in_post
            l_detail = SignalDetail(
                signal="L",
                weight=SIGNAL_WEIGHTS["L"],
                state="pass" if l_ok else "fail",
                reason=(
                    "Hash matches previous snapshot or recorded legitimate change."
                    if l_ok
                    else (
                        "Hash matches known post-incident state."
                        if in_post
                        else "Unexplained hash divergence from previous snapshot."
                    )
                ),
            )

        # S Structure
        if ftype_s == "other":
            s_detail = SignalDetail(
                signal="S",
                weight=SIGNAL_WEIGHTS["S"],
                state="na",
                reason="Unknown file type; structural validation not applicable.",
            )
        else:
            s_ok = bool(struct_ok)
            s_detail = SignalDetail(
                signal="S",
                weight=SIGNAL_WEIGHTS["S"],
                state="pass" if s_ok else "fail",
                reason="Format structure valid."
                if s_ok
                else f"Format validation failed ({ftype_s}).",
            )

        # E Entropy
        if ftype_s in COMPRESSED_EXEMPT_FTYPES:
            e_detail = SignalDetail(
                signal="E",
                weight=SIGNAL_WEIGHTS["E"],
                state="na",
                reason=f"Compressed container '{ftype_s}' is exempt from entropy signal.",
            )
        else:
            type_ref = TYPE_ENTROPY_BASELINES.get(ftype_s)
            if base_ent is not None and float(base_ent) <= 5.5:
                ref_ent: float | None = float(base_ent)
            else:
                ref_ent = (
                    type_ref
                    if type_ref is not None
                    else (float(base_ent) if base_ent is not None else None)
                )

            if ref_ent is None:
                e_detail = SignalDetail(
                    signal="E",
                    weight=SIGNAL_WEIGHTS["E"],
                    state="missing",
                    reason="Baseline entropy missing.",
                )
            else:
                diff = abs(ent_f - ref_ent)
                e_ok = diff <= 0.5
                e_detail = SignalDetail(
                    signal="E",
                    weight=SIGNAL_WEIGHTS["E"],
                    state="pass" if e_ok else "fail",
                    reason=(
                        f"Entropy {ent_f:.2f} within 0.5 of baseline {ref_ent:.2f}."
                        if e_ok
                        else (
                            f"Entropy {ent_f:.2f} deviates by {diff:.2f}"
                            f" (> 0.5) from baseline {ref_ent:.2f}."
                        )
                    ),
                )

        # X Extension
        if not base_rel:
            x_detail = SignalDetail(
                signal="X",
                weight=SIGNAL_WEIGHTS["X"],
                state="na",
                reason="New file; baseline extension not applicable.",
            )
        else:
            x_ok = Path(rel_s).name == Path(str(base_rel)).name
            x_detail = SignalDetail(
                signal="X",
                weight=SIGNAL_WEIGHTS["X"],
                state="pass" if x_ok else "fail",
                reason=(
                    "Filename and extension match baseline."
                    if x_ok
                    else f"Name/extension mismatch vs baseline '{base_rel}'."
                ),
            )

        sig_map = {
            "T": t_detail,
            "L": l_detail,
            "S": s_detail,
            "E": e_detail,
            "X": x_detail,
            "H": h_detail,
            "D": d_detail,
        }
        verdict, score = compute_verdict(sig_map)
        verdict_counts[verdict] += 1
        reasons = tuple(s.reason for s in sig_map.values() if s.state in ("fail", "missing"))
        per_file.append(
            FileSnapshotAssessment(
                file_id=fid_s,
                snapshot_id=snapshot_id,
                rel_path=rel_s,
                verdict=verdict,
                score=score,
                signals=sig_map,
                reasons=reasons,
            )
        )

    return SnapshotAssessmentResult(
        snapshot_id=snapshot_id,
        integrity_status=str(integrity_status),
        per_file=tuple(per_file),
        summary=verdict_counts,
    )


def _evaluate_health_signal(
    session: Session,
    *,
    endpoint_id: str,
    snap_started_at: str,
    snap_completed_at: str,
    hb_interval_s: int,
) -> SignalDetail:
    """Check heartbeat continuity and absence of detections across the snapshot window."""
    det_count = session.execute(
        text(
            """
            SELECT COUNT(*) FROM detections
            WHERE endpoint_id = :ep AND ts >= :st AND ts <= :end
              AND severity IN ('medium', 'high', 'critical')
            """
        ),
        {"ep": endpoint_id, "st": snap_started_at, "end": snap_completed_at},
    ).scalar()
    if det_count and int(det_count) > 0:
        return SignalDetail(
            signal="H",
            weight=SIGNAL_WEIGHTS["H"],
            state="fail",
            reason=f"{int(det_count)} detection(s) fired inside snapshot window.",
        )

    # Check if endpoint has any heartbeats at all; if none recorded around window, mark missing
    hb_rows = session.execute(
        text(
            """
            SELECT ts FROM telemetry_events
            WHERE endpoint_id = :ep AND type = 'heartbeat'
              AND ts >= :st AND ts <= :end
            ORDER BY ts ASC
            """
        ),
        {"ep": endpoint_id, "st": snap_started_at, "end": snap_completed_at},
    ).fetchall()
    total_hb = session.execute(
        text(
            "SELECT COUNT(*) FROM telemetry_events WHERE endpoint_id = :ep AND type = 'heartbeat'"
        ),
        {"ep": endpoint_id},
    ).scalar()

    if not total_hb:
        return SignalDetail(
            signal="H",
            weight=SIGNAL_WEIGHTS["H"],
            state="missing",
            reason="No heartbeat telemetry recorded for endpoint.",
        )

    # Check gap against start/end if window longer than 3 heartbeat intervals
    start_dt = parse_utc_iso(snap_started_at)
    comp_dt = parse_utc_iso(snap_completed_at)
    max_gap_s = max(1, hb_interval_s) * 3
    if (comp_dt - start_dt).total_seconds() > max_gap_s and not hb_rows:
        return SignalDetail(
            signal="H",
            weight=SIGNAL_WEIGHTS["H"],
            state="fail",
            reason="Heartbeat telemetry missing across snapshot window.",
        )

    if len(hb_rows) >= 2:
        prev_dt = parse_utc_iso(str(hb_rows[0][0]))
        for r in hb_rows[1:]:
            cur_dt = parse_utc_iso(str(r[0]))
            if (cur_dt - prev_dt).total_seconds() > max_gap_s:
                return SignalDetail(
                    signal="H",
                    weight=SIGNAL_WEIGHTS["H"],
                    state="fail",
                    reason="Heartbeat gap exceeded 3 intervals inside snapshot window.",
                )
            prev_dt = cur_dt

    return SignalDetail(
        signal="H",
        weight=SIGNAL_WEIGHTS["H"],
        state="pass",
        reason="Heartbeats continuous and no medium+ detections during snapshot window.",
    )
