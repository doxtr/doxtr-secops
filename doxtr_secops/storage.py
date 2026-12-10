"""Canonical sharded CSV persistence, deterministic IDs, and fingerprinting for ``doxtr-secops``."""

from __future__ import annotations

import csv
import datetime
import hashlib
import json
import re
from dataclasses import replace
from pathlib import Path
from typing import AbstractSet, Dict, Iterable, List, Optional, Sequence, Tuple

from .model import CLOSED_STATUSES, OPEN_STATUSES, ItemRecord, RemediationRecord
from .periods import classify_period_kind

REMEDIATION_CSV_HEADERS: Tuple[str, ...] = (
    "item_id",
    "target_id",
    "component",
    "status",
    "current_version",
    "remediation_type",
    "compensating_control",
    "reachability",
    "reported_by",
    "started_at",
    "resolved_at",
    "planned_pi",
    "planned_sprint",
    "planned_date",
    "ticket",
    "notes",
)

ITEM_CSV_HEADERS: Tuple[str, ...] = (
    "item_id",
    "item_type",
    "title",
    "severity",
    "affected_components",
    "affected_versions",
    "fixed_version",
    "raised_at",
    "due_date",
    "owner_team",
    "cve_ids",
    "cvss_score",
    "cvss_vector",
    "cwe",
    "kev",
    "epss",
    "exploit_maturity",
    "url",
    "tags",
)


def slugify(name: str) -> str:
    """Convert a team or ART display name into a clean lowercase filename slug."""
    cleaned = re.sub(r"[^a-z0-9]+", "-", (name or "").strip().lower()).strip("-")
    return cleaned or "unassigned"


def team_remediation_csv_path(
    remediations_dir: Path,
    team: str,
    art: str = "",
) -> Path:
    """Return canonical sharded CSV path ``<remediations_dir>/[<art>/]team-<team>.csv``."""
    team_slug = slugify(team)
    if (art or "").strip():
        return remediations_dir / slugify(art) / f"team-{team_slug}.csv"
    return remediations_dir / f"team-{team_slug}.csv"


def _fmt_date(d: Optional[datetime.date]) -> str:
    return d.isoformat() if d is not None else ""


def write_remediations_csv(path: Path, records: Sequence[RemediationRecord]) -> Path:
    """Write deduplicated, deterministically sorted remediation rows to UTF-8 CSV."""
    deduped: Dict[Tuple[str, str, str], RemediationRecord] = {}
    for rec in records:
        deduped[rec.key] = rec
    ordered = sorted(
        deduped.values(),
        key=lambda r: (r.item_id, r.target_id, r.component.strip().lower()),
    )

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(REMEDIATION_CSV_HEADERS)
        for r in ordered:
            writer.writerow([
                r.item_id,
                r.target_id,
                r.component,
                r.status,
                r.current_version,
                r.remediation_type,
                r.compensating_control,
                r.reachability,
                r.reported_by,
                _fmt_date(r.started_at),
                _fmt_date(r.resolved_at),
                r.planned_pi,
                r.planned_sprint,
                _fmt_date(r.planned_date),
                r.ticket,
                r.notes,
            ])
    return path


def write_items_csv(path: Path, records: Sequence[ItemRecord]) -> Path:
    """Write deduplicated, deterministically sorted item rows to UTF-8 CSV."""
    deduped: Dict[str, ItemRecord] = {}
    for item in records:
        deduped[item.item_id] = item
    ordered = sorted(deduped.values(), key=lambda i: i.item_id)

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(ITEM_CSV_HEADERS)
        for it in ordered:
            writer.writerow([
                it.item_id,
                it.item_type,
                it.title,
                it.severity,
                ";".join(it.affected_components),
                it.affected_versions,
                it.fixed_version,
                _fmt_date(it.raised_at),
                _fmt_date(it.due_date),
                it.owner_team,
                ";".join(it.cve_ids),
                "" if it.cvss_score is None else str(it.cvss_score),
                it.cvss_vector,
                ";".join(it.cwe),
                "true" if it.kev else "false",
                "" if it.epss is None else str(it.epss),
                it.exploit_maturity,
                it.url,
                ";".join(it.tags),
            ])
    return path


def next_deterministic_item_id(
    existing_ids: Iterable[str],
    team: str,
    *,
    prefix: str = "SEC",
) -> str:
    """Compute next deterministic finding ID ``<PREFIX>-<team-slug>-<NNN>``."""
    team_slug = slugify(team)
    clean_prefix = (prefix or "SEC").strip().upper()
    pat = re.compile(rf"^{re.escape(clean_prefix)}-{re.escape(team_slug)}-(\d+)$", re.IGNORECASE)
    max_num = 0
    for item_id in existing_ids:
        m = pat.match((item_id or "").strip())
        if m:
            num = int(m.group(1))
            if num > max_num:
                max_num = num
    return f"{clean_prefix}-{team_slug}-{max_num + 1:03d}"


def apply_lifecycle_timestamps(
    existing: Optional[RemediationRecord],
    updated: RemediationRecord,
    *,
    today: datetime.date,
) -> RemediationRecord:
    """Auto-stamp ``started_at`` / ``resolved_at`` on status transitions."""
    started_at = updated.started_at or (existing.started_at if existing is not None else None)
    if updated.status == "in_progress" and started_at is None:
        started_at = today

    resolved_at = updated.resolved_at
    if updated.status in CLOSED_STATUSES:
        if resolved_at is None:
            resolved_at = today
    elif updated.status in OPEN_STATUSES:
        resolved_at = None

    return replace(updated, started_at=started_at, resolved_at=resolved_at)


def compute_remediation_fingerprint(
    rem: Optional[RemediationRecord],
    *,
    default_status: str = "unpatched",
) -> str:
    """Compute a 12-char SHA-256 fingerprint of canonical editable remediation fields."""
    if rem is None:
        payload = {
            "status": default_status,
            "planned_pi": "",
            "planned_sprint": "",
            "planned_date": "",
            "ticket": "",
            "notes": "",
            "compensating_control": "",
            "reachability": "",
            "current_version": "",
            "remediation_type": "",
            "resolved_at": "",
        }
    else:
        payload = {
            "status": (rem.status or "").strip().lower(),
            "planned_pi": (rem.planned_pi or "").strip(),
            "planned_sprint": (rem.planned_sprint or "").strip(),
            "planned_date": _fmt_date(rem.planned_date),
            "ticket": (rem.ticket or "").strip(),
            "notes": (rem.notes or "").strip(),
            "compensating_control": (rem.compensating_control or "").strip().lower(),
            "reachability": (rem.reachability or "").strip().lower(),
            "current_version": (rem.current_version or "").strip(),
            "remediation_type": (rem.remediation_type or "").strip().lower(),
            "resolved_at": _fmt_date(rem.resolved_at),
        }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def parse_planned_pi_sprint(
    raw: str,
    period_entries: Sequence[Tuple[str, datetime.date, datetime.date, str]] = (),
) -> Tuple[str, str]:
    """Parse combined ``PI / Sprint`` cell text into ``(planned_pi, planned_sprint)``."""
    text = (raw or "").strip()
    if not text:
        return "", ""

    entry_by_low: Dict[str, Tuple[str, datetime.date, datetime.date, str]] = {}
    for name, start, end, sec in period_entries:
        clean_name = name.strip()
        if not clean_name:
            continue
        kind = classify_period_kind(sec) or (sec or "").strip().lower()
        low = clean_name.lower()
        prev = entry_by_low.get(low)
        if prev is None or (prev[3] not in ("pi", "sprint") and kind in ("pi", "sprint")):
            entry_by_low[low] = (clean_name, start, end, kind)
    pi_entries = [(n, s, e) for n, s, e, sec in entry_by_low.values() if sec == "pi"]

    def _enclosing_pi(sprint_name: str) -> str:
        hit = entry_by_low.get(sprint_name.lower())
        if hit is None:
            return ""
        _, s_start, s_end, _ = hit
        for pi_name, pi_start, pi_end in pi_entries:
            if pi_start <= s_start and s_end <= pi_end:
                return pi_name
        return ""

    # Format: "PI-2027-Q1 / S27-4" or "PI-2027-Q1 | S27-4"
    for sep in ("/", "|"):
        if sep in text:
            left, right = [p.strip() for p in text.split(sep, 1)]
            left_info = entry_by_low.get(left.lower())
            right_info = entry_by_low.get(right.lower())
            if left_info and left_info[3] == "sprint" and (not right_info or right_info[3] == "pi"):
                return (right_info[0] if right_info else right), left_info[0]
            pi_val = left_info[0] if left_info else left
            sp_val = right_info[0] if right_info else right
            return pi_val, sp_val

    # Format: "S27-4 (PI-2027-Q1)"
    m_paren = re.match(r"^(.+?)\s*\(([^)]+)\)$", text)
    if m_paren:
        first = m_paren.group(1).strip()
        second = m_paren.group(2).strip()
        first_info = entry_by_low.get(first.lower())
        second_info = entry_by_low.get(second.lower())
        if first_info and first_info[3] == "pi":
            return first_info[0], (second_info[0] if second_info else second)
        return (second_info[0] if second_info else second), (first_info[0] if first_info else first)

    hit = entry_by_low.get(text.lower())
    if hit is not None:
        canon, _s, _e, sec = hit
        if sec == "pi":
            return canon, ""
        return _enclosing_pi(canon), canon

    if text.upper().startswith("PI"):
        return text, ""
    return "", text


def save_team_remediations(
    remediations_dir: Path,
    *,
    team: str,
    art: str,
    team_target_ids: AbstractSet[str],
    existing_remediations: Sequence[RemediationRecord],
    updates: Sequence[RemediationRecord],
) -> Path:
    """Persist merged remediation records for a single team's sharded CSV."""
    merged: Dict[Tuple[str, str, str], RemediationRecord] = {}
    for rec in existing_remediations:
        if rec.target_id in team_target_ids:
            merged[rec.key] = rec
    for upd in updates:
        merged[upd.key] = upd

    out_path = team_remediation_csv_path(remediations_dir, team, art)
    return write_remediations_csv(out_path, list(merged.values()))


def upsert_new_finding(
    *,
    items_path: Path,
    remediations_dir: Path,
    existing_items: Sequence[ItemRecord],
    new_item: ItemRecord,
    initial_remediation: RemediationRecord,
    team: str,
    art: str,
    team_target_ids: AbstractSet[str],
    existing_remediations: Sequence[RemediationRecord],
) -> Tuple[Path, Path]:
    """Atomically upsert a newly reported finding into ``items.csv`` and the team CSV."""
    items_by_id: Dict[str, ItemRecord] = {it.item_id: it for it in existing_items}
    items_by_id[new_item.item_id] = new_item
    written_items = write_items_csv(items_path, list(items_by_id.values()))
    written_rem = save_team_remediations(
        remediations_dir,
        team=team,
        art=art,
        team_target_ids=team_target_ids,
        existing_remediations=existing_remediations,
        updates=[initial_remediation],
    )
    return written_items, written_rem
