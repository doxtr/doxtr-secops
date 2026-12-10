"""Scoped team ``.xlsx`` export and validated Hub-and-Spoke ``inbox/`` ingest."""

from __future__ import annotations

import datetime
import json
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import openpyxl
from openpyxl.formatting.rule import CellIsRule
from openpyxl.styles import Alignment, Border, Font, PatternFill, Protection, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation

from .config import SecopsProjectConfig
from .cve_cache import EXPLOITABILITY_LEVELS, IMPACT_LEVELS, OfflineCveCache, map_impact_exploitability
from .engine import compute_target_health, sort_exposures
from .loader import _load_model, _normalize_header
from .model import (
    ALL_STATUSES,
    CLOSED_STATUSES,
    CVE_ID_RE,
    ITEM_TYPES,
    REMEDIATION_TYPES,
    SEVERITIES,
    ItemRecord,
    RemediationRecord,
    ResolvedExposure,
    SecopsDataset,
    TargetRecord,
)
from .scoring import get_dampener_weights
from .periods import classify_period_kind
from .storage import (
    apply_lifecycle_timestamps,
    compute_remediation_fingerprint,
    next_deterministic_item_id,
    parse_planned_pi_sprint,
    slugify,
    team_remediation_csv_path,
    write_items_csv,
    write_remediations_csv,
)
from .taxonomy import (
    COMPENSATING_CONTROLS,
    REACHABILITIES,
    TaxonomyConfig,
    resolve_compensating_control,
    resolve_reachability,
)

_SCHEMA_VERSION = "1"
_MAX_QUEUE_EXTRA_ROWS = 50
_NEW_FINDINGS_START_ROW = 2
_NEW_FINDINGS_END_ROW = 200

_QUEUE_HEADERS: Tuple[str, ...] = (
    "item_id",
    "target_id",
    "target_name",
    "component",
    "type",
    "title",
    "severity",
    "priority",
    "score",
    "due_date",
    "flags",
    # 4 core green editable columns (cols 12..15 / L..O)
    "status",
    "planned_pi_sprint",
    "ticket",
    "notes",
    # Collapsible optional triage columns (cols 16..21 / P..U)
    "compensating_control",
    "reachability",
    "current_version",
    "planned_date",
    "remediation_type",
    "resolved_at",
    # Hidden helper columns (cols 22..23 / V..W)
    "_base_score",
    "_row_hash",
)

_QUEUE_READONLY_COLS = (
    "item_id",
    "target_id",
    "target_name",
    "component",
    "type",
    "title",
    "severity",
    "due_date",
    "flags",
)

_QUEUE_WIDTHS: Dict[str, int] = {
    "item_id": 18,
    "target_id": 18,
    "target_name": 24,
    "component": 16,
    "type": 13,
    "title": 38,
    "severity": 11,
    "priority": 17,
    "score": 8,
    "due_date": 13,
    "flags": 28,
    "status": 16,
    "planned_pi_sprint": 22,
    "ticket": 15,
    "notes": 36,
    "compensating_control": 20,
    "reachability": 14,
    "current_version": 15,
    "planned_date": 13,
    "remediation_type": 18,
    "resolved_at": 13,
    "_base_score": 10,
    "_row_hash": 14,
}

_NEW_FINDINGS_HEADERS: Tuple[str, ...] = (
    "item_id",
    "target_id",
    "item_type",
    "title",
    "impact",
    "exploitability",
    "severity",
    "status",
    "planned_pi_sprint",
    "ticket",
    "notes",
)

_NEW_FINDINGS_WIDTHS: Dict[str, int] = {
    "item_id": 18,
    "target_id": 20,
    "item_type": 14,
    "title": 42,
    "impact": 12,
    "exploitability": 16,
    "severity": 12,
    "status": 15,
    "planned_pi_sprint": 22,
    "ticket": 15,
    "notes": 36,
}


@dataclass(frozen=True)
class ExportedWorkbook:
    """Metadata describing one generated team ``.xlsx`` workbook."""

    team: str
    art: str
    value_stream: str
    path: Path
    open_count: int
    total_rows: int
    target_count: int


@dataclass(frozen=True)
class IngestError:
    """Row-level schema, tamper, or validation failure during ``ingest``."""

    file: str
    sheet: str
    row_number: int
    column: str
    message: str


@dataclass(frozen=True)
class IngestConflict:
    """Stale-workbook conflict where Git changed after the workbook was exported."""

    file: str
    row_number: int
    key: Tuple[str, str, str]
    message: str


@dataclass(frozen=True)
class IngestChange:
    """Summary of one staged or applied change from workbook ingestion."""

    kind: str  # "remediation_added" | "remediation_updated" | "new_finding"
    team: str
    item_id: str
    target_id: str
    component: str
    status: str
    detail: str = ""


@dataclass
class IngestReport:
    """Aggregated outcome of ingesting one or more ``.xlsx``/``.ods`` workbooks."""

    files_processed: List[str] = field(default_factory=list)
    changes: List[IngestChange] = field(default_factory=list)
    unchanged_rows: int = 0
    conflicts: List[IngestConflict] = field(default_factory=list)
    errors: List[IngestError] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    written_files: List[Path] = field(default_factory=list)
    archived_files: List[Path] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """Return ``True`` when no blocking errors or unresolved conflicts occurred."""
        return not self.errors and not self.conflicts

    @property
    def added_remediations(self) -> int:
        return sum(1 for c in self.changes if c.kind == "remediation_added")

    @property
    def updated_remediations(self) -> int:
        return sum(1 for c in self.changes if c.kind == "remediation_updated")

    @property
    def new_items(self) -> int:
        return sum(1 for c in self.changes if c.kind == "new_finding")


def _matches_scope_filter(val: str, allowed: Optional[Sequence[str]]) -> bool:
    if not allowed:
        return True
    norm_allowed = {a.strip().lower() for a in allowed if a and a.strip()}
    if not norm_allowed:
        return True
    slug_allowed = {slugify(a) for a in allowed if a and a.strip()}
    v_low = (val or "").strip().lower()
    return v_low in norm_allowed or (bool(v_low) and slugify(val) in slug_allowed)


def _exposure_flags(exp: ResolvedExposure) -> str:
    flags: List[str] = []
    if exp.is_active_incident:
        flags.append("ACTIVE INCIDENT")
    if exp.is_overdue:
        flags.append("SLA BREACH")
    if exp.item.kev:
        flags.append("KEV")
    if exp.is_internet_facing:
        flags.append("INTERNET")
    if exp.is_network_bridge:
        flags.append("BRIDGE")
    if exp.is_implied:
        flags.append("IMPLIED")
    return ", ".join(flags)


def _format_pi_sprint(pi: str, sprint: str) -> str:
    if pi and sprint:
        return f"{pi} / {sprint}"
    return sprint or pi or ""


def _build_period_dropdown_values(dataset: SecopsDataset) -> List[str]:
    entries = list(dataset.period_entries or ())
    if not entries:
        return []
    pis: List[Tuple[str, datetime.date, datetime.date]] = []
    sprints: List[Tuple[str, datetime.date, datetime.date]] = []
    other: List[str] = []
    for n, s, e, sec in entries:
        kind = classify_period_kind(sec) or (sec or "").strip().lower()
        if kind == "pi":
            pis.append((n, s, e))
        elif kind == "sprint":
            sprints.append((n, s, e))
        else:
            other.append(n)

    values: List[str] = []
    seen = set()
    for sp_name, sp_s, sp_e in sprints:
        enc_pi = next((pn for pn, ps, pe in pis if ps <= sp_s and sp_e <= pe), "")
        lbl = f"{enc_pi} / {sp_name}" if enc_pi else sp_name
        if lbl not in seen:
            seen.add(lbl)
            values.append(lbl)
    for pn, _ps, _pe in pis:
        if pn not in seen:
            seen.add(pn)
            values.append(pn)
    for ot in other:
        if ot not in seen:
            seen.add(ot)
            values.append(ot)
    return values


def _build_score_formula(row_num: int, dampeners: Dict[str, Dict[str, int]]) -> str:
    closed_cond = ",".join(f'L{row_num}="{st}"' for st in sorted(CLOSED_STATUSES))
    c_part = dampeners["compensating_control"]["partial"]
    c_str = dampeners["compensating_control"]["strong"]
    r_ver = dampeners["reachability"]["verified"]
    r_unr = dampeners["reachability"]["unreachable"]
    return (
        f'=IF(OR({closed_cond}),0,'
        f'MIN(100,MAX(0,V{row_num}'
        f'+IF(P{row_num}="partial",{c_part},IF(P{row_num}="strong",{c_str},0))'
        f'+IF(Q{row_num}="verified",{r_ver},IF(Q{row_num}="unreachable",{r_unr},0)))))'
    )


def _build_priority_formula(row_num: int, taxonomy: TaxonomyConfig) -> str:
    closed_cond = ",".join(f'L{row_num}="{st}"' for st in sorted(CLOSED_STATUSES))
    entries = sorted(taxonomy.priority.entries(), key=lambda e: (-e.min_score, -e.rank, e.canonical))
    if not entries:
        return f'=IF(OR({closed_cond}),"closed","scheduled (P2)")'
    expr = f'"{entries[-1].label}"'
    for entry in reversed(entries[:-1]):
        expr = f'IF(I{row_num}>={entry.min_score},"{entry.label}",{expr})'
    return f'=IF(OR({closed_cond}),"closed",{expr})'


def _build_severity_formula(row_num: int) -> str:
    return (
        f'=IF(AND(E{row_num}="",F{row_num}=""),"",'
        f'IF(E{row_num}="high",IF(F{row_num}="active","critical",IF(F{row_num}="easy_poc","high","medium")),'
        f'IF(E{row_num}="medium",IF(F{row_num}="active","high",IF(F{row_num}="easy_poc","medium","low")),'
        f'IF(F{row_num}="active","medium","low"))))'
    )


def _export_single_team_workbook(
    *,
    team: str,
    art: str,
    value_stream: str,
    team_targets: Sequence[TargetRecord],
    team_exposures: Sequence[ResolvedExposure],
    dataset: SecopsDataset,
    out_path: Path,
    priority_weights: Optional[Dict[str, Any]],
    today: datetime.date,
) -> ExportedWorkbook:
    wb = openpyxl.Workbook()
    ws = wb.active
    assert ws is not None
    ws.title = "Action Queue"
    ws.views.sheetView[0].showGridLines = True

    nf_ws = wb.create_sheet("New Findings")
    nf_ws.views.sheetView[0].showGridLines = True

    lists_ws = wb.create_sheet("_lists")
    lists_ws.sheet_state = "hidden"

    meta_ws = wb.create_sheet("_meta")
    meta_ws.sheet_state = "hidden"

    taxonomy: TaxonomyConfig = dataset.taxonomy or TaxonomyConfig.default()
    dampeners = get_dampener_weights(priority_weights)

    # Styles
    fill_banner = PatternFill("solid", fgColor="1E293B")
    fill_ro_hdr = PatternFill("solid", fgColor="334155")
    fill_green_hdr = PatternFill("solid", fgColor="15803D")
    fill_teal_hdr = PatternFill("solid", fgColor="0F766E")
    fill_green_cell = PatternFill("solid", fgColor="ECFDF5")
    fill_teal_cell = PatternFill("solid", fgColor="F0FDFA")
    fill_ro_even = PatternFill("solid", fgColor="F8FAFC")
    fill_ro_odd = PatternFill("solid", fgColor="FFFFFF")
    fill_health_hdr = PatternFill("solid", fgColor="0F172A")
    fill_danger = PatternFill("solid", fgColor="FEE2E2")
    fill_warning = PatternFill("solid", fgColor="FEF3C7")
    fill_success = PatternFill("solid", fgColor="DCFCE7")
    fill_info = PatternFill("solid", fgColor="E0F2FE")

    font_banner = Font(name="Calibri", size=13, bold=True, color="FFFFFF")
    font_sub = Font(name="Calibri", size=10, italic=True, color="475569")
    font_hdr = Font(name="Calibri", size=10, bold=True, color="FFFFFF")
    font_body = Font(name="Calibri", size=10, color="0F172A")
    font_bold = Font(name="Calibri", size=10, bold=True, color="0F172A")

    thin = Side(border_style="thin", color="CBD5E1")
    border_cell = Border(left=thin, right=thin, top=thin, bottom=thin)
    prot_locked = Protection(locked=True)
    prot_unlocked = Protection(locked=False)

    # Populate _lists
    periods = _build_period_dropdown_values(dataset)
    list_catalog: Dict[str, Sequence[str]] = {
        "status": tuple(sorted(ALL_STATUSES)),
        "periods": periods if periods else ("PI-2027-Q1",),
        "compensating_control": COMPENSATING_CONTROLS,
        "reachability": REACHABILITIES,
        "remediation_type": tuple(sorted(REMEDIATION_TYPES)),
        "team_targets": tuple(sorted(t.target_id for t in team_targets)),
        "item_types": tuple(sorted(ITEM_TYPES)),
        "impact": IMPACT_LEVELS,
        "exploitability": EXPLOITABILITY_LEVELS,
        "severity": SEVERITIES,
    }
    list_ranges: Dict[str, str] = {}
    for col_idx, (l_name, l_vals) in enumerate(list_catalog.items(), start=1):
        col_ltr = get_column_letter(col_idx)
        lists_ws[f"{col_ltr}1"] = l_name
        vals = list(l_vals) or [""]
        for r_i, val in enumerate(vals, start=2):
            lists_ws[f"{col_ltr}{r_i}"] = val
        list_ranges[l_name] = f"=_lists!${col_ltr}$2:${col_ltr}${len(vals) + 1}"

    # Row 1-2: Title banner
    scope_bits = [f"Team: {team or 'Unassigned'}"]
    if art:
        scope_bits.append(f"ART: {art}")
    if value_stream:
        scope_bits.append(f"Value Stream: {value_stream}")
    ws.merge_cells("A1:O1")
    ws["A1"] = f"Security Action Queue — {' | '.join(scope_bits)} (Exported {today.isoformat()})"
    ws["A1"].fill = fill_banner
    ws["A1"].font = font_banner
    ws["A1"].alignment = Alignment(horizontal="left", vertical="center", indent=1)
    ws.row_dimensions[1].height = 28

    ws.merge_cells("A2:O2")
    ws["A2"] = (
        "Edit GREEN columns (status, planned_pi_sprint, ticket, notes). "
        "Click [+] above columns P-U for optional controls/reachability/dates. "
        "Add new incidents/risks/CVEs on the 'New Findings' tab."
    )
    ws["A2"].font = font_sub
    ws.row_dimensions[2].height = 19

    # Rows 4..4+N: Application Health Summary strip
    health_items = compute_target_health(team_exposures, team_targets, taxonomy=taxonomy)
    health_headers = ("Target", "Exposure", "Criticality", "Max Score", "Open", "Active Incidents", "Overdue", "Posture")
    ws.row_dimensions[4].height = 20
    for c_i, h_lbl in enumerate(health_headers, start=1):
        hc = ws.cell(row=4, column=c_i, value=h_lbl)
        hc.fill = fill_health_hdr
        hc.font = font_hdr
        hc.border = border_cell
        hc.protection = prot_locked

    cur_row = 5
    for hl in health_items:
        ws.row_dimensions[cur_row].height = 19
        row_vals = (
            f"{hl.target_name} ({hl.target_id})",
            ", ".join(hl.exposure) if hl.exposure else "-",
            hl.criticality_label or "-",
            hl.max_score,
            hl.open_count,
            hl.active_incident_count,
            hl.overdue_count,
            hl.posture_summary,
        )
        posture_fill = (
            fill_danger
            if (hl.active_incident_count > 0 or hl.p0_count > 0)
            else (fill_warning if (hl.overdue_count > 0 or hl.p1_count > 0) else (fill_success if hl.open_count == 0 else fill_info))
        )
        for c_i, val in enumerate(row_vals, start=1):
            c = ws.cell(row=cur_row, column=c_i, value=val)
            c.font = font_bold if c_i in (1, 8) else font_body
            c.fill = posture_fill if c_i == 8 else fill_ro_even
            c.border = border_cell
            c.protection = prot_locked
        cur_row += 1

    # Blank separator row -> Action Queue Header Row
    header_row = cur_row + 1
    ws.row_dimensions[header_row].height = 24
    ws.freeze_panes = f"A{header_row + 1}"

    green_cols = {"status", "planned_pi_sprint", "ticket", "notes"}
    teal_cols = {"compensating_control", "reachability", "current_version", "planned_date", "remediation_type", "resolved_at"}
    hidden_cols = {"_base_score", "_row_hash"}

    for col_idx, col_name in enumerate(_QUEUE_HEADERS, start=1):
        col_ltr = get_column_letter(col_idx)
        cell = ws.cell(row=header_row, column=col_idx, value=col_name)
        if col_name in green_cols:
            cell.fill = fill_green_hdr
        elif col_name in teal_cols:
            cell.fill = fill_teal_hdr
        else:
            cell.fill = fill_ro_hdr
        cell.font = font_hdr
        cell.border = border_cell
        cell.alignment = Alignment(horizontal="left", vertical="center")
        cell.protection = prot_locked

        dim = ws.column_dimensions[col_ltr]
        dim.width = _QUEUE_WIDTHS.get(col_name, 16)
        if col_name in teal_cols:
            dim.outlineLevel = 1
            dim.hidden = True
        elif col_name in hidden_cols:
            dim.hidden = True

    # Populate Action Queue rows
    ordered_exposures = sort_exposures(team_exposures, taxonomy=taxonomy)
    baseline_rows: Dict[str, Dict[str, Any]] = {}
    data_start = header_row + 1

    for idx, exp in enumerate(ordered_exposures):
        r = data_start + idx
        ws.row_dimensions[r].height = 20
        ro_fill = fill_ro_even if idx % 2 == 0 else fill_ro_odd
        rem = exp.remediation
        pi_sprint_val = _format_pi_sprint(exp.planned_pi, exp.planned_sprint)
        flags_val = _exposure_flags(exp)
        due_val: Any = exp.item.due_date if exp.item.due_date is not None else None
        planned_date_val: Any = exp.planned_date if exp.planned_date is not None else None
        resolved_date_val: Any = exp.resolved_at if exp.resolved_at is not None else None
        row_hash = compute_remediation_fingerprint(rem)

        row_key = f"{exp.item.item_id}||{exp.target.target_id}||{exp.component.strip().lower()}"
        baseline_rows[row_key] = {
            "readonly": {
                "item_id": exp.item.item_id,
                "target_id": exp.target.target_id,
                "target_name": exp.target.target_name,
                "component": exp.component,
                "type": exp.item.item_type,
                "title": exp.item.title,
                "severity": exp.item.severity,
                "due_date": exp.item.due_date.isoformat() if exp.item.due_date else "",
                "flags": flags_val,
            },
            "fingerprint": row_hash,
            "is_implied": exp.is_implied,
        }

        values_map: Dict[str, Any] = {
            "item_id": exp.item.item_id,
            "target_id": exp.target.target_id,
            "target_name": exp.target.target_name,
            "component": exp.component,
            "type": exp.item.item_type,
            "title": exp.item.title,
            "severity": exp.item.severity,
            "priority": _build_priority_formula(r, taxonomy),
            "score": _build_score_formula(r, dampeners),
            "due_date": due_val,
            "flags": flags_val,
            "status": exp.status,
            "planned_pi_sprint": pi_sprint_val,
            "ticket": exp.ticket,
            "notes": exp.notes,
            "compensating_control": exp.compensating_control,
            "reachability": exp.reachability,
            "current_version": exp.current_version,
            "planned_date": planned_date_val,
            "remediation_type": exp.remediation_type,
            "resolved_at": resolved_date_val,
            "_base_score": exp.base_priority_score,
            "_row_hash": row_hash,
        }

        for col_idx, col_name in enumerate(_QUEUE_HEADERS, start=1):
            val = values_map.get(col_name)
            c = ws.cell(row=r, column=col_idx, value=val if val != "" else None)
            c.font = font_bold if col_name in ("item_id", "score") else font_body
            c.border = border_cell
            c.alignment = Alignment(horizontal="left", vertical="center")
            if col_name in ("due_date", "planned_date", "resolved_at"):
                c.number_format = "yyyy-mm-dd"
            if col_name in green_cols:
                c.fill = fill_green_cell
                c.protection = prot_unlocked
            elif col_name in teal_cols:
                c.fill = fill_teal_cell
                c.protection = prot_unlocked
            else:
                c.fill = ro_fill
                c.protection = prot_locked

    last_data_row = max(data_start, data_start + len(ordered_exposures) - 1)
    max_dv_row = last_data_row + _MAX_QUEUE_EXTRA_ROWS
    ws.auto_filter.ref = f"A{header_row}:U{last_data_row}"

    # Conditional formatting for Priority column H
    p0_label = taxonomy.priority.label_for("immediate")
    p1_label = taxonomy.priority.label_for("urgent")
    ws.conditional_formatting.add(
        f"H{data_start}:H{last_data_row}",
        CellIsRule(operator="equal", formula=[f'"{p0_label}"'], fill=fill_danger),
    )
    ws.conditional_formatting.add(
        f"H{data_start}:H{last_data_row}",
        CellIsRule(operator="equal", formula=[f'"{p1_label}"'], fill=fill_warning),
    )
    ws.conditional_formatting.add(
        f"H{data_start}:H{last_data_row}",
        CellIsRule(operator="equal", formula=['"closed"'], fill=fill_success),
    )

    # DataValidations on Action Queue
    queue_col_idx = {name: i for i, name in enumerate(_QUEUE_HEADERS, start=1)}
    queue_dvs: Tuple[Tuple[str, str, str, str], ...] = (
        ("status", "status", "stop", "Choose a canonical open or closed status."),
        ("planned_pi_sprint", "periods", "information", "Choose a PI/Sprint (or enter PI / Sprint)."),
        ("compensating_control", "compensating_control", "stop", "Choose none, partial, or strong."),
        ("reachability", "reachability", "stop", "Choose verified, assumed, or unreachable."),
        ("remediation_type", "remediation_type", "stop", "Choose patch, version_upgrade, config_mitigation, workaround, or risk_acceptance."),
    )
    for col_name, list_key, err_style, prompt in queue_dvs:
        col_ltr = get_column_letter(queue_col_idx[col_name])
        dv = DataValidation(
            type="list",
            formula1=list_ranges[list_key],
            allow_blank=True,
            errorStyle=err_style,
            showInputMessage=True,
            showErrorMessage=True,
            promptTitle=col_name,
            prompt=prompt,
            errorTitle=f"Invalid {col_name}",
            error=prompt,
        )
        dv.showDropDown = False
        ws.add_data_validation(dv)
        dv.add(f"{col_ltr}{data_start}:{col_ltr}{max_dv_row}")

    # Soft protection: keep AutoFilter, Sort, and Column Expand unlocked
    ws.protection.sheet = True
    ws.protection.autoFilter = False
    ws.protection.sort = False
    ws.protection.formatColumns = False
    ws.protection.formatRows = False

    # Populate Sheet 2: New Findings
    nf_ws.freeze_panes = "A2"
    nf_ws.row_dimensions[1].height = 24
    for c_i, col_name in enumerate(_NEW_FINDINGS_HEADERS, start=1):
        col_ltr = get_column_letter(c_i)
        hc = nf_ws.cell(row=1, column=c_i, value=col_name)
        hc.fill = fill_green_hdr if col_name != "severity" else fill_ro_hdr
        hc.font = font_hdr
        hc.border = border_cell
        nf_ws.column_dimensions[col_ltr].width = _NEW_FINDINGS_WIDTHS.get(col_name, 16)

    for r in range(_NEW_FINDINGS_START_ROW, _NEW_FINDINGS_END_ROW + 1):
        for c_i, col_name in enumerate(_NEW_FINDINGS_HEADERS, start=1):
            c = nf_ws.cell(row=r, column=c_i)
            c.border = border_cell
            c.protection = prot_unlocked
            if col_name == "severity":
                c.value = _build_severity_formula(r)
                c.fill = fill_ro_even
            else:
                c.fill = fill_green_cell

    nf_col_idx = {name: i for i, name in enumerate(_NEW_FINDINGS_HEADERS, start=1)}
    nf_dvs: Tuple[Tuple[str, str, str, str], ...] = (
        ("target_id", "team_targets", "stop", "Choose one of your team's targets."),
        ("item_type", "item_types", "stop", "Choose incident, cve, advisory, bug_bounty, or risk."),
        ("impact", "impact", "stop", "Choose business impact: high, medium, or low."),
        ("exploitability", "exploitability", "stop", "Choose active, easy_poc, or hard_unlikely."),
        ("severity", "severity", "warning", "Auto-calculated from Impact x Exploitability (or override)."),
        ("status", "status", "stop", "Choose initial status (e.g. unpatched or in_progress)."),
        ("planned_pi_sprint", "periods", "information", "Choose a PI/Sprint (optional)."),
    )
    for col_name, list_key, err_style, prompt in nf_dvs:
        col_ltr = get_column_letter(nf_col_idx[col_name])
        dv = DataValidation(
            type="list",
            formula1=list_ranges[list_key],
            allow_blank=True,
            errorStyle=err_style,
            showInputMessage=True,
            showErrorMessage=True,
            promptTitle=col_name,
            prompt=prompt,
            errorTitle=f"Invalid {col_name}",
            error=prompt,
        )
        dv.showDropDown = False
        nf_ws.add_data_validation(dv)
        dv.add(f"{col_ltr}{_NEW_FINDINGS_START_ROW}:{col_ltr}{_NEW_FINDINGS_END_ROW}")

    # Populate hidden _meta sheet
    meta_pairs = (
        ("schema_version", _SCHEMA_VERSION),
        ("exported_at", today.isoformat()),
        ("team", team),
        ("art", art),
        ("value_stream", value_stream),
        ("header_row", str(header_row)),
        ("base_rows_json", json.dumps(baseline_rows, sort_keys=True, separators=(",", ":"))),
    )
    for r_i, (mk, mv) in enumerate(meta_pairs, start=1):
        meta_ws.cell(row=r_i, column=1, value=mk)
        meta_ws.cell(row=r_i, column=2, value=mv)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    wb.save(out_path)
    open_cnt = sum(1 for e in ordered_exposures if e.state_bucket == "open")
    return ExportedWorkbook(
        team=team,
        art=art,
        value_stream=value_stream,
        path=out_path,
        open_count=open_cnt,
        total_rows=len(ordered_exposures),
        target_count=len(team_targets),
    )


def export_team_workbooks(
    dataset: SecopsDataset,
    *,
    out_dir: Path,
    teams: Optional[Sequence[str]] = None,
    arts: Optional[Sequence[str]] = None,
    value_streams: Optional[Sequence[str]] = None,
    include_closed: bool = False,
    priority_weights: Optional[Dict[str, Any]] = None,
    today: Optional[datetime.date] = None,
) -> List[ExportedWorkbook]:
    """Generate scoped per-team ``.xlsx`` workbooks for non-Git team editing."""
    eff_today = today or dataset.today or datetime.date.today()
    matched_targets = [
        tg
        for tg in dataset.targets.values()
        if _matches_scope_filter(tg.team, teams)
        and _matches_scope_filter(tg.art, arts)
        and _matches_scope_filter(tg.value_stream, value_streams)
    ]

    grouped_targets: Dict[Tuple[str, str], List[TargetRecord]] = {}
    for tg in matched_targets:
        grouped_targets.setdefault((tg.art, tg.team), []).append(tg)

    exps_by_target: Dict[str, List[ResolvedExposure]] = {}
    for exp in dataset.exposures:
        if not include_closed and exp.state_bucket != "open":
            continue
        exps_by_target.setdefault(exp.target.target_id, []).append(exp)

    exported: List[ExportedWorkbook] = []
    for (art_name, team_name), tgs in sorted(grouped_targets.items(), key=lambda kv: (kv[0][0].lower(), kv[0][1].lower())):
        team_exps: List[ResolvedExposure] = []
        for tg in tgs:
            team_exps.extend(exps_by_target.get(tg.target_id, []))
        vs_name = next((tg.value_stream for tg in tgs if tg.value_stream), "")
        if art_name:
            wb_path = out_dir / slugify(art_name) / f"team-{slugify(team_name)}.xlsx"
        else:
            wb_path = out_dir / f"team-{slugify(team_name)}.xlsx"
        exported.append(
            _export_single_team_workbook(
                team=team_name,
                art=art_name,
                value_stream=vs_name,
                team_targets=tgs,
                team_exposures=team_exps,
                dataset=dataset,
                out_path=wb_path,
                priority_weights=priority_weights,
                today=eff_today,
            )
        )
    return exported


def _collect_workbook_files(paths_or_dir: Sequence[Path]) -> List[Path]:
    found: List[Path] = []
    seen = set()
    for p in paths_or_dir:
        rp = p.resolve()
        if rp.is_dir():
            for child in sorted(rp.rglob("*")):
                if (
                    child.is_file()
                    and not child.name.startswith("~$")
                    and child.suffix.lower() in (".xlsx", ".xlsm", ".ods")
                ):
                    rc = child.resolve()
                    if rc not in seen:
                        seen.add(rc)
                        found.append(rc)
        elif rp.is_file():
            if rp not in seen:
                seen.add(rp)
                found.append(rp)
    return found


def _cell_date_iso(val: Any) -> Tuple[Optional[datetime.date], bool]:
    """Return ``(parsed_date, is_valid)`` from openpyxl cell value."""
    if val is None or (isinstance(val, str) and not val.strip()):
        return None, True
    if isinstance(val, datetime.datetime):
        return val.date(), True
    if isinstance(val, datetime.date):
        return val, True
    text = str(val).strip()
    if len(text) >= 10 and text[10:11] in ("T", " "):
        text = text[:10]
    try:
        return datetime.date.fromisoformat(text), True
    except ValueError:
        return None, False


def _read_xlsx_meta(wb: openpyxl.Workbook) -> Dict[str, str]:
    if "_meta" not in wb.sheetnames:
        return {}
    meta_ws = wb["_meta"]
    out: Dict[str, str] = {}
    for row in meta_ws.iter_rows(values_only=True):
        if row and row[0] is not None:
            out[str(row[0]).strip()] = "" if len(row) < 2 or row[1] is None else str(row[1])
    return out


def ingest_workbooks(
    paths_or_dir: Sequence[Path] | Path,
    *,
    config: SecopsProjectConfig,
    dataset: SecopsDataset,
    today: Optional[datetime.date] = None,
    dry_run: bool = False,
    force: bool = False,
    allow_cross_team: bool = False,
    archive_dir: Optional[Path] = None,
    cve_cache: Optional[OfflineCveCache] = None,
) -> IngestReport:
    """Validate and merge team ``.xlsx``/``.ods`` workbooks into canonical CSV files."""
    eff_today = today or dataset.today or datetime.date.today()
    targets_input = [paths_or_dir] if isinstance(paths_or_dir, Path) else list(paths_or_dir)
    wb_files = _collect_workbook_files(targets_input)

    report = IngestReport()
    if not wb_files:
        report.warnings.append("No workbook files found to ingest.")
        return report

    existing_items: Dict[str, ItemRecord] = dict(dataset.items)
    existing_rems: Dict[Tuple[str, str, str], RemediationRecord] = {r.key: r for r in dataset.remediations}
    staged_items: Dict[str, ItemRecord] = dict(existing_items)
    staged_rems: Dict[Tuple[str, str, str], RemediationRecord] = dict(existing_rems)
    touched_teams: Dict[Tuple[str, str], set] = {}
    new_items_added = False

    def _register_team_touch(team_name: str, art_name: str, tid: str) -> None:
        key = (art_name, team_name)
        touched_teams.setdefault(key, set()).add(tid)

    for wb_path in wb_files:
        fname = wb_path.name
        report.files_processed.append(str(wb_path))

        if wb_path.suffix.lower() == ".ods":
            # Support plain ODS Action Queue ingestion via TableModel
            model = _load_model(wb_path, sheet="Action Queue")
            headers = [_normalize_header(h) for h in model.header_names]
            if "item_id" not in headers or "target_id" not in headers or "status" not in headers:
                report.errors.append(
                    IngestError(fname, "Action Queue", 1, "", "ODS sheet missing item_id, target_id, or status columns.")
                )
                continue
            for idx, r_obj in enumerate(model.rows, start=2):
                vals = {headers[i]: (r_obj.cells[i].raw or "").strip() if i < len(r_obj.cells) else "" for i in range(len(headers))}
                if not any(vals.values()):
                    continue
                iid = vals.get("item_id", "")
                tid = vals.get("target_id", "")
                comp = vals.get("component", "")
                status = vals.get("status", "").lower()
                if iid not in staged_items or tid not in dataset.targets or status not in ALL_STATUSES:
                    report.errors.append(IngestError(fname, "Action Queue", idx, "status", f"Invalid item/target/status ({iid}, {tid}, {status})."))
                    continue
                tg = dataset.targets[tid]
                rkey = (iid, tid, comp.lower())
                prev = staged_rems.get(rkey)
                pi_s, sp_s = parse_planned_pi_sprint(vals.get("planned_pi_sprint", ""), dataset.period_entries)
                cand = apply_lifecycle_timestamps(
                    prev,
                    RemediationRecord(
                        item_id=iid,
                        target_id=tid,
                        component=comp,
                        status=status,
                        reported_by=tg.team,
                        planned_pi=pi_s,
                        planned_sprint=sp_s,
                        ticket=vals.get("ticket", ""),
                        notes=vals.get("notes", ""),
                    ),
                    today=eff_today,
                )
                if compute_remediation_fingerprint(prev) == compute_remediation_fingerprint(cand):
                    report.unchanged_rows += 1
                    continue
                staged_rems[rkey] = cand
                _register_team_touch(tg.team, tg.art, tid)
                report.changes.append(
                    IngestChange(
                        kind="remediation_updated" if prev else "remediation_added",
                        team=tg.team,
                        item_id=iid,
                        target_id=tid,
                        component=comp,
                        status=status,
                    )
                )
            continue

        wb = openpyxl.load_workbook(wb_path, data_only=False)
        try:
            if "Action Queue" not in wb.sheetnames:
                report.errors.append(IngestError(fname, "", 0, "", "Missing required 'Action Queue' worksheet."))
                continue

            meta = _read_xlsx_meta(wb)
            meta_team = meta.get("team", "").strip()
            meta_art = meta.get("art", "").strip()
            baseline_rows: Dict[str, Any] = {}
            if meta.get("base_rows_json"):
                try:
                    baseline_rows = json.loads(meta["base_rows_json"])
                except json.JSONDecodeError:
                    baseline_rows = {}

            ws = wb["Action Queue"]
            header_row = int(meta["header_row"]) if meta.get("header_row", "").isdigit() else 0
            if header_row <= 0:
                for cand_r in range(1, min(ws.max_row, 50) + 1):
                    first_val = str(ws.cell(row=cand_r, column=1).value or "").strip().lower()
                    if first_val == "item_id":
                        header_row = cand_r
                        break
            if header_row <= 0:
                report.errors.append(IngestError(fname, "Action Queue", 1, "", "Could not locate 'item_id' header row."))
                continue

            col_map: Dict[str, int] = {}
            for c_idx in range(1, ws.max_column + 1):
                h_name = str(ws.cell(row=header_row, column=c_idx).value or "").strip()
                if h_name:
                    col_map[h_name] = c_idx

            for req_col in ("item_id", "target_id", "status"):
                if req_col not in col_map:
                    report.errors.append(IngestError(fname, "Action Queue", header_row, req_col, f"Missing required column {req_col!r}."))
                    continue

            if report.errors:
                continue

            for r in range(header_row + 1, ws.max_row + 1):
                def _raw(col: str) -> Any:
                    ci = col_map.get(col)
                    return ws.cell(row=r, column=ci).value if ci else None

                def _str(col: str) -> str:
                    v = _raw(col)
                    return "" if v is None else str(v).strip()

                iid = _str("item_id")
                tid = _str("target_id")
                if not iid and not tid:
                    continue
                if not iid or not tid:
                    report.errors.append(IngestError(fname, "Action Queue", r, "item_id", "Row must provide both item_id and target_id."))
                    continue

                if iid not in staged_items:
                    report.errors.append(IngestError(fname, "Action Queue", r, "item_id", f"Unknown item_id {iid!r}."))
                    continue
                if tid not in dataset.targets:
                    report.errors.append(IngestError(fname, "Action Queue", r, "target_id", f"Unknown target_id {tid!r}."))
                    continue

                tg = dataset.targets[tid]
                if meta_team and not allow_cross_team and tg.team.lower() != meta_team.lower():
                    report.errors.append(
                        IngestError(
                            fname,
                            "Action Queue",
                            r,
                            "target_id",
                            f"Target {tid!r} belongs to team {tg.team!r}, not scoped workbook team {meta_team!r}.",
                        )
                    )
                    continue

                comp = _str("component")
                comp_norm = comp.lower()
                row_key = f"{iid}||{tid}||{comp_norm}"

                # Check read-only tampering against _meta baseline
                base_entry = baseline_rows.get(row_key)
                if base_entry is not None:
                    ro_expected = base_entry.get("readonly", {})
                    tampered = False
                    for ro_col in _QUEUE_READONLY_COLS:
                        if ro_col not in col_map or ro_col not in ro_expected:
                            continue
                        if ro_col == "due_date":
                            d_parsed, d_ok = _cell_date_iso(_raw(ro_col))
                            actual_val = d_parsed.isoformat() if (d_ok and d_parsed) else _str(ro_col)
                        else:
                            actual_val = _str(ro_col)
                        if actual_val != str(ro_expected[ro_col]):
                            report.errors.append(
                                IngestError(
                                    fname,
                                    "Action Queue",
                                    r,
                                    ro_col,
                                    f"Read-only column {ro_col!r} was modified ({actual_val!r} != {ro_expected[ro_col]!r}).",
                                )
                            )
                            tampered = True
                            break
                    if tampered:
                        continue

                # Validate editable columns
                status = _str("status").lower()
                if status not in ALL_STATUSES:
                    report.errors.append(
                        IngestError(fname, "Action Queue", r, "status", f"Invalid status {status!r}; expected one of {sorted(ALL_STATUSES)}.")
                    )
                    continue

                raw_ctrl = _str("compensating_control")
                norm_ctrl = ""
                if raw_ctrl:
                    norm_ctrl = resolve_compensating_control(raw_ctrl) or ""
                    if not norm_ctrl:
                        report.errors.append(
                            IngestError(fname, "Action Queue", r, "compensating_control", f"Invalid compensating_control {raw_ctrl!r}.")
                        )
                        continue

                raw_reach = _str("reachability")
                norm_reach = ""
                if raw_reach:
                    norm_reach = resolve_reachability(raw_reach) or ""
                    if not norm_reach:
                        report.errors.append(
                            IngestError(fname, "Action Queue", r, "reachability", f"Invalid reachability {raw_reach!r}.")
                        )
                        continue

                rem_type = _str("remediation_type").lower()
                if rem_type and rem_type not in REMEDIATION_TYPES:
                    report.errors.append(
                        IngestError(fname, "Action Queue", r, "remediation_type", f"Invalid remediation_type {rem_type!r}.")
                    )
                    continue

                p_date, p_ok = _cell_date_iso(_raw("planned_date"))
                if not p_ok:
                    report.errors.append(IngestError(fname, "Action Queue", r, "planned_date", f"Invalid ISO date {_str('planned_date')!r}."))
                    continue

                r_date, r_ok = _cell_date_iso(_raw("resolved_at"))
                if not r_ok:
                    report.errors.append(IngestError(fname, "Action Queue", r, "resolved_at", f"Invalid ISO date {_str('resolved_at')!r}."))
                    continue

                pi_val, sprint_val = parse_planned_pi_sprint(_str("planned_pi_sprint"), dataset.period_entries)
                rkey = (iid, tid, comp_norm)
                prev = staged_rems.get(rkey)
                candidate = apply_lifecycle_timestamps(
                    prev,
                    RemediationRecord(
                        item_id=iid,
                        target_id=tid,
                        component=comp,
                        status=status,
                        current_version=_str("current_version"),
                        remediation_type=rem_type,
                        reported_by=prev.reported_by if (prev and prev.reported_by) else tg.team,
                        started_at=prev.started_at if prev else None,
                        resolved_at=r_date,
                        planned_pi=pi_val,
                        planned_sprint=sprint_val,
                        planned_date=p_date,
                        ticket=_str("ticket"),
                        notes=_str("notes"),
                        compensating_control=norm_ctrl,
                        reachability=norm_reach,
                    ),
                    today=eff_today,
                )

                incoming_fp = compute_remediation_fingerprint(candidate)
                exported_fp = _str("_row_hash") or (base_entry.get("fingerprint", "") if base_entry else "")
                current_fp = compute_remediation_fingerprint(prev)

                # Untouched row (including untouched implied exposures) -> skip cleanly
                if exported_fp and incoming_fp == exported_fp:
                    report.unchanged_rows += 1
                    continue
                if prev is not None and incoming_fp == current_fp:
                    report.unchanged_rows += 1
                    continue

                # Stale conflict check: Git updated after workbook export
                if exported_fp and prev is not None and current_fp != exported_fp and not force:
                    report.conflicts.append(
                        IngestConflict(
                            file=fname,
                            row_number=r,
                            key=rkey,
                            message=(
                                f"Row {rkey} changed in Git since export (expected hash {exported_fp}, "
                                f"current Git hash {current_fp}). Re-run with --force to overwrite."
                            ),
                        )
                    )
                    continue

                staged_rems[rkey] = candidate
                _register_team_touch(tg.team, tg.art, tid)
                report.changes.append(
                    IngestChange(
                        kind="remediation_updated" if prev else "remediation_added",
                        team=tg.team,
                        item_id=iid,
                        target_id=tid,
                        component=comp,
                        status=status,
                        detail=f"pi={pi_val} sprint={sprint_val}".strip(),
                    )
                )

            # Process Sheet 2: New Findings
            if "New Findings" in wb.sheetnames:
                nf_ws = wb["New Findings"]
                nf_cols = {
                    str(nf_ws.cell(row=1, column=ci).value or "").strip(): ci
                    for ci in range(1, nf_ws.max_column + 1)
                    if nf_ws.cell(row=1, column=ci).value is not None
                }
                for r in range(2, nf_ws.max_row + 1):
                    def _nf(col: str) -> str:
                        ci = nf_cols.get(col)
                        if not ci:
                            return ""
                        v = nf_ws.cell(row=r, column=ci).value
                        return "" if v is None else str(v).strip()

                    nf_tid = _nf("target_id")
                    nf_title = _nf("title")
                    nf_iid = _nf("item_id")
                    nf_type = _nf("item_type").lower()
                    if not nf_tid and not nf_title and not nf_iid:
                        continue
                    if not nf_tid or not nf_title:
                        report.errors.append(IngestError(fname, "New Findings", r, "target_id", "New finding requires both target_id and title."))
                        continue
                    if nf_tid not in dataset.targets:
                        report.errors.append(IngestError(fname, "New Findings", r, "target_id", f"Unknown target_id {nf_tid!r}."))
                        continue

                    tg = dataset.targets[nf_tid]
                    if meta_team and not allow_cross_team and tg.team.lower() != meta_team.lower():
                        report.errors.append(
                            IngestError(fname, "New Findings", r, "target_id", f"Target {nf_tid!r} belongs to team {tg.team!r}, not {meta_team!r}.")
                        )
                        continue
                    if not nf_type or nf_type not in ITEM_TYPES:
                        report.errors.append(
                            IngestError(fname, "New Findings", r, "item_type", f"Invalid item_type {nf_type!r}; expected one of {sorted(ITEM_TYPES)}.")
                        )
                        continue

                    impact = _nf("impact").lower()
                    exploitability = _nf("exploitability").lower()
                    raw_sev = _nf("severity")
                    # Ignore uncached Excel formula strings when deriving severity from impact x exploitability
                    explicit_sev = "" if raw_sev.startswith("=") else raw_sev.lower()
                    derived_sev, derived_exp_mat = map_impact_exploitability(impact, exploitability)
                    eff_sev = explicit_sev or derived_sev
                    if eff_sev not in SEVERITIES:
                        report.errors.append(IngestError(fname, "New Findings", r, "severity", f"Invalid severity {eff_sev!r}."))
                        continue

                    eff_status = (_nf("status") or "unpatched").lower()
                    if eff_status not in ALL_STATUSES:
                        report.errors.append(IngestError(fname, "New Findings", r, "status", f"Invalid status {eff_status!r}."))
                        continue

                    if not nf_iid:
                        nf_iid = next_deterministic_item_id(staged_items.keys(), tg.team, prefix=config.id_prefix)

                    cached = cve_cache.lookup(nf_iid) if (cve_cache is not None and CVE_ID_RE.match(nf_iid)) else None
                    final_title = nf_title or (cached["title"] if cached else nf_iid)
                    final_sev = (cached["severity"] if (cached and cached.get("severity") and not explicit_sev and not impact) else eff_sev)
                    final_exp_mat = (cached["exploit_maturity"] if (cached and cached.get("exploit_maturity")) else (derived_exp_mat if (impact or exploitability) else ""))

                    cve_ids = (nf_iid.upper(),) if CVE_ID_RE.match(nf_iid) else ()
                    new_item = ItemRecord(
                        item_id=nf_iid,
                        item_type=nf_type,
                        title=final_title,
                        severity=final_sev,
                        raised_at=eff_today,
                        owner_team=tg.team,
                        cve_ids=cve_ids,
                        cvss_score=cached["cvss_score"] if cached else None,
                        cvss_vector=cached["cvss_vector"] if cached else "",
                        cwe=cached["cwe"] if cached else (),
                        kev=bool(cached["kev"]) if cached else False,
                        epss=cached["epss"] if cached else None,
                        exploit_maturity=final_exp_mat,
                        url=cached["url"] if cached else "",
                    )
                    staged_items[nf_iid] = new_item
                    new_items_added = True

                    pi_val, sp_val = parse_planned_pi_sprint(_nf("planned_pi_sprint"), dataset.period_entries)
                    rem = apply_lifecycle_timestamps(
                        None,
                        RemediationRecord(
                            item_id=nf_iid,
                            target_id=nf_tid,
                            status=eff_status,
                            reported_by=tg.team,
                            planned_pi=pi_val,
                            planned_sprint=sp_val,
                            ticket=_nf("ticket"),
                            notes=_nf("notes"),
                        ),
                        today=eff_today,
                    )
                    staged_rems[rem.key] = rem
                    _register_team_touch(tg.team, tg.art, nf_tid)
                    report.changes.append(
                        IngestChange(
                            kind="new_finding",
                            team=tg.team,
                            item_id=nf_iid,
                            target_id=nf_tid,
                            component="",
                            status=eff_status,
                            detail=final_title,
                        )
                    )
        finally:
            wb.close()

    if dry_run or not report.ok or not report.changes:
        return report

    # Persist changes atomically
    if new_items_added:
        report.written_files.append(write_items_csv(config.items_file_path, list(staged_items.values())))

    # Partition target IDs per touched (art, team)
    all_targets_by_team: Dict[Tuple[str, str], set] = {}
    for tg in dataset.targets.values():
        all_targets_by_team.setdefault((tg.art, tg.team), set()).add(tg.target_id)

    for (art_name, team_name) in sorted(touched_teams.keys(), key=lambda kv: (kv[0].lower(), kv[1].lower())):
        tids = all_targets_by_team.get((art_name, team_name), touched_teams[(art_name, team_name)])
        team_recs = [r for r in staged_rems.values() if r.target_id in tids]
        csv_path = team_remediation_csv_path(config.remediations_dir_path, team_name, art_name)
        report.written_files.append(write_remediations_csv(csv_path, team_recs))

    if archive_dir is not None:
        archive_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        for wb_p in wb_files:
            dest = archive_dir / f"{stamp}_{wb_p.name}"
            shutil.move(str(wb_p), str(dest))
            report.archived_files.append(dest)

    return report
