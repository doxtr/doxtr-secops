"""Multi-format spreadsheet loader (CSV directory, XLSX/XLSM, ODS/FODS) for ``doxtr-secops``."""

from __future__ import annotations

import datetime
import glob
import os
import re
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from doxtr_data_core.model import Cell, TableModel, unmerge_table
from doxtr_data_core.readers import load_table_from_file

from .catalog import load_targets_from_yaml
from .model import (
    CVE_FIND_RE,
    CVE_ID_RE,
    ISO_DATE_RE,
    ItemRecord,
    RemediationRecord,
    TargetRecord,
    ValidationIssue,
    resolve_item_type,
)
from .taxonomy import parse_exposure_spec
from .versions import (
    parse_affected_components,
    parse_affected_versions,
    parse_component_specs,
)

_EXCEL_FORMATS = frozenset({".xlsx", ".xlsm"})
_ODS_FORMATS = frozenset({".ods", ".fods"})
_YAML_FORMATS = frozenset({".yaml", ".yml"})
_WORKBOOK_FORMATS = _EXCEL_FORMATS | _ODS_FORMATS

_HEADER_ALIASES: Dict[str, str] = {
    "target_id": "target_id",
    "id": "id",
    "target_name": "target_name",
    "name": "name",
    "team": "team",
    "value_stream": "value_stream",
    "vs": "value_stream",
    "valuestream": "value_stream",
    "art": "art",
    "release_train": "art",
    "agile_release_train": "art",
    "train": "art",
    "environment": "environment",
    "env": "environment",
    "exposure": "exposure",
    "network_exposure": "exposure",
    "network_zone": "exposure",
    "zones": "exposure",
    "components": "components",
    "component": "component",
    "criticality": "criticality",
    "data_classification": "data_classification",
    "data_class": "data_classification",
    "data_sensitivity": "data_classification",
    "classification": "data_classification",
    "auth_boundary": "auth_boundary",
    "auth": "auth_boundary",
    "authentication": "auth_boundary",
    "access": "auth_boundary",
    "auth_level": "auth_boundary",
    "compliance": "compliance",
    "compliance_scope": "compliance",
    "regulatory": "compliance",
    "regulations": "compliance",
    "item_id": "item_id",
    "item_type": "item_type",
    "type": "item_type",
    "title": "title",
    "severity": "severity",
    "affected_components": "affected_components",
    "affected_versions": "affected_versions",
    "fixed_version": "fixed_version",
    "raised_at": "raised_at",
    "due_date": "due_date",
    "owner_team": "owner_team",
    "cve_ids": "cve_ids",
    "cve_id": "cve_ids",
    "cves": "cve_ids",
    "cve": "cve_ids",
    "cvss_score": "cvss_score",
    "cvss": "cvss_score",
    "cvss_vector": "cvss_vector",
    "cwe": "cwe",
    "cwe_id": "cwe",
    "cwe_ids": "cwe",
    "kev": "kev",
    "cisa_kev": "kev",
    "epss": "epss",
    "exploit_maturity": "exploit_maturity",
    "exploit": "exploit_maturity",
    "exploitability": "exploit_maturity",
    "exploit_status": "exploit_maturity",
    "url": "url",
    "link": "url",
    "tags": "tags",
    "status": "status",
    "current_version": "current_version",
    "remediation_type": "remediation_type",
    "compensating_control": "compensating_control",
    "mitigation_strength": "compensating_control",
    "control": "compensating_control",
    "controls": "compensating_control",
    "reachability": "reachability",
    "reachable": "reachability",
    "vex": "reachability",
    "vex_status": "reachability",
    "exploitability_context": "reachability",
    "reported_by": "reported_by",
    "started_at": "started_at",
    "resolved_at": "resolved_at",
    "planned_pi": "planned_pi",
    "planned_sprint": "planned_sprint",
    "planned_date": "planned_date",
    "ticket": "ticket",
    "notes": "notes",
}

_REQUIRED_TARGET_COLS = (
    "target_id",
    "target_name",
    "team",
    "environment",
    "exposure",
    "components",
    "criticality",
)
_REQUIRED_ITEM_COLS = ("item_id", "item_type", "title", "severity", "raised_at")
_REQUIRED_REMEDIATION_COLS = ("item_id", "target_id", "status")


@dataclass
class LoadedTables:
    """Raw parsed target, item, and remediation records before join/evaluation."""

    targets: List[TargetRecord] = field(default_factory=list)
    items: List[ItemRecord] = field(default_factory=list)
    remediations: List[RemediationRecord] = field(default_factory=list)
    issues: List[ValidationIssue] = field(default_factory=list)
    source_files: Tuple[str, ...] = ()


def _normalize_header(raw: str) -> str:
    slug = re.sub(r"[^0-9a-zA-Z]+", "_", (raw or "").strip().lower()).strip("_")
    return _HEADER_ALIASES.get(slug, slug)


def _resolve_path(
    raw_path: str,
    base_dirs: Sequence[Path],
) -> Optional[Path]:
    p = Path(raw_path)
    if p.is_absolute():
        return p if p.exists() else None
    for base in base_dirs:
        cand = (base / p).resolve()
        if cand.exists():
            return cand
    cand = p.resolve()
    return cand if cand.exists() else None


def _collect_delimited_in_dir(directory: Path) -> List[Path]:
    """Recursively collect sorted ``*.csv`` and ``*.tsv`` files inside *directory*."""
    found: List[Path] = []
    for entry in sorted(directory.rglob("*")):
        if entry.is_file() and entry.suffix.lower() in (".csv", ".tsv"):
            found.append(entry.resolve())
    return found


def _expand_file_specs(
    raw_spec: str,
    base_dirs: Sequence[Path],
    *,
    allow_empty: bool = False,
    allow_dir: bool = False,
) -> List[Path]:
    """Expand comma/semicolon-separated paths, directories, or recursive globs into files."""
    if not raw_spec or not raw_spec.strip():
        return []
    tokens = [tok.strip() for tok in re.split(r"[,;\n]+", raw_spec) if tok.strip()]
    resolved: List[Path] = []
    seen = set()

    for tok in tokens:
        has_glob = any(ch in tok for ch in ("*", "?", "["))
        if has_glob:
            matched_any = False
            search_bases = [Path("/")] if os.path.isabs(tok) else list(base_dirs) + [Path.cwd()]
            for base in search_bases:
                pattern = tok if os.path.isabs(tok) else str(base / tok)
                for m in sorted(glob.glob(pattern, recursive=True)):
                    mp = Path(m).resolve()
                    if mp.is_file() and mp not in seen:
                        seen.add(mp)
                        resolved.append(mp)
                        matched_any = True
                if matched_any:
                    break
            if not matched_any and not allow_empty:
                raise FileNotFoundError(f"Secops input pattern matched no files: {tok!r}")
        else:
            p = _resolve_path(tok, base_dirs)
            if p is None:
                if allow_empty:
                    continue
                raise FileNotFoundError(f"Secops input path not found: {tok!r}")
            if p.is_dir():
                if not allow_dir:
                    raise ValueError(f"Expected file path, got directory: {p!s}")
                for fp in _collect_delimited_in_dir(p):
                    if fp not in seen:
                        seen.add(fp)
                        resolved.append(fp)
            elif p not in seen:
                seen.add(p)
                resolved.append(p)
    return resolved


def _find_csv_in_dir(directory: Path, stem: str) -> Optional[Path]:
    """Find ``<stem>.csv`` or ``<stem>.tsv`` case-insensitively inside *directory*."""
    wanted = {f"{stem}.csv", f"{stem}.tsv"}
    for entry in sorted(directory.iterdir()):
        if entry.is_file() and entry.name.lower() in wanted:
            return entry.resolve()
    return None


def _get_workbook_sheet_names(path: Path) -> List[str]:
    """Return worksheet/table names from an ``.xlsx``/``.xlsm`` or ``.ods``/``.fods`` file."""
    ext = path.suffix.lower()
    if ext in _EXCEL_FORMATS:
        import openpyxl

        wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
        try:
            return list(wb.sheetnames)
        finally:
            wb.close()
    if ext in _ODS_FORMATS:
        table_tag = "{urn:oasis:names:tc:opendocument:xmlns:table:1.0}table"
        name_attr = "{urn:oasis:names:tc:opendocument:xmlns:table:1.0}name"
        if ext == ".ods":
            with zipfile.ZipFile(path, "r") as zf:
                root = ET.fromstring(zf.read("content.xml"))
        else:
            root = ET.parse(path).getroot()
        names: List[str] = []
        for tbl in root.iter(table_tag):
            name = tbl.get(name_attr)
            if name:
                names.append(str(name))
        return names
    return []


def _match_sheet_name(sheet_names: Sequence[str], target: str) -> Optional[str]:
    low = target.lower()
    for name in sheet_names:
        if name.strip().lower() == low:
            return name
    return None


def _load_model(path: Path, sheet: Optional[str] = None) -> TableModel:
    model = load_table_from_file(str(path), sheet=sheet)
    if model.has_merges:
        model = unmerge_table(model, "repeat")
    if not model.headers and model.rows:
        first = model.rows.pop(0)
        first.is_header = True
        for cell in first.cells:
            cell.is_header = True
        model.headers.append(first)
    return model


def _parse_date_cell(
    cell: Optional[Cell],
    *,
    field_name: str,
    source: str,
    row_number: int,
    item_id: str,
    target_id: str,
    issues: List[ValidationIssue],
) -> Optional[datetime.date]:
    if cell is None:
        return None
    val = cell.value
    if isinstance(val, datetime.datetime):
        return val.date()
    if isinstance(val, datetime.date):
        return val
    raw = (cell.raw or "").strip()
    if not raw:
        return None
    if ISO_DATE_RE.match(raw):
        try:
            return datetime.date.fromisoformat(raw)
        except ValueError:
            pass
    # Handle ISO datetime strings from spreadsheet tools (e.g. 2026-10-01T00:00:00)
    if len(raw) >= 10 and ISO_DATE_RE.match(raw[:10]) and raw[10:11] in ("T", " "):
        try:
            return datetime.date.fromisoformat(raw[:10])
        except ValueError:
            pass
    issues.append(
        ValidationIssue(
            severity="warning",
            code="invalid_date",
            message=f"Invalid {field_name} {raw!r}; expected ISO date YYYY-MM-DD.",
            source=source,
            row_number=row_number,
            item_id=item_id,
            target_id=target_id,
        )
    )
    return None


def _parse_bool_str(raw: str) -> bool:
    return raw.strip().lower() in ("1", "true", "yes", "y", "kev")


def _parse_float_cell(
    raw: str,
    *,
    field_name: str,
    is_percent_capable: bool,
    source: str,
    row_number: int,
    item_id: str,
    issues: List[ValidationIssue],
) -> Optional[float]:
    text = (raw or "").strip()
    if not text:
        return None
    pct = False
    if is_percent_capable and text.endswith("%"):
        pct = True
        text = text[:-1].strip()
    try:
        val = float(text)
    except ValueError:
        issues.append(
            ValidationIssue(
                severity="warning",
                code=f"invalid_{field_name}",
                message=f"Invalid numeric {field_name} value {raw!r}.",
                source=source,
                row_number=row_number,
                item_id=item_id,
            )
        )
        return None
    if pct:
        val /= 100.0
    return val


def _extract_row_dict(headers: List[str], cells: List[Cell]) -> Tuple[Dict[str, str], Dict[str, Cell]]:
    str_map: Dict[str, str] = {}
    cell_map: Dict[str, Cell] = {}
    for idx, hdr in enumerate(headers):
        cell = cells[idx] if idx < len(cells) else Cell()
        if hdr not in str_map:
            str_map[hdr] = (cell.raw or "").strip()
            cell_map[hdr] = cell
    return str_map, cell_map


def _check_required_headers(
    headers: List[str],
    required: Sequence[str],
    table_name: str,
    source_label: str,
    issues: List[ValidationIssue],
) -> None:
    present = set(headers)
    missing = [col for col in required if col not in present]
    if missing:
        issues.append(
            ValidationIssue(
                severity="error",
                code="missing_required_columns",
                message=f"{table_name} table is missing required column(s): {', '.join(missing)}.",
                source=source_label,
            )
        )


def _parse_targets(model: TableModel, source_label: str, issues: List[ValidationIssue]) -> List[TargetRecord]:
    headers = [_normalize_header(h) for h in model.header_names]
    headers = ["target_id" if h == "id" and "target_id" not in headers else h for h in headers]
    headers = ["target_name" if h == "name" and "target_name" not in headers else h for h in headers]
    _check_required_headers(headers, _REQUIRED_TARGET_COLS, "targets", source_label, issues)

    records: List[TargetRecord] = []
    seen_ids = set()
    for row_idx, row in enumerate(model.rows, start=2):
        row_num = row.source_index or row_idx
        vals, _ = _extract_row_dict(headers, row.cells)
        if not any(vals.values()):
            continue
        target_id = vals.get("target_id", "")
        if not target_id:
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="missing_target_id",
                    message="Target row is missing target_id; row skipped.",
                    source=source_label,
                    row_number=row_num,
                )
            )
            continue
        if target_id in seen_ids:
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="duplicate_target_id",
                    message=f"Duplicate target_id {target_id!r}; later row overrides earlier definition.",
                    source=source_label,
                    row_number=row_num,
                    target_id=target_id,
                )
            )
        seen_ids.add(target_id)
        raw_components = vals.get("components", "")
        raw_exposure = vals.get("exposure", "").strip()
        parsed_exp = parse_exposure_spec(raw_exposure)
        compliance_tokens = tuple(
            tok.strip()
            for tok in re.split(r"[;,]+", vals.get("compliance", ""))
            if tok.strip()
        )
        records.append(
            TargetRecord(
                target_id=target_id,
                target_name=vals.get("target_name", "") or target_id,
                team=vals.get("team", ""),
                value_stream=vals.get("value_stream", ""),
                art=vals.get("art", ""),
                environment=vals.get("environment", "").strip(),
                exposure=parsed_exp.all_zones,
                target_exposures=parsed_exp.target_zones,
                component_exposures=parsed_exp.component_zones,
                raw_exposure=raw_exposure,
                components=parse_component_specs(raw_components),
                raw_components=raw_components,
                criticality=vals.get("criticality", "").strip(),
                data_classification=vals.get("data_classification", "").strip(),
                auth_boundary=vals.get("auth_boundary", "").strip(),
                compliance=compliance_tokens,
                row_number=row_num,
                source=source_label,
            )
        )
    return records


def _parse_cve_list(item_id: str, raw_cves: str) -> Tuple[str, ...]:
    tokens: List[str] = []
    seen = set()

    def _add(tok: str) -> None:
        up = tok.strip().upper()
        if not up or up in seen:
            return
        seen.add(up)
        tokens.append(up)

    if CVE_ID_RE.match(item_id.strip()):
        _add(item_id)
    for part in re.split(r"[;,\s]+", raw_cves or ""):
        clean = part.strip()
        if clean:
            _add(clean)
    return tuple(tokens)


def _parse_items(model: TableModel, source_label: str, issues: List[ValidationIssue]) -> List[ItemRecord]:
    headers = [_normalize_header(h) for h in model.header_names]
    headers = ["item_id" if h == "id" and "item_id" not in headers else h for h in headers]
    headers = ["title" if h == "name" and "title" not in headers else h for h in headers]
    _check_required_headers(headers, _REQUIRED_ITEM_COLS, "items", source_label, issues)

    records: List[ItemRecord] = []
    seen_ids = set()
    for row_idx, row in enumerate(model.rows, start=2):
        row_num = row.source_index or row_idx
        vals, cells = _extract_row_dict(headers, row.cells)
        if not any(vals.values()):
            continue
        item_id = vals.get("item_id", "")
        if not item_id:
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="missing_item_id",
                    message="Item row is missing item_id; row skipped.",
                    source=source_label,
                    row_number=row_num,
                )
            )
            continue
        if item_id in seen_ids:
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="duplicate_item_id",
                    message=f"Duplicate item_id {item_id!r}; later row overrides earlier definition.",
                    source=source_label,
                    row_number=row_num,
                    item_id=item_id,
                )
            )
        seen_ids.add(item_id)

        aff_comps = parse_affected_components(vals.get("affected_components", ""))
        raw_aff_ver = vals.get("affected_versions", "")
        aff_ver_map = parse_affected_versions(raw_aff_ver, aff_comps)
        raised_at = _parse_date_cell(
            cells.get("raised_at"),
            field_name="raised_at",
            source=source_label,
            row_number=row_num,
            item_id=item_id,
            target_id="",
            issues=issues,
        )
        due_date = _parse_date_cell(
            cells.get("due_date"),
            field_name="due_date",
            source=source_label,
            row_number=row_num,
            item_id=item_id,
            target_id="",
            issues=issues,
        )
        cvss_score = _parse_float_cell(
            vals.get("cvss_score", ""),
            field_name="cvss_score",
            is_percent_capable=False,
            source=source_label,
            row_number=row_num,
            item_id=item_id,
            issues=issues,
        )
        epss = _parse_float_cell(
            vals.get("epss", ""),
            field_name="epss",
            is_percent_capable=True,
            source=source_label,
            row_number=row_num,
            item_id=item_id,
            issues=issues,
        )
        cwe = tuple(
            tok.strip().upper()
            for tok in re.split(r"[;,\s]+", vals.get("cwe", ""))
            if tok.strip()
        )
        tags = tuple(
            tok.strip()
            for tok in re.split(r"[;,]+", vals.get("tags", ""))
            if tok.strip()
        )
        canon_type = resolve_item_type(vals.get("item_type", ""))
        cve_ids = _parse_cve_list(item_id, vals.get("cve_ids", ""))
        # Also detect CVE references embedded in title when item_type == cve and no cve_ids column set
        if not cve_ids and canon_type == "cve":
            found = [m.group(0).upper() for m in CVE_FIND_RE.finditer(vals.get("title", ""))]
            cve_ids = tuple(dict.fromkeys(found))

        records.append(
            ItemRecord(
                item_id=item_id,
                item_type=canon_type,
                title=vals.get("title", "") or item_id,
                severity=vals.get("severity", "").lower(),
                affected_components=aff_comps,
                affected_versions=raw_aff_ver,
                affected_version_map=aff_ver_map,
                fixed_version=vals.get("fixed_version", ""),
                raised_at=raised_at,
                due_date=due_date,
                owner_team=vals.get("owner_team", ""),
                cve_ids=cve_ids,
                cvss_score=cvss_score,
                cvss_vector=vals.get("cvss_vector", ""),
                cwe=cwe,
                kev=_parse_bool_str(vals.get("kev", "")),
                epss=epss,
                exploit_maturity=vals.get("exploit_maturity", "").strip(),
                url=vals.get("url", ""),
                tags=tags,
                row_number=row_num,
                source=source_label,
            )
        )
    return records


def _parse_remediations(
    model: TableModel,
    source_label: str,
    issues: List[ValidationIssue],
) -> List[RemediationRecord]:
    headers = [_normalize_header(h) for h in model.header_names]
    _check_required_headers(headers, _REQUIRED_REMEDIATION_COLS, "remediations", source_label, issues)

    records: List[RemediationRecord] = []
    for row_idx, row in enumerate(model.rows, start=2):
        row_num = row.source_index or row_idx
        vals, cells = _extract_row_dict(headers, row.cells)
        if not any(vals.values()):
            continue
        item_id = vals.get("item_id", "")
        target_id = vals.get("target_id", "")
        started_at = _parse_date_cell(
            cells.get("started_at"),
            field_name="started_at",
            source=source_label,
            row_number=row_num,
            item_id=item_id,
            target_id=target_id,
            issues=issues,
        )
        resolved_at = _parse_date_cell(
            cells.get("resolved_at"),
            field_name="resolved_at",
            source=source_label,
            row_number=row_num,
            item_id=item_id,
            target_id=target_id,
            issues=issues,
        )
        planned_date = _parse_date_cell(
            cells.get("planned_date"),
            field_name="planned_date",
            source=source_label,
            row_number=row_num,
            item_id=item_id,
            target_id=target_id,
            issues=issues,
        )
        records.append(
            RemediationRecord(
                item_id=item_id,
                target_id=target_id,
                component=vals.get("component", ""),
                status=vals.get("status", "").lower(),
                current_version=vals.get("current_version", ""),
                remediation_type=vals.get("remediation_type", "").lower(),
                reported_by=vals.get("reported_by", ""),
                started_at=started_at,
                resolved_at=resolved_at,
                planned_pi=vals.get("planned_pi", ""),
                planned_sprint=vals.get("planned_sprint", ""),
                planned_date=planned_date,
                ticket=vals.get("ticket", ""),
                notes=vals.get("notes", ""),
                compensating_control=vals.get("compensating_control", "").strip(),
                reachability=vals.get("reachability", "").strip(),
                row_number=row_num,
                source=source_label,
            )
        )
    return records


def load_secops_tables(
    source: Any = None,
    *,
    targets_path: Optional[str] = None,
    items_path: Optional[str] = None,
    remediations_path: Optional[str] = None,
    base_dirs: Sequence[Path] = (),
    note_dependency: Optional[Callable[[str], None]] = None,
) -> LoadedTables:
    """Load ``targets``, ``items``, and ``remediations`` from CSV dir, workbook, or explicit files."""
    search_bases = [Path(b).resolve() for b in base_dirs if b]
    if not search_bases:
        search_bases = [Path.cwd()]

    resolved_targets_files: List[Tuple[Path, Optional[str]]] = []
    resolved_items_files: List[Tuple[Path, Optional[str]]] = []
    resolved_rem_files: List[Tuple[Path, Optional[str]]] = []

    if isinstance(source, dict):
        if source.get("targets") and not targets_path:
            targets_path = str(source["targets"])
        if source.get("items") and not items_path:
            items_path = str(source["items"])
        if source.get("remediations") and not remediations_path:
            remediations_path = str(source["remediations"])
        source = source.get("source") or source.get("workbook") or source.get("dir")

    issues: List[ValidationIssue] = []

    if source:
        src_path = _resolve_path(str(source), search_bases)
        if src_path is None:
            raise FileNotFoundError(f"Secops source path not found: {source!r}")

        if src_path.is_dir():
            t_file = (
                _find_csv_in_dir(src_path, "targets")
                or _resolve_path("catalog/assets.yaml", (src_path,))
                or _resolve_path("catalog/assets.yml", (src_path,))
                or _resolve_path("assets.yaml", (src_path,))
                or _resolve_path("assets.yml", (src_path,))
                or _resolve_path("data/targets.csv", (src_path,))
            )
            i_file = (
                _find_csv_in_dir(src_path, "items")
                or _resolve_path("data/items.csv", (src_path,))
            )
            r_file = (
                _find_csv_in_dir(src_path, "remediations")
                or _resolve_path("data/remediations.csv", (src_path,))
            )
            if t_file and not targets_path:
                resolved_targets_files.append((t_file, None))
            if i_file and not items_path:
                resolved_items_files.append((i_file, None))
            if not remediations_path:
                if r_file:
                    resolved_rem_files.append((r_file, None))
                else:
                    for r_dir_name in ("remediations", "data/remediations"):
                        r_dir = src_path / r_dir_name
                        if r_dir.is_dir():
                            resolved_rem_files.extend((fp, None) for fp in _collect_delimited_in_dir(r_dir))
                            break
        elif src_path.suffix.lower() in _WORKBOOK_FORMATS:
            sheet_names = _get_workbook_sheet_names(src_path)
            t_sheet = _match_sheet_name(sheet_names, "targets")
            i_sheet = _match_sheet_name(sheet_names, "items")
            r_sheet = _match_sheet_name(sheet_names, "remediations")
            if t_sheet and not targets_path:
                resolved_targets_files.append((src_path, t_sheet))
            if i_sheet and not items_path:
                resolved_items_files.append((src_path, i_sheet))
            if r_sheet and not remediations_path:
                resolved_rem_files.append((src_path, r_sheet))
        else:
            raise ValueError(
                f"Unsupported secops :source: {src_path!s}; expected a CSV directory or "
                "an .xlsx/.xlsm/.ods/.fods workbook."
            )

    if targets_path:
        resolved_targets_files = [(p, None) for p in _expand_file_specs(targets_path, search_bases)]
    if items_path:
        resolved_items_files = [(p, None) for p in _expand_file_specs(items_path, search_bases)]
    if remediations_path:
        resolved_rem_files = [
            (p, None)
            for p in _expand_file_specs(
                remediations_path,
                search_bases,
                allow_empty=True,
                allow_dir=True,
            )
        ]

    if not resolved_targets_files:
        raise ValueError(
            "Secops targets table is required (could not locate 'targets' CSV/YAML or worksheet)."
        )
    if not resolved_items_files:
        raise ValueError(
            "Secops items table is required (could not locate 'items' CSV or worksheet)."
        )

    source_files: List[str] = []
    seen_dep_paths = set()

    def _note(path: Path) -> None:
        s = str(path.resolve())
        if s not in seen_dep_paths:
            seen_dep_paths.add(s)
            source_files.append(s)
            if note_dependency is not None:
                note_dependency(s)

    targets: List[TargetRecord] = []
    for path, sheet in resolved_targets_files:
        _note(path)
        if sheet is None and path.suffix.lower() in _YAML_FORMATS:
            targets.extend(load_targets_from_yaml(path, issues))
        else:
            label = f"{path.name}!{sheet}" if sheet else str(path)
            model = _load_model(path, sheet=sheet)
            targets.extend(_parse_targets(model, label, issues))

    items: List[ItemRecord] = []
    for path, sheet in resolved_items_files:
        _note(path)
        label = f"{path.name}!{sheet}" if sheet else str(path)
        model = _load_model(path, sheet=sheet)
        items.extend(_parse_items(model, label, issues))

    remediations: List[RemediationRecord] = []
    if not resolved_rem_files:
        issues.append(
            ValidationIssue(
                severity="info",
                code="missing_remediations_table",
                message="No remediations table or worksheet found; treating all exposures as unpatched.",
            )
        )
    else:
        for path, sheet in resolved_rem_files:
            _note(path)
            label = f"{path.name}!{sheet}" if sheet else str(path)
            model = _load_model(path, sheet=sheet)
            remediations.extend(_parse_remediations(model, label, issues))

    return LoadedTables(
        targets=targets,
        items=items,
        remediations=remediations,
        issues=issues,
        source_files=tuple(source_files),
    )
