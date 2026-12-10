"""YAML SAFe asset catalog loader for ``doxtr-secops``."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Tuple

import yaml

from .model import TargetRecord, ValidationIssue
from .taxonomy import parse_exposure_spec
from .versions import parse_component_specs


def _join_str_list(raw: Any, sep: str = ";") -> str:
    if raw is None:
        return ""
    if isinstance(raw, (list, tuple)):
        return sep.join(str(x).strip() for x in raw if str(x).strip())
    return str(raw).strip()


def _format_components_raw(raw: Any) -> str:
    if raw is None:
        return ""
    if isinstance(raw, dict):
        parts: List[str] = []
        for comp, ver in raw.items():
            name = str(comp).strip()
            if not name:
                continue
            v_str = "" if ver is None else str(ver).strip()
            parts.append(f"{name}:{v_str}" if v_str else name)
        return ";".join(parts)
    if isinstance(raw, (list, tuple)):
        parts = []
        for entry in raw:
            if isinstance(entry, dict):
                name = str(entry.get("name") or entry.get("component") or "").strip()
                ver = str(entry.get("version") or "").strip()
                if name:
                    parts.append(f"{name}:{ver}" if ver else name)
            else:
                s = str(entry).strip()
                if s:
                    parts.append(s)
        return ";".join(parts)
    return str(raw).strip()


def _extract_target_entries(data: Any) -> List[Tuple[int, Dict[str, Any], str, str, str]]:
    """Flatten hierarchical SAFe YAML or flat ``targets: [...]`` into target entry tuples."""
    entries: List[Tuple[int, Dict[str, Any], str, str, str]] = []
    if not isinstance(data, dict):
        return entries

    def _append_target_list(raw_targets: Any, vs: str, art: str, team: str) -> None:
        if not isinstance(raw_targets, list):
            return
        for idx, item in enumerate(raw_targets, start=1):
            if isinstance(item, dict):
                entries.append((idx, item, vs, art, team))

    def _walk_teams(raw_teams: Any, vs: str, art: str) -> None:
        if not isinstance(raw_teams, list):
            return
        for t_node in raw_teams:
            if not isinstance(t_node, dict):
                continue
            t_name = str(t_node.get("name") or t_node.get("team") or "").strip()
            _append_target_list(t_node.get("targets"), vs, art, t_name)

    def _walk_arts(raw_arts: Any, vs: str) -> None:
        if not isinstance(raw_arts, list):
            return
        for art_node in raw_arts:
            if not isinstance(art_node, dict):
                continue
            art_name = str(art_node.get("name") or art_node.get("art") or "").strip()
            _walk_teams(art_node.get("teams"), vs, art_name)
            _append_target_list(art_node.get("targets"), vs, art_name, "")

    if "value_streams" in data and isinstance(data["value_streams"], list):
        for vs_node in data["value_streams"]:
            if not isinstance(vs_node, dict):
                continue
            vs_name = str(vs_node.get("name") or vs_node.get("value_stream") or "").strip()
            _walk_arts(vs_node.get("arts"), vs_name)
            _walk_teams(vs_node.get("teams"), vs_name, "")
            _append_target_list(vs_node.get("targets"), vs_name, "", "")

    if "arts" in data:
        _walk_arts(data["arts"], "")
    if "teams" in data:
        _walk_teams(data["teams"], "", "")
    if "targets" in data:
        _append_target_list(data["targets"], "", "", "")

    return entries


def load_targets_from_yaml(
    path: Path,
    issues: List[ValidationIssue],
) -> List[TargetRecord]:
    """Load SAFe hierarchical or flat ``targets`` records from a YAML asset catalog."""
    source_label = str(path)
    raw_text = path.read_text(encoding="utf-8")
    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        issues.append(
            ValidationIssue(
                severity="error",
                code="invalid_yaml_catalog",
                message=f"Failed to parse YAML asset catalog {path.name}: {exc}",
                source=source_label,
            )
        )
        return []

    if data is None:
        return []
    if not isinstance(data, dict):
        issues.append(
            ValidationIssue(
                severity="error",
                code="invalid_yaml_catalog",
                message=f"YAML asset catalog {path.name} must define a top-level mapping.",
                source=source_label,
            )
        )
        return []

    records: List[TargetRecord] = []
    seen_ids = set()
    for row_num, item, inh_vs, inh_art, inh_team in _extract_target_entries(data):
        target_id = str(item.get("target_id") or item.get("id") or "").strip()
        if not target_id:
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="missing_target_id",
                    message="Target entry in YAML catalog is missing target_id; entry skipped.",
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
                    message=f"Duplicate target_id {target_id!r}; later entry overrides earlier definition.",
                    source=source_label,
                    row_number=row_num,
                    target_id=target_id,
                )
            )
        seen_ids.add(target_id)

        raw_exposure = _join_str_list(item.get("exposure"))
        parsed_exp = parse_exposure_spec(raw_exposure)
        raw_components = _format_components_raw(item.get("components"))
        raw_compliance = item.get("compliance")
        if isinstance(raw_compliance, (list, tuple)):
            compliance = tuple(str(c).strip() for c in raw_compliance if str(c).strip())
        else:
            compliance = tuple(
                tok.strip()
                for tok in str(raw_compliance or "").replace(",", ";").split(";")
                if tok.strip()
            )

        records.append(
            TargetRecord(
                target_id=target_id,
                target_name=str(item.get("target_name") or item.get("name") or target_id).strip(),
                team=str(item.get("team") or inh_team).strip(),
                value_stream=str(item.get("value_stream") or item.get("vs") or inh_vs).strip(),
                art=str(item.get("art") or inh_art).strip(),
                environment=str(item.get("environment") or item.get("env") or "").strip(),
                exposure=parsed_exp.all_zones,
                target_exposures=parsed_exp.target_zones,
                component_exposures=parsed_exp.component_zones,
                raw_exposure=raw_exposure,
                components=parse_component_specs(raw_components),
                raw_components=raw_components,
                criticality=str(item.get("criticality") or "").strip(),
                data_classification=str(
                    item.get("data_classification") or item.get("data_class") or ""
                ).strip(),
                auth_boundary=str(item.get("auth_boundary") or item.get("auth") or "").strip(),
                compliance=compliance,
                row_number=row_num,
                source=source_label,
            )
        )
    return records
