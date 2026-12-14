"""Docutils table and Items x Targets matrix builders for ``doxtr-secops``."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple

from docutils import nodes

from ..engine import compute_top_actions_per_team, group_exposures
from ..links import SecopsLinkResolver
from ..model import SEVERITY_RANK, ResolvedExposure, finding_category_label, item_type_label
from ..theme_adapter import (
    exposure_to_tone,
    priority_to_tone,
    severity_to_tone,
    status_to_tone,
)

DEFAULT_TABLE_COLUMNS: Tuple[str, ...] = (
    "Item",
    "Priority",
    "Type",
    "Severity",
    "Target",
    "Exposure",
    "Criticality",
    "Team",
    "Env",
    "Component",
    "State",
    "Status",
    "TTF (d)",
    "Planned / Due",
    "Ticket",
)

_COLUMN_ALIASES: Dict[str, str] = {
    "item": "Item",
    "item_id": "Item",
    "title": "Title",
    "type": "Type",
    "item_type": "Type",
    "category": "Category",
    "type-kev": "Category",
    "type_kev": "Category",
    "cve-kev": "Category",
    "cve_kev": "Category",
    "severity": "Severity",
    "sev": "Severity",
    "priority": "Priority",
    "prio": "Priority",
    "ssvc": "Priority",
    "score": "Score",
    "priority_score": "Score",
    "risk_score": "Score",
    "drivers": "Priority Drivers",
    "reasons": "Priority Drivers",
    "priority_reasons": "Priority Drivers",
    "priority_drivers": "Priority Drivers",
    "target": "Target",
    "target_name": "Target",
    "target_id": "Target ID",
    "exposure": "Exposure",
    "network": "Exposure",
    "network_exposure": "Exposure",
    "zones": "Exposure",
    "internet": "Internet",
    "internet_facing": "Internet",
    "internet-facing": "Internet",
    "criticality": "Criticality",
    "crit": "Criticality",
    "tier": "Criticality",
    "team": "Team",
    "value_stream": "Value Stream",
    "value-stream": "Value Stream",
    "vs": "Value Stream",
    "valuestream": "Value Stream",
    "art": "ART",
    "release_train": "ART",
    "signals": "Signals",
    "env": "Env",
    "environment": "Env",
    "data_class": "Data Class",
    "data_classification": "Data Class",
    "data-classification": "Data Class",
    "classification": "Data Class",
    "auth": "Auth",
    "auth_boundary": "Auth",
    "auth-boundary": "Auth",
    "access": "Auth",
    "compliance": "Compliance",
    "regulatory": "Compliance",
    "component": "Component",
    "state": "State",
    "status": "Status",
    "raised": "Raised",
    "raised_at": "Raised",
    "started": "Started",
    "started_at": "Started",
    "resolved": "Resolved",
    "resolved_at": "Resolved",
    "ttf": "TTF (d)",
    "ttf (d)": "TTF (d)",
    "time_to_fix": "TTF (d)",
    "time_to_fix_days": "TTF (d)",
    "active": "Active (d)",
    "active (d)": "Active (d)",
    "active_days": "Active (d)",
    "age": "Age (d)",
    "age (d)": "Age (d)",
    "open_age_days": "Age (d)",
    "planned": "Planned / Due",
    "planned / due": "Planned / Due",
    "planned_pi": "Planned PI",
    "planned_sprint": "Planned Sprint",
    "due": "Due Date",
    "due_date": "Due Date",
    "ticket": "Ticket",
    "cves": "CVEs",
    "cve": "CVEs",
    "cve_ids": "CVEs",
    "cvss": "CVSS",
    "cvss_score": "CVSS",
    "epss": "EPSS",
    "kev": "KEV",
    "exploit": "Exploit",
    "exploit_maturity": "Exploit",
    "exploit-maturity": "Exploit",
    "control": "Control",
    "compensating_control": "Control",
    "compensating-control": "Control",
    "reachability": "Reachability",
    "reachable": "Reachability",
    "vex": "Reachability",
    "cwe": "CWE",
    "reported_by": "Reported By",
    "current_version": "Current Ver",
    "current ver": "Current Ver",
    "fixed_version": "Fixed Ver",
    "fixed ver": "Fixed Ver",
    "notes": "Notes",
}


def parse_columns_option(raw: Optional[str]) -> Tuple[str, ...]:
    """Parse comma-separated ``:columns:`` option into canonical column headings."""
    if not raw or not raw.strip():
        return DEFAULT_TABLE_COLUMNS
    cols: List[str] = []
    for tok in raw.split(","):
        clean = tok.strip()
        if not clean:
            continue
        cols.append(_COLUMN_ALIASES.get(clean.lower(), clean))
    return tuple(cols) if cols else DEFAULT_TABLE_COLUMNS


def _make_entry(
    content_nodes: Sequence[nodes.Node],
    *,
    extra_classes: Sequence[str] = (),
    is_header: bool = False,
) -> nodes.entry:
    entry = nodes.entry(classes=list(extra_classes))
    para = nodes.paragraph()
    for node in content_nodes:
        para += node
    entry += para
    if is_header:
        entry["classes"] = list(extra_classes)
    return entry


def _make_text_entry(
    text: str,
    *,
    extra_classes: Sequence[str] = (),
) -> nodes.entry:
    return _make_entry([nodes.Text(text)], extra_classes=extra_classes)


def _render_item_cell(exp: ResolvedExposure, link_resolver: SecopsLinkResolver) -> List[nodes.Node]:
    item = exp.item
    out: List[nodes.Node] = []
    url_info = link_resolver.resolve_url_or_xlink(item.url) if item.url else None
    if url_info is None and item.item_type == "cve":
        url_info = link_resolver.resolve_cve(item.item_id)
    elif url_info is None and item.cve_ids and item.item_id.upper() == item.cve_ids[0]:
        url_info = link_resolver.resolve_cve(item.cve_ids[0])

    if url_info is not None:
        ref = nodes.reference(refuri=url_info[0], internal=False)
        ref += nodes.strong("", item.item_id)
        out.append(ref)
    else:
        out.append(nodes.strong("", item.item_id))

    if item.title and item.title != item.item_id:
        out.append(nodes.Text(f" — {item.title}"))
    if exp.is_active_incident:
        out.append(
            nodes.inline(
                "",
                " [ACTIVE INCIDENT]",
                classes=["doxtr-secops-badge", "doxtr-secops-badge-incident"],
            )
        )
    if exp.state_bucket == "open" and exp.is_overdue:
        out.append(
            nodes.inline(
                "",
                " [SLA BREACH]",
                classes=["doxtr-secops-badge", "doxtr-secops-badge-sla"],
            )
        )
    if item.kev:
        badge = nodes.inline("", " [KEV]", classes=["doxtr-secops-badge", "doxtr-secops-badge-kev"])
        out.append(badge)
    return out


def _render_cve_list_nodes(exp: ResolvedExposure, link_resolver: SecopsLinkResolver) -> List[nodes.Node]:
    if not exp.item.cve_ids:
        return [nodes.Text("-")]
    out: List[nodes.Node] = []
    for idx, cve in enumerate(exp.item.cve_ids):
        if idx > 0:
            out.append(nodes.Text(", "))
        res = link_resolver.resolve_cve(cve)
        if res is not None:
            ref = nodes.reference(refuri=res[0], internal=False)
            ref += nodes.Text(cve)
            out.append(ref)
        else:
            out.append(nodes.Text(cve))
    return out


def _render_exposure_cell(exp: ResolvedExposure) -> List[nodes.Node]:
    out: List[nodes.Node] = [nodes.Text(", ".join(exp.exposure) if exp.exposure else "-")]
    if exp.is_network_bridge:
        out.append(
            nodes.inline(
                "",
                " [BRIDGE]",
                classes=["doxtr-secops-badge", "doxtr-secops-badge-bridge"],
            )
        )
    return out


def _render_cell_for_column(
    col: str,
    exp: ResolvedExposure,
    link_resolver: SecopsLinkResolver,
) -> nodes.entry:
    if col == "Item":
        return _make_entry(_render_item_cell(exp, link_resolver), extra_classes=["doxtr-secops-col-item"])
    if col == "Title":
        return _make_text_entry(exp.item.title)
    if col == "Priority":
        tone = priority_to_tone(exp.priority)
        return _make_text_entry(
            exp.priority_label or exp.priority,
            extra_classes=[
                f"doxtr-tone-{tone}",
                f"doxtr-secops-prio-{exp.priority}",
            ],
        )
    if col == "Score":
        return _make_text_entry(str(exp.priority_score))
    if col == "Priority Drivers":
        return _make_text_entry(", ".join(exp.priority_reasons) if exp.priority_reasons else "-")
    if col == "Type":
        return _make_text_entry(item_type_label(exp.item.item_type))
    if col == "Category":
        return _make_text_entry(
            finding_category_label(exp.item),
            extra_classes=["doxtr-tone-danger"] if exp.item.kev else [],
        )
    if col == "Severity":
        tone = severity_to_tone(exp.item.severity)
        return _make_text_entry(
            exp.item.severity.upper(),
            extra_classes=[
                f"doxtr-tone-{tone}",
                f"doxtr-secops-sev-{exp.item.severity}",
            ],
        )
    if col == "Target":
        label = exp.target.target_name
        if exp.target.target_id and exp.target.target_id != exp.target.target_name:
            label = f"{exp.target.target_name} ({exp.target.target_id})"
        return _make_text_entry(label)
    if col == "Target ID":
        return _make_text_entry(exp.target.target_id)
    if col == "Exposure":
        cls = [f"doxtr-tone-{exposure_to_tone(exp.max_exposure)}"] if exp.max_exposure else []
        return _make_entry(_render_exposure_cell(exp), extra_classes=cls)
    if col == "Internet":
        return _make_text_entry(
            "Yes" if exp.is_internet_facing else "No",
            extra_classes=["doxtr-tone-danger"] if exp.is_internet_facing else [],
        )
    if col == "Criticality":
        crit_txt = exp.criticality_label or exp.target.criticality or "-"
        cls = [f"doxtr-tone-{severity_to_tone(exp.target.criticality)}"] if exp.target.criticality else []
        return _make_text_entry(crit_txt, extra_classes=cls)
    if col == "Team":
        return _make_text_entry(exp.target.team or "-")
    if col == "Value Stream":
        return _make_text_entry(exp.target.value_stream or "-")
    if col == "ART":
        return _make_text_entry(exp.target.art or "-")
    if col == "Signals":
        sig_nodes: List[nodes.Node] = []
        if exp.is_active_incident:
            sig_nodes.append(nodes.inline("", " [ACTIVE INCIDENT]", classes=["doxtr-secops-badge", "doxtr-secops-badge-incident"]))
        if exp.state_bucket == "open" and exp.is_overdue:
            sig_nodes.append(nodes.inline("", " [SLA BREACH]", classes=["doxtr-secops-badge", "doxtr-secops-badge-sla"]))
        if exp.item.kev:
            sig_nodes.append(nodes.inline("", " [KEV]", classes=["doxtr-secops-badge", "doxtr-secops-badge-kev"]))
        if exp.is_internet_facing:
            sig_nodes.append(nodes.Text(" internet"))
        if exp.is_network_bridge:
            sig_nodes.append(nodes.inline("", " [BRIDGE]", classes=["doxtr-secops-badge", "doxtr-secops-badge-bridge"]))
        if exp.is_implied:
            sig_nodes.append(nodes.Text(" implied"))
        if not sig_nodes:
            return _make_text_entry("-")
        return _make_entry(sig_nodes)
    if col == "Env":
        return _make_text_entry(exp.environment_label or exp.target.environment or "-")
    if col == "Data Class":
        return _make_text_entry(exp.data_classification_label or exp.target.data_classification or "-")
    if col == "Auth":
        return _make_text_entry(exp.target.auth_boundary or "-")
    if col == "Compliance":
        return _make_text_entry(", ".join(exp.target.compliance) if exp.target.compliance else "-")
    if col == "Component":
        comp_txt = exp.component or "-"
        if exp.detected_version and exp.component:
            comp_txt = f"{exp.component}:{exp.detected_version}"
        return _make_text_entry(comp_txt)
    if col == "State":
        tone = "danger" if exp.is_overdue else ("warning" if exp.state_bucket == "open" else "success")
        label = "OPEN (OVERDUE)" if (exp.state_bucket == "open" and exp.is_overdue) else exp.state_bucket.upper()
        return _make_text_entry(label, extra_classes=[f"doxtr-tone-{tone}"])
    if col == "Status":
        tone = status_to_tone(exp.status, is_overdue=exp.is_overdue)
        label = f"{exp.status} (implied)" if exp.is_implied else exp.status
        return _make_text_entry(
            label,
            extra_classes=[f"doxtr-tone-{tone}", f"doxtr-secops-status-{exp.status}"],
        )
    if col == "Raised":
        return _make_text_entry(exp.item.raised_at.isoformat() if exp.item.raised_at else "-")
    if col == "Started":
        return _make_text_entry(exp.started_at.isoformat() if exp.started_at else "-")
    if col == "Resolved":
        return _make_text_entry(exp.resolved_at.isoformat() if exp.resolved_at else "-")
    if col == "TTF (d)":
        return _make_text_entry(str(exp.time_to_fix_days) if exp.time_to_fix_days is not None else "-")
    if col == "Active (d)":
        return _make_text_entry(str(exp.active_days) if exp.active_days is not None else "-")
    if col == "Age (d)":
        return _make_text_entry(str(exp.open_age_days) if exp.open_age_days is not None else "-")
    if col == "Planned / Due":
        parts: List[str] = []
        if exp.planned_label:
            parts.append(exp.planned_label)
        if exp.item.due_date is not None:
            parts.append(f"due {exp.item.due_date.isoformat()}")
        txt = "; ".join(parts) if parts else ("UNPLANNED" if exp.state_bucket == "open" else "-")
        cls = ["doxtr-tone-danger"] if exp.is_overdue else (["doxtr-tone-warning"] if exp.is_unplanned_past_grace else [])
        return _make_text_entry(txt, extra_classes=cls)
    if col == "Planned PI":
        return _make_text_entry(exp.planned_pi or "-")
    if col == "Planned Sprint":
        return _make_text_entry(exp.planned_sprint or "-")
    if col == "Due Date":
        return _make_text_entry(exp.item.due_date.isoformat() if exp.item.due_date else "-")
    if col == "Ticket":
        if not exp.ticket:
            return _make_text_entry("-")
        res = link_resolver.resolve_ticket(exp.ticket)
        if res is not None:
            ref = nodes.reference(refuri=res[0], internal=False)
            ref += nodes.Text(res[1] or exp.ticket)
            return _make_entry([ref])
        return _make_text_entry(exp.ticket)
    if col == "CVEs":
        return _make_entry(_render_cve_list_nodes(exp, link_resolver))
    if col == "CVSS":
        return _make_text_entry(f"{exp.item.cvss_score:.1f}" if exp.item.cvss_score is not None else "-")
    if col == "EPSS":
        return _make_text_entry(f"{exp.item.epss * 100:.1f}%" if exp.item.epss is not None else "-")
    if col == "KEV":
        return _make_text_entry("Yes" if exp.item.kev else "No", extra_classes=["doxtr-tone-danger"] if exp.item.kev else [])
    if col == "Exploit":
        em = exp.item.exploit_maturity
        cls = ["doxtr-tone-danger"] if em == "active" else (["doxtr-tone-warning"] if em == "poc" else [])
        return _make_text_entry(em or "-", extra_classes=cls)
    if col == "Control":
        ctrl = exp.compensating_control
        cls = ["doxtr-tone-success"] if ctrl == "strong" else (["doxtr-tone-info"] if ctrl == "partial" else [])
        return _make_text_entry(ctrl or "-", extra_classes=cls)
    if col == "Reachability":
        reach = exp.reachability
        cls = ["doxtr-tone-danger"] if reach == "verified" else (["doxtr-tone-secondary"] if reach == "unreachable" else [])
        return _make_text_entry(reach or "-", extra_classes=cls)
    if col == "CWE":
        return _make_text_entry(", ".join(exp.item.cwe) if exp.item.cwe else "-")
    if col == "Reported By":
        return _make_text_entry(exp.reported_by or "-")
    if col == "Current Ver":
        return _make_text_entry(exp.current_version or "-")
    if col == "Fixed Ver":
        return _make_text_entry(exp.item.fixed_version or "-")
    if col == "Notes":
        return _make_text_entry(exp.notes or "-")
    return _make_text_entry("-")


def _exposure_row_facets(exp: ResolvedExposure) -> Dict[str, str]:
    return {
        "vs": exp.target.value_stream,
        "art": exp.target.art,
        "team": exp.target.team,
        "target": exp.target.target_name or exp.target.target_id,
        "priority": exp.priority_label or exp.priority,
        "severity": exp.item.severity.upper() if exp.item.severity else "",
        "state": exp.state_bucket,
        "status": exp.status,
        "pi": exp.planned_pi,
        "sprint": exp.planned_sprint,
        "type": exp.item.item_type,
        "category": finding_category_label(exp.item),
        "kev": "KEV" if exp.item.kev else "Non-KEV",
    }


def _assemble_docutils_table(
    headers: Sequence[str],
    body_rows: Sequence[Sequence[nodes.entry]],
    *,
    caption: Optional[str],
    extra_classes: Sequence[str],
    interactive: bool,
    table_id: str,
    row_facets: Optional[Sequence[Dict[str, str]]] = None,
    scope: str = "default",
    facets: str = "",
) -> nodes.table:
    table = nodes.table(classes=["doxtr-secops-table", *extra_classes])
    table["doxtr_secops_meta"] = {
        "interactive": interactive,
        "table_id": table_id,
        "body_count": len(body_rows),
        "row_facets": list(row_facets) if row_facets is not None else [],
        "scope": scope or "default",
        "facets": facets or "",
    }
    if caption:
        table += nodes.title("", caption)

    ncols = max(1, len(headers))
    tgroup = nodes.tgroup(cols=ncols)
    table += tgroup

    width = max(1, round(100 / ncols))
    for _ in range(ncols):
        tgroup += nodes.colspec(colwidth=width)

    thead = nodes.thead()
    hrow = nodes.row()
    for hdr in headers:
        hrow += _make_text_entry(hdr)
    thead += hrow
    tgroup += thead

    tbody = nodes.tbody()
    for r_entries in body_rows:
        row = nodes.row()
        for entry in r_entries:
            row += entry
        tbody += row
    tgroup += tbody
    return table


def build_table_nodes(
    exposures: Sequence[ResolvedExposure],
    *,
    group_by: str = "none",
    columns: Optional[str] = None,
    link_resolver: Optional[SecopsLinkResolver] = None,
    title: Optional[str] = None,
    caption: Optional[str] = None,
    extra_classes: Sequence[str] = (),
    interactive: bool = True,
    table_id: str = "secops-table",
    taxonomy: Any = None,
    scope: str = "default",
    facets: str = "",
) -> List[nodes.Node]:
    """Build bare docutils ``nodes.table`` (and optional rubric headings) for exposures."""
    resolver = link_resolver or SecopsLinkResolver()
    cols = parse_columns_option(columns)

    out: List[nodes.Node] = []
    if title and not caption:
        out.append(nodes.rubric("", title, classes=["doxtr-secops-title"]))

    if not exposures:
        empty_note = nodes.paragraph(classes=["doxtr-secops-empty"])
        empty_note += nodes.Text("No security findings matched the selected filters.")
        out.append(empty_note)
        return out

    groups = group_exposures(exposures, group_by=group_by, taxonomy=taxonomy)
    show_group_headings = (group_by or "none").strip().lower() not in ("", "none")

    for idx, (group_name, group_items) in enumerate(groups):
        if show_group_headings:
            out.append(
                nodes.rubric(
                    "",
                    f"{group_name} ({len(group_items)})",
                    classes=["doxtr-secops-group-heading"],
                )
            )
        body_rows = [
            [_render_cell_for_column(col, exp, resolver) for col in cols]
            for exp in group_items
        ]
        row_facets = [_exposure_row_facets(exp) for exp in group_items]
        tbl_caption = caption if (idx == 0 and caption) else None
        out.append(
            _assemble_docutils_table(
                cols,
                body_rows,
                caption=tbl_caption,
                extra_classes=extra_classes,
                interactive=interactive,
                table_id=f"{table_id}-{idx}",
                row_facets=row_facets,
                scope=scope,
                facets=facets,
            )
        )
    return out


def build_top_actions_nodes(
    exposures: Sequence[ResolvedExposure],
    *,
    top_n: int = 3,
    group_by: str = "team",
    link_resolver: Optional[SecopsLinkResolver] = None,
    title: Optional[str] = None,
    caption: Optional[str] = None,
    extra_classes: Sequence[str] = (),
    interactive: bool = True,
    table_id: str = "secops-top-actions",
    taxonomy: Any = None,
    scope: str = "default",
    facets: str = "",
) -> List[nodes.Node]:
    """Build the 'What Each Team Must Do First' top-N open action matrix table."""
    resolver = link_resolver or SecopsLinkResolver()
    out: List[nodes.Node] = []
    if title and not caption:
        out.append(nodes.rubric("", title, classes=["doxtr-secops-title"]))

    grouped_top = compute_top_actions_per_team(
        exposures,
        top_n=top_n,
        group_by=group_by if group_by != "none" else "team",
        taxonomy=taxonomy,
    )
    if not grouped_top:
        empty_note = nodes.paragraph(classes=["doxtr-secops-empty"])
        empty_note += nodes.Text("No open security actions matched the selected filters.")
        out.append(empty_note)
        return out

    has_vs = any(e.target.value_stream for _g, grp in grouped_top for e in grp)
    has_art = any(e.target.art for _g, grp in grouped_top for e in grp)

    headers: List[str] = []
    if has_vs:
        headers.append("Value Stream")
    if has_art:
        headers.append("ART")
    headers.extend(["Team", "#", "Priority", "Score", "Item", "Target", "Signals", "Status", "Planned / Due"])

    body_rows: List[List[nodes.entry]] = []
    row_facets: List[Dict[str, str]] = []
    for _group_name, items in grouped_top:
        for rank_idx, exp in enumerate(items, start=1):
            row_entries: List[nodes.entry] = []
            for h in headers:
                if h == "#":
                    row_entries.append(_make_text_entry(f"#{rank_idx}", extra_classes=["doxtr-secops-col-rank"]))
                else:
                    row_entries.append(_render_cell_for_column(h, exp, resolver))
            body_rows.append(row_entries)
            row_facets.append(_exposure_row_facets(exp))

    out.append(
        _assemble_docutils_table(
            headers,
            body_rows,
            caption=caption,
            extra_classes=["doxtr-secops-top-actions", *extra_classes],
            interactive=interactive,
            table_id=table_id,
            row_facets=row_facets,
            scope=scope,
            facets=facets,
        )
    )
    return out


def build_matrix_nodes(
    exposures: Sequence[ResolvedExposure],
    *,
    link_resolver: Optional[SecopsLinkResolver] = None,
    title: Optional[str] = None,
    caption: Optional[str] = None,
    extra_classes: Sequence[str] = (),
    interactive: bool = True,
    table_id: str = "secops-matrix",
) -> List[nodes.Node]:
    """Build an Items x Targets status matrix as a standard docutils ``nodes.table``."""
    resolver = link_resolver or SecopsLinkResolver()
    out: List[nodes.Node] = []
    if title and not caption:
        out.append(nodes.rubric("", title, classes=["doxtr-secops-title"]))

    if not exposures:
        empty_note = nodes.paragraph(classes=["doxtr-secops-empty"])
        empty_note += nodes.Text("No security findings matched the selected filters.")
        out.append(empty_note)
        return out

    # Ordered unique items and targets
    items_map: Dict[str, Any] = {}
    targets_map: Dict[str, Any] = {}
    cell_map: Dict[Tuple[str, str], List[ResolvedExposure]] = {}

    for exp in exposures:
        items_map[exp.item.item_id] = exp.item
        targets_map[exp.target.target_id] = exp.target
        cell_map.setdefault((exp.item.item_id, exp.target.target_id), []).append(exp)

    ordered_items = sorted(
        items_map.values(),
        key=lambda it: (-SEVERITY_RANK.get(it.severity, 0), it.item_id),
    )
    ordered_targets = sorted(
        targets_map.values(),
        key=lambda tg: (
            0 if tg.is_internet_facing else 1,
            -SEVERITY_RANK.get(tg.criticality, 0),
            tg.team.lower(),
            tg.target_name.lower(),
            tg.target_id,
        ),
    )

    headers = ["Item", "Severity", "Type"] + [
        f"{tg.target_name} ({tg.team})" if tg.team else tg.target_name for tg in ordered_targets
    ]

    body_rows: List[List[nodes.entry]] = []
    for item in ordered_items:
        item_url = resolver.resolve_url_or_xlink(item.url) if item.url else None
        if item_url is None and (item.item_type == "cve" or (item.cve_ids and item.item_id.upper() == item.cve_ids[0])):
            item_url = resolver.resolve_cve(item.item_id)
        item_nodes: List[nodes.Node] = []
        if item_url is not None:
            ref = nodes.reference(refuri=item_url[0], internal=False)
            ref += nodes.strong("", item.item_id)
            item_nodes.append(ref)
        else:
            item_nodes.append(nodes.strong("", item.item_id))
        if item.title and item.title != item.item_id:
            item_nodes.append(nodes.Text(f" — {item.title}"))

        sev_tone = severity_to_tone(item.severity)
        row_entries: List[nodes.entry] = [
            _make_entry(item_nodes),
            _make_text_entry(item.severity.upper(), extra_classes=[f"doxtr-tone-{sev_tone}"]),
            _make_text_entry(item.item_type),
        ]

        for tg in ordered_targets:
            hits = cell_map.get((item.item_id, tg.target_id), [])
            if not hits:
                row_entries.append(_make_text_entry("—", extra_classes=["doxtr-secops-matrix-na"]))
                continue

            labels: List[str] = []
            has_open = False
            has_overdue = False
            all_na = True
            for h in hits:
                prefix = f"{h.component}: " if len(hits) > 1 and h.component else ""
                if h.state_bucket == "open":
                    has_open = True
                    all_na = False
                    if h.is_overdue:
                        has_overdue = True
                    plan = h.planned_pi or h.planned_sprint or (h.planned_date.isoformat() if h.planned_date else "unplanned")
                    imp = "*" if h.is_implied else ""
                    labels.append(f"{prefix}{h.status}{imp} ({plan})")
                else:
                    if h.status != "not_applicable":
                        all_na = False
                    ttf = f", {h.time_to_fix_days}d" if h.time_to_fix_days is not None else ""
                    labels.append(f"{prefix}{h.status}{ttf}")

            if has_overdue:
                tone = "danger"
            elif has_open:
                tone = "warning"
            elif all_na:
                tone = "secondary"
            else:
                tone = "success"
            row_entries.append(_make_text_entry("; ".join(labels), extra_classes=[f"doxtr-tone-{tone}"]))

        body_rows.append(row_entries)

    out.append(
        _assemble_docutils_table(
            headers,
            body_rows,
            caption=caption,
            extra_classes=["doxtr-secops-matrix", *extra_classes],
            interactive=interactive,
            table_id=table_id,
        )
    )
    return out
