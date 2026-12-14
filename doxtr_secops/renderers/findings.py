"""Active Findings Dashboard renderers (HTML/XHTML5, LaTeX TikZ, and Docutils)."""

from __future__ import annotations

import html
import json
from collections import Counter
from typing import Any, Dict, List, Optional, Sequence, Tuple

from docutils import nodes

from ..engine import group_active_findings
from ..model import ActiveFinding
from ..theme_adapter import priority_to_tone, severity_to_tone
from .summary import _kpi_value_fontsize, _latex_escape

_GROUP_SWITCHER_OPTIONS: Tuple[Tuple[str, str], ...] = (
    ("type-kev", "Type + KEV"),
    ("type", "Type"),
    ("kev", "KEV"),
    ("priority", "Priority"),
    ("severity", "Severity"),
    ("status", "Work Status"),
    ("pi", "PI"),
    ("none", "All"),
)


def _norm_group_key(raw: str) -> str:
    low = (raw or "type-kev").strip().lower()
    if low in ("type-kev", "type_kev", "cve-kev", "cve_kev", "category"):
        return "type-kev"
    if low in ("type", "item_type"):
        return "type"
    if low == "kev":
        return "kev"
    if low in ("priority", "prio", "ssvc"):
        return "priority"
    if low == "severity":
        return "severity"
    if low in ("status", "work-state", "work_state", "workstatus"):
        return "status"
    if low == "pi":
        return "pi"
    if low in ("", "none"):
        return "none"
    return low


def _finding_tone(f: ActiveFinding) -> str:
    if f.open_count == 0:
        return "success"
    if f.is_active_incident or f.overdue_count > 0 or f.max_priority == "immediate":
        return "danger"
    if f.max_priority == "urgent" or f.in_progress_count > 0:
        return "warning"
    return "info"


def _work_status_badge(f: ActiveFinding) -> Tuple[str, str]:
    if f.work_state == "in_progress":
        return "IN PROGRESS", "info"
    if f.work_state == "unpatched":
        return "UNPATCHED", "warning"
    return "CLOSED", "success"


def _compute_findings_kpis(findings: Sequence[ActiveFinding]) -> Dict[str, Any]:
    total = len(findings)
    kev_active = sum(1 for f in findings if f.item.kev and f.open_count > 0)
    kev_total = sum(1 for f in findings if f.item.kev)
    in_prog_items = sum(1 for f in findings if f.in_progress_count > 0)
    unpatched_only_items = sum(1 for f in findings if f.open_count > 0 and f.in_progress_count == 0)
    open_exp_total = sum(f.open_count for f in findings)
    overdue_total = sum(f.overdue_count for f in findings)
    teams_set = {t for f in findings for t in f.open_teams}
    type_counts = Counter(f.type_label for f in findings)
    top_types = sorted(type_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:3]
    type_sub = " · ".join(f"{cnt} {lbl}" for lbl, cnt in top_types) if top_types else "No findings"
    return {
        "total": total,
        "type_sub": type_sub,
        "kev_active": kev_active,
        "kev_sub": f"{kev_total} total KEV" if kev_total else "0 KEV tracked",
        "in_prog_items": in_prog_items,
        "unpatched_sub": f"{unpatched_only_items} unpatched only",
        "open_exp_total": open_exp_total,
        "overdue_sub": f"{overdue_total} overdue · {len(teams_set)} teams",
    }


def render_active_findings_html(
    findings: Sequence[ActiveFinding],
    palette_ctx: Dict[str, Any],
    *,
    group_by: str = "type-kev",
    title: str = "",
    item_urls: Optional[Dict[str, str]] = None,
    epub: bool = False,
    use_css_vars: Optional[bool] = None,
    scope: str = "default",
    interactive: bool = True,
) -> str:
    """Render the Active Findings Dashboard as self-contained HTML or strict XHTML5."""
    pal = palette_ctx["palette"]
    tones = palette_ctx["tones"]
    eff_css_vars = (not epub) if use_css_vars is None else bool(use_css_vars)
    use_inline_hex = epub and not eff_css_vars

    surface = pal.get("surface", "#F8FAFC")
    border = pal.get("border", "#CBD5E1")
    text_col = pal.get("text", "#0F172A")
    muted_col = pal.get("text_muted", "#475569")
    track_col = pal.get("surface_alt", "#EEF2F7")
    success_col = pal.get("success", "#15803D")

    card_style = (
        f' style="background:{surface};border:1px solid {border};color:{text_col};"'
        if use_inline_hex
        else ""
    )
    muted_style = f' style="color:{muted_col};"' if use_inline_hex else ""

    norm_gb = _norm_group_key(group_by)
    eff_interactive = bool(interactive and not epub)
    urls = item_urls or {}

    parts: List[str] = [
        f'<div class="doxtr-secops-findings-dash" '
        f'data-secops-scope="{html.escape(scope or "default", quote=True)}" '
        f'data-secops-group-by="{html.escape(norm_gb, quote=True)}" '
        f'data-secops-interactive="{"1" if eff_interactive else "0"}">'
    ]
    if title:
        parts.append(f'<div class="doxtr-secops-summary-title">{html.escape(title)}</div>')

    if not findings:
        parts.append(f'<div class="doxtr-secops-empty"{muted_style}>No active security findings matched the selected filters.</div></div>')
        return "\n".join(parts)

    kpis = _compute_findings_kpis(findings)
    parts.append('<div class="doxtr-secops-kpi-grid">')
    kpi_defs = (
        ("active", "Active Findings", str(kpis["total"]), kpis["type_sub"]),
        ("kev", "KEV Active", str(kpis["kev_active"]), kpis["kev_sub"]),
        ("in_progress", "In Progress", str(kpis["in_prog_items"]), kpis["unpatched_sub"]),
        ("open_exposures", "Open Exposures", str(kpis["open_exp_total"]), kpis["overdue_sub"]),
    )
    for k_key, k_lbl, k_val, k_sub in kpi_defs:
        parts.append(
            f'<div class="doxtr-secops-kpi-card" data-secops-kpi="{k_key}"{card_style}>'
            f'<div class="doxtr-secops-kpi-label"{muted_style}>{html.escape(k_lbl)}</div>'
            f'<div class="doxtr-secops-kpi-value">{html.escape(k_val)}</div>'
            f'<div class="doxtr-secops-kpi-sub"{muted_style}>{html.escape(k_sub)}</div>'
            "</div>"
        )
    parts.append("</div>")

    if eff_interactive:
        parts.append('<div class="doxtr-secops-findings-toolbar">')
        parts.append(
            '<div class="doxtr-secops-filter-wrap">'
            '<label class="doxtr-secops-filter-label">'
            '<span class="doxtr-secops-sr-only">Filter active findings</span>'
            '<input type="search" class="doxtr-secops-findings-search" '
            'placeholder="Filter findings (CVE, title, team, !term)..." '
            'aria-label="Filter active findings" />'
            "</label>"
            f'<span class="doxtr-secops-findings-count" aria-live="polite">{len(findings)} findings</span>'
            "</div>"
        )
        parts.append('<div class="doxtr-secops-group-switcher" role="group" aria-label="Group active findings by">')
        parts.append('<span class="doxtr-secops-facet-label">Group by:</span>')
        for g_key, g_lbl in _GROUP_SWITCHER_OPTIONS:
            is_act = g_key == norm_gb
            cls = "doxtr-secops-pill" + (" is-active" if is_act else "")
            pressed = "true" if is_act else "false"
            parts.append(
                f'<button type="button" class="{cls}" '
                f'data-secops-group-opt="{html.escape(g_key, quote=True)}" '
                f'aria-pressed="{pressed}">{html.escape(g_lbl)}</button>'
            )
        parts.append("</div></div>")

    groups = group_active_findings(findings, group_by=norm_gb)
    card_metas: List[Dict[str, Any]] = []
    card_idx = 0

    parts.append('<div class="doxtr-secops-findings-groups">')
    for g_label, grp in groups:
        parts.append(
            f'<div class="doxtr-secops-findings-group" data-secops-group-label="{html.escape(g_label, quote=True)}">'
            f'<div class="doxtr-secops-findings-group-head">{html.escape(g_label)} '
            f'<span class="doxtr-secops-group-count">({len(grp)})</span></div>'
            '<div class="doxtr-secops-findings-grid">'
        )
        for f in grp:
            item = f.item
            tone = _finding_tone(f)
            w_lbl, w_tone = _work_status_badge(f)
            pct = round(f.closed_ratio * 100)
            url = urls.get(item.item_id, "")

            if url:
                id_html = (
                    f'<a class="reference external" href="{html.escape(url, quote=True)}">'
                    f"<strong>{html.escape(item.item_id)}</strong></a>"
                )
            else:
                id_html = f"<strong>{html.escape(item.item_id)}</strong>"
            title_bit = (
                f' <span class="doxtr-secops-finding-title-sep">—</span> '
                f'<span class="doxtr-secops-finding-title">{html.escape(item.title)}</span>'
                if item.title and item.title != item.item_id
                else ""
            )

            score_style = (
                f' style="background:{tones.get(tone, surface)};color:{text_col};padding:2px 6px;border-radius:4px;font-weight:700;"'
                if use_inline_hex
                else ""
            )
            cat_badge_cls = "doxtr-secops-badge doxtr-secops-badge-kev" if item.kev else "doxtr-secops-badge doxtr-secops-badge-cat"
            cat_style = (
                f' style="background:{tones.get("danger", surface) if item.kev else track_col};color:{text_col};"'
                if use_inline_hex
                else ""
            )
            sev_tone = severity_to_tone(item.severity)
            sev_style = f' style="background:{tones.get(sev_tone, track_col)};color:{text_col};"' if use_inline_hex else ""
            w_style = f' style="background:{tones.get(w_tone, track_col)};color:{text_col};"' if use_inline_hex else ""

            badge_bits: List[str] = [
                f'<span class="{cat_badge_cls}"{cat_style}>{html.escape(f.category)}</span>',
                f'<span class="doxtr-secops-badge doxtr-tone-{sev_tone}"{sev_style}>{html.escape(item.severity.upper())}</span>',
                f'<span class="doxtr-secops-badge doxtr-tone-{w_tone}"{w_style}>{html.escape(w_lbl)}</span>',
            ]
            if f.is_active_incident:
                badge_bits.append('<span class="doxtr-secops-badge doxtr-secops-badge-kev">ACTIVE INCIDENT</span>')
            if f.overdue_count > 0:
                badge_bits.append(f'<span class="doxtr-secops-badge doxtr-secops-badge-sla">OVERDUE ({f.overdue_count})</span>')
            if f.bridge_open_count > 0:
                badge_bits.append('<span class="doxtr-secops-badge doxtr-secops-badge-bridge">BRIDGE</span>')
            elif f.internet_open_count > 0:
                badge_bits.append('<span class="doxtr-secops-badge doxtr-secops-badge-net">INTERNET</span>')

            track_style = f' style="background:{track_col};"' if use_inline_hex else ""
            fill_style = f' style="width:{pct}%;background:{success_col};"' if use_inline_hex else f' style="width:{pct}%;"'

            teams_txt = ", ".join(f.open_teams) if f.open_teams else (item.owner_team or "-")
            targets_txt = ", ".join(f.open_targets[:4]) + (f" (+{len(f.open_targets) - 4})" if len(f.open_targets) > 4 else "")
            if not targets_txt:
                targets_txt = "-"
            due_txt = f.earliest_due.isoformat() if f.earliest_due is not None else "-"
            age_txt = f"{f.max_open_age_days}d open" if f.max_open_age_days is not None else ""
            plan_bits = [f"Plan: {f.planned_summary}", f"Due: {due_txt}"]
            if age_txt:
                plan_bits.append(age_txt)

            parts.append(
                f'<div class="doxtr-secops-finding-card doxtr-secops-health-{tone}" '
                f'data-secops-card-idx="{card_idx}"{card_style}>'
                f'<div class="doxtr-secops-finding-head">'
                f'<div class="doxtr-secops-finding-ident">{id_html}{title_bit}</div>'
                f'<span class="doxtr-secops-health-score doxtr-tone-{tone}"{score_style}>'
                f'Score {f.max_score} · {html.escape(f.max_priority_label)}</span>'
                f"</div>"
                f'<div class="doxtr-secops-finding-badges">{"".join(badge_bits)}</div>'
                f'<div class="doxtr-secops-progress-wrap">'
                f'<div class="doxtr-secops-progress-track"{track_style}>'
                f'<div class="doxtr-secops-progress-fill"{fill_style}></div>'
                f"</div>"
                f'<div class="doxtr-secops-finding-progress-text"{muted_style}>'
                f"{f.closed_count}/{f.total_targets} closed ({pct}%) · "
                f"{f.in_progress_count} in progress · {f.unpatched_count} unpatched"
                f"</div></div>"
                f'<div class="doxtr-secops-finding-meta"{muted_style}>'
                f"Teams: {html.escape(teams_txt)} · Targets: {html.escape(targets_txt)}"
                f"</div>"
                f'<div class="doxtr-secops-finding-meta"{muted_style}>'
                f"{html.escape(' · '.join(plan_bits))}"
                f"</div>"
                f"</div>"
            )

            search_blob = " ".join([
                item.item_id,
                item.title,
                f.category,
                f.type_label,
                item.severity,
                w_lbl,
                f.work_state,
                teams_txt,
                " ".join(f.open_targets),
                f.planned_summary,
                " ".join(item.cve_ids),
            ]).lower()
            card_metas.append({
                "idx": card_idx,
                "id": item.item_id,
                "category": f.category,
                "type": item.item_type,
                "type_label": f.type_label,
                "kev": "KEV" if item.kev else "Non-KEV",
                "is_kev": bool(item.kev),
                "severity": item.severity.upper(),
                "priority": f.max_priority_label,
                "priority_rank": f.max_priority_rank,
                "score": f.max_score,
                "status": f.work_state,
                "work_state": f.work_state,
                "state": "open" if f.open_count > 0 else "closed",
                "pi": list(f.planned_pis) if f.planned_pis else ["Unplanned" if f.open_count > 0 else "Closed (No PI)"],
                "sprint": list(f.planned_sprints),
                "team": list(f.open_teams) if f.open_teams else ([item.owner_team] if item.owner_team else ["Unassigned"]),
                "art": list(f.open_arts),
                "vs": list(f.open_value_streams),
                "target": list(f.open_targets),
                "open_count": f.open_count,
                "in_progress_count": f.in_progress_count,
                "unpatched_count": f.unpatched_count,
                "overdue_count": f.overdue_count,
                "text": search_blob,
            })
            card_idx += 1

        parts.append("</div></div>")
    parts.append("</div>")

    if not epub:
        safe_json = json.dumps(card_metas, separators=(",", ":")).replace("</", "<\\/")
        parts.append(f'<script type="application/json" class="doxtr-secops-findings-meta">{safe_json}</script>')

    parts.append("</div>")
    return "\n".join(parts)


def render_active_findings_latex(
    findings: Sequence[ActiveFinding],
    palette_ctx: Dict[str, Any],
    *,
    group_by: str = "type-kev",
    title: str = "",
) -> str:
    """Render TikZ KPI header cards for the Active Findings Dashboard in LaTeX/PDF."""
    _ = (palette_ctx, group_by)
    lines: List[str] = []
    if title:
        lines.extend([
            r"\par\vspace{6pt}\noindent",
            rf"{{\sffamily\bfseries\color{{ddSecopsText}}\large {_latex_escape(title)}}}\par\nopagebreak\vspace{{5pt}}%",
        ])
    else:
        lines.append(r"\par\vspace{4pt}")

    if not findings:
        lines.append(r"\par\noindent\textit{No active security findings matched the selected filters.}\par\vspace{4pt}")
        return "\n".join(lines)

    kpis_data = _compute_findings_kpis(findings)
    cards = [
        ("ACTIVE FINDINGS", str(kpis_data["total"]), kpis_data["type_sub"]),
        ("KEV ACTIVE", str(kpis_data["kev_active"]), kpis_data["kev_sub"]),
        ("IN PROGRESS", str(kpis_data["in_prog_items"]), kpis_data["unpatched_sub"]),
        ("OPEN EXPOSURES", str(kpis_data["open_exp_total"]), kpis_data["overdue_sub"]),
    ]
    lines.extend([
        r"\noindent\begin{tikzpicture}[x=1pt, y=1pt]",
        r"  \pgfmathsetmacro{\secopsW}{\linewidth - 0.8}",
        r"  \pgfmathsetmacro{\secopsGap}{7}",
        r"  \pgfmathsetmacro{\secopsCardW}{(\secopsW - 3*\secopsGap)/4}",
        r"  \pgfmathsetmacro{\secopsCardInner}{\secopsCardW - 14}",
    ])
    for idx, (k_lbl, k_val, k_sub) in enumerate(cards):
        v_font = _kpi_value_fontsize(k_val)
        sub_txt = k_sub if len(k_sub) <= 32 else k_sub[:29] + "..."
        lines.extend([
            rf"  \pgfmathsetmacro{{\secopsCardX}}{{{idx}*(\secopsCardW + \secopsGap)}}",
            r"  \pgfmathsetmacro{\secopsCardXR}{\secopsCardX + \secopsCardW}",
            r"  \pgfmathsetmacro{\secopsCardXT}{\secopsCardX + 7}",
            r"  \draw[rounded corners=4pt, fill=ddSecopsSurface, draw=ddSecopsBorder, line width=0.6pt] "
            r"(\secopsCardX, 0) rectangle (\secopsCardXR, 58);",
            r"  \node[anchor=north west, inner sep=0pt, text width=\secopsCardInner pt, align=left, "
            r"font=\sffamily\bfseries\fontsize{6.1}{7.4}\selectfont, text=ddSecopsMuted] "
            rf"at (\secopsCardXT, 51.0) {{{_latex_escape(k_lbl)}}};",
            r"  \node[anchor=north west, inner sep=0pt, text width=\secopsCardInner pt, align=left, "
            rf"font=\sffamily\bfseries{v_font}, text=ddSecopsText] "
            rf"at (\secopsCardXT, 38.0) {{{_latex_escape(k_val)}}};",
            r"  \node[anchor=north west, inner sep=0pt, text width=\secopsCardInner pt, align=left, "
            r"font=\sffamily\fontsize{5.6}{6.8}\selectfont, text=ddSecopsMuted] "
            rf"at (\secopsCardXT, 16.0) {{{_latex_escape(sub_txt)}}};",
        ])
    lines.append(r"\end{tikzpicture}\par\vspace{6pt}")
    return "\n".join(lines)


def build_active_findings_docutils_nodes(
    findings: Sequence[ActiveFinding],
    *,
    group_by: str = "type-kev",
    title: str = "",
    item_urls: Optional[Dict[str, str]] = None,
) -> List[nodes.Node]:
    """Build grouped docutils tables of active findings for LaTeX/PDF, Confluence, and text."""
    out: List[nodes.Node] = []
    if title:
        out.append(nodes.rubric("", title, classes=["doxtr-secops-title"]))
    if not findings:
        p = nodes.paragraph(classes=["doxtr-secops-empty"])
        p += nodes.Text("No active security findings matched the selected filters.")
        out.append(p)
        return out

    norm_gb = _norm_group_key(group_by)
    groups = group_active_findings(findings, group_by=norm_gb)
    show_headings = norm_gb != "none"
    urls = item_urls or {}
    headers = (
        "Item",
        "Category",
        "Severity",
        "Priority",
        "Score",
        "Work Status",
        "Progress",
        "Open Teams / Targets",
        "Planned / Due",
    )

    for g_label, grp in groups:
        if show_headings:
            out.append(
                nodes.rubric(
                    "",
                    f"{g_label} ({len(grp)})",
                    classes=["doxtr-secops-group-heading"],
                )
            )
        tbl = nodes.table(classes=["doxtr-secops-table", "doxtr-secops-findings-table"])
        tg = nodes.tgroup(cols=len(headers))
        tbl += tg
        widths = (20, 13, 8, 12, 6, 10, 12, 11, 8)
        for w in widths:
            tg += nodes.colspec(colwidth=w)

        thead = nodes.thead()
        hr = nodes.row()
        for h_lbl in headers:
            e = nodes.entry()
            e += nodes.paragraph("", h_lbl)
            hr += e
        thead += hr
        tg += thead

        tbody = nodes.tbody()
        for f in grp:
            item = f.item
            row = nodes.row()
            item_url = urls.get(item.item_id, "")
            item_p = nodes.paragraph()
            if item_url:
                ref = nodes.reference(refuri=item_url, internal=False)
                ref += nodes.strong("", item.item_id)
                item_p += ref
            else:
                item_p += nodes.strong("", item.item_id)
            if item.title and item.title != item.item_id:
                item_p += nodes.Text(f" — {item.title}")
            item_entry = nodes.entry(classes=["doxtr-secops-col-item"])
            item_entry += item_p
            row += item_entry

            sev_tone = severity_to_tone(item.severity)
            prio_tone = priority_to_tone(f.max_priority)
            w_lbl, w_tone = _work_status_badge(f)
            pct = round(f.closed_ratio * 100)
            prog_txt = f"{f.closed_count}/{f.total_targets} closed ({pct}%, {f.in_progress_count} in prog)"
            teams_targets = ", ".join(f.open_teams) if f.open_teams else (item.owner_team or "-")
            if f.open_targets:
                teams_targets += f" [{len(f.open_targets)} target(s)]"
            plan_due = f.planned_summary
            if f.earliest_due is not None:
                plan_due = f"{plan_due}; due {f.earliest_due.isoformat()}"

            cell_specs = (
                (f.category, ["doxtr-tone-danger"] if item.kev else []),
                (item.severity.upper(), [f"doxtr-tone-{sev_tone}"]),
                (f.max_priority_label or f.max_priority, [f"doxtr-tone-{prio_tone}"]),
                (str(f.max_score), []),
                (w_lbl, [f"doxtr-tone-{w_tone}"]),
                (prog_txt, []),
                (teams_targets, []),
                (plan_due, ["doxtr-tone-danger"] if f.overdue_count > 0 else []),
            )
            for txt, cls in cell_specs:
                e = nodes.entry(classes=list(cls))
                e += nodes.paragraph("", txt)
                row += e
            tbody += row
        tg += tbody
        out.append(tbl)

    return out
