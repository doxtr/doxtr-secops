"""Timeline / Roadmap renderers (``doxtr-roadmap`` PlantUML Gantt + native inline SVG)."""

from __future__ import annotations

import copy
import datetime
import hashlib
import html
import inspect
import os
import warnings
from typing import Any, Dict, List, Optional, Sequence, Tuple

from docutils import nodes

from ..engine import group_exposures
from ..links import SecopsLinkResolver
from ..model import ResolvedExposure

_PLANTUML_FNAME_PREFIX = "plantuml-"
_PLANTUML_HASH_SEP = b"\0"


def can_use_roadmap_plantuml(app: Any) -> bool:
    """Return ``True`` when both ``doxtr_roadmap`` and ``sphinxcontrib.plantuml`` are usable."""
    if app is None:
        return False
    exts = getattr(getattr(app, "config", None), "extensions", None) or []
    if "sphinxcontrib.plantuml" not in exts:
        return False
    try:
        import doxtr_roadmap  # noqa: F401
        import sphinxcontrib.plantuml  # noqa: F401
    except ImportError:
        return False
    return True


def _exposure_to_dates(
    exp: ResolvedExposure,
    today: datetime.date,
) -> Tuple[datetime.date, datetime.date, str]:
    """Compute ``(start_date, end_date, semantic_color_expr)`` for a timeline bar."""
    raised = exp.item.raised_at or today

    if exp.state_bucket == "closed":
        start = exp.started_at or raised
        end = exp.resolved_at or start
        if end < start:
            end = start
        if end == start:
            end = start + datetime.timedelta(days=1)
        color = "dd:secondary" if exp.status == "not_applicable" else "dd:success"
        return start, end, color

    # Open item
    if exp.planned_window is not None:
        win_start, win_end = exp.planned_window
        start = exp.started_at or raised
        if start > win_end:
            start = win_start
        end = max(win_end, start + datetime.timedelta(days=1))
    else:
        start = exp.started_at or raised
        if exp.item.due_date is not None and exp.item.due_date > start:
            end = exp.item.due_date
        else:
            end = max(today, start) + datetime.timedelta(days=1)

    if exp.is_overdue:
        color = "dd:danger"
    elif exp.status == "in_progress":
        color = "dd:info"
    else:
        color = "dd:warning"
    return start, end, color


def _build_roadmap_items(
    exposures: Sequence[ResolvedExposure],
    *,
    group_by: str,
    period_entries: Sequence[Tuple[str, datetime.date, datetime.date, str]],
    show_calendar_bands: bool,
    today: datetime.date,
    taxonomy: Any = None,
) -> Tuple[List[Tuple[str, List[Any]]], Optional[datetime.date], Optional[datetime.date]]:
    """Convert exposures and PI/sprint bands into ``doxtr_roadmap`` sections & TaskItems."""
    from doxtr_roadmap.csv_parser import TaskItem

    sections: List[Tuple[str, List[Any]]] = []
    all_starts: List[datetime.date] = []
    all_ends: List[datetime.date] = []
    used_pids: Dict[str, int] = {}

    def _next_pid(raw: str) -> str:
        cnt = used_pids.get(raw, 0) + 1
        used_pids[raw] = cnt
        return raw if cnt == 1 else f"{raw}__{cnt}"

    if show_calendar_bands and period_entries:
        cal_tasks: List[Any] = []
        seen_cal = set()
        for p_name, p_start, p_end, _sec in period_entries:
            key = (p_name, p_start, p_end)
            if key in seen_cal:
                continue
            seen_cal.add(key)
            pid = _next_pid(f"cal_{p_name}")
            cal_tasks.append(
                TaskItem(
                    name=p_name,
                    start=p_start.isoformat(),
                    end=p_end.isoformat(),
                    link="",
                    tags="",
                    is_subtask=False,
                    row_group="pi_calendar",
                    pid=pid,
                    color="dd:primary",
                )
            )
            all_starts.append(p_start)
            all_ends.append(p_end)
        if cal_tasks:
            sections.append(("PI & Sprint Windows", cal_tasks))

    grouped = group_exposures(
        exposures,
        group_by=group_by if group_by != "none" else "team",
        taxonomy=taxonomy,
    )
    for sec_name, group_exps in grouped:
        tasks: List[Any] = []
        for exp in group_exps:
            start, end, color_expr = _exposure_to_dates(exp, today)
            all_starts.append(start)
            all_ends.append(end)

            comp_suffix = f" ({exp.component})" if exp.component else ""
            if exp.state_bucket == "closed":
                ttf = f" {exp.time_to_fix_days}d" if exp.time_to_fix_days is not None else ""
                state_tag = f"[{exp.status}{ttf}]"
            elif exp.planned_pi or exp.planned_sprint:
                plan = exp.planned_sprint or exp.planned_pi
                state_tag = f"[OVERDUE {plan}]" if exp.is_overdue else f"[{plan}]"
            elif exp.planned_date is not None:
                state_tag = f"[{exp.planned_date.isoformat()}]"
            else:
                state_tag = "[UNPLANNED]"

            label = f"{exp.item.item_id} @ {exp.target.target_name}{comp_suffix} {state_tag}"
            pid = _next_pid(f"{exp.item.item_id}_{exp.target.target_id}_{exp.component}")
            link_cell = exp.item.url or exp.ticket or (exp.item.cve_ids[0] if exp.item.cve_ids else "")

            tasks.append(
                TaskItem(
                    name=label,
                    start=start.isoformat(),
                    end=end.isoformat(),
                    link=link_cell,
                    tags="",
                    is_subtask=False,
                    row_group=None,
                    pid=pid,
                    color=color_expr,
                )
            )
        if tasks:
            sections.append((sec_name, tasks))

    min_d = min(all_starts) if all_starts else None
    max_d = max(all_ends) if all_ends else None
    return sections, min_d, max_d


def _construct_plantuml_node(env: Any, puml_string: str, title: str) -> Tuple[Any, str]:
    import sphinxcontrib.plantuml as scp

    node = scp.plantuml("", uml=puml_string)
    node["_doxtr_image_themed"] = True
    node["alt"] = title
    relfn = env.doc2path(env.docname, base=None)
    node["incdir"] = os.path.dirname(relfn)
    node["filename"] = os.path.split(relfn)[1]

    key = hashlib.sha1()
    key.update(node["incdir"].encode("utf-8"))
    key.update(_PLANTUML_HASH_SEP)
    key.update(node["uml"].encode("utf-8"))
    png_name = f"{_PLANTUML_FNAME_PREFIX}{key.hexdigest()}.png"
    return node, png_name


def _mark_dark_ready(sphinx_app: Any, env: Any, png_name: str, *, epub_skip: bool = False) -> None:
    svg_name = f"{os.path.splitext(png_name)[0]}.svg"
    if sphinx_app is not None:
        try:
            from doxtr_pdf_layout_core import mark_image_dark_ready
            mark_image_dark_ready(sphinx_app, png_name)
        except Exception:
            pass
        if not epub_skip:
            try:
                from doxtr_theme_core import mark_image_native_handled
                mark_image_native_handled(sphinx_app, png_name, svg_name)
            except Exception:
                pass
    if epub_skip and env is not None:
        skip_set = set(getattr(env, "_doxtr_epub_image_skip", ()) or ())
        skip_set.add(png_name)
        skip_set.add(svg_name)
        env._doxtr_epub_image_skip = skip_set


def build_roadmap_puml_nodes(
    app: Any,
    env: Any,
    exposures: Sequence[ResolvedExposure],
    *,
    group_by: str = "team",
    title: str = "Security Remediation Roadmap",
    scale: str = "weekly",
    period_entries: Sequence[Tuple[str, datetime.date, datetime.date, str]] = (),
    show_calendar_bands: bool = True,
    link_resolver: Optional[SecopsLinkResolver] = None,
    today: Optional[datetime.date] = None,
    caption: Optional[str] = None,
    taxonomy: Any = None,
) -> List[nodes.Node]:
    """Generate ``sphinxcontrib.plantuml`` Gantt chart node(s) via ``doxtr-roadmap``."""
    from doxtr_roadmap.color_resolver import ColorResolver
    from doxtr_roadmap.generator import generate_puml
    from doxtr_roadmap.theme_adapter import _theme_core_loaded, get_effective_style

    eff_today = today or datetime.date.today()
    items, min_start, max_end = _build_roadmap_items(
        exposures,
        group_by=group_by,
        period_entries=period_entries,
        show_calendar_bands=show_calendar_bands,
        today=eff_today,
        taxonomy=taxonomy,
    )

    if not items:
        p = nodes.paragraph(classes=["doxtr-secops-empty"])
        p += nodes.Text("No security findings matched the selected filters.")
        return [p]

    effective_config = get_effective_style(env.config)
    effective_config["clean_style"] = True
    frame_delta = effective_config.get("bar", {}).get("frame_brightness_delta", 30)
    color_resolver = ColorResolver.from_config(env.config, frame_delta).resolve

    resolver = link_resolver or SecopsLinkResolver(app)

    def _puml_link_cb(cell: str) -> Optional[Tuple[str, str]]:
        txt = (cell or "").strip()
        if not txt:
            return None
        direct = resolver.resolve_url_or_xlink(txt)
        if direct is not None:
            return direct
        if txt.upper().startswith("CVE-"):
            return resolver.resolve_cve(txt)
        return resolver.resolve_ticket(txt)

    project_start = min_start or eff_today
    puml_string = generate_puml(
        items=items,
        config=effective_config,
        project_start=project_start,
        project_end=max_end,
        scale=scale or "weekly",
        close_weekends=False,
        title=title or "Security Remediation Roadmap",
        link_resolver=_puml_link_cb,
        color_resolver=color_resolver,
    )

    node, png_name = _construct_plantuml_node(env, puml_string, title or "Security Remediation Roadmap")

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        builder = getattr(app, "builder", None)
    bname = getattr(builder, "name", "") or ""
    raw_scheme = str(getattr(env.config, "doxtr_color_scheme", "auto") or "auto").strip().lower()
    is_dark_forced = raw_scheme == "dark" or bool(getattr(env.config, "doxtr_dark_mode", False))
    supports_force_dark = (
        "force_dark" in inspect.signature(get_effective_style).parameters
        and "force_dark" in inspect.signature(ColorResolver.from_config).parameters
    )
    try:
        from doxtr_theme_core import should_emit_dual_theme_images
    except ImportError:
        should_emit_dual_theme_images = None  # type: ignore[assignment]

    if should_emit_dual_theme_images is not None:
        auto_dual = (
            should_emit_dual_theme_images(builder, env.config)
            and _theme_core_loaded(env.config)
            and supports_force_dark
        )
    else:
        auto_dual = (
            bname.lower().startswith("epub")
            and hasattr(env.config, "doxtr_epub_dark_images")
            and bool(getattr(env.config, "doxtr_epub_dark_images", True))
            and raw_scheme == "auto"
            and not is_dark_forced
            and _theme_core_loaded(env.config)
            and supports_force_dark
        )

    if auto_dual:
        dark_cfg = copy.deepcopy(get_effective_style(env.config, force_dark=True))
        dark_cfg["clean_style"] = True
        dark_delta = dark_cfg.get("bar", {}).get("frame_brightness_delta", 30)
        dark_color_res = ColorResolver.from_config(env.config, dark_delta, force_dark=True).resolve
        puml_dark = generate_puml(
            items=items,
            config=dark_cfg,
            project_start=project_start,
            project_end=max_end,
            scale=scale or "weekly",
            close_weekends=False,
            title=title or "Security Remediation Roadmap",
            link_resolver=_puml_link_cb,
            color_resolver=dark_color_res,
        )
        dark_node, dark_png = _construct_plantuml_node(
            env, puml_dark, title or "Security Remediation Roadmap"
        )
        node["classes"] = list(node.get("classes", [])) + ["doxtr-img-light"]
        dark_node["classes"] = list(dark_node.get("classes", [])) + ["doxtr-img-dark"]
        _mark_dark_ready(app, env, png_name, epub_skip=True)
        _mark_dark_ready(app, env, dark_png, epub_skip=True)
        diagram_nodes: List[nodes.Node] = [node, dark_node]
    else:
        _mark_dark_ready(app, env, png_name, epub_skip=False)
        bfmt = str(getattr(builder, "format", "") or "").lower()
        if bname.lower().startswith(("html", "epub")) or bfmt == "html":
            node["classes"] = list(node.get("classes", [])) + ["doxtr-no-dark"]
        diagram_nodes = [node]

    if caption:
        fig = nodes.figure("", *diagram_nodes)
        fig += nodes.caption(caption, caption)
        return [fig]
    return diagram_nodes


def _prepare_timeline_data(
    exposures: Sequence[ResolvedExposure],
    *,
    group_by: str = "team",
    period_entries: Sequence[Tuple[str, datetime.date, datetime.date, str]] = (),
    show_calendar_bands: bool = True,
    today: Optional[datetime.date] = None,
    taxonomy: Any = None,
) -> Dict[str, Any]:
    """Build grouped timeline bars, deduplicated calendar bands, and date bounds."""
    eff_today = today or datetime.date.today()
    min_d = eff_today
    max_d = eff_today
    bar_rows: List[Tuple[str, ResolvedExposure, datetime.date, datetime.date, str]] = []

    grouped = group_exposures(
        exposures,
        group_by=group_by if group_by != "none" else "team",
        taxonomy=taxonomy,
    )
    for sec_name, group_items in grouped:
        for exp in group_items:
            s_d, e_d, c_expr = _exposure_to_dates(exp, eff_today)
            min_d = min(min_d, s_d)
            max_d = max(max_d, e_d)
            if exp.item.due_date is not None:
                min_d = min(min_d, exp.item.due_date)
                max_d = max(max_d, exp.item.due_date)
            bar_rows.append((sec_name, exp, s_d, e_d, c_expr))

    seen_bands: set[Tuple[str, datetime.date, datetime.date]] = set()
    relevant_bands: List[Tuple[str, datetime.date, datetime.date, str]] = []
    for n, s, e, sec in period_entries:
        if e >= min_d - datetime.timedelta(days=14) and s <= max_d + datetime.timedelta(days=14):
            bkey = (n, s, e)
            if bkey in seen_bands:
                continue
            seen_bands.add(bkey)
            relevant_bands.append((n, s, e, sec))

    if show_calendar_bands:
        for _n, s, e, _sec in relevant_bands:
            min_d = min(min_d, s)
            max_d = max(max_d, e)

    display_lines: List[Tuple[str, Any]] = []
    cur_sec = None
    for sec_name, exp, s_d, e_d, c_expr in bar_rows:
        if sec_name != cur_sec:
            cur_sec = sec_name
            display_lines.append(("section", sec_name))
        display_lines.append(("bar", (exp, s_d, e_d, c_expr)))

    return {
        "today": eff_today,
        "min_d": min_d,
        "max_d": max_d,
        "total_span": max(1, (max_d - min_d).days),
        "relevant_bands": relevant_bands,
        "display_lines": display_lines,
    }


def render_timeline_svg(
    exposures: Sequence[ResolvedExposure],
    *,
    group_by: str = "team",
    title: str = "Security Remediation Timeline",
    period_entries: Sequence[Tuple[str, datetime.date, datetime.date, str]] = (),
    show_calendar_bands: bool = True,
    palette_ctx: Dict[str, Any],
    today: Optional[datetime.date] = None,
    epub: bool = False,
    use_css_vars: Optional[bool] = None,
    taxonomy: Any = None,
) -> str:
    """Render an offline inline SVG remediation timeline with PI/sprint background bands."""
    from .summary import _svg_color

    eff_today = today or datetime.date.today()
    pal = palette_ctx["palette"]
    eff_css_vars = (not epub) if use_css_vars is None else bool(use_css_vars)

    c_bg = _svg_color(pal, "surface", "#F8FAFC", use_css_vars=eff_css_vars)
    c_border = _svg_color(pal, "border", "#CBD5E1", use_css_vars=eff_css_vars)
    c_text = _svg_color(pal, "text", "#0F172A", use_css_vars=eff_css_vars)
    c_muted = _svg_color(pal, "text_muted", "#475569", use_css_vars=eff_css_vars)
    c_band_a = _svg_color(pal, "surface_alt", "#EEF2F7", use_css_vars=eff_css_vars)
    c_primary = _svg_color(pal, "primary", "#183060", use_css_vars=eff_css_vars)
    c_success = _svg_color(pal, "success", "#15803D", use_css_vars=eff_css_vars)
    c_warning = _svg_color(pal, "warning", "#D97706", use_css_vars=eff_css_vars)
    c_danger = _svg_color(pal, "danger", "#DC2626", use_css_vars=eff_css_vars)
    c_info = _svg_color(pal, "info", "#0284C7", use_css_vars=eff_css_vars)

    if not exposures:
        empty_style = "" if eff_css_vars else f' style="color:{c_muted};"'
        return (
            f'<div class="doxtr-secops-empty"{empty_style}>'
            "No security findings matched the selected filters.</div>"
        )

    prep = _prepare_timeline_data(
        exposures,
        group_by=group_by,
        period_entries=period_entries,
        show_calendar_bands=show_calendar_bands,
        today=eff_today,
        taxonomy=taxonomy,
    )
    min_d = prep["min_d"]
    max_d = prep["max_d"]
    total_span = prep["total_span"]
    relevant_bands = prep["relevant_bands"]
    color_map = {
        "dd:success": c_success,
        "dd:warning": c_warning,
        "dd:danger": c_danger,
        "dd:info": c_info,
        "dd:secondary": c_muted,
    }
    display_lines: List[Tuple[str, Any]] = []
    for kind, payload in prep["display_lines"]:
        if kind == "section":
            display_lines.append((kind, payload))
        else:
            exp, s_d, e_d, c_expr = payload
            display_lines.append((kind, (exp, s_d, e_d, color_map.get(c_expr, c_primary))))

    pad_left = 240
    pad_right = 30
    chart_w = 620
    width = pad_left + chart_w + pad_right
    header_h = 54
    row_h = 26

    def _x_for(d: datetime.date) -> float:
        return pad_left + ((d - min_d).days / total_span) * chart_w

    height = header_h + len(display_lines) * row_h + 24

    svg: List[str] = [
        f'<div class="doxtr-secops-timeline-wrap">',
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'width="100%" role="img" aria-label="{html.escape(title, quote=True)}" '
        f'class="doxtr-secops-timeline-svg">',
        f'<rect x="0" y="0" width="{width}" height="{height}" rx="6" fill="{c_bg}" stroke="{c_border}" />',
        f'<text x="12" y="22" font-size="13" font-weight="700" fill="{c_text}">{html.escape(title)}</text>',
    ]

    # PI / Sprint shaded bands
    if show_calendar_bands:
        for b_idx, (b_name, b_start, b_end, _sec) in enumerate(relevant_bands):
            bx1 = max(float(pad_left), _x_for(b_start))
            bx2 = min(float(pad_left + chart_w), _x_for(b_end))
            if bx2 <= bx1:
                continue
            if b_idx % 2 == 0:
                svg.append(
                    f'<rect x="{bx1:.1f}" y="{header_h}" width="{bx2 - bx1:.1f}" '
                    f'height="{height - header_h - 14}" fill="{c_band_a}" opacity="0.55" />'
                )
            svg.append(
                f'<line x1="{bx1:.1f}" y1="{header_h - 10}" x2="{bx1:.1f}" y2="{height - 14}" '
                f'stroke="{c_border}" stroke-dasharray="3,3" />'
            )
            mid_x = (bx1 + bx2) / 2.0
            svg.append(
                f'<text x="{mid_x:.1f}" y="{header_h - 14}" font-size="9.5" text-anchor="middle" '
                f'fill="{c_muted}">{html.escape(b_name[:16])}</text>'
            )

    # Axis line & start/end date ticks
    svg.append(
        f'<line x1="{pad_left}" y1="{header_h}" x2="{pad_left + chart_w}" y2="{header_h}" stroke="{c_border}" />'
    )
    svg.append(
        f'<text x="{pad_left}" y="{header_h - 3}" font-size="9.5" fill="{c_muted}">{min_d.isoformat()}</text>'
    )
    svg.append(
        f'<text x="{pad_left + chart_w}" y="{header_h - 3}" font-size="9.5" text-anchor="end" '
        f'fill="{c_muted}">{max_d.isoformat()}</text>'
    )

    # Today vertical marker
    tx = _x_for(eff_today)
    svg.append(
        f'<line x1="{tx:.1f}" y1="{header_h}" x2="{tx:.1f}" y2="{height - 12}" '
        f'stroke="{c_danger}" stroke-width="1.5" stroke-dasharray="4,2" />'
    )
    svg.append(
        f'<text x="{tx + 3:.1f}" y="{header_h + 11}" font-size="9" font-weight="700" '
        f'fill="{c_danger}">Today ({eff_today.isoformat()})</text>'
    )

    for idx, (kind, payload) in enumerate(display_lines):
        y = header_h + idx * row_h
        if kind == "section":
            svg.append(
                f'<text x="12" y="{y + 18}" font-size="11" font-weight="700" '
                f'fill="{c_primary}">{html.escape(str(payload)[:32])}</text>'
            )
            continue

        exp, s_d, e_d, col = payload
        x1 = _x_for(s_d)
        x2 = max(x1 + 6.0, _x_for(e_d))
        row_label = f"{exp.item.item_id} ({exp.target.target_name})"
        if len(row_label) > 30:
            row_label = row_label[:27] + "..."
        svg.append(
            f'<text x="16" y="{y + 17}" font-size="10.5" fill="{c_text}">{html.escape(row_label)}</text>'
        )
        svg.append(
            f'<rect x="{x1:.1f}" y="{y + 6}" width="{x2 - x1:.1f}" height="14" rx="3" fill="{col}" />'
        )
        if exp.item.raised_at is not None:
            rx = _x_for(exp.item.raised_at)
            svg.append(
                f'<circle cx="{rx:.1f}" cy="{y + 13}" r="3" fill="{c_text}" />'
            )
        if exp.item.due_date is not None:
            dx = _x_for(exp.item.due_date)
            svg.append(
                f'<line x1="{dx:.1f}" y1="{y + 4}" x2="{dx:.1f}" y2="{y + 22}" '
                f'stroke="{c_danger}" stroke-width="1.5" />'
            )
        badge = (
            f"{exp.time_to_fix_days}d"
            if exp.state_bucket == "closed" and exp.time_to_fix_days is not None
            else (exp.planned_sprint or exp.planned_pi or exp.status)
        )
        svg.append(
            f'<text x="{min(width - 8, x2 + 4):.1f}" y="{y + 17}" font-size="9.5" '
            f'fill="{c_muted}">{html.escape(str(badge))}</text>'
        )

    svg.append("</svg>")
    if not epub:
        svg.append(
            '<div class="doxtr-secops-timeline-legend">'
            '<span class="doxtr-secops-legend-item">'
            '<span class="doxtr-secops-legend-swatch doxtr-secops-swatch-closed"></span>Closed</span> '
            '<span class="doxtr-secops-legend-item">'
            '<span class="doxtr-secops-legend-swatch doxtr-secops-swatch-progress"></span>In Progress</span> '
            '<span class="doxtr-secops-legend-item">'
            '<span class="doxtr-secops-legend-swatch doxtr-secops-swatch-unpatched"></span>Unpatched</span> '
            '<span class="doxtr-secops-legend-item">'
            '<span class="doxtr-secops-legend-swatch doxtr-secops-swatch-overdue"></span>Overdue</span>'
            "</div>"
        )
    svg.append("</div>")
    return "\n".join(svg)


def _chunk_timeline_lines(
    display_lines: Sequence[Tuple[str, Any]],
    *,
    max_rows: int = 28,
) -> List[List[Tuple[str, Any]]]:
    """Split timeline rows into page-safe chunks without leaving dangling section headers."""
    if not display_lines:
        return []
    chunks: List[List[Tuple[str, Any]]] = []
    idx = 0
    total = len(display_lines)
    while idx < total:
        end = min(total, idx + max_rows)
        if end < total and display_lines[end - 1][0] == "section" and (end - idx) > 1:
            end -= 1
        chunks.append(list(display_lines[idx:end]))
        idx = end
    return chunks


def render_timeline_latex(
    exposures: Sequence[ResolvedExposure],
    *,
    group_by: str = "team",
    title: str = "Security Remediation Timeline",
    period_entries: Sequence[Tuple[str, datetime.date, datetime.date, str]] = (),
    show_calendar_bands: bool = True,
    palette_ctx: Optional[Dict[str, Any]] = None,
    today: Optional[datetime.date] = None,
    taxonomy: Any = None,
) -> str:
    """Render a responsive native vector TikZ remediation timeline for LaTeX/PDF."""
    from .summary import _latex_escape

    _ = palette_ctx  # Colors bind dynamically to preamble \definecolor macros (light/dark safe).
    clean_title = (title or "Security Remediation Timeline").strip()

    if not exposures:
        empty_lines: List[str] = [
            r"\par\vspace{5pt}\noindent\begin{tikzpicture}[x=1pt, y=1pt]",
            r"  \pgfmathsetmacro{\secopsW}{\linewidth - 0.8}",
            r"  \draw[rounded corners=4pt, fill=ddSecopsSurface, draw=ddSecopsBorder, line width=0.6pt] "
            r"(0, 0) rectangle (\secopsW, 42.0);",
            r"  \node[anchor=west, inner sep=0pt] at (8, 29.0) "
            rf"{{\sffamily\bfseries\fontsize{{8.0}}{{9.4}}\selectfont\color{{ddSecopsText}}{_latex_escape(clean_title)}}};",
            r"  \node[anchor=west, inner sep=0pt] at (8, 13.0) "
            r"{\sffamily\fontsize{6.4}{7.6}\selectfont\color{ddSecopsMuted}"
            r"No security findings matched the selected filters.};",
            r"\end{tikzpicture}\par\vspace{6pt}",
        ]
        return "\n".join(empty_lines)

    prep = _prepare_timeline_data(
        exposures,
        group_by=group_by,
        period_entries=period_entries,
        show_calendar_bands=show_calendar_bands,
        today=today,
        taxonomy=taxonomy,
    )
    eff_today: datetime.date = prep["today"]
    min_d: datetime.date = prep["min_d"]
    max_d: datetime.date = prep["max_d"]
    total_span: int = prep["total_span"]
    relevant_bands: List[Tuple[str, datetime.date, datetime.date, str]] = prep["relevant_bands"]
    display_lines: List[Tuple[str, Any]] = prep["display_lines"]

    def _frac(d: datetime.date) -> float:
        return max(0.0, min(1.0, (d - min_d).days / total_span))

    tikz_color_map = {
        "dd:success": "ddSecopsSuccess",
        "dd:info": "ddSecopsInfo",
        "dd:warning": "ddSecopsWarning",
        "dd:danger": "ddSecopsDanger",
        "dd:secondary": "ddSecopsMuted",
    }

    chunks = _chunk_timeline_lines(display_lines, max_rows=28)
    blocks: List[str] = []

    header_h = 44.0
    callout_h = 14.0
    section_h = 13.5
    bar_h = 15.5
    bottom_pad = 5.0
    legend_h = 19.0

    for chunk_idx, chunk in enumerate(chunks):
        chunk_title = clean_title if chunk_idx == 0 else f"{clean_title} (cont.)"
        body_h = sum(section_h if kind == "section" else bar_h for kind, _p in chunk)
        body_bottom = legend_h + bottom_pad
        grid_bottom = legend_h
        callout_bottom = body_bottom + body_h
        axis_y = callout_bottom + callout_h
        total_h = axis_y + header_h - 4.0

        lines: List[str] = [
            r"\par\vspace{5pt}\noindent\begin{tikzpicture}[x=1pt, y=1pt]",
            r"  \pgfmathsetmacro{\secopsW}{\linewidth - 0.8}",
            r"  \pgfmathsetmacro{\secopsLblW}{min(146, 0.34*\secopsW)}",
            r"  \pgfmathsetmacro{\secopsChartX}{\secopsLblW + 12}",
            r"  \pgfmathsetmacro{\secopsChartEnd}{\secopsW - 10}",
            r"  \pgfmathsetmacro{\secopsChartW}{\secopsChartEnd - \secopsChartX}",
            r"  \draw[rounded corners=4pt, fill=ddSecopsSurface, draw=ddSecopsBorder, line width=0.6pt] "
            rf"(0, 0) rectangle (\secopsW, {total_h:.1f});",
            rf"  \node[anchor=west, inner sep=0pt] at (8, {total_h - 11.5:.1f}) "
            rf"{{\sffamily\bfseries\fontsize{{8.0}}{{9.4}}\selectfont\color{{ddSecopsText}}{_latex_escape(chunk_title)}}};",
        ]

        # Calendar background bands & collision-free top labels
        if show_calendar_bands and relevant_bands:
            max_band_days = max(max(1, (e - s).days) for _n, s, e, _sec in relevant_bands)
            macro_bands = sorted(
                (b for b in relevant_bands if max(1, (b[2] - b[1]).days) >= max_band_days * 0.5),
                key=lambda b: (b[1], b[2], b[0]),
            )
            macro_set = {(b[0], b[1], b[2]) for b in macro_bands}
            for m_idx, (_bn, bs, be, _bsec) in enumerate(macro_bands):
                if m_idx % 2 != 0:
                    continue
                f1 = _frac(bs)
                f2 = _frac(be)
                if f2 <= f1:
                    continue
                lines.extend([
                    rf"  \pgfmathsetmacro{{\secopsBxA}}{{\secopsChartX + {f1:.4f}*\secopsChartW}}",
                    rf"  \pgfmathsetmacro{{\secopsBxB}}{{\secopsChartX + {f2:.4f}*\secopsChartW}}",
                    rf"  \fill[ddSecopsTrack, fill opacity=0.55] (\secopsBxA, {grid_bottom:.1f}) rectangle (\secopsBxB, {axis_y:.1f});",
                ])

            label_bands = sorted(
                relevant_bands,
                key=lambda b: (-(b[2] - b[1]).days, b[1], b[0]),
            )
            placed_ranges: List[Tuple[float, float]] = []
            for bn, bs, be, _bsec in label_bands:
                f1 = _frac(bs)
                f2 = _frac(be)
                if f2 <= f1:
                    continue
                is_macro = (bn, bs, be) in macro_set
                dash_style = "densely dashed, opacity=0.75" if is_macro else "dotted, opacity=0.45"
                lines.extend([
                    rf"  \pgfmathsetmacro{{\secopsBxA}}{{\secopsChartX + {f1:.4f}*\secopsChartW}}",
                    rf"  \draw[ddSecopsBorder, {dash_style}, line width=0.4pt] (\secopsBxA, {grid_bottom:.1f}) -- (\secopsBxA, {axis_y + 7.0:.1f});",
                ])
                lbl_txt = bn[:14]
                half_w = (len(lbl_txt) * 0.014 + 0.020) * 0.5
                mid = (f1 + f2) * 0.5
                lo, hi = mid - half_w, mid + half_w
                if lo >= -0.005 and hi <= 1.005 and not any(
                    not (hi + 0.01 < p_lo or lo - 0.01 > p_hi) for p_lo, p_hi in placed_ranges
                ):
                    placed_ranges.append((lo, hi))
                    lines.extend([
                        rf"  \pgfmathsetmacro{{\secopsBmid}}{{\secopsChartX + {mid:.4f}*\secopsChartW}}",
                        rf"  \node[anchor=mid, inner sep=0pt] at (\secopsBmid, {total_h - 24.5:.1f}) "
                        rf"{{\sffamily\fontsize{{5.4}}{{6.4}}\selectfont\color{{ddSecopsMuted}}{_latex_escape(lbl_txt)}}};",
                    ])

        # Axis ticks & baseline
        lines.extend([
            rf"  \draw[ddSecopsBorder, line width=0.5pt] (\secopsChartX, {axis_y:.1f}) -- (\secopsChartEnd, {axis_y:.1f});",
            rf"  \node[anchor=west, inner sep=0pt] at (\secopsChartX, {axis_y + 4.5:.1f}) "
            rf"{{\sffamily\fontsize{{5.4}}{{6.4}}\selectfont\color{{ddSecopsMuted}}{_latex_escape(min_d.isoformat())}}};",
            rf"  \node[anchor=east, inner sep=0pt] at (\secopsChartEnd, {axis_y + 4.5:.1f}) "
            rf"{{\sffamily\fontsize{{5.4}}{{6.4}}\selectfont\color{{ddSecopsMuted}}{_latex_escape(max_d.isoformat())}}};",
        ])

        # Today vertical line + dedicated callout lane
        t_frac = _frac(eff_today)
        t_anchor = "west" if t_frac <= 0.72 else "east"
        t_offset = "+ 2.5" if t_frac <= 0.72 else "- 2.5"
        lines.extend([
            rf"  \pgfmathsetmacro{{\secopsTx}}{{\secopsChartX + {t_frac:.4f}*\secopsChartW}}",
            rf"  \draw[ddSecopsDanger, dashed, line width=0.75pt] (\secopsTx, {grid_bottom:.1f}) -- (\secopsTx, {axis_y:.1f});",
            rf"  \pgfmathsetmacro{{\secopsTlbl}}{{\secopsTx {t_offset}}}",
            rf"  \node[anchor={t_anchor}, inner sep=0pt] at (\secopsTlbl, {axis_y - 7.0:.1f}) "
            rf"{{\sffamily\bfseries\fontsize{{5.6}}{{6.6}}\selectfont\color{{ddSecopsDanger}}Today ({_latex_escape(eff_today.isoformat())})}};",
        ])

        # Rows: section headers and timeline bars
        cur_y = callout_bottom
        seen_section = False
        for kind, payload in chunk:
            if kind == "section":
                row_center = cur_y - section_h * 0.54
                if seen_section:
                    lines.append(
                        rf"  \draw[ddSecopsBorder, opacity=0.45, line width=0.3pt] (8, {cur_y - 1.0:.1f}) -- (\secopsChartEnd, {cur_y - 1.0:.1f});"
                    )
                seen_section = True
                sec_lbl = str(payload)[:34]
                lines.append(
                    rf"  \node[anchor=west, inner sep=0pt] at (8, {row_center:.1f}) "
                    rf"{{\sffamily\bfseries\fontsize{{6.6}}{{7.8}}\selectfont\color{{ddSecopsPrimary}}{_latex_escape(sec_lbl)}}};"
                )
                cur_y -= section_h
                continue

            exp, s_d, e_d, c_expr = payload
            tikz_col = tikz_color_map.get(c_expr, "ddSecopsPrimary")
            row_center = cur_y - bar_h * 0.5
            row_label = f"{exp.item.item_id} ({exp.target.target_name})"
            if len(row_label) > 28:
                row_label = row_label[:25] + "..."

            s_frac = _frac(s_d)
            e_frac = _frac(e_d)
            badge = (
                f"{exp.time_to_fix_days}d"
                if exp.state_bucket == "closed" and exp.time_to_fix_days is not None
                else (exp.planned_sprint or exp.planned_pi or exp.status)
            )
            badge_str = str(badge)

            lines.extend([
                rf"  \node[anchor=west, inner sep=0pt] at (12, {row_center:.1f}) "
                rf"{{\sffamily\fontsize{{6.0}}{{7.2}}\selectfont\color{{ddSecopsText}}{_latex_escape(row_label)}}};",
                rf"  \pgfmathsetmacro{{\secopsBxA}}{{\secopsChartX + {s_frac:.4f}*\secopsChartW}}",
                rf"  \pgfmathsetmacro{{\secopsBxRaw}}{{\secopsChartX + {e_frac:.4f}*\secopsChartW}}",
                r"  \pgfmathsetmacro{\secopsBxB}{min(\secopsChartEnd, max(\secopsBxA + 4.0, \secopsBxRaw))}",
                rf"  \fill[rounded corners=1.5pt, fill={tikz_col}] "
                rf"(\secopsBxA, {row_center - 3.8:.1f}) rectangle (\secopsBxB, {row_center + 3.8:.1f});",
            ])

            if exp.item.raised_at is not None:
                r_frac = _frac(exp.item.raised_at)
                lines.extend([
                    rf"  \pgfmathsetmacro{{\secopsRx}}{{\secopsChartX + {r_frac:.4f}*\secopsChartW}}",
                    rf"  \fill[ddSecopsText] (\secopsRx, {row_center:.1f}) circle (1.7pt);",
                ])
            if exp.item.due_date is not None:
                d_frac = _frac(exp.item.due_date)
                lines.extend([
                    rf"  \pgfmathsetmacro{{\secopsDx}}{{\secopsChartX + {d_frac:.4f}*\secopsChartW}}",
                    rf"  \draw[ddSecopsDanger, line width=0.9pt] (\secopsDx, {row_center - 5.2:.1f}) -- (\secopsDx, {row_center + 5.2:.1f});",
                ])

            badge_frac = len(badge_str) * 0.0115 + 0.025
            if e_frac + badge_frac <= 0.99:
                lines.extend([
                    r"  \pgfmathsetmacro{\secopsBadgeX}{\secopsBxB + 3.0}",
                    rf"  \node[anchor=west, inner sep=0pt] at (\secopsBadgeX, {row_center:.1f}) "
                    rf"{{\sffamily\fontsize{{5.6}}{{6.6}}\selectfont\color{{ddSecopsMuted}}{_latex_escape(badge_str)}}};",
                ])
            elif s_frac >= badge_frac:
                lines.extend([
                    r"  \pgfmathsetmacro{\secopsBadgeX}{\secopsBxA - 3.0}",
                    rf"  \node[anchor=east, inner sep=0pt] at (\secopsBadgeX, {row_center:.1f}) "
                    rf"{{\sffamily\fontsize{{5.6}}{{6.6}}\selectfont\color{{ddSecopsMuted}}{_latex_escape(badge_str)}}};",
                ])
            else:
                lines.extend([
                    r"  \pgfmathsetmacro{\secopsBadgeX}{\secopsChartEnd - 3.0}",
                    rf"  \node[anchor=east, inner sep=1.5pt, rounded corners=1.5pt, fill=ddSecopsSurface, fill opacity=0.9, text opacity=1] "
                    rf"at (\secopsBadgeX, {row_center:.1f}) "
                    rf"{{\sffamily\fontsize{{5.4}}{{6.4}}\selectfont\color{{ddSecopsText}}{_latex_escape(badge_str)}}};",
                ])
            cur_y -= bar_h

        # Compact bottom legend strip
        lines.extend([
            rf"  \draw[ddSecopsBorder, opacity=0.6, line width=0.4pt] (8, {legend_h:.1f}) -- (\secopsChartEnd, {legend_h:.1f});",
            "  \\fill[rounded corners=1pt, fill=ddSecopsSuccess] (8, 7.2) rectangle (13.5, 11.8);",
            "  \\node[anchor=west, inner sep=0pt] at (16.5, 9.5) {\\sffamily\\fontsize{5.6}{6.6}\\selectfont\\color{ddSecopsMuted}Closed};",
            "  \\fill[rounded corners=1pt, fill=ddSecopsInfo] (48, 7.2) rectangle (53.5, 11.8);",
            "  \\node[anchor=west, inner sep=0pt] at (56.5, 9.5) {\\sffamily\\fontsize{5.6}{6.6}\\selectfont\\color{ddSecopsMuted}In Progress};",
            "  \\fill[rounded corners=1pt, fill=ddSecopsWarning] (104, 7.2) rectangle (109.5, 11.8);",
            "  \\node[anchor=west, inner sep=0pt] at (112.5, 9.5) {\\sffamily\\fontsize{5.6}{6.6}\\selectfont\\color{ddSecopsMuted}Unpatched};",
            "  \\fill[rounded corners=1pt, fill=ddSecopsDanger] (156, 7.2) rectangle (161.5, 11.8);",
            "  \\node[anchor=west, inner sep=0pt] at (164.5, 9.5) {\\sffamily\\fontsize{5.6}{6.6}\\selectfont\\color{ddSecopsMuted}Overdue};",
            "  \\fill[ddSecopsText] (204, 9.5) circle (1.7pt);",
            "  \\node[anchor=west, inner sep=0pt] at (208.5, 9.5) {\\sffamily\\fontsize{5.6}{6.6}\\selectfont\\color{ddSecopsMuted}Raised};",
            "  \\draw[ddSecopsDanger, line width=0.9pt] (242, 6.0) -- (242, 13.0);",
            "  \\node[anchor=west, inner sep=0pt] at (245.5, 9.5) {\\sffamily\\fontsize{5.6}{6.6}\\selectfont\\color{ddSecopsMuted}Due};",
            r"\end{tikzpicture}\par\vspace{6pt}",
        ])
        blocks.append("\n".join(lines))

    return "\n".join(blocks)


def build_timeline_docutils_nodes(
    exposures: Sequence[ResolvedExposure],
    *,
    group_by: str = "team",
    title: str = "Security Remediation Timeline",
    taxonomy: Any = None,
) -> List[nodes.Node]:
    """Build a pure docutils schedule table for Confluence / plain-text builders."""
    out: List[nodes.Node] = []
    if title:
        out.append(nodes.rubric("", title, classes=["doxtr-secops-title"]))
    if not exposures:
        p = nodes.paragraph()
        p += nodes.Text("No security findings matched the selected filters.")
        out.append(p)
        return out

    headers = ("Group", "Item", "Target", "Raised", "Resolved / Planned", "Status", "TTF (d)")
    tbl = nodes.table(classes=["doxtr-secops-table", "doxtr-secops-timeline-docutils-table"])
    tg = nodes.tgroup(cols=len(headers))
    tbl += tg
    for _ in headers:
        tg += nodes.colspec(colwidth=14)
    thead = nodes.thead()
    hr = nodes.row()
    for h in headers:
        e = nodes.entry()
        e += nodes.paragraph("", h)
        hr += e
    thead += hr
    tg += thead

    tbody = nodes.tbody()
    for sec_name, grp in group_exposures(
        exposures,
        group_by=group_by if group_by != "none" else "team",
        taxonomy=taxonomy,
    ):
        for exp in grp:
            r = nodes.row()
            win_txt = (
                exp.resolved_at.isoformat()
                if exp.resolved_at is not None
                else (exp.planned_label or (exp.item.due_date.isoformat() if exp.item.due_date else "Unplanned"))
            )
            vals = (
                sec_name,
                exp.item.item_id,
                exp.target.target_name,
                exp.item.raised_at.isoformat() if exp.item.raised_at else "-",
                win_txt,
                exp.status,
                str(exp.time_to_fix_days) if exp.time_to_fix_days is not None else "-",
            )
            for v in vals:
                e = nodes.entry()
                e += nodes.paragraph("", v)
                r += e
            tbody += r
    tg += tbody
    out.append(tbl)
    return out
