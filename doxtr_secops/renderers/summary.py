"""Open/Closed and Time-to-Fix summary renderers (HTML/SVG, EPUB XHTML5, LaTeX, Docutils)."""

from __future__ import annotations

import html
from typing import Any, Dict, List, Optional

from docutils import nodes

from ..model import GroupMetrics, SummaryMetrics


def _fmt_days(val: Optional[float]) -> str:
    if val is None:
        return "—"
    if float(val).is_integer():
        return f"{int(val)}d"
    return f"{val:.1f}d"


def _latex_escape(text: Any) -> str:
    s = str(text if text is not None else "")
    replacements = (
        ("\\", r"\textbackslash{}"),
        ("&", r"\&"),
        ("%", r"\%"),
        ("$", r"\$"),
        ("#", r"\#"),
        ("_", r"\_"),
        ("{", r"\{"),
        ("}", r"\}"),
        ("~", r"\textasciitilde{}"),
        ("^", r"\textasciicircum{}"),
        ("—", "---"),
        ("–", "--"),
    )
    for src, dst in replacements:
        s = s.replace(src, dst)
    return s


def _svg_color(
    palette: Dict[str, str],
    key: str,
    fallback: str,
    *,
    use_css_vars: bool,
) -> str:
    """Return a CSS custom-property color with fallback or a WCAG-checked hex value."""
    hex_val = palette.get(key, fallback)
    if not use_css_vars:
        page_bg = palette.get("page")
        if (
            isinstance(page_bg, str)
            and isinstance(hex_val, str)
            and key in {"text", "text_muted", "warning", "danger", "success", "primary", "info"}
        ):
            try:
                from doxtr_theme_core import ensure_contrast_fg

                target_ratio = 4.5 if key in {"text", "text_muted"} else 3.0
                return ensure_contrast_fg(hex_val, page_bg, wcag_level=target_ratio)
            except Exception:
                pass
        return hex_val
    css_key = key.replace("_", "-")
    return f"var(--dd-{css_key}, {hex_val})"


def _render_open_closed_svg(
    groups: List[GroupMetrics],
    palette: Dict[str, str],
    *,
    use_css_vars: bool = False,
) -> str:
    """Render a crisp inline SVG stacked horizontal bar chart for Open vs Closed counts."""
    if not groups:
        return ""
    row_h = 28
    top_pad = 26
    bottom_pad = 14
    left_label_w = 175
    bar_max_w = 340
    right_w = 110
    width = left_label_w + bar_max_w + right_w
    height = top_pad + len(groups) * row_h + bottom_pad

    c_open = _svg_color(palette, "warning", "#D97706", use_css_vars=use_css_vars)
    c_overdue = _svg_color(palette, "danger", "#DC2626", use_css_vars=use_css_vars)
    c_closed = _svg_color(palette, "success", "#15803D", use_css_vars=use_css_vars)
    c_text = _svg_color(palette, "text", "#0F172A", use_css_vars=use_css_vars)
    c_muted = _svg_color(palette, "text_muted", "#475569", use_css_vars=use_css_vars)
    c_track = _svg_color(palette, "surface_alt", "#EEF2F7", use_css_vars=use_css_vars)

    max_total = max((g.total for g in groups), default=1) or 1

    parts: List[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'width="100%" role="img" aria-label="Open vs Closed Remediation Progress" '
        f'class="doxtr-secops-chart-svg">',
        f'<text x="4" y="16" font-size="12" font-weight="700" fill="{c_text}">Open vs. Closed by Group</text>',
        f'<rect x="{left_label_w}" y="6" width="10" height="10" rx="2" fill="{c_closed}" />',
        f'<text x="{left_label_w + 14}" y="15" font-size="11" fill="{c_muted}">Closed</text>',
        f'<rect x="{left_label_w + 70}" y="6" width="10" height="10" rx="2" fill="{c_open}" />',
        f'<text x="{left_label_w + 84}" y="15" font-size="11" fill="{c_muted}">Open</text>',
        f'<rect x="{left_label_w + 130}" y="6" width="10" height="10" rx="2" fill="{c_overdue}" />',
        f'<text x="{left_label_w + 144}" y="15" font-size="11" fill="{c_muted}">Overdue</text>',
    ]

    for idx, gm in enumerate(groups):
        y = top_pad + idx * row_h
        label = gm.name if len(gm.name) <= 24 else gm.name[:21] + "..."
        esc_label = html.escape(label)
        bar_y = y + 5
        bar_h = 16

        parts.append(
            f'<text x="4" y="{y + 17}" font-size="11.5" fill="{c_text}">{esc_label}</text>'
        )
        parts.append(
            f'<rect x="{left_label_w}" y="{bar_y}" width="{bar_max_w}" height="{bar_h}" '
            f'rx="3" fill="{c_track}" />'
        )

        # Segment widths proportional to max_total
        closed_w = (gm.closed_count / max_total) * bar_max_w
        non_overdue_open = max(0, gm.open_count - gm.overdue_count)
        open_w = (non_overdue_open / max_total) * bar_max_w
        overdue_w = (gm.overdue_count / max_total) * bar_max_w

        cur_x = float(left_label_w)
        if closed_w > 0:
            parts.append(
                f'<rect x="{cur_x:.1f}" y="{bar_y}" width="{closed_w:.1f}" height="{bar_h}" '
                f'rx="2" fill="{c_closed}" />'
            )
            cur_x += closed_w
        if open_w > 0:
            parts.append(
                f'<rect x="{cur_x:.1f}" y="{bar_y}" width="{open_w:.1f}" height="{bar_h}" '
                f'fill="{c_open}" />'
            )
            cur_x += open_w
        if overdue_w > 0:
            parts.append(
                f'<rect x="{cur_x:.1f}" y="{bar_y}" width="{overdue_w:.1f}" height="{bar_h}" '
                f'rx="2" fill="{c_overdue}" />'
            )

        summary_txt = f"{gm.closed_count}/{gm.total} closed ({round(gm.closed_ratio * 100)}%)"
        parts.append(
            f'<text x="{left_label_w + bar_max_w + 8}" y="{y + 17}" font-size="11" '
            f'fill="{c_muted}">{html.escape(summary_txt)}</text>'
        )

    parts.append("</svg>")
    return "\n".join(parts)


def _render_ttf_svg(
    groups: List[GroupMetrics],
    palette: Dict[str, str],
    *,
    use_css_vars: bool = False,
) -> str:
    """Render an inline SVG bar chart of average & median Time-to-Fix (days)."""
    ttf_groups = [g for g in groups if g.ttf_avg_days is not None]
    if not ttf_groups:
        return ""

    row_h = 28
    top_pad = 26
    bottom_pad = 14
    left_label_w = 175
    bar_max_w = 340
    right_w = 130
    width = left_label_w + bar_max_w + right_w
    height = top_pad + len(ttf_groups) * row_h + bottom_pad

    c_avg = _svg_color(palette, "primary", "#183060", use_css_vars=use_css_vars)
    c_med = _svg_color(palette, "info", "#0284C7", use_css_vars=use_css_vars)
    c_text = _svg_color(palette, "text", "#0F172A", use_css_vars=use_css_vars)
    c_muted = _svg_color(palette, "text_muted", "#475569", use_css_vars=use_css_vars)
    c_track = _svg_color(palette, "surface_alt", "#EEF2F7", use_css_vars=use_css_vars)

    max_days = max((g.ttf_avg_days or 0.0 for g in ttf_groups), default=1.0)
    max_days = max(max_days, max((g.ttf_median_days or 0.0 for g in ttf_groups), default=1.0), 1.0)

    parts: List[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'width="100%" role="img" aria-label="Time to Fix in Days" '
        f'class="doxtr-secops-chart-svg">',
        f'<text x="4" y="16" font-size="12" font-weight="700" fill="{c_text}">Time-to-Fix (Days)</text>',
        f'<rect x="{left_label_w}" y="6" width="10" height="10" rx="2" fill="{c_avg}" />',
        f'<text x="{left_label_w + 14}" y="15" font-size="11" fill="{c_muted}">Mean</text>',
        f'<rect x="{left_label_w + 64}" y="6" width="10" height="10" rx="2" fill="{c_med}" />',
        f'<text x="{left_label_w + 78}" y="15" font-size="11" fill="{c_muted}">Median</text>',
    ]

    for idx, gm in enumerate(ttf_groups):
        y = top_pad + idx * row_h
        label = gm.name if len(gm.name) <= 24 else gm.name[:21] + "..."
        avg_d = gm.ttf_avg_days or 0.0
        med_d = gm.ttf_median_days or 0.0
        avg_w = max(2.0, (avg_d / max_days) * bar_max_w) if avg_d > 0 else 2.0
        med_w = max(2.0, (med_d / max_days) * bar_max_w) if med_d > 0 else 2.0

        parts.append(
            f'<text x="4" y="{y + 17}" font-size="11.5" fill="{c_text}">{html.escape(label)}</text>'
        )
        parts.append(
            f'<rect x="{left_label_w}" y="{y + 4}" width="{bar_max_w}" height="18" rx="3" fill="{c_track}" />'
        )
        parts.append(
            f'<rect x="{left_label_w}" y="{y + 5}" width="{avg_w:.1f}" height="8" rx="2" fill="{c_avg}" />'
        )
        parts.append(
            f'<rect x="{left_label_w}" y="{y + 14}" width="{med_w:.1f}" height="7" rx="2" fill="{c_med}" />'
        )
        stat_txt = f"avg {_fmt_days(avg_d)} / med {_fmt_days(med_d)}"
        parts.append(
            f'<text x="{left_label_w + bar_max_w + 8}" y="{y + 17}" font-size="11" '
            f'fill="{c_muted}">{html.escape(stat_txt)}</text>'
        )

    parts.append("</svg>")
    return "\n".join(parts)


def render_summary_html(
    metrics: SummaryMetrics,
    palette_ctx: Dict[str, Any],
    *,
    title: str = "",
    epub: bool = False,
    use_css_vars: Optional[bool] = None,
) -> str:
    """Render KPI cards, inline SVG charts, and group breakdown table as HTML or strict XHTML5."""
    pal = palette_ctx["palette"]
    ov = metrics.overall
    closed_pct = f"{round(ov.closed_ratio * 100)}%"
    eff_css_vars = (not epub) if use_css_vars is None else bool(use_css_vars)

    surface = pal.get("surface", "#F8FAFC")
    border = pal.get("border", "#CBD5E1")
    text_col = pal.get("text", "#0F172A")
    muted_col = pal.get("text_muted", "#475569")

    # In EPUB auto mode (eff_css_vars=True), secops.css drives dark/light CSS variables.
    use_inline_hex = epub and not eff_css_vars
    card_style = (
        f' style="background:{surface};border:1px solid {border};color:{text_col};"'
        if use_inline_hex
        else ""
    )

    kpis = [
        ("Total Exposures", str(ov.total), f"{ov.implied_count} implied / {ov.immediate_open_count} open P0"),
        ("Open", str(ov.open_count), f"{ov.internet_open_count} internet / {ov.overdue_count} overdue"),
        ("Closed", f"{ov.closed_count} ({closed_pct})", f"{ov.kev_open_count} open KEV / {ov.unplanned_count} unplanned"),
        (
            "Mean / Median TTF",
            f"{_fmt_days(ov.ttf_avg_days)} / {_fmt_days(ov.ttf_median_days)}",
            f"Active mean {_fmt_days(ov.active_ttf_avg_days)}",
        ),
    ]

    parts: List[str] = ['<div class="doxtr-secops-summary">']
    if title:
        parts.append(f'<div class="doxtr-secops-summary-title">{html.escape(title)}</div>')

    muted_style = f' style="color:{muted_col};"' if use_inline_hex else ""
    parts.append('<div class="doxtr-secops-kpi-grid">')
    for k_label, k_val, k_sub in kpis:
        parts.append(
            f'<div class="doxtr-secops-kpi-card"{card_style}>'
            f'<div class="doxtr-secops-kpi-label"{muted_style}>'
            f"{html.escape(k_label)}</div>"
            f'<div class="doxtr-secops-kpi-value">{html.escape(k_val)}</div>'
            f'<div class="doxtr-secops-kpi-sub"{muted_style}>'
            f"{html.escape(k_sub)}</div>"
            "</div>"
        )
    parts.append("</div>")

    oc_svg = _render_open_closed_svg(metrics.groups, pal, use_css_vars=eff_css_vars)
    ttf_svg = _render_ttf_svg(metrics.groups, pal, use_css_vars=eff_css_vars)
    if oc_svg or ttf_svg:
        parts.append('<div class="doxtr-secops-charts-grid">')
        if oc_svg:
            parts.append(f'<div class="doxtr-secops-chart-panel"{card_style}>{oc_svg}</div>')
        if ttf_svg:
            parts.append(f'<div class="doxtr-secops-chart-panel"{card_style}>{ttf_svg}</div>')
        parts.append("</div>")

    if metrics.groups:
        parts.append('<div class="doxtr-secops-summary-table-wrap">')
        parts.append('<table class="doxtr-secops-summary-table">')
        parts.append(
            "<thead><tr>"
            "<th>Group</th><th>Total</th><th>Open</th><th>Internet</th><th>Open P0</th>"
            "<th>Closed</th><th>Implied</th><th>Overdue</th><th>Unplanned</th>"
            "<th>Mean TTF</th><th>Median TTF</th><th>Active Mean</th>"
            "</tr></thead><tbody>"
        )
        for gm in metrics.groups:
            parts.append(
                "<tr>"
                f"<td>{html.escape(gm.name)}</td>"
                f"<td>{gm.total}</td>"
                f"<td>{gm.open_count}</td>"
                f"<td>{gm.internet_open_count}</td>"
                f"<td>{gm.immediate_open_count}</td>"
                f"<td>{gm.closed_count} ({round(gm.closed_ratio * 100)}%)</td>"
                f"<td>{gm.implied_count}</td>"
                f"<td>{gm.overdue_count}</td>"
                f"<td>{gm.unplanned_count}</td>"
                f"<td>{_fmt_days(gm.ttf_avg_days)}</td>"
                f"<td>{_fmt_days(gm.ttf_median_days)}</td>"
                f"<td>{_fmt_days(gm.active_ttf_avg_days)}</td>"
                "</tr>"
            )
        parts.append("</tbody></table></div>")

    parts.append("</div>")
    return "\n".join(parts)


def _truncate_label(name: str, max_len: int) -> str:
    if len(name) <= max_len:
        return name
    return name[: max(1, max_len - 3)] + "..."


def _kpi_value_fontsize(val: str) -> str:
    if len(val) <= 10:
        return r"\fontsize{12.5}{14.5}\selectfont"
    if len(val) <= 16:
        return r"\fontsize{10.5}{12.5}\selectfont"
    return r"\fontsize{9.0}{11.0}\selectfont"


def _emit_kpi_cards_tikz(ov: GroupMetrics, *, has_charts: bool) -> List[str]:
    """Build TikZ block for the 4 equal-width rounded KPI cards."""
    closed_pct = f"{round(ov.closed_ratio * 100)}%"
    kpis = [
        ("TOTAL EXPOSURES", str(ov.total), f"{ov.implied_count} implied / {ov.immediate_open_count} open P0"),
        ("OPEN", str(ov.open_count), f"{ov.internet_open_count} internet / {ov.overdue_count} overdue"),
        ("CLOSED", f"{ov.closed_count} ({closed_pct})", f"{ov.kev_open_count} open KEV / {ov.unplanned_count} unplanned"),
        (
            "MEAN / MEDIAN TTF",
            f"{_fmt_days(ov.ttf_avg_days)} / {_fmt_days(ov.ttf_median_days)}",
            f"Active mean {_fmt_days(ov.active_ttf_avg_days)}",
        ),
    ]
    lines: List[str] = [
        r"\noindent\begin{tikzpicture}[x=1pt, y=1pt]",
        r"  \pgfmathsetmacro{\secopsW}{\linewidth - 0.8}",
        r"  \pgfmathsetmacro{\secopsGap}{7}",
        r"  \pgfmathsetmacro{\secopsCardW}{(\secopsW - 3*\secopsGap)/4}",
        r"  \pgfmathsetmacro{\secopsCardInner}{\secopsCardW - 14}",
    ]
    for idx, (k_label, k_val, k_sub) in enumerate(kpis):
        v_font = _kpi_value_fontsize(k_val)
        lines.extend([
            rf"  \pgfmathsetmacro{{\secopsCardX}}{{{idx}*(\secopsCardW + \secopsGap)}}",
            r"  \pgfmathsetmacro{\secopsCardXR}{\secopsCardX + \secopsCardW}",
            r"  \pgfmathsetmacro{\secopsCardXT}{\secopsCardX + 7}",
            r"  \draw[rounded corners=4pt, fill=ddSecopsSurface, draw=ddSecopsBorder, line width=0.6pt] "
            r"(\secopsCardX, 0) rectangle (\secopsCardXR, 62);",
            r"  \node[anchor=north west, inner sep=0pt, text width=\secopsCardInner pt, align=left, "
            r"font=\sffamily\bfseries\fontsize{6.1}{7.4}\selectfont, text=ddSecopsMuted] "
            rf"at (\secopsCardXT, 54.5) {{{_latex_escape(k_label)}}};",
            r"  \node[anchor=north west, inner sep=0pt, text width=\secopsCardInner pt, align=left, "
            rf"font=\sffamily\bfseries{v_font}, text=ddSecopsText] "
            rf"at (\secopsCardXT, 42.0) {{{_latex_escape(k_val)}}};",
            r"  \node[anchor=north west, inner sep=0pt, text width=\secopsCardInner pt, align=left, "
            r"font=\sffamily\fontsize{6.2}{7.8}\selectfont, text=ddSecopsMuted] "
            rf"at (\secopsCardXT, 22.0) {{{_latex_escape(k_sub)}}};",
        ])
    lines.append(r"\end{tikzpicture}\par" + (r"\nopagebreak\vspace{6pt}" if has_charts else r"\vspace{6pt}"))
    return lines


def _emit_legend_item(
    lines: List[str],
    base_macro: str,
    dx: float,
    ly: float,
    color_name: str,
    label: str,
) -> None:
    lines.extend([
        rf"  \pgfmathsetmacro{{\secopsLgA}}{{{base_macro} + {dx:.1f}}}",
        rf"  \pgfmathsetmacro{{\secopsLgB}}{{{base_macro} + {dx + 5.0:.1f}}}",
        rf"  \pgfmathsetmacro{{\secopsLgT}}{{{base_macro} + {dx + 7.5:.1f}}}",
        rf"  \fill[rounded corners=1pt, fill={color_name}] (\secopsLgA, {ly - 2.5:.1f}) rectangle (\secopsLgB, {ly + 2.5:.1f});",
        rf"  \node[anchor=west, inner sep=0pt] at (\secopsLgT, {ly:.1f}) "
        rf"{{\sffamily\fontsize{{6.1}}{{7.2}}\selectfont\color{{ddSecopsMuted}}{_latex_escape(label)}}};",
    ])


def _emit_panel_header(
    lines: List[str],
    base_macro: str,
    end_macro: str,
    panel_h: float,
    title: str,
    legend_items: List[tuple[float, str, str]],
) -> None:
    lines.extend([
        rf"  \draw[rounded corners=4pt, fill=ddSecopsSurface, draw=ddSecopsBorder, line width=0.6pt] "
        rf"({base_macro}, 0) rectangle ({end_macro}, {panel_h:.1f});",
        rf"  \pgfmathsetmacro{{\secopsTitleX}}{{{base_macro} + 8}}",
        rf"  \node[anchor=west, inner sep=0pt] at (\secopsTitleX, {panel_h - 11.0:.1f}) "
        rf"{{\sffamily\bfseries\fontsize{{7.8}}{{9.0}}\selectfont\color{{ddSecopsText}}{_latex_escape(title)}}};",
    ])
    ly = panel_h - 23.5
    for dx, color_name, lbl in legend_items:
        _emit_legend_item(lines, base_macro, dx, ly, color_name, lbl)


def _build_charts_tikz(groups: List[GroupMetrics], ttf_groups: List[GroupMetrics]) -> List[str]:
    """Build TikZ block for the Open/Closed and Time-to-Fix horizontal chart panels."""
    two_panels = bool(ttf_groups)
    n_rows = max(len(groups), len(ttf_groups))
    panel_h = 38.0 + n_rows * 16.5
    max_lbl = 18 if two_panels else 30

    lines: List[str] = [
        r"\noindent\begin{tikzpicture}[x=1pt, y=1pt]",
        r"  \pgfmathsetmacro{\secopsW}{\linewidth - 0.8}",
        r"  \pgfmathsetmacro{\secopsGap}{7}",
        (
            r"  \pgfmathsetmacro{\secopsPanelW}{(\secopsW - \secopsGap)/2}"
            if two_panels
            else r"  \pgfmathsetmacro{\secopsPanelW}{\secopsW}"
        ),
        r"  \pgfmathsetmacro{\secopsInnerW}{\secopsPanelW - 16}",
        r"  \pgfmathsetmacro{\secopsLblW}{min(115, 0.295*\secopsInnerW)}",
        r"  \pgfmathsetmacro{\secopsStatW}{min(95, 0.295*\secopsInnerW)}",
        r"  \pgfmathsetmacro{\secopsBarW}{\secopsInnerW - \secopsLblW - \secopsStatW - 9}",
        # Left panel: Open vs. Closed
        r"  \pgfmathsetmacro{\secopsPX}{0}",
        r"  \pgfmathsetmacro{\secopsPXEnd}{\secopsPanelW}",
        r"  \pgfmathsetmacro{\secopsBarStart}{\secopsPX + 8 + \secopsLblW + 4}",
        r"  \pgfmathsetmacro{\secopsBarEnd}{\secopsBarStart + \secopsBarW}",
        r"  \pgfmathsetmacro{\secopsStatX}{\secopsPXEnd - 8}",
    ]
    _emit_panel_header(
        lines,
        r"\secopsPX",
        r"\secopsPXEnd",
        panel_h,
        "Open vs. Closed by Group",
        [(8.0, "ddSecopsSuccess", "Closed"), (44.0, "ddSecopsWarning", "Open"), (76.0, "ddSecopsDanger", "Overdue")],
    )

    max_total = max((g.total for g in groups), default=1) or 1
    for idx, gm in enumerate(groups):
        row_c = panel_h - 40.0 - idx * 16.5
        bar_b = row_c - 4.5
        bar_t = row_c + 4.5
        lbl = _truncate_label(gm.name, max_lbl)
        stat_txt = f"{gm.closed_count}/{gm.total} closed ({round(gm.closed_ratio * 100)}%)"
        lines.extend([
            rf"  \node[anchor=west, inner sep=0pt] at (\secopsTitleX, {row_c:.1f}) "
            rf"{{\sffamily\fontsize{{6.1}}{{7.2}}\selectfont\color{{ddSecopsText}}{_latex_escape(lbl)}}};",
            rf"  \fill[rounded corners=1.5pt, fill=ddSecopsTrack] "
            rf"(\secopsBarStart, {bar_b:.1f}) rectangle (\secopsBarEnd, {bar_t:.1f});",
        ])

        non_overdue_open = max(0, gm.open_count - gm.overdue_count)
        segs = (
            (gm.closed_count / max_total, "ddSecopsSuccess"),
            (non_overdue_open / max_total, "ddSecopsWarning"),
            (gm.overdue_count / max_total, "ddSecopsDanger"),
        )
        if any(frac > 0 for frac, _ in segs):
            lines.extend([
                r"  \begin{scope}",
                rf"    \clip[rounded corners=1.5pt] (\secopsBarStart, {bar_b:.1f}) rectangle (\secopsBarEnd, {bar_t:.1f});",
            ])
            cur_frac = 0.0
            for frac, color_name in segs:
                if frac <= 0:
                    continue
                next_frac = min(1.0, cur_frac + frac)
                lines.extend([
                    rf"    \pgfmathsetmacro{{\secopsSegA}}{{\secopsBarStart + {cur_frac:.4f}*\secopsBarW}}",
                    rf"    \pgfmathsetmacro{{\secopsSegB}}{{\secopsBarStart + {next_frac:.4f}*\secopsBarW}}",
                    rf"    \fill[{color_name}] (\secopsSegA, {bar_b:.1f}) rectangle (\secopsSegB, {bar_t:.1f});",
                ])
                cur_frac = next_frac
            lines.append(r"  \end{scope}")

        lines.append(
            rf"  \node[anchor=east, inner sep=0pt] at (\secopsStatX, {row_c:.1f}) "
            rf"{{\sffamily\fontsize{{5.6}}{{6.8}}\selectfont\color{{ddSecopsMuted}}{_latex_escape(stat_txt)}}};"
        )

    if two_panels:
        lines.extend([
            r"  \pgfmathsetmacro{\secopsPX}{\secopsPanelW + \secopsGap}",
            r"  \pgfmathsetmacro{\secopsPXEnd}{\secopsPX + \secopsPanelW}",
            r"  \pgfmathsetmacro{\secopsBarStart}{\secopsPX + 8 + \secopsLblW + 4}",
            r"  \pgfmathsetmacro{\secopsBarEnd}{\secopsBarStart + \secopsBarW}",
            r"  \pgfmathsetmacro{\secopsStatX}{\secopsPXEnd - 8}",
        ])
        _emit_panel_header(
            lines,
            r"\secopsPX",
            r"\secopsPXEnd",
            panel_h,
            "Time-to-Fix (Days)",
            [(8.0, "ddSecopsPrimary", "Mean"), (42.0, "ddSecopsInfo", "Median")],
        )
        max_days = max((g.ttf_avg_days or 0.0 for g in ttf_groups), default=1.0)
        max_days = max(max_days, max((g.ttf_median_days or 0.0 for g in ttf_groups), default=1.0), 1.0)
        for idx, gm in enumerate(ttf_groups):
            row_c = panel_h - 40.0 - idx * 16.5
            bar_b = row_c - 5.2
            bar_t = row_c + 5.2
            lbl = _truncate_label(gm.name, max_lbl)
            avg_d = gm.ttf_avg_days or 0.0
            med_d = gm.ttf_median_days or 0.0
            avg_frac = avg_d / max_days if avg_d > 0 else 0.0
            med_frac = med_d / max_days if med_d > 0 else 0.0
            stat_txt = f"avg {_fmt_days(avg_d)} / med {_fmt_days(med_d)}"
            lines.extend([
                rf"  \node[anchor=west, inner sep=0pt] at (\secopsTitleX, {row_c:.1f}) "
                rf"{{\sffamily\fontsize{{6.1}}{{7.2}}\selectfont\color{{ddSecopsText}}{_latex_escape(lbl)}}};",
                rf"  \fill[rounded corners=1.5pt, fill=ddSecopsTrack] "
                rf"(\secopsBarStart, {bar_b:.1f}) rectangle (\secopsBarEnd, {bar_t:.1f});",
                r"  \begin{scope}",
                rf"    \clip[rounded corners=1.5pt] (\secopsBarStart, {bar_b:.1f}) rectangle (\secopsBarEnd, {bar_t:.1f});",
                rf"    \pgfmathsetmacro{{\secopsTmpW}}{{max(2.2, min(\secopsBarW, {avg_frac:.4f}*\secopsBarW))}}",
                r"    \pgfmathsetmacro{\secopsSegB}{\secopsBarStart + \secopsTmpW}",
                rf"    \fill[ddSecopsPrimary] (\secopsBarStart, {row_c + 0.5:.1f}) rectangle (\secopsSegB, {row_c + 4.3:.1f});",
                rf"    \pgfmathsetmacro{{\secopsTmpW}}{{max(2.2, min(\secopsBarW, {med_frac:.4f}*\secopsBarW))}}",
                r"    \pgfmathsetmacro{\secopsSegB}{\secopsBarStart + \secopsTmpW}",
                rf"    \fill[ddSecopsInfo] (\secopsBarStart, {row_c - 4.3:.1f}) rectangle (\secopsSegB, {row_c - 0.5:.1f});",
                r"  \end{scope}",
                rf"  \node[anchor=east, inner sep=0pt] at (\secopsStatX, {row_c:.1f}) "
                rf"{{\sffamily\fontsize{{5.6}}{{6.8}}\selectfont\color{{ddSecopsMuted}}{_latex_escape(stat_txt)}}};",
            ])

    lines.append(r"\end{tikzpicture}\par\vspace{6pt}")
    return lines


def render_summary_dashboard_latex(
    metrics: SummaryMetrics,
    palette_ctx: Dict[str, Any],
    *,
    title: str = "",
) -> str:
    """Render title, 4 rounded KPI cards, and vector chart panels as TikZ LaTeX."""
    _ = palette_ctx  # Colors are bound cleanly via preamble \definecolor declarations.
    lines: List[str] = []
    if title:
        lines.extend([
            r"\par\vspace{6pt}\noindent",
            rf"{{\sffamily\bfseries\color{{ddSecopsText}}\large {_latex_escape(title)}}}\par\nopagebreak\vspace{{5pt}}%",
        ])
    else:
        lines.append(r"\par\vspace{4pt}")

    ttf_groups = [g for g in metrics.groups if g.ttf_avg_days is not None]
    lines.extend(_emit_kpi_cards_tikz(metrics.overall, has_charts=bool(metrics.groups) and len(metrics.groups) <= 10))
    if metrics.groups:
        lines.extend(_build_charts_tikz(metrics.groups, ttf_groups))
    return "\n".join(lines)


def render_summary_latex(
    metrics: SummaryMetrics,
    palette_ctx: Dict[str, Any],
    *,
    title: str = "",
) -> str:
    """Render TikZ dashboard (KPI cards + charts) and summary breakdown table in LaTeX."""
    lines: List[str] = [render_summary_dashboard_latex(metrics, palette_ctx, title=title)]

    if metrics.groups:
        lines.extend([
            r"\noindent\begin{tabular}{lrrrrrrrrrr}",
            r"\doxtrSecopsCellColor{ddSecopsSummaryBg}\textbf{Group} & "
            r"\doxtrSecopsCellColor{ddSecopsSummaryBg}\textbf{Total} & "
            r"\doxtrSecopsCellColor{ddSecopsSummaryBg}\textbf{Open} & "
            r"\doxtrSecopsCellColor{ddSecopsSummaryBg}\textbf{Internet} & "
            r"\doxtrSecopsCellColor{ddSecopsSummaryBg}\textbf{Open P0} & "
            r"\doxtrSecopsCellColor{ddSecopsSummaryBg}\textbf{Closed} & "
            r"\doxtrSecopsCellColor{ddSecopsSummaryBg}\textbf{Implied} & "
            r"\doxtrSecopsCellColor{ddSecopsSummaryBg}\textbf{Overdue} & "
            r"\doxtrSecopsCellColor{ddSecopsSummaryBg}\textbf{Unplanned} & "
            r"\doxtrSecopsCellColor{ddSecopsSummaryBg}\textbf{Mean TTF} & "
            r"\doxtrSecopsCellColor{ddSecopsSummaryBg}\textbf{Med TTF} \\",
        ])
        for gm in metrics.groups:
            lines.append(
                f"{_latex_escape(gm.name)} & {gm.total} & {gm.open_count} & "
                f"{gm.internet_open_count} & {gm.immediate_open_count} & "
                f"{gm.closed_count} & {gm.implied_count} & {gm.overdue_count} & "
                f"{gm.unplanned_count} & {_latex_escape(_fmt_days(gm.ttf_avg_days))} & "
                f"{_latex_escape(_fmt_days(gm.ttf_median_days))} \\\\"
            )
        lines.append(r"\end{tabular}\par\vspace{6pt}")


    return "\n".join(lines)


def build_summary_breakdown_table_node(metrics: SummaryMetrics) -> Optional[nodes.table]:
    """Build the 12-column group breakdown ``nodes.table`` (or ``None`` if no groups)."""
    if not metrics.groups:
        return None
    headers = (
        "Group",
        "Total",
        "Open",
        "Internet",
        "Open P0",
        "Closed",
        "Implied",
        "Overdue",
        "Unplanned",
        "Mean TTF",
        "Median TTF",
        "Active Mean",
    )
    tbl = nodes.table(classes=["doxtr-secops-table", "doxtr-secops-summary-docutils-table"])
    tg = nodes.tgroup(cols=len(headers))
    tbl += tg
    for _ in headers:
        tg += nodes.colspec(colwidth=8)
    thead = nodes.thead()
    hr = nodes.row()
    for h in headers:
        e = nodes.entry()
        e += nodes.paragraph("", h)
        hr += e
    thead += hr
    tg += thead

    tbody = nodes.tbody()
    for gm in metrics.groups:
        r = nodes.row()
        cells = (
            gm.name,
            str(gm.total),
            str(gm.open_count),
            str(gm.internet_open_count),
            str(gm.immediate_open_count),
            f"{gm.closed_count} ({round(gm.closed_ratio * 100)}%)",
            str(gm.implied_count),
            str(gm.overdue_count),
            str(gm.unplanned_count),
            _fmt_days(gm.ttf_avg_days),
            _fmt_days(gm.ttf_median_days),
            _fmt_days(gm.active_ttf_avg_days),
        )
        for c in cells:
            e = nodes.entry()
            e += nodes.paragraph("", c)
            r += e
        tbody += r
    tg += tbody
    return tbl


def build_summary_docutils_nodes(
    metrics: SummaryMetrics,
    *,
    title: str = "",
) -> List[nodes.Node]:
    """Build pure docutils tables for Confluence / text builders."""
    out: List[nodes.Node] = []
    if title:
        out.append(nodes.rubric("", title, classes=["doxtr-secops-title"]))

    ov = metrics.overall
    kpi_tbl = nodes.table(classes=["doxtr-secops-table", "doxtr-secops-kpi-table", "no-landscape"])
    kpi_tg = nodes.tgroup(cols=4)
    kpi_tbl += kpi_tg
    for _ in range(4):
        kpi_tg += nodes.colspec(colwidth=25)
    kpi_head = nodes.thead()
    hrow = nodes.row()
    for lbl in ("Total Exposures", "Open", "Closed", "Mean / Median TTF"):
        ent = nodes.entry()
        ent += nodes.paragraph("", lbl)
        hrow += ent
    kpi_head += hrow
    kpi_tg += kpi_head

    kpi_body = nodes.tbody()
    brow = nodes.row()
    vals = (
        f"{ov.total} ({ov.implied_count} implied / {ov.immediate_open_count} open P0)",
        f"{ov.open_count} ({ov.internet_open_count} internet / {ov.overdue_count} overdue)",
        f"{ov.closed_count} ({round(ov.closed_ratio * 100)}%)",
        f"{_fmt_days(ov.ttf_avg_days)} / {_fmt_days(ov.ttf_median_days)}",
    )
    for val in vals:
        ent = nodes.entry()
        ent += nodes.paragraph("", val)
        brow += ent
    kpi_body += brow
    kpi_tg += kpi_body
    out.append(kpi_tbl)

    breakdown_tbl = build_summary_breakdown_table_node(metrics)
    if breakdown_tbl is not None:
        out.append(breakdown_tbl)

    return out
