"""Application / Target Health Summary Strip renderers (HTML/XHTML5, LaTeX TikZ, Docutils)."""

from __future__ import annotations

import html
from typing import Any, Dict, List, Optional, Sequence

from docutils import nodes

from ..model import TargetHealth
from .summary import _latex_escape


def _health_tone(item: TargetHealth) -> str:
    if item.open_count == 0:
        return "success"
    if item.active_incident_count > 0 or item.p0_count > 0:
        return "danger"
    if item.overdue_count > 0 or item.p1_count > 0:
        return "warning"
    return "info"


def render_app_health_html(
    health_items: Sequence[TargetHealth],
    palette_ctx: Dict[str, Any],
    *,
    title: str = "",
    epub: bool = False,
    use_css_vars: Optional[bool] = None,
    scope: str = "default",
) -> str:
    """Render side-by-side application health cards as self-contained HTML or XHTML5."""
    pal = palette_ctx["palette"]
    tones = palette_ctx["tones"]
    eff_css_vars = (not epub) if use_css_vars is None else bool(use_css_vars)
    use_inline_hex = epub and not eff_css_vars

    surface = pal.get("surface", "#F8FAFC")
    border = pal.get("border", "#CBD5E1")
    text_col = pal.get("text", "#0F172A")
    muted_col = pal.get("text_muted", "#475569")

    card_style = (
        f' style="background:{surface};border:1px solid {border};color:{text_col};"'
        if use_inline_hex
        else ""
    )
    muted_style = f' style="color:{muted_col};"' if use_inline_hex else ""

    parts: List[str] = [
        f'<div class="doxtr-secops-health-strip" data-secops-scope="{html.escape(scope or "default", quote=True)}">'
    ]
    if title:
        parts.append(f'<div class="doxtr-secops-summary-title">{html.escape(title)}</div>')

    if not health_items:
        parts.append(f'<div class="doxtr-secops-empty"{muted_style}>No targets matched the selected filters.</div></div>')
        return "\n".join(parts)

    parts.append('<div class="doxtr-secops-health-grid">')
    for h in health_items:
        tone = _health_tone(h)
        state_attr = "open" if h.open_count > 0 else "closed"
        data_attrs = (
            f' data-secops-vs="{html.escape(h.value_stream, quote=True)}"'
            f' data-secops-art="{html.escape(h.art, quote=True)}"'
            f' data-secops-team="{html.escape(h.team, quote=True)}"'
            f' data-secops-target="{html.escape(h.target_name or h.target_id, quote=True)}"'
            f' data-secops-priority="{html.escape(h.max_priority_label or h.max_priority, quote=True)}"'
            f' data-secops-state="{state_attr}"'
        )
        badge_bg = tones.get(tone, surface)
        badge_style = (
            f' style="background:{badge_bg};color:{text_col};padding:2px 6px;border-radius:4px;font-weight:700;"'
            if use_inline_hex
            else ""
        )
        meta_bits = [b for b in (h.team, h.art, h.environment, h.criticality_label) if b]
        exp_label = ", ".join(h.exposure) if h.exposure else "-"
        if h.is_network_bridge:
            exp_label += " [BRIDGE]"

        parts.append(
            f'<div class="doxtr-secops-health-card doxtr-secops-health-{tone}"{card_style}{data_attrs}>'
            f'<div class="doxtr-secops-health-head">'
            f'<span class="doxtr-secops-health-name">{html.escape(h.target_name)}</span>'
            f'<span class="doxtr-secops-health-score doxtr-tone-{tone}">Score {h.max_score}</span>'
            f"</div>"
            f'<div class="doxtr-secops-health-posture doxtr-tone-{tone}"{badge_style}>'
            f"{html.escape(h.posture_summary)}</div>"
            f'<div class="doxtr-secops-health-stats"{muted_style}>'
            f"Open: {h.open_count} · Closed: {h.closed_count} · Exposure: {html.escape(exp_label)}</div>"
            f'<div class="doxtr-secops-health-meta"{muted_style}>'
            f"{html.escape(' · '.join(meta_bits))}</div>"
            "</div>"
        )
    parts.append("</div></div>")
    return "\n".join(parts)


def render_app_health_latex(
    health_items: Sequence[TargetHealth],
    palette_ctx: Dict[str, Any],
    *,
    title: str = "",
) -> str:
    """Render application health cards as wrapped 3-column TikZ panels in LaTeX."""
    _ = palette_ctx
    lines: List[str] = []
    if title:
        lines.extend([
            r"\par\vspace{6pt}\noindent",
            rf"{{\sffamily\bfseries\color{{ddSecopsText}}\large {_latex_escape(title)}}}\par\nopagebreak\vspace{{5pt}}%",
        ])
    if not health_items:
        lines.append(r"\par\noindent\textit{No targets matched the selected filters.}\par\vspace{4pt}")
        return "\n".join(lines)

    tone_color_map = {
        "danger": "ddSecopsDanger",
        "warning": "ddSecopsWarning",
        "info": "ddSecopsInfo",
        "success": "ddSecopsSuccess",
    }

    for start in range(0, len(health_items), 3):
        chunk = health_items[start : start + 3]
        lines.extend([
            r"\noindent\begin{tikzpicture}[x=1pt, y=1pt]",
            r"  \pgfmathsetmacro{\secopsW}{\linewidth - 0.8}",
            r"  \pgfmathsetmacro{\secopsGap}{7}",
            r"  \pgfmathsetmacro{\secopsCardW}{(\secopsW - 2*\secopsGap)/3}",
            r"  \pgfmathsetmacro{\secopsCardInner}{\secopsCardW - 14}",
        ])
        for idx, h in enumerate(chunk):
            tone = _health_tone(h)
            accent_col = tone_color_map.get(tone, "ddSecopsPrimary")
            t_title = h.target_name if len(h.target_name) <= 24 else h.target_name[:21] + "..."
            sub_txt = f"Open {h.open_count} / Closed {h.closed_count} | Score {h.max_score}"
            meta_txt = " / ".join(b for b in (h.team, h.criticality_label) if b)
            if len(meta_txt) > 32:
                meta_txt = meta_txt[:29] + "..."
            lines.extend([
                rf"  \pgfmathsetmacro{{\secopsCardX}}{{{idx}*(\secopsCardW + \secopsGap)}}",
                r"  \pgfmathsetmacro{\secopsCardXR}{\secopsCardX + \secopsCardW}",
                r"  \pgfmathsetmacro{\secopsCardXT}{\secopsCardX + 7}",
                r"  \draw[rounded corners=4pt, fill=ddSecopsSurface, draw=ddSecopsBorder, line width=0.6pt] "
                r"(\secopsCardX, 0) rectangle (\secopsCardXR, 58);",
                rf"  \fill[{accent_col}] (\secopsCardX, 55.5) rectangle (\secopsCardXR, 58);",
                r"  \node[anchor=north west, inner sep=0pt, text width=\secopsCardInner pt, align=left, "
                r"font=\sffamily\bfseries\fontsize{7.4}{8.6}\selectfont, text=ddSecopsText] "
                rf"at (\secopsCardXT, 52.0) {{{_latex_escape(t_title)}}};",
                r"  \node[anchor=north west, inner sep=0pt, text width=\secopsCardInner pt, align=left, "
                rf"font=\sffamily\bfseries\fontsize{{6.4}}{{7.6}}\selectfont, text={accent_col}] "
                rf"at (\secopsCardXT, 38.5) {{{_latex_escape(h.posture_summary)}}};",
                r"  \node[anchor=north west, inner sep=0pt, text width=\secopsCardInner pt, align=left, "
                r"font=\sffamily\fontsize{6.0}{7.2}\selectfont, text=ddSecopsMuted] "
                rf"at (\secopsCardXT, 24.5) {{{_latex_escape(sub_txt)}}};",
                r"  \node[anchor=north west, inner sep=0pt, text width=\secopsCardInner pt, align=left, "
                r"font=\sffamily\fontsize{5.8}{7.0}\selectfont, text=ddSecopsMuted] "
                rf"at (\secopsCardXT, 13.0) {{{_latex_escape(meta_txt)}}};",
            ])
        lines.append(r"\end{tikzpicture}\par\vspace{5pt}")
    return "\n".join(lines)


def build_app_health_docutils_nodes(
    health_items: Sequence[TargetHealth],
    *,
    title: str = "",
) -> List[nodes.Node]:
    """Build a clean docutils summary table for Confluence / plain-text builders."""
    out: List[nodes.Node] = []
    if title:
        out.append(nodes.rubric("", title, classes=["doxtr-secops-title"]))
    if not health_items:
        p = nodes.paragraph(classes=["doxtr-secops-empty"])
        p += nodes.Text("No targets matched the selected filters.")
        out.append(p)
        return out

    headers = (
        "Target",
        "Team",
        "ART",
        "Exposure",
        "Max Score",
        "Priority",
        "Open",
        "Active Incidents",
        "Overdue",
        "Closed",
        "Posture",
    )
    tbl = nodes.table(classes=["doxtr-secops-table", "doxtr-secops-health-table"])
    tg = nodes.tgroup(cols=len(headers))
    tbl += tg
    for _ in headers:
        tg += nodes.colspec(colwidth=9)
    thead = nodes.thead()
    hr = nodes.row()
    for h_lbl in headers:
        e = nodes.entry()
        e += nodes.paragraph("", h_lbl)
        hr += e
    thead += hr
    tg += thead

    tbody = nodes.tbody()
    for h in health_items:
        r = nodes.row()
        tone = _health_tone(h)
        exp_txt = ", ".join(h.exposure) if h.exposure else "-"
        cells = (
            f"{h.target_name} ({h.target_id})",
            h.team or "-",
            h.art or "-",
            exp_txt,
            str(h.max_score),
            h.max_priority_label or h.max_priority,
            str(h.open_count),
            str(h.active_incident_count),
            str(h.overdue_count),
            str(h.closed_count),
            h.posture_summary,
        )
        for idx, c_val in enumerate(cells):
            cls = [f"doxtr-tone-{tone}"] if idx == len(cells) - 1 else []
            e = nodes.entry(classes=cls)
            e += nodes.paragraph("", c_val)
            r += e
        tbody += r
    tg += tbody
    out.append(tbl)
    return out
