"""LaTeX/PDF PostTransform and theme-core preamble integration for ``doxtr-secops``."""

from __future__ import annotations

from typing import Any

from docutils import nodes
from sphinx.transforms.post_transforms import SphinxPostTransform

from ..nodes import (
    secops_active_findings_node,
    secops_app_health_node,
    secops_filter_bar_node,
    secops_summary_node,
    secops_timeline_svg_node,
)
from ..renderers.findings import build_active_findings_docutils_nodes, render_active_findings_latex
from ..renderers.health import build_app_health_docutils_nodes, render_app_health_latex
from ..renderers.summary import (
    build_summary_breakdown_table_node,
    build_summary_docutils_nodes,
    render_summary_dashboard_latex,
    render_summary_latex,
)
from ..renderers.timeline import render_timeline_latex
from ..theme_adapter import hex_to_latex_rgb, resolve_palette_context

_LATEX_PREAMBLE_MARKER = "%% DOXTR_SECOPS_COLORS_V1"


def build_latex_preamble_snippet(config: Any) -> str:
    """Return LaTeX TikZ package load, dashboard ``\\definecolor`` map, and ``\\doxtrSecopsCellColor``."""
    ctx = resolve_palette_context(config)
    pal = ctx["palette"]
    tones = ctx["tones"]
    summary_bg = ctx["summary_bg"]
    track = ctx["track"]

    dashboard_colors = (
        ("ddSecopsSummaryBg", summary_bg),
        ("ddSecopsSurface", pal.get("surface", "#F8FAFC")),
        ("ddSecopsTrack", track),
        ("ddSecopsBorder", pal.get("border", "#CBD5E1")),
        ("ddSecopsText", pal.get("text", "#0F172A")),
        ("ddSecopsMuted", pal.get("text_muted", "#475569")),
        ("ddSecopsPrimary", pal.get("primary", "#183060")),
        ("ddSecopsInfo", pal.get("info", "#0284C7")),
        ("ddSecopsSuccess", pal.get("success", "#15803D")),
        ("ddSecopsWarning", pal.get("warning", "#D97706")),
        ("ddSecopsDanger", pal.get("danger", "#DC2626")),
    )

    lines = [
        _LATEX_PREAMBLE_MARKER,
        r"\usepackage{tikz}",
        r"\makeatletter",
    ]
    for macro_name, hex_val in dashboard_colors:
        lines.append(rf"\definecolor{{{macro_name}}}{{rgb}}{{{hex_to_latex_rgb(hex_val)}}}")
    for tone_name, hex_val in sorted(tones.items()):
        macro_name = f"ddSecopsTone{tone_name.capitalize()}"
        lines.append(rf"\definecolor{{{macro_name}}}{{rgb}}{{{hex_to_latex_rgb(hex_val)}}}")

    lines.extend([
        r"\providecommand{\doxtrSecopsCellColor}[1]{%",
        r"  \ifx\equation$%$%",
        r"  \else",
        r"    \@ifundefined{cellcolor}{}{\cellcolor{#1}}%",
        r"  \fi",
        r"}",
        r"\makeatother",
    ])
    return "\n".join(lines)


def register_latex_preamble(app: Any, config: Any) -> None:
    """Inject secops colors/macros into ``latex_elements['preamble']`` cleanly."""
    if not hasattr(config, "latex_elements") or not isinstance(config.latex_elements, dict):
        config.latex_elements = {}
    existing = config.latex_elements.get("preamble", "") or ""
    if _LATEX_PREAMBLE_MARKER in existing:
        return
    snippet = build_latex_preamble_snippet(config)
    config.latex_elements["preamble"] = (existing + "\n" + snippet).lstrip("\n")


def _extract_tone_color_name(classes: list[str]) -> str | None:
    for cls in classes:
        if cls.startswith("doxtr-tone-"):
            tone = cls[len("doxtr-tone-"):].strip().lower()
            return f"ddSecopsTone{tone.capitalize()}"
    return None


def visit_secops_summary_latex(visitor: Any, node: nodes.Node) -> None:
    """Render ``secops_summary_node`` cleanly in LaTeX/PDF."""
    config = getattr(getattr(visitor, "builder", None), "config", None)
    palette_ctx = resolve_palette_context(config)
    latex = render_summary_latex(
        node["metrics"],
        palette_ctx,
        title=node.get("title", ""),
    )
    visitor.body.append("\n" + latex + "\n")
    raise nodes.SkipNode


def visit_secops_timeline_svg_latex(visitor: Any, node: nodes.Node) -> None:
    """Render ``secops_timeline_svg_node`` as a native vector TikZ timeline in LaTeX/PDF."""
    config = getattr(getattr(visitor, "builder", None), "config", None)
    palette_ctx = resolve_palette_context(config)
    latex = render_timeline_latex(
        node["exposures"],
        group_by=node.get("group_by", "team"),
        title=node.get("title", "Security Remediation Timeline"),
        period_entries=node.get("period_entries", ()),
        show_calendar_bands=node.get("show_calendar_bands", True),
        palette_ctx=palette_ctx,
        today=node.get("today"),
        taxonomy=node.get("taxonomy"),
    )
    visitor.body.append("\n" + latex + "\n")
    raise nodes.SkipNode


def visit_secops_app_health_latex(visitor: Any, node: nodes.Node) -> None:
    """Render ``secops_app_health_node`` as TikZ application cards in LaTeX/PDF."""
    config = getattr(getattr(visitor, "builder", None), "config", None)
    palette_ctx = resolve_palette_context(config)
    latex = render_app_health_latex(
        node["health_items"],
        palette_ctx,
        title=node.get("title", ""),
    )
    visitor.body.append("\n" + latex + "\n")
    raise nodes.SkipNode


def visit_secops_active_findings_latex(visitor: Any, node: nodes.Node) -> None:
    """Render ``secops_active_findings_node`` fallback TikZ KPIs in LaTeX/PDF."""
    config = getattr(getattr(visitor, "builder", None), "config", None)
    palette_ctx = resolve_palette_context(config)
    latex = render_active_findings_latex(
        node["findings"],
        palette_ctx,
        group_by=node.get("group_by", "type-kev"),
        title=node.get("title", ""),
    )
    visitor.body.append("\n" + latex + "\n")
    raise nodes.SkipNode


def _is_in_thead(node: nodes.Node) -> bool:
    """Return True when *node* is inside a table header (``nodes.thead``)."""
    parent = getattr(node, "parent", None)
    while parent is not None:
        if isinstance(parent, nodes.thead):
            return True
        parent = getattr(parent, "parent", None)
    return False


class SecopsLatexPostTransform(SphinxPostTransform):
    """Apply semantic-tone cell shading on unwrapped LaTeX ``doxtr-secops-table`` nodes."""

    default_priority = 450
    builders = ("latex",)

    def run(self, **kwargs: Any) -> None:
        register_latex_preamble(None, self.config)
        palette_ctx = resolve_palette_context(self.config)

        for sum_node in list(self.document.findall(secops_summary_node)):
            dashboard_latex = render_summary_dashboard_latex(
                sum_node["metrics"],
                palette_ctx,
                title=sum_node.get("title", ""),
            )
            replacement: list[nodes.Node] = [nodes.raw("", dashboard_latex, format="latex")]
            breakdown_tbl = build_summary_breakdown_table_node(sum_node["metrics"])
            if breakdown_tbl is not None:
                replacement.append(breakdown_tbl)
            sum_node.replace_self(replacement)

        for tl_node in list(self.document.findall(secops_timeline_svg_node)):
            tl_latex = render_timeline_latex(
                tl_node["exposures"],
                group_by=tl_node.get("group_by", "team"),
                title=tl_node.get("title", "Security Remediation Timeline"),
                period_entries=tl_node.get("period_entries", ()),
                show_calendar_bands=tl_node.get("show_calendar_bands", True),
                palette_ctx=palette_ctx,
                today=tl_node.get("today"),
                taxonomy=tl_node.get("taxonomy"),
            )
            tl_node.replace_self([nodes.raw("", tl_latex, format="latex")])

        for health_node in list(self.document.findall(secops_app_health_node)):
            health_latex = render_app_health_latex(
                health_node["health_items"],
                palette_ctx,
                title=health_node.get("title", ""),
            )
            health_node.replace_self([nodes.raw("", health_latex, format="latex")])

        for af_node in list(self.document.findall(secops_active_findings_node)):
            af_latex = render_active_findings_latex(
                af_node["findings"],
                palette_ctx,
                group_by=af_node.get("group_by", "type-kev"),
                title=af_node.get("title", ""),
            )
            af_tables = build_active_findings_docutils_nodes(
                af_node["findings"],
                group_by=af_node.get("group_by", "type-kev"),
                title="",
                item_urls=af_node.get("item_urls"),
            )
            af_node.replace_self([nodes.raw("", af_latex, format="latex"), *af_tables])

        for fbar_node in list(self.document.findall(secops_filter_bar_node)):
            if fbar_node.parent is not None:
                fbar_node.parent.remove(fbar_node)

        for table_node in list(self.document.findall(nodes.table)):
            if "doxtr-secops-table" not in table_node.get("classes", []):
                continue
            if table_node.get("_doxtr_secops_latex_done"):
                continue
            table_node["_doxtr_secops_latex_done"] = True

            for entry in table_node.findall(nodes.entry):
                if entry.get("morecols", 0) or entry.get("morerows", 0):
                    continue
                if _is_in_thead(entry):
                    continue
                eclasses = entry.get("classes", [])
                color_name = _extract_tone_color_name(eclasses)
                if not color_name and "doxtr-secops-summary-cell" in eclasses:
                    color_name = "ddSecopsSummaryBg"
                if color_name:
                    entry.insert(
                        0,
                        nodes.raw(
                            "",
                            rf"\doxtrSecopsCellColor{{{color_name}}}",
                            format="latex",
                        ),
                    )
