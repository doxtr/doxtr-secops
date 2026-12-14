"""Confluence PostTransform keeping Storage XHTML clean and SVG-capable for ``doxtr-secops``."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any, List

from docutils import nodes
from sphinx.transforms.post_transforms import SphinxPostTransform

from ..nodes import (
    secops_active_findings_node,
    secops_app_health_node,
    secops_filter_bar_node,
    secops_summary_node,
    secops_timeline_svg_node,
)
from ..renderers.findings import build_active_findings_docutils_nodes
from ..renderers.health import build_app_health_docutils_nodes
from ..renderers.summary import (
    _render_open_closed_svg,
    _render_ttf_svg,
    build_summary_breakdown_table_node,
    build_summary_docutils_nodes,
)
from ..renderers.timeline import build_timeline_docutils_nodes, render_timeline_svg
from ..theme_adapter import resolve_palette_context

_VAR_FALLBACK_RE = re.compile(r"var\(\s*--[A-Za-z0-9_-]+\s*,\s*([^)]+?)\s*\)")
_VIEWBOX_RE = re.compile(r'viewBox="0\s+0\s+([0-9.]+)\s+([0-9.]+)"')
_WIDTH_ATTR_RE = re.compile(r'\bwidth="[^"]*"')
_HEIGHT_ATTR_RE = re.compile(r'\bheight="[^"]*"')


def _downgrade_xlink_nodes(root: nodes.Node) -> None:
    """Replace ``xlink_reference`` nodes with plain ``nodes.reference`` for Confluence."""
    for inline in list(root.findall(nodes.inline)):
        if "xlink-icon" in inline.get("classes", []):
            inline.parent.remove(inline)

    try:
        from doxtr_xlink import xlink_reference
    except ImportError:
        return

    for xnode in list(root.findall(xlink_reference)):
        ref = nodes.reference(**xnode.attributes)
        ref.extend(xnode.children)
        xnode.replace_self(ref)


def _should_emit_confluence_svg(app: Any) -> bool:
    """Return True when secops summary/timeline charts should export SVGs to Confluence."""
    cfg = getattr(app, "config", None) if app is not None else None
    raw = getattr(cfg, "doxtr_secops_confluence_svg", "auto") if cfg is not None else "auto"
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        norm = raw.strip().lower()
        if norm in {"false", "0", "off", "no", "table"}:
            return False
        if norm in {"true", "1", "on", "yes", "svg"}:
            return True

    try:
        from doxtr_theme_core.confluence import detect_confluence_capabilities

        return bool(detect_confluence_capabilities(app).supports_svg)
    except ImportError:
        if cfg is not None:
            global_svg = getattr(cfg, "doxtr_confluence_svg", "auto")
            if isinstance(global_svg, bool):
                return global_svg
            if isinstance(global_svg, str) and global_svg.strip().lower() in {"false", "0", "off", "no"}:
                return False
        return True


def _normalize_svg_fallback(svg_markup: str, *, background: str | None) -> str:
    """Resolve CSS var() fallbacks, add explicit pixel dimensions and optional backdrop."""
    resolved = _VAR_FALLBACK_RE.sub(r"\1", svg_markup.strip())
    vb = _VIEWBOX_RE.search(resolved)
    if vb:
        vw, vh = vb.group(1), vb.group(2)
        resolved = _WIDTH_ATTR_RE.sub(f'width="{vw}"', resolved, count=1)
        if 'height="' not in resolved.split(">", 1)[0]:
            resolved = resolved.replace("<svg ", f'<svg height="{vh}" ', 1)
        else:
            resolved = _HEIGHT_ATTR_RE.sub(f'height="{vh}"', resolved, count=1)
        if background and 'data-doxtr-bg="1"' not in resolved:
            open_end = resolved.find(">")
            if open_end != -1:
                bg_rect = (
                    f'<rect data-doxtr-bg="1" x="0" y="0" width="{vw}" height="{vh}" '
                    f'rx="6" fill="{background}"/>'
                )
                resolved = resolved[: open_end + 1] + bg_rect + resolved[open_end + 1 :]
    if not resolved.lstrip().startswith("<?xml"):
        resolved = '<?xml version="1.0" encoding="UTF-8" standalone="no"?>\n' + resolved
    return resolved


def _write_confluence_svg(
    app: Any,
    svg_markup: str,
    *,
    stem_prefix: str,
    background: str | None = None,
) -> str:
    """Write normalized standalone SVG under ``outdir/_secops_svg/`` and return relative URI."""
    builder = getattr(app, "builder", None)
    outdir = Path(str(getattr(builder, "outdir", ".")))
    try:
        from doxtr_theme_core.confluence import write_confluence_svg_asset

        return str(
            write_confluence_svg_asset(
                outdir,
                "_secops_svg",
                svg_markup,
                stem_prefix=stem_prefix,
                background=background,
            )
        )
    except ImportError:
        resolved = _normalize_svg_fallback(svg_markup, background=background)
        digest = hashlib.sha1(resolved.encode("utf-8")).hexdigest()[:12]
        target_dir = outdir / "_secops_svg"
        target_dir.mkdir(parents=True, exist_ok=True)
        fname = f"{stem_prefix}-{digest}.svg"
        (target_dir / fname).write_text(resolved, encoding="utf-8")
        return f"_secops_svg/{fname}"


def _build_summary_confluence_nodes(node: secops_summary_node, app: Any) -> List[nodes.Node]:
    """Build KPI table + optional SVG charts + breakdown table for Confluence."""
    metrics = node["metrics"]
    title = node.get("title", "")
    base_nodes = build_summary_docutils_nodes(metrics, title=title)
    if not metrics.groups or not _should_emit_confluence_svg(app):
        return base_nodes

    config = getattr(app, "config", None)
    palette_ctx = resolve_palette_context(config)
    pal = palette_ctx["palette"]
    card_bg = pal.get("surface", "#F8FAFC")

    chart_images: List[nodes.Node] = []
    oc_svg = _render_open_closed_svg(metrics.groups, pal, use_css_vars=False)
    if oc_svg and "<svg" in oc_svg:
        oc_uri = _write_confluence_svg(
            app, oc_svg, stem_prefix="secops-open-closed", background=card_bg
        )
        chart_images.append(
            nodes.image(
                uri=oc_uri,
                alt="Open vs Closed Remediation Progress",
                classes=["doxtr-secops-chart-svg"],
            )
        )

    ttf_svg = _render_ttf_svg(metrics.groups, pal, use_css_vars=False)
    if ttf_svg and "<svg" in ttf_svg:
        ttf_uri = _write_confluence_svg(
            app, ttf_svg, stem_prefix="secops-ttf", background=card_bg
        )
        chart_images.append(
            nodes.image(
                uri=ttf_uri,
                alt="Time to Fix in Days",
                classes=["doxtr-secops-chart-svg"],
            )
        )

    if not chart_images:
        return base_nodes

    # Insert chart SVG attachments between the KPI summary table and the
    # breakdown table so structured metrics remain native Confluence tables.
    breakdown = build_summary_breakdown_table_node(metrics)
    if breakdown is not None and len(base_nodes) >= 2:
        return base_nodes[:-1] + chart_images + [base_nodes[-1]]
    return base_nodes + chart_images


def _build_timeline_confluence_nodes(node: secops_timeline_svg_node, app: Any) -> List[nodes.Node]:
    """Build SVG timeline image + schedule table for Confluence when SVG is supported."""
    exposures = node["exposures"]
    group_by = node.get("group_by", "team")
    title = node.get("title", "Security Remediation Timeline")
    taxonomy = node.get("taxonomy")

    if not exposures or not _should_emit_confluence_svg(app):
        return build_timeline_docutils_nodes(
            exposures,
            group_by=group_by,
            title=title,
            taxonomy=taxonomy,
        )

    config = getattr(app, "config", None)
    palette_ctx = resolve_palette_context(config)
    svg_markup = render_timeline_svg(
        exposures,
        group_by=group_by,
        title=title,
        period_entries=node.get("period_entries", ()),
        show_calendar_bands=node.get("show_calendar_bands", True),
        palette_ctx=palette_ctx,
        today=node.get("today"),
        epub=False,
        use_css_vars=False,
        taxonomy=taxonomy,
    )

    out: List[nodes.Node] = []
    if title:
        out.append(nodes.rubric("", title, classes=["doxtr-secops-title"]))
    if "<svg" in svg_markup:
        bg = palette_ctx["palette"].get("page", "#FFFFFF")
        rel_uri = _write_confluence_svg(
            app, svg_markup, stem_prefix="secops-timeline", background=bg
        )
        out.append(
            nodes.image(
                uri=rel_uri,
                alt=title or "Security Remediation Timeline",
                classes=["doxtr-secops-timeline-svg"],
            )
        )
    out.extend(
        build_timeline_docutils_nodes(
            exposures,
            group_by=group_by,
            title="",
            taxonomy=taxonomy,
        )
    )
    return out


class SecopsConfluencePostTransform(SphinxPostTransform):
    """Convert secops tables and custom nodes to clean Confluence docutils nodes."""

    default_priority = 450
    builders = ("confluence", "singleconfluence")

    def run(self, **kwargs: Any) -> None:
        app_obj = getattr(getattr(self, "env", None), "_app", None) or getattr(self, "app", None)

        for table_node in list(self.document.findall(nodes.table)):
            if "doxtr-secops-table" not in table_node.get("classes", []):
                continue
            if table_node.get("_doxtr_secops_conf_done"):
                continue
            table_node["_doxtr_secops_conf_done"] = True
            _downgrade_xlink_nodes(table_node)

        for sum_node in list(self.document.findall(secops_summary_node)):
            replacement = _build_summary_confluence_nodes(sum_node, app_obj)
            sum_node.replace_self(replacement)

        for tl_node in list(self.document.findall(secops_timeline_svg_node)):
            replacement = _build_timeline_confluence_nodes(tl_node, app_obj)
            tl_node.replace_self(replacement)

        for health_node in list(self.document.findall(secops_app_health_node)):
            replacement = build_app_health_docutils_nodes(
                health_node["health_items"],
                title=health_node.get("title", ""),
            )
            health_node.replace_self(replacement)

        for af_node in list(self.document.findall(secops_active_findings_node)):
            replacement = build_active_findings_docutils_nodes(
                af_node["findings"],
                group_by=af_node.get("group_by", "type-kev"),
                title=af_node.get("title", ""),
                item_urls=af_node.get("item_urls"),
            )
            for rep_n in replacement:
                _downgrade_xlink_nodes(rep_n)
            af_node.replace_self(replacement)

        for fbar_node in list(self.document.findall(secops_filter_bar_node)):
            if fbar_node.parent is not None:
                fbar_node.parent.remove(fbar_node)
