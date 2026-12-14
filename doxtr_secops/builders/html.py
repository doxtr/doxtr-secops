"""HTML PostTransform and custom node visitors for ``doxtr-secops``."""

from __future__ import annotations

import html
import json
from typing import Any, Dict

from docutils import nodes
from sphinx.transforms.post_transforms import SphinxPostTransform

from ..renderers.findings import render_active_findings_html
from ..renderers.health import render_app_health_html
from ..renderers.summary import render_summary_html
from ..renderers.timeline import render_timeline_svg
from ..theme_adapter import resolve_palette_context


def visit_secops_summary_html(visitor: Any, node: nodes.Node) -> None:
    """Render ``secops_summary_node`` as interactive/themed HTML + inline SVG."""
    config = getattr(getattr(visitor, "builder", None), "config", None)
    palette_ctx = resolve_palette_context(config)
    markup = render_summary_html(
        node["metrics"],
        palette_ctx,
        title=node.get("title", ""),
        epub=False,
    )
    visitor.body.append(markup)
    raise nodes.SkipNode


def visit_secops_timeline_svg_html(visitor: Any, node: nodes.Node) -> None:
    """Render ``secops_timeline_svg_node`` as inline themed SVG."""
    config = getattr(getattr(visitor, "builder", None), "config", None)
    palette_ctx = resolve_palette_context(config)
    markup = render_timeline_svg(
        node["exposures"],
        group_by=node.get("group_by", "team"),
        title=node.get("title", "Security Remediation Timeline"),
        period_entries=node.get("period_entries", ()),
        show_calendar_bands=node.get("show_calendar_bands", True),
        palette_ctx=palette_ctx,
        today=node.get("today"),
        epub=False,
        taxonomy=node.get("taxonomy"),
    )
    visitor.body.append(markup)
    raise nodes.SkipNode


def visit_secops_app_health_html(visitor: Any, node: nodes.Node) -> None:
    """Render ``secops_app_health_node`` as offline responsive health cards."""
    config = getattr(getattr(visitor, "builder", None), "config", None)
    palette_ctx = resolve_palette_context(config)
    markup = render_app_health_html(
        node["health_items"],
        palette_ctx,
        title=node.get("title", ""),
        epub=False,
        scope=node.get("scope", "default"),
    )
    visitor.body.append(markup)
    raise nodes.SkipNode


def visit_secops_active_findings_html(visitor: Any, node: nodes.Node) -> None:
    """Render ``secops_active_findings_node`` as interactive/offline dashboard HTML."""
    config = getattr(getattr(visitor, "builder", None), "config", None)
    palette_ctx = resolve_palette_context(config)
    markup = render_active_findings_html(
        node["findings"],
        palette_ctx,
        group_by=node.get("group_by", "type-kev"),
        title=node.get("title", ""),
        item_urls=node.get("item_urls"),
        epub=False,
        scope=node.get("scope", "default"),
        interactive=node.get("interactive", True),
    )
    visitor.body.append(markup)
    raise nodes.SkipNode


def visit_secops_filter_bar_html(visitor: Any, node: nodes.Node) -> None:
    """Render ``secops_filter_bar_node`` container hydrated by offline ``secops.js``."""
    scope = html.escape(str(node.get("scope") or "default"), quote=True)
    facets = html.escape(str(node.get("facets") or "vs,art,team,target,priority,state,pi"), quote=True)
    title = str(node.get("title") or "").strip()
    extra_cls = " ".join(html.escape(c, quote=True) for c in (node.get("classes") or []))
    cls_attr = f"doxtr-secops-filter-bar {extra_cls}".strip()
    title_html = f'<div class="doxtr-secops-filter-bar-title">{html.escape(title)}</div>' if title else ""
    visitor.body.append(
        f'<div class="{cls_attr}" data-secops-scope="{scope}" data-secops-facets="{facets}">'
        f"{title_html}</div>"
    )
    raise nodes.SkipNode


def visit_secops_filter_bar_noop(visitor: Any, node: nodes.Node) -> None:
    """Skip HTML-only ``secops_filter_bar_node`` in non-JS builders."""
    raise nodes.SkipNode


def depart_secops_noop(visitor: Any, node: nodes.Node) -> None:
    """No-op depart handler paired with ``nodes.SkipNode`` visitors."""
    return None


class SecopsHtmlPostTransform(SphinxPostTransform):
    """Wrap ``doxtr-secops-table`` nodes in interactive filter/sort containers."""

    default_priority = 450
    builders = ("html", "dirhtml", "singlehtml", "readthedocs")

    def run(self, **kwargs: Any) -> None:
        for table_node in list(self.document.findall(nodes.table)):
            if "doxtr-secops-table" not in table_node.get("classes", []):
                continue
            if table_node.get("_doxtr_secops_html_done"):
                continue
            table_node["_doxtr_secops_html_done"] = True

            meta: Dict[str, Any] = table_node.get("doxtr_secops_meta") or {}
            interactive = meta.get("interactive", True)
            table_id = str(meta.get("table_id", "secops-table"))
            body_count = int(meta.get("body_count", 0))
            scope = str(meta.get("scope") or "default")
            facets = str(meta.get("facets") or "")
            row_facets = meta.get("row_facets") or []

            if not interactive:
                scroll = nodes.container(classes=["doxtr-secops-scroll", "doxtr-scroll-region"])
                parent = table_node.parent
                if parent is not None:
                    idx = parent.index(table_node)
                    parent[idx] = scroll
                    scroll += table_node
                continue

            container = nodes.container(
                classes=["doxtr-secops-container", "doxtr-secops-sortable", "doxtr-secops-filterable"],
                ids=[f"secops-{table_id}"],
            )
            local_bar_html = ""
            if facets:
                local_bar_html = (
                    f'<div class="doxtr-secops-filter-bar doxtr-secops-filter-bar-local" '
                    f'data-secops-scope="{html.escape(scope, quote=True)}" '
                    f'data-secops-local="1" '
                    f'data-secops-facets="{html.escape(facets, quote=True)}"></div>'
                )
            safe_meta_json = json.dumps(row_facets, separators=(",", ":")).replace("</", "<\\/")
            toolbar = (
                f"{local_bar_html}"
                f'<div class="doxtr-secops-toolbar" data-secops-scope="{html.escape(scope, quote=True)}">'
                '<div class="doxtr-secops-filter-wrap">'
                '<label class="doxtr-secops-filter-label">'
                '<span class="doxtr-secops-sr-only">Filter findings</span>'
                '<input type="search" class="doxtr-secops-filter-input" '
                'placeholder="Filter findings (use !term to exclude)..." '
                'aria-label="Filter findings" />'
                "</label>"
                f'<span class="doxtr-secops-count" aria-live="polite">{body_count} rows</span>'
                "</div>"
                "</div>"
                f'<script type="application/json" class="doxtr-secops-row-meta">{safe_meta_json}</script>'
            )
            container += nodes.raw("", toolbar, format="html")

            scroll = nodes.container(classes=["doxtr-secops-scroll", "doxtr-scroll-region"])
            parent = table_node.parent
            if parent is not None:
                idx = parent.index(table_node)
                parent[idx] = container
                scroll += table_node
                container += scroll
