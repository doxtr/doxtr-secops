"""HTML PostTransform and custom node visitors for ``doxtr-secops``."""

from __future__ import annotations

from typing import Any, Dict

from docutils import nodes
from sphinx.transforms.post_transforms import SphinxPostTransform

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
            toolbar = (
                '<div class="doxtr-secops-toolbar">'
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
            )
            container += nodes.raw("", toolbar, format="html")

            scroll = nodes.container(classes=["doxtr-secops-scroll", "doxtr-scroll-region"])
            parent = table_node.parent
            if parent is not None:
                idx = parent.index(table_node)
                parent[idx] = container
                scroll += table_node
                container += scroll
