"""EPUB PostTransform and strict XHTML5 node visitors for ``doxtr-secops``."""

from __future__ import annotations

from typing import Any

from docutils import nodes
from sphinx.transforms.post_transforms import SphinxPostTransform

from ..nodes import secops_filter_bar_node
from ..renderers.findings import render_active_findings_html
from ..renderers.health import render_app_health_html
from ..renderers.summary import render_summary_html
from ..renderers.timeline import render_timeline_svg
from ..theme_adapter import is_theme_core_active, resolve_palette_context


def _should_use_css_vars(config: Any) -> bool:
    if not is_theme_core_active(config):
        return False
    scheme = str(getattr(config, "doxtr_color_scheme", "auto") or "auto").strip().lower()
    dark_forced = scheme == "dark" or bool(getattr(config, "doxtr_dark_mode", False))
    return scheme == "auto" and not dark_forced


def visit_secops_summary_epub(visitor: Any, node: nodes.Node) -> None:
    """Render ``secops_summary_node`` as static, XML-valid XHTML5 for EPUB."""
    config = getattr(getattr(visitor, "builder", None), "config", None)
    palette_ctx = resolve_palette_context(config)
    markup = render_summary_html(
        node["metrics"],
        palette_ctx,
        title=node.get("title", ""),
        epub=True,
        use_css_vars=_should_use_css_vars(config),
    )
    visitor.body.append(markup)
    raise nodes.SkipNode


def visit_secops_timeline_svg_epub(visitor: Any, node: nodes.Node) -> None:
    """Render ``secops_timeline_svg_node`` as static, XML-valid XHTML5 SVG for EPUB."""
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
        epub=True,
        use_css_vars=_should_use_css_vars(config),
        taxonomy=node.get("taxonomy"),
    )
    visitor.body.append(markup)
    raise nodes.SkipNode


def visit_secops_app_health_epub(visitor: Any, node: nodes.Node) -> None:
    """Render ``secops_app_health_node`` as static, XML-valid XHTML5 for EPUB."""
    config = getattr(getattr(visitor, "builder", None), "config", None)
    palette_ctx = resolve_palette_context(config)
    markup = render_app_health_html(
        node["health_items"],
        palette_ctx,
        title=node.get("title", ""),
        epub=True,
        use_css_vars=_should_use_css_vars(config),
        scope=node.get("scope", "default"),
    )
    visitor.body.append(markup)
    raise nodes.SkipNode


def visit_secops_active_findings_epub(visitor: Any, node: nodes.Node) -> None:
    """Render ``secops_active_findings_node`` as static XML-valid XHTML5 for EPUB."""
    config = getattr(getattr(visitor, "builder", None), "config", None)
    palette_ctx = resolve_palette_context(config)
    markup = render_active_findings_html(
        node["findings"],
        palette_ctx,
        group_by=node.get("group_by", "type-kev"),
        title=node.get("title", ""),
        item_urls=node.get("item_urls"),
        epub=True,
        use_css_vars=_should_use_css_vars(config),
        scope=node.get("scope", "default"),
        interactive=False,
    )
    visitor.body.append(markup)
    raise nodes.SkipNode


class SecopsEpubPostTransform(SphinxPostTransform):
    """Ensure ``doxtr-secops-table`` renders cleanly in static EPUB builds without JS."""

    default_priority = 450
    builders = ("epub", "epub3")

    def run(self, **kwargs: Any) -> None:
        for fbar_node in list(self.document.findall(secops_filter_bar_node)):
            if fbar_node.parent is not None:
                fbar_node.parent.remove(fbar_node)
        for table_node in list(self.document.findall(nodes.table)):
            if "doxtr-secops-table" not in table_node.get("classes", []):
                continue
            table_node["_doxtr_secops_epub_done"] = True
