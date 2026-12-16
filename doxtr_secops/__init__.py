"""Sphinx extension entry point for ``doxtr-secops``."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any, Dict

from docutils import nodes
from sphinx.util import logging

from doxtr_data_core import add_config_value_if_missing

from .builders import (
    SecopsConfluencePostTransform,
    SecopsEpubPostTransform,
    SecopsHtmlPostTransform,
    SecopsLatexPostTransform,
    depart_secops_noop,
    register_latex_preamble,
    visit_secops_active_findings_epub,
    visit_secops_active_findings_html,
    visit_secops_active_findings_latex,
    visit_secops_app_health_epub,
    visit_secops_app_health_html,
    visit_secops_app_health_latex,
    visit_secops_filter_bar_html,
    visit_secops_filter_bar_noop,
    visit_secops_summary_epub,
    visit_secops_summary_html,
    visit_secops_summary_latex,
    visit_secops_timeline_svg_epub,
    visit_secops_timeline_svg_html,
    visit_secops_timeline_svg_latex,
)
from .directives import (
    SecopsActiveFindingsDirective,
    SecopsAppHealthDirective,
    SecopsFilterBarDirective,
    SecopsMatrixDirective,
    SecopsSummaryDirective,
    SecopsTableDirective,
    SecopsTimelineDirective,
    SecopsTopActionsDirective,
    SecopsViewDirective,
    secops_role,
)
from .links import DEFAULT_CVE_URL_TEMPLATE
from .nodes import (
    secops_active_findings_node,
    secops_app_health_node,
    secops_filter_bar_node,
    secops_summary_node,
    secops_timeline_svg_node,
)
from .renderers.findings import build_active_findings_docutils_nodes
from .renderers.health import build_app_health_docutils_nodes
from .renderers.summary import build_summary_docutils_nodes
from .renderers.timeline import build_timeline_docutils_nodes

__version__ = "0.5.1"

logger = logging.getLogger(__name__)


def _autoload_theme_core(app: Any) -> None:
    if not getattr(app.config, "doxtr_secops_autoload_theme_core", True):
        return
    if importlib.util.find_spec("doxtr_theme_core") is None:
        return
    try:
        app.setup_extension("doxtr_theme_core")
    except Exception as exc:  # pragma: no cover
        logger.debug("[doxtr-secops] could not auto-load doxtr_theme_core: %s", exc)


def _register_static_assets(app: Any) -> None:
    builder = getattr(app, "builder", None)
    bname = getattr(builder, "name", "") if builder else ""
    bfmt = getattr(builder, "format", "") if builder else ""

    static_dir = str((Path(__file__).resolve().parent / "static"))
    if hasattr(app.config, "html_static_path"):
        if static_dir not in app.config.html_static_path:
            app.config.html_static_path.append(static_dir)

    if bfmt == "html" or bname in ("html", "dirhtml", "singlehtml", "readthedocs", "epub", "epub3"):
        app.add_css_file("secops.css")

    if bname in ("html", "dirhtml", "singlehtml", "readthedocs"):
        app.add_js_file("secops.js")


def _reset_build_state(app: Any) -> None:
    env = getattr(app, "env", None)
    if env is not None:
        env._doxtr_secops_cache = {}
        env._doxtr_secops_warned = set()


def _visit_summary_text(visitor: Any, node: nodes.Node) -> None:
    lines = [f"[{node.get('title', 'Secops Summary')}]"]
    metrics = node["metrics"]
    ov = metrics.overall
    lines.append(
        f"Total: {ov.total}, Open: {ov.open_count}, Closed: {ov.closed_count}, "
        f"Overdue: {ov.overdue_count}, Mean TTF: {ov.ttf_avg_days}"
    )
    visitor.add_text("\n".join(lines) + "\n")
    raise nodes.SkipNode


def _visit_timeline_text(visitor: Any, node: nodes.Node) -> None:
    _ = build_timeline_docutils_nodes(
        node["exposures"],
        group_by=node.get("group_by", "team"),
        title=node.get("title", "Security Remediation Timeline"),
        taxonomy=node.get("taxonomy"),
    )
    visitor.add_text(f"[{node.get('title', 'Security Remediation Timeline')}: {len(node['exposures'])} items]\n")
    raise nodes.SkipNode


def _visit_app_health_text(visitor: Any, node: nodes.Node) -> None:
    items = node["health_items"]
    lines = [f"[{node.get('title') or 'Application Health'} ({len(items)} targets)]"]
    for h in items:
        lines.append(f"- {h.target_name} ({h.target_id}): Score {h.max_score}, {h.posture_summary}")
    visitor.add_text("\n".join(lines) + "\n")
    raise nodes.SkipNode


def _visit_active_findings_text(visitor: Any, node: nodes.Node) -> None:
    items = node["findings"]
    lines = [f"[{node.get('title') or 'Active Findings'} ({len(items)} items)]"]
    for f in items:
        lines.append(
            f"- {f.item.item_id} [{f.category}] Score {f.max_score} ({f.work_state}): "
            f"{f.closed_count}/{f.total_targets} closed"
        )
    visitor.add_text("\n".join(lines) + "\n")
    raise nodes.SkipNode


def _visit_noop_other(visitor: Any, node: nodes.Node) -> None:
    _ = (build_summary_docutils_nodes, build_app_health_docutils_nodes, build_active_findings_docutils_nodes)  # keeps symbols imported cleanly
    raise nodes.SkipNode


def setup(app: Any) -> Dict[str, Any]:
    """Sphinx extension entry point for ``doxtr_secops``."""
    try:
        app.setup_extension("doxtr_data_core")
    except Exception as exc:  # pragma: no cover
        logger.debug("[doxtr-secops] could not setup doxtr_data_core: %s", exc)

    add_config_value_if_missing(app, "doxtr_secops_config", None, "env")
    add_config_value_if_missing(app, "doxtr_secops_source", None, "env")
    add_config_value_if_missing(app, "doxtr_secops_targets", None, "env")
    add_config_value_if_missing(app, "doxtr_secops_items", None, "env")
    add_config_value_if_missing(app, "doxtr_secops_remediations", None, "env")
    add_config_value_if_missing(app, "doxtr_secops_strict", False, "env", types=(bool,))
    add_config_value_if_missing(app, "doxtr_secops_fail_on", [], "env", types=(list, tuple))
    add_config_value_if_missing(app, "doxtr_secops_grace_days", 14, "env", types=(int,))
    add_config_value_if_missing(app, "doxtr_secops_today", None, "env")
    add_config_value_if_missing(
        app,
        "doxtr_secops_cve_url_template",
        DEFAULT_CVE_URL_TEMPLATE,
        "env",
        types=(str,),
    )
    add_config_value_if_missing(app, "doxtr_secops_ticket_url_template", "", "env", types=(str,))
    add_config_value_if_missing(app, "doxtr_secops_interactive", True, "env", types=(bool,))
    add_config_value_if_missing(app, "doxtr_secops_timeline_renderer", "auto", "env", types=(str,))
    add_config_value_if_missing(app, "doxtr_secops_period_calendars", {}, "env", types=(dict,))
    add_config_value_if_missing(app, "doxtr_secops_period_calendars_options", {}, "env", types=(dict,))
    add_config_value_if_missing(app, "doxtr_secops_period_resolver_hooks", [], "env", types=(list, tuple))
    add_config_value_if_missing(app, "doxtr_secops_business_days", None, "env")
    add_config_value_if_missing(app, "doxtr_secops_query_functions", {}, "env", types=(dict,))
    add_config_value_if_missing(app, "doxtr_secops_criticality_map", {}, "env", types=(dict,))
    add_config_value_if_missing(app, "doxtr_secops_environment_map", {}, "env", types=(dict,))
    add_config_value_if_missing(app, "doxtr_secops_data_classification_map", {}, "env", types=(dict,))
    add_config_value_if_missing(app, "doxtr_secops_priority_map", {}, "env", types=(dict,))
    add_config_value_if_missing(app, "doxtr_secops_priority_weights", {}, "env", types=(dict,))
    add_config_value_if_missing(app, "doxtr_secops_autoload_theme_core", True, "env", types=(bool,))
    add_config_value_if_missing(app, "doxtr_secops_use_theme_core", "auto", "env")
    add_config_value_if_missing(app, "doxtr_secops_confluence_svg", "auto", "env")

    _autoload_theme_core(app)

    app.add_node(
        secops_summary_node,
        html=(visit_secops_summary_html, depart_secops_noop),
        latex=(visit_secops_summary_latex, depart_secops_noop),
        epub=(visit_secops_summary_epub, depart_secops_noop),
        text=(_visit_summary_text, depart_secops_noop),
        man=(_visit_noop_other, depart_secops_noop),
        texinfo=(_visit_noop_other, depart_secops_noop),
    )
    app.add_node(
        secops_timeline_svg_node,
        html=(visit_secops_timeline_svg_html, depart_secops_noop),
        latex=(visit_secops_timeline_svg_latex, depart_secops_noop),
        epub=(visit_secops_timeline_svg_epub, depart_secops_noop),
        text=(_visit_timeline_text, depart_secops_noop),
        man=(_visit_noop_other, depart_secops_noop),
        texinfo=(_visit_noop_other, depart_secops_noop),
    )
    app.add_node(
        secops_app_health_node,
        html=(visit_secops_app_health_html, depart_secops_noop),
        latex=(visit_secops_app_health_latex, depart_secops_noop),
        epub=(visit_secops_app_health_epub, depart_secops_noop),
        text=(_visit_app_health_text, depart_secops_noop),
        man=(_visit_noop_other, depart_secops_noop),
        texinfo=(_visit_noop_other, depart_secops_noop),
    )
    app.add_node(
        secops_filter_bar_node,
        html=(visit_secops_filter_bar_html, depart_secops_noop),
        latex=(visit_secops_filter_bar_noop, depart_secops_noop),
        epub=(visit_secops_filter_bar_noop, depart_secops_noop),
        text=(visit_secops_filter_bar_noop, depart_secops_noop),
        man=(visit_secops_filter_bar_noop, depart_secops_noop),
        texinfo=(visit_secops_filter_bar_noop, depart_secops_noop),
    )
    app.add_node(
        secops_active_findings_node,
        html=(visit_secops_active_findings_html, depart_secops_noop),
        latex=(visit_secops_active_findings_latex, depart_secops_noop),
        epub=(visit_secops_active_findings_epub, depart_secops_noop),
        text=(_visit_active_findings_text, depart_secops_noop),
        man=(_visit_noop_other, depart_secops_noop),
        texinfo=(_visit_noop_other, depart_secops_noop),
    )

    app.add_directive("secops-view", SecopsViewDirective)
    app.add_directive("secops-table", SecopsTableDirective)
    app.add_directive("secops-matrix", SecopsMatrixDirective)
    app.add_directive("secops-summary", SecopsSummaryDirective)
    app.add_directive("secops-timeline", SecopsTimelineDirective)
    app.add_directive("secops-top-actions", SecopsTopActionsDirective)
    app.add_directive("secops-app-health", SecopsAppHealthDirective)
    app.add_directive("secops-filter-bar", SecopsFilterBarDirective)
    app.add_directive("secops-active-findings", SecopsActiveFindingsDirective)
    app.add_role("secops", secops_role)

    app.add_post_transform(SecopsHtmlPostTransform)
    app.add_post_transform(SecopsLatexPostTransform)
    app.add_post_transform(SecopsEpubPostTransform)
    app.add_post_transform(SecopsConfluencePostTransform)

    app.connect("config-inited", register_latex_preamble, priority=920)
    app.connect("builder-inited", _reset_build_state)
    app.connect("builder-inited", _register_static_assets)

    return {
        "version": __version__,
        "parallel_read_safe": True,
        "parallel_write_safe": True,
    }
