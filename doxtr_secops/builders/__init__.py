"""Builder-specific Sphinx post-transforms and node visitors for ``doxtr-secops``."""

from __future__ import annotations

from .confluence import SecopsConfluencePostTransform
from .epub import (
    SecopsEpubPostTransform,
    visit_secops_active_findings_epub,
    visit_secops_app_health_epub,
    visit_secops_summary_epub,
    visit_secops_timeline_svg_epub,
)
from .html import (
    SecopsHtmlPostTransform,
    depart_secops_noop,
    visit_secops_active_findings_html,
    visit_secops_app_health_html,
    visit_secops_filter_bar_html,
    visit_secops_filter_bar_noop,
    visit_secops_summary_html,
    visit_secops_timeline_svg_html,
)
from .latex import (
    SecopsLatexPostTransform,
    register_latex_preamble,
    visit_secops_active_findings_latex,
    visit_secops_app_health_latex,
    visit_secops_summary_latex,
    visit_secops_timeline_svg_latex,
)

__all__ = [
    "SecopsConfluencePostTransform",
    "SecopsEpubPostTransform",
    "SecopsHtmlPostTransform",
    "SecopsLatexPostTransform",
    "depart_secops_noop",
    "register_latex_preamble",
    "visit_secops_active_findings_epub",
    "visit_secops_active_findings_html",
    "visit_secops_active_findings_latex",
    "visit_secops_app_health_epub",
    "visit_secops_app_health_html",
    "visit_secops_app_health_latex",
    "visit_secops_filter_bar_html",
    "visit_secops_filter_bar_noop",
    "visit_secops_summary_epub",
    "visit_secops_summary_html",
    "visit_secops_summary_latex",
    "visit_secops_timeline_svg_epub",
    "visit_secops_timeline_svg_html",
    "visit_secops_timeline_svg_latex",
]
