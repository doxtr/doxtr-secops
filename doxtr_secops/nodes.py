"""Custom docutils nodes for ``doxtr-secops`` summary, health, filter-bar, and timeline views."""

from __future__ import annotations

from docutils import nodes


class secops_summary_node(nodes.General, nodes.Element):
    """Node carrying structured :class:`SummaryMetrics` for builder-native rendering."""


class secops_timeline_svg_node(nodes.General, nodes.Element):
    """Node carrying exposure timeline data for native inline SVG / LaTeX / Confluence rendering."""


class secops_app_health_node(nodes.General, nodes.Element):
    """Node carrying per-target :class:`TargetHealth` summaries for builder-native rendering."""


class secops_filter_bar_node(nodes.General, nodes.Element):
    """Node emitting a scoped offline SAFe cascading pill filter bar in HTML builds."""


class secops_active_findings_node(nodes.General, nodes.Element):
    """Node carrying grouped active-finding roll-ups for HTML/EPUB/LaTeX/Confluence dashboards."""
