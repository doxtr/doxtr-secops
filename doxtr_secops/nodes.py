"""Custom docutils nodes for ``doxtr-secops`` summary and SVG timeline views."""

from __future__ import annotations

from docutils import nodes


class secops_summary_node(nodes.General, nodes.Element):
    """Node carrying structured :class:`SummaryMetrics` for builder-native rendering."""


class secops_timeline_svg_node(nodes.General, nodes.Element):
    """Node carrying exposure timeline data for native inline SVG / LaTeX / Confluence rendering."""
