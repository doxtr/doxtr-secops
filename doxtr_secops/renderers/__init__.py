"""Rendering backends for ``doxtr-secops`` (tables, matrices, summaries, timelines)."""

from __future__ import annotations

from .summary import build_summary_docutils_nodes, render_summary_html, render_summary_latex
from .table import build_matrix_nodes, build_table_nodes
from .timeline import (
    build_roadmap_puml_nodes,
    build_timeline_docutils_nodes,
    can_use_roadmap_plantuml,
    render_timeline_latex,
    render_timeline_svg,
)

__all__ = [
    "build_matrix_nodes",
    "build_roadmap_puml_nodes",
    "build_summary_docutils_nodes",
    "build_table_nodes",
    "build_timeline_docutils_nodes",
    "can_use_roadmap_plantuml",
    "render_summary_html",
    "render_summary_latex",
    "render_timeline_latex",
    "render_timeline_svg",
]
