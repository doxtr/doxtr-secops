"""Confluence PostTransform keeping Storage XHTML clean for ``doxtr-secops``."""

from __future__ import annotations

from typing import Any

from docutils import nodes
from sphinx.transforms.post_transforms import SphinxPostTransform

from ..nodes import secops_summary_node, secops_timeline_svg_node
from ..renderers.summary import build_summary_docutils_nodes
from ..renderers.timeline import build_timeline_docutils_nodes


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


class SecopsConfluencePostTransform(SphinxPostTransform):
    """Convert secops tables and custom nodes to clean Confluence docutils nodes."""

    default_priority = 450
    builders = ("confluence", "singleconfluence")

    def run(self, **kwargs: Any) -> None:
        for table_node in list(self.document.findall(nodes.table)):
            if "doxtr-secops-table" not in table_node.get("classes", []):
                continue
            if table_node.get("_doxtr_secops_conf_done"):
                continue
            table_node["_doxtr_secops_conf_done"] = True
            _downgrade_xlink_nodes(table_node)

        for sum_node in list(self.document.findall(secops_summary_node)):
            replacement = build_summary_docutils_nodes(
                sum_node["metrics"],
                title=sum_node.get("title", ""),
            )
            sum_node.replace_self(replacement)

        for tl_node in list(self.document.findall(secops_timeline_svg_node)):
            replacement = build_timeline_docutils_nodes(
                tl_node["exposures"],
                group_by=tl_node.get("group_by", "team"),
                title=tl_node.get("title", "Security Remediation Timeline"),
            )
            tl_node.replace_self(replacement)
