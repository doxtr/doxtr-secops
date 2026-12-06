"""Tests for table, matrix, summary (HTML/SVG, EPUB XHTML, LaTeX), and timeline renderers."""

from __future__ import annotations

import datetime
import xml.etree.ElementTree as ET
from pathlib import Path

from doxtr_secops.engine import build_dataset, compute_summary_metrics
from doxtr_secops.links import SecopsLinkResolver
from doxtr_secops.loader import load_secops_tables
from doxtr_secops.renderers.summary import (
    build_summary_docutils_nodes,
    render_summary_html,
    render_summary_latex,
)
from doxtr_secops.renderers.table import build_matrix_nodes, build_table_nodes
from doxtr_secops.renderers.timeline import (
    build_timeline_docutils_nodes,
    render_timeline_latex,
    render_timeline_svg,
)
from doxtr_secops.theme_adapter import resolve_palette_context


def _sample_dataset(tmp_path: Path):
    d = tmp_path / "secops"
    d.mkdir()
    (d / "targets.csv").write_text(
        "target_id,target_name,team,environment,components\n"
        "t-gw,Customer Gateway,Edge & Routing,prod,nginx:1.25.3\n"
        "t-lab,Homelab Reverse Proxy,Homelab,homelab,nginx:1.24.0\n",
        encoding="utf-8",
    )
    (d / "items.csv").write_text(
        "item_id,item_type,title,severity,affected_components,affected_versions,raised_at,due_date,kev\n"
        "CVE-2026-1234,cve,nginx 100% RCE_bug,critical,nginx,<1.25.4,2026-10-01,2026-10-15,true\n",
        encoding="utf-8",
    )
    (d / "remediations.csv").write_text(
        "item_id,target_id,component,status,started_at,resolved_at,planned_pi,ticket\n"
        "CVE-2026-1234,t-gw,nginx,patched,2026-10-02,2026-10-06,,SEC-42\n",
        encoding="utf-8",
    )
    loaded = load_secops_tables(d)
    return build_dataset(loaded, today=datetime.date(2026, 10, 20))


def test_table_and_matrix_nodes(tmp_path: Path):
    ds = _sample_dataset(tmp_path)
    resolver = SecopsLinkResolver(ticket_url_template="https://jira.example.com/browse/{ticket}")

    tbl_nodes = build_table_nodes(
        ds.exposures,
        group_by="team",
        columns="Item,Severity,Target,Status,TTF (d),Ticket,CVEs",
        link_resolver=resolver,
        title="Findings",
    )
    assert any(n.tagname == "table" for n in tbl_nodes)
    assert any(n.tagname == "rubric" for n in tbl_nodes)

    mat_nodes = build_matrix_nodes(ds.exposures, link_resolver=resolver, caption="Exposure Matrix")
    assert len(mat_nodes) == 1
    assert "doxtr-secops-matrix" in mat_nodes[0]["classes"]


def test_summary_and_timeline_outputs_are_xml_and_latex_safe(tmp_path: Path):
    ds = _sample_dataset(tmp_path)
    metrics = compute_summary_metrics(ds.exposures, group_by="team")
    pal_ctx = resolve_palette_context(object())

    # EPUB XHTML5 strict XML parse check (both static hex and CSS-var adaptive)
    epub_summary = render_summary_html(metrics, pal_ctx, title="Summary & Posture", epub=True)
    ET.fromstring(epub_summary)
    assert 'style="background:' in epub_summary

    epub_auto_summary = render_summary_html(
        metrics, pal_ctx, title="Summary & Posture", epub=True, use_css_vars=True
    )
    ET.fromstring(epub_auto_summary)
    assert "var(--dd-text" in epub_auto_summary
    assert 'style="background:' not in epub_auto_summary

    epub_tl = render_timeline_svg(
        ds.exposures,
        group_by="team",
        title="Timeline & PIs",
        period_entries=[("PI-2026-Q4", datetime.date(2026, 10, 1), datetime.date(2026, 12, 31), "PI")],
        palette_ctx=pal_ctx,
        today=datetime.date(2026, 10, 20),
        epub=True,
    )
    ET.fromstring(epub_tl)

    html_tl = render_timeline_svg(
        ds.exposures,
        group_by="team",
        title="Timeline & PIs",
        period_entries=[("PI-2026-Q4", datetime.date(2026, 10, 1), datetime.date(2026, 12, 31), "PI")],
        palette_ctx=pal_ctx,
        today=datetime.date(2026, 10, 20),
        epub=False,
    )
    assert "var(--dd-surface" in html_tl
    assert "doxtr-secops-swatch-closed" in html_tl

    # LaTeX special character escaping check
    latex_sum = render_summary_latex(metrics, pal_ctx, title="100% Edge & Test")
    assert r"Edge \& Routing" in latex_sum
    assert r"100\%" in latex_sum

    latex_tl = render_timeline_latex(ds.exposures, title="Timeline_100%")
    assert r"Timeline\_100\%" in latex_tl

    # Docutils fallback checks
    assert len(build_summary_docutils_nodes(metrics, title="Doc Summary")) == 3
    assert len(build_timeline_docutils_nodes(ds.exposures, title="Doc Timeline")) == 2
