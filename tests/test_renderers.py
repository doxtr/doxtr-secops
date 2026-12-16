"""Tests for table, matrix, summary (HTML/SVG, EPUB XHTML, LaTeX), and timeline renderers."""

from __future__ import annotations

import datetime
import xml.etree.ElementTree as ET
from pathlib import Path

from doxtr_secops.engine import (
    build_dataset,
    compute_summary_metrics,
    compute_target_health,
    compute_top_actions_per_team,
)
from doxtr_secops.links import SecopsLinkResolver
from doxtr_secops.loader import load_secops_tables
from doxtr_secops.renderers.health import (
    build_app_health_docutils_nodes,
    render_app_health_html,
    render_app_health_latex,
)
from doxtr_secops.renderers.summary import (
    build_summary_docutils_nodes,
    render_summary_html,
    render_summary_latex,
)
from doxtr_secops.renderers.table import build_matrix_nodes, build_table_nodes, build_top_actions_nodes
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
        "target_id,target_name,team,value_stream,art,environment,exposure,components,criticality\n"
        "t-gw,Customer Gateway,Edge & Routing,Digital Commerce,Platform ART,prod,internet;intranet,nginx:1.25.3,CR0\n"
        "t-lab,Homelab Reverse Proxy,Homelab,,,homelab,intranet,nginx:1.24.0,CR2\n",
        encoding="utf-8",
    )
    (d / "items.csv").write_text(
        "item_id,item_type,title,severity,affected_components,affected_versions,raised_at,due_date,kev\n"
        "CVE-2026-1234,cve,nginx 100% RCE_bug,critical,nginx,<1.25.4,2026-10-01,2026-10-15,true\n"
        "INC-001,incident,Active webhook failure,high,,,,2026-10-18,,false\n",
        encoding="utf-8",
    )
    (d / "remediations.csv").write_text(
        "item_id,target_id,component,status,started_at,resolved_at,planned_pi,ticket\n"
        "CVE-2026-1234,t-gw,nginx,patched,2026-10-02,2026-10-06,,SEC-42\n"
        "INC-001,t-gw,,in_progress,2026-10-18,,,SEC-99\n",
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
        columns="Value Stream,ART,Item,Priority,Score,Priority Drivers,Signals,Severity,Target,Exposure,Internet,Criticality,Data Class,Auth,Compliance,Exploit,Control,Reachability,Status,TTF (d),Ticket,CVEs",
        link_resolver=resolver,
        title="Findings",
    )
    assert any(n.tagname == "table" for n in tbl_nodes)
    assert any(n.tagname == "rubric" for n in tbl_nodes)
    rendered_txt = "\n".join(n.astext() for n in tbl_nodes)
    assert "[BRIDGE]" in rendered_txt
    assert "[ACTIVE INCIDENT]" in rendered_txt
    assert "critical (CR0)" in rendered_txt
    assert "Platform ART" in rendered_txt

    top_nodes = build_top_actions_nodes(ds.exposures, top_n=2, link_resolver=resolver, title="Top Actions")
    assert any(n.tagname == "table" for n in top_nodes)
    top_txt = "\n".join(n.astext() for n in top_nodes)
    assert "#1" in top_txt
    assert "INC-001" in top_txt

    top_groups = compute_top_actions_per_team(ds.exposures, top_n=1)
    assert len(top_groups) == 2

    health_items = compute_target_health(ds.exposures, targets=list(ds.targets.values()))
    assert len(health_items) == 2
    pal_ctx = resolve_palette_context(object())
    health_html = render_app_health_html(health_items, pal_ctx, title="App Health")
    assert "doxtr-secops-health-card" in health_html
    assert "1 Active Incident" in health_html
    health_epub = render_app_health_html(health_items, pal_ctx, title="App Health", epub=True)
    ET.fromstring(health_epub)
    health_tex = render_app_health_latex(health_items, pal_ctx, title="App Health 100%")
    assert r"\begin{tikzpicture}" in health_tex
    assert r"App Health 100\%" in health_tex
    assert len(build_app_health_docutils_nodes(health_items, title="Health")) == 2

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

    # LaTeX boxed TikZ dashboard + special character escaping check
    latex_sum = render_summary_latex(metrics, pal_ctx, title="100% Edge & Test")
    assert r"Edge \& Routing" in latex_sum
    assert r"100\%" in latex_sum
    assert r"\begin{tikzpicture}" in latex_sum
    assert "ddSecopsSurface" in latex_sum
    assert "ddSecopsTrack" in latex_sum
    assert "ddSecopsBorder" in latex_sum
    assert "TOTAL EXPOSURES" in latex_sum
    assert "MEAN / MEDIAN TTF" in latex_sum
    assert "Open vs. Closed by Group" in latex_sum
    assert "Time-to-Fix (Days)" in latex_sum
    assert "Active mean" in latex_sum
    assert "open KEV" in latex_sum

    latex_tl = render_timeline_latex(
        ds.exposures,
        title="Timeline_100%",
        period_entries=[
            ("PI-2026-Q4", datetime.date(2026, 10, 1), datetime.date(2026, 12, 31), "PI"),
            ("PI-2026-Q4", datetime.date(2026, 10, 1), datetime.date(2026, 12, 31), "PI"),
        ],
        today=datetime.date(2026, 10, 20),
    )
    assert r"Timeline\_100\%" in latex_tl
    assert r"\begin{tikzpicture}" in latex_tl
    assert "ddSecopsSurface" in latex_tl
    assert "ddSecopsTrack" in latex_tl
    assert "ddSecopsDanger" in latex_tl
    assert "Today (2026-10-20)" in latex_tl
    assert latex_tl.count("PI-2026-Q4") == 1
    for legend_lbl in ("Closed", "In Progress", "Unpatched", "Overdue"):
        assert legend_lbl in latex_tl

    # Empty exposures and SVG deduplication checks
    empty_tl = render_timeline_latex([], title="Empty Timeline")
    assert r"\begin{tikzpicture}" in empty_tl
    assert "No security findings matched" in empty_tl

    dup_svg = render_timeline_svg(
        ds.exposures,
        group_by="team",
        title="Dedup Bands",
        period_entries=[
            ("PI-2026-Q4", datetime.date(2026, 10, 1), datetime.date(2026, 12, 31), "PI"),
            ("PI-2026-Q4", datetime.date(2026, 10, 1), datetime.date(2026, 12, 31), "PI"),
        ],
        palette_ctx=pal_ctx,
        today=datetime.date(2026, 10, 20),
        epub=False,
    )
    assert dup_svg.count(">PI-2026-Q4</text>") == 1

    # Multi-page chunking (> 28 rows splits into multiple tikzpicture cards)
    many_exps = ds.exposures * 18
    chunked_tl = render_timeline_latex(many_exps, title="Large Timeline", today=datetime.date(2026, 10, 20))
    assert chunked_tl.count(r"\begin{tikzpicture}") >= 2
    assert "Large Timeline (cont.)" in chunked_tl

    # Docutils fallback checks
    assert len(build_summary_docutils_nodes(metrics, title="Doc Summary")) == 3
    assert len(build_timeline_docutils_nodes(ds.exposures, title="Doc Timeline")) == 2


def test_summary_dashboard_latex_edge_cases():
    from doxtr_secops.model import GroupMetrics, SummaryMetrics
    from doxtr_secops.renderers.summary import render_summary_dashboard_latex

    pal_ctx = resolve_palette_context(object())

    # Open-only groups (no closed TTF -> single chart panel, --- fallback)
    metrics_no_ttf = SummaryMetrics(
        overall=GroupMetrics(
            name="overall",
            total=2,
            open_count=2,
            closed_count=0,
            implied_count=1,
            overdue_count=1,
            unplanned_count=2,
            kev_open_count=1,
        ),
        groups=[
            GroupMetrics(
                name="Platform",
                total=2,
                open_count=2,
                closed_count=0,
                implied_count=1,
                overdue_count=1,
                unplanned_count=2,
            )
        ],
        group_by="team",
    )
    tex_single = render_summary_dashboard_latex(metrics_no_ttf, pal_ctx, title="No TTF")
    assert "Open vs. Closed by Group" in tex_single
    assert "Time-to-Fix (Days)" not in tex_single
    assert "--- / ---" in tex_single

    # Empty groups -> KPI cards only, no chart picture
    metrics_empty = SummaryMetrics(
        overall=GroupMetrics(name="overall", total=0, open_count=0, closed_count=0),
        groups=[],
        group_by="team",
    )
    tex_empty = render_summary_dashboard_latex(metrics_empty, pal_ctx)
    assert tex_empty.count(r"\begin{tikzpicture}") == 1

    # Theme track fallback differs from surface when surface_alt == surface
    class _Cfg:
        extensions = ["doxtr_theme_core"]
        doxtr_resolved_semantic_palette = {
            "surface": "#F8FAFC",
            "surface_alt": "#F8FAFC",
            "border": "#CBD5E1",
        }

    ctx = resolve_palette_context(_Cfg())
    assert ctx["track"] != "#F8FAFC"


def test_secops_html_auto_dual_plantuml_and_wcag_svg_color(tmp_path):
    from types import SimpleNamespace
    from docutils import nodes
    import sphinxcontrib.plantuml as scp
    from doxtr_secops.renderers.summary import _svg_color
    from doxtr_secops.renderers.timeline import build_roadmap_puml_nodes, render_timeline_svg
    from doxtr_theme_core import get_contrast_ratio

    # 1. Concrete non-CSS-var colors in summary.py enforce WCAG contrast
    bad_palette = {"page": "#101820", "text": "#202020", "text_muted": "#252525", "primary": "#111111"}
    adj_text = _svg_color(bad_palette, "text", "#000000", use_css_vars=False)
    assert get_contrast_ratio(adj_text, "#101820") >= 4.5
    adj_pri = _svg_color(bad_palette, "primary", "#183060", use_css_vars=False)
    assert get_contrast_ratio(adj_pri, "#101820") >= 3.0

    # 2. render_timeline_svg preserves opaque card frame surface background
    ds = _sample_dataset(tmp_path)
    assert ds.exposures
    pal_ctx = resolve_palette_context(object())
    svg_html = render_timeline_svg(ds.exposures, palette_ctx=pal_ctx, use_css_vars=False)
    assert 'class="doxtr-secops-timeline-wrap"' in svg_html
    assert pal_ctx["palette"]["surface"] in svg_html  # opaque card surface preserved

    # 3. HTML auto emits dual PlantUML nodes marked _doxtr_image_themed inside single figure
    config = SimpleNamespace(
        extensions=["doxtr_theme_core", "doxtr_html_layout_core", "doxtr_roadmap", "sphinxcontrib.plantuml"],
        doxtr_color_scheme="auto",
        doxtr_dark_mode=False,
        doxtr_html_dark_images=True,
        doxtr_semantic_palette={"primary": "#5B21B6", "dark": {"primary": "#C4B5FD", "page": "#111015", "text": "#F3F1F8"}},
        doxtr_globals={"light": {}},
    )
    app = SimpleNamespace(builder=SimpleNamespace(name="html", format="html"), config=config)
    env = SimpleNamespace(config=config, app=app, docname="sec", doc2path=lambda dn, base=None: "sec.rst")
    out = build_roadmap_puml_nodes(app, env, ds.exposures, caption="SecOps Roadmap")
    assert len(out) == 1
    assert isinstance(out[0], nodes.figure)
    pumls = [c for c in out[0].children if isinstance(c, scp.plantuml)]
    assert len(pumls) == 2
    assert "doxtr-img-light" in pumls[0]["classes"]
    assert "doxtr-img-dark" in pumls[1]["classes"]
    assert pumls[0].get("_doxtr_image_themed") is True
    assert pumls[1].get("_doxtr_image_themed") is True
    assert "BackGroundColor transparent" in pumls[0]["uml"]
    assert "BackGroundColor transparent" in pumls[1]["uml"]
