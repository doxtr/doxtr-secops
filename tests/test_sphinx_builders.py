"""End-to-end Sphinx builder integration tests (HTML, LaTeX, EPUB, Confluence, PlantUML, strict mode)."""

from __future__ import annotations

import shutil
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from sphinx.errors import ExtensionError
from sphinx.testing.util import SphinxTestApp


def _create_sphinx_project(
    tmp_path: Path,
    *,
    extra_conf: str = "",
    extra_rst: str = "",
    strict_bad_row: bool = False,
) -> Path:
    src = tmp_path / "src"
    data = src / "secops_data"
    data.mkdir(parents=True, exist_ok=True)

    (src / "pi_cal.csv").write_text(
        "section,name,start,end\n"
        "PI,PI-2026-Q4,2026-10-01,2026-12-31\n"
        "Sprint,S26-4,2026-10-15,2026-10-31\n",
        encoding="utf-8",
    )
    (data / "targets.csv").write_text(
        "target_id,target_name,team,value_stream,art,environment,exposure,components,criticality,data_classification,auth_boundary,compliance\n"
        "corp-gw,Customer Gateway,Edge Routing,Digital Commerce,Platform ART,prod,internet;intranet,nginx:1.25.3;openssl:3.2.1,critical (CR0),restricted,unauthenticated,PCI-DSS\n"
        "lab-gw,Homelab Proxy,Homelab,,,homelab,intranet,nginx:1.24.0,medium (CR2),internal,corp_sso,\n",
        encoding="utf-8",
    )
    (data / "items.csv").write_text(
        "item_id,item_type,title,severity,affected_components,affected_versions,fixed_version,raised_at,due_date,kev,cvss_score\n"
        "CVE-2026-0100,cve,nginx HTTP/3 RCE,critical,nginx,<1.25.4,1.25.4,2026-10-01,2026-10-30,true,9.8\n"
        "RISK-024,risk,Cipher Policy,low,,,,2026-09-15,,,false,\n",
        encoding="utf-8",
    )
    bad_line = "UNKNOWN_ITEM,corp-gw,,patched,,2026-10-05,,\n" if strict_bad_row else ""
    (data / "remediations.csv").write_text(
        "item_id,target_id,component,status,started_at,resolved_at,planned_pi,planned_sprint,ticket\n"
        "CVE-2026-0100,corp-gw,nginx,patched,2026-10-02,2026-10-06,,,SEC-100\n"
        "CVE-2026-0100,lab-gw,nginx,in_progress,2026-10-10,,PI-2026-Q4,S26-4,SEC-101\n"
        "RISK-024,corp-gw,,accepted,,2026-09-20,,,SEC-102\n"
        f"{bad_line}",
        encoding="utf-8",
    )

    (src / "conf.py").write_text(
        f"""
project = "SecopsTest"
doxtr_secops_source = "secops_data"
doxtr_secops_today = "2026-10-20"
doxtr_period_calendars = {{
    "current-pi": {{"file": "pi_cal.csv", "section": "PI"}},
}}
{extra_conf}
""",
        encoding="utf-8",
    )
    (src / "index.rst").write_text(
        f"""
Secops Integration
==================

Total exposures: :secops:`metric:total`, Open: :secops:`metric:open_count`, Item: :secops:`CVE-2026-0100`.

.. secops-filter-bar:: Scope Filter
   :facets: vs,art,team,target,priority,state,pi

.. secops-app-health:: Application Health

.. secops-top-actions:: What Each Team Must Do First
   :top-n: 2

.. secops-summary:: Security Posture
   :group-by: team

.. secops-view:: Findings Table
   :view: table
   :sort: -severity,item_id

.. secops-matrix:: Exposure Matrix

.. secops-timeline:: Remediation Schedule
   :renderer: svg
   :group-by: team

{extra_rst}
""",
        encoding="utf-8",
    )
    return src


def test_html_builder(tmp_path: Path):
    src = _create_sphinx_project(
        tmp_path,
        extra_conf='extensions = ["doxtr_secops"]\ndoxtr_secops_autoload_theme_core = False',
    )
    out = tmp_path / "out_html"
    app = SphinxTestApp(buildername="html", srcdir=src, builddir=out)
    try:
        app.build()
        assert app.statuscode == 0
        html = (out / "html" / "index.html").read_text(encoding="utf-8")
        assert "doxtr-secops-container" in html
        assert "doxtr-scroll-region" in html
        assert "doxtr-secops-summary" in html
        assert "doxtr-secops-timeline-svg" in html
        assert "doxtr-secops-matrix" in html
        assert "doxtr-secops-filter-bar" in html
        assert "doxtr-secops-health-strip" in html
        assert "doxtr-secops-top-actions" in html
        assert "doxtr-secops-row-meta" in html
        assert "var(--dd-text" in html
        assert "nvd.nist.gov/vuln/detail/CVE-2026-0100" in html
        assert "secops.js" in html
        assert "secops.css" in html
    finally:
        app.cleanup()


def test_latex_builder_light_and_dark(tmp_path: Path):
    surface_defs = {}
    for mode, dark_flag in (("light", "False"), ("dark", "True")):
        sub = tmp_path / mode
        src = _create_sphinx_project(
            sub,
            extra_conf=(
                'extensions = ["doxtr_theme_core", "doxtr_pdf_layout_core", "doxtr_secops"]\n'
                f"doxtr_dark_mode = {dark_flag}\n"
            ),
        )
        out = sub / "out_latex"
        app = SphinxTestApp(buildername="latex", srcdir=src, builddir=out)
        try:
            app.build()
            assert app.statuscode == 0
            tex = next((out / "latex").glob("*.tex")).read_text(encoding="utf-8")
            assert r"\usepackage{tikz}" in tex
            assert "ddSecopsSummaryBg" in tex
            assert "ddSecopsSurface" in tex
            assert "ddSecopsTrack" in tex
            assert r"\begin{tikzpicture}" in tex
            assert "Open vs. Closed by Group" in tex
            assert "Time-to-Fix (Days)" in tex
            assert "Remediation Schedule" in tex
            assert "Today (2026-10-20)" in tex
            assert "PI-2026-Q4" in tex
            assert r"\doxtrSecopsCellColor{ddSecopsToneDanger}" in tex
            assert r"\sphinxstyletheadfamily \doxtrSecopsCellColor" not in tex
            assert r"\doxtrSecopsCellColor" in tex
            assert "Customer Gateway" in tex
            assert r"\begin{longtable}" in tex or r"\begin{tabulary}" in tex
            assert "doxtr-secops-timeline-docutils-table" not in tex
            for line in tex.splitlines():
                if r"\definecolor{ddSecopsSurface}" in line:
                    surface_defs[mode] = line
                    break
        finally:
            app.cleanup()
    assert surface_defs["light"] != surface_defs["dark"]


def test_docutils_summary_and_timeline_headers_preserve_theme_styling():
    from docutils import nodes

    from doxtr_secops.model import (
        GroupMetrics,
        ItemRecord,
        ResolvedExposure,
        SummaryMetrics,
        TargetRecord,
    )
    from doxtr_secops.renderers.summary import build_summary_docutils_nodes
    from doxtr_secops.renderers.timeline import build_timeline_docutils_nodes

    metrics = SummaryMetrics(
        overall=GroupMetrics(
            name="overall",
            total=2,
            open_count=1,
            closed_count=1,
            implied_count=0,
            overdue_count=0,
            unplanned_count=0,
            kev_open_count=0,
            ttf_avg_days=5.0,
            ttf_median_days=5.0,
            active_ttf_avg_days=2.0,
        ),
        groups=[
            GroupMetrics(
                name="Platform",
                total=2,
                open_count=1,
                closed_count=1,
                implied_count=0,
                overdue_count=0,
                unplanned_count=0,
                ttf_avg_days=5.0,
                ttf_median_days=5.0,
                active_ttf_avg_days=2.0,
            )
        ],
        group_by="team",
    )
    summary_nodes = build_summary_docutils_nodes(metrics, title="KPI")
    tables = [n for n in summary_nodes if isinstance(n, nodes.table)]
    assert len(tables) == 2
    assert "no-landscape" in tables[0].get("classes", [])
    for tbl in tables:
        for thead in tbl.findall(nodes.thead):
            for entry in thead.findall(nodes.entry):
                assert "doxtr-secops-summary-cell" not in entry.get("classes", [])

    exp = ResolvedExposure(
        key=("CVE-2027-0001", "t1", ""),
        item=ItemRecord(item_id="CVE-2027-0001", item_type="cve", title="Demo", severity="high"),
        target=TargetRecord(target_id="t1", target_name="Gateway", team="Platform"),
    )
    tl_populated = build_timeline_docutils_nodes([exp], title="Timeline")
    tl_tables = [n for n in tl_populated if isinstance(n, nodes.table)]
    assert len(tl_tables) == 1
    for thead in tl_tables[0].findall(nodes.thead):
        for entry in thead.findall(nodes.entry):
            assert "doxtr-secops-summary-cell" not in entry.get("classes", [])


def test_epub_builder_strict_xml_no_js(tmp_path: Path):
    src = _create_sphinx_project(
        tmp_path,
        extra_conf='extensions = ["doxtr_theme_core", "doxtr_epub_layout_core", "doxtr_secops"]',
    )
    out = tmp_path / "out_epub"
    app = SphinxTestApp(buildername="epub", srcdir=src, builddir=out)
    try:
        app.build()
        assert app.statuscode == 0
        xhtml_path = out / "epub" / "index.xhtml"
        xhtml = xhtml_path.read_text(encoding="utf-8")
        ET.fromstring(xhtml)
        assert "doxtr-secops-table" in xhtml
        assert "doxtr-secops-summary" in xhtml
        assert "doxtr-secops-timeline-svg" in xhtml
        assert "doxtr-secops-health-strip" in xhtml
        assert "doxtr-secops-filter-bar" not in xhtml
        assert "secops.js" not in xhtml
        assert "doxtr-secops-filter-input" not in xhtml
        assert (out / "epub" / "_static" / "secops.css").is_file()
    finally:
        app.cleanup()


def test_confluence_builder(tmp_path: Path):
    src = _create_sphinx_project(
        tmp_path,
        extra_conf=(
            'extensions = ["sphinxcontrib.confluencebuilder", "doxtr_secops"]\n'
            "doxtr_secops_autoload_theme_core = False\n"
            "confluence_publish = False\n"
            'confluence_adv_restricted = ["ext-sphinxcontrib.mermaid"]\n'
        ),
    )
    out = tmp_path / "out_conf"
    app = SphinxTestApp(buildername="confluence", srcdir=src, builddir=out)
    try:
        app.build()
        assert app.statuscode == 0
        conf_text = (out / "confluence" / "index.conf").read_text(encoding="utf-8")
        assert "<table" in conf_text
        assert "Customer Gateway" in conf_text
        assert "CVE-2026-0100" in conf_text
        assert "doxtr-secops-filter-bar" not in conf_text
    finally:
        app.cleanup()


def test_roadmap_plantuml_timeline_node(tmp_path: Path):
    src = _create_sphinx_project(
        tmp_path,
        extra_conf=(
            'extensions = ["sphinxcontrib.plantuml", "doxtr_roadmap", "doxtr_secops"]\n'
            "doxtr_secops_autoload_theme_core = False\n"
            "doxtr_roadmap_require_plantuml_version = False\n"
        ),
        extra_rst=".. secops-timeline:: PlantUML Schedule\n   :renderer: plantuml\n   :group-by: pi\n",
    )
    out = tmp_path / "out_puml"
    if shutil.which("plantuml"):
        app = SphinxTestApp(buildername="html", srcdir=src, builddir=out)
        try:
            app.build()
            assert app.statuscode == 0
            doctree = app.env.get_doctree("index")
            import sphinxcontrib.plantuml as scp
            puml_nodes = list(doctree.findall(scp.plantuml))
            assert len(puml_nodes) == 2
            assert "doxtr-img-light" in puml_nodes[0]["classes"]
            assert "doxtr-img-dark" in puml_nodes[1]["classes"]
            assert "@startgantt" in puml_nodes[0]["uml"]
            assert "PI-2026-Q4" in puml_nodes[0]["uml"]
            assert "@startgantt" in puml_nodes[1]["uml"]
        finally:
            app.cleanup()
    else:
        # Without plantuml binary in PATH, test pseudo-builder doctree generation
        app = SphinxTestApp(buildername="html", srcdir=src, builddir=out)
        try:
            app.env.find_files(app.config, app.builder)
            from docutils.io import NullOutput
            app.builder.read_doc("index")
            doctree = app.env.get_doctree("index")
            import sphinxcontrib.plantuml as scp
            puml_nodes = list(doctree.findall(scp.plantuml))
            assert len(puml_nodes) == 2
            assert "doxtr-img-light" in puml_nodes[0]["classes"]
            assert "doxtr-img-dark" in puml_nodes[1]["classes"]
            assert "@startgantt" in puml_nodes[0]["uml"]
        finally:
            app.cleanup()


def test_roadmap_puml_epub_compatible_with_roadmap_0_3_0(tmp_path: Path, monkeypatch):
    import doxtr_roadmap.color_resolver as cr_mod
    import doxtr_roadmap.theme_adapter as ta_mod

    orig_get_style = ta_mod.get_effective_style
    orig_from_config = cr_mod.ColorResolver.from_config

    def _legacy_get_style(config):
        return orig_get_style(config)

    @classmethod
    def _legacy_from_config(cls, config, frame_delta):
        return orig_from_config(config, frame_delta)

    monkeypatch.setattr(ta_mod, "get_effective_style", _legacy_get_style)
    monkeypatch.setattr(cr_mod.ColorResolver, "from_config", _legacy_from_config)

    src = _create_sphinx_project(
        tmp_path,
        extra_conf=(
            'extensions = ["doxtr_theme_core", "doxtr_epub_layout_core", '
            '"sphinxcontrib.plantuml", "doxtr_roadmap", "doxtr_secops"]\n'
            'doxtr_color_scheme = "auto"\n'
            "doxtr_epub_dark_images = True\n"
            "doxtr_roadmap_require_plantuml_version = False\n"
        ),
        extra_rst=".. secops-timeline:: EPUB Legacy Roadmap\n   :renderer: plantuml\n   :group-by: pi\n",
    )
    out = tmp_path / "out_epub_legacy"
    app = SphinxTestApp(buildername="epub", srcdir=src, builddir=out)
    try:
        app.build()
        assert app.statuscode == 0
    finally:
        app.cleanup()


def test_strict_mode_fails_on_validation_issue(tmp_path: Path):
    src = _create_sphinx_project(
        tmp_path,
        extra_conf='extensions = ["doxtr_secops"]\ndoxtr_secops_autoload_theme_core = False\ndoxtr_secops_strict = True',
        strict_bad_row=True,
    )
    out = tmp_path / "out_strict"
    app = SphinxTestApp(buildername="html", srcdir=src, builddir=out)
    try:
        with pytest.raises(ExtensionError, match="strict validation failed"):
            app.build()
    finally:
        app.cleanup()


def test_xlink_and_xlsx_directive_override(tmp_path: Path):
    import openpyxl

    src = tmp_path / "src"
    xlinks = src / "xlinks"
    xlinks.mkdir(parents=True, exist_ok=True)
    (xlinks / "sec.xlink").write_text(
        "CVE-2026-9999 :: Custom Advisory :: https://security.example.org/CVE-2026-9999\n"
        "JIRA-77 :: Fix Ticket :: https://jira.example.org/browse/JIRA-77\n",
        encoding="utf-8",
    )

    wb_path = src / "secops.xlsx"
    wb = openpyxl.Workbook()
    ws_t = wb.active
    ws_t.title = "targets"
    ws_t.append(["target_id", "target_name", "team", "environment", "exposure", "components", "criticality"])
    ws_t.append(["app-1", "Billing Core", "Payments", "prod", "internet", "openssl:3.0.1", "CR0"])
    ws_i = wb.create_sheet("items")
    ws_i.append(["item_id", "item_type", "title", "severity", "affected_components", "affected_versions", "raised_at"])
    ws_i.append(["CVE-2026-9999", "cve", "OpenSSL Bleed", "high", "openssl", "<3.0.2", "2026-10-01"])
    ws_r = wb.create_sheet("remediations")
    ws_r.append(["item_id", "target_id", "status", "started_at", "resolved_at", "ticket"])
    ws_r.append(["CVE-2026-9999", "app-1", "patched", "2026-10-02", "2026-10-05", ":xlink:`JIRA-77`"])
    wb.save(wb_path)

    (src / "conf.py").write_text(
        'project = "XLinkSecops"\n'
        'extensions = ["doxtr_xlink", "doxtr_secops"]\n'
        "doxtr_secops_autoload_theme_core = False\n"
        'doxtr_secops_source = "secops.xlsx"\n'
        'doxtr_secops_today = "2026-10-10"\n',
        encoding="utf-8",
    )
    (src / "index.rst").write_text(
        "XLink & XLSX\n"
        "============\n\n"
        "Ratio: :secops:`metric:closed_ratio`, Avg TTF: :secops:`metric:ttf_avg_days`.\n\n"
        ".. secops-table:: Payments Table\n"
        "   :columns: Item,Target,Status,TTF (d),Ticket,CVEs\n",
        encoding="utf-8",
    )

    out = tmp_path / "out_xlsx"
    app = SphinxTestApp(buildername="html", srcdir=src, builddir=out)
    try:
        app.build()
        assert app.statuscode == 0
        html = (out / "html" / "index.html").read_text(encoding="utf-8")
        assert "https://security.example.org/CVE-2026-9999" in html
        assert "https://jira.example.org/browse/JIRA-77" in html
        assert "100%" in html
    finally:
        app.cleanup()


def test_custom_taxonomy_overrides_and_filters_across_builders(tmp_path: Path):
    src = tmp_path / "src_custom"
    data = src / "secops_data"
    data.mkdir(parents=True, exist_ok=True)
    (src / "pi_cal.csv").write_text(
        "section,name,start,end\nPI,PI-2026-Q4,2026-10-01,2026-12-31\n",
        encoding="utf-8",
    )
    (data / "targets.csv").write_text(
        "target_id,target_name,team,environment,exposure,components,criticality,data_classification,auth_boundary,compliance\n"
        "edge-1,Public Edge,Platform,PRD,internet;intranet,nginx:1.25.3,C0,DC0,unauthenticated,PCI-DSS\n"
        "dr-1,DR Core,Platform,DR,intranet,nginx:1.25.3,RL1,DC2,corp_sso,\n",
        encoding="utf-8",
    )
    (data / "items.csv").write_text(
        "item_id,item_type,title,severity,affected_components,affected_versions,raised_at,kev,cvss_score,exploit_maturity\n"
        "CVE-2026-7777,cve,Edge RCE,critical,nginx,<1.25.4,2026-10-01,true,9.8,active\n",
        encoding="utf-8",
    )
    (data / "remediations.csv").write_text(
        "item_id,target_id,component,status,started_at,planned_pi,compensating_control,reachability\n"
        "CVE-2026-7777,dr-1,nginx,in_progress,2026-10-03,PI-2026-Q4,strong,unreachable\n",
        encoding="utf-8",
    )
    (src / "conf.py").write_text(
        """
project = "CustomTaxTest"
extensions = ["doxtr_theme_core", "doxtr_epub_layout_core", "doxtr_pdf_layout_core", "sphinxcontrib.confluencebuilder", "doxtr_secops"]
doxtr_secops_source = "secops_data"
doxtr_secops_today = "2026-10-10"
doxtr_secops_strict = True
confluence_publish = False
confluence_adv_restricted = ["ext-sphinxcontrib.mermaid"]
doxtr_period_calendars = {"pi": {"file": "pi_cal.csv", "section": "PI"}}
doxtr_secops_criticality_map = {
    "critical": "C0",
    "high": {"label": "Tier 1 (RL1)", "aliases": ["RL1"], "weight": 12},
}
doxtr_secops_environment_map = {
    "prod": {"label": "PRD", "aliases": ["PRD", "prod"], "weight": 14},
    "dr": {"label": "DR", "aliases": ["DR"], "rank": 4, "weight": 8},
}
doxtr_secops_data_classification_map = {
    "restricted": "L4-Restricted (DC0)",
}
doxtr_secops_priority_map = {
    "immediate": "Act Now (P0)",
}
doxtr_secops_priority_weights = {
    "exposure": {"internet": 24},
}
""",
        encoding="utf-8",
    )
    (src / "index.rst").write_text(
        """
Custom Taxonomy
===============

Internet open: :secops:`metric:internet_open_count`, Open P0: :secops:`metric:immediate_open_count`.

.. secops-summary:: Custom Summary
   :group-by: priority

.. secops-table:: Internet Bridge Queue
   :exposure: internet
   :bridge: true
   :criticality: C0
   :priority: P0
   :data-classification: DC0
   :auth-boundary: unauthenticated
   :compliance: PCI-DSS
   :exploit-maturity: active
   :columns: Item,Priority,Score,Priority Drivers,Target,Exposure,Criticality,Env,Data Class

.. secops-table:: Dampened DR Queue
   :env: DR
   :compensating-control: strong
   :reachability: unreachable
   :group-by: criticality
""",
        encoding="utf-8",
    )

    # HTML
    out_html = tmp_path / "out_html"
    app_html = SphinxTestApp(buildername="html", srcdir=src, builddir=out_html)
    try:
        app_html.build()
        assert app_html.statuscode == 0
        html_txt = (out_html / "html" / "index.html").read_text(encoding="utf-8")
        assert "Act Now (P0)" in html_txt
        assert "[BRIDGE]" in html_txt
        assert "L4-Restricted (DC0)" in html_txt
        assert "Tier 1 (RL1)" in html_txt
        assert "doxtr-secops-badge-bridge" in html_txt
    finally:
        app_html.cleanup()

    # EPUB (strict XML)
    out_epub = tmp_path / "out_epub"
    app_epub = SphinxTestApp(buildername="epub", srcdir=src, builddir=out_epub)
    try:
        app_epub.build()
        assert app_epub.statuscode == 0
        xhtml = (out_epub / "epub" / "index.xhtml").read_text(encoding="utf-8")
        ET.fromstring(xhtml)
        assert "Act Now (P0)" in xhtml
    finally:
        app_epub.cleanup()

    # LaTeX
    out_latex = tmp_path / "out_latex"
    app_latex = SphinxTestApp(buildername="latex", srcdir=src, builddir=out_latex)
    try:
        app_latex.build()
        assert app_latex.statuscode == 0
        tex = next((out_latex / "latex").glob("*.tex")).read_text(encoding="utf-8")
        assert "Act Now (P0)" in tex
        assert "Open P0" in tex
    finally:
        app_latex.cleanup()

    # Confluence
    out_conf = tmp_path / "out_conf"
    app_conf = SphinxTestApp(buildername="confluence", srcdir=src, builddir=out_conf)
    try:
        app_conf.build()
        assert app_conf.statuscode == 0
        conf = (out_conf / "confluence" / "index.conf").read_text(encoding="utf-8")
        assert "Act Now (P0)" in conf
        assert "Open P0" in conf
    finally:
        app_conf.cleanup()


def test_confluence_svg_charts_and_timeline_opt_out(tmp_path: Path):
    # Default Confluence build exports standalone SVGs for summary charts & SVG timeline
    src = _create_sphinx_project(
        tmp_path / "svg_on",
        extra_conf=(
            'extensions = ["sphinxcontrib.confluencebuilder", "doxtr_secops"]\n'
            "doxtr_secops_autoload_theme_core = False\n"
            "confluence_publish = False\n"
            'confluence_adv_restricted = ["ext-sphinxcontrib.mermaid"]\n'
        ),
        extra_rst=".. secops-timeline:: SVG Schedule\n   :renderer: svg\n",
    )
    out = tmp_path / "out_svg"
    app = SphinxTestApp(buildername="confluence", srcdir=src, builddir=out)
    try:
        app.build()
        assert app.statuscode == 0
        conf = (out / "confluence" / "index.conf").read_text(encoding="utf-8")
        assert "<table" in conf
        assert "Customer Gateway" in conf
        assert "secops-open-closed-" in conf
        assert "secops-ttf-" in conf
        assert "secops-timeline-" in conf
        svg_dir = out / "confluence" / "_secops_svg"
        svg_files = list(svg_dir.glob("*.svg"))
        assert len(svg_files) >= 3
        for sf in svg_files:
            txt = sf.read_text(encoding="utf-8")
            assert "var(" not in txt
            assert "<svg" in txt
            assert 'width="' in txt
            assert 'height="' in txt
    finally:
        app.cleanup()

    # Opt-out falls back to pure Confluence tables with no _secops_svg assets
    src_off = _create_sphinx_project(
        tmp_path / "svg_off",
        extra_conf=(
            'extensions = ["sphinxcontrib.confluencebuilder", "doxtr_secops"]\n'
            "doxtr_secops_autoload_theme_core = False\n"
            "doxtr_secops_confluence_svg = False\n"
            "confluence_publish = False\n"
            'confluence_adv_restricted = ["ext-sphinxcontrib.mermaid"]\n'
        ),
        extra_rst=".. secops-timeline:: SVG Schedule\n   :renderer: svg\n",
    )
    out_off = tmp_path / "out_off"
    app_off = SphinxTestApp(buildername="confluence", srcdir=src_off, builddir=out_off)
    try:
        app_off.build()
        assert app_off.statuscode == 0
        conf_off = (out_off / "confluence" / "index.conf").read_text(encoding="utf-8")
        assert "<table" in conf_off
        assert "secops-open-closed-" not in conf_off
        assert not (out_off / "confluence" / "_secops_svg").exists()
    finally:
        app_off.cleanup()


def test_sphinx_secops_toml_config_and_local_facets(tmp_path: Path):
    from click.testing import CliRunner
    from doxtr_secops.cli.main import cli

    proj = tmp_path / "hub"
    assert CliRunner().invoke(cli, ["init", str(proj)]).exit_code == 0

    (proj / "docs" / "index.rst").write_text(
        """
Hub SecOps
==========

.. secops-filter-bar:: Global Scope
   :scope: hub

.. secops-app-health:: Apps
   :scope: hub

.. secops-top-actions:: Top Actions
   :top-n: 2
   :scope: hub

.. secops-table:: Local Facets Queue
   :facets: team,priority,state
   :scope: local-tbl
""",
        encoding="utf-8",
    )
    out = tmp_path / "out_hub"
    app = SphinxTestApp(buildername="html", srcdir=proj / "docs", builddir=out)
    try:
        app.build()
        assert app.statuscode == 0
        html_txt = (out / "html" / "index.html").read_text(encoding="utf-8")
        assert "doxtr-secops-filter-bar-local" in html_txt
        assert "Checkout API" in html_txt
        assert "1 Active Incident" in html_txt
        assert "What Each Team Must Do First" in html_txt or "Top Actions" in html_txt
    finally:
        app.cleanup()
