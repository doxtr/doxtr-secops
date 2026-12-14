"""Tests for Active Findings roll-up, Type+KEV grouping, directives, builders, and CLI."""

from __future__ import annotations

import datetime
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from click.testing import CliRunner
from docutils import nodes
from sphinx.testing.util import SphinxTestApp

from doxtr_secops.cli.main import cli
from doxtr_secops.engine import (
    build_dataset,
    compute_active_findings,
    filter_exposures,
    group_active_findings,
    group_exposures,
)
from doxtr_secops.loader import load_secops_tables
from doxtr_secops.model import (
    ItemRecord,
    finding_category_label,
    item_type_label,
    resolve_item_type,
)
from doxtr_secops.periods import build_secops_period_context
from doxtr_secops.renderers.findings import (
    build_active_findings_docutils_nodes,
    render_active_findings_html,
    render_active_findings_latex,
)


def _create_findings_dataset(tmp_path: Path):
    cal = tmp_path / "calendar.csv"
    cal.write_text(
        "section,name,start,end\n"
        "PI,PI-2027-Q1,2027-01-01,2027-03-31\n"
        "Sprint,S27-1,2027-01-04,2027-01-17\n",
        encoding="utf-8",
    )
    d = tmp_path / "secops_data"
    d.mkdir(parents=True, exist_ok=True)
    (d / "targets.csv").write_text(
        "target_id,target_name,team,value_stream,art,environment,exposure,components,criticality\n"
        "pay-api,Checkout API,Checkout,Commerce,Payments,prod,internet,nginx:1.25.0;openssl:3.2.0,CR0\n"
        "pay-web,Checkout Web,Checkout,Commerce,Payments,prod,internet;intranet,nginx:1.25.0,CR1\n"
        "led-core,Ledger Core,Ledger,Commerce,Payments,prod,intranet,nginx:1.25.0,CR1\n",
        encoding="utf-8",
    )
    (d / "items.csv").write_text(
        "item_id,item_type,title,severity,affected_components,affected_versions,fixed_version,raised_at,due_date,kev,cvss_score\n"
        "CVE-2026-0100,cve,nginx HTTP/3 RCE,critical,nginx,<1.25.4,1.25.4,2027-01-01,2027-01-15,true,9.8\n"
        "CVE-2026-0200,cve,OpenSSL Timing Side-Channel,medium,openssl,<3.2.2,3.2.2,2027-01-05,2027-03-01,false,5.9\n"
        "PING-SA-2026-014,secadv,Edge Session Hijack,high,nginx,<1.25.4,1.25.4,2027-01-03,2027-01-25,true,8.1\n"
        "RISK-024,risk,Legacy TLS 1.1 Enabled,low,,,,2026-12-01,,,false,\n",
        encoding="utf-8",
    )
    (d / "remediations.csv").write_text(
        "item_id,target_id,component,status,started_at,resolved_at,planned_pi,planned_sprint,ticket\n"
        "CVE-2026-0100,pay-api,nginx,patched,2027-01-02,2027-01-06,PI-2027-Q1,S27-1,SEC-100\n"
        "CVE-2026-0100,pay-web,nginx,in_progress,2027-01-08,,PI-2027-Q1,S27-1,SEC-101\n"
        "CVE-2026-0200,pay-api,openssl,in_progress,2027-01-07,,PI-2027-Q1,S27-1,SEC-102\n"
        "PING-SA-2026-014,pay-api,nginx,unpatched,,,PI-2027-Q1,,SEC-103\n"
        "PING-SA-2026-014,pay-web,nginx,unpatched,,,,,\n"
        "PING-SA-2026-014,led-core,nginx,unpatched,,,,,\n"
        "RISK-024,pay-api,,accepted,,2026-12-20,,,SEC-104\n",
        encoding="utf-8",
    )

    class Cfg:
        doxtr_period_calendars = {"pi": {"file": str(cal)}}
        doxtr_roadmap_period_calendars = {}
        doxtr_secops_period_calendars = {}

    today = datetime.date(2027, 1, 20)
    p_ctx, p_idx, p_entries = build_secops_period_context(Cfg(), srcdir=str(tmp_path), today=today)
    loaded = load_secops_tables(d)
    ds = build_dataset(loaded, today=today, grace_days=14, period_ctx=p_ctx, period_index=p_idx, period_entries=p_entries)
    return ds, d, cal


def test_item_type_aliases_and_categories(tmp_path: Path):
    assert resolve_item_type("secadv") == "advisory"
    assert resolve_item_type("Security-Advisory") == "advisory"
    assert resolve_item_type("bug-bounty") == "bug_bounty"
    assert item_type_label("advisory") == "Security Advisory"
    assert item_type_label("secadv") == "Security Advisory"
    assert item_type_label("bug_bounty") == "Bug Bounty"

    cve_kev = ItemRecord(item_id="CVE-1", item_type="cve", title="C", severity="critical", kev=True)
    cve_plain = ItemRecord(item_id="CVE-2", item_type="cve", title="C2", severity="high", kev=False)
    adv_kev = ItemRecord(item_id="ADV-1", item_type="advisory", title="A", severity="high", kev=True)
    risk_item = ItemRecord(item_id="RISK-1", item_type="risk", title="R", severity="low", kev=False)

    assert finding_category_label(cve_kev) == "CVE (KEV)"
    assert finding_category_label(cve_plain) == "CVE"
    assert finding_category_label(adv_kev) == "Security Advisory (KEV)"
    assert finding_category_label(risk_item) == "Risk"

    ds, _, _ = _create_findings_dataset(tmp_path)
    adv = ds.items["PING-SA-2026-014"]
    assert adv.item_type == "advisory"
    assert not any(i.severity == "error" for i in ds.issues)


def test_exposure_type_alias_and_group_exposures(tmp_path: Path):
    ds, _, _ = _create_findings_dataset(tmp_path)

    secadv_only = filter_exposures(ds.exposures, {"type": "secadv"})
    assert len(secadv_only) == 3
    assert all(e.item.item_id == "PING-SA-2026-014" for e in secadv_only)

    by_type_kev = group_exposures(ds.exposures, group_by="type-kev")
    labels = [lbl for lbl, _ in by_type_kev]
    assert labels == ["CVE (KEV)", "Security Advisory (KEV)", "CVE", "Risk"]

    by_kev = group_exposures(ds.exposures, group_by="kev")
    assert [lbl for lbl, _ in by_kev] == ["KEV", "Non-KEV"]

    by_type = group_exposures(ds.exposures, group_by="type")
    assert [lbl for lbl, _ in by_type] == ["CVE", "Security Advisory", "Risk"]

    by_status = group_exposures(ds.exposures, group_by="status")
    assert len(by_status) >= 3


def test_compute_and_group_active_findings(tmp_path: Path):
    ds, _, _ = _create_findings_dataset(tmp_path)

    # Default state_filter='open': omits fully closed RISK-024, retains closed_count on CVE-2026-0100
    open_findings = compute_active_findings(ds.exposures, state_filter="open", taxonomy=ds.taxonomy)
    ids = [f.item.item_id for f in open_findings]
    assert "RISK-024" not in ids
    assert set(ids) == {"CVE-2026-0100", "PING-SA-2026-014", "CVE-2026-0200"}

    cve1 = next(f for f in open_findings if f.item.item_id == "CVE-2026-0100")
    assert cve1.category == "CVE (KEV)"
    assert cve1.type_label == "CVE"
    assert cve1.total_targets == 3
    assert cve1.closed_count == 1
    assert cve1.open_count == 2  # pay-web in_progress + led-core implied unpatched
    assert cve1.in_progress_count == 1
    assert cve1.unpatched_count == 1
    assert cve1.work_state == "in_progress"
    assert abs(cve1.closed_ratio - (1 / 3)) < 1e-6
    assert cve1.open_teams == ("Checkout", "Ledger")

    adv = next(f for f in open_findings if f.item.item_id == "PING-SA-2026-014")
    assert adv.category == "Security Advisory (KEV)"
    assert adv.work_state == "unpatched"
    assert adv.unpatched_count == 3

    in_prog = compute_active_findings(ds.exposures, state_filter="in_progress", taxonomy=ds.taxonomy)
    assert {f.item.item_id for f in in_prog} == {"CVE-2026-0100", "CVE-2026-0200"}

    closed = compute_active_findings(ds.exposures, state_filter="closed", taxonomy=ds.taxonomy)
    assert [f.item.item_id for f in closed] == ["RISK-024"]

    all_findings = compute_active_findings(ds.exposures, state_filter="all", taxonomy=ds.taxonomy)
    assert len(all_findings) == 4

    # Grouping variants
    g_cat = group_active_findings(open_findings, group_by="cve-kev")
    assert [lbl for lbl, _ in g_cat] == ["CVE (KEV)", "Security Advisory (KEV)", "CVE"]

    g_kev = group_active_findings(open_findings, group_by="kev")
    assert [lbl for lbl, _ in g_kev] == ["KEV", "Non-KEV"]

    g_status = group_active_findings(open_findings, group_by="status")
    assert [lbl for lbl, _ in g_status] == ["In Progress", "Unpatched"]

    g_sev = group_active_findings(open_findings, group_by="severity")
    assert [lbl for lbl, _ in g_sev] == ["CRITICAL", "HIGH", "MEDIUM"]

    g_none = group_active_findings(open_findings, group_by="none")
    assert len(g_none) == 1 and g_none[0][0] == "All Active Findings"


def test_render_active_findings_html_epub_latex_docutils(tmp_path: Path):
    ds, _, _ = _create_findings_dataset(tmp_path)
    findings = compute_active_findings(ds.exposures, state_filter="open", taxonomy=ds.taxonomy)
    palette_ctx = {
        "palette": {
            "surface": "#F8FAFC",
            "surface_alt": "#EEF2F7",
            "border": "#CBD5E1",
            "text": "#0F172A",
            "text_muted": "#475569",
            "success": "#15803D",
        },
        "tones": {
            "danger": "#FDEAEA",
            "warning": "#FEF3E6",
            "info": "#EEF4FF",
            "success": "#E7F8EE",
        },
    }

    html_out = render_active_findings_html(findings, palette_ctx, group_by="type-kev", title="Active Security Work")
    assert "doxtr-secops-findings-dash" in html_out
    assert 'data-secops-group-opt="type-kev"' in html_out
    assert "CVE (KEV)" in html_out
    assert "Security Advisory (KEV)" in html_out
    assert "1/3 closed" in html_out
    m = re.search(r'<script type="application/json" class="doxtr-secops-findings-meta">(.*?)</script>', html_out)
    assert m is not None
    meta = json.loads(m.group(1).replace("<\\/", "</"))
    assert len(meta) == 3
    assert any(r["category"] == "CVE (KEV)" and "Ledger" in r["team"] and r["status"] == "in_progress" for r in meta)

    epub_out = render_active_findings_html(
        findings,
        palette_ctx,
        group_by="type-kev",
        title="Active Security Work",
        epub=True,
        interactive=False,
    )
    ET.fromstring(f'<div xmlns="http://www.w3.org/1999/xhtml">{epub_out}</div>')
    assert "<script" not in epub_out
    assert "<button" not in epub_out
    assert "<input" not in epub_out

    latex_out = render_active_findings_latex(findings, palette_ctx, group_by="type-kev", title="Active Security Work")
    assert r"\begin{tikzpicture}" in latex_out
    assert "ACTIVE FINDINGS" in latex_out
    assert "KEV ACTIVE" in latex_out

    doc_nodes = build_active_findings_docutils_nodes(findings, group_by="type-kev", title="Active Security Work")
    tables = [n for n in doc_nodes if isinstance(n, nodes.table)]
    assert len(tables) == 3  # CVE (KEV), Security Advisory (KEV), CVE


def test_sphinx_builders_active_findings_and_view_directive(tmp_path: Path):
    _, data_dir, cal = _create_findings_dataset(tmp_path)
    src = tmp_path / "sphinx_src"
    src.mkdir()
    (src / "secops_data").mkdir()
    for csv_f in data_dir.glob("*.csv"):
        (src / "secops_data" / csv_f.name).write_text(csv_f.read_text(encoding="utf-8"), encoding="utf-8")
    (src / "cal.csv").write_text(cal.read_text(encoding="utf-8"), encoding="utf-8")

    (src / "conf.py").write_text(
        'project = "FindingsTest"\n'
        'doxtr_secops_source = "secops_data"\n'
        'doxtr_secops_today = "2027-01-20"\n'
        'doxtr_period_calendars = {"pi": {"file": "cal.csv"}}\n',
        encoding="utf-8",
    )
    (src / "index.rst").write_text(
        "Active Work Dashboard\n"
        "=====================\n\n"
        ".. secops-filter-bar:: Scope & Category Filter\n"
        "   :facets: vs,art,team,category,kev,priority,severity,status,pi\n\n"
        ".. secops-active-findings:: Ongoing Security Findings\n"
        "   :group-by: type-kev\n"
        "   :type: cve,secadv,risk\n\n"
        ".. secops-view:: Findings Matrix View\n"
        "   :view: active-findings\n"
        "   :group-by: status\n\n"
        ".. secops-table:: Category Exposure View\n"
        "   :columns: Category,Item,Team,Target,Status\n"
        "   :group-by: type-kev\n",
        encoding="utf-8",
    )

    # HTML
    out_html = tmp_path / "out_html"
    app_html = SphinxTestApp(
        buildername="html",
        srcdir=src,
        builddir=out_html,
        confoverrides={"extensions": ["doxtr_secops"], "doxtr_secops_autoload_theme_core": False},
    )
    try:
        app_html.build()
        assert app_html.statuscode == 0
        html_txt = (out_html / "html" / "index.html").read_text(encoding="utf-8")
        assert "doxtr-secops-findings-dash" in html_txt
        assert "Ongoing Security Findings" in html_txt
        assert "Findings Matrix View" in html_txt
        assert "CVE (KEV)" in html_txt
        assert "Security Advisory (KEV)" in html_txt
        assert "secops.js" in html_txt
    finally:
        app_html.cleanup()

    # EPUB strict XML
    out_epub = tmp_path / "out_epub"
    app_epub = SphinxTestApp(
        buildername="epub",
        srcdir=src,
        builddir=out_epub,
        confoverrides={"extensions": ["doxtr_theme_core", "doxtr_epub_layout_core", "doxtr_secops"]},
    )
    try:
        app_epub.build()
        assert app_epub.statuscode == 0
        xhtml = (out_epub / "epub" / "index.xhtml").read_text(encoding="utf-8")
        ET.fromstring(xhtml)
        assert "doxtr-secops-findings-dash" in xhtml
        assert "<button" not in xhtml
        assert "secops.js" not in xhtml
    finally:
        app_epub.cleanup()

    # LaTeX
    out_latex = tmp_path / "out_latex"
    app_latex = SphinxTestApp(
        buildername="latex",
        srcdir=src,
        builddir=out_latex,
        confoverrides={"extensions": ["doxtr_theme_core", "doxtr_pdf_layout_core", "doxtr_secops"]},
    )
    try:
        app_latex.build()
        assert app_latex.statuscode == 0
        tex = next((out_latex / "latex").glob("*.tex")).read_text(encoding="utf-8")
        assert "Ongoing Security Findings" in tex
        assert r"\begin{tikzpicture}" in tex
        assert "Security Advisory (KEV)" in tex
    finally:
        app_latex.cleanup()

    # Confluence
    out_conf = tmp_path / "out_conf"
    app_conf = SphinxTestApp(
        buildername="confluence",
        srcdir=src,
        builddir=out_conf,
        confoverrides={
            "extensions": ["sphinxcontrib.confluencebuilder", "doxtr_secops"],
            "doxtr_secops_autoload_theme_core": False,
            "confluence_publish": False,
            "confluence_adv_restricted": ["ext-sphinxcontrib.mermaid"],
        },
    )
    try:
        app_conf.build()
        assert app_conf.statuscode == 0
        conf_txt = (out_conf / "confluence" / "index.conf").read_text(encoding="utf-8")
        assert "Security Advisory (KEV)" in conf_txt
        assert "CVE (KEV)" in conf_txt
    finally:
        app_conf.cleanup()


def test_cli_status_group_by_type_kev(tmp_path: Path):
    runner = CliRunner()
    proj = tmp_path / "secops-cli"
    assert runner.invoke(cli, ["init", str(proj)]).exit_code == 0

    cfg_path = proj / "secops.toml"
    res = runner.invoke(cli, ["status", "--config", str(cfg_path), "--group-by", "type-kev"], env={"COLUMNS": "160"})
    assert res.exit_code == 0, res.output
    assert "Active Security Findings" in res.output
    assert "CVE (KEV)" in res.output
