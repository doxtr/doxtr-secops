"""Tests for exposure evaluation, implied synthesis, validation guardrails, filtering, and metrics."""

from __future__ import annotations

import datetime
from pathlib import Path

from doxtr_secops.engine import (
    build_dataset,
    compute_summary_metrics,
    filter_exposures,
    group_exposures,
    sort_exposures,
)
from doxtr_secops.loader import load_secops_tables
from doxtr_secops.periods import build_secops_period_context


def _create_full_scenario(tmp_path: Path):
    cal = tmp_path / "calendar.csv"
    cal.write_text(
        "section,name,start,end\n"
        "PI,PI-2026-Q3,2026-07-01,2026-09-30\n"
        "PI,PI-2026-Q4,2026-10-01,2026-12-31\n"
        "Sprint,S26-4,2026-10-15,2026-10-31\n",
        encoding="utf-8",
    )
    d = tmp_path / "data"
    d.mkdir()
    (d / "targets.csv").write_text(
        "target_id,target_name,team,value_stream,art,environment,exposure,components,criticality,data_classification,auth_boundary,compliance\n"
        "corp-gw,Customer Gateway,Edge Routing,Digital Commerce,Core Platform ART,prod,internet;intranet,nginx:1.25.3;openssl:3.2.1,critical (CR0),restricted,unauthenticated,PCI-DSS\n"
        "idp-core,Customer Auth Cloud,Identity Platform,Digital Commerce,Trust ART,prod,internet,pingfederate:11.2.0,CR0,restricted,customer_auth,SOC2\n"
        "lab-nas,Homelab NAS,Homelab,,,homelab,intranet,nginx:1.24.0,CR3,internal,corp_sso,\n",
        encoding="utf-8",
    )
    (d / "items.csv").write_text(
        "item_id,item_type,title,severity,affected_components,affected_versions,fixed_version,raised_at,due_date,kev,cvss_score,exploit_maturity\n"
        "CVE-2026-0100,cve,nginx HTTP/3 crash,critical,nginx,<1.25.4,1.25.4,2026-09-01,2026-09-20,true,9.1,active\n"
        "PING-SA-2026-014,advisory,PingFederate Auth Bypass,high,pingfederate,<11.2.1,11.2.1,2026-10-01,2026-11-15,false,8.2,poc\n"
        "BB-108,bug_bounty,Gateway SSRF,medium,nginx,,,2026-10-05,,false,6.1,\n"
        "RISK-024,risk,Legacy TLS policy,low,,,,2026-08-01,,,false,\n"
        "INC-009,incident,Exposed admin panel,high,,,,2026-10-10,2026-10-25,false,,\n",
        encoding="utf-8",
    )
    (d / "remediations.csv").write_text(
        "item_id,target_id,component,status,started_at,resolved_at,planned_pi,planned_sprint,planned_date,ticket,compensating_control,reachability\n"
        "CVE-2026-0100,corp-gw,nginx,patched,2026-09-03,2026-09-11,,,,SEC-1,none,verified\n"
        "PING-SA-2026-014,idp-core,,in_progress,2026-10-05,,PI-2026-Q4,S26-4,,SEC-2,partial,assumed\n"
        "BB-108,corp-gw,nginx,mitigated,2026-10-06,2026-10-12,,,,SEC-3,strong,verified\n"
        "BB-108,lab-nas,nginx,not_applicable,,2026-10-08,,,,SEC-4,,unreachable\n"
        "RISK-024,idp-core,,accepted,,2026-08-20,,,,SEC-5,,\n"
        "INC-009,corp-gw,,in_progress,2026-10-11,,PI-2026-Q3,,,SEC-6,partial,\n",
        encoding="utf-8",
    )
    return d, cal


def test_engine_exposure_synthesis_ttf_overdue_and_metrics(tmp_path: Path):
    data_dir, cal = _create_full_scenario(tmp_path)

    class Cfg:
        doxtr_period_calendars = {"pi": {"file": str(cal)}}
        doxtr_roadmap_period_calendars = {}
        doxtr_secops_period_calendars = {}

    today = datetime.date(2026, 10, 20)
    p_ctx, p_idx, p_entries = build_secops_period_context(Cfg(), srcdir=str(tmp_path), today=today)
    loaded = load_secops_tables(data_dir)
    ds = build_dataset(loaded, today=today, grace_days=14, period_ctx=p_ctx, period_index=p_idx, period_entries=p_entries)

    # CVE-2026-0100 on lab-nas has no remediation -> implied unpatched!
    implied = [e for e in ds.exposures if e.is_implied]
    assert len(implied) == 1
    assert implied[0].item.item_id == "CVE-2026-0100"
    assert implied[0].target.target_id == "lab-nas"
    assert implied[0].status == "unpatched"
    assert implied[0].state_bucket == "open"
    assert implied[0].is_overdue is True  # past due_date 2026-09-20
    assert implied[0].is_unplanned_past_grace is True  # 49 days > 14

    # CVE-2026-0100 on corp-gw: raised 2026-09-01, started 09-03, resolved 09-11 => TTF=10, active=8
    corp_cve = next(e for e in ds.exposures if e.item.item_id == "CVE-2026-0100" and e.target.target_id == "corp-gw")
    assert corp_cve.time_to_fix_days == 10
    assert corp_cve.active_days == 8
    assert corp_cve.state_bucket == "closed"

    # INC-009 on corp-gw slipped past PI-2026-Q3 end (2026-09-30)
    inc = next(e for e in ds.exposures if e.item.item_id == "INC-009")
    assert inc.is_overdue is True
    assert any("past planned pi end" in r for r in inc.overdue_reasons)

    # Summary metrics
    summary = compute_summary_metrics(ds.exposures, group_by="team")
    assert summary.overall.total == 7
    assert summary.overall.closed_count == 4
    assert summary.overall.open_count == 3
    assert summary.overall.implied_count == 1
    assert summary.overall.kev_open_count == 1
    assert summary.overall.internet_open_count == 2
    assert summary.overall.bridge_open_count == 1

    # Filtering & query (including new exposure, priority, criticality, data class, auth, compliance, controls)
    open_kev = filter_exposures(ds.exposures, {"state": "open", "kev": "true"})
    assert len(open_kev) == 1
    not_homelab = filter_exposures(ds.exposures, {"team": "!Homelab"})
    assert all(e.target.team != "Homelab" for e in not_homelab)
    q_res = filter_exposures(ds.exposures, {}, query_expr="severity == 'critical' and state == 'closed'")
    assert len(q_res) == 1

    inet_only = filter_exposures(ds.exposures, {"exposure": "internet"})
    assert len(inet_only) == 5
    inet_no_intranet = filter_exposures(ds.exposures, {"exposure": "internet,!intranet"})
    assert all(e.target.target_id == "idp-core" for e in inet_no_intranet)
    bridge_only = filter_exposures(ds.exposures, {"bridge": "true"})
    assert all(e.target.target_id == "corp-gw" for e in bridge_only)
    cr0_only = filter_exposures(ds.exposures, {"criticality": "CR0"})
    assert all(e.target.criticality == "critical" for e in cr0_only)
    pci_only = filter_exposures(ds.exposures, {"compliance": "PCI-DSS"})
    assert all(e.target.target_id == "corp-gw" for e in pci_only)
    q_new = filter_exposures(
        ds.exposures,
        {},
        query_expr="is_internet_facing and is_network_bridge and state == 'open'",
    )
    assert len(q_new) == 1
    assert q_new[0].item.item_id == "INC-009"

    # Grouping, SAFe filters & sorting
    vs_dc = filter_exposures(ds.exposures, {"value-stream": "Digital Commerce"})
    assert all(e.target.value_stream == "Digital Commerce" for e in vs_dc)
    art_trust = filter_exposures(ds.exposures, {"art": "Trust ART"})
    assert all(e.target.target_id == "idp-core" for e in art_trust)
    grouped_art = group_exposures(ds.exposures, group_by="art")
    assert any(name == "Core Platform ART" for name, _ in grouped_art)
    grouped_vs = group_exposures(ds.exposures, group_by="vs")
    assert any(name == "Digital Commerce" for name, _ in grouped_vs)

    sorted_desc = sort_exposures(ds.exposures, sort_by="-severity,item_id")
    assert sorted_desc[0].item.severity == "critical"
    sorted_prio = sort_exposures(ds.exposures, sort_by="-priority,-priority_score")
    assert sorted_prio[0].priority_score >= sorted_prio[-1].priority_score
    grouped = group_exposures(ds.exposures, group_by="pi")
    assert any("PI-2026-Q4" in name for name, _ in grouped)
    grouped_prio = group_exposures(ds.exposures, group_by="priority")
    assert grouped_prio[0][0] == "immediate (P0)"
    grouped_exp = group_exposures(ds.exposures, group_by="exposure")
    assert "internet" in grouped_exp[0][0]
    grouped_crit = group_exposures(ds.exposures, group_by="criticality")
    assert grouped_crit[0][0] == "critical (CR0)"
    grouped_inet = group_exposures(ds.exposures, group_by="internet-facing")
    assert grouped_inet[0][0] == "Internet-Facing"


def test_validation_guardrails_duplicates_broken_fks_and_dates(tmp_path: Path):
    d = tmp_path / "bad"
    d.mkdir()
    (d / "targets.csv").write_text(
        "target_id,target_name,team,environment,exposure,components,criticality\n"
        "t1,Svc 1,Core,prod,internet,nginx:1.0.0,CR0\n",
        encoding="utf-8",
    )
    (d / "items.csv").write_text(
        "item_id,item_type,title,severity,affected_components,raised_at,due_date,cvss_score,epss\n"
        "I1,badtype,Bad Item,extreme,nginx,2026-05-10,2026-05-01,12.5,2.0\n",
        encoding="utf-8",
    )
    (d / "remediations.csv").write_text(
        "item_id,target_id,component,status,started_at,resolved_at\n"
        "MISSING_ITEM,t1,,patched,,2026-05-12\n"
        "I1,MISSING_TARGET,,patched,,2026-05-12\n"
        "I1,t1,,bogus_status,,\n"
        "I1,t1,nginx,patched,2026-05-15,2026-05-12\n"
        "I1,t1,nginx,in_progress,2026-05-15,2026-05-16\n",
        encoding="utf-8",
    )

    loaded = load_secops_tables(d)
    ds = build_dataset(loaded, today=datetime.date(2026, 6, 1))
    codes = {i.code for i in ds.issues}
    assert {
        "invalid_item_type",
        "invalid_severity",
        "inconsistent_dates",
        "invalid_cvss_score",
        "invalid_epss",
        "broken_item_link",
        "broken_target_link",
        "invalid_status",
        "duplicate_remediation_key",
        "open_item_has_resolved_at",
    }.issubset(codes)
    # Duplicate key keeps last row (in_progress)
    assert len(ds.exposures) == 1
    assert ds.exposures[0].status == "in_progress"


def test_validation_guardrails_new_exposure_and_classification_fields(tmp_path: Path):
    d = tmp_path / "bad_new"
    d.mkdir()
    (d / "targets.csv").write_text(
        "target_id,target_name,team,environment,exposure,components,criticality,data_classification,auth_boundary\n"
        "t1,Svc 1,Core,mars,bogus_zone,nginx:1.0.0,tier99,topsecret,magic_auth\n"
        "t2,Svc 2,Core,prod,,nginx:1.0.0,,internal,corp_sso\n",
        encoding="utf-8",
    )
    (d / "items.csv").write_text(
        "item_id,item_type,title,severity,affected_components,raised_at,exploit_maturity\n"
        "I1,cve,Test CVE,high,nginx,2026-05-10,unknown_maturity\n",
        encoding="utf-8",
    )
    (d / "remediations.csv").write_text(
        "item_id,target_id,component,status,compensating_control,reachability\n"
        "I1,t1,nginx,in_progress,bad_control,bad_reach\n",
        encoding="utf-8",
    )
    loaded = load_secops_tables(d)
    ds = build_dataset(loaded, today=datetime.date(2026, 6, 1))
    codes = {i.code for i in ds.issues}
    assert {
        "invalid_environment",
        "invalid_exposure",
        "missing_target_exposure",
        "invalid_criticality",
        "missing_target_criticality",
        "invalid_data_classification",
        "invalid_auth_boundary",
        "invalid_exploit_maturity",
        "invalid_compensating_control",
        "invalid_reachability",
    }.issubset(codes)
