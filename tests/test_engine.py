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
        "target_id,target_name,team,department,environment,components,criticality\n"
        "corp-gw,Customer Gateway,Edge Routing,Platform,prod,nginx:1.25.3;openssl:3.2.1,critical\n"
        "idp-core,Customer Auth Cloud,Identity Platform,Security,prod,pingfederate:11.2.0,critical\n"
        "lab-nas,Homelab NAS,Homelab,,homelab,nginx:1.24.0,low\n",
        encoding="utf-8",
    )
    (d / "items.csv").write_text(
        "item_id,item_type,title,severity,affected_components,affected_versions,fixed_version,raised_at,due_date,kev,cvss_score\n"
        "CVE-2026-0100,cve,nginx HTTP/3 crash,critical,nginx,<1.25.4,1.25.4,2026-09-01,2026-09-20,true,9.1\n"
        "PING-SA-2026-014,advisory,PingFederate Auth Bypass,high,pingfederate,<11.2.1,11.2.1,2026-10-01,2026-11-15,false,8.2\n"
        "BB-108,bug_bounty,Gateway SSRF,medium,nginx,,2026-10-05,,2026-10-05,,false,6.1\n"
        "RISK-024,risk,Legacy TLS policy,low,,,,2026-08-01,,,false,\n"
        "INC-009,incident,Exposed admin panel,high,,,,2026-10-10,2026-10-25,false,\n",
        encoding="utf-8",
    )
    # Fix BB-108 header above: fixed_version empty, raised_at=2026-10-05
    (d / "items.csv").write_text(
        "item_id,item_type,title,severity,affected_components,affected_versions,fixed_version,raised_at,due_date,kev,cvss_score\n"
        "CVE-2026-0100,cve,nginx HTTP/3 crash,critical,nginx,<1.25.4,1.25.4,2026-09-01,2026-09-20,true,9.1\n"
        "PING-SA-2026-014,advisory,PingFederate Auth Bypass,high,pingfederate,<11.2.1,11.2.1,2026-10-01,2026-11-15,false,8.2\n"
        "BB-108,bug_bounty,Gateway SSRF,medium,nginx,,,2026-10-05,,false,6.1\n"
        "RISK-024,risk,Legacy TLS policy,low,,,,2026-08-01,,,false,\n"
        "INC-009,incident,Exposed admin panel,high,,,,2026-10-10,2026-10-25,false,\n",
        encoding="utf-8",
    )
    (d / "remediations.csv").write_text(
        "item_id,target_id,component,status,started_at,resolved_at,planned_pi,planned_sprint,planned_date,ticket\n"
        "CVE-2026-0100,corp-gw,nginx,patched,2026-09-03,2026-09-11,,,,SEC-1\n"
        "PING-SA-2026-014,idp-core,,in_progress,2026-10-05,,PI-2026-Q4,S26-4,,SEC-2\n"
        "BB-108,corp-gw,nginx,mitigated,2026-10-06,2026-10-12,,,,SEC-3\n"
        "BB-108,lab-nas,nginx,not_applicable,,2026-10-08,,,,SEC-4\n"
        "RISK-024,idp-core,,accepted,,2026-08-20,,,,SEC-5\n"
        "INC-009,corp-gw,,in_progress,2026-10-11,,PI-2026-Q3,,,SEC-6\n",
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

    # Filtering & query
    open_kev = filter_exposures(ds.exposures, {"state": "open", "kev": "true"})
    assert len(open_kev) == 1
    not_homelab = filter_exposures(ds.exposures, {"team": "!Homelab"})
    assert all(e.target.team != "Homelab" for e in not_homelab)
    q_res = filter_exposures(ds.exposures, {}, query_expr="severity == 'critical' and state == 'closed'")
    assert len(q_res) == 1

    # Grouping & sorting
    sorted_desc = sort_exposures(ds.exposures, sort_by="-severity,item_id")
    assert sorted_desc[0].item.severity == "critical"
    grouped = group_exposures(ds.exposures, group_by="pi")
    assert any("PI-2026-Q4" in name for name, _ in grouped)


def test_validation_guardrails_duplicates_broken_fks_and_dates(tmp_path: Path):
    d = tmp_path / "bad"
    d.mkdir()
    (d / "targets.csv").write_text(
        "target_id,target_name,team,environment,components\n"
        "t1,Svc 1,Core,prod,nginx:1.0.0\n",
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
