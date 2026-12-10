"""End-to-end tests for scoped team XLSX export, Excel formulas, tamper/conflict checks, and ingest."""

from __future__ import annotations

import datetime
import json
from pathlib import Path

import openpyxl

from doxtr_secops.cli.main import load_dataset_from_project_config
from doxtr_secops.config import load_secops_config
from doxtr_secops.cve_cache import OfflineCveCache
from doxtr_secops.workbook import _build_period_dropdown_values, export_team_workbooks, ingest_workbooks


def _setup_hub_repo(root: Path) -> Path:
    (root / "catalog").mkdir(parents=True)
    (root / "data" / "remediations" / "payments-art").mkdir(parents=True)
    (root / "inbox").mkdir()
    (root / "outbox").mkdir()

    (root / "secops.toml").write_text(
        """
[paths]
targets = "catalog/assets.yaml"
items = "data/items.csv"
remediations = "data/remediations"
remediations_dir = "data/remediations"
inbox = "inbox"
outbox = "outbox"
cve_cache = "catalog/cve-cache.json"

[settings]
id_prefix = "SEC"
grace_days = 14
today = "2027-02-15"

[calendars]
pi = { file = "data/pi_sprints.csv", section = "PI" }
sprint = { file = "data/pi_sprints.csv", section = "Sprint" }
""",
        encoding="utf-8",
    )
    (root / "catalog" / "assets.yaml").write_text(
        """
value_streams:
  - name: Digital Commerce
    arts:
      - name: Payments ART
        teams:
          - name: Checkout
            targets:
              - target_id: checkout-api
                target_name: Checkout API
                environment: prod
                exposure: internet;intranet
                criticality: CR0
                data_classification: restricted
                auth_boundary: customer_auth
                compliance: [PCI-DSS]
                components: { envoy: "1.30.1", openssl: "3.2.1" }
          - name: Ledger
            targets:
              - target_id: ledger-core
                target_name: Ledger Core
                environment: prod
                exposure: intranet
                criticality: CR1
                components: { openssl: "3.2.1" }
""",
        encoding="utf-8",
    )
    (root / "catalog" / "cve-cache.json").write_text(
        json.dumps({
            "CVE-2027-9001": {
                "title": "Cached Envoy HTTP3 issue",
                "severity": "critical",
                "cvss_score": 9.4,
                "kev": True,
                "epss": 0.91,
                "exploit_maturity": "active",
            }
        }),
        encoding="utf-8",
    )
    (root / "data" / "pi_sprints.csv").write_text(
        "section,name,start,end\n"
        "PI,PI-2027-Q1,2027-01-01,2027-03-31\n"
        "Sprint,S27-4,2027-02-15,2027-02-28\n",
        encoding="utf-8",
    )
    (root / "data" / "items.csv").write_text(
        "item_id,item_type,title,severity,affected_components,affected_versions,fixed_version,raised_at,due_date,owner_team,cve_ids,cvss_score,cvss_vector,cwe,kev,epss,exploit_maturity,url,tags\n"
        "CVE-2027-0412,cve,Envoy crash,critical,envoy,<1.30.2,1.30.2,2027-02-01,,,CVE-2027-0412,9.1,CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H,CWE-400,true,0.88,active,,\n"
        "RISK-001,risk,TLS ticket lifetime,low,openssl,<3.2.2,3.2.2,2027-02-05,,,,,,,,,tls\n",
        encoding="utf-8",
    )
    (root / "data" / "remediations" / "payments-art" / "team-checkout.csv").write_text(
        "item_id,target_id,component,status,current_version,remediation_type,compensating_control,reachability,reported_by,started_at,resolved_at,planned_pi,planned_sprint,planned_date,ticket,notes\n"
        "RISK-001,checkout-api,openssl,unpatched,3.2.1,,none,assumed,Checkout,,,PI-2027-Q1,S27-4,,CHK-10,Initial backlog\n",
        encoding="utf-8",
    )
    return root


def test_export_edit_and_ingest_roundtrip(tmp_path: Path):
    root = _setup_hub_repo(tmp_path)
    cfg = load_secops_config(root / "secops.toml")
    ds = load_dataset_from_project_config(cfg)

    exported = export_team_workbooks(ds, out_dir=cfg.outbox_dir_path, arts=["Payments-ART"])
    assert len(exported) == 2

    chk_wb_info = next(w for w in exported if w.team == "Checkout")
    assert chk_wb_info.total_rows == 2  # implied CVE-2027-0412 + explicit RISK-001

    wb = openpyxl.load_workbook(chk_wb_info.path)
    ws = wb["Action Queue"]
    assert ws.protection.sheet is True
    assert ws.protection.autoFilter is False
    assert ws.protection.sort is False
    assert ws.protection.formatColumns is False
    assert ws.column_dimensions["P"].outlineLevel == 1
    assert ws.column_dimensions["P"].hidden is True
    assert ws.column_dimensions["V"].hidden is True

    # Find header row
    header_row = next(r for r in range(1, ws.max_row + 1) if ws.cell(row=r, column=1).value == "item_id")
    cols = {str(ws.cell(row=header_row, column=c).value): c for c in range(1, ws.max_column + 1)}

    # Verify live Excel/LibreOffice formulas exist on data rows
    first_data_r = header_row + 1
    assert str(ws.cell(row=first_data_r, column=cols["score"]).value).startswith("=IF(OR(")
    assert str(ws.cell(row=first_data_r, column=cols["priority"]).value).startswith("=IF(OR(")

    # Edit only the implied CVE row -> leave RISK-001 completely untouched (should be skipped!)
    for r in range(header_row + 1, ws.max_row + 1):
        if ws.cell(row=r, column=cols["item_id"]).value == "CVE-2027-0412":
            ws.cell(row=r, column=cols["status"]).value = "in_progress"
            ws.cell(row=r, column=cols["planned_pi_sprint"]).value = "S27-4"
            ws.cell(row=r, column=cols["ticket"]).value = "CHK-99"
            ws.cell(row=r, column=cols["notes"]).value = "Upgrading envoy"
            ws.cell(row=r, column=cols["compensating_control"]).value = "partial"

    # Add 2 new findings on sheet 2: 1 auto SEC-checkout-001 incident, 1 cached CVE-2027-9001
    nf = wb["New Findings"]
    nf.cell(row=2, column=2).value = "checkout-api"
    nf.cell(row=2, column=3).value = "incident"
    nf.cell(row=2, column=4).value = "Exposed debug route"
    nf.cell(row=2, column=5).value = "high"
    nf.cell(row=2, column=6).value = "active"
    nf.cell(row=2, column=8).value = "in_progress"
    nf.cell(row=2, column=9).value = "PI-2027-Q1 / S27-4"
    nf.cell(row=2, column=10).value = "INC-10"

    nf.cell(row=3, column=1).value = "CVE-2027-9001"
    nf.cell(row=3, column=2).value = "checkout-api"
    nf.cell(row=3, column=3).value = "cve"
    nf.cell(row=3, column=4).value = "Cached Envoy HTTP3 issue"
    nf.cell(row=3, column=8).value = "unpatched"

    inbox_file = cfg.inbox_dir_path / "team-checkout.xlsx"
    wb.save(inbox_file)
    wb.close()

    cache = OfflineCveCache.from_file(cfg.cve_cache_path)
    dry_report = ingest_workbooks(
        inbox_file, config=cfg, dataset=ds, dry_run=True, cve_cache=cache
    )
    assert dry_report.ok is True
    assert dry_report.added_remediations == 1
    assert dry_report.new_items == 2
    assert dry_report.unchanged_rows == 1  # untouched RISK-001 skipped
    assert not dry_report.written_files

    archive_dir = root / "inbox" / "processed"
    real_report = ingest_workbooks(
        cfg.inbox_dir_path,
        config=cfg,
        dataset=ds,
        archive_dir=archive_dir,
        cve_cache=cache,
    )
    assert real_report.ok is True
    assert len(real_report.archived_files) == 1
    assert not inbox_file.exists()

    # Reload dataset and verify persisted CSV state
    ds_after = load_dataset_from_project_config(cfg)
    assert "SEC-checkout-001" in ds_after.items
    assert ds_after.items["SEC-checkout-001"].severity == "critical"
    assert ds_after.items["SEC-checkout-001"].exploit_maturity == "active"
    assert ds_after.items["CVE-2027-9001"].kev is True

    exp_cve = next(e for e in ds_after.exposures if e.item.item_id == "CVE-2027-0412")
    assert exp_cve.is_implied is False
    assert exp_cve.status == "in_progress"
    assert exp_cve.started_at == datetime.date(2027, 2, 15)
    assert exp_cve.planned_pi == "PI-2027-Q1"
    assert exp_cve.planned_sprint == "S27-4"
    assert exp_cve.compensating_control == "partial"


def test_ingest_rejects_tampering_bad_target_and_stale_conflicts(tmp_path: Path):
    root = _setup_hub_repo(tmp_path)
    cfg = load_secops_config(root / "secops.toml")
    ds = load_dataset_from_project_config(cfg)

    exported = export_team_workbooks(ds, out_dir=cfg.outbox_dir_path, teams=["Checkout"])
    wb_path = exported[0].path

    # 1. Tamper read-only title -> rejected
    wb_tamper = openpyxl.load_workbook(wb_path)
    ws_t = wb_tamper["Action Queue"]
    hdr_r = next(r for r in range(1, ws_t.max_row + 1) if ws_t.cell(row=r, column=1).value == "item_id")
    cols = {str(ws_t.cell(row=hdr_r, column=c).value): c for c in range(1, ws_t.max_column + 1)}
    ws_t.cell(row=hdr_r + 1, column=cols["title"]).value = "TAMPERED TITLE"
    tamper_xlsx = cfg.inbox_dir_path / "tampered.xlsx"
    wb_tamper.save(tamper_xlsx)
    wb_tamper.close()

    rep_tamper = ingest_workbooks(tamper_xlsx, config=cfg, dataset=ds)
    assert rep_tamper.ok is False
    assert any(e.column == "title" for e in rep_tamper.errors)

    # 2. Stale conflict: update RISK-001 in Git CSV first, then try ingesting an older edit to RISK-001
    wb_stale = openpyxl.load_workbook(wb_path)
    ws_s = wb_stale["Action Queue"]
    for r in range(hdr_r + 1, ws_s.max_row + 1):
        if ws_s.cell(row=r, column=cols["item_id"]).value == "RISK-001":
            ws_s.cell(row=r, column=cols["notes"]).value = "Stale offline note"
    stale_xlsx = cfg.inbox_dir_path / "stale.xlsx"
    wb_stale.save(stale_xlsx)
    wb_stale.close()

    # Simulate newer Git edit on RISK-001
    (root / "data" / "remediations" / "payments-art" / "team-checkout.csv").write_text(
        "item_id,target_id,component,status,current_version,remediation_type,compensating_control,reachability,reported_by,started_at,resolved_at,planned_pi,planned_sprint,planned_date,ticket,notes\n"
        "RISK-001,checkout-api,openssl,patched,3.2.2,version_upgrade,none,assumed,Checkout,,2027-02-14,,,CHK-10,Already fixed in Git\n",
        encoding="utf-8",
    )
    ds_newer = load_dataset_from_project_config(cfg)
    rep_conflict = ingest_workbooks(stale_xlsx, config=cfg, dataset=ds_newer)
    assert rep_conflict.ok is False
    assert len(rep_conflict.conflicts) == 1

    rep_forced = ingest_workbooks(stale_xlsx, config=cfg, dataset=ds_newer, force=True)
    assert rep_forced.ok is True
    assert rep_forced.updated_remediations == 1


def test_shared_roadmap_calendars_workbook_roundtrip_and_dropdowns(tmp_path: Path):
    root = tmp_path / "repo"
    (root / "catalog").mkdir(parents=True)
    (root / "shared").mkdir(parents=True)
    (root / "data" / "remediations" / "payments-art").mkdir(parents=True)
    (root / "inbox").mkdir()
    (root / "outbox").mkdir()

    (root / "shared" / "pi-periods.csv").write_text(
        "section,name,start,end,row_group,link\n"
        "PI Rhythm,PI27-01,2026-11-09,2027-01-29,pi,\n",
        encoding="utf-8",
    )
    (root / "shared" / "pi-sprints.csv").write_text(
        "section,name,start,end,row_group,link\n"
        "PI Sprints,PI27-01-S6,2027-01-18,2027-01-29,sprint,\n",
        encoding="utf-8",
    )
    (root / "secops.toml").write_text(
        """
[paths]
targets = "catalog/assets.yaml"
items = "data/items.csv"
remediations = "data/remediations"
remediations_dir = "data/remediations"
inbox = "inbox"
outbox = "outbox"

[settings]
id_prefix = "SEC"
grace_days = 14
today = "2027-01-15"

[calendars]
pi = { file = "shared/pi-periods.csv", section = "PI Rhythm" }
sprint = { file = "shared/pi-sprints.csv", section = "PI Sprints" }
""",
        encoding="utf-8",
    )
    (root / "catalog" / "assets.yaml").write_text(
        """
value_streams:
  - name: Digital Commerce
    arts:
      - name: Payments ART
        teams:
          - name: Checkout
            targets:
              - target_id: checkout-api
                target_name: Checkout API
                environment: prod
                exposure: internet
                criticality: CR1
                components: { envoy: "1.30.1", openssl: "3.2.1" }
""",
        encoding="utf-8",
    )
    (root / "data" / "items.csv").write_text(
        "item_id,item_type,title,severity,affected_components,affected_versions,fixed_version,raised_at,due_date,owner_team\n"
        "RISK-001,risk,Envoy tuning,low,envoy,<1.30.2,1.30.2,2027-01-05,,\n"
        "RISK-002,risk,TLS renewal,medium,openssl,<3.2.2,3.2.2,2027-01-05,,\n",
        encoding="utf-8",
    )
    (root / "data" / "remediations" / "payments-art" / "team-checkout.csv").write_text(
        "item_id,target_id,component,status,current_version,remediation_type,compensating_control,reachability,reported_by,started_at,resolved_at,planned_pi,planned_sprint,planned_date,ticket,notes\n"
        "RISK-001,checkout-api,envoy,unpatched,1.30.1,,none,assumed,Checkout,,,PI27-01,,,CHK-1,PI-level plan\n"
        "RISK-002,checkout-api,openssl,in_progress,3.2.1,,none,assumed,Checkout,2027-01-10,,PI27-01,PI27-01-S6,,CHK-2,Sprint-level plan\n",
        encoding="utf-8",
    )

    cfg = load_secops_config(root / "secops.toml")
    ds = load_dataset_from_project_config(cfg)

    dropdown = _build_period_dropdown_values(ds)
    assert dropdown == ["PI27-01 / PI27-01-S6", "PI27-01"]

    exported = export_team_workbooks(ds, out_dir=cfg.outbox_dir_path, teams=["Checkout"])
    assert len(exported) == 1
    wb_path = exported[0].path

    wb = openpyxl.load_workbook(wb_path)
    try:
        ws_lists = wb["_lists"]
        periods_col = next(
            c for c in range(1, ws_lists.max_column + 1) if ws_lists.cell(row=1, column=c).value == "periods"
        )
        list_vals = [
            ws_lists.cell(row=r, column=periods_col).value
            for r in range(2, ws_lists.max_row + 1)
            if ws_lists.cell(row=r, column=periods_col).value is not None
        ]
        assert list_vals == ["PI27-01 / PI27-01-S6", "PI27-01"]
    finally:
        wb.close()

    # Exporting and running ingest --dry-run immediately must report 0 changes & 0 errors
    dry_report = ingest_workbooks(wb_path, config=cfg, dataset=ds, dry_run=True)
    assert dry_report.ok is True
    assert len(dry_report.changes) == 0
    assert dry_report.unchanged_rows == 2

    # Editing Risk-001 cell to standalone sprint token "PI27-01-S6" infers enclosing PI "PI27-01"
    wb_edit = openpyxl.load_workbook(wb_path)
    ws_q = wb_edit["Action Queue"]
    hdr_row = next(r for r in range(1, ws_q.max_row + 1) if ws_q.cell(row=r, column=1).value == "item_id")
    cols = {str(ws_q.cell(row=hdr_row, column=c).value): c for c in range(1, ws_q.max_column + 1)}
    for r in range(hdr_row + 1, ws_q.max_row + 1):
        if ws_q.cell(row=r, column=cols["item_id"]).value == "RISK-001":
            ws_q.cell(row=r, column=cols["planned_pi_sprint"]).value = "PI27-01-S6"
    edited_xlsx = cfg.inbox_dir_path / "team-checkout.xlsx"
    wb_edit.save(edited_xlsx)
    wb_edit.close()

    apply_report = ingest_workbooks(edited_xlsx, config=cfg, dataset=ds)
    assert apply_report.ok is True
    assert apply_report.updated_remediations == 1

    ds_after = load_dataset_from_project_config(cfg)
    exp1 = next(e for e in ds_after.exposures if e.item.item_id == "RISK-001")
    assert exp1.planned_pi == "PI27-01"
    assert exp1.planned_sprint == "PI27-01-S6"
