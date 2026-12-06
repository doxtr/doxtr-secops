"""Tests for CSV directory, XLSX workbook, ODS workbook, and multi-file loaders."""

from __future__ import annotations

import datetime
from pathlib import Path

import openpyxl
import pytest
from odf.opendocument import OpenDocumentSpreadsheet
from odf.table import Table, TableCell, TableRow
from odf.text import P

from doxtr_secops.loader import load_secops_tables


def _write_sample_csv_dir(base: Path) -> Path:
    d = base / "secops_csv"
    d.mkdir(parents=True, exist_ok=True)
    (d / "targets.csv").write_text(
        "target_id,target_name,team,department,environment,components,criticality\n"
        "edge-gw,Customer Gateway,Edge Routing,Platform,prod,nginx:1.25.3;openssl:3.2.1,critical\n"
        "lab-proxy,Homelab Proxy,Homelab,,homelab,nginx:1.24.0,medium\n",
        encoding="utf-8",
    )
    (d / "items.csv").write_text(
        "item_id,item_type,title,severity,affected_components,affected_versions,fixed_version,raised_at,due_date,cve_ids,cvss_score,kev,epss\n"
        "CVE-2024-7347,cve,nginx mp4 buffer over-read,high,nginx,<1.25.4,1.25.4,2024-08-14,2024-09-14,,7.5,true,42.5%\n"
        "PING-SA-2026-014,advisory,PingFederate Auth Bypass,critical,pingfederate,<11.2.1,11.2.1,2026-02-01,2026-02-15,CVE-2026-1001,9.8,no,0.85\n",
        encoding="utf-8",
    )
    (d / "remediations.csv").write_text(
        "item_id,target_id,component,status,current_version,remediation_type,reported_by,started_at,resolved_at,planned_pi,planned_sprint,planned_date,ticket,notes\n"
        "CVE-2024-7347,edge-gw,nginx,upgraded,1.25.4,version_upgrade,alice,2024-08-16,2024-08-20,,,,SEC-101,Rolled out\n",
        encoding="utf-8",
    )
    return d


def test_load_csv_directory(tmp_path: Path):
    csv_dir = _write_sample_csv_dir(tmp_path)
    noted = []
    loaded = load_secops_tables(csv_dir, note_dependency=noted.append)
    assert len(loaded.targets) == 2
    assert len(loaded.items) == 2
    assert len(loaded.remediations) == 1
    assert len(noted) == 3

    cve_item = loaded.items[0]
    assert cve_item.item_type == "cve"
    assert cve_item.cve_ids == ("CVE-2024-7347",)
    assert cve_item.kev is True
    assert cve_item.epss == pytest.approx(0.425)
    assert cve_item.cvss_score == pytest.approx(7.5)

    adv_item = loaded.items[1]
    assert adv_item.cve_ids == ("CVE-2026-1001",)
    assert adv_item.kev is False


def test_load_xlsx_workbook_with_native_dates(tmp_path: Path):
    xlsx_path = tmp_path / "tracker.xlsx"
    wb = openpyxl.Workbook()
    ws_t = wb.active
    ws_t.title = "targets"
    ws_t.append(["target_id", "target_name", "team", "environment", "components"])
    ws_t.append(["svc-1", "Portal", "Web", "prod", "nginx:1.25.3"])

    ws_i = wb.create_sheet("items")
    ws_i.append(["item_id", "item_type", "title", "severity", "affected_components", "affected_versions", "raised_at"])
    ws_i.append(["CVE-2026-0001", "cve", "Sample CVE", "critical", "nginx", "<1.25.4", datetime.date(2026, 3, 1)])

    ws_r = wb.create_sheet("remediations")
    ws_r.append(["item_id", "target_id", "status", "started_at", "resolved_at"])
    ws_r.append(["CVE-2026-0001", "svc-1", "patched", datetime.date(2026, 3, 2), datetime.date(2026, 3, 5)])
    wb.save(xlsx_path)

    loaded = load_secops_tables(xlsx_path)
    assert len(loaded.targets) == 1
    assert loaded.items[0].raised_at == datetime.date(2026, 3, 1)
    assert loaded.remediations[0].resolved_at == datetime.date(2026, 3, 5)


def test_load_ods_workbook(tmp_path: Path):
    ods_path = tmp_path / "tracker.ods"
    doc = OpenDocumentSpreadsheet()

    def _add_sheet(name: str, rows: list[list[str]]) -> None:
        tbl = Table(name=name)
        for r in rows:
            tr = TableRow()
            for c in r:
                tc = TableCell()
                tc.addElement(P(text=c))
                tr.addElement(tc)
            tbl.addElement(tr)
        doc.spreadsheet.addElement(tbl)

    _add_sheet("Targets", [
        ["target_id", "target_name", "team", "environment", "components"],
        ["db-1", "Auth DB", "Identity", "prod", "postgres:16.1"],
    ])
    _add_sheet("Items", [
        ["item_id", "item_type", "title", "severity", "affected_components", "affected_versions", "raised_at"],
        ["RISK-01", "risk", "Legacy Auth", "medium", "postgres", "<16.2", "2026-01-10"],
    ])
    doc.save(str(ods_path))

    loaded = load_secops_tables(ods_path)
    assert len(loaded.targets) == 1
    assert len(loaded.items) == 1
    assert len(loaded.remediations) == 0
    assert any(i.code == "missing_remediations_table" for i in loaded.issues)


def test_load_glob_remediations_and_invalid_dates(tmp_path: Path):
    csv_dir = _write_sample_csv_dir(tmp_path)
    team_b = tmp_path / "team_b_rems.csv"
    team_b.write_text(
        "item_id,target_id,status,resolved_at\n"
        "CVE-2024-7347,lab-proxy,in_progress,not-a-date\n",
        encoding="utf-8",
    )
    loaded = load_secops_tables(
        csv_dir,
        remediations_path=f"{csv_dir / 'remediations.csv'}, {team_b}",
    )
    assert len(loaded.remediations) == 2
    assert any(i.code == "invalid_date" for i in loaded.issues)
