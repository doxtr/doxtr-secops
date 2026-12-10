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
        "target_id,target_name,team,value_stream,art,environment,exposure,components,criticality,data_classification,auth_boundary,compliance\n"
        "edge-gw,Customer Gateway,Edge Routing,Digital Commerce,Platform ART,prod,internet;intranet,nginx:1.25.3;openssl:3.2.1,critical (CR0),restricted,unauthenticated,PCI-DSS;ISO27001\n"
        "lab-proxy,Homelab Proxy,Homelab,,,homelab,intranet,nginx:1.24.0,medium (CR2),internal,corp_sso,\n",
        encoding="utf-8",
    )
    (d / "items.csv").write_text(
        "item_id,item_type,title,severity,affected_components,affected_versions,fixed_version,raised_at,due_date,cve_ids,cvss_score,kev,epss,exploit_maturity\n"
        "CVE-2024-7347,cve,nginx mp4 buffer over-read,high,nginx,<1.25.4,1.25.4,2024-08-14,2024-09-14,,7.5,true,42.5%,active\n"
        "PING-SA-2026-014,advisory,PingFederate Auth Bypass,critical,pingfederate,<11.2.1,11.2.1,2026-02-01,2026-02-15,CVE-2026-1001,9.8,no,0.85,poc\n",
        encoding="utf-8",
    )
    (d / "remediations.csv").write_text(
        "item_id,target_id,component,status,current_version,remediation_type,compensating_control,reachability,reported_by,started_at,resolved_at,planned_pi,planned_sprint,planned_date,ticket,notes\n"
        "CVE-2024-7347,edge-gw,nginx,upgraded,1.25.4,version_upgrade,none,verified,alice,2024-08-16,2024-08-20,,,,SEC-101,Rolled out\n",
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
    assert cve_item.exploit_maturity == "active"

    t_edge = loaded.targets[0]
    assert t_edge.value_stream == "Digital Commerce"
    assert t_edge.art == "Platform ART"
    assert t_edge.exposure == ("internet", "intranet")
    assert t_edge.is_internet_facing is True
    assert t_edge.is_network_bridge is True
    assert t_edge.compliance == ("PCI-DSS", "ISO27001")
    assert t_edge.data_classification == "restricted"
    assert t_edge.auth_boundary == "unauthenticated"

    rem0 = loaded.remediations[0]
    assert rem0.compensating_control == "none"
    assert rem0.reachability == "verified"

    adv_item = loaded.items[1]
    assert adv_item.cve_ids == ("CVE-2026-1001",)
    assert adv_item.kev is False


def test_missing_mandatory_exposure_or_criticality_columns(tmp_path: Path):
    d = tmp_path / "missing_cols"
    d.mkdir()
    (d / "targets.csv").write_text(
        "target_id,target_name,team,environment,components\n"
        "svc-1,Portal,Web,prod,nginx:1.25.3\n",
        encoding="utf-8",
    )
    (d / "items.csv").write_text(
        "item_id,item_type,title,severity,raised_at\n"
        "RISK-1,risk,TLS,low,2026-09-01\n",
        encoding="utf-8",
    )
    loaded = load_secops_tables(d)
    assert any(
        i.code == "missing_required_columns"
        and "exposure" in i.message
        and "criticality" in i.message
        for i in loaded.issues
    )


def test_load_xlsx_workbook_with_native_dates(tmp_path: Path):
    xlsx_path = tmp_path / "tracker.xlsx"
    wb = openpyxl.Workbook()
    ws_t = wb.active
    ws_t.title = "targets"
    ws_t.append(["target_id", "target_name", "team", "environment", "exposure", "components", "criticality"])
    ws_t.append(["svc-1", "Portal", "Web", "prod", "internet", "nginx:1.25.3", "CR0"])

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
        ["target_id", "target_name", "team", "environment", "exposure", "components", "criticality"],
        ["db-1", "Auth DB", "Identity", "prod", "intranet", "postgres:16.1", "CR0"],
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


def test_load_fods_workbook_with_validations_and_annotations(tmp_path: Path):
    fods_path = tmp_path / "tracker.fods"
    fods_path.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<office:document xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
                 xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0"
                 xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"
                 office:mimetype="application/vnd.oasis.opendocument.spreadsheet"
                 office:version="1.2">
  <office:body>
    <office:spreadsheet>
      <table:content-validations>
        <table:content-validation table:name="val_status" table:allow-empty-cell="true"
                                  table:display-list="unsorted"
                                  table:condition="of:cell-content-is-in-list(&quot;unpatched&quot;;&quot;patched&quot;)"/>
      </table:content-validations>
      <table:table table:name="README">
        <table:table-row>
          <table:table-cell office:value-type="string"><text:p>Instructions</text:p></table:table-cell>
        </table:table-row>
      </table:table>
      <table:table table:name="Targets">
        <table:table-row>
          <table:table-cell office:value-type="string">
            <office:annotation><text:p>Unique target identifier</text:p></office:annotation>
            <text:p>target_id</text:p>
          </table:table-cell>
          <table:table-cell office:value-type="string"><text:p>target_name</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>team</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>environment</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>exposure</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>components</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>criticality</text:p></table:table-cell>
        </table:table-row>
        <table:table-row>
          <table:table-cell office:value-type="string"><text:p>edge-gw</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>Edge Gateway</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>Routing</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>prod</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>internet</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>nginx:1.25.3</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>CR0</text:p></table:table-cell>
        </table:table-row>
      </table:table>
      <table:table table:name="Items">
        <table:table-row>
          <table:table-cell office:value-type="string"><text:p>item_id</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>item_type</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>title</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>severity</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>affected_components</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>affected_versions</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>raised_at</text:p></table:table-cell>
        </table:table-row>
        <table:table-row>
          <table:table-cell office:value-type="string"><text:p>CVE-2026-1001</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>cve</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>HTTP/2 DoS</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>high</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>nginx</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>&lt;1.25.4</text:p></table:table-cell>
          <table:table-cell office:value-type="date" office:date-value="2026-09-10"><text:p>2026-09-10</text:p></table:table-cell>
        </table:table-row>
      </table:table>
      <table:table table:name="Remediations">
        <table:table-row>
          <table:table-cell office:value-type="string"><text:p>item_id</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>target_id</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>status</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>resolved_at</text:p></table:table-cell>
        </table:table-row>
        <table:table-row>
          <table:table-cell office:value-type="string"><text:p>CVE-2026-1001</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>edge-gw</text:p></table:table-cell>
          <table:table-cell office:value-type="string" table:content-validation-name="val_status"><text:p>patched</text:p></table:table-cell>
          <table:table-cell office:value-type="date" office:date-value="2026-09-15"><text:p>2026-09-15</text:p></table:table-cell>
        </table:table-row>
      </table:table>
      <table:table table:name="_lists">
        <table:table-row>
          <table:table-cell office:value-type="string"><text:p>unpatched</text:p></table:table-cell>
        </table:table-row>
      </table:table>
    </office:spreadsheet>
  </office:body>
</office:document>
""",
        encoding="utf-8",
    )
    loaded = load_secops_tables(fods_path)
    assert len(loaded.targets) == 1
    assert loaded.targets[0].target_id == "edge-gw"
    assert len(loaded.items) == 1
    assert loaded.items[0].raised_at == datetime.date(2026, 9, 10)
    assert len(loaded.remediations) == 1
    assert loaded.remediations[0].status == "patched"
    assert not loaded.issues


def test_load_tsv_directory(tmp_path: Path):
    d = tmp_path / "secops_tsv"
    d.mkdir()
    (d / "targets.tsv").write_text(
        "target_id\ttarget_name\tteam\tenvironment\texposure\tcomponents\tcriticality\n"
        "edge-gw\tEdge Gateway\tRouting\tprod\tinternet\tnginx:1.25.3\tCR0\n",
        encoding="utf-8",
    )
    (d / "items.tsv").write_text(
        "item_id\titem_type\ttitle\tseverity\traised_at\n"
        "RISK-1\trisk\tTLS rotation\tlow\t2026-09-01\n",
        encoding="utf-8",
    )
    (d / "remediations.tsv").write_text(
        "item_id\ttarget_id\tstatus\n"
        "RISK-1\tedge-gw\tin_progress\n",
        encoding="utf-8",
    )
    loaded = load_secops_tables(d)
    assert len(loaded.targets) == 1
    assert len(loaded.items) == 1
    assert len(loaded.remediations) == 1
    assert not loaded.issues
