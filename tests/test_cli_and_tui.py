"""Tests for standalone ``doxtr-secops`` Click CLI and interactive Textual TUI."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import openpyxl
from click.testing import CliRunner
from textual.widgets import Button, DataTable, Input, Select

from doxtr_secops.cli.main import cli, load_dataset_from_project_config
from doxtr_secops.config import load_secops_config
from doxtr_secops.tui import SecopsTuiApp


def test_cli_init_export_ingest_validate_and_status(tmp_path: Path):
    runner = CliRunner()
    proj = tmp_path / "secops-demo"

    res_init = runner.invoke(cli, ["init", str(proj), "--with-makefile"])
    assert res_init.exit_code == 0, res_init.output
    assert (proj / "secops.toml").is_file()
    assert (proj / "catalog" / "assets.yaml").is_file()
    assert (proj / "Makefile").is_file()

    cfg_path = proj / "secops.toml"
    res_val = runner.invoke(cli, ["validate", "--config", str(cfg_path), "--json"])
    assert res_val.exit_code == 0, res_val.output
    val_data = json.loads(res_val.output)
    assert val_data["ok"] is True
    assert val_data["targets"] == 3

    res_status = runner.invoke(cli, ["status", "--config", str(cfg_path), "--top-n", "2"])
    assert res_status.exit_code == 0, res_status.output
    assert "Checkout" in res_status.output
    assert "Application Health Summary" in res_status.output

    res_exp = runner.invoke(cli, ["export-xlsx", "--config", str(cfg_path), "--art", "Payments-ART"])
    assert res_exp.exit_code == 0, res_exp.output
    wb_path = proj / "outbox" / "payments-art" / "team-checkout.xlsx"
    assert wb_path.is_file()

    # Simulate non-Git team edit and drop into inbox/
    wb = openpyxl.load_workbook(wb_path)
    ws = wb["Action Queue"]
    hdr = next(r for r in range(1, ws.max_row + 1) if ws.cell(row=r, column=1).value == "item_id")
    cols = {str(ws.cell(row=hdr, column=c).value): c for c in range(1, ws.max_column + 1)}
    for r in range(hdr + 1, ws.max_row + 1):
        if ws.cell(row=r, column=cols["item_id"]).value == "CVE-2027-0412":
            ws.cell(row=r, column=cols["status"]).value = "patched"
            ws.cell(row=r, column=cols["ticket"]).value = "PAY-500"
    inbox_wb = proj / "inbox" / "team-checkout.xlsx"
    wb.save(inbox_wb)
    wb.close()

    res_dry = runner.invoke(cli, ["ingest", str(proj / "inbox"), "--config", str(cfg_path), "--dry-run"])
    assert res_dry.exit_code == 0, res_dry.output
    assert "Dry Run" in res_dry.output

    res_ing = runner.invoke(cli, ["ingest", str(proj / "inbox"), "--config", str(cfg_path), "--archive", str(proj / "inbox" / "done")])
    assert res_ing.exit_code == 0, res_ing.output
    assert not inbox_wb.exists()
    assert any((proj / "inbox" / "done").glob("*team-checkout.xlsx"))


def test_tui_filter_triage_new_finding_and_export(tmp_path: Path):
    runner = CliRunner()
    proj = tmp_path / "tui-demo"
    assert runner.invoke(cli, ["init", str(proj)]).exit_code == 0
    cfg = load_secops_config(proj / "secops.toml")

    async def _exercise_tui() -> None:
        app = SecopsTuiApp(cfg)
        async with app.run_test() as pilot:
            await pilot.pause()
            tbl = app.query_one("#tui-table", DataTable)
            initial_count = tbl.row_count
            assert initial_count >= 2

            # Toggle open-only off and back on
            await pilot.press("o")
            await pilot.pause()
            btn = app.query_one("#tui-open-toggle", Button)
            assert "OFF" in str(btn.label)
            await pilot.press("o")
            await pilot.pause()

            # Open TriageModal on top row, change ticket & status, save
            await pilot.press("e")
            await pilot.pause()
            app.screen.query_one("#triage-status", Select).value = "in_progress"
            app.screen.query_one("#triage-ticket", Input).value = "TUI-777"
            app.screen.query_one("#triage-notes", Input).value = "Triaged in TUI"
            await pilot.click("#triage-save")
            await pilot.pause()

            # Create a new finding via NewFindingModal
            await pilot.press("n")
            await pilot.pause()
            app.screen.query_one("#nf-title", Input).value = "New TUI Incident"
            app.screen.query_one("#nf-ticket", Input).value = "INC-88"
            await pilot.click("#nf-save")
            await pilot.pause()

            # Export xlsx directly from TUI
            await pilot.press("x")
            await pilot.pause()

    asyncio.run(_exercise_tui())

    ds_after = load_dataset_from_project_config(cfg)
    assert any(r.ticket == "TUI-777" and r.notes == "Triaged in TUI" for r in ds_after.remediations)
    assert any(it.title == "New TUI Incident" for it in ds_after.items.values())
    assert any((proj / "outbox").rglob("team-*.xlsx"))
