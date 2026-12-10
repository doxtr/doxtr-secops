"""Tests for doxtr-roadmap / doxtr-data-core PI & sprint calendar resolution."""

from __future__ import annotations

import datetime
from pathlib import Path
from types import SimpleNamespace

from doxtr_secops.periods import (
    build_secops_period_context,
    classify_period_kind,
    collect_calendar_entries,
    resolve_planned_window,
)
from doxtr_secops.storage import parse_planned_pi_sprint


def test_period_calendar_resolution_and_composite_sprint(tmp_path: Path):
    cal_file = tmp_path / "pi_sprints.csv"
    cal_file.write_text(
        "section,name,start,end\n"
        "PI,PI-2026-Q4,2026-10-01,2026-12-31\n"
        "Sprint,PI-2026-Q4-S1,2026-10-01,2026-10-14\n"
        "Sprint,PI-2026-Q4-S2,2026-10-15,2026-10-28\n",
        encoding="utf-8",
    )

    cfg = SimpleNamespace(
        doxtr_period_calendars={
            "current-pi": {"file": str(cal_file), "section": "PI"},
        },
        doxtr_roadmap_period_calendars={
            "current-sprint": {"file": str(cal_file), "section": "Sprint"},
        },
        doxtr_secops_period_calendars={},
    )

    ctx, idx, entries = build_secops_period_context(
        cfg,
        srcdir=str(tmp_path),
        docdir=".",
        today=datetime.date(2026, 10, 20),
    )

    assert len(entries) == 3
    w1, src1, unres1 = resolve_planned_window("PI-2026-Q4", "S2", None, ctx=ctx, name_index=idx)
    assert w1 == (datetime.date(2026, 10, 15), datetime.date(2026, 10, 28))
    assert src1 == "sprint"
    assert unres1 == []

    w2, src2, unres2 = resolve_planned_window("PI-2026-Q4", "", None, ctx=ctx, name_index=idx)
    assert w2 == (datetime.date(2026, 10, 1), datetime.date(2026, 12, 31))
    assert src2 == "pi"
    assert unres2 == []

    w3, src3, unres3 = resolve_planned_window("PI-UNKNOWN", "", datetime.date(2026, 11, 1), ctx=ctx, name_index=idx)
    assert w3 == (datetime.date(2026, 11, 1), datetime.date(2026, 11, 1))
    assert src3 == "date"
    assert "PI-UNKNOWN" in unres3


def test_classify_period_kind_boundaries():
    for label in ("PI", "PI Rhythm", "PIs", "Program Increments", "current-pi"):
        assert classify_period_kind(label) == "pi", label
    for label in ("Sprint", "PI Sprints", "PI-Sprints", "current-sprint", "Iterations"):
        assert classify_period_kind(label) == "sprint", label
    for label in ("API Releases", "Epic Milestones", "Pipeline", "Freeze Window", ""):
        assert classify_period_kind(label) == "", label


def test_shared_roadmap_csvs_with_display_sections(tmp_path: Path):
    pi_file = tmp_path / "pi-periods.csv"
    pi_file.write_text(
        "section,name,start,end,row_group,link\n"
        "PI Rhythm,PI27-01,2026-11-09,2027-01-29,pi,\n",
        encoding="utf-8",
    )
    sprint_file = tmp_path / "pi-sprints.csv"
    sprint_file.write_text(
        "section,name,start,end,row_group,link\n"
        "PI Sprints,PI27-01-S6,2027-01-18,2027-01-29,sprint,\n",
        encoding="utf-8",
    )

    cfg = SimpleNamespace(
        doxtr_period_calendars={},
        doxtr_roadmap_period_calendars={},
        doxtr_secops_period_calendars={
            "pi": {"file": str(pi_file), "section": "PI Rhythm"},
            "sprint": {"file": str(sprint_file), "section": "PI Sprints"},
        },
    )
    ctx, _idx, entries = build_secops_period_context(cfg, srcdir=str(tmp_path), docdir=".", today=datetime.date(2027, 1, 10))
    assert entries == [
        ("PI27-01", datetime.date(2026, 11, 9), datetime.date(2027, 1, 29), "pi"),
        ("PI27-01-S6", datetime.date(2027, 1, 18), datetime.date(2027, 1, 29), "sprint"),
    ]
    assert parse_planned_pi_sprint("PI27-01", entries) == ("PI27-01", "")
    assert parse_planned_pi_sprint("PI27-01-S6", entries) == ("PI27-01", "PI27-01-S6")

    # Explicit kind / role override on completely arbitrary section labels and calendar keys
    custom_file = tmp_path / "custom.csv"
    custom_file.write_text(
        "section,name,start,end\n"
        "Custom A,PI27-01,2026-11-09,2027-01-29\n"
        "Custom B,PI27-01-S6,2027-01-18,2027-01-29\n",
        encoding="utf-8",
    )
    cfg_explicit = SimpleNamespace(
        doxtr_period_calendars={},
        doxtr_roadmap_period_calendars={},
        doxtr_secops_period_calendars={
            "a": {"file": str(custom_file), "section": "Custom A", "kind": "pi"},
            "b": {"file": str(custom_file), "section": "Custom B", "role": "sprint"},
        },
    )
    _ctx2, _idx2, exp_entries = build_secops_period_context(cfg_explicit, srcdir=str(tmp_path), docdir=".")
    assert [e[3] for e in exp_entries] == ["pi", "sprint"]

    # Single mixed-section file without section filter under key containing "pi"
    mixed_file = tmp_path / "mixed.csv"
    mixed_file.write_text(
        "section,name,start,end\n"
        "PI Rhythm,PI27-01,2026-11-09,2027-01-29\n"
        "PI Sprints,PI27-01-S6,2027-01-18,2027-01-29\n",
        encoding="utf-8",
    )
    cfg_mixed = SimpleNamespace(
        doxtr_period_calendars={},
        doxtr_roadmap_period_calendars={},
        doxtr_secops_period_calendars={"pi-calendar": str(mixed_file)},
    )
    _ctx3, _idx3, mixed_entries = build_secops_period_context(cfg_mixed, srcdir=str(tmp_path), docdir=".")
    assert mixed_entries == [
        ("PI27-01", datetime.date(2026, 11, 9), datetime.date(2027, 1, 29), "pi"),
        ("PI27-01-S6", datetime.date(2027, 1, 18), datetime.date(2027, 1, 29), "sprint"),
    ]

    # Generic key + generic section falling back to CSV row_group column
    rowgroup_file = tmp_path / "rowgroup.csv"
    rowgroup_file.write_text(
        "section,name,start,end,row_group\n"
        "Cadence,PI27-01,2026-11-09,2027-01-29,pi\n"
        "Cadence,PI27-01-S6,2027-01-18,2027-01-29,sprint\n",
        encoding="utf-8",
    )
    cfg_rg = SimpleNamespace(
        doxtr_period_calendars={},
        doxtr_roadmap_period_calendars={},
        doxtr_secops_period_calendars={"schedule": {"file": str(rowgroup_file), "section": "Cadence"}},
    )
    ctx_rg, _idx_rg, rg_entries = build_secops_period_context(cfg_rg, srcdir=str(tmp_path), docdir=".")
    assert rg_entries == [
        ("PI27-01", datetime.date(2026, 11, 9), datetime.date(2027, 1, 29), "pi"),
        ("PI27-01-S6", datetime.date(2027, 1, 18), datetime.date(2027, 1, 29), "sprint"),
    ]
    assert collect_calendar_entries(ctx_rg) == rg_entries

    # Defense-in-depth when raw display section labels are passed directly to parse_planned_pi_sprint
    raw_entries = [
        ("PI27-01", datetime.date(2026, 11, 9), datetime.date(2027, 1, 29), "PI Rhythm"),
        ("PI27-01-S6", datetime.date(2027, 1, 18), datetime.date(2027, 1, 29), "PI Sprints"),
    ]
    assert parse_planned_pi_sprint("PI27-01", raw_entries) == ("PI27-01", "")
    assert parse_planned_pi_sprint("PI27-01-S6", raw_entries) == ("PI27-01", "PI27-01-S6")
