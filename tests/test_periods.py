"""Tests for doxtr-roadmap / doxtr-data-core PI & sprint calendar resolution."""

from __future__ import annotations

import datetime
from pathlib import Path
from types import SimpleNamespace

from doxtr_secops.periods import build_secops_period_context, resolve_planned_window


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
