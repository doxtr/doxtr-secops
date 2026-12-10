"""Tests for Active Incident (+15) and SLA Overdue (+10) scoring and base_score parity."""

from __future__ import annotations

import datetime

from doxtr_secops.engine import build_dataset, compute_target_health, compute_top_actions_per_team
from doxtr_secops.loader import LoadedTables
from doxtr_secops.model import ComponentSpec, ItemRecord, RemediationRecord, TargetRecord


def test_active_incident_and_sla_overdue_scoring_and_rollups():
    tg_a = TargetRecord(
        target_id="app-a",
        target_name="App A",
        team="Checkout",
        art="Payments ART",
        value_stream="Commerce",
        environment="prod",
        raw_exposure="internet",
        criticality="CR1",
        components=(ComponentSpec("nginx", "nginx", "1.25.0"),),
    )
    tg_b = TargetRecord(
        target_id="app-b",
        target_name="App B",
        team="Checkout",
        art="Payments ART",
        value_stream="Commerce",
        environment="staging",
        raw_exposure="intranet",
        criticality="CR2",
        components=(ComponentSpec("openssl", "openssl", "3.0.1"),),
    )
    tg_clean = TargetRecord(
        target_id="app-c",
        target_name="App C Clean",
        team="Ledger",
        art="Payments ART",
        value_stream="Commerce",
        environment="prod",
        raw_exposure="intranet",
        criticality="CR2",
        components=(),
    )

    inc_open = ItemRecord(
        item_id="INC-001",
        item_type="incident",
        title="Active token leak",
        severity="high",
        raised_at=datetime.date(2027, 2, 1),
        due_date=datetime.date(2027, 2, 10),  # overdue at 2027-02-15
    )
    risk_low = ItemRecord(
        item_id="RISK-001",
        item_type="risk",
        title="Hardening item",
        severity="low",
        affected_components=("openssl",),
        affected_versions="<3.1.0",
        raised_at=datetime.date(2027, 2, 12),
    )
    inc_closed = ItemRecord(
        item_id="INC-000",
        item_type="incident",
        title="Resolved incident",
        severity="high",
        raised_at=datetime.date(2027, 1, 1),
        due_date=datetime.date(2027, 1, 5),
    )

    ds = build_dataset(
        LoadedTables(
            targets=[tg_a, tg_b, tg_clean],
            items=[inc_open, risk_low, inc_closed],
            remediations=[
                RemediationRecord(item_id="INC-001", target_id="app-a", status="in_progress", compensating_control="partial"),
                RemediationRecord(item_id="INC-000", target_id="app-a", status="mitigated", resolved_at=datetime.date(2027, 1, 4)),
            ],
        ),
        today=datetime.date(2027, 2, 15),
    )

    by_id = {e.item.item_id: e for e in ds.exposures}
    e_inc = by_id["INC-001"]
    e_closed = by_id["INC-000"]
    e_risk = by_id["RISK-001"]

    assert e_inc.is_active_incident is True
    assert e_inc.is_overdue is True
    assert "active-incident" in e_inc.priority_reasons
    assert "sla-breach" in e_inc.priority_reasons
    # Base score is pre-dampener (-10 for partial control)
    assert e_inc.base_priority_score - e_inc.priority_score == 10

    # Closed incident does NOT receive active_incident (+15) or sla_overdue (+10)
    assert e_closed.is_active_incident is False
    assert "active-incident" not in e_closed.priority_reasons
    assert "sla-breach" not in e_closed.priority_reasons

    # Weight overrides can disable both bonuses cleanly
    ds_no_bonus = build_dataset(
        LoadedTables(targets=[tg_a], items=[inc_open], remediations=[
            RemediationRecord(item_id="INC-001", target_id="app-a", status="in_progress"),
        ]),
        today=datetime.date(2027, 2, 15),
        priority_weights={"active_incident": 0, "sla_overdue": 0},
    )
    e_no_bonus = ds_no_bonus.exposures[0]
    assert "active-incident" not in e_no_bonus.priority_reasons
    assert "sla-breach" not in e_no_bonus.priority_reasons
    assert e_inc.base_priority_score - e_no_bonus.base_priority_score == 25

    # Application health summary strip includes clean targets too
    health = compute_target_health(ds.exposures, targets=[tg_a, tg_b, tg_clean])
    assert [h.target_id for h in health] == ["app-a", "app-b", "app-c"]
    assert "1 Active Incident" in health[0].posture_summary
    assert health[1].posture_summary == "Hardening only"
    assert health[2].posture_summary == "Clean"

    # Top-N actions per team excludes closed items
    top = compute_top_actions_per_team(ds.exposures, top_n=1)
    assert len(top) == 1
    assert top[0][0] == "Checkout"
    assert [e.item.item_id for e in top[0][1]] == ["INC-001"]
    assert e_risk.priority_score < e_inc.priority_score
