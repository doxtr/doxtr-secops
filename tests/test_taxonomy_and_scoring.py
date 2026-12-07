"""Tests for configurable taxonomies, multi-angle exposure parsing, and priority scoring."""

from __future__ import annotations

import datetime

from doxtr_secops.engine import build_dataset, sort_exposures
from doxtr_secops.loader import LoadedTables
from doxtr_secops.model import ComponentSpec, ItemRecord, RemediationRecord, TargetRecord
from doxtr_secops.scoring import compute_priority, parse_cvss_vector_signals, resolve_effective_exposure
from doxtr_secops.taxonomy import (
    DEFAULT_CRITICALITY_MAP,
    DEFAULT_DATA_CLASSIFICATION_MAP,
    DEFAULT_ENVIRONMENT_MAP,
    DEFAULT_PRIORITY_MAP,
    TaxonomyConfig,
    parse_exposure_spec,
)


def test_default_taxonomy_mappings_and_aliases():
    assert DEFAULT_CRITICALITY_MAP.resolve("critical") == "critical"
    assert DEFAULT_CRITICALITY_MAP.resolve("CR0") == "critical"
    assert DEFAULT_CRITICALITY_MAP.resolve("critical (CR0)") == "critical"
    assert DEFAULT_CRITICALITY_MAP.label_for("critical") == "critical (CR0)"
    assert DEFAULT_CRITICALITY_MAP.label_for("low") == "low (CR3)"
    assert DEFAULT_CRITICALITY_MAP.resolve("cr3") == "low"

    assert DEFAULT_PRIORITY_MAP.resolve("immediate") == "immediate"
    assert DEFAULT_PRIORITY_MAP.resolve("P0") == "immediate"
    assert DEFAULT_PRIORITY_MAP.label_for("immediate") == "immediate (P0)"
    assert DEFAULT_PRIORITY_MAP.label_for("defer") == "defer (P3)"

    assert DEFAULT_ENVIRONMENT_MAP.resolve("production") == "prod"
    assert DEFAULT_ENVIRONMENT_MAP.resolve("dmz") is None
    assert DEFAULT_DATA_CLASSIFICATION_MAP.resolve("DC0") == "restricted"


def test_taxonomy_overrides_string_dict_swapped_and_custom_entry():
    # String shorthand & parenthesized code extraction + swapped codes
    crit = DEFAULT_CRITICALITY_MAP.with_overrides({
        "critical": "C0",
        "high": "high (RL1)",
        "low": "CR0",  # intentionally claiming old CR0 default alias
    })
    assert crit.label_for("critical") == "C0"
    assert crit.resolve("C0") == "critical"
    assert crit.resolve("critical") == "critical"
    assert crit.resolve("RL1") == "high"
    assert crit.resolve("CR0") == "low"

    # Dict override + new custom environment key
    env = DEFAULT_ENVIRONMENT_MAP.with_overrides({
        "prod": {"label": "PRD", "aliases": ["PRD", "production"], "weight": 15},
        "dr": {"label": "Disaster Recovery (DR)", "rank": 4, "weight": 9},
    })
    assert env.resolve("PRD") == "prod"
    assert env.weight_for("prod") == 15
    assert env.resolve("dr") == "dr"
    assert env.resolve("Disaster Recovery (DR)") == "dr"
    assert env.weight_for("dr") == 9


def test_parse_exposure_spec_multi_angle_and_component_scoped():
    p1 = parse_exposure_spec("internet;intranet")
    assert p1.all_zones == ("internet", "intranet")
    assert p1.target_zones == ("internet", "intranet")
    assert p1.component_zones == {}
    assert p1.invalid_tokens == ()

    p2 = parse_exposure_spec("internet:envoy;intranet:postgres")
    assert p2.all_zones == ("internet", "intranet")
    assert p2.target_zones == ()
    assert p2.component_zones == {
        "envoy": ("internet",),
        "postgres": ("intranet",),
    }

    p3 = parse_exposure_spec("dmz;intranet:postgres;bogus_zone")
    assert p3.target_zones == ("dmz",)
    assert p3.component_zones == {"postgres": ("intranet",)}
    assert p3.invalid_tokens == ("bogus_zone",)


def test_cvss_vector_signal_extraction():
    net, zc = parse_cvss_vector_signals("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert net is True
    assert zc is True

    net2, zc2 = parse_cvss_vector_signals("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:N/A:N")
    assert net2 is True
    assert zc2 is False

    net3, zc3 = parse_cvss_vector_signals("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
    assert net3 is False
    assert zc3 is False


def test_priority_scoring_angles_controls_and_default_sort():
    t_inet_bridge = TargetRecord(
        target_id="gw-bridge",
        target_name="Edge API Bridge",
        team="Platform",
        environment="prod",
        raw_exposure="internet;intranet",
        criticality="CR0",
        data_classification="restricted",
        auth_boundary="unauthenticated",
        compliance=("PCI-DSS",),
        components=(ComponentSpec("nginx", "nginx", "1.25.0"),),
    )
    t_inet_pure = TargetRecord(
        target_id="gw-edge",
        target_name="Edge Static Proxy",
        team="Platform",
        environment="prod",
        raw_exposure="internet",
        criticality="CR0",
        components=(ComponentSpec("nginx", "nginx", "1.25.0"),),
    )
    t_internal = TargetRecord(
        target_id="int-svc",
        target_name="Internal Batch",
        team="Platform",
        environment="staging",
        raw_exposure="intranet",
        criticality="CR2",
        components=(ComponentSpec("nginx", "nginx", "1.25.0"),),
    )
    t_scoped = TargetRecord(
        target_id="app-mix",
        target_name="Mixed App",
        team="Platform",
        environment="prod",
        raw_exposure="internet:envoy;intranet:postgres",
        criticality="CR1",
        components=(
            ComponentSpec("envoy", "envoy", "1.30.0"),
            ComponentSpec("postgres", "postgres", "16.1"),
        ),
    )

    cve_item = ItemRecord(
        item_id="CVE-2026-5000",
        item_type="cve",
        title="Remote Code Execution",
        severity="high",
        affected_components=("nginx", "envoy", "postgres"),
        affected_versions="<99.0",
        raised_at=datetime.date(2026, 10, 1),
        kev=True,
        epss=0.82,
        exploit_maturity="active",
        cvss_score=8.6,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    )

    ds = build_dataset(
        LoadedTables(
            targets=[t_internal, t_inet_pure, t_inet_bridge, t_scoped],
            items=[cve_item],
            remediations=[
                RemediationRecord(
                    item_id="CVE-2026-5000",
                    target_id="gw-bridge",
                    component="nginx",
                    status="in_progress",
                    compensating_control="strong",
                    reachability="assumed",
                    planned_pi="PI-2026-Q4",
                ),
            ],
        ),
        today=datetime.date(2026, 10, 10),
    )

    by_key = {(e.target.target_id, e.component): e for e in ds.exposures}
    e_pure = by_key[("gw-edge", "nginx")]
    e_bridge = by_key[("gw-bridge", "nginx")]
    e_internal = by_key[("int-svc", "nginx")]
    e_envoy = by_key[("app-mix", "envoy")]
    e_pg = by_key[("app-mix", "postgres")]

    assert e_pure.priority == "immediate"
    assert e_pure.priority_label == "immediate (P0)"
    assert e_pure.is_internet_facing is True
    assert "internet" in e_pure.priority_reasons
    assert "KEV" in e_pure.priority_reasons

    # Internal staging CR2 scores much lower than internet prod CR0
    assert e_pure.priority_score > e_internal.priority_score
    assert e_internal.is_internet_facing is False

    # Component-scoped exposure differentiates envoy (internet) vs postgres (intranet)
    assert e_envoy.exposure == ("internet",)
    assert e_envoy.is_internet_facing is True
    assert e_pg.exposure == ("intranet",)
    assert e_pg.is_internet_facing is False
    assert e_envoy.priority_score > e_pg.priority_score

    # Bridge target with strong compensating control still records bridge & control:strong
    assert e_bridge.is_network_bridge is True
    assert "bridge" in e_bridge.priority_reasons
    assert "control:strong" in e_bridge.priority_reasons

    # KEV + active deduplication: score difference between KEV-only vs KEV+active is bounded by bonus (3)
    item_kev_only = ItemRecord(
        item_id="CVE-1",
        item_type="cve",
        title="Test",
        severity="high",
        kev=True,
        exploit_maturity="",
    )
    item_kev_active = ItemRecord(
        item_id="CVE-2",
        item_type="cve",
        title="Test",
        severity="high",
        kev=True,
        exploit_maturity="active",
    )
    eff_z, max_z, is_i = resolve_effective_exposure(t_inet_pure, "nginx")
    p_kev = compute_priority(
        item=item_kev_only,
        target=t_inet_pure,
        effective_exposure=eff_z,
        max_exposure=max_z,
        is_internet_facing=is_i,
        is_network_bridge=False,
    )
    p_both = compute_priority(
        item=item_kev_active,
        target=t_inet_pure,
        effective_exposure=eff_z,
        max_exposure=max_z,
        is_internet_facing=is_i,
        is_network_bridge=False,
    )
    assert p_both.score - p_kev.score == 3

    # Unreachable dampens priority significantly
    p_unreach = compute_priority(
        item=item_kev_only,
        target=t_inet_pure,
        effective_exposure=eff_z,
        max_exposure=max_z,
        is_internet_facing=is_i,
        is_network_bridge=False,
        reachability="unreachable",
    )
    assert p_kev.score - p_unreach.score == 28
    assert "unreachable" in p_unreach.reasons

    # Default sort puts open internet-facing items ahead of non-internet items; equal-score tie-breaker elevates internet-facing
    ordered = sort_exposures(ds.exposures)
    assert ordered[0].is_internet_facing is True
    assert ordered[-1].target.target_id == "int-svc"


def test_default_sort_elevates_internet_facing_on_equal_score():
    tax = TaxonomyConfig.default()
    # Custom weights where internet == intranet == 10 so scores match, verifying tie-breaker
    weights = {"exposure": {"internet": 10, "intranet": 10}}
    t_inet = TargetRecord(
        target_id="t-inet",
        target_name="Internet Box",
        team="Core",
        environment="prod",
        raw_exposure="internet",
        criticality="CR1",
        components=(ComponentSpec("openssl", "openssl", "3.0.1"),),
    )
    t_int = TargetRecord(
        target_id="t-int",
        target_name="Internal Box",
        team="Core",
        environment="prod",
        raw_exposure="intranet",
        criticality="CR1",
        components=(ComponentSpec("openssl", "openssl", "3.0.1"),),
    )
    item = ItemRecord(
        item_id="CVE-2026-9000",
        item_type="cve",
        title="OpenSSL flaw",
        severity="high",
        affected_components=("openssl",),
        affected_versions="<3.1.0",
        raised_at=datetime.date(2026, 10, 1),
    )
    ds = build_dataset(
        LoadedTables(targets=[t_int, t_inet], items=[item]),
        today=datetime.date(2026, 10, 5),
        taxonomy=tax,
        priority_weights=weights,
    )
    assert ds.exposures[0].priority_score == ds.exposures[1].priority_score
    ordered = sort_exposures(ds.exposures)
    assert ordered[0].target.target_id == "t-inet"
    assert ordered[1].target.target_id == "t-int"
