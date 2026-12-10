"""Tests for YAML asset catalog, secops.toml config, recursive sharded CSVs, and offline CVE cache."""

from __future__ import annotations

import datetime
import json
from pathlib import Path

from doxtr_secops.catalog import load_targets_from_yaml
from doxtr_secops.config import load_secops_config
from doxtr_secops.cve_cache import OfflineCveCache, map_impact_exploitability
from doxtr_secops.engine import build_dataset
from doxtr_secops.loader import load_secops_tables


def test_yaml_asset_catalog_hierarchical_and_flat(tmp_path: Path):
    hier = tmp_path / "assets.yaml"
    hier.write_text(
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
                exposure: [internet, intranet]
                criticality: critical (CR0)
                data_classification: restricted
                auth_boundary: customer_auth
                compliance: [PCI-DSS, SOC2]
                components:
                  envoy: "1.30.1"
                  openssl: "3.2.1"
              - target_id: ""
                target_name: Bad Missing ID
""",
        encoding="utf-8",
    )
    issues = []
    targets = load_targets_from_yaml(hier, issues)
    assert len(targets) == 1
    tg = targets[0]
    assert tg.target_id == "checkout-api"
    assert tg.value_stream == "Digital Commerce"
    assert tg.art == "Payments ART"
    assert tg.team == "Checkout"
    assert tg.exposure == ("internet", "intranet")
    assert tg.is_network_bridge is True
    assert tg.compliance == ("PCI-DSS", "SOC2")
    assert len(tg.components) == 2
    assert any(i.code == "missing_target_id" for i in issues)

    flat = tmp_path / "flat.yaml"
    flat.write_text(
        """
targets:
  - target_id: svc-1
    target_name: Service One
    value_stream: Core
    art: Infra ART
    team: Platform
    environment: prod
    exposure: internet
    criticality: CR1
    components: ["nginx:1.25.3"]
  - target_id: svc-1
    target_name: Duplicate
    team: Platform
    environment: prod
    exposure: intranet
    criticality: CR2
    components: "nginx:1.25.3"
""",
        encoding="utf-8",
    )
    flat_issues = []
    flat_targets = load_targets_from_yaml(flat, flat_issues)
    assert len(flat_targets) == 2
    assert any(i.code == "duplicate_target_id" for i in flat_issues)


def test_secops_toml_discovery_and_recursive_sharded_loader(tmp_path: Path):
    (tmp_path / "catalog").mkdir()
    (tmp_path / "data" / "remediations" / "payments-art").mkdir(parents=True)
    (tmp_path / "docs").mkdir()

    (tmp_path / "secops.toml").write_text(
        """
[paths]
targets = "catalog/assets.yaml"
items = "data/items.csv"
remediations = "data/remediations/**/*.csv"
remediations_dir = "data/remediations"
inbox = "inbox"
outbox = "outbox"
cve_cache = "catalog/cve-cache.json"

[settings]
id_prefix = "PAY"
grace_days = 7
today = "2027-02-15"
strict = true

[calendars]
pi = { file = "data/pi_sprints.csv", section = "PI" }
sprint = { file = "data/pi_sprints.csv", section = "Sprint" }
""",
        encoding="utf-8",
    )
    (tmp_path / "catalog" / "assets.yaml").write_text(
        """
value_streams:
  - name: Commerce
    arts:
      - name: Payments ART
        teams:
          - name: Checkout
            targets:
              - target_id: checkout-api
                target_name: Checkout API
                environment: prod
                exposure: internet
                criticality: CR0
                components: { envoy: "1.30.1" }
""",
        encoding="utf-8",
    )
    (tmp_path / "data" / "items.csv").write_text(
        "item_id,item_type,title,severity,affected_components,affected_versions,raised_at\n"
        "CVE-2027-0412,cve,Envoy crash,critical,envoy,<1.30.2,2027-02-01\n",
        encoding="utf-8",
    )
    (tmp_path / "data" / "pi_sprints.csv").write_text(
        "section,name,start,end\nPI,PI-2027-Q1,2027-01-01,2027-03-31\nSprint,S27-4,2027-02-15,2027-02-28\n",
        encoding="utf-8",
    )

    # Discovers secops.toml from nested docs/ subdir, even when sharded remediations dir is empty
    cfg = load_secops_config(start_dir=tmp_path / "docs")
    assert cfg.config_path == (tmp_path / "secops.toml").resolve()
    assert cfg.id_prefix == "PAY"
    assert cfg.grace_days == 7
    assert cfg.strict is True

    loaded_empty_rem = load_secops_tables(
        targets_path=cfg.targets,
        items_path=cfg.items,
        remediations_path=cfg.remediations,
        base_dirs=(cfg.root_dir,),
    )
    assert len(loaded_empty_rem.targets) == 1
    assert len(loaded_empty_rem.remediations) == 0

    # Now add a sharded team remediation file and load via directory auto-detection too
    (tmp_path / "data" / "remediations" / "payments-art" / "team-checkout.csv").write_text(
        "item_id,target_id,component,status,planned_pi,planned_sprint\n"
        "CVE-2027-0412,checkout-api,envoy,in_progress,PI-2027-Q1,S27-4\n",
        encoding="utf-8",
    )
    loaded_sharded = load_secops_tables(tmp_path)
    assert len(loaded_sharded.remediations) == 1
    ds = build_dataset(loaded_sharded, today=datetime.date(2027, 2, 15))
    assert ds.exposures[0].status == "in_progress"
    assert ds.exposures[0].target.art == "Payments ART"


def test_offline_cve_cache_and_impact_exploitability_matrix(tmp_path: Path):
    assert map_impact_exploitability("high", "active") == ("critical", "active")
    assert map_impact_exploitability("high", "easy_poc") == ("high", "poc")
    assert map_impact_exploitability("high", "hard_unlikely") == ("medium", "unproven")
    assert map_impact_exploitability("medium", "active") == ("high", "active")
    assert map_impact_exploitability("low", "hard_unlikely") == ("low", "none")

    j_path = tmp_path / "cache.json"
    j_path.write_text(
        json.dumps({
            "CVE-2027-0412": {
                "title": "Envoy HTTP/2 flood",
                "severity": "critical",
                "cvss_score": 9.1,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                "cwe": ["CWE-400"],
                "kev": True,
                "epss": "88%",
                "exploit_maturity": "active",
            }
        }),
        encoding="utf-8",
    )
    cache_j = OfflineCveCache.from_file(j_path)
    assert len(cache_j) == 1
    hit = cache_j.lookup("cve-2027-0412")
    assert hit is not None
    assert hit["kev"] is True
    assert hit["epss"] == 0.88
    assert hit["cwe"] == ("CWE-400",)
    assert cache_j.lookup("CVE-9999-0000") is None

    c_path = tmp_path / "cache.csv"
    c_path.write_text(
        "cve_id,title,severity,cvss_score,kev,epss,exploit_maturity\n"
        "CVE-2027-0555,OpenSSL flaw,high,7.5,false,0.35,poc\n",
        encoding="utf-8",
    )
    cache_c = OfflineCveCache.from_file(c_path)
    hit_c = cache_c.lookup("CVE-2027-0555")
    assert hit_c is not None
    assert hit_c["severity"] == "high"
    assert hit_c["cvss_score"] == 7.5
