"""Shared ``secops.toml`` project configuration loader for CLI, TUI, and Sphinx."""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from .taxonomy import TaxonomyConfig

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib


@dataclass(frozen=True)
class SecopsProjectConfig:
    """Resolved project configuration for Hub-and-Spoke ``doxtr-secops`` repositories."""

    root_dir: Path
    config_path: Optional[Path] = None
    source: str = ""
    targets: str = ""
    items: str = ""
    remediations: str = ""
    remediations_dir: str = "data/remediations"
    inbox: str = "inbox"
    outbox: str = "outbox"
    cve_cache: str = ""
    id_prefix: str = "SEC"
    grace_days: int = 14
    today: str = ""
    strict: bool = False
    fail_on: Tuple[str, ...] = ()
    period_calendars: Dict[str, Any] = field(default_factory=dict)
    criticality_map: Dict[str, Any] = field(default_factory=dict)
    environment_map: Dict[str, Any] = field(default_factory=dict)
    data_classification_map: Dict[str, Any] = field(default_factory=dict)
    priority_map: Dict[str, Any] = field(default_factory=dict)
    priority_weights: Dict[str, Any] = field(default_factory=dict)

    def resolve_path(self, rel_or_abs: str) -> Optional[Path]:
        """Resolve a configured path relative to ``root_dir``."""
        text = (rel_or_abs or "").strip()
        if not text:
            return None
        p = Path(text)
        return p if p.is_absolute() else (self.root_dir / p).resolve()

    @property
    def remediations_dir_path(self) -> Path:
        """Return resolved writable directory for sharded team remediation CSVs."""
        return self.resolve_path(self.remediations_dir) or (self.root_dir / "data" / "remediations").resolve()

    @property
    def items_file_path(self) -> Path:
        """Return resolved writable path for ``items.csv``."""
        if self.items:
            p = self.resolve_path(self.items)
            if p is not None and p.suffix.lower() in (".csv", ".tsv"):
                return p
        if self.source:
            sp = self.resolve_path(self.source)
            if sp is not None and sp.is_dir():
                for cand in (sp / "items.csv", sp / "data" / "items.csv"):
                    if cand.exists():
                        return cand.resolve()
        return (self.root_dir / "data" / "items.csv").resolve()

    @property
    def inbox_dir_path(self) -> Path:
        """Return resolved drop-folder path for incoming team workbooks."""
        return self.resolve_path(self.inbox) or (self.root_dir / "inbox").resolve()

    @property
    def outbox_dir_path(self) -> Path:
        """Return resolved export folder path for outgoing team workbooks."""
        return self.resolve_path(self.outbox) or (self.root_dir / "outbox").resolve()

    @property
    def cve_cache_path(self) -> Optional[Path]:
        """Return resolved optional offline CVE cache path if present or configured."""
        return self.resolve_path(self.cve_cache)

    def to_taxonomy_config(self) -> TaxonomyConfig:
        """Build a :class:`TaxonomyConfig` from configured overrides."""
        return TaxonomyConfig.from_config(
            criticality_map=self.criticality_map or None,
            environment_map=self.environment_map or None,
            data_classification_map=self.data_classification_map or None,
            priority_map=self.priority_map or None,
        )


def find_secops_config(start_dir: Optional[Path] = None) -> Optional[Path]:
    """Walk upward from *start_dir* looking for ``secops.toml``."""
    cur = (start_dir or Path.cwd()).resolve()
    if cur.is_file():
        cur = cur.parent
    for parent in (cur, *cur.parents):
        cand = parent / "secops.toml"
        if cand.is_file():
            return cand
    return None


def _auto_discover_paths(root: Path) -> Dict[str, Any]:
    targets = ""
    for cand in ("catalog/assets.yaml", "catalog/assets.yml", "data/targets.csv", "targets.csv"):
        if (root / cand).is_file():
            targets = cand
            break

    items = ""
    for cand in ("data/items.csv", "items.csv"):
        if (root / cand).is_file():
            items = cand
            break

    remediations = ""
    remediations_dir = "data/remediations"
    if (root / "data" / "remediations").is_dir():
        remediations = "data/remediations"
        remediations_dir = "data/remediations"
    elif (root / "remediations").is_dir():
        remediations = "remediations"
        remediations_dir = "remediations"
    elif (root / "data" / "remediations.csv").is_file():
        remediations = "data/remediations.csv"
    elif (root / "remediations.csv").is_file():
        remediations = "remediations.csv"

    cve_cache = ""
    for cand in ("catalog/cve-cache.json", "catalog/cve-cache.csv", "data/cve-cache.json"):
        if (root / cand).is_file():
            cve_cache = cand
            break

    calendars: Dict[str, Any] = {}
    for cal_cand in ("data/pi_sprints.csv", "pi_sprints.csv"):
        if (root / cal_cand).is_file():
            calendars = {
                "pi": {"file": cal_cand, "section": "PI"},
                "sprint": {"file": cal_cand, "section": "Sprint"},
            }
            break

    return {
        "targets": targets,
        "items": items,
        "remediations": remediations,
        "remediations_dir": remediations_dir,
        "cve_cache": cve_cache,
        "period_calendars": calendars,
    }


def load_secops_config(
    config_path: Optional[Path] = None,
    *,
    start_dir: Optional[Path] = None,
) -> SecopsProjectConfig:
    """Load ``secops.toml`` or auto-discover a repository layout."""
    resolved_cfg: Optional[Path] = None
    if config_path is not None:
        cp = Path(config_path).resolve()
        if cp.is_dir():
            cand = cp / "secops.toml"
            resolved_cfg = cand if cand.is_file() else None
            root_dir = cp
        else:
            if not cp.is_file():
                raise FileNotFoundError(f"Secops config file not found: {config_path}")
            resolved_cfg = cp
            root_dir = cp.parent
    else:
        resolved_cfg = find_secops_config(start_dir)
        root_dir = resolved_cfg.parent if resolved_cfg is not None else (start_dir or Path.cwd()).resolve()

    if resolved_cfg is None:
        auto = _auto_discover_paths(root_dir)
        return SecopsProjectConfig(
            root_dir=root_dir,
            config_path=None,
            targets=auto["targets"],
            items=auto["items"],
            remediations=auto["remediations"],
            remediations_dir=auto["remediations_dir"],
            cve_cache=auto["cve_cache"],
            period_calendars=auto["period_calendars"],
        )

    raw = tomllib.loads(resolved_cfg.read_text(encoding="utf-8"))
    paths_tbl = raw.get("paths") or {}
    settings_tbl = raw.get("settings") or {}
    cal_tbl = raw.get("calendars") or {}
    tax_tbl = raw.get("taxonomy") or {}
    weights_tbl = raw.get("weights") or {}

    auto = _auto_discover_paths(root_dir)
    rem_val = str(paths_tbl.get("remediations") or "")
    rem_dir_val = str(paths_tbl.get("remediations_dir") or "")
    if not rem_dir_val:
        if rem_val and "*" not in rem_val and not rem_val.lower().endswith((".csv", ".tsv")):
            rem_dir_val = rem_val
        else:
            rem_dir_val = auto["remediations_dir"]

    return SecopsProjectConfig(
        root_dir=root_dir,
        config_path=resolved_cfg,
        source=str(paths_tbl.get("source") or ""),
        targets=str(paths_tbl.get("targets") or auto["targets"]),
        items=str(paths_tbl.get("items") or auto["items"]),
        remediations=rem_val or auto["remediations"],
        remediations_dir=rem_dir_val,
        inbox=str(paths_tbl.get("inbox") or "inbox"),
        outbox=str(paths_tbl.get("outbox") or "outbox"),
        cve_cache=str(paths_tbl.get("cve_cache") or auto["cve_cache"]),
        id_prefix=str(settings_tbl.get("id_prefix") or "SEC").strip() or "SEC",
        grace_days=int(settings_tbl.get("grace_days", 14)),
        today=str(settings_tbl.get("today") or "").strip(),
        strict=bool(settings_tbl.get("strict", False)),
        fail_on=tuple(str(x).strip() for x in (settings_tbl.get("fail_on") or []) if str(x).strip()),
        period_calendars=dict(cal_tbl) if isinstance(cal_tbl, dict) and cal_tbl else auto["period_calendars"],
        criticality_map=dict(tax_tbl.get("criticality") or {}),
        environment_map=dict(tax_tbl.get("environment") or {}),
        data_classification_map=dict(tax_tbl.get("data_classification") or {}),
        priority_map=dict(tax_tbl.get("priority") or {}),
        priority_weights=dict(weights_tbl) if isinstance(weights_tbl, dict) else {},
    )
