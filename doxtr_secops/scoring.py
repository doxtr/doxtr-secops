"""Risk-based priority scoring engine (SSVC + P0–P3) for ``doxtr-secops``."""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from .taxonomy import TaxonomyConfig, sort_exposure_zones

if TYPE_CHECKING:
    from .model import ItemRecord, TargetRecord

_CVSS_METRIC_RE = re.compile(r"\b([A-Z]{2,3}):([A-Z])\b")

DEFAULT_PRIORITY_WEIGHTS: Dict[str, Any] = {
    "severity": {
        "critical": 28,
        "high": 20,
        "medium": 11,
        "low": 4,
    },
    "cvss_high_9": 3,
    "cvss_high_7": 2,
    "cvss_mid_4": 1,
    "exposure": {
        "internet": 22,
        "partner": 15,
        "dmz": 13,
        "intranet": 5,
        "isolated": 0,
    },
    "network_bridge": 6,
    "kev": 14,
    "exploit_maturity": {
        "active": 12,
        "poc": 7,
        "unproven": 1,
        "none": 0,
    },
    "kev_and_active_bonus": 3,
    "epss_high_70": 5,
    "epss_mid_30": 3,
    "epss_low_10": 1,
    "cvss_zero_click_unauth": 4,
    "cvss_network_vector": 2,
    "auth_boundary": {
        "unauthenticated": 6,
        "customer_auth": 3,
        "corp_sso": 0,
        "privileged": -2,
    },
    "compliance_present": 3,
    "active_incident": 15,
    "sla_overdue": 10,
    "compensating_control": {
        "none": 0,
        "partial": -10,
        "strong": -22,
    },
    "reachability": {
        "verified": 6,
        "assumed": 0,
        "unreachable": -28,
    },
}


@dataclass(frozen=True)
class PriorityResult:
    """Computed remediation priority tier, score, and explainable driver tags."""

    score: int
    priority: str
    priority_label: str
    priority_rank: int
    reasons: Tuple[str, ...]
    cvss_network_vector: bool
    cvss_zero_click_unauth: bool
    base_score: int = 0


def merge_priority_weights(overrides: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Deep-merge user ``doxtr_secops_priority_weights`` overrides onto defaults."""
    merged = copy.deepcopy(DEFAULT_PRIORITY_WEIGHTS)
    if not isinstance(overrides, dict):
        return merged
    for key, val in overrides.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key].update(val)
        elif isinstance(val, dict):
            merged[key] = dict(val)
        else:
            merged[key] = val
    return merged


def parse_cvss_vector_signals(cvss_vector: Optional[str]) -> Tuple[bool, bool]:
    """Extract ``(network_vector, zero_click_unauth)`` signals from a CVSS vector string."""
    text = (cvss_vector or "").strip().upper()
    if not text:
        return False, False
    metrics = dict(_CVSS_METRIC_RE.findall(text))
    network_vector = metrics.get("AV") == "N"
    zero_click_unauth = (
        network_vector and metrics.get("PR") == "N" and metrics.get("UI") == "N"
    )
    return network_vector, zero_click_unauth


def resolve_effective_exposure(
    target: "TargetRecord",
    component: str = "",
) -> Tuple[Tuple[str, ...], str, bool]:
    """Resolve effective exposure zones for *(target, component)* into ``(zones, max_zone, is_internet)``."""
    comp_tokens = [c.strip().lower() for c in (component or "").split(",") if c.strip()]
    collected: List[str] = []
    matched_any = False

    if comp_tokens and target.component_exposures:
        for comp in comp_tokens:
            scoped = target.component_exposures.get(comp)
            if scoped:
                collected.extend(scoped)
                matched_any = True
            elif target.target_exposures:
                collected.extend(target.target_exposures)

    if not matched_any:
        base_zones = target.target_exposures or target.exposure
        collected.extend(base_zones)

    eff_zones = sort_exposure_zones(collected)
    max_exp = eff_zones[0] if eff_zones else ""
    is_internet = "internet" in eff_zones
    return eff_zones, max_exp, is_internet


def _dim_weight(
    weights: Dict[str, Any],
    dim_name: str,
    canonical: str,
    tax_map: Any,
) -> float:
    custom = weights.get(dim_name)
    if isinstance(custom, dict) and canonical in custom:
        return float(custom[canonical])
    return float(tax_map.weight_for(canonical)) if canonical else 0.0


def get_dampener_weights(weights: Optional[Dict[str, Any]] = None) -> Dict[str, Dict[str, int]]:
    """Return effective integer deltas for ``compensating_control`` and ``reachability``."""
    w = merge_priority_weights(weights)
    ctrl_raw = w.get("compensating_control") or {}
    reach_raw = w.get("reachability") or {}
    return {
        "compensating_control": {
            "none": int(round(float(ctrl_raw.get("none", 0)))),
            "partial": int(round(float(ctrl_raw.get("partial", -10)))),
            "strong": int(round(float(ctrl_raw.get("strong", -22)))),
        },
        "reachability": {
            "verified": int(round(float(reach_raw.get("verified", 6)))),
            "assumed": int(round(float(reach_raw.get("assumed", 0)))),
            "unreachable": int(round(float(reach_raw.get("unreachable", -28)))),
        },
    }


def compute_priority(
    *,
    item: "ItemRecord",
    target: "TargetRecord",
    effective_exposure: Tuple[str, ...],
    max_exposure: str,
    is_internet_facing: bool,
    is_network_bridge: bool,
    compensating_control: str = "",
    reachability: str = "",
    is_open: bool = True,
    is_overdue: bool = False,
    taxonomy: Optional[TaxonomyConfig] = None,
    weights: Optional[Dict[str, Any]] = None,
) -> PriorityResult:
    """Compute bounded ``0..100`` priority score, SSVC/P0–P3 tier, and driver tags."""
    tax = taxonomy or TaxonomyConfig.default()
    w = merge_priority_weights(weights)
    score = 0.0
    reasons: List[str] = []

    # 1. Finding severity + CVSS score
    sev = (item.severity or "").strip().lower()
    score += float((w.get("severity") or {}).get(sev, 0))
    if item.cvss_score is not None:
        if item.cvss_score >= 9.0:
            score += float(w.get("cvss_high_9", 0))
        elif item.cvss_score >= 7.0:
            score += float(w.get("cvss_high_7", 0))
        elif item.cvss_score >= 4.0:
            score += float(w.get("cvss_mid_4", 0))

    # 2. Network exposure + lateral-movement bridge
    exp_weights = w.get("exposure") or {}
    if max_exposure:
        score += float(exp_weights.get(max_exposure, 0))
        if is_internet_facing:
            reasons.append("internet")
        elif max_exposure in ("partner", "dmz"):
            reasons.append(max_exposure)
    if is_network_bridge:
        score += float(w.get("network_bridge", 0))
        reasons.append("bridge")

    # 3. Threat & exploitability signals (KEV + exploit maturity deduplicated, EPSS, CVSS vector)
    eff_exploit = (item.exploit_maturity or "").strip().lower()
    exploit_weights = w.get("exploit_maturity") or {}
    kev_pts = float(w.get("kev", 0)) if item.kev else 0.0
    exp_pts = float(exploit_weights.get(eff_exploit, 0)) if eff_exploit else 0.0

    if item.kev and eff_exploit == "active":
        score += max(kev_pts, exp_pts) + float(w.get("kev_and_active_bonus", 0))
    else:
        score += kev_pts + exp_pts

    if item.kev:
        reasons.append("KEV")
    if eff_exploit in ("active", "poc"):
        reasons.append(f"exploit:{eff_exploit}")

    if item.epss is not None:
        if item.epss >= 0.70:
            score += float(w.get("epss_high_70", 0))
            reasons.append("EPSS>=70%")
        elif item.epss >= 0.30:
            score += float(w.get("epss_mid_30", 0))
            reasons.append("EPSS>=30%")
        elif item.epss >= 0.10:
            score += float(w.get("epss_low_10", 0))

    net_vec, zero_click = parse_cvss_vector_signals(item.cvss_vector)
    if zero_click:
        score += float(w.get("cvss_zero_click_unauth", 0))
        reasons.append("AV:N/PR:N/UI:N")
    elif net_vec:
        score += float(w.get("cvss_network_vector", 0))
        reasons.append("AV:N")

    # 4. Target business & runtime context
    env_canon = (target.environment or "").strip().lower()
    if env_canon:
        score += _dim_weight(w, "environment", env_canon, tax.environment)
        if tax.environment.rank_for(env_canon) >= 4:
            reasons.append(tax.environment.label_for(env_canon))

    crit_canon = (target.criticality or "").strip().lower()
    if crit_canon:
        score += _dim_weight(w, "criticality", crit_canon, tax.criticality)
        if tax.criticality.rank_for(crit_canon) >= 3:
            reasons.append(tax.criticality.short_code_for(crit_canon))

    dc_canon = (target.data_classification or "").strip().lower()
    if dc_canon:
        score += _dim_weight(w, "data_classification", dc_canon, tax.data_classification)
        if tax.data_classification.rank_for(dc_canon) >= 3:
            reasons.append(tax.data_classification.label_for(dc_canon))

    auth_canon = (target.auth_boundary or "").strip().lower()
    if auth_canon:
        score += float((w.get("auth_boundary") or {}).get(auth_canon, 0))
        if auth_canon == "unauthenticated":
            reasons.append("unauth")

    if target.compliance:
        score += float(w.get("compliance_present", 0))
        reasons.append("compliance")

    # 4b. Open operational urgency signals (active incident & SLA breach)
    if is_open and (item.item_type or "").strip().lower() == "incident":
        inc_pts = float(w.get("active_incident", 0))
        if inc_pts:
            score += inc_pts
            reasons.append("active-incident")
    if is_open and is_overdue:
        sla_pts = float(w.get("sla_overdue", 0))
        if sla_pts:
            score += sla_pts
            reasons.append("sla-breach")

    base_score_int = int(round(score))

    # 5. Remediation context (reachability & compensating controls)
    eff_reach = (reachability or "").strip().lower()
    if eff_reach:
        score += float((w.get("reachability") or {}).get(eff_reach, 0))
        if eff_reach == "verified":
            reasons.append("verified")
        elif eff_reach == "unreachable":
            reasons.append("unreachable")

    eff_ctrl = (compensating_control or "").strip().lower()
    if eff_ctrl:
        score += float((w.get("compensating_control") or {}).get(eff_ctrl, 0))
        if eff_ctrl in ("partial", "strong"):
            reasons.append(f"control:{eff_ctrl}")

    bounded_score = max(0, min(100, int(round(score))))

    prio_entries = sorted(
        tax.priority.entries(),
        key=lambda e: (-e.min_score, -e.rank, e.canonical),
    )
    chosen = prio_entries[-1] if prio_entries else None
    for entry in prio_entries:
        if bounded_score >= entry.min_score:
            chosen = entry
            break

    prio_canon = chosen.canonical if chosen else "scheduled"
    prio_label = chosen.label if chosen else "scheduled (P2)"
    prio_rank = chosen.rank if chosen else 2

    return PriorityResult(
        score=bounded_score,
        priority=prio_canon,
        priority_label=prio_label,
        priority_rank=prio_rank,
        reasons=tuple(reasons),
        cvss_network_vector=net_vec,
        cvss_zero_click_unauth=zero_click,
        base_score=base_score_int,
    )
