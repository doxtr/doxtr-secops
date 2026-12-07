"""Configurable classification taxonomies, multi-angle exposure parsing, and signal normalizers."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

_PAREN_CODE_RE = re.compile(r"\(([^)]+)\)")
_TOKEN_SPLIT_RE = re.compile(r"[;,\n]+")


def _norm_token(raw: Optional[str]) -> str:
    return re.sub(r"\s+", " ", (raw or "").strip().lower())


def _extract_paren_aliases(label: str) -> Tuple[str, ...]:
    return tuple(
        norm
        for m in _PAREN_CODE_RE.findall(label or "")
        for norm in (_norm_token(m),)
        if norm
    )


def _dedupe_norm(tokens: Iterable[str]) -> Tuple[str, ...]:
    seen = set()
    out: List[str] = []
    for tok in tokens:
        norm = _norm_token(tok)
        if not norm or norm in seen:
            continue
        seen.add(norm)
        out.append(norm)
    return tuple(out)


@dataclass(frozen=True)
class TaxonomyEntry:
    """One normalized classification tier with display label, aliases, rank, and scoring metadata."""

    canonical: str
    label: str
    aliases: Tuple[str, ...] = ()
    rank: int = 0
    weight: int = 0
    min_score: int = 0


class TaxonomyMap:
    """Case-insensitive, user-overridable taxonomy mapping table."""

    def __init__(self, entries: Sequence[TaxonomyEntry]) -> None:
        ordered = tuple(
            sorted(entries, key=lambda e: (-e.rank, -e.min_score, e.canonical))
        )
        self._entries: Tuple[TaxonomyEntry, ...] = ordered
        self._by_canonical: Dict[str, TaxonomyEntry] = {
            e.canonical: e for e in ordered
        }
        alias_map: Dict[str, str] = {}
        for entry in ordered:
            candidates = (entry.canonical, entry.label, *entry.aliases)
            for cand in candidates:
                norm = _norm_token(cand)
                if norm and norm not in alias_map:
                    alias_map[norm] = entry.canonical
        self._alias_to_canonical: Dict[str, str] = alias_map

    def resolve(self, raw: Optional[str]) -> Optional[str]:
        """Resolve *raw* text or alias to its canonical key, or ``None`` if unrecognized."""
        norm = _norm_token(raw)
        if not norm:
            return None
        return self._alias_to_canonical.get(norm)

    def label_for(self, canonical: str) -> str:
        """Return display label for *canonical* (falling back to *canonical* itself)."""
        entry = self._by_canonical.get(canonical)
        return entry.label if entry is not None else canonical

    def short_code_for(self, canonical: str) -> str:
        """Return compact label/code (parenthesized token if present, else display label)."""
        label = self.label_for(canonical)
        codes = _PAREN_CODE_RE.findall(label)
        if codes:
            return codes[-1].strip()
        return label

    def rank_for(self, canonical: str) -> int:
        """Return numeric sort rank for *canonical* (0 if unknown)."""
        entry = self._by_canonical.get(canonical)
        return entry.rank if entry is not None else 0

    def weight_for(self, canonical: str) -> int:
        """Return scoring weight for *canonical* (0 if unknown)."""
        entry = self._by_canonical.get(canonical)
        return entry.weight if entry is not None else 0

    def min_score_for(self, canonical: str) -> int:
        """Return minimum score threshold for *canonical* (0 if unknown)."""
        entry = self._by_canonical.get(canonical)
        return entry.min_score if entry is not None else 0

    def entry_for(self, canonical: str) -> Optional[TaxonomyEntry]:
        """Return the ``TaxonomyEntry`` for *canonical*, if defined."""
        return self._by_canonical.get(canonical)

    def entries(self) -> Tuple[TaxonomyEntry, ...]:
        """Return all entries ordered from highest rank to lowest."""
        return self._entries

    def canonical_keys(self) -> Tuple[str, ...]:
        """Return canonical keys ordered from highest rank to lowest."""
        return tuple(e.canonical for e in self._entries)

    def aliases_for(self, canonical: str) -> Tuple[str, ...]:
        """Return all lowercased aliases mapped to *canonical*."""
        return tuple(
            alias for alias, target in self._alias_to_canonical.items() if target == canonical
        )

    def with_overrides(self, overrides: Optional[Dict[str, Any]]) -> "TaxonomyMap":
        """Return a new ``TaxonomyMap`` applying string or dict overrides per canonical key."""
        if not overrides:
            return self

        merged: Dict[str, TaxonomyEntry] = dict(self._by_canonical)
        overridden_keys: List[str] = []

        for raw_key, spec in overrides.items():
            canon = _norm_token(str(raw_key))
            if not canon:
                continue
            existing = merged.get(canon)
            overridden_keys.append(canon)

            if isinstance(spec, str):
                new_label = spec.strip() or (existing.label if existing else canon)
                new_aliases = _dedupe_norm(
                    (canon, new_label, *_extract_paren_aliases(new_label))
                )
                merged[canon] = TaxonomyEntry(
                    canonical=canon,
                    label=new_label,
                    aliases=new_aliases,
                    rank=existing.rank if existing else 2,
                    weight=existing.weight if existing else 5,
                    min_score=existing.min_score if existing else 0,
                )
            elif isinstance(spec, dict):
                new_label = str(
                    spec.get("label", existing.label if existing else canon)
                ).strip() or canon
                if "aliases" in spec and spec["aliases"] is not None:
                    raw_aliases = spec["aliases"]
                    if isinstance(raw_aliases, str):
                        extra_aliases = [raw_aliases]
                    else:
                        extra_aliases = [str(a) for a in raw_aliases]
                    new_aliases = _dedupe_norm(
                        (
                            canon,
                            new_label,
                            *_extract_paren_aliases(new_label),
                            *extra_aliases,
                        )
                    )
                elif "label" in spec or existing is None:
                    new_aliases = _dedupe_norm(
                        (canon, new_label, *_extract_paren_aliases(new_label))
                    )
                else:
                    new_aliases = existing.aliases

                merged[canon] = TaxonomyEntry(
                    canonical=canon,
                    label=new_label,
                    aliases=new_aliases,
                    rank=int(spec.get("rank", existing.rank if existing else 2)),
                    weight=int(spec.get("weight", existing.weight if existing else 5)),
                    min_score=int(
                        spec.get("min_score", existing.min_score if existing else 0)
                    ),
                )

        # Ensure overridden entries win alias registration if an override claims an alias
        # previously used by a non-overridden default entry (e.g. swapping CR0/CR3).
        ordered_entries = sorted(
            merged.values(),
            key=lambda e: (
                0 if e.canonical in overridden_keys else 1,
                -e.rank,
                -e.min_score,
                e.canonical,
            ),
        )
        new_map = TaxonomyMap(ordered_entries)
        # Re-normalize alias priority so overrides always win over non-overridden defaults
        alias_map: Dict[str, str] = {}
        for entry in ordered_entries:
            for cand in (entry.canonical, entry.label, *entry.aliases):
                norm = _norm_token(cand)
                if norm and norm not in alias_map:
                    alias_map[norm] = entry.canonical
        new_map._alias_to_canonical = alias_map
        return new_map


DEFAULT_CRITICALITY_MAP = TaxonomyMap(
    (
        TaxonomyEntry(
            canonical="critical",
            label="critical (CR0)",
            aliases=("critical", "cr0", "critical (cr0)"),
            rank=4,
            weight=16,
        ),
        TaxonomyEntry(
            canonical="high",
            label="high (CR1)",
            aliases=("high", "cr1", "high (cr1)"),
            rank=3,
            weight=11,
        ),
        TaxonomyEntry(
            canonical="medium",
            label="medium (CR2)",
            aliases=("medium", "cr2", "medium (cr2)"),
            rank=2,
            weight=6,
        ),
        TaxonomyEntry(
            canonical="low",
            label="low (CR3)",
            aliases=("low", "cr3", "low (cr3)"),
            rank=1,
            weight=2,
        ),
    )
)

DEFAULT_ENVIRONMENT_MAP = TaxonomyMap(
    (
        TaxonomyEntry(
            canonical="prod",
            label="prod",
            aliases=("prod", "production", "prd", "live"),
            rank=5,
            weight=12,
        ),
        TaxonomyEntry(
            canonical="staging",
            label="staging",
            aliases=("staging", "stage", "stg", "preprod", "uat"),
            rank=4,
            weight=6,
        ),
        TaxonomyEntry(
            canonical="qa",
            label="qa",
            aliases=("qa", "test", "testing", "sit"),
            rank=3,
            weight=3,
        ),
        TaxonomyEntry(
            canonical="dev",
            label="dev",
            aliases=("dev", "development", "sandbox", "local"),
            rank=2,
            weight=1,
        ),
        TaxonomyEntry(
            canonical="homelab",
            label="homelab",
            aliases=("homelab", "lab", "personal"),
            rank=1,
            weight=1,
        ),
    )
)

DEFAULT_DATA_CLASSIFICATION_MAP = TaxonomyMap(
    (
        TaxonomyEntry(
            canonical="restricted",
            label="restricted",
            aliases=(
                "restricted",
                "dc0",
                "restricted (dc0)",
                "secret",
                "highly_confidential",
            ),
            rank=4,
            weight=10,
        ),
        TaxonomyEntry(
            canonical="confidential",
            label="confidential",
            aliases=("confidential", "dc1", "confidential (dc1)"),
            rank=3,
            weight=6,
        ),
        TaxonomyEntry(
            canonical="internal",
            label="internal",
            aliases=("internal", "dc2", "internal (dc2)"),
            rank=2,
            weight=2,
        ),
        TaxonomyEntry(
            canonical="public",
            label="public",
            aliases=("public", "dc3", "public (dc3)"),
            rank=1,
            weight=0,
        ),
    )
)

DEFAULT_PRIORITY_MAP = TaxonomyMap(
    (
        TaxonomyEntry(
            canonical="immediate",
            label="immediate (P0)",
            aliases=("immediate", "p0", "immediate (p0)"),
            rank=4,
            min_score=75,
        ),
        TaxonomyEntry(
            canonical="urgent",
            label="urgent (P1)",
            aliases=("urgent", "p1", "urgent (p1)"),
            rank=3,
            min_score=55,
        ),
        TaxonomyEntry(
            canonical="scheduled",
            label="scheduled (P2)",
            aliases=("scheduled", "p2", "scheduled (p2)"),
            rank=2,
            min_score=30,
        ),
        TaxonomyEntry(
            canonical="defer",
            label="defer (P3)",
            aliases=("defer", "p3", "defer (p3)"),
            rank=1,
            min_score=0,
        ),
    )
)


@dataclass(frozen=True)
class TaxonomyConfig:
    """Resolved classification mapping tables for criticality, environment, data class, and priority."""

    criticality: TaxonomyMap = DEFAULT_CRITICALITY_MAP
    environment: TaxonomyMap = DEFAULT_ENVIRONMENT_MAP
    data_classification: TaxonomyMap = DEFAULT_DATA_CLASSIFICATION_MAP
    priority: TaxonomyMap = DEFAULT_PRIORITY_MAP

    @classmethod
    def default(cls) -> "TaxonomyConfig":
        """Return default taxonomy configuration."""
        return cls()

    @classmethod
    def from_config(
        cls,
        config: Any = None,
        *,
        criticality_map: Optional[Dict[str, Any]] = None,
        environment_map: Optional[Dict[str, Any]] = None,
        data_classification_map: Optional[Dict[str, Any]] = None,
        priority_map: Optional[Dict[str, Any]] = None,
    ) -> "TaxonomyConfig":
        """Build ``TaxonomyConfig`` by merging Sphinx ``conf.py`` overrides over defaults."""
        crit_ov = (
            criticality_map
            if criticality_map is not None
            else getattr(config, "doxtr_secops_criticality_map", None)
        )
        env_ov = (
            environment_map
            if environment_map is not None
            else getattr(config, "doxtr_secops_environment_map", None)
        )
        dc_ov = (
            data_classification_map
            if data_classification_map is not None
            else getattr(config, "doxtr_secops_data_classification_map", None)
        )
        prio_ov = (
            priority_map
            if priority_map is not None
            else getattr(config, "doxtr_secops_priority_map", None)
        )
        return cls(
            criticality=DEFAULT_CRITICALITY_MAP.with_overrides(
                crit_ov if isinstance(crit_ov, dict) else None
            ),
            environment=DEFAULT_ENVIRONMENT_MAP.with_overrides(
                env_ov if isinstance(env_ov, dict) else None
            ),
            data_classification=DEFAULT_DATA_CLASSIFICATION_MAP.with_overrides(
                dc_ov if isinstance(dc_ov, dict) else None
            ),
            priority=DEFAULT_PRIORITY_MAP.with_overrides(
                prio_ov if isinstance(prio_ov, dict) else None
            ),
        )


# ---------------------------------------------------------------------------
# Multi-angle network exposure & fixed signal enums
# ---------------------------------------------------------------------------

EXPOSURE_ZONES: Tuple[str, ...] = ("internet", "partner", "dmz", "intranet", "isolated")
EXPOSURE_RANK: Dict[str, int] = {
    "internet": 5,
    "partner": 4,
    "dmz": 3,
    "intranet": 2,
    "isolated": 1,
}
EXTERNAL_EXPOSURE_ZONES = frozenset({"internet", "partner", "dmz"})
INTERNAL_EXPOSURE_ZONES = frozenset({"intranet"})

EXPOSURE_ALIASES: Dict[str, Tuple[str, ...]] = {
    "internet": ("internet", "public", "external", "wan", "edge"),
    "partner": ("partner", "extranet", "b2b", "third_party", "third-party"),
    "dmz": ("dmz", "perimeter"),
    "intranet": ("intranet", "internal", "corp", "lan", "private"),
    "isolated": ("isolated", "airgapped", "air_gapped", "air-gapped", "offline"),
}
_EXPOSURE_LOOKUP: Dict[str, str] = {
    alias: canon
    for canon, aliases in EXPOSURE_ALIASES.items()
    for alias in aliases
}


def resolve_exposure_zone(raw: Optional[str]) -> Optional[str]:
    """Normalize a single network exposure token to a canonical zone name."""
    norm = _norm_token(raw)
    if not norm:
        return None
    return _EXPOSURE_LOOKUP.get(norm)


def sort_exposure_zones(zones: Iterable[str]) -> Tuple[str, ...]:
    """Deduplicate and order exposure zones from highest risk to lowest."""
    unique = {z for z in zones if z in EXPOSURE_RANK}
    return tuple(sorted(unique, key=lambda z: (-EXPOSURE_RANK[z], z)))


def is_bridge_zones(zones: Iterable[str]) -> bool:
    """Return ``True`` when zones span both external and internal networks."""
    zset = set(zones)
    return bool(zset & EXTERNAL_EXPOSURE_ZONES) and bool(zset & INTERNAL_EXPOSURE_ZONES)


@dataclass(frozen=True)
class ParsedExposure:
    """Parsed multi-angle and optionally component-scoped target network exposure."""

    all_zones: Tuple[str, ...] = ()
    target_zones: Tuple[str, ...] = ()
    component_zones: Dict[str, Tuple[str, ...]] = field(default_factory=dict)
    invalid_tokens: Tuple[str, ...] = ()


def parse_exposure_spec(raw: Optional[str]) -> ParsedExposure:
    """Parse ``targets.exposure`` supporting multi-value and ``zone:component`` entries."""
    text = (raw or "").strip()
    if not text:
        return ParsedExposure()

    target_zones: List[str] = []
    comp_zones_mut: Dict[str, List[str]] = {}
    all_zones: List[str] = []
    invalid: List[str] = []

    for seg in _TOKEN_SPLIT_RE.split(text):
        part = seg.strip()
        if not part:
            continue
        if ":" in part:
            left, right = part.split(":", 1)
            zone = resolve_exposure_zone(left)
            comp = right.strip().lower()
            if zone is not None and comp:
                comp_zones_mut.setdefault(comp, []).append(zone)
                all_zones.append(zone)
            else:
                invalid.append(part)
        else:
            zone = resolve_exposure_zone(part)
            if zone is not None:
                target_zones.append(zone)
                all_zones.append(zone)
            else:
                invalid.append(part)

    comp_zones = {
        comp: sort_exposure_zones(zlist)
        for comp, zlist in comp_zones_mut.items()
    }
    return ParsedExposure(
        all_zones=sort_exposure_zones(all_zones),
        target_zones=sort_exposure_zones(target_zones),
        component_zones=comp_zones,
        invalid_tokens=tuple(invalid),
    )


AUTH_BOUNDARIES: Tuple[str, ...] = (
    "unauthenticated",
    "customer_auth",
    "corp_sso",
    "privileged",
)
_AUTH_ALIASES: Dict[str, str] = {
    "unauthenticated": "unauthenticated",
    "none": "unauthenticated",
    "public": "unauthenticated",
    "anonymous": "unauthenticated",
    "open": "unauthenticated",
    "customer_auth": "customer_auth",
    "customer": "customer_auth",
    "user_auth": "customer_auth",
    "external_auth": "customer_auth",
    "authenticated": "customer_auth",
    "corp_sso": "corp_sso",
    "sso": "corp_sso",
    "internal_auth": "corp_sso",
    "employee": "corp_sso",
    "vpn": "corp_sso",
    "oidc": "corp_sso",
    "saml": "corp_sso",
    "privileged": "privileged",
    "admin": "privileged",
    "mtls": "privileged",
    "bastion": "privileged",
    "root": "privileged",
}


def resolve_auth_boundary(raw: Optional[str]) -> Optional[str]:
    """Normalize ``auth_boundary`` token or return ``None`` if unrecognized."""
    norm = _norm_token(raw)
    return _AUTH_ALIASES.get(norm) if norm else None


EXPLOIT_MATURITIES: Tuple[str, ...] = ("active", "poc", "unproven", "none")
_EXPLOIT_ALIASES: Dict[str, str] = {
    "active": "active",
    "in_the_wild": "active",
    "in-the-wild": "active",
    "exploited": "active",
    "weaponized": "active",
    "functional": "active",
    "poc": "poc",
    "proof_of_concept": "poc",
    "proof-of-concept": "poc",
    "public_poc": "poc",
    "public": "poc",
    "unproven": "unproven",
    "theoretical": "unproven",
    "none": "none",
    "no_known_exploit": "none",
}


def resolve_exploit_maturity(raw: Optional[str]) -> Optional[str]:
    """Normalize ``exploit_maturity`` token or return ``None`` if unrecognized."""
    norm = _norm_token(raw)
    return _EXPLOIT_ALIASES.get(norm) if norm else None


COMPENSATING_CONTROLS: Tuple[str, ...] = ("none", "partial", "strong")
_CONTROL_ALIASES: Dict[str, str] = {
    "none": "none",
    "no": "none",
    "partial": "partial",
    "waf": "partial",
    "ids": "partial",
    "rate_limit": "partial",
    "monitoring": "partial",
    "strong": "strong",
    "acl": "strong",
    "blocked": "strong",
    "feature_disabled": "strong",
    "isolated": "strong",
}


def resolve_compensating_control(raw: Optional[str]) -> Optional[str]:
    """Normalize ``compensating_control`` token or return ``None`` if unrecognized."""
    norm = _norm_token(raw)
    return _CONTROL_ALIASES.get(norm) if norm else None


REACHABILITIES: Tuple[str, ...] = ("verified", "assumed", "unreachable")
_REACHABILITY_ALIASES: Dict[str, str] = {
    "verified": "verified",
    "confirmed": "verified",
    "exploitable": "verified",
    "reachable": "verified",
    "true": "verified",
    "yes": "verified",
    "assumed": "assumed",
    "unknown": "assumed",
    "potential": "assumed",
    "unreachable": "unreachable",
    "not_reachable": "unreachable",
    "false": "unreachable",
    "no": "unreachable",
    "not_affected": "unreachable",
}


def resolve_reachability(raw: Optional[str]) -> Optional[str]:
    """Normalize ``reachability`` token or return ``None`` if unrecognized."""
    norm = _norm_token(raw)
    return _REACHABILITY_ALIASES.get(norm) if norm else None
