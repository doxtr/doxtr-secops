"""Component parsing and PEP-440 / SemVer / distro version range matching."""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Sequence, Tuple

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from .model import ComponentSpec

_COMPONENT_SPLIT_RE = re.compile(r"[;,\n]+")
_COMP_SCOPE_PREFIX_RE = re.compile(r"^([a-zA-Z0-9][a-zA-Z0-9_.+-]*)\s*:\s*(.+)$")
_SPACE_OP_SPLIT_RE = re.compile(r"\s+(?=(?:>=|<=|!=|==|~=|<|>|=))")
_TERM_RE = re.compile(r"^(>=|<=|!=|==|~=|>|<|=)?\s*(.+?)\s*$")
_NATURAL_SEG_RE = re.compile(r"(\d+|[a-zA-Z]+)")


def parse_component_specs(raw: str) -> Tuple[ComponentSpec, ...]:
    """Parse ``targets.components`` strings such as ``nginx:1.25.3;openssl:3.2.1``."""
    text = (raw or "").strip()
    if not text:
        return ()

    specs: List[ComponentSpec] = []
    for token in _COMPONENT_SPLIT_RE.split(text):
        part = token.strip()
        if not part:
            continue
        if ":" in part:
            name_part, ver_part = part.split(":", 1)
            name = name_part.strip()
            version = ver_part.strip() or None
        elif "@" in part and not part.startswith("@"):
            name_part, ver_part = part.split("@", 1)
            name = name_part.strip()
            version = ver_part.strip() or None
        else:
            name = part
            version = None

        if not name:
            continue
        specs.append(
            ComponentSpec(
                name=name,
                norm_name=name.lower(),
                version=version,
                raw=part,
            )
        )
    return tuple(specs)


def parse_affected_components(raw: str) -> Tuple[str, ...]:
    """Parse ``items.affected_components`` into deduplicated component names."""
    text = (raw or "").strip()
    if not text:
        return ()

    seen = set()
    result: List[str] = []
    for token in _COMPONENT_SPLIT_RE.split(text):
        name = token.strip()
        if not name:
            continue
        norm = name.lower()
        if norm in seen:
            continue
        seen.add(norm)
        result.append(name)
    return tuple(result)


def parse_affected_versions(
    raw: str,
    affected_components: Sequence[str] = (),
) -> Dict[str, str]:
    """Parse ``items.affected_versions`` into per-component expressions or ``'*'``.

    Supports:
    - Global expressions: ``<1.25.4``, ``>=1.20,<1.25.4``, ``>=1.0,<1.2 || >=2.0,<2.1``
    - Component-scoped expressions: ``nginx:<1.25.4;openssl:>=3.0,<3.2.2``
    """
    text = (raw or "").strip()
    if not text:
        return {}

    known = {c.strip().lower() for c in affected_components if c and c.strip()}
    segments = [seg.strip() for seg in text.split(";") if seg.strip()]
    if not segments:
        return {}

    scoped: Dict[str, str] = {}
    unscoped: List[str] = []

    for seg in segments:
        m = _COMP_SCOPE_PREFIX_RE.match(seg)
        if m:
            comp_candidate = m.group(1).strip().lower()
            rest = m.group(2).strip()
            # Avoid misinterpreting an OS epoch like "1:1.25.3-1" as a component name
            is_epoch = comp_candidate.isdigit()
            looks_like_comp = (comp_candidate in known) or (
                not is_epoch
                and any(ch.isalpha() for ch in comp_candidate)
                and not rest.startswith("=")
            )
            if looks_like_comp and rest:
                scoped[comp_candidate] = (
                    f"{scoped[comp_candidate]} || {rest}" if comp_candidate in scoped else rest
                )
                continue
        unscoped.append(seg)

    if scoped and not unscoped:
        return scoped
    if scoped and unscoped:
        scoped["*"] = " || ".join(unscoped)
        return scoped
    return {"*": " || ".join(unscoped)}


def _normalize_pep440_term(term: str) -> str:
    """Normalize a single version comparator term into PEP-440 specifier syntax."""
    m = _TERM_RE.match(term.strip())
    if not m:
        return term.strip()
    op, ver = m.group(1), m.group(2).strip()
    # Convert .x / .X wildcards to .*
    ver = re.sub(r"\.[xX](?=$|[.-])", ".*", ver)
    if ver.endswith("*"):
        if not op or op in ("=", "=="):
            return f"=={ver}"
        if op == "!=":
            return f"!={ver}"
        return f"{op}{ver}"
    if not op or op == "=":
        return f"=={ver}"
    return f"{op}{ver}"


def _split_and_terms(clause: str) -> List[str]:
    """Split a single AND-clause into comparator terms."""
    terms: List[str] = []
    for comma_part in clause.split(","):
        part = comma_part.strip()
        if not part:
            continue
        subparts = [p.strip() for p in _SPACE_OP_SPLIT_RE.split(part) if p.strip()]
        terms.extend(subparts)
    return terms


def _natural_key(version_str: str) -> Tuple[int, Tuple[Tuple[int, Any], ...]]:
    """Convert an arbitrary vendor/OS version string into a comparable key."""
    s = version_str.strip()
    epoch = 0
    if ":" in s:
        ep_part, rest = s.split(":", 1)
        if ep_part.isdigit():
            epoch = int(ep_part)
            s = rest

    tokens: List[Tuple[int, Any]] = []
    for part in _NATURAL_SEG_RE.findall(s):
        if part.isdigit():
            tokens.append((1, int(part)))
        else:
            low = part.lower()
            # Pre-release tags sort slightly earlier than numeric/normal releases
            rank = 0 if low in ("a", "alpha", "b", "beta", "rc", "dev", "pre") else 2
            tokens.append((rank, low))
    return (epoch, tuple(tokens))


def _match_wildcard_fallback(version_str: str, pattern: str) -> bool:
    """Wildcard prefix match for non-PEP-440 patterns like ``11.2.*`` or ``1.25.x``."""
    norm_pat = re.sub(r"\.[xX]$", ".*", pattern.strip())
    if norm_pat.endswith(".*"):
        prefix = norm_pat[:-2]
        v = version_str.strip()
        return v == prefix or v.startswith(prefix + ".") or v.startswith(prefix + "-")
    if norm_pat.endswith("*"):
        return version_str.strip().startswith(norm_pat[:-1])
    return version_str.strip().lower() == norm_pat.lower()


def _fallback_term_matches(version_str: str, term: str) -> bool:
    """Evaluate a single version term using natural/prefix ordering when PEP-440 cannot."""
    m = _TERM_RE.match(term.strip())
    if not m:
        return False
    op = m.group(1) or "=="
    if op == "=":
        op = "=="
    target = m.group(2).strip()

    if "*" in target or re.search(r"\.[xX]$", target):
        matched = _match_wildcard_fallback(version_str, target)
        return (not matched) if op == "!=" else matched

    vk = _natural_key(version_str)
    tk = _natural_key(target)

    if op == "==":
        return vk == tk
    if op == "!=":
        return vk != tk
    if op == "<":
        return vk < tk
    if op == "<=":
        return vk <= tk
    if op == ">":
        return vk > tk
    if op == ">=":
        return vk >= tk
    if op == "~=":
        # Compatible release fallback: >= target and shares major (or epoch+major)
        return vk >= tk and vk[0] == tk[0] and (
            len(vk[1]) > 0 and len(tk[1]) > 0 and vk[1][0] == tk[1][0]
        )
    return False


def _clause_matches_version(version_str: str, clause: str) -> bool:
    """Evaluate one AND-clause of version constraints against *version_str*."""
    terms = _split_and_terms(clause)
    if not terms:
        return True

    norm_terms = [_normalize_pep440_term(t) for t in terms]
    try:
        spec = SpecifierSet(",".join(norm_terms))
        ver = Version(version_str.strip())
        # Evaluate prereleases inclusively when either side includes a prerelease
        prereleases = ver.is_prerelease or any(
            any(tag in nt.lower() for tag in ("a", "b", "rc", "dev")) for nt in norm_terms
        )
        return spec.contains(ver, prereleases=prereleases)
    except (InvalidSpecifier, InvalidVersion):
        return all(_fallback_term_matches(version_str, term) for term in terms)


def version_matches_expression(version_str: Optional[str], expr: str) -> bool:
    """Return ``True`` if *version_str* satisfies constraint expression *expr*.

    - Blank *expr* matches any target component.
    - ``None`` / blank *version_str* conservatively matches (so unversioned
      targets are flagged as exposed rather than silently missed).
    - ``||`` or ``;`` separate OR clauses; ``,`` or space-separated operators
      within a clause are combined with AND.
    """
    clean_expr = (expr or "").strip()
    if not clean_expr:
        return True
    if version_str is None or not str(version_str).strip():
        return True

    v_text = str(version_str).strip()
    or_clauses = [c.strip() for c in re.split(r"\|\||;", clean_expr) if c.strip()]
    if not or_clauses:
        return True
    return any(_clause_matches_version(v_text, clause) for clause in or_clauses)
