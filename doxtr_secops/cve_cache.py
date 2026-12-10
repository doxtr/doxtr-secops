"""Air-gapped CVE cache and 3x3 Impact x Exploitability selector for ``doxtr-secops``."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

IMPACT_LEVELS: Tuple[str, ...] = ("high", "medium", "low")
EXPLOITABILITY_LEVELS: Tuple[str, ...] = ("active", "easy_poc", "hard_unlikely")

_IMPACT_EXPLOIT_MATRIX: Dict[Tuple[str, str], Tuple[str, str]] = {
    ("high", "active"): ("critical", "active"),
    ("high", "easy_poc"): ("high", "poc"),
    ("high", "hard_unlikely"): ("medium", "unproven"),
    ("medium", "active"): ("high", "active"),
    ("medium", "easy_poc"): ("medium", "poc"),
    ("medium", "hard_unlikely"): ("low", "unproven"),
    ("low", "active"): ("medium", "active"),
    ("low", "easy_poc"): ("low", "poc"),
    ("low", "hard_unlikely"): ("low", "none"),
}


def map_impact_exploitability(impact: str, exploitability: str) -> Tuple[str, str]:
    """Map offline 3x3 Impact x Exploitability choices to ``(severity, exploit_maturity)``."""
    imp = (impact or "").strip().lower()
    exp = (exploitability or "").strip().lower()
    if imp not in IMPACT_LEVELS:
        imp = "medium"
    if exp not in EXPLOITABILITY_LEVELS:
        exp = "easy_poc"
    return _IMPACT_EXPLOIT_MATRIX[(imp, exp)]


def _parse_bool(raw: Any) -> bool:
    if isinstance(raw, bool):
        return raw
    return str(raw or "").strip().lower() in ("1", "true", "yes", "y", "kev")


def _parse_float(raw: Any) -> Optional[float]:
    if raw is None or raw == "":
        return None
    text = str(raw).strip()
    pct = False
    if text.endswith("%"):
        pct = True
        text = text[:-1].strip()
    try:
        val = float(text)
    except ValueError:
        return None
    return val / 100.0 if pct else val


def _normalize_entry(cve_id: str, raw: Dict[str, Any]) -> Dict[str, Any]:
    cwe_raw = raw.get("cwe") or ()
    if isinstance(cwe_raw, str):
        cwe = tuple(tok.strip().upper() for tok in cwe_raw.replace(",", ";").split(";") if tok.strip())
    elif isinstance(cwe_raw, (list, tuple)):
        cwe = tuple(str(tok).strip().upper() for tok in cwe_raw if str(tok).strip())
    else:
        cwe = ()

    return {
        "cve_id": cve_id.upper(),
        "title": str(raw.get("title") or "").strip(),
        "severity": str(raw.get("severity") or "").strip().lower(),
        "cvss_score": _parse_float(raw.get("cvss_score")),
        "cvss_vector": str(raw.get("cvss_vector") or "").strip(),
        "cwe": cwe,
        "kev": _parse_bool(raw.get("kev")),
        "epss": _parse_float(raw.get("epss")),
        "exploit_maturity": str(raw.get("exploit_maturity") or "").strip().lower(),
        "url": str(raw.get("url") or "").strip(),
    }


class OfflineCveCache:
    """Read-only local CVE enrichment lookup backed by JSON or CSV files."""

    def __init__(self, entries: Optional[Dict[str, Dict[str, Any]]] = None) -> None:
        self._entries: Dict[str, Dict[str, Any]] = dict(entries or {})

    @classmethod
    def from_file(cls, path: Path) -> "OfflineCveCache":
        """Load CVE enrichment metadata from a local ``.json`` or ``.csv`` file."""
        if not path.is_file():
            return cls({})
        ext = path.suffix.lower()
        entries: Dict[str, Dict[str, Any]] = {}
        if ext == ".json":
            payload = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(payload, dict):
                for key, val in payload.items():
                    if isinstance(val, dict):
                        cid = str(val.get("cve_id") or val.get("id") or key).strip().upper()
                        if cid:
                            entries[cid] = _normalize_entry(cid, val)
            elif isinstance(payload, list):
                for val in payload:
                    if isinstance(val, dict):
                        cid = str(val.get("cve_id") or val.get("id") or "").strip().upper()
                        if cid:
                            entries[cid] = _normalize_entry(cid, val)
        elif ext == ".csv":
            with path.open("r", encoding="utf-8", newline="") as fh:
                for row in csv.DictReader(fh):
                    cid = str(row.get("cve_id") or row.get("id") or "").strip().upper()
                    if cid:
                        entries[cid] = _normalize_entry(cid, row)
        return cls(entries)

    def lookup(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """Return normalized CVE metadata for *cve_id*, or ``None`` if absent."""
        clean = (cve_id or "").strip().upper()
        if not clean:
            return None
        return self._entries.get(clean)

    def __len__(self) -> int:
        return len(self._entries)
