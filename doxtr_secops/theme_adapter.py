"""Theme-core integration and color helpers for ``doxtr-secops``."""

from __future__ import annotations

import logging
from typing import Any, Dict, Tuple

logger = logging.getLogger(__name__)

_DEFAULT_LIGHT_PALETTE: Dict[str, str] = {
    "primary": "#183060",
    "secondary": "#4E6A85",
    "info": "#0284C7",
    "success": "#15803D",
    "warning": "#D97706",
    "danger": "#DC2626",
    "page": "#FFFFFF",
    "text": "#0F172A",
    "text_muted": "#475569",
    "surface": "#F8FAFC",
    "surface_alt": "#EEF2F7",
    "border": "#CBD5E1",
    "accent": "#1E3A8A",
}

_DEFAULT_DARK_PALETTE: Dict[str, str] = {
    "primary": "#78B4F0",
    "secondary": "#8FA6BC",
    "info": "#38BDF8",
    "success": "#4ADE80",
    "warning": "#FBBF24",
    "danger": "#F87171",
    "page": "#242424",
    "text": "#DBDBDB",
    "text_muted": "#A3A3A3",
    "surface": "#2D2D2D",
    "surface_alt": "#363636",
    "border": "#454545",
    "accent": "#8EC2FA",
}


def _hex_to_rgb(hex_color: str) -> Tuple[int, int, int]:
    s = (hex_color or "").strip().lstrip("#")
    if len(s) == 3:
        s = "".join(ch * 2 for ch in s)
    if len(s) != 6:
        return (24, 48, 96)
    try:
        return (int(s[0:2], 16), int(s[2:4], 16), int(s[4:6], 16))
    except ValueError:
        return (24, 48, 96)


def blend_hex(fg_hex: str, bg_hex: str, alpha: float) -> str:
    """Blend *fg_hex* over *bg_hex* with ratio *alpha* in ``[0, 1]``."""
    fr, fg, fb = _hex_to_rgb(fg_hex)
    br, bg, bb = _hex_to_rgb(bg_hex)
    r = round(fr * alpha + br * (1.0 - alpha))
    g = round(fg * alpha + bg * (1.0 - alpha))
    b = round(fb * alpha + bb * (1.0 - alpha))
    return f"#{max(0, min(255, r)):02X}{max(0, min(255, g)):02X}{max(0, min(255, b)):02X}"


def hex_to_latex_rgb(hex_color: str) -> str:
    """Return ``r, g, b`` floats in ``0..1`` formatted for LaTeX ``\\definecolor``."""
    r, g, b = _hex_to_rgb(hex_color)
    return f"{r / 255.0:.4f}, {g / 255.0:.4f}, {b / 255.0:.4f}"


def is_theme_core_active(config: Any) -> bool:
    """Return ``True`` when ``doxtr_theme_core`` or ``doxtr_pdf_layout_core`` is active."""
    raw = getattr(config, "doxtr_secops_use_theme_core", "auto")
    if isinstance(raw, str):
        if raw.lower() in ("false", "0", "off"):
            return False
        if raw.lower() in ("true", "1", "on"):
            return True
    elif not raw:
        return False

    exts = getattr(config, "extensions", None) or []
    if "doxtr_theme_core" in exts or "doxtr_pdf_layout_core" in exts:
        return True
    marker = getattr(config, "doxtr_dark_mode_strategy_resolved", None)
    return isinstance(marker, str) and bool(marker)


def resolve_palette_context(config: Any) -> Dict[str, Any]:
    """Return resolved ``{"dark": bool, "palette": dict, "tones": dict, "summary_bg": str, "track": str}``."""
    dark_active = False
    palette: Dict[str, str] = dict(_DEFAULT_LIGHT_PALETTE)

    if is_theme_core_active(config):
        dark_ctx = None
        for mod_name in ("doxtr_theme_core", "doxtr_pdf_layout_core"):
            try:
                mod = __import__(mod_name, fromlist=["get_dark_mode_context"])
                getter = getattr(mod, "get_dark_mode_context", None)
                if callable(getter):
                    dark_ctx = getter(config)
                    break
            except Exception:
                continue

        user_pal = getattr(config, "doxtr_semantic_palette", None)
        resolved = getattr(config, "doxtr_resolved_semantic_palette", None)
        active_pal = getattr(config, "doxtr_active_semantic_palette", None)

        if dark_ctx and dark_ctx.get("active"):
            dark_active = True
            palette = dict(_DEFAULT_DARK_PALETTE)
            if isinstance(user_pal, dict) and isinstance(user_pal.get("dark"), dict):
                palette.update({k: str(v) for k, v in user_pal["dark"].items() if isinstance(v, str)})
            if isinstance(resolved, dict) and isinstance(resolved.get("dark"), dict):
                palette.update({k: str(v) for k, v in resolved["dark"].items() if isinstance(v, str)})
            ctx_pal = dark_ctx.get("palette")
            if isinstance(ctx_pal, dict) and ctx_pal:
                palette.update({k: str(v) for k, v in ctx_pal.items() if isinstance(v, str)})
            elif isinstance(active_pal, dict) and active_pal:
                palette.update(
                    {k: str(v) for k, v in active_pal.items() if k != "dark" and isinstance(v, str)}
                )
        else:
            for layer in (user_pal, resolved, active_pal):
                if isinstance(layer, dict) and layer:
                    for k, v in layer.items():
                        if k != "dark" and isinstance(v, str):
                            palette[k] = v

    page = palette.get("page", "#242424" if dark_active else "#FFFFFF")
    alpha = 0.24 if dark_active else 0.14
    summary_alpha = 0.22 if dark_active else 0.10

    tones = {
        tone: blend_hex(palette.get(tone, _DEFAULT_LIGHT_PALETTE[tone]), page, alpha)
        for tone in ("primary", "secondary", "info", "success", "warning", "danger")
    }
    summary_bg = palette.get("surface_alt") or blend_hex(palette["primary"], page, summary_alpha)
    if dark_active and summary_bg == "#EEF2F7":
        summary_bg = blend_hex(palette["primary"], page, summary_alpha)

    surface_hex = palette.get("surface", "#2D2D2D" if dark_active else "#F8FAFC")
    surface_alt_hex = palette.get("surface_alt", "")
    if not surface_alt_hex or surface_alt_hex.strip().upper() == surface_hex.strip().upper():
        border_hex = palette.get("border", "#454545" if dark_active else "#CBD5E1")
        track = blend_hex(border_hex, surface_hex, 0.30)
    else:
        track = surface_alt_hex

    return {
        "dark": dark_active,
        "palette": palette,
        "tones": tones,
        "summary_bg": summary_bg,
        "track": track,
    }


def severity_to_tone(severity: str) -> str:
    """Map severity string to a Doxtr semantic tone name."""
    low = (severity or "").strip().lower()
    if low == "critical":
        return "danger"
    if low == "high":
        return "warning"
    if low == "medium":
        return "info"
    return "secondary"


def priority_to_tone(priority: str) -> str:
    """Map canonical SSVC/P0–P3 priority tier to a Doxtr semantic tone name."""
    low = (priority or "").strip().lower()
    if low == "immediate":
        return "danger"
    if low == "urgent":
        return "warning"
    if low == "scheduled":
        return "info"
    return "secondary"


def exposure_to_tone(max_exposure: str) -> str:
    """Map highest network exposure zone to a Doxtr semantic tone name."""
    low = (max_exposure or "").strip().lower()
    if low == "internet":
        return "danger"
    if low in ("partner", "dmz"):
        return "warning"
    if low == "intranet":
        return "info"
    return "secondary"


def status_to_tone(status: str, *, is_overdue: bool = False) -> str:
    """Map remediation status and overdue state to a Doxtr semantic tone name."""
    low = (status or "").strip().lower()
    if low in ("unpatched", "in_progress"):
        if is_overdue:
            return "danger"
        return "info" if low == "in_progress" else "warning"
    if low in ("patched", "upgraded", "mitigated"):
        return "success"
    if low in ("accepted", "not_applicable"):
        return "secondary"
    return "secondary"
