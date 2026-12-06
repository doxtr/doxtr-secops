"""Offline CVE, ticket, and XLink resolution for ``doxtr-secops``."""

from __future__ import annotations

import logging
from typing import Any, Optional, Tuple

from doxtr_data_core.links import XLinkResolver

from .model import CVE_ID_RE

logger = logging.getLogger(__name__)

DEFAULT_CVE_URL_TEMPLATE = "https://nvd.nist.gov/vuln/detail/{cve}"


class SecopsLinkResolver:
    """Resolve CVE IDs, tickets, and ``:xlink:`` / plain URLs offline."""

    def __init__(
        self,
        app: Any = None,
        *,
        cve_url_template: str = DEFAULT_CVE_URL_TEMPLATE,
        ticket_url_template: str = "",
    ) -> None:
        self.app = app
        self.cve_url_template = (cve_url_template or "").strip()
        self.ticket_url_template = (ticket_url_template or "").strip()
        self._xlink_resolver = (
            XLinkResolver(app, warned_env_key="_doxtr_secops_warned")
            if app is not None
            else None
        )

    def _try_xlink_silent(self, key: str) -> Optional[Tuple[str, str]]:
        """Lookup *key* via ``doxtr_xlink`` without emitting missing-ID warnings."""
        if self._xlink_resolver is None or not self._xlink_resolver._xlink_available:
            return None
        getter = self._xlink_resolver._get_xlink_data
        if getter is None:
            return None
        try:
            title, url = getter(self.app, key)
        except Exception:
            return None
        if url:
            return (url, title or "")
        return None

    def resolve_cve(self, cve_id: str) -> Optional[Tuple[str, str]]:
        """Resolve a CVE ID via ``doxtr-xlink`` first, else ``cve_url_template``."""
        raw = (cve_id or "").strip()
        if not raw:
            return None
        norm = raw.upper()
        for candidate in (norm, raw):
            xl = self._try_xlink_silent(candidate)
            if xl is not None:
                return xl
        if self.cve_url_template and CVE_ID_RE.match(norm):
            try:
                url = self.cve_url_template.format(cve=norm, id=norm, lower=norm.lower())
                return (url, norm)
            except Exception as exc:
                logger.warning("[doxtr-secops] invalid cve_url_template %r: %s", self.cve_url_template, exc)
        return None

    def resolve_url_or_xlink(self, cell: str) -> Optional[Tuple[str, str]]:
        """Resolve a plain ``http(s)://`` URL or explicit ``:xlink:`id``` role."""
        text = (cell or "").strip()
        if not text:
            return None
        if text.startswith(("http://", "https://")):
            return (text, "")
        if self._xlink_resolver is not None:
            if ":xlink:" in text or text.startswith("xlink:"):
                return self._xlink_resolver.resolve(text)
        return None

    def resolve_ticket(self, ticket: str) -> Optional[Tuple[str, str]]:
        """Resolve a remediation ticket via URL, ``:xlink:``, or ``ticket_url_template``."""
        text = (ticket or "").strip()
        if not text:
            return None
        direct = self.resolve_url_or_xlink(text)
        if direct is not None:
            return direct
        if self._xlink_resolver is not None and self._xlink_resolver._xlink_available:
            xl = self._try_xlink_silent(text)
            if xl is not None:
                return xl
        if self.ticket_url_template:
            try:
                url = self.ticket_url_template.format(ticket=text, id=text)
                return (url, text)
            except Exception as exc:
                logger.warning(
                    "[doxtr-secops] invalid ticket_url_template %r: %s",
                    self.ticket_url_template,
                    exc,
                )
        return None
