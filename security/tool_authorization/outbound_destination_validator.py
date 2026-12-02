"""SSRF-resistant outbound URL and destination validator."""

from __future__ import annotations

import ipaddress
from typing import Collection, Tuple
from urllib.parse import urlparse


class OutboundDestinationValidator:
    """Restricts outbound network destinations to explicitly allowlisted HTTPS hosts."""

    def __init__(self, allowed_domains: Collection[str] | None = None) -> None:
        self._allowed_domains = {d.lower() for d in (allowed_domains or [])}

    def validate_url(self, url: str) -> Tuple[bool, str]:
        parsed = urlparse(url)
        if parsed.scheme not in {"https"}:
            return False, f"Only HTTPS outbound requests are permitted (got '{parsed.scheme}')."

        host = (parsed.hostname or "").lower()
        if not host or host in {"localhost", "127.0.0.1", "::1", "0.0.0.0"}:
            return False, "Loopback or empty outbound destination denied."

        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return False, f"Private/link-local/reserved IP destination '{host}' denied (SSRF control)."
        except ValueError:
            pass

        if not self._allowed_domains:
            return False, "No outbound domains are allowlisted."

        if host not in self._allowed_domains and not any(host.endswith(f".{d}") for d in self._allowed_domains):
            return False, f"Outbound domain '{host}' is not in the explicit allowlist."

        return True, "Outbound destination allowed."

