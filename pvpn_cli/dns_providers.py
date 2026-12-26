"""Encrypted DNS resolvers trusted by the CLI. Port of DnsProviders.kt.

Two rules govern this registry. No Russian resolvers: plaintext DNS inside RU
is redirected to NSDI answers, so a resolver under RU jurisdiction is not a
fallback, it is the attack. And resolvers are reached at literal addresses, so
finding one never needs a lookup on the network being distrusted.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Tuple


@dataclass(frozen=True)
class DnsProvider:
    id: str  # Stable key stored in the settings.
    display_name: str  # Brand name, shown as is.
    jurisdiction: str
    doh_hostname: str
    doh_path: str
    # True when the certificate lists the addresses as IP SANs: DoH then needs no name and sends no SNI.
    doh_by_ip: bool
    dot_hostname: str
    addresses: Tuple[str, ...]  # IPv4 first.
    # The DoH endpoint refuses HTTP/1.1, the only version the standard library speaks.
    doh_needs_http2: bool = False


# Default preference order.
PROVIDERS = (
    DnsProvider(
        "cloudflare", "Cloudflare", "US", "cloudflare-dns.com", "/dns-query", True, "one.one.one.one",
        ("1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"),
    ),
    DnsProvider(
        "google", "Google Public DNS", "US", "dns.google", "/dns-query", True, "dns.google",
        ("8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"),
    ),
    # Quad9 retired DoH over HTTP/1.1 on 2025-12-15, so it is only reachable here over DoT.
    DnsProvider(
        "quad9", "Quad9", "CH", "dns.quad9.net", "/dns-query", True, "dns.quad9.net",
        ("9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"),
        doh_needs_http2=True,
    ),
    DnsProvider(
        "mullvad", "Mullvad DNS", "SE", "dns.mullvad.net", "/dns-query", False, "dns.mullvad.net",
        ("194.242.2.2", "2a07:e340::2"),
    ),
    # The operator discontinued dns0.eu in October 2025. Kept because Android still lists it; it
    # only ever loses the race, and certificate validation protects its former addresses.
    DnsProvider(
        "dns0", "dns0.eu", "EU", "dns0.eu", "/", False, "dns0.eu",
        ("193.110.81.0", "185.253.5.0", "2a0f:fc80::", "2a0f:fc81::"),
    ),
)

PROVIDER_IDS = tuple(provider.id for provider in PROVIDERS)
