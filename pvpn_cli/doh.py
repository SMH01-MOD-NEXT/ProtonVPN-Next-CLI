"""Mandatory encrypted DNS for all CLI network traffic. Port of SecureDnsResolver.kt.

Public hostnames are resolved by the trusted providers in dns_providers, reached
at literal addresses, so bootstrapping never depends on the system or ISP DNS
resolver:

1. DoH on 443, all providers at once; the first clean answer wins.
2. DoT on 853, one provider after another, the user's choice first.

Unlike Android there is no third, system-resolver stage: resolution fails closed
when both encrypted transports are unavailable.
"""

from __future__ import annotations

import base64
import http.client
import ipaddress
import queue
import random
import socket
import ssl
import struct
import threading
import time
from typing import Callable, Dict, List, Optional, Tuple

from .dns_providers import PROVIDERS, DnsProvider
from .dns_wire import (
    RCODE_NXDOMAIN, RCODE_OK, TYPE_A, TYPE_AAAA, DnsFormatError, build_query, parse_response,
)
from .region import is_russian_region


_ORIGINAL_GETADDRINFO = socket.getaddrinfo

KEY_PROVIDER = "dns_provider_id"
KEY_DOT_FALLBACK = "dns_dot_fallback"

DOH_PROVIDER_TIMEOUT = 5.0
DOH_RACE_TIMEOUT = 7.0
# How long an "no such name" answer waits to be contradicted: filtering resolvers say it for blocked names.
DOH_NEGATIVE_GRACE = 1.5
DOT_ADDRESS_TIMEOUT = 3.0
DOT_PROVIDER_BUDGET = 6.0
# Android leaves this stage unbounded; without a ceiling a network that silently drops 853 stalls a
# lookup for minutes.
DOT_STAGE_BUDGET = 20.0
_MAX_RESPONSE_BYTES = 8 * 1024


class DoHResolutionError(socket.gaierror):
    """Raised when encrypted DNS resolution cannot be completed."""


def read_preferences() -> Tuple[str, bool]:
    """The preferred provider id and whether the DoT stage may run."""
    provider_id, dot_enabled = "", True
    try:
        from .database import Database

        db = Database()
        provider_id = db.get_setting(KEY_PROVIDER, "") or ""
        dot_enabled = db.get_setting(KEY_DOT_FALLBACK, "true") != "false"
    except Exception:
        pass  # Names must still resolve while the database is missing or locked.
    # DoH on 443 is filtered inside Russia, so a stored or restored "false" is ignored there.
    return provider_id, dot_enabled or is_russian_region()


def _combine(replies) -> Tuple[List[str], int]:
    """Merge the A and AAAA replies. No addresses means the resolver says the name has none."""
    addresses: List[str] = []
    ttls: List[int] = []
    for _, found, ttl in replies:
        addresses += found
        if ttl is not None:
            ttls.append(ttl)
    if addresses:
        return list(dict.fromkeys(addresses)), min(ttls)
    for rcode, _, _ in replies:
        if rcode not in (RCODE_OK, RCODE_NXDOMAIN):
            raise OSError(f"DNS status {rcode}")
    return [], 0


def _is_poisoned(addresses: List[str]) -> bool:
    """HijackGuard.isPoisoned: an answer pointing nowhere but at this machine is a block."""
    return all(
        ip.is_loopback or ip.is_unspecified or ip.is_link_local
        for ip in map(ipaddress.ip_address, addresses)
    )


def _read_exactly(stream, size: int) -> bytes:
    data = stream.read(size)
    if len(data) != size:
        raise DnsFormatError("Connection closed mid-message")
    return data


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS to a literal address while validating the certificate for server_name."""

    def __init__(self, address: str, server_name: str, port: int, timeout: float, context: ssl.SSLContext):
        super().__init__(server_name, port, timeout=timeout, context=context)
        self._address = address
        self._tls = context

    def connect(self):
        raw_socket = socket.create_connection((self._address, self.port), self.timeout)
        try:
            self.sock = self._tls.wrap_socket(raw_socket, server_hostname=self.host)
        except BaseException:
            raw_socket.close()
            raise


class DoHResolver:
    def __init__(
        self,
        providers: Tuple[DnsProvider, ...] = PROVIDERS,
        preferences: Callable[[], Tuple[str, bool]] = read_preferences,
        ssl_context: Optional[ssl.SSLContext] = None,
        doh_port: int = 443,
        dot_port: int = 853,
        race_timeout: float = DOH_RACE_TIMEOUT,
        negative_grace: float = DOH_NEGATIVE_GRACE,
    ):
        self._providers = providers
        self._preferences = preferences
        self._ssl_context = ssl_context or ssl.create_default_context()
        self._doh_port = doh_port
        self._dot_port = dot_port
        self._race_timeout = race_timeout
        self._negative_grace = negative_grace
        self._cache: Dict[Tuple[str, int], Tuple[float, List[str]]] = {}
        self._lock = threading.RLock()

    def resolve(self, hostname: str, family: int = socket.AF_UNSPEC) -> List[str]:
        normalized = hostname.rstrip(".").encode("idna").decode("ascii").lower()
        cache_key = (normalized, family)
        now = time.monotonic()

        with self._lock:
            cached = self._cache.get(cache_key)
            if cached and cached[0] > now:
                return list(cached[1])

        addresses, ttl = self._resolve_uncached(normalized, family)
        addresses.sort(key=lambda address: ":" in address)  # IPv4 first: v4-only networks are common.

        # Avoid permanently caching stale records and avoid retry storms.
        expires_at = now + max(30, min(ttl, 3600))
        with self._lock:
            self._cache[cache_key] = (expires_at, list(addresses))
        return addresses

    def _resolve_uncached(self, hostname: str, family: int) -> Tuple[List[str], int]:
        record_types = []
        if family in (socket.AF_UNSPEC, socket.AF_INET):
            record_types.append(TYPE_A)
        if family in (socket.AF_UNSPEC, socket.AF_INET6):
            record_types.append(TYPE_AAAA)
        if not record_types:
            raise DoHResolutionError(socket.EAI_FAMILY, f"Unsupported address family: {family}")

        provider_id, dot_enabled = self._preferences()
        providers = sorted(self._providers, key=lambda provider: provider.id != provider_id)
        errors: List[str] = []
        found = self._race_doh(providers, hostname, record_types, errors)
        if found is None and dot_enabled:
            found = self._try_dot(providers, hostname, record_types, errors)
        if found is None:
            detail = "; ".join(errors) or "no trusted resolver answered"
            raise DoHResolutionError(socket.EAI_AGAIN, f"Secure DNS resolution failed for {hostname}: {detail}")
        return found

    def _race_doh(self, providers, hostname, record_types, errors):
        """Ask every provider at once. Losers finish on their own daemon threads."""
        outcomes: queue.Queue = queue.Queue()
        providers = [provider for provider in providers if not provider.doh_needs_http2]

        def attempt(provider) -> bool:
            try:
                reply = self._doh_lookup(provider, hostname, record_types)
            except Exception as exc:
                outcomes.put((provider, None, exc))
                return False
            outcomes.put((provider, reply, None))
            return bool(reply[0])

        for provider in providers:
            try:
                threading.Thread(target=attempt, args=(provider,), name="secure-dns", daemon=True).start()
            except RuntimeError:  # No new threads while the interpreter shuts down (telemetry flush).
                if attempt(provider):
                    break

        deadline = time.monotonic() + self._race_timeout
        negative = False
        for _ in providers:
            try:
                provider, reply, error = outcomes.get(timeout=max(0.0, deadline - time.monotonic()))
            except queue.Empty:
                break
            if error is not None:
                errors.append(f"DoH {provider.id}: {error}")
            elif not reply[0]:
                if not negative:
                    negative = True
                    deadline = min(deadline, time.monotonic() + self._negative_grace)
            elif _is_poisoned(reply[0]):
                errors.append(f"DoH {provider.id}: blocked answer")
            else:
                return reply

        if negative:
            # An authenticated "no such name" ends the lookup: DoT cannot know better.
            raise DoHResolutionError(socket.EAI_NONAME, f"DoH returned no addresses for {hostname}")
        return None

    def _doh_lookup(self, provider, hostname, record_types) -> Tuple[List[str], int]:
        deadline = time.monotonic() + DOH_PROVIDER_TIMEOUT
        # The first failure is the telling one: later addresses are often just unroutable IPv6.
        first_error: Optional[Exception] = None
        for address in provider.addresses:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            server_name = address if provider.doh_by_ip else provider.doh_hostname
            connection = _PinnedHTTPSConnection(address, server_name, self._doh_port, remaining, self._ssl_context)
            try:
                replies = []
                for record_type in record_types:
                    query = base64.urlsafe_b64encode(build_query(hostname, record_type)).rstrip(b"=")
                    connection.request("GET", f"{provider.doh_path}?dns={query.decode('ascii')}", headers={
                        "Accept": "application/dns-message",
                        "User-Agent": "ProtonVPN-Next-CLI/DoH",
                    })
                    response = connection.getresponse()
                    body = response.read(_MAX_RESPONSE_BYTES + 1)
                    if response.status != 200 or len(body) > _MAX_RESPONSE_BYTES:
                        raise OSError(f"HTTP {response.status}")
                    replies.append(parse_response(body, record_type, 0))
                return _combine(replies)
            except (OSError, http.client.HTTPException, ValueError) as exc:
                first_error = first_error or exc
            finally:
                connection.close()
        raise first_error or OSError("timed out")

    def _try_dot(self, providers, hostname, record_types, errors):
        stage_deadline = time.monotonic() + DOT_STAGE_BUDGET
        for provider in providers:
            deadline = min(stage_deadline, time.monotonic() + DOT_PROVIDER_BUDGET)
            for address in provider.addresses:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                try:
                    reply = self._dot_lookup(
                        provider, address, hostname, record_types, min(DOT_ADDRESS_TIMEOUT, remaining))
                except (OSError, ValueError) as exc:
                    errors.append(f"DoT {provider.id}: {exc}")
                    continue
                if reply[0] and not _is_poisoned(reply[0]):
                    return reply
                break  # This resolver answered; ask the next one.
        return None

    def _dot_lookup(self, provider, address, hostname, record_types, timeout) -> Tuple[List[str], int]:
        with socket.create_connection((address, self._dot_port), timeout) as raw_socket:
            with self._ssl_context.wrap_socket(raw_socket, server_hostname=provider.dot_hostname) as tls_socket:
                pending = dict(zip(random.sample(range(0x10000), len(record_types)), record_types))
                for query_id, record_type in pending.items():
                    query = build_query(hostname, record_type, query_id)
                    tls_socket.sendall(struct.pack("!H", len(query)) + query)

                replies = []
                with tls_socket.makefile("rb") as stream:
                    while pending:  # RFC 7858 allows answers in any order.
                        size = struct.unpack("!H", _read_exactly(stream, 2))[0]
                        if not 12 <= size <= _MAX_RESPONSE_BYTES:
                            raise DnsFormatError("Unexpected message size")
                        message = _read_exactly(stream, size)
                        record_type = pending.pop(struct.unpack_from("!H", message)[0], None)
                        if record_type is None:
                            raise DnsFormatError("Unexpected response id")
                        replies.append(parse_response(message, record_type))
        return _combine(replies)


_RESOLVER = DoHResolver()
_INSTALL_LOCK = threading.Lock()
_INSTALLED = False


def _is_local_or_numeric(host: object) -> bool:
    if host is None or not isinstance(host, str):
        return True
    normalized = host.rstrip(".").lower()
    if normalized == "localhost" or normalized.endswith(".localhost") or normalized.endswith(".local"):
        return True
    try:
        ipaddress.ip_address(normalized)
        return True
    except ValueError:
        return False


def _secure_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    if _is_local_or_numeric(host):
        return _ORIGINAL_GETADDRINFO(host, port, family, type, proto, flags)

    addresses = _RESOLVER.resolve(host, family)
    results = []
    seen = set()
    for address in addresses:
        resolved = _ORIGINAL_GETADDRINFO(address, port, family, type, proto, flags)
        for item in resolved:
            if item not in seen:
                seen.add(item)
                results.append(item)
    if not results:
        raise DoHResolutionError(socket.EAI_NONAME, f"DoH returned no usable addresses for {host}")
    return results


def install_doh() -> None:
    """Install mandatory process-wide DoH resolution exactly once."""
    global _INSTALLED
    with _INSTALL_LOCK:
        if _INSTALLED:
            return
        socket.getaddrinfo = _secure_getaddrinfo
        _INSTALLED = True
