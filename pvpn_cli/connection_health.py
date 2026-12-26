"""Balanced and aggressive connection verification (ConnectionVerificationMode.kt).

Handshake-only verification lives in handshake.py. The two modes here do not require a handshake: they
probe the tunnel once after it is up, watch the engine's error log for transport failures and rebuild the
tunnel. The optional preflight checks the first proxy before the tunnel is started.

Two deliberate differences from Android:
- The probe completes a TLS handshake instead of a bare TCP connect, so the result does not depend on whether
  the engine's userspace TUN stack acknowledges a connection before the far end has answered.
- The engine keeps successful DNS lines out of its logs, so before reconnecting the probe stands in for
  Android's "a DNS exchange succeeded" reset.
"""

from __future__ import annotations

import os
import socket
import ssl
import sys
import time
from dataclasses import dataclass

from pvpn_cli.handshake import MODE_AGGRESSIVE, MODE_BALANCED, count_handshake_events


@dataclass(frozen=True)
class HealthProfile:
    verification_timeout: float
    retry_delay: float
    failure_threshold: int
    failure_window: float
    reconnect_cooldown: float


PROFILES = {
    MODE_BALANCED: HealthProfile(8.0, 0.2, 2, 15.0, 15.0),
    MODE_AGGRESSIVE: HealthProfile(5.0, 0.1, 1, 8.0, 5.0),
}

# SettingsManager's connection behaviour switches and their defaults.
SETTING_REQUIRE_VERIFICATION = "connection_verification_required"
SETTING_REQUIRE_PREFLIGHT = "connection_preflight_required"
SETTING_FAILURE_DETECTION = "connection_failure_detection"
SETTING_AUTO_RECONNECT = "connection_auto_reconnect"
BEHAVIOR_DEFAULTS = {
    SETTING_REQUIRE_VERIFICATION: "false",
    SETTING_REQUIRE_PREFLIGHT: "false",
    SETTING_FAILURE_DETECTION: "true",
    SETTING_AUTO_RECONNECT: "true",
}


@dataclass(frozen=True)
class Behavior:
    require_verification: bool
    require_preflight: bool
    detect_failures: bool
    auto_reconnect: bool


def read_behavior(db) -> Behavior:
    def enabled(key):
        return db.get_setting(key, BEHAVIOR_DEFAULTS[key]) == "true"

    return Behavior(
        require_verification=enabled(SETTING_REQUIRE_VERIFICATION),
        require_preflight=enabled(SETTING_REQUIRE_PREFLIGHT),
        detect_failures=enabled(SETTING_FAILURE_DETECTION),
        auto_reconnect=enabled(SETTING_AUTO_RECONNECT),
    )


# ------------------------------------------------------------- usability probe

# VpnNetworkMonitor.PROBE_TARGETS with the names their certificates are issued for.
PROBE_TARGETS = (("1.1.1.1", "one.one.one.one"), ("8.8.8.8", "dns.google"))
PROBE_PORT = 443
PROBE_TIMEOUT = 2.0
TUNNEL_INTERFACE = "awg0"
TUNNEL_ADDRESS = "10.2.0.2"


def probe_tunnel(timeout=PROBE_TIMEOUT, socket_factory=socket.socket, context_factory=ssl.create_default_context,
                 platform_name=sys.platform) -> bool:
    """True when a TLS handshake through the tunnel succeeds. No data is sent after it."""
    context = context_factory()
    for address, server_name in PROBE_TARGETS:
        try:
            sock = socket_factory(socket.AF_INET, socket.SOCK_STREAM)
        except OSError:
            return False
        try:
            # Pin the probe to the tunnel: with split tunneling in include mode an unbound
            # socket would leave through the physical network and prove nothing.
            if platform_name.startswith("linux"):
                sock.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_BINDTODEVICE", 25),
                                TUNNEL_INTERFACE.encode() + b"\0")
            else:
                sock.bind((TUNNEL_ADDRESS, 0))
            sock.settimeout(timeout)
            sock.connect((address, PROBE_PORT))
            with context.wrap_socket(sock, server_hostname=server_name):
                return True
        except (OSError, ValueError):
            continue
        finally:
            sock.close()
    return False


def wait_until_usable(mode, cancelled=lambda: False, probe=probe_tunnel, monotonic=time.monotonic,
                      sleep=time.sleep) -> bool:
    """Probe until the tunnel carries traffic, the mode's deadline passes or the caller cancels."""
    profile = PROFILES[mode]
    deadline = monotonic() + profile.verification_timeout
    while not cancelled():
        remaining = deadline - monotonic()
        if probe(timeout=max(0.5, min(PROBE_TIMEOUT, remaining))):
            return True
        if monotonic() >= deadline:
            break
        sleep(profile.retry_delay)
    return False


# ------------------------------------------------------- transport health

_TIMEOUT_MARKERS = ("context deadline exceeded", "i/o timeout", "tls handshake timeout")
_TRANSPORT_MARKERS = ("connection reset by peer", "broken pipe", "network is unreachable")
# The desktop engine names the AmneziaWG endpoint "wireguard", Android's "awg".
_PATH_MARKERS = ("dns: exchange failed", "outbound/vless", "outbound/vmess", "endpoint/awg", "endpoint/wireguard")
_MAX_READ_BYTES = 256 * 1024


def is_transport_failure(line: str) -> bool:
    """ProtonVpnService.isTransportFailure()."""
    message = (line or "").lower()
    if not any(marker in message for marker in _PATH_MARKERS):
        return False
    return any(marker in message for marker in _TIMEOUT_MARKERS + _TRANSPORT_MARKERS)


class TransportMonitor:
    """Counts the transport failures the engine reports and says when to rebuild the tunnel."""

    def __init__(self):
        self._last_reconnect = None
        self.reset()

    def reset(self) -> None:
        """Forget the current tunnel. The reconnect cooldown survives, as on Android."""
        self._offset = None
        self._successes = 0
        self._failures = 0
        self._last_failure = 0.0

    def poll(self, mode, engine_error_log: str, handshake_log: str, now: float) -> bool:
        """Read what the engine logged since the last call; True when a reconnect is due."""
        profile = PROFILES[mode]
        successes = count_handshake_events(handshake_log).successes
        if successes != self._successes:  # The peer answered, so the transport is alive.
            self._successes = successes
            self._failures = 0

        failed = False
        for line in self._new_lines(engine_error_log):
            if is_transport_failure(line):
                if now - self._last_failure > profile.failure_window:
                    self._failures = 0
                self._last_failure = now
                self._failures += 1
                failed = True

        if not failed or self._failures < profile.failure_threshold:
            return False
        return self._last_reconnect is None or now - self._last_reconnect >= profile.reconnect_cooldown

    def recovered(self) -> None:
        self._failures = 0

    def reconnecting(self, now: float) -> None:
        self._last_reconnect = now
        self._failures = 0

    def _new_lines(self, path: str) -> list:
        """Complete lines appended since the last call; the first call only marks the end of the file."""
        try:
            with open(path, "rb") as handle:
                size = os.fstat(handle.fileno()).st_size
                if self._offset is None:
                    self._offset = size
                    return []
                if size < self._offset:  # The engine restarted and truncated its log.
                    self._offset = 0
                handle.seek(max(self._offset, size - _MAX_READ_BYTES))
                start = handle.tell()
                data = handle.read(_MAX_READ_BYTES)
        except OSError:
            return []
        complete = data.rfind(b"\n") + 1
        self._offset = start + complete
        return data[:complete].decode("utf-8", errors="replace").splitlines()


# --------------------------------------------------------------- preflight

# Proxies reached over UDP cannot be checked with a TCP connect.
_UDP_PROTOCOLS = ("awg", "wireguard", "hysteria", "hysteria2", "tuic")
PREFLIGHT_TIMEOUT = 1.5


def proxy_is_reachable(hop: dict, address: str, connect=socket.create_connection) -> bool:
    """VpnNetworkMonitor's check of the proxy that faces the physical network."""
    if str(hop.get("protocol", "")).lower() in _UDP_PROTOCOLS:
        return True
    try:
        with connect((address, int(hop.get("port") or 0)), timeout=PREFLIGHT_TIMEOUT):
            return True
    except (OSError, ValueError, OverflowError):
        return False
