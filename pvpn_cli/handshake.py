"""AmneziaWG handshake verification.

The engine (Throne core, WireGuard/AmneziaWG endpoint) logs every handshake
initiation and every handshake response to ``awg.log`` (its stdout).  Those two lines are the only trustworthy
proof that the peer answered us: the ``awg0`` interface appears even when a DPI
box silently drops the tunnel, and routes are installed before any packet is
exchanged.

This module owns the log parsing, the user settings and the health state machine
so that the CLI, the local API and the GUI all agree on what "connected" means.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import sys
import time
from dataclasses import dataclass
from typing import Callable, Optional

# Verification modes exposed in the UI.  "disabled" keeps the historical
# behaviour (interface presence only), "handshake" requires a real handshake,
# "balanced" and "aggressive" probe the tunnel and watch its errors
# (connection_health.py).
MODE_DISABLED = "disabled"
MODE_HANDSHAKE = "handshake"
MODE_BALANCED = "balanced"
MODE_AGGRESSIVE = "aggressive"
SUPPORTED_MODES = (MODE_DISABLED, MODE_HANDSHAKE, MODE_BALANCED, MODE_AGGRESSIVE)
DEFAULT_MODE = MODE_HANDSHAKE

# Handshake deadline, mirroring the Android client's reconnect timeout.
DEFAULT_TIMEOUT_SECONDS = 5
MIN_TIMEOUT_SECONDS = 3
MAX_TIMEOUT_SECONDS = 30

SETTING_MODE = "connection_verification_mode"
SETTING_TIMEOUT = "handshake_timeout_seconds"

# How often a fresh tunnel is handed a packet while its first handshake is awaited.
TUNNEL_NUDGE_INTERVAL = 1.0

# A DNS query for the root zone (NS): harmless, answered by any resolver.
_ROOT_NS_QUERY = b"\x50\x56\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01"

# Reconnect attempts performed by a single connect command before giving up.
MAX_CONNECT_ATTEMPTS = 3

# Health states reported by HandshakeTracker.
HEALTH_VERIFIED = "verified"
HEALTH_PENDING = "pending"
HEALTH_STALLED = "stalled"

# Only the last part of awg.log is relevant, and the file grows for as long as
# the tunnel lives.  Reading a bounded tail keeps the watcher cheap.
_MAX_TAIL_BYTES = 256 * 1024


def normalize_mode(value) -> str:
    """Return a supported verification mode for any stored or posted value."""
    if isinstance(value, str):
        candidate = value.strip().lower()
        if candidate in SUPPORTED_MODES:
            return candidate
        # Accept the obvious synonyms the GUI and scripts may send.
        if candidate in ("off", "none", "false", "0"):
            return MODE_DISABLED
        if candidate in ("on", "true", "1", "handshake_only", "relaxed"):
            return MODE_HANDSHAKE
    return DEFAULT_MODE


def normalize_timeout(value) -> int:
    """Clamp the handshake deadline into the supported range."""
    try:
        seconds = int(float(value))
    except (TypeError, ValueError):
        return DEFAULT_TIMEOUT_SECONDS
    return max(MIN_TIMEOUT_SECONDS, min(MAX_TIMEOUT_SECONDS, seconds))


def is_handshake_success(line: str) -> bool:
    """True only for the engine line proving the peer answered our handshake."""
    normalized = (line or "").lower()
    return "received handshake response" in normalized or "handshake response received" in normalized


def is_handshake_attempt(line: str) -> bool:
    """True when the engine starts a new handshake, e.g. after a DPI reset."""
    return "sending handshake initiation" in (line or "").lower()


@dataclass(frozen=True)
class HandshakeCounters:
    """How many handshakes were started and answered in the current log."""

    attempts: int = 0
    successes: int = 0

    @property
    def renegotiating(self) -> bool:
        """A handshake is in flight and has not been answered yet."""
        return self.attempts > self.successes


def read_log_tail(log_path: str, max_bytes: int = _MAX_TAIL_BYTES) -> str:
    """Read the tail of the engine log, tolerating rotation and missing files."""
    try:
        with open(log_path, "rb") as handle:
            try:
                size = os.fstat(handle.fileno()).st_size
                if size > max_bytes:
                    handle.seek(size - max_bytes)
            except OSError:
                pass
            return handle.read().decode("utf-8", errors="replace")
    except (FileNotFoundError, IsADirectoryError, PermissionError, OSError):
        return ""


def count_handshake_events(log_path: str) -> HandshakeCounters:
    """Count handshake initiations and responses in the engine log."""
    attempts = 0
    successes = 0
    for line in read_log_tail(log_path).splitlines():
        if is_handshake_success(line):
            successes += 1
        elif is_handshake_attempt(line):
            attempts += 1
    return HandshakeCounters(attempts=attempts, successes=successes)


def handshake_succeeded(log_path: str, baseline_successes: int = 0) -> bool:
    """True when a new handshake response arrived after the given baseline."""
    return count_handshake_events(log_path).successes > baseline_successes


def reset_log(log_path: str) -> bool:
    """Empty the engine log so only the next tunnel's handshakes are counted.

    The engine truncates ``awg.log`` every time it starts, so a baseline counted
    from the previous tunnel cannot be compared with the new one: when the old
    log ended with exactly as many handshake responses as the new tunnel
    answers, the fresh response looks like the old one and a working tunnel is
    reported as dead.  Starting from an empty log removes that ambiguity.

    Returns True when the log is empty afterwards.  An engine that is still
    shutting down can keep the file open on Windows, so callers have to fall
    back to a counted baseline when this returns False.
    """
    try:
        with open(log_path, "w", encoding="utf-8"):
            pass
        return True
    except OSError:
        return False


def read_settings(db=None) -> tuple[str, int]:
    """Return the (mode, timeout_seconds) pair configured by the user."""
    if db is None:
        from pvpn_cli.database import Database

        db = Database()
    mode = normalize_mode(db.get_setting(SETTING_MODE, DEFAULT_MODE))
    timeout = normalize_timeout(db.get_setting(SETTING_TIMEOUT, str(DEFAULT_TIMEOUT_SECONDS)))
    return mode, timeout


def wait_for_handshake(
    log_path: str,
    timeout: float,
    baseline_successes: int = 0,
    poll_interval: float = 0.2,
    monotonic=time.monotonic,
    sleep=time.sleep,
    nudge: Optional[Callable[[], object]] = None,
    nudge_interval: float = TUNNEL_NUDGE_INTERVAL,
) -> bool:
    """Wait until the peer answers a handshake or the deadline expires.

    The optional nudge callback runs right away and then every nudge_interval
    seconds while no answer has arrived, so an idle tunnel still starts a
    handshake.
    """
    deadline = monotonic() + max(0.0, float(timeout))
    baseline = max(0, int(baseline_successes))
    next_nudge = None
    while True:
        counters = count_handshake_events(log_path)
        if counters.successes < baseline:
            # The engine restarted and truncated its log, so every handshake
            # response now in the file belongs to the new tunnel.
            baseline = 0
        if counters.successes > baseline:
            return True
        now = monotonic()
        if now >= deadline:
            return False
        if nudge is not None and (next_nudge is None or now >= next_nudge):
            try:
                nudge()
            except Exception:
                pass
            next_nudge = now + max(float(poll_interval), float(nudge_interval))
        sleep(poll_interval)


def nudge_tunnel(dns_ips, iface: str = "awg0", socket_factory=socket.socket, platform_name: str = sys.platform) -> bool:
    """Queue one packet inside the tunnel so the engine starts a handshake.

    WireGuard only initiates a handshake when it has something to send. With
    split tunneling in include mode nothing but the selected items uses the
    tunnel, so a fresh connection stayed silent until the deadline and every
    attempt was reported as a server that never answered. A root-zone DNS
    query to the tunnel resolver, bound to the tunnel interface, is that first
    packet. Without the binding the query could leave through the physical
    interface, so nothing is sent when the binding is refused.
    """
    if not str(platform_name).startswith("linux"):
        return False
    target = None
    for raw in str(dns_ips or "").split(","):
        try:
            address = ipaddress.ip_address(raw.strip())
        except ValueError:
            continue
        if address.version == 4:
            target = str(address)
            break
    if target is None:
        return False
    try:
        sock = socket_factory(socket.AF_INET, socket.SOCK_DGRAM)
    except OSError:
        return False
    try:
        try:
            sock.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_BINDTODEVICE", 25), iface.encode() + b"\0")
        except OSError:
            return False
        sock.setblocking(False)
        try:
            sock.sendto(_ROOT_NS_QUERY, (target, 53))
        except OSError:
            return False
        return True
    finally:
        sock.close()


class HandshakeTracker:
    """Track tunnel health across handshake renegotiations.

    AmneziaWG rekeys every two minutes and also restarts a handshake whenever a
    DPI box drops the session.  A pending handshake is therefore normal; only a
    handshake that stays unanswered for longer than the configured deadline
    means the tunnel is dead and has to be rebuilt.
    """

    def __init__(self, timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS):
        self.timeout_seconds = max(0.0, float(timeout_seconds))
        self._last_successes = 0
        self._pending_since = None
        self._verified = False

    @property
    def verified(self) -> bool:
        """True once the peer answered at least one handshake."""
        return self._verified

    def reset(self) -> None:
        """Forget all state, e.g. after a disconnect or a new engine log."""
        self._last_successes = 0
        self._pending_since = None
        self._verified = False

    def update(self, counters: HandshakeCounters, now: float) -> str:
        """Fold new log counters into the health state and return that state."""
        if counters.successes < self._last_successes:
            # The engine truncated its log, so this is a brand new tunnel.
            self.reset()

        if counters.successes > self._last_successes:
            self._last_successes = counters.successes
            self._verified = True
            self._pending_since = None

        if counters.renegotiating:
            if self._pending_since is None:
                self._pending_since = now
            elif now - self._pending_since >= self.timeout_seconds:
                return HEALTH_STALLED
            return HEALTH_VERIFIED if self._verified else HEALTH_PENDING

        self._pending_since = None
        return HEALTH_VERIFIED if self._verified else HEALTH_PENDING

    def poll(self, log_path: str, now=None) -> str:
        """Read the engine log once and return the resulting health state."""
        moment = time.monotonic() if now is None else now
        return self.update(count_handshake_events(log_path), moment)
