"""Server availability scan, ported from the Android client (ServerScanManager,
ServerProbeEngine, BaselineGate, ServerScanPreferences).

Desktop differences:
* The scan is refused while the tunnel is up. Without root the probe sockets
  cannot be bound to the physical interface, so they would travel through the
  tunnel and the verdicts would describe the VPN server, not the local network.
* The EntryIP is probed, because that is the endpoint the desktop tunnel uses.
"""

import base64
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from pvpn_cli import server_probe as probe

PREFERENCES_KEY = "server_scan_preferences"
STANDARD_PORTS = [443, 123, 1194, 51820]
PORT_MODES = ("CONNECTION", "ALL_STANDARD", "CUSTOM")
OBFUSCATION_MODES = ("CONNECTION", "ALWAYS", "NEVER")
DEFAULT_PREFERENCES = {
    "threads": 64,
    "timeoutMs": 1200,
    "attempts": 2,
    "portMode": "CONNECTION",
    "customPort": 443,
    "obfuscationMode": "CONNECTION",
    "tcpCheck": True,
    "dataCheck": False,
}

AWG_ENDPOINT_MTU = 1408
DEFAULT_TUNNEL_ADDRESS = "10.2.0.2"
TUNNEL_DNS_ADDRESS = "10.2.0.1"
BASELINE_TIMEOUT_MS = 1500
BASELINE_INTERVAL = 3.0
MAX_BASELINE_FAILURES = 3
CERTIFICATE_MARGIN_SECONDS = 300
CERTIFICATE_PROPAGATION_DELAY = 3.0
BUSY_VPN_STATES = ("CONNECTING", "VERIFYING", "DISCONNECTING")

# Results that describe the local network instead of the server never replace
# an older verdict.
TRANSIENT_DETAILS = ("NO_NETWORK", "NETWORK_ERROR")


def _now_ms() -> int:
    return int(time.time() * 1000)


def _clamp(value, low, high, default):
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))


def normalize_preferences(raw) -> dict:
    raw = raw if isinstance(raw, dict) else {}
    merged = dict(DEFAULT_PREFERENCES)
    merged.update({key: value for key, value in raw.items() if key in DEFAULT_PREFERENCES})
    return {
        "threads": _clamp(merged["threads"], 1, 256, DEFAULT_PREFERENCES["threads"]),
        "timeoutMs": _clamp(merged["timeoutMs"], 300, 5000, DEFAULT_PREFERENCES["timeoutMs"]),
        "attempts": _clamp(merged["attempts"], 1, 5, DEFAULT_PREFERENCES["attempts"]),
        "portMode": merged["portMode"] if merged["portMode"] in PORT_MODES else "CONNECTION",
        "customPort": _clamp(merged["customPort"], 1, 65535, DEFAULT_PREFERENCES["customPort"]),
        "obfuscationMode": merged["obfuscationMode"] if merged["obfuscationMode"] in OBFUSCATION_MODES
        else "CONNECTION",
        "tcpCheck": bool(merged["tcpCheck"]),
        "dataCheck": bool(merged["dataCheck"]),
    }


def load_preferences(db) -> dict:
    try:
        raw = json.loads(db.get_setting(PREFERENCES_KEY, "") or "{}")
    except ValueError:
        raw = {}
    return normalize_preferences(raw)


def save_preferences(db, updates: dict) -> dict:
    current = load_preferences(db)
    current.update(updates if isinstance(updates, dict) else {})
    normalized = normalize_preferences(current)
    db.set_setting(PREFERENCES_KEY, json.dumps(normalized))
    return normalized


# --------------------------------------------------------------------------
# Server catalog
# --------------------------------------------------------------------------

def _user_tier(db) -> int:
    try:
        return int(db.get_setting("max_tier", "0") or 0)
    except (TypeError, ValueError):
        return 0


def _logical_servers(db):
    for row in db.get_all_servers():
        try:
            raw = json.loads(row.get("raw_json") or "{}")
        except ValueError:
            continue
        if raw.get("ID") is None:
            continue
        yield row, raw


def _is_scannable(raw, user_tier) -> bool:
    tier = raw.get("Tier") or 0
    return tier <= user_tier and any(p.get("Status") == 1 for p in raw.get("Servers") or [])


def catalog(db) -> list:
    """Logical servers that can be scanned with the current plan."""
    user_tier = _user_tier(db)
    result = []
    for row, raw in _logical_servers(db):
        if not _is_scannable(raw, user_tier):
            continue
        result.append({
            "id": str(raw["ID"]),
            "name": raw.get("Name") or row.get("name") or "",
            "country": (raw.get("ExitCountry") or row.get("country") or "").upper(),
            "city": raw.get("City") or row.get("city") or "",
            # update_localized_cities() rewrites the table column, raw_json keeps the English name.
            "localizedCity": row.get("city") or "",
        })
    return result


# --------------------------------------------------------------------------
# Availability badges (ServerAvailabilityAggregator + AvailabilityBadges.kt)
# --------------------------------------------------------------------------

BADGE_ALL_AVAILABLE = "ALL_AVAILABLE"
BADGE_PARTIAL = "PARTIAL"
BADGE_ALL_BLOCKED = "ALL_BLOCKED"
BADGE_UNKNOWN = "UNKNOWN"


def server_badge(raw: dict, results: dict):
    """Green when any physical server answered, red when every checked one is blocked,
    yellow otherwise; None when nothing was checked yet."""
    checked = blocked = 0
    for physical in raw.get("Servers") or []:
        result = results.get(str(physical.get("ID") or ""))
        if result is None:
            continue
        checked += 1
        status = result.get("availability")
        if status == "AVAILABLE":
            return BADGE_ALL_AVAILABLE
        if status == "BLOCKED":
            blocked += 1
    if checked == 0:
        return None
    return BADGE_ALL_BLOCKED if blocked == checked else BADGE_UNKNOWN


def group_badge(server_ids: list, server_badges: dict):
    """Badge for a city or a country. [server_ids] are the servers a full scan would check
    there, so green and red are shown only when every one of them was checked."""
    if not server_ids:
        return None
    checked = available = blocked = 0
    for server_id in server_ids:
        badge = server_badges.get(server_id)
        if badge is None:
            continue
        checked += 1
        if badge == BADGE_ALL_AVAILABLE:
            available += 1
        elif badge == BADGE_ALL_BLOCKED:
            blocked += 1
    if checked == 0:
        return None
    if available == len(server_ids):
        return BADGE_ALL_AVAILABLE
    if blocked == len(server_ids):
        return BADGE_ALL_BLOCKED
    return BADGE_PARTIAL if available > 0 else BADGE_UNKNOWN


def availability_badges(db) -> dict:
    """Badges for the Countries list. Keys follow the frontend grouping: servers by table id,
    countries by the table country code and cities by "<country>|<table city>" (the table
    column holds the localized city name the cards are grouped by).
    Cities and countries only count servers a full scan checks for the current plan, so
    higher-tier or offline servers never keep a country from turning green."""
    empty = {"countries": {}, "cities": {}, "servers": {}}
    results = {str(r["physicalServerId"]): r for r in db.get_server_probe_results()}
    if not results:
        return empty
    rows = list(_logical_servers(db))
    server_badges = {}
    for row, raw in rows:
        badge = server_badge(raw, results)
        if badge is not None:
            server_badges[str(row.get("id") or raw["ID"])] = badge
    if not server_badges:
        return empty

    user_tier = _user_tier(db)
    country_groups, city_groups = {}, {}
    for row, raw in rows:
        if not _is_scannable(raw, user_tier):
            continue
        server_id = str(row.get("id") or raw["ID"])
        code = str(row.get("country") or raw.get("ExitCountry") or "")
        city = str(row.get("city") or raw.get("City") or "")
        country_groups.setdefault(code, []).append(server_id)
        city_groups.setdefault(code + "|" + city, []).append(server_id)

    def build(groups):
        badges = {}
        for key, ids in groups.items():
            badge = group_badge(ids, server_badges)
            if badge is not None:
                badges[key] = badge
        return badges

    return {"countries": build(country_groups), "cities": build(city_groups), "servers": server_badges}


def select_targets(db, scope: dict) -> list:
    user_tier = _user_tier(db)
    scope_type = (scope or {}).get("type", "all")
    code = str((scope or {}).get("code") or "").upper()
    server_id = str((scope or {}).get("id") or "")
    targets, seen = [], set()
    for _row, raw in _logical_servers(db):
        if scope_type == "country" and (raw.get("ExitCountry") or "").upper() != code:
            continue
        if scope_type == "server" and str(raw["ID"]) != server_id:
            continue
        if (raw.get("Tier") or 0) > user_tier:
            continue
        for physical in raw.get("Servers") or []:
            physical_id = str(physical.get("ID") or "")
            if physical.get("Status") != 1 or not physical_id or physical_id in seen:
                continue
            seen.add(physical_id)
            targets.append({"logicalId": str(raw["ID"]), "physical": physical})
    return targets


def _resolve_address(physical: dict):
    entry = probe.parse_ipv4_literal(physical.get("EntryIP"))
    if entry:
        return entry
    domain = (physical.get("Domain") or "").strip()
    if domain:
        resolved = probe.resolve_ipv4(domain)
        if resolved:
            return resolved
    return probe.parse_ipv4_literal(physical.get("ExitIP"))


# --------------------------------------------------------------------------
# Connection-dependent probe parameters
# --------------------------------------------------------------------------

def resolve_ports(db, preferences) -> list:
    mode = preferences["portMode"]
    if mode == "CUSTOM":
        return [preferences["customPort"]]
    if mode == "ALL_STANDARD":
        return list(STANDARD_PORTS)
    try:
        port = int(db.get_setting("vpn_port", "0") or 0)
    except (TypeError, ValueError):
        port = 0
    return [port] if 1 <= port <= 65535 else list(STANDARD_PORTS)


def _stored_awg_string(db) -> str:
    """Same lookup as the connect command (cli/commands/connection.py)."""
    mode = db.get_setting("active_awg_mode", "none")
    if mode == "custom":
        return db.get_setting("active_awg_custom_params", "") or ""
    if mode == "config":
        config_id = db.get_setting("active_awg_config_id")
        config = db.get_awg_config(config_id) if config_id else None
        if config:
            return config["params"] or ""
    return ""


def resolve_obfuscation(db, preferences):
    """Raises probe.AwgConfigError for unusable stored parameters."""
    from pvpn_cli import proxy_chain
    from pvpn_cli.awg import parse_awg_string

    mode = preferences["obfuscationMode"]
    if mode == "NEVER":
        return probe.STANDARD_OBFUSCATION
    awg_string = _stored_awg_string(db)
    if mode == "CONNECTION":
        enabled = db.get_setting("active_awg_mode", "none") != "none" and not proxy_chain.is_enabled(db)
        if not enabled or not awg_string:
            return probe.STANDARD_OBFUSCATION
    params = parse_awg_string(awg_string or "vpn-next-default")
    return probe.AwgObfuscation.from_params(params)


# --------------------------------------------------------------------------
# Verdicts (ServerProbeEngine.classify)
# --------------------------------------------------------------------------

def classify(outcome, tcp_state):
    """(availability, detail, needs_baseline)."""
    if outcome.kind == probe.VERIFIED:
        return {
            probe.DATA_NOT_CHECKED: ("AVAILABLE", "HANDSHAKE_VERIFIED", False),
            probe.DATA_VERIFIED: ("AVAILABLE", "DATA_VERIFIED", False),
            probe.DATA_INCONCLUSIVE: ("UNKNOWN", "DATA_UNVERIFIED", False),
            probe.DATA_BLOCKED: ("BLOCKED", "DATA_PLANE_BLOCKED", True),
        }[outcome.data_plane]
    if outcome.kind == probe.NO_RESPONSE:
        detail = {probe.REACHABLE: "PROTOCOL_BLOCKED", probe.UNREACHABLE: "IP_UNREACHABLE"}.get(
            tcp_state, "NO_RESPONSE")
        return "BLOCKED", detail, True
    return {
        probe.COOKIE_ONLY: ("UNKNOWN", "SERVER_BUSY", False),
        probe.INVALID_RESPONSE: ("UNKNOWN", "INVALID_RESPONSE", False),
        probe.INVALID_KEY: ("UNKNOWN", "NO_PUBLIC_KEY", False),
    }.get(outcome.kind, ("UNKNOWN", "NETWORK_ERROR", False))


class BaselineGate:
    """Holds "blocked" verdicts until a later control check proves that the
    local network worked for the whole time the probe was running."""

    def __init__(self):
        self._held = []
        self._last_failure_at = float("-inf")
        self._lock = threading.Lock()

    def hold(self, started_at, finished_at, value):
        with self._lock:
            self._held.append((started_at, finished_at, value))

    def on_baseline(self, healthy, check_start, check_end):
        """(confirmed, unconfirmed) values released by this control check."""
        with self._lock:
            if not healthy:
                self._last_failure_at = max(self._last_failure_at, check_end)
                released, self._held = [value for _s, _f, value in self._held], []
                return [], released
            confirmed, unconfirmed, kept = [], [], []
            for started_at, finished_at, value in self._held:
                if started_at <= self._last_failure_at:
                    unconfirmed.append(value)
                elif finished_at <= check_start:
                    confirmed.append(value)
                else:
                    kept.append((started_at, finished_at, value))
            self._held = kept
            return confirmed, unconfirmed

    def drain(self):
        with self._lock:
            released, self._held = [value for _s, _f, value in self._held], []
            return released


# --------------------------------------------------------------------------
# Manager
# --------------------------------------------------------------------------

def _idle_state():
    return {
        "phase": "IDLE", "scope": None, "total": 0, "completed": 0, "available": 0,
        "blocked": 0, "unknown": 0, "skippedActive": 0, "startedAt": None,
        "finishedAt": None, "cancelled": False, "error": None,
    }


class _ScanAborted(Exception):
    def __init__(self, error):
        super().__init__(error)
        self.error = error


class ServerScanManager:
    def __init__(self, database_factory, vpn_state, tunnel_active, refresh_certificate):
        self._database_factory = database_factory
        self._vpn_state = vpn_state
        self._tunnel_active = tunnel_active
        self._refresh_certificate = refresh_certificate
        self._lock = threading.Lock()
        self._state = _idle_state()
        self._cancel = threading.Event()
        self._thread = None
        self._network_lost = False
        self._timestamps = probe.HandshakeTimestampSource()

    # ---- public API -------------------------------------------------------

    def state(self) -> dict:
        with self._lock:
            state = dict(self._state)
        state["isRunning"] = state["phase"] not in ("IDLE", "FINISHED")
        state["awaitingConfirmation"] = max(
            0, state["completed"] - state["available"] - state["blocked"] - state["unknown"])
        return state

    def is_running(self) -> bool:
        with self._lock:
            return self._state["phase"] not in ("IDLE", "FINISHED")

    def start(self, scope) -> bool:
        scope = self._normalize_scope(scope)
        with self._lock:
            if self._state["phase"] not in ("IDLE", "FINISHED"):
                return False
            self._cancel = threading.Event()
            self._network_lost = False
            self._state = _idle_state()
            self._state.update(phase="PREPARING", scope=scope, startedAt=_now_ms())
            self._thread = threading.Thread(target=self._run, args=(scope, self._cancel),
                                            name="server-scan", daemon=True)
            self._thread.start()
        return True

    def stop(self):
        self._cancel.set()

    # ---- internals --------------------------------------------------------

    @staticmethod
    def _normalize_scope(scope):
        scope = scope if isinstance(scope, dict) else {}
        scope_type = scope.get("type") if scope.get("type") in ("all", "country", "server") else "all"
        result = {"type": scope_type}
        if scope_type in ("country", "server"):
            result["code"] = str(scope.get("code") or "").upper()
        if scope_type == "server":
            result["id"] = str(scope.get("id") or "")
        return result

    def _update(self, **changes):
        with self._lock:
            self._state.update(changes)

    def _increment(self, **deltas):
        with self._lock:
            for key, delta in deltas.items():
                self._state[key] += delta

    def _run(self, scope, cancel):
        error = None
        try:
            self._scan(scope, cancel)
            if self._network_lost:
                error = "NETWORK_LOST"
        except _ScanAborted as aborted:
            error = aborted.error
        except probe.ScanCancelled:
            error = "NETWORK_LOST" if self._network_lost else None
        except Exception as exc:  # Never leave the scan stuck in a running phase.
            print(f"[ServerScan] Unexpected failure: {exc}")
            error = "FAILED"
        self._update(phase="FINISHED", finishedAt=_now_ms(), error=error,
                     cancelled=cancel.is_set() and not self._network_lost and error is None)

    def _usable_private_key(self, session):
        key = session.get("wg_private_key") if session else None
        expires_at = (session or {}).get("cert_expires_at") or 0
        if not key or int(expires_at) <= time.time() + CERTIFICATE_MARGIN_SECONDS:
            return None
        try:
            raw = base64.b64decode(key)
        except (ValueError, TypeError):
            return None
        return raw if len(raw) == probe.KEY_SIZE else None

    def _scan(self, scope, cancel):
        if self._vpn_state() in BUSY_VPN_STATES:
            raise _ScanAborted("VPN_BUSY")
        if self._tunnel_active():
            raise _ScanAborted("TUNNEL_ACTIVE")
        db = self._database_factory()
        session = db.get_session()
        if not session or not session.get("access_token"):
            raise _ScanAborted("NOT_LOGGED_IN")

        private_key = self._usable_private_key(session)
        if private_key is None:
            self._update(phase="CERTIFICATE")
            try:
                self._refresh_certificate()
            except Exception as exc:
                print(f"[ServerScan] Certificate refresh failed: {exc}")
                raise _ScanAborted("CERTIFICATE") from None
            # A freshly registered key needs a moment to reach the servers.
            if cancel.wait(CERTIFICATE_PROPAGATION_DELAY):
                return
            private_key = self._usable_private_key(db.get_session())
            if private_key is None:
                raise _ScanAborted("CERTIFICATE")

        self._update(phase="PREPARING")
        preferences = load_preferences(db)
        try:
            obfuscation = resolve_obfuscation(db, preferences)
        except probe.AwgConfigError as exc:
            print(f"[ServerScan] Invalid AmneziaWG parameters: {exc}")
            raise _ScanAborted("OBFUSCATION_CONFIG") from None
        config = probe.ProbeConfig(
            ports=resolve_ports(db, preferences),
            timeout_ms=preferences["timeoutMs"],
            attempts=preferences["attempts"],
            obfuscation=obfuscation,
            mtu=AWG_ENDPOINT_MTU,
            data_check=(DEFAULT_TUNNEL_ADDRESS, TUNNEL_DNS_ADDRESS) if preferences["dataCheck"] else None,
        )
        targets = select_targets(db, scope)
        if not targets:
            raise _ScanAborted("NO_SERVERS")
        self._update(total=len(targets))
        if cancel.is_set():
            return

        self._update(phase="CHECKING_NETWORK")
        if not probe.is_internet_reachable(BASELINE_TIMEOUT_MS):
            raise _ScanAborted("NO_NETWORK")

        gate = BaselineGate()
        prober = probe.WireGuardProber(private_key, self._timestamps, cancel)
        self._update(phase="SCANNING")
        monitor_stop = threading.Event()
        monitor = threading.Thread(target=self._monitor, args=(gate, cancel, monitor_stop),
                                   name="server-scan-baseline", daemon=True)
        monitor.start()
        try:
            with ThreadPoolExecutor(max_workers=preferences["threads"],
                                    thread_name_prefix="server-scan") as pool:
                futures = [pool.submit(self._probe_target, target, prober, config, preferences, gate, cancel)
                           for target in targets]
                for future in futures:
                    try:
                        future.result()
                    except probe.ScanCancelled:
                        pass
                    if cancel.is_set():
                        for pending in futures:
                            pending.cancel()
                        break
            monitor_stop.set()
            monitor.join()
            if cancel.is_set():
                return
            self._update(phase="CONFIRMING")
            check_start = time.monotonic()
            healthy = probe.is_internet_reachable(BASELINE_TIMEOUT_MS)
            self._release(gate.on_baseline(healthy, check_start, time.monotonic()))
            if not healthy:
                raise _ScanAborted("NETWORK_LOST")
        finally:
            monitor_stop.set()
            self._release(([], gate.drain()))

    def _monitor(self, gate, cancel, stop):
        failures = 0
        while not stop.wait(BASELINE_INTERVAL):
            check_start = time.monotonic()
            healthy = probe.is_internet_reachable(BASELINE_TIMEOUT_MS)
            self._release(gate.on_baseline(healthy, check_start, time.monotonic()))
            failures = 0 if healthy else failures + 1
            if failures >= MAX_BASELINE_FAILURES:
                self._network_lost = True
                cancel.set()
                return

    def _probe_target(self, target, prober, config, preferences, gate, cancel):
        if cancel.is_set():
            raise probe.ScanCancelled()
        physical = target["physical"]
        result = {
            "physicalServerId": str(physical.get("ID")),
            "logicalServerId": target["logicalId"],
            "endpoint": None, "ports": [], "latencyMs": None,
        }
        address = _resolve_address(physical)
        if address is None:
            self._finish(dict(result, availability="UNKNOWN", detail="DNS_FAILED", checkedAt=_now_ms()))
            return
        result["endpoint"] = address
        try:
            server_key = base64.b64decode(physical.get("X25519PublicKey") or "")
        except (ValueError, TypeError):
            server_key = b""
        if len(server_key) != probe.KEY_SIZE:
            self._finish(dict(result, availability="UNKNOWN", detail="NO_PUBLIC_KEY", checkedAt=_now_ms()))
            return

        started_at = time.monotonic()
        outcome = prober.probe(server_key, address, config)
        tcp_state = probe.UNKNOWN
        if outcome.kind == probe.NO_RESPONSE and preferences["tcpCheck"]:
            tcp_state = probe.tcp_reachability(address, 443, preferences["timeoutMs"])
        finished_at = time.monotonic()
        availability, detail, needs_baseline = classify(outcome, tcp_state)
        result.update(availability=availability, detail=detail, ports=outcome.ports,
                      latencyMs=outcome.latency_ms, checkedAt=_now_ms())
        if outcome.best_port is not None:
            result["endpoint"] = f"{address}:{outcome.best_port}"
        if needs_baseline:
            self._increment(completed=1)
            gate.hold(started_at, finished_at, result)
        else:
            self._finish(result)

    def _finish(self, result):
        self._increment(completed=1)
        self._record(result)

    def _release(self, released):
        confirmed, unconfirmed = released
        for result in confirmed:
            self._record(result)
        for result in unconfirmed:
            self._record(dict(result, availability="UNKNOWN", detail="NO_NETWORK"))

    def _record(self, result):
        key = {"AVAILABLE": "available", "BLOCKED": "blocked"}.get(result["availability"], "unknown")
        self._increment(**{key: 1})
        if result["detail"] in TRANSIENT_DETAILS:
            return
        try:
            self._database_factory().save_server_probe_result(result)
        except Exception as exc:
            print(f"[ServerScan] Could not store a result: {exc}")
