"""API block bypass for Proton API requests.

Port of the Android strategies:
- SettingsManager.kt: strategy ids, setting keys, defaults and legacy migration
- ProxyEndpoints.kt: reverse-proxy URL rewriting with path/query routing
- EventBypassConfig.kt / EventBypassRepository.kt: the temporary Event catalogue
- DohClient.kt / DohFallbackInterceptor.kt / MirrorTrustManager.kt: Proton mirrors
- NetworkModule.kt: custom SOCKS5 / HTTP proxy
- ByeDpiManager.kt: the local ByeDPI proxy (byedpi.py)

Security notes:
- Reverse proxies (Cloudflare, Deno, Event) terminate TLS and can read API
  requests. The UI shows the same privacy warning as Android.
- Proton mirrors are reached by IP. Their certificate is accepted only when the
  leaf key is one of Proton's published SPKI pins, or when it is publicly valid
  for the original host. Nothing else is trusted.
- Event entries must be HTTPS without credentials or fragments.
- The custom SOCKS5 proxy resolves domain names itself, so DNS does not leak past it.
- ByeDPI runs locally, so names are resolved here over encrypted DNS and it only
  gets addresses; its own lookups would be plain system DNS.
"""
import base64
import hashlib
import http.client
import ipaddress
import json
import os
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from . import byedpi

DIRECT_URL = "https://vpn-api.proton.me"
CLOUDFLARE_URL = "https://pkvnext.smh01.workers.dev/api"
DENO_URL = "https://protonvpn-next-web--main.smh01-mirrors.deno.net/api/"

STRATEGY_CLOUDFLARE = "cloudflare"
STRATEGY_DENO = "deno"
STRATEGY_EVENT = "event"
STRATEGY_PROTON_MIRRORS = "proton_mirrors"
STRATEGY_CUSTOM_PROXY = "custom_proxy"
STRATEGY_BYEDPI = "byedpi"
# Retired upstream. Stored values are read as Cloudflare, like Android's
# effectiveApiBypassStrategy.
STRATEGY_NETLIFY = "netlify"
STRATEGY_WARP = "warp"

DEFAULT_STRATEGY = STRATEGY_PROTON_MIRRORS
SELECTABLE_STRATEGIES = (
    STRATEGY_CLOUDFLARE,
    STRATEGY_EVENT,
    STRATEGY_PROTON_MIRRORS,
    STRATEGY_CUSTOM_PROXY,
    STRATEGY_BYEDPI,
)
KNOWN_STRATEGIES = SELECTABLE_STRATEGIES + (STRATEGY_DENO,)

PROXY_TYPE_SOCKS = "socks"
PROXY_TYPE_HTTP = "http"
PROXY_TYPES = (PROXY_TYPE_SOCKS, PROXY_TYPE_HTTP)
DEFAULT_PROXY_PORT = 1080

# Setting keys, same names as SettingsManager.kt.
KEY_LEGACY = "api_bypass"
KEY_ENABLED = "api_bypass_enabled"
KEY_STRATEGY = "api_bypass_strategy"
KEY_PROXY_HOST = "api_proxy_host"
KEY_PROXY_PORT = "api_proxy_port"
KEY_PROXY_TYPE = "api_proxy_type"
KEY_PROXY_USERNAME = "api_proxy_username"
KEY_PROXY_PASSWORD = "api_proxy_password"
KEY_EVENTS = "event_bypass_events"
KEY_EVENT_SELECTED = "event_bypass_selected_id"
KEY_EVENT_NAME = "event_bypass_name"
KEY_EVENT_URL = "event_bypass_url"
KEY_EVENT_UPDATED_AT = "event_bypass_updated_at"
KEY_EVENT_LAST_SYNC = "event_bypass_last_sync"
KEY_EVENT_LAST_RESULT = "event_bypass_last_result"
KEY_DOH_FALLBACK = "doh_fallback_ips"

# Values written by the old dialog, the old API and the old CLI.
LEGACY_STRATEGIES = {
    "1": STRATEGY_CLOUDFLARE,
    "cloudflare": STRATEGY_CLOUDFLARE,
    "2": STRATEGY_CLOUDFLARE,
    STRATEGY_NETLIFY: STRATEGY_CLOUDFLARE,
    STRATEGY_WARP: STRATEGY_CLOUDFLARE,
    "3": STRATEGY_DENO,
    "deno": STRATEGY_DENO,
}
DISABLE_VALUES = ("0", "none", "off", "direct", "false", "no")
ENABLE_VALUES = ("on", "true", "yes")
STRATEGY_ALIASES = {
    STRATEGY_CLOUDFLARE: STRATEGY_CLOUDFLARE,
    "cf": STRATEGY_CLOUDFLARE,
    STRATEGY_EVENT: STRATEGY_EVENT,
    STRATEGY_PROTON_MIRRORS: STRATEGY_PROTON_MIRRORS,
    "mirrors": STRATEGY_PROTON_MIRRORS,
    "doh": STRATEGY_PROTON_MIRRORS,
    STRATEGY_CUSTOM_PROXY: STRATEGY_CUSTOM_PROXY,
    "custom": STRATEGY_CUSTOM_PROXY,
    "proxy": STRATEGY_CUSTOM_PROXY,
    STRATEGY_BYEDPI: STRATEGY_BYEDPI,
    "bbd": STRATEGY_BYEDPI,
}

# Our own tunnel interface. Fetching the Event config through it is fine.
OUR_TUNNEL_IFACES = ("awg0",)


class BypassError(ValueError):
    """Raised for a strategy or proxy value that cannot be stored."""

    def __init__(self, message: str, code: Optional[str] = None):
        super().__init__(message)
        self.code = code  # Lets the GUI translate the messages it knows.


def _debug(message: str) -> None:
    if os.environ.get("PVPN_DEBUG_NETWORK") == "1":
        print(f"[API BYPASS] {message}", file=sys.stderr, flush=True)


def _store(db=None):
    if db is not None:
        return db
    from .database import Database
    return Database()


def _get(db, key: str, default: str = "") -> str:
    value = db.get_setting(key, None)
    return default if value is None else str(value)


# ---------------------------------------------------------------- settings

def _migrate(db) -> None:
    """Moves the single old `api_bypass` value to the enabled flag + strategy."""
    if db.get_setting(KEY_STRATEGY, None) is not None:
        return
    legacy = _get(db, KEY_LEGACY).strip().lower()
    if legacy in LEGACY_STRATEGIES:
        db.set_setting(KEY_ENABLED, "true")
        db.set_setting(KEY_STRATEGY, LEGACY_STRATEGIES[legacy])
    else:
        if db.get_setting(KEY_ENABLED, None) is None:
            db.set_setting(KEY_ENABLED, "false")
        db.set_setting(KEY_STRATEGY, DEFAULT_STRATEGY)


def get_strategy(db=None) -> str:
    """Stored strategy, with retired ids read as their replacement."""
    db = _store(db)
    _migrate(db)
    raw = _get(db, KEY_STRATEGY, DEFAULT_STRATEGY).strip().lower()
    if raw in (STRATEGY_NETLIFY, STRATEGY_WARP):
        return STRATEGY_CLOUDFLARE
    return raw if raw in KNOWN_STRATEGIES else DEFAULT_STRATEGY


def unavailable_strategies() -> Tuple[str, ...]:
    """ByeDPI needs the ciadpi binary, which a build may lack."""
    return () if byedpi.is_available() else (STRATEGY_BYEDPI,)


def effective_strategy(db=None) -> str:
    """Strategy actually used for routing. ByeDPI without its binary falls back to mirrors."""
    strategy = get_strategy(db)
    return STRATEGY_PROTON_MIRRORS if strategy in unavailable_strategies() else strategy


def is_enabled(db=None) -> bool:
    db = _store(db)
    _migrate(db)
    return _get(db, KEY_ENABLED, "false").strip().lower() == "true"


def set_enabled(enabled: bool, db=None) -> None:
    db = _store(db)
    _migrate(db)
    db.set_setting(KEY_ENABLED, "true" if enabled else "false")


def normalize_strategy(value: str) -> str:
    """Maps a user or API value to a strategy id, or raises BypassError."""
    raw = str(value or "").strip().lower()
    if raw in LEGACY_STRATEGIES:
        return LEGACY_STRATEGIES[raw]
    if raw in STRATEGY_ALIASES:
        return STRATEGY_ALIASES[raw]
    raise BypassError(f"Unknown API bypass strategy: {value}")


def set_strategy(value: str, db=None) -> str:
    strategy = normalize_strategy(value)
    if strategy in unavailable_strategies():
        raise BypassError("ByeDPI is not installed: engine/ciadpi is missing",
                          code="byedpi_unavailable")
    db = _store(db)
    _migrate(db)
    db.set_setting(KEY_STRATEGY, strategy)
    return strategy


def apply_choice(value: str, db=None) -> Tuple[bool, str]:
    """Applies one CLI/API value: off, on, a strategy or a legacy number.

    Choosing a strategy also turns the bypass on, like picking it in the old
    dialog did. Returns (enabled, strategy).
    """
    db = _store(db)
    raw = str(value or "").strip().lower()
    if raw in DISABLE_VALUES:
        set_enabled(False, db)
    elif raw in ENABLE_VALUES:
        set_enabled(True, db)
    else:
        set_strategy(raw, db)
        set_enabled(True, db)
    return is_enabled(db), get_strategy(db)


def get_proxy_settings(db=None) -> Dict[str, Any]:
    db = _store(db)
    try:
        port = int(_get(db, KEY_PROXY_PORT, str(DEFAULT_PROXY_PORT)) or DEFAULT_PROXY_PORT)
    except ValueError:
        port = DEFAULT_PROXY_PORT
    proxy_type = _get(db, KEY_PROXY_TYPE, PROXY_TYPE_SOCKS).strip().lower()
    return {
        "host": _get(db, KEY_PROXY_HOST).strip(),
        "port": port,
        "type": proxy_type if proxy_type in PROXY_TYPES else PROXY_TYPE_SOCKS,
        "username": _get(db, KEY_PROXY_USERNAME),
        "password": _get(db, KEY_PROXY_PASSWORD),
    }


def set_proxy_settings(host: str = None, port=None, proxy_type: str = None,
                       username: str = None, password: str = None, db=None) -> Dict[str, Any]:
    """Validates and stores the custom proxy. Fields left as None are kept."""
    db = _store(db)
    if host is not None:
        host = str(host).strip()
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        if len(host) > 253 or any(c.isspace() or c in "/@#?" for c in host):
            raise BypassError("Invalid proxy host")
        db.set_setting(KEY_PROXY_HOST, host)
    if port is not None:
        try:
            port_value = int(str(port).strip())
        except ValueError:
            raise BypassError("Invalid proxy port")
        if not 1 <= port_value <= 65535:
            raise BypassError("Invalid proxy port")
        db.set_setting(KEY_PROXY_PORT, str(port_value))
    if proxy_type is not None:
        proxy_type = str(proxy_type).strip().lower()
        if proxy_type in ("socks5",):
            proxy_type = PROXY_TYPE_SOCKS
        if proxy_type in ("https",):
            proxy_type = PROXY_TYPE_HTTP
        if proxy_type not in PROXY_TYPES:
            raise BypassError("Invalid proxy type")
        db.set_setting(KEY_PROXY_TYPE, proxy_type)
    for key, value in ((KEY_PROXY_USERNAME, username), (KEY_PROXY_PASSWORD, password)):
        if value is not None:
            if len(str(value).encode("utf-8")) > 255:
                raise BypassError("Proxy credentials are too long")
            db.set_setting(key, str(value))
    return get_proxy_settings(db)


# ------------------------------------------------------------ VPN detection

def vpn_interfaces(root: str = "/sys/class/net") -> List[str]:
    """Up interfaces that are VPN transports: TUN devices and WireGuard links.

    TAP devices (VM bridges) are not VPNs and are ignored.
    """
    try:
        names = sorted(os.listdir(root))
    except OSError:
        return []
    found = []
    for name in names:
        if name == "lo":
            continue
        base = os.path.join(root, name)
        try:
            with open(os.path.join(base, "flags")) as handle:
                flags = int(handle.read().strip(), 16)
        except (OSError, ValueError):
            continue
        if not flags & 0x1:  # IFF_UP
            continue
        is_vpn = False
        try:
            with open(os.path.join(base, "tun_flags")) as handle:
                is_vpn = bool(int(handle.read().strip(), 16) & 0x1)  # IFF_TUN
        except (OSError, ValueError):
            pass
        if not is_vpn:
            try:
                with open(os.path.join(base, "uevent")) as handle:
                    is_vpn = "DEVTYPE=wireguard" in handle.read()
            except OSError:
                pass
        if is_vpn:
            found.append(name)
    return found


def any_vpn_active(root: str = "/sys/class/net") -> bool:
    """Android disables the bypass while any VPN is up: it is not needed then."""
    return bool(vpn_interfaces(root))


def third_party_vpn_active(root: str = "/sys/class/net") -> bool:
    return any(name not in OUR_TUNNEL_IFACES for name in vpn_interfaces(root))


def should_use_bypass(db=None) -> bool:
    return is_enabled(db) and not any_vpn_active()


# ------------------------------------------------------- reverse proxies

PROTON_DOMAINS = ("proton.me", "protonmail.ch", "protonvpn.ch", "protonvpn.com", "protonmail.com")


def is_proton_api_host(host: Optional[str]) -> bool:
    host = (host or "").lower().rstrip(".")
    return any(host == domain or host.endswith("." + domain) for domain in PROTON_DOMAINS)


def https_base(raw: str) -> Optional[urllib.parse.SplitResult]:
    """ProxyEndpoints.httpsBase: HTTPS only, no credentials, no fragment."""
    try:
        parts = urllib.parse.urlsplit(str(raw or "").strip())
        hostname = parts.hostname
    except ValueError:
        return None
    if parts.scheme != "https" or not hostname:
        return None
    if parts.username is not None or parts.password is not None or parts.fragment:
        return None
    return parts


def query_routing(base: str, routing: str = "auto") -> bool:
    if routing == "query":
        return True
    if routing == "path":
        return False
    parts = urllib.parse.urlsplit(base)
    host = (parts.hostname or "").lower()
    params = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
    return "__path" in params or host == "vercel.app" or host.endswith(".vercel.app")


def proxy_api_url(original: str, base: str, routing: str = "auto") -> str:
    """ProxyEndpoints.apiUrl: maps a Proton API URL onto a reverse proxy."""
    source = urllib.parse.urlsplit(original)
    target_base = urllib.parse.urlsplit(base)
    prefix = {"verify-api.proton.me": "/verify-api", "verify.proton.me": "/verify"}.get(
        (source.hostname or "").lower(), "")
    target = prefix + (source.path or "/")
    query: List[Tuple[str, str]] = []
    if query_routing(base, routing):
        path = target_base.path.rstrip("/") or "/api"
        query.append(("__path", target))
    else:
        path = target_base.path.rstrip("/") + target
    query.extend((key, value) for key, value in urllib.parse.parse_qsl(source.query, keep_blank_values=True)
                 if key != "__path")
    return urllib.parse.urlunsplit((target_base.scheme, target_base.netloc, path,
                                    urllib.parse.urlencode(query, safe="/"), ""))


# ---------------------------------------------------------- Event catalogue

# Git forges first: they hold the source of truth and stay reachable while a
# hosting platform is being migrated, which is exactly when the config changes.
EVENT_MIRROR_URLS = (
    "https://gitlab.com/vpn-next-group/protonvpn-next-web/-/raw/main/public/event-bypass.json",
    "https://raw.githubusercontent.com/SMH01-MOD-NEXT/ProtonVPN-Next-WEB/main/public/event-bypass.json",
    "https://protonvpn-next-web--main.smh01-mirrors.deno.net/event-bypass.json",
    "https://home.smh01.net.eu.org/event-bypass.json",
)
EVENT_SUPPORTED_VERSION = 2
EVENT_FOREVER = "forever"
EVENT_ROUTINGS = ("auto", "path", "query")
EVENT_FETCH_TIMEOUT = 10

RESULT_UPDATED = "updated"
RESULT_NOT_CONFIGURED = "not_configured"
RESULT_BLOCKED_OFFLINE = "blocked_offline"
RESULT_BLOCKED_VPN = "blocked_vpn"
RESULT_UNREACHABLE = "unreachable"
EVENT_RESULTS = (RESULT_UPDATED, RESULT_NOT_CONFIGURED, RESULT_BLOCKED_OFFLINE,
                 RESULT_BLOCKED_VPN, RESULT_UNREACHABLE)

_event_lock = threading.Lock()
_refresh_lock = threading.Lock()


def event_entry(raw: Any) -> Dict[str, Any]:
    """EventBypassEntry with the same defaults as the Kotlin data class."""
    raw = raw if isinstance(raw, dict) else {}

    def text(key: str, default: str = "") -> str:
        value = raw.get(key, default)
        return value if isinstance(value, str) else default

    return {
        "id": text("id"),
        "name": text("name"),
        "url": text("url"),
        "enabled": raw.get("enabled") is True,
        "expiresAt": text("expiresAt"),
        "routing": text("routing", "auto"),
    }


def stable_id(entry: Dict[str, Any]) -> str:
    """Keeps the user's choice across refreshes, even for a sloppy config."""
    return (entry.get("id", "").strip() or entry.get("name", "").strip()
            or entry.get("url", "").strip())


def normalized_url(entry: Dict[str, Any]) -> str:
    """Base URL usable for routing, or "" for a disabled or unsafe entry."""
    if entry.get("enabled") is not True or entry.get("routing", "auto") not in EVENT_ROUTINGS:
        return ""
    parts = https_base(entry.get("url", ""))
    if parts is None:
        return ""
    path = parts.path if parts.path.endswith("/") else parts.path + "/"
    return urllib.parse.urlunsplit(("https", parts.netloc, path, parts.query, ""))


def never_expires(entry: Dict[str, Any]) -> bool:
    return entry.get("expiresAt", "").strip().lower() == EVENT_FOREVER


def parse_expiry_day(raw: str) -> Optional[float]:
    """`dd-MM-yyyy` -> end of that local day. None for forever/empty/invalid."""
    raw = str(raw or "").strip()
    if not raw or raw.lower() == EVENT_FOREVER:
        return None
    try:
        day = datetime.strptime(raw, "%d-%m-%Y")
    except ValueError:
        return None
    return day.replace(hour=23, minute=59, second=59, microsecond=999000).timestamp()


def parse_iso_timestamp(raw: str) -> Optional[float]:
    """Parses the machine-written `updatedAt`. None when it is not ISO-8601."""
    raw = str(raw or "").strip()
    if not raw:
        return None
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def expiry_ts(entry: Dict[str, Any]) -> Optional[float]:
    return parse_expiry_day(entry.get("expiresAt", ""))


def is_expired(entry: Dict[str, Any], now: Optional[float] = None) -> bool:
    expiry = expiry_ts(entry)
    if expiry is None:
        return False
    return (time.time() if now is None else now) > expiry


def active_url(entry: Dict[str, Any], now: Optional[float] = None) -> Optional[str]:
    """Expired entries stay visible but must not carry API traffic."""
    if is_expired(entry, now):
        return None
    return normalized_url(entry) or None


def usable_events(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Every published bypass in order, legacy `event` included, duplicates collapsed."""
    raw_events = config.get("events") if isinstance(config.get("events"), list) else []
    candidates = [event_entry(item) for item in raw_events]
    if isinstance(config.get("event"), dict):
        candidates.append(event_entry(config["event"]))
    result, seen = [], set()
    for entry in candidates:
        if not normalized_url(entry):
            continue
        key = stable_id(entry)
        if key in seen:
            continue
        seen.add(key)
        result.append(entry)
    return result


def selection_for_refresh(entries: List[Dict[str, Any]], selected_id: str, legacy_deno: bool,
                          now: Optional[float] = None) -> Optional[Dict[str, Any]]:
    """Does not silently replace the user's Event when it left the list."""
    if legacy_deno:
        return next((e for e in entries if stable_id(e) == "deno" and active_url(e, now)), None)
    if selected_id:
        return next((e for e in entries if stable_id(e) == selected_id), None)
    return next((e for e in entries if active_url(e, now)), None)


def route_for_selection(entries: List[Dict[str, Any]], selected_id: str,
                        now: Optional[float] = None) -> Tuple[str, str]:
    """Resolved per request, so an expired Event falls back to Cloudflare at once."""
    selected = next((e for e in entries if stable_id(e) == selected_id), None)
    url = active_url(selected, now) if selected else None
    if selected and url:
        return url, selected.get("routing", "auto")
    return CLOUDFLARE_URL, "path"


def cached_events(db=None) -> List[Dict[str, Any]]:
    """The catalogue from the last refresh. A corrupt cache means nothing published."""
    db = _store(db)
    try:
        raw = json.loads(_get(db, KEY_EVENTS) or "[]")
    except ValueError:
        return []
    if not isinstance(raw, list):
        return []
    return [entry for entry in (event_entry(item) for item in raw) if normalized_url(entry)]


def event_route(db=None, now: Optional[float] = None) -> Tuple[str, str]:
    db = _store(db)
    return route_for_selection(cached_events(db), _get(db, KEY_EVENT_SELECTED), now)


def has_default_route(proc_root: str = "/proc/net") -> bool:
    """Rough offline check. Assumes online where /proc is not available."""
    try:
        with open(os.path.join(proc_root, "route")) as handle:
            for line in handle.readlines()[1:]:
                fields = line.split()
                if len(fields) > 7 and fields[1] == "00000000" and fields[7] == "00000000":
                    return True
    except OSError:
        return True
    try:
        with open(os.path.join(proc_root, "ipv6_route")) as handle:
            for line in handle:
                fields = line.split()
                if len(fields) > 1 and fields[0] == "0" * 32 and fields[1] == "00" and fields[-1] != "lo":
                    return True
    except OSError:
        pass
    return False


def event_blocked_reason() -> Optional[str]:
    """A third-party VPN would see the config that decides where API traffic goes."""
    if not has_default_route():
        return RESULT_BLOCKED_OFFLINE
    if third_party_vpn_active():
        return RESULT_BLOCKED_VPN
    return None


def fetch_event_config(url: str, timeout: float = EVENT_FETCH_TIMEOUT) -> Dict[str, Any]:
    request = urllib.request.Request(url, headers={
        "Accept": "application/json, text/plain, */*",
        "User-Agent": "ProtonVPN-Next-Desktop",
    })
    with urllib.request.urlopen(request, timeout=timeout) as response:
        content_type = response.headers.get("Content-Type", "") or ""
        # Captive portals and "not found" stubs answer 200 with HTML.
        if "application/json" not in content_type.lower() and "text/plain" not in content_type.lower():
            raise ValueError(f"non-JSON content ({content_type or 'no Content-Type'})")
        data = json.loads(response.read(1024 * 1024).decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("config is not a JSON object")
    return data


def _apply_selection(db, entry: Dict[str, Any]) -> None:
    db.set_setting(KEY_EVENT_SELECTED, stable_id(entry))
    db.set_setting(KEY_EVENT_NAME, entry.get("name", ""))
    db.set_setting(KEY_EVENT_URL, normalized_url(entry))


def refresh_event_bypass(db=None, fetch=None, now: Optional[float] = None,
                         check_blocked: bool = True) -> str:
    """Downloads event-bypass.json from the first mirror that answers correctly."""
    db = _store(db)
    with _refresh_lock:
        reason = event_blocked_reason() if check_blocked else None
        if reason:
            db.set_setting(KEY_EVENT_LAST_RESULT, reason)
            return reason
        fetch = fetch or fetch_event_config
        for url in EVENT_MIRROR_URLS:
            separator = "&" if "?" in url else "?"
            try:
                config = fetch(f"{url}{separator}t={int(time.time() * 1000)}")
                version = int(config.get("version", 1))
            except Exception as exc:  # one broken mirror must not stop the others
                _debug(f"Event config from {url} failed: {exc}")
                continue
            if version > EVENT_SUPPORTED_VERSION:
                _debug(f"Ignoring Event config version {version} from {url}")
                continue
            usable = usable_events(config)
            with _event_lock:
                old_id = _get(db, KEY_EVENT_SELECTED)
                legacy_deno = get_strategy(db) == STRATEGY_DENO
                entry = selection_for_refresh(usable, old_id, legacy_deno, now)
                db.set_setting(KEY_EVENTS, json.dumps(usable))
                updated_at = config.get("updatedAt", "")
                db.set_setting(KEY_EVENT_UPDATED_AT, updated_at if isinstance(updated_at, str) else "")
                if entry is not None:
                    _apply_selection(db, entry)
                    if legacy_deno:
                        db.set_setting(KEY_STRATEGY, STRATEGY_EVENT)
                elif not legacy_deno:
                    # Clearing the endpoint keeps the choice: the same id may come back.
                    db.set_setting(KEY_EVENT_URL, "")
            db.set_setting(KEY_EVENT_LAST_SYNC, str(int(time.time() * 1000)))
            result = (RESULT_UPDATED if any(active_url(e, now) for e in usable)
                      else RESULT_NOT_CONFIGURED)
            db.set_setting(KEY_EVENT_LAST_RESULT, result)
            _debug(f"Event config loaded from {url} ({len(usable)} available)")
            return result
        db.set_setting(KEY_EVENT_LAST_RESULT, RESULT_UNREACHABLE)
        return RESULT_UNREACHABLE


def is_refreshing() -> bool:
    return _refresh_lock.locked()


def refresh_event_bypass_async(db_factory=None) -> bool:
    """Starts a background refresh unless one is already running."""
    if is_refreshing():
        return False

    def run():
        try:
            refresh_event_bypass(db_factory() if db_factory else None)
        except Exception as exc:
            _debug(f"Background Event refresh failed: {exc}")

    threading.Thread(target=run, name="event-bypass-refresh", daemon=True).start()
    return True


def select_event(event_id: str, db=None, now: Optional[float] = None) -> bool:
    """Switches to another cached bypass. Works offline and while a VPN is up."""
    db = _store(db)
    with _event_lock:
        entry = next((e for e in cached_events(db)
                      if stable_id(e) == str(event_id or "") and active_url(e, now)), None)
        if entry is None:
            return False
        _apply_selection(db, entry)
        return True


# ----------------------------------------------------------- Proton mirrors

# JSON DoH API endpoints, primary and secondary address per operator. Both
# certificates carry the IP SANs, so TLS validates against the literal.
DOH_PROVIDERS = (
    "https://1.1.1.1/dns-query",
    "https://8.8.8.8/resolve",
    "https://1.0.0.1/dns-query",
    "https://8.8.4.4/resolve",
)
MIRROR_HOSTS = ("vpn-api.proton.me", "api.protonmail.ch", "api.protonvpn.ch",
                "api.protonmail.com", "mail.proton.me")
DOH_FALLBACK_TTL = 24 * 3600

# SPKI pins (base64 SHA-256) of Proton API leaf certificates, NetworkConstants.kt.
DEFAULT_SPKI_PINS = (
    "drtmcR2kFkM8qJClsuWgUzxgBkePfRCkRpqUesyDmeE=",
    "YRGlaY0jyJ4Jw2/4M8FIftwbDIQfh8Sdro96CeEel54=",
    "AfMENBVvOS8MnISprtvyPsjKlPooqh8nMB/pvCrpJpw=",
    "CT56BhOTmj5ZIPgb/xD5mH8rY3BLo/MlhP7oPyJUEDo=",
    "35Dx28/uzN3LeltkCBQ8RHK0tlNSa2kCpCRGNp34Gxc=",
    "qYIukVc63DEITct8sFT7ebIq5qsWmuscaIKeJx+5J5A=",
)
ALTERNATIVE_API_SPKI_PINS = (
    "EU6TS9MO0L/GsDHvVc9D5fChYLNy5JdGYpJw0ccgetM=",
    "iKPIHPnDNqdkvOnTClQ8zQAIKG0XavaPkcEo0LBAABA=",
    "MSlVrBCdL0hKyczvgYVSRNm88RicyY04Q2y5qrBt0xA=",
    "C2UxW0T1Ckl9s+8cXfjXxlEqwAfPM4HiW2y3UdtBeCw=",
)
PROTON_LEAF_PINS = frozenset(DEFAULT_SPKI_PINS + ALTERNATIVE_API_SPKI_PINS)


def proton_base32(data: bytes) -> str:
    """Base32.kt: RFC 4648 alphabet without padding, valid in a DNS label."""
    return base64.b32encode(data).decode("ascii").rstrip("=")


def doh_query_domain(host: str, session_uid: Optional[str] = None) -> str:
    prefix = f"{session_uid}." if session_uid else ""
    return f"{prefix}d{proton_base32(host.encode('utf-8'))}.protonpro.xyz"


def doh_txt_records(name: str, providers=DOH_PROVIDERS, timeout: float = 10) -> List[str]:
    for provider in providers:
        url = provider + "?" + urllib.parse.urlencode({"name": name, "type": "TXT"})
        request = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                data = json.loads(response.read(256 * 1024).decode("utf-8"))
        except Exception as exc:
            _debug(f"DoH provider {provider} failed: {exc}")
            continue
        answers = data.get("Answer") if isinstance(data, dict) else None
        if data.get("Status") == 0 and isinstance(answers, list):
            records = []
            for answer in answers:
                if isinstance(answer, dict) and answer.get("type") == 16:
                    value = str(answer.get("data", "")).strip().strip('"')
                    if value:
                        records.append(value)
            return records
    return []


def sorted_ips(values) -> List[str]:
    """Valid IP literals, IPv4 first for networks without IPv6."""
    parsed = []
    for value in values or []:
        try:
            parsed.append(ipaddress.ip_address(str(value).strip()))
        except ValueError:
            continue
    ordered = [ip for ip in parsed if ip.version == 4] + [ip for ip in parsed if ip.version == 6]
    result = []
    for ip in ordered:
        if str(ip) not in result:
            result.append(str(ip))
    return result


def _fallback_table(db) -> Dict[str, Any]:
    try:
        table = json.loads(_get(db, KEY_DOH_FALLBACK) or "{}")
    except ValueError:
        return {}
    return table if isinstance(table, dict) else {}


def cached_mirror_ips(host: str, db=None, now: Optional[float] = None) -> List[str]:
    db = _store(db)
    item = _fallback_table(db).get(host)
    if not isinstance(item, dict):
        return []
    now = time.time() if now is None else now
    try:
        if now - float(item.get("ts", 0)) > DOH_FALLBACK_TTL:
            return []
    except (TypeError, ValueError):
        return []
    return sorted_ips(item.get("ips"))


def _session_uid(db) -> Optional[str]:
    getter = getattr(db, "get_session", None)
    if getter is None:
        return None
    try:
        session = getter() or {}
    except Exception:
        return None
    uid = session.get("uid") if isinstance(session, dict) else None
    return uid or None


def discover_mirror_ips(host: str, db=None, txt_lookup=None) -> List[str]:
    """Asks Proton's alternative routing for mirror IPs of `host` over DoH."""
    db = _store(db)
    lookup = txt_lookup or doh_txt_records
    ips = sorted_ips(lookup(doh_query_domain(host, _session_uid(db))))
    if ips:
        table = _fallback_table(db)
        table[host] = {"ips": ips, "ts": int(time.time())}
        db.set_setting(KEY_DOH_FALLBACK, json.dumps(table))
        _debug(f"Discovered {len(ips)} mirror IPs for {host}")
    return ips


def spki_pin(der: bytes) -> Optional[str]:
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
    except ImportError:
        return None
    try:
        key = x509.load_der_x509_certificate(der).public_key()
        spki = key.public_bytes(serialization.Encoding.DER,
                                serialization.PublicFormat.SubjectPublicKeyInfo)
    except Exception:
        return None
    return base64.b64encode(hashlib.sha256(spki).digest()).decode("ascii")


def is_pinned_proton_leaf(der: Optional[bytes]) -> bool:
    """The leaf is the only certificate whose private key the handshake proves."""
    return bool(der) and spki_pin(der) in PROTON_LEAF_PINS


class _MirrorHTTPSConnection(http.client.HTTPSConnection):
    """Connects to a mirror IP; the Host header stays the original API host."""

    def __init__(self, host, mirror_ip: str, **kwargs):
        super().__init__(host, **kwargs)
        self._mirror_ip = mirror_ip

    def _raw(self):
        return socket.create_connection((self._mirror_ip, self.port), self.timeout, self.source_address)

    def connect(self):
        # First handshake without SNI, like OkHttp with an IP literal. Accept it
        # only when the leaf key is a published Proton pin.
        loose = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        loose.check_hostname = False
        loose.verify_mode = ssl.CERT_NONE
        loose.minimum_version = ssl.TLSVersion.TLSv1_2
        sock = loose.wrap_socket(self._raw())
        if is_pinned_proton_leaf(sock.getpeercert(binary_form=True)):
            self.sock = sock
            return
        sock.close()
        # Otherwise only a certificate publicly valid for the original host passes.
        strict = ssl.create_default_context()
        strict.minimum_version = ssl.TLSVersion.TLSv1_2
        self.sock = strict.wrap_socket(self._raw(), server_hostname=self.host)


class _MirrorHandler(urllib.request.HTTPSHandler):
    def __init__(self, mirror_ip: str):
        super().__init__()
        self._mirror_ip = mirror_ip

    def https_open(self, req):
        mirror_ip = self._mirror_ip

        def factory(host, **kwargs):
            kwargs.pop("context", None)
            return _MirrorHTTPSConnection(host, mirror_ip, **kwargs)

        return self.do_open(factory, req)


# ------------------------------------------------------------ custom proxy

def _recv_exact(sock, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise OSError("SOCKS5 proxy closed the connection")
        data += chunk
    return data


def socks5_connect(proxy_host: str, proxy_port: int, dest_host: str, dest_port: int,
                   username: str = "", password: str = "", timeout=None,
                   source_address=None) -> socket.socket:
    """RFC 1928 CONNECT with optional RFC 1929 username/password auth."""
    if timeout is None:
        timeout = socket.getdefaulttimeout()
    sock = socket.create_connection((proxy_host, proxy_port), timeout, source_address)
    try:
        methods = b"\x00\x02" if username else b"\x00"
        sock.sendall(b"\x05" + bytes([len(methods)]) + methods)
        version, method = _recv_exact(sock, 2)
        if version != 5:
            raise OSError("The proxy is not a SOCKS5 server")
        if method == 0x02:
            user = username.encode("utf-8")
            secret = password.encode("utf-8")
            if len(user) > 255 or len(secret) > 255:
                raise OSError("SOCKS5 credentials are too long")
            sock.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(secret)]) + secret)
            if _recv_exact(sock, 2)[1] != 0:
                raise OSError("SOCKS5 proxy rejected the username or password")
        elif method != 0x00:
            raise OSError("SOCKS5 proxy accepts none of the offered authentication methods")
        try:
            literal = ipaddress.ip_address(dest_host)
            address = (b"\x01" if literal.version == 4 else b"\x04") + literal.packed
        except ValueError:
            name = dest_host.encode("idna")
            if len(name) > 255:
                raise OSError("Host name is too long for SOCKS5")
            address = b"\x03" + bytes([len(name)]) + name
        sock.sendall(b"\x05\x01\x00" + address + struct.pack(">H", dest_port))
        version, reply, _, address_type = _recv_exact(sock, 4)
        if version != 5 or reply != 0:
            raise OSError(f"SOCKS5 proxy could not connect (code {reply})")
        if address_type == 1:
            _recv_exact(sock, 4)
        elif address_type == 4:
            _recv_exact(sock, 16)
        elif address_type == 3:
            _recv_exact(sock, _recv_exact(sock, 1)[0])
        else:
            raise OSError("SOCKS5 proxy sent an invalid reply")
        _recv_exact(sock, 2)
        return sock
    except BaseException:
        sock.close()
        raise


def _socks_open(proxy: Dict[str, Any], host: str, port: int, timeout, source_address):
    """A tunnel to host:port through the SOCKS5 proxy."""
    def connect(destination: str) -> socket.socket:
        return socks5_connect(proxy["host"], proxy["port"], destination, port,
                              proxy.get("username", ""), proxy.get("password", ""),
                              timeout, source_address)

    if not proxy.get("resolve"):
        return connect(host)
    found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    error: OSError = OSError(f"No address for {host}")
    for info in sorted(found, key=lambda info: info[0] != socket.AF_INET):
        try:
            return connect(info[4][0])
        except ConnectionRefusedError:
            raise  # The proxy itself is gone.
        except OSError as exc:
            error = exc
    raise error


class _SocksHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, proxy: Dict[str, Any], **kwargs):
        super().__init__(host, **kwargs)
        self._proxy = proxy

    def connect(self):
        raw = _socks_open(self._proxy, self.host, self.port, self.timeout, self.source_address)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


class _SocksHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, proxy: Dict[str, Any], **kwargs):
        super().__init__(host, **kwargs)
        self._proxy = proxy

    def connect(self):
        self.sock = _socks_open(self._proxy, self.host, self.port, self.timeout,
                                self.source_address)


class _SocksHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, proxy: Dict[str, Any]):
        super().__init__()
        self._proxy = proxy

    def https_open(self, req):
        proxy = self._proxy
        return self.do_open(lambda host, **kw: _SocksHTTPSConnection(host, proxy, **kw), req,
                            context=self._context)


class _SocksHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, proxy: Dict[str, Any]):
        super().__init__()
        self._proxy = proxy

    def http_open(self, req):
        proxy = self._proxy
        return self.do_open(lambda host, **kw: _SocksHTTPConnection(host, proxy, **kw), req)


def _proxy_handlers(proxy: Dict[str, Any]) -> list:
    if proxy["type"] == PROXY_TYPE_HTTP:
        credentials = ""
        if proxy.get("username"):
            credentials = (urllib.parse.quote(proxy["username"], safe="") + ":"
                           + urllib.parse.quote(proxy.get("password", ""), safe="") + "@")
        host = proxy["host"]
        if ":" in host:
            host = f"[{host}]"
        url = "http://" + credentials + host + ":" + str(proxy["port"])
        return [urllib.request.ProxyHandler({"http": url, "https": url})]
    return [urllib.request.ProxyHandler({}), _SocksHTTPSHandler(proxy), _SocksHTTPHandler(proxy)]


def custom_proxy_handlers(db=None) -> list:
    """urllib handlers for the configured custom proxy, or none.

    For requests to other services (the AI providers): like Android, they use the proxy when it
    is the chosen strategy, whether or not the bypass for the Proton API is switched on.
    """
    db = _store(db)
    if get_strategy(db) != STRATEGY_CUSTOM_PROXY:
        return []
    proxy = get_proxy_settings(db)
    if not proxy["host"] or not 1 <= proxy["port"] <= 65535:
        return []
    return _proxy_handlers(proxy)


def byedpi_port_handlers(port: int) -> list:
    """urllib handlers through the ciadpi listening on the loopback port."""
    return _proxy_handlers(byedpi.proxy_settings(port))


def byedpi_handlers(db=None) -> list:
    """urllib handlers through ByeDPI while it is the active bypass, or none.

    For requests to other services: Android's ProxySelector sends every request of the
    shared client through ByeDPI.
    """
    db = _store(db)
    if effective_strategy(db) != STRATEGY_BYEDPI or not should_use_bypass(db):
        return []
    port = byedpi.ensure_running(db)
    return [] if port is None else byedpi_port_handlers(port)


def sync_byedpi(db=None) -> None:
    """Stops the local proxy once the settings no longer call for it."""
    db = _store(db)
    if effective_strategy(db) != STRATEGY_BYEDPI or not should_use_bypass(db):
        byedpi.stop()


# ------------------------------------------------------------------ routing

def resolve_route(url: str, db=None, now: Optional[float] = None) -> Dict[str, Any]:
    """Decides how one request reaches the API. Non-Proton URLs go direct."""
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    direct = {"kind": "direct", "url": url, "host": host, "mirror_fallback": host in MIRROR_HOSTS}
    if not is_proton_api_host(host):
        return dict(direct, mirror_fallback=False)
    db = _store(db)
    if not should_use_bypass(db):
        return direct
    strategy = effective_strategy(db)
    if strategy == STRATEGY_EVENT:
        base, routing = event_route(db, now)
        return {"kind": "reverse_proxy", "strategy": strategy, "host": host,
                "url": proxy_api_url(url, base, routing)}
    if strategy in (STRATEGY_CLOUDFLARE, STRATEGY_DENO):
        base = DENO_URL if strategy == STRATEGY_DENO else CLOUDFLARE_URL
        return {"kind": "reverse_proxy", "strategy": strategy, "host": host,
                "url": proxy_api_url(url, base, "path")}
    if strategy == STRATEGY_CUSTOM_PROXY:
        proxy = get_proxy_settings(db)
        if proxy["host"]:
            return {"kind": "custom_proxy", "strategy": strategy, "host": host, "url": url,
                    "proxy": proxy}
        return direct
    if strategy == STRATEGY_BYEDPI:
        return {"kind": "byedpi", "strategy": strategy, "host": host, "url": url}
    if strategy == STRATEGY_PROTON_MIRRORS and host in MIRROR_HOSTS:
        return {"kind": "mirrors", "strategy": strategy, "host": host, "url": url}
    return direct


def _open(opener, req, timeout):
    return opener.open(req) if timeout is None else opener.open(req, timeout=timeout)


def _discover_quietly(host: str, db) -> List[str]:
    try:
        return discover_mirror_ips(host, db)
    except Exception as exc:
        _debug(f"Mirror discovery for {host} failed: {exc}")
        return []


def _open_mirror(req, ip: str, timeout, extra_handlers):
    opener = urllib.request.build_opener(*extra_handlers, urllib.request.ProxyHandler({}),
                                         _MirrorHandler(ip))
    return _open(opener, req, timeout)


def urlopen(req, timeout=None, extra_handlers=(), db=None):
    """Drop-in for urllib.request.urlopen that applies the API bypass.

    HTTP errors are raised unchanged. Connection errors to Proton hosts are
    retried once through a freshly discovered mirror, like DohFallbackInterceptor.
    """
    if isinstance(req, str):
        req = urllib.request.Request(req)
    db = _store(db)
    # Country spoofing must see the original Proton host, before a reverse proxy rewrites it.
    from . import country_spoof
    country_spoof.apply(req, db, is_proton_api_host)
    route = resolve_route(req.full_url, db)
    if route["url"] != req.full_url:
        req.full_url = route["url"]
    kind = route["kind"]
    _debug(f"{req.get_method()} {req.full_url} via {kind}")
    if kind == "byedpi":
        port = byedpi.ensure_running(db)
        if port is not None:
            handlers = byedpi_port_handlers(port)
            try:
                return _open(urllib.request.build_opener(*extra_handlers, *handlers), req, timeout)
            except urllib.error.HTTPError:
                raise
            except urllib.error.URLError as exc:
                # As on Android, direct is only tried once the local listener is gone.
                if not isinstance(exc.reason, ConnectionRefusedError) or byedpi.is_alive(port):
                    raise
        return _open(urllib.request.build_opener(*extra_handlers), req, timeout)
    if is_proton_api_host(route["host"]):
        sync_byedpi(db)
    if kind == "custom_proxy":
        opener = urllib.request.build_opener(*extra_handlers, *_proxy_handlers(route["proxy"]))
        return _open(opener, req, timeout)
    if kind == "reverse_proxy":
        return _open(urllib.request.build_opener(*extra_handlers), req, timeout)
    if kind == "mirrors":
        ips = cached_mirror_ips(route["host"], db) or _discover_quietly(route["host"], db)
        try:
            if ips:
                return _open_mirror(req, ips[0], timeout, extra_handlers)
            return _open(urllib.request.build_opener(*extra_handlers), req, timeout)
        except urllib.error.HTTPError:
            raise
        except urllib.error.URLError as first_error:
            fresh = _discover_quietly(route["host"], db)
            if not fresh:
                raise first_error
            return _open_mirror(req, fresh[0], timeout, extra_handlers)
    try:
        return _open(urllib.request.build_opener(*extra_handlers), req, timeout)
    except urllib.error.HTTPError:
        raise
    except urllib.error.URLError as first_error:
        if not route.get("mirror_fallback"):
            raise
        fresh = _discover_quietly(route["host"], db)
        if not fresh:
            raise first_error
        return _open_mirror(req, fresh[0], timeout, extra_handlers)


# ------------------------------------------------------------- UI state

def event_fallback_reason(db=None, now: Optional[float] = None) -> Optional[str]:
    """Why the Event row shows a warning: the selection expired or is missing."""
    db = _store(db)
    if get_strategy(db) != STRATEGY_EVENT:
        return None
    selected_id = _get(db, KEY_EVENT_SELECTED)
    selected = next((e for e in cached_events(db) if stable_id(e) == selected_id), None)
    if selected is not None and is_expired(selected, now):
        return "expired"
    if selected is None or not active_url(selected, now):
        return "unavailable"
    return None


def state(db=None, now: Optional[float] = None) -> Dict[str, Any]:
    db = _store(db)
    enabled = is_enabled(db)
    vpn_active = any_vpn_active()
    events = []
    for entry in cached_events(db):
        events.append({
            "id": stable_id(entry),
            "name": entry.get("name") or stable_id(entry),
            "expires_at": expiry_ts(entry),
            "never_expires": never_expires(entry),
            "expired": is_expired(entry, now),
            "selectable": active_url(entry, now) is not None,
        })
    try:
        last_sync = int(_get(db, KEY_EVENT_LAST_SYNC, "0") or 0)
    except ValueError:
        last_sync = 0
    last_result = _get(db, KEY_EVENT_LAST_RESULT)
    updated_at = _get(db, KEY_EVENT_UPDATED_AT)
    return {
        "enabled": enabled,
        "strategy": get_strategy(db),
        "effective_strategy": effective_strategy(db),
        "any_vpn_active": vpn_active,
        "active": enabled and not vpn_active,
        "strategies": [s for s in SELECTABLE_STRATEGIES if s not in unavailable_strategies()],
        "unavailable_strategies": list(unavailable_strategies()),
        "proxy": get_proxy_settings(db),
        "byedpi": dict(byedpi.get_settings(db), available=byedpi.is_available(),
                       error=byedpi.settings_error(db)),
        "event": {
            "options": events,
            "selected_id": _get(db, KEY_EVENT_SELECTED),
            "selected_name": _get(db, KEY_EVENT_NAME),
            "updated_at": updated_at,
            "updated_at_ts": parse_iso_timestamp(updated_at),
            "last_sync": last_sync or None,
            "last_result": last_result if last_result in EVENT_RESULTS else None,
            "refreshing": is_refreshing(),
            "fallback": event_fallback_reason(db, now),
        },
    }


def status_value(db=None) -> str:
    """Compact status: "0" when off, otherwise the strategy id."""
    db = _store(db)
    return get_strategy(db) if is_enabled(db) else "0"


STRATEGY_LABELS = {
    STRATEGY_CLOUDFLARE: "Cloudflare Proxy",
    STRATEGY_DENO: "Deno (legacy)",
    STRATEGY_EVENT: "Event",
    STRATEGY_PROTON_MIRRORS: "Proton Mirrors (DoH)",
    STRATEGY_CUSTOM_PROXY: "Custom Proxy (SOCKS5/HTTPS)",
    STRATEGY_BYEDPI: "ByeDPI",
}


def describe(db=None) -> str:
    db = _store(db)
    if not is_enabled(db):
        return "Disabled (direct connection)"
    strategy = get_strategy(db)
    label = STRATEGY_LABELS.get(strategy, strategy)
    if strategy == STRATEGY_EVENT and _get(db, KEY_EVENT_NAME):
        label = f"Event ({_get(db, KEY_EVENT_NAME)})"
    if any_vpn_active():
        label += " - paused while a VPN is active"
    return label
