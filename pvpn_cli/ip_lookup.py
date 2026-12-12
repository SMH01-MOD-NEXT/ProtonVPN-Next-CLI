"""IP address services: who may see this device's address, and how it is read.

Port of the Android IpEchoSources.kt, RealLocationCache.kt and the location
helpers of DashboardViewModel.kt. Only services the user enabled take part in
address and country probes. Requests use the normal system route, so while the
tunnel is up they leave through the VPN; nothing here deliberately bypasses it.
"""

import hashlib
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from . import api_bypass

# Setting keys. The cached real location only describes the device while no
# tunnel is up; it is never written from a lookup made through the VPN.
KEY_SERVICES = "ip_lookup_services"
KEY_REAL_IP = "cached_real_ip"
KEY_REAL_IP_COUNTRY = "cached_real_ip_country"

KIND_PROTON = "proton"
KIND_BUILT_IN = "built_in"
KIND_EVENT = "event"
KIND_PUBLIC = "public"

DEFAULT_ENABLED_IDS = ("proton", "api.myip.com", "freeipapi")

# ProxyEndpoints.CLOUDFLARE_SITE_URL; the API reverse proxies live in api_bypass.
CLOUDFLARE_SITE_URL = "https://home.smh01.net.eu.org/"

REQUEST_TIMEOUT = 8
COUNTRY_PROBE_TIMEOUT = 5
OWN_SOURCE_ATTEMPTS = 2
OWN_SOURCE_RETRY_DELAY = 1.0
VPN_LOOKUP_CYCLES = 3
VPN_LOOKUP_RETRY_DELAY = 2.0
USER_AGENT = "ProtonVPN-Next"

_ADDRESS = re.compile(r"^[0-9a-fA-F.:]{3,45}$")
_COUNTRY = re.compile(r"^[A-Z]{2}$")
_IP_KEYS = ("IP", "ip", "ipAddress", "query")
_COUNTRY_KEYS = ("Country", "country", "cc", "countryCode", "country_code")
_NO_COUNTRY = ("XX", "T1")


def _service(service_id: str, kind: str, urls: Iterable[str], title_key: str = "",
             name: str = "", can_name_country: bool = True) -> Dict[str, Any]:
    return {
        "id": service_id,
        "kind": kind,
        "urls": list(urls),
        "title_key": title_key,
        "name": name,
        # A project mirror whose echo omits the country is asked again through
        # another enabled own source (ensure_country).
        "can_name_country": can_name_country,
    }


def echo_urls(base: str, routing: str = "auto") -> List[str]:
    """ProxyEndpoints.echoUrls: both echo contracts on the SAME host, never another provider."""
    parts = urllib.parse.urlsplit(base)
    direct = urllib.parse.urlunsplit((parts.scheme, parts.netloc, "/__proxy/whoami", "", ""))
    query_path = parts.path.rstrip("/") or "/api"
    query = urllib.parse.urlunsplit((parts.scheme, parts.netloc, query_path,
                                     urllib.parse.urlencode({"__path": "/__proxy/whoami"}, safe="/"), ""))
    if api_bypass.query_routing(base, routing):
        return [query, direct]
    return [direct, query]


def _distinct(values: Iterable[str]) -> List[str]:
    seen, result = set(), []
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result


PROTON = _service("proton", KIND_PROTON, ["https://api.protonvpn.ch/vpn/v1/location"], "ip_lookup_proton")
PUBLIC = (
    _service("api.myip.com", KIND_PUBLIC, ["https://api.myip.com"], "ip_lookup_myip"),
    _service("freeipapi", KIND_PUBLIC, ["https://free.freeipapi.com/api/v1/json"], "ip_lookup_freeipapi"),
)
# ProxyEndpoints.builtIn. Deno's echo carries no country, so it never answers a
# country probe.
BUILT_IN = (
    ("cloudflare", "ip_lookup_cloudflare", (CLOUDFLARE_SITE_URL, api_bypass.CLOUDFLARE_URL), True),
    ("deno", "ip_lookup_deno", (api_bypass.DENO_URL,), False),
)


def _built_in_services() -> List[Dict[str, Any]]:
    services = []
    for service_id, title_key, bases, can_name_country in BUILT_IN:
        urls = []
        for base in bases:
            if api_bypass.https_base(base) is not None:
                urls.extend(echo_urls(base))
        urls = _distinct(urls)
        if urls:
            services.append(_service(service_id, KIND_BUILT_IN, urls, title_key,
                                     can_name_country=can_name_country))
    return services


def _event_entries(db) -> List[Dict[str, Any]]:
    """Cached Event catalogue, or the single legacy entry stored before catalogues existed."""
    raw = str(db.get_setting(api_bypass.KEY_EVENTS, "") or "").strip()
    if raw:
        return api_bypass.cached_events(db)
    url = str(db.get_setting(api_bypass.KEY_EVENT_URL, "") or "").strip()
    if not url:
        return []
    entry = api_bypass.event_entry({
        "name": str(db.get_setting(api_bypass.KEY_EVENT_NAME, "") or ""),
        "url": url,
        "enabled": True,
    })
    return [entry] if api_bypass.normalized_url(entry) else []


def event_id(base: str) -> str:
    """A permission is bound to one endpoint: a new address needs a new choice."""
    return "event:" + hashlib.sha256(base.encode("utf-8")).hexdigest()


def catalogue(db) -> List[Dict[str, Any]]:
    """IpEchoSources.catalogue: Proton, built-in mirrors, cached Events, public services."""
    built_in = _built_in_services()
    built_in_hosts = set()
    for _, _, bases, _ in BUILT_IN:
        for base in bases:
            parts = api_bypass.https_base(base)
            if parts is not None:
                built_in_hosts.add((parts.hostname or "").lower())
    events, seen = [], set()
    for entry in _event_entries(db):
        base = api_bypass.normalized_url(entry)
        parts = api_bypass.https_base(base)
        if parts is None or (parts.hostname or "").lower() in built_in_hosts:
            continue
        service_id = event_id(base)
        if service_id in seen:
            continue
        seen.add(service_id)
        name = (entry.get("name") or "").strip() or (parts.hostname or "")
        events.append(_service(service_id, KIND_EVENT, echo_urls(base, entry.get("routing", "auto")),
                               name=name))
    return [PROTON] + built_in + events + list(PUBLIC)


def current_enabled(ids: Iterable[str], services: List[Dict[str, Any]]) -> Set[str]:
    """Maps retired ids and drops services that left the catalogue."""
    ids = set(ids)
    legacy_site = "cloudflare-site" in ids
    ids -= {"event", "vercel", "cloudflare-site"}
    if legacy_site:
        ids.add("cloudflare")
    return ids & {service["id"] for service in services}


def stored_ids(db) -> Set[str]:
    raw = db.get_setting(KEY_SERVICES, None)
    if raw is None:
        return set(DEFAULT_ENABLED_IDS)
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return set(DEFAULT_ENABLED_IDS)
    if not isinstance(value, list):
        return set(DEFAULT_ENABLED_IDS)
    return {item for item in value if isinstance(item, str)}


def enabled_ids(db, services: Optional[List[Dict[str, Any]]] = None) -> Set[str]:
    return current_enabled(stored_ids(db), catalogue(db) if services is None else services)


def ordered_enabled(db, services: Optional[List[Dict[str, Any]]] = None) -> List[str]:
    services = catalogue(db) if services is None else services
    enabled = current_enabled(stored_ids(db), services)
    return [service["id"] for service in services if service["id"] in enabled]


def set_enabled(db, ids: Iterable[str], enabled: bool) -> Set[str]:
    """SettingsManager.setIpLookupService. Disabling the last service drops the cached real address."""
    services = catalogue(db)
    current = current_enabled(stored_ids(db), services)
    available = {service["id"] for service in services}
    ids = set(ids)
    updated = (current | ids if enabled else current - ids) & available
    db.set_setting(KEY_SERVICES, json.dumps(sorted(updated)))
    if not updated:
        clear_cached_real_location(db)
    return updated


# ------------------------------------------------------------ real location cache

def sanitise(ip: Any, country: Any = "") -> Optional[Tuple[str, str]]:
    """RealLocationCache.sanitise: a stored value that is not an address is no answer."""
    ip = str(ip or "").strip()
    if not ip or not _ADDRESS.match(ip) or ("." not in ip and ":" not in ip):
        return None
    country = str(country or "").strip().upper()
    if not _COUNTRY.match(country) or country in _NO_COUNTRY:
        country = ""
    return ip, country


def cached_real_location(db) -> Optional[Tuple[str, str]]:
    return sanitise(db.get_setting(KEY_REAL_IP, ""), db.get_setting(KEY_REAL_IP_COUNTRY, ""))


def set_cached_real_location(db, ip: str, country: str) -> bool:
    """Remembers where the device is seen from without a tunnel. Skipped once lookups are disabled."""
    clean = sanitise(ip, country)
    if clean is None or not enabled_ids(db):
        return False
    if cached_real_location(db) == clean:
        return False
    db.set_setting(KEY_REAL_IP, clean[0])
    db.set_setting(KEY_REAL_IP_COUNTRY, clean[1])
    return True


def clear_cached_real_location(db) -> None:
    db.set_setting(KEY_REAL_IP, "")
    db.set_setting(KEY_REAL_IP_COUNTRY, "")


def should_refresh_real(tunnel_active: bool, has_cached: bool) -> bool:
    """RealLocationCache.shouldRefresh: through a tunnel only the VPN address is visible."""
    return not tunnel_active or not has_cached


# ------------------------------------------------------------------- lookups

def normalise_address(raw: Any) -> str:
    """Strips a port and the IPv4-mapped IPv6 prefix some echoes return."""
    value = str(raw or "").strip()
    if value.startswith("[") and "]" in value:
        value = value[1:value.index("]")]
    elif value.count(":") == 1 and "." in value:
        value = value.split(":", 1)[0]
    if value.lower().startswith("::ffff:") and "." in value:
        value = value[7:]
    return value


def read_location(body: Any) -> Optional[Tuple[str, str]]:
    """DashboardViewModel.readLocation over the JSON shapes of every catalogue service."""
    if isinstance(body, (bytes, bytearray)):
        body = body.decode("utf-8", "replace")
    if isinstance(body, str):
        try:
            body = json.loads(body)
        except ValueError:
            return None
    if not isinstance(body, dict):
        return None
    ip = ""
    for key in _IP_KEYS:
        value = body.get(key)
        if isinstance(value, str) and value.strip():
            ip = normalise_address(value)
            break
    if not ip:
        return None
    country = ""
    for key in _COUNTRY_KEYS:
        value = body.get(key)
        if isinstance(value, str) and _COUNTRY.match(value.strip().upper()) and len(value.strip()) == 2:
            country = value.strip().upper()
            break
    if country in _NO_COUNTRY:
        country = ""
    return sanitise(ip, country)


def selected_sources(services: List[Dict[str, Any]], enabled: Set[str],
                     russian: bool = False) -> List[Dict[str, Any]]:
    """IpEchoSources.selected: every URL of every enabled service, own sources first in Russia."""
    def rank(service):
        if not russian:
            return 0
        if service["kind"] == KIND_PROTON:
            return 0
        if service["id"] == "deno":
            return 1
        if service["kind"] == KIND_EVENT:
            return 2
        if service["kind"] == KIND_BUILT_IN:
            return 3
        return 4
    chosen = sorted((s for s in services if s["id"] in enabled), key=rank)
    return [{"id": s["id"], "url": url, "own": s["kind"] in (KIND_BUILT_IN, KIND_EVENT),
             "can_name_country": s["can_name_country"]}
            for s in chosen for url in s["urls"]]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect could hand the request to a provider the user did not allow."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _default_fetch(url: str, timeout: float) -> bytes:
    opener = urllib.request.build_opener(_NoRedirect)
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with opener.open(request, timeout=timeout) as response:
        if response.status != 200:
            raise urllib.error.HTTPError(url, response.status, "unexpected status", response.headers, None)
        return response.read(64 * 1024)


def _ask(source: Dict[str, Any], fetch, timeout: float) -> Optional[Tuple[str, str]]:
    try:
        return read_location(fetch(source["url"], timeout))
    except Exception:
        return None


def ensure_country(found: Tuple[str, str], source: Dict[str, Any], sources: List[Dict[str, Any]],
                   fetch, sleep=time.sleep) -> Tuple[str, str]:
    """An own mirror without a country is asked once more through another enabled own source."""
    ip, country = found
    if country or not source["own"]:
        return found
    for probe in sources:
        if not probe["own"] or not probe["can_name_country"] or probe["url"] == source["url"]:
            continue
        answer = _ask(probe, fetch, COUNTRY_PROBE_TIMEOUT)
        if answer and answer[1]:
            return ip, answer[1]
    return found


def fetch_location(db, russian: bool = False, fetch: Optional[Callable[[str, float], bytes]] = None,
                   should_abort: Optional[Callable[[], bool]] = None,
                   sleep=time.sleep) -> Optional[Tuple[str, str]]:
    """First (ip, country) answer from the enabled services, or None.

    Own sources get a second attempt because a cold mirror often drops the
    first request; independent services get one.
    """
    fetch = fetch or _default_fetch
    services = catalogue(db)
    enabled = current_enabled(stored_ids(db), services)
    if not enabled:
        return None
    sources = selected_sources(services, enabled, russian)
    for source in sources:
        attempts = OWN_SOURCE_ATTEMPTS if source["own"] else 1
        for attempt in range(attempts):
            if should_abort and should_abort():
                return None
            found = _ask(source, fetch, REQUEST_TIMEOUT)
            if found:
                return ensure_country(found, source, sources, fetch, sleep)
            if attempt + 1 < attempts:
                sleep(OWN_SOURCE_RETRY_DELAY)
    return None


def fetch_vpn_location(db, original_ip: Optional[str], fallback_country: str = "",
                       russian: bool = False, fetch=None, still_connected: Optional[Callable[[], bool]] = None,
                       sleep=time.sleep) -> Tuple[Optional[str], Optional[str]]:
    """DashboardViewModel.fetchVpnLocation.

    An answer equal to the confirmed real address means routing was not ready
    yet, so it is retried instead of being shown as the VPN address. Returns
    (ip, country); (None, None) means the address is unknown.
    """
    found = None
    for cycle in range(VPN_LOOKUP_CYCLES):
        if still_connected and not still_connected():
            return None, None
        answer = fetch_location(db, russian, fetch,
                                should_abort=(lambda: not still_connected()) if still_connected else None,
                                sleep=sleep)
        if answer and (not original_ip or answer[0] != original_ip):
            found = answer
            break
        if cycle + 1 < VPN_LOOKUP_CYCLES:
            sleep(VPN_LOOKUP_RETRY_DELAY)
    if not found:
        return None, None
    country = found[1] or str(fallback_country or "").upper() or "US"
    return found[0], country


def describe_service(service: Dict[str, Any], enabled: Set[str]) -> Dict[str, Any]:
    """Shape served to the GUI. URLs stay in the backend."""
    return {
        "id": service["id"],
        "kind": service["kind"],
        "title_key": service["title_key"],
        "name": service["name"],
        "enabled": service["id"] in enabled,
    }


def state(db) -> Dict[str, Any]:
    services = catalogue(db)
    enabled = current_enabled(stored_ids(db), services)
    return {
        "services": [describe_service(service, enabled) for service in services],
        "enabled": [service["id"] for service in services if service["id"] in enabled],
    }
