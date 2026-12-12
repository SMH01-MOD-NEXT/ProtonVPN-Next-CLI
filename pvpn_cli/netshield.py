"""Local NetShield: DNS blocklists enforced by the engine (port of the Android app).

Every category gets one downloaded blocklist that is converted to a sing-box
source rule set in <config dir>/netshield/. connection.conf lists the active
rule sets in a [NetShield] section and the engine rejects matching DNS queries.

Each provider is downloaded on its own: a source that fails (for example the
retired URLhaus hostfile, which now answers HTTP 410) only keeps its previous
list, so it never stops the other categories from updating.
"""

import json
import os
import re
import socket
import stat
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

MALWARE = "malware"
ADS = "ads"
TRACKERS = "trackers"
ADULT = "adult"
CUSTOM = "custom"
CATEGORIES = (MALWARE, ADS, TRACKERS, ADULT, CUSTOM)
DOWNLOADABLE_CATEGORIES = (MALWARE, ADS, TRACKERS, ADULT)

LEVEL_MALWARE = "malware"
LEVEL_ADS_TRACKERS = "ads_trackers"
LEVEL_ADS_TRACKERS_ADULT = "ads_trackers_adult"
LEVELS = (LEVEL_MALWARE, LEVEL_ADS_TRACKERS, LEVEL_ADS_TRACKERS_ADULT)
DEFAULT_LEVEL = LEVEL_MALWARE
LEVEL_CATEGORIES = {
    LEVEL_MALWARE: (MALWARE,),
    LEVEL_ADS_TRACKERS: (MALWARE, ADS, TRACKERS),
    LEVEL_ADS_TRACKERS_ADULT: DOWNLOADABLE_CATEGORIES,
}

KEY_ENABLED = "netshield_enabled"
KEY_LEVEL = "netshield_level"
KEY_SOURCES = "netshield_sources"
KEY_UPDATED_AT = "netshield_updated_at"
KEY_DOMAIN_COUNT = "netshield_domain_count"
KEY_SOURCE_VERSION = "netshield_source_version"
KEY_FINGERPRINT = "netshield_source_fingerprint"
KEY_FAILURES = "netshield_failures"
KEY_LAST_ATTEMPT = "netshield_last_attempt"

# Bump when the defaults change so stored lists are downloaded again.
SOURCE_VERSION = 3
MAX_LIST_AGE_SECONDS = 24 * 60 * 60
RETRY_INTERVAL_SECONDS = 60 * 60
DOWNLOAD_TIMEOUT_SECONDS = 45
MAX_LIST_BYTES = 64 * 1024 * 1024
MAX_CUSTOM_DOMAINS = 500_000
USER_AGENT = "ProtonVPN-Next/NetShield"
ENGINE_IPC_ADDRESS = ("127.0.0.1", 34116)

# Same estimates as the Android dashboard card.
ESTIMATED_AD_BYTES = 150_000
ESTIMATED_TRACKER_BYTES = 4_000

_HAGEZI = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/"
_STEVENBLACK = "https://raw.githubusercontent.com/StevenBlack/hosts/master/"

DEFAULT_URLS = {
    MALWARE: _HAGEZI + "tif.medium.txt",
    ADS: "https://adaway.org/hosts.txt",
    TRACKERS: _HAGEZI + "light.txt",
    ADULT: _STEVENBLACK + "alternates/porn/hosts",
}

# Sources that stopped serving lists. Saved selections that still point at
# them fall back to the default instead of failing every update.
RETIRED_URLS = frozenset({
    "urlhaus.abuse.ch/downloads/hostfile",
})

PRESETS = (
    {"id": "hagezi-tif-medium", "name": "HaGeZi Threat Intelligence",
     "url": _HAGEZI + "tif.medium.txt", "categories": (MALWARE,)},
    {"id": "adaway", "name": "AdAway",
     "url": "https://adaway.org/hosts.txt", "categories": (ADS,)},
    {"id": "adguard-dns", "name": "AdGuard DNS filter",
     "url": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt",
     "categories": (ADS, TRACKERS)},
    {"id": "easyprivacy", "name": "EasyPrivacy",
     "url": "https://easylist.to/easylist/easyprivacy.txt", "categories": (TRACKERS,)},
    {"id": "hagezi-light", "name": "HaGeZi Light",
     "url": _HAGEZI + "light.txt", "categories": DOWNLOADABLE_CATEGORIES},
    {"id": "hagezi-pro", "name": "HaGeZi Pro",
     "url": _HAGEZI + "pro.txt", "categories": DOWNLOADABLE_CATEGORIES},
    {"id": "oisd-small", "name": "OISD Small",
     "url": "https://small.oisd.nl/", "categories": DOWNLOADABLE_CATEGORIES},
    {"id": "oisd-big", "name": "OISD Big",
     "url": "https://big.oisd.nl/", "categories": DOWNLOADABLE_CATEGORIES},
    {"id": "stevenblack", "name": "StevenBlack Unified",
     "url": _STEVENBLACK + "hosts", "categories": DOWNLOADABLE_CATEGORIES},
    {"id": "stevenblack-porn", "name": "StevenBlack Adult",
     "url": _STEVENBLACK + "alternates/porn/hosts", "categories": (ADULT,)},
    {"id": "hagezi-nsfw", "name": "HaGeZi NSFW",
     "url": _HAGEZI + "nsfw.txt", "categories": (ADULT,)},
)

# Ad and tracker lists sometimes contain domains that sign-in and core Google
# services depend on; those entries are dropped from the two categories.
PROTECTED_SERVICE_DOMAINS = (
    "accounts.google.com",
    "android.clients.google.com",
    "clients3.google.com",
    "firebase.googleapis.com",
    "firebaseinstallations.googleapis.com",
    "gemini.google.com",
    "generativelanguage.googleapis.com",
    "googleapis.com",
    "googleusercontent.com",
    "gstatic.com",
    "gvt1.com",
    "gvt2.com",
    "mtalk.google.com",
    "oauth2.googleapis.com",
    "play-fe.googleapis.com",
    "play.googleapis.com",
)
COMPATIBILITY_FILTERED_CATEGORIES = frozenset({ADS, TRACKERS})

_DOMAIN_RE = re.compile(r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}")
_HOSTS_RE = re.compile(r"(?:0\.0\.0\.0|127\.0\.0\.1|::1)\s+([^\s#]+)")
_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*://")


class NetShieldError(Exception):
    """A NetShield operation failed; the message is safe to show to the user."""


# ---------------------------------------------------------------- parsing

def parse_domains(content):
    """Domains from a hosts file, an adblock list or a plain domain list."""
    domains = set()
    for raw in content.splitlines():
        line = raw.strip()
        if not line or line.startswith(("!", "#", "@@")):
            continue
        if line.startswith("||"):
            candidate = line[2:].split("^", 1)[0].split("$", 1)[0]
        else:
            match = _HOSTS_RE.match(line)
            if match:
                candidate = match.group(1)
            elif _DOMAIN_RE.fullmatch(line):
                candidate = line
            else:
                continue
        candidate = candidate.lower().rstrip(".")
        if candidate != "localhost" and _DOMAIN_RE.fullmatch(candidate):
            domains.add(candidate)
    return domains


def blocks_protected_domain(blocked):
    """True when blocking the domain would also block a protected service."""
    return any(protected == blocked or protected.endswith("." + blocked)
               for protected in PROTECTED_SERVICE_DOMAINS)


# ---------------------------------------------------------------- sources

def get_preset(preset_id):
    for preset in PRESETS:
        if preset["id"] == preset_id:
            return preset
    return None


def presets_for(category):
    return [preset for preset in PRESETS if category in preset["categories"]]


def universal_presets():
    """Presets that cover every downloadable category."""
    return [preset for preset in PRESETS
            if all(category in preset["categories"] for category in DOWNLOADABLE_CATEGORIES)]


def is_retired(url):
    normalized = _SCHEME_RE.sub("", (url or "").strip().lower())
    normalized = normalized.split("?", 1)[0].split("#", 1)[0].rstrip("/")
    return normalized in RETIRED_URLS


def is_valid_url(url):
    """Only plain http(s) URLs with a dotted host are downloaded."""
    if not isinstance(url, str):
        return False
    value = url.strip()
    if not value or any(ch.isspace() or ord(ch) < 32 for ch in value):
        return False
    try:
        parsed = urllib.parse.urlsplit(value)
        host = parsed.hostname or ""
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and "." in host


def empty_sources():
    return {"presets": {}, "urls": {}}


def _category_from_name(name):
    category = str(name).strip().lower()
    return category if category in DOWNLOADABLE_CATEGORIES else None


def decode_sources(raw):
    """Stored source selection; anything invalid or retired is dropped."""
    config = empty_sources()
    if not raw:
        return config
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return config
    if not isinstance(data, dict):
        return config
    presets = data.get("presets")
    if isinstance(presets, dict):
        for name, preset_id in presets.items():
            category = _category_from_name(name)
            preset = get_preset(preset_id)
            if category and preset and category in preset["categories"] and not is_retired(preset["url"]):
                config["presets"][category] = preset_id
    urls = data.get("urls")
    if isinstance(urls, dict):
        for name, url in urls.items():
            category = _category_from_name(name)
            if category and is_valid_url(url) and not is_retired(url):
                config["urls"][category] = url.strip()
    return config


def encode_sources(config):
    """Same JSON layout as the Android export: upper-case category names."""
    return json.dumps({
        "presets": {category.upper(): preset_id for category, preset_id in sorted(config["presets"].items())},
        "urls": {category.upper(): url for category, url in sorted(config["urls"].items())},
    }, sort_keys=True)


def _require_downloadable(category):
    if category not in DOWNLOADABLE_CATEGORIES:
        raise NetShieldError("unknown category")


def with_preset(config, category, preset_id):
    _require_downloadable(category)
    preset = get_preset(preset_id)
    if not preset or category not in preset["categories"]:
        raise NetShieldError("this list does not cover the category")
    updated = {"presets": dict(config["presets"]), "urls": dict(config["urls"])}
    updated["presets"][category] = preset_id
    updated["urls"].pop(category, None)
    return updated


def with_custom_url(config, category, url):
    _require_downloadable(category)
    if not is_valid_url(url):
        raise NetShieldError("invalid URL")
    if is_retired(url):
        raise NetShieldError("this list has been retired by its provider")
    updated = {"presets": dict(config["presets"]), "urls": dict(config["urls"])}
    updated["presets"].pop(category, None)
    updated["urls"][category] = url.strip()
    return updated


def reset_category(config, category):
    _require_downloadable(category)
    updated = {"presets": dict(config["presets"]), "urls": dict(config["urls"])}
    updated["presets"].pop(category, None)
    updated["urls"].pop(category, None)
    return updated


def apply_to_all(config, preset_id):
    preset = get_preset(preset_id)
    if not preset:
        raise NetShieldError("unknown list")
    updated = config
    for category in DOWNLOADABLE_CATEGORIES:
        if category in preset["categories"]:
            updated = with_preset(updated, category, preset_id)
    return updated


def resolve(category, config):
    """Download URL for one category: custom URL, then preset, then default."""
    url = config["urls"].get(category)
    if url and not is_retired(url):
        return url
    preset = get_preset(config["presets"].get(category))
    if preset and category in preset["categories"] and not is_retired(preset["url"]):
        return preset["url"]
    return DEFAULT_URLS[category]


def fingerprint(config):
    return "|".join(f"{category.upper()}={resolve(category, config)}" for category in DOWNLOADABLE_CATEGORIES)


def load_sources(db):
    return decode_sources(db.get_setting(KEY_SOURCES, ""))


def save_sources(db, config):
    """Store a new selection; dropping the fingerprint forces a fresh download."""
    db.set_setting(KEY_SOURCES, encode_sources(config))
    db.set_setting(KEY_FINGERPRINT, "")
    db.set_setting(KEY_LAST_ATTEMPT, "0")


# ---------------------------------------------------------------- settings

def is_enabled(db):
    return str(db.get_setting(KEY_ENABLED, "false")).lower() == "true"


def current_level(db):
    level = db.get_setting(KEY_LEVEL, DEFAULT_LEVEL)
    return level if level in LEVELS else DEFAULT_LEVEL


def active_categories(level):
    """The user's own list applies at every level while NetShield is on."""
    return LEVEL_CATEGORIES.get(level, LEVEL_CATEGORIES[DEFAULT_LEVEL]) + (CUSTOM,)


def _int_setting(db, key):
    try:
        return int(float(db.get_setting(key, "0") or 0))
    except (TypeError, ValueError):
        return 0


# ---------------------------------------------------------------- files

def netshield_dir():
    from pvpn_cli.routing import get_config_dir
    return os.path.join(get_config_dir(), "netshield")


def rule_set_path(category, directory=None):
    return os.path.join(directory or netshield_dir(), f"{category}.json")


def _is_regular_file(path):
    """Regular file that is not a symlink."""
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


def _ensure_dir(directory):
    os.makedirs(directory, mode=0o700, exist_ok=True)
    if not stat.S_ISDIR(os.lstat(directory).st_mode):
        raise NetShieldError("the NetShield folder is not a regular directory")


def _atomic_write(directory, name, text):
    fd, tmp_path = tempfile.mkstemp(prefix=f".{name}.", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        # os.replace swaps the directory entry, so a symlink planted at the
        # destination is replaced instead of followed.
        os.replace(tmp_path, os.path.join(directory, name))
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def write_rule_set(category, domains, directory=None):
    """Write <category>.json (sing-box source rule set) and <category>.domains."""
    if not domains:
        raise NetShieldError("empty rule list")
    directory = directory or netshield_dir()
    _ensure_dir(directory)
    ordered = sorted(domains)
    rule_set = {"version": 3, "rules": [{"domain_suffix": ordered}]}
    _atomic_write(directory, f"{category}.json", json.dumps(rule_set, separators=(",", ":")))
    _atomic_write(directory, f"{category}.domains", "\n".join(ordered) + "\n")


def remove_rule_set(category, directory=None):
    directory = directory or netshield_dir()
    for suffix in (".json", ".domains"):
        try:
            os.unlink(os.path.join(directory, category + suffix))
        except FileNotFoundError:
            pass


def load_domains(category, directory=None):
    path = os.path.join(directory or netshield_dir(), f"{category}.domains")
    if not _is_regular_file(path):
        return set()
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return {line.strip() for line in handle if _DOMAIN_RE.fullmatch(line.strip())}
    except OSError:
        return set()


def active_rule_sets(db, directory=None):
    """(category, path) of every active list that exists as a regular file."""
    if not is_enabled(db):
        return []
    sets = []
    for category in active_categories(current_level(db)):
        path = os.path.abspath(rule_set_path(category, directory))
        # The section is line based: a path that cannot be written on one
        # line without changing meaning is skipped rather than mangled.
        if path != path.strip() or "\n" in path or "\r" in path:
            continue
        if _is_regular_file(path):
            sets.append((category, path))
    return sets


def engine_section(rule_sets):
    """[NetShield] section of connection.conf, or "" when nothing is active."""
    if not rule_sets:
        return ""
    lines = ["", "[NetShield]"] + [f"{category} = {path}" for category, path in rule_sets]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- download

class _HttpOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to http(s) URLs."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme not in ("http", "https"):
            raise urllib.error.HTTPError(req.full_url, code, "unsafe redirect", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url, timeout=DOWNLOAD_TIMEOUT_SECONDS, max_bytes=MAX_LIST_BYTES):
    """Fetch one list body or raise NetShieldError with a short reason."""
    if not is_valid_url(url):
        raise NetShieldError("invalid URL")
    request = urllib.request.Request(url.strip(), headers={
        "User-Agent": USER_AGENT,
        "Accept": "text/plain, */*",
    })
    opener = urllib.request.build_opener(_HttpOnlyRedirectHandler)
    try:
        with opener.open(request, timeout=timeout) as response:
            status = getattr(response, "status", 200) or 200
            if not 200 <= status < 300:
                raise NetShieldError(f"HTTP {status}")
            body = response.read(max_bytes + 1)
    except NetShieldError:
        raise
    except urllib.error.HTTPError as exc:
        raise NetShieldError(f"HTTP {exc.code}") from None
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, (socket.timeout, TimeoutError)):
            raise NetShieldError("timed out") from None
        raise NetShieldError(str(reason) or "network error") from None
    except (socket.timeout, TimeoutError):
        raise NetShieldError("timed out") from None
    except OSError as exc:
        raise NetShieldError(exc.strerror or str(exc) or "network error") from None
    if len(body) > max_bytes:
        raise NetShieldError("list is too large")
    return body.decode("utf-8", errors="replace")


def fetch_lists(sources, previous, downloader=download):
    """Download and validate every source independently.

    Returns (lists, failures): the lists that downloaded, and the reason each
    failed category was skipped. A failed category keeps its previous list.
    """
    lists, failures = {}, {}
    for category, url in sources.items():
        try:
            parsed = {domain for domain in parse_domains(downloader(url))
                      if not (category in COMPATIBILITY_FILTERED_CATEGORIES and blocks_protected_domain(domain))}
            if not parsed:
                raise NetShieldError("empty rule list")
            lists[category] = parsed
        except Exception as exc:  # one provider must never stop the others
            failures[category] = str(exc) or exc.__class__.__name__

    # Ad lists often include some analytics entries. Keep the counters
    # deterministic: overlaps count as ads, only the rest as trackers.
    if TRACKERS in lists:
        ads = lists.get(ADS, previous.get(ADS, set()))
        lists[TRACKERS] = lists[TRACKERS] - ads
    return lists, failures


# ---------------------------------------------------------------- updates

_update_lock = threading.Lock()
_state_lock = threading.Lock()
_state = {"running": False, "error": None}


def _set_state(**values):
    with _state_lock:
        _state.update(values)


def update_state():
    with _state_lock:
        return dict(_state)


def needs_update(db, directory=None, now=None):
    if _int_setting(db, KEY_SOURCE_VERSION) < SOURCE_VERSION:
        return True
    if db.get_setting(KEY_FINGERPRINT, "") != fingerprint(load_sources(db)):
        return True
    for category in LEVEL_CATEGORIES[current_level(db)]:
        if not _is_regular_file(rule_set_path(category, directory)):
            return True
    return (now or time.time()) - _int_setting(db, KEY_UPDATED_AT) > MAX_LIST_AGE_SECONDS


def update_due(db, directory=None, now=None):
    """An automatic update is due; failed attempts are retried at most hourly."""
    if not is_enabled(db) or not needs_update(db, directory, now):
        return False
    return (now or time.time()) - _int_setting(db, KEY_LAST_ATTEMPT) >= RETRY_INTERVAL_SECONDS


def stored_failures(db):
    try:
        failures = json.loads(db.get_setting(KEY_FAILURES, "{}") or "{}")
    except ValueError:
        return {}
    if not isinstance(failures, dict):
        return {}
    return {category: str(reason) for category, reason in failures.items() if category in DOWNLOADABLE_CATEGORIES}


def update_lists(db, downloader=download, directory=None):
    """Refresh every downloadable list. Raises NetShieldError when none updated."""
    with _update_lock:
        _set_state(running=True, error=None)
        try:
            config = load_sources(db)
            sources = {category: resolve(category, config) for category in DOWNLOADABLE_CATEGORIES}
            previous = {category: load_domains(category, directory) for category in DOWNLOADABLE_CATEGORIES}
            db.set_setting(KEY_LAST_ATTEMPT, str(int(time.time())))

            lists, failures = fetch_lists(sources, previous, downloader)
            db.set_setting(KEY_FAILURES, json.dumps(failures, sort_keys=True))
            if not lists:
                raise NetShieldError("no filter list could be updated")

            for category, domains in lists.items():
                if domains:
                    write_rule_set(category, domains, directory)
                else:
                    remove_rule_set(category, directory)

            domain_count = sum(len(lists.get(category, previous[category])) for category in DOWNLOADABLE_CATEGORIES)
            db.set_setting(KEY_UPDATED_AT, str(int(time.time())))
            db.set_setting(KEY_DOMAIN_COUNT, str(domain_count))
            # A partial update is kept, but the selection only counts as
            # applied once every source has downloaded.
            if not failures:
                db.set_setting(KEY_SOURCE_VERSION, str(SOURCE_VERSION))
                db.set_setting(KEY_FINGERPRINT, fingerprint(config))
            return {"updated": sorted(lists), "failures": failures, "domain_count": domain_count}
        except Exception as exc:
            _set_state(error=str(exc) or exc.__class__.__name__)
            raise
        finally:
            _set_state(running=False)


def start_background_update(db_factory, on_done=None):
    """Run update_lists in a thread. Returns False if an update is running."""
    with _state_lock:
        if _state["running"]:
            return False
        _state["running"] = True
        _state["error"] = None

    def run():
        try:
            result = update_lists(db_factory())
            print(f"-> NetShield lists updated: {result['domain_count']} domains", flush=True)
            for category, reason in sorted(result["failures"].items()):
                print(f"[WARNING] NetShield {category} list kept from the last update: {reason}", flush=True)
        except Exception as exc:
            print(f"[WARNING] NetShield update failed: {exc}", flush=True)
        finally:
            _set_state(running=False)
            if on_done:
                on_done()

    threading.Thread(target=run, name="netshield-update", daemon=True).start()
    return True


# ---------------------------------------------------------------- custom list

def custom_domains(directory=None):
    return load_domains(CUSTOM, directory)


def import_custom(content, replace=False, directory=None):
    """Merge (or replace) the user's own block list. Returns its size."""
    parsed = parse_domains(content or "")
    if not parsed:
        raise NetShieldError("no valid domains found")
    merged = parsed if replace else custom_domains(directory) | parsed
    if len(merged) > MAX_CUSTOM_DOMAINS:
        raise NetShieldError("too many domains")
    write_rule_set(CUSTOM, merged, directory)
    return len(merged)


def import_custom_from_url(url, replace=False, downloader=download, directory=None):
    if not is_valid_url(url):
        raise NetShieldError("invalid URL")
    return import_custom(downloader(url.strip()), replace, directory)


def clear_custom(directory=None):
    remove_rule_set(CUSTOM, directory)


# ---------------------------------------------------------------- stats

def engine_block_counts(timeout=0.5):
    """Per-category block counts of the running engine, or None."""
    try:
        with socket.create_connection(ENGINE_IPC_ADDRESS, timeout=timeout) as conn:
            conn.sendall(b"STATS")
            conn.shutdown(socket.SHUT_WR)
            data = b""
            while len(data) < 4096:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
    except OSError:
        return None
    try:
        counts = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(counts, dict):
        return None
    return {category: int(counts[category]) for category in CATEGORIES
            if isinstance(counts.get(category), int) and counts[category] >= 0}


def stats_summary(counts):
    """Dashboard numbers; adult and custom blocks are not shown, as on Android."""
    counts = counts or {}
    ads = counts.get(ADS, 0)
    trackers = counts.get(TRACKERS, 0)
    return {
        "malware_blocked": counts.get(MALWARE, 0),
        "ads_blocked": ads,
        "trackers_blocked": trackers,
        "saved_bytes": ads * ESTIMATED_AD_BYTES + trackers * ESTIMATED_TRACKER_BYTES,
    }


# ---------------------------------------------------------------- GUI payload

def _preset_payload(preset):
    return {"id": preset["id"], "name": preset["name"], "url": preset["url"]}


def state_payload(db, directory=None):
    """Everything the GUI NetShield screen shows."""
    config = load_sources(db)
    running = update_state()
    categories = []
    for category in DOWNLOADABLE_CATEGORIES:
        categories.append({
            "category": category,
            "url": resolve(category, config),
            "default_url": DEFAULT_URLS[category],
            "preset_id": config["presets"].get(category),
            "custom_url": config["urls"].get(category),
            "presets": [_preset_payload(preset) for preset in presets_for(category)],
            "available": _is_regular_file(rule_set_path(category, directory)),
        })
    return {
        "enabled": is_enabled(db),
        "level": current_level(db),
        "levels": list(LEVELS),
        "categories": categories,
        "universal_presets": [_preset_payload(preset) for preset in universal_presets()],
        "lists": {
            "updated_at": _int_setting(db, KEY_UPDATED_AT),
            "domain_count": _int_setting(db, KEY_DOMAIN_COUNT),
            "custom_domain_count": len(custom_domains(directory)),
            "failures": stored_failures(db),
            "updating": running["running"],
            "error": running["error"],
            "needs_update": needs_update(db, directory),
        },
    }
