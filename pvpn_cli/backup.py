"""Settings backup and restore in the format of Android's BackupRepository.

A file is Android's BackupData JSON: a flat "settings" map of strings under the
Android preference names, plus optional "profiles" and "recentConnections".
Android ignores keys it does not know, so values that only mean something on a
desktop travel as "desktop_*" entries next to the shared ones.

A backup is untrusted input: its size is limited and every value is validated
before it is stored. Like the Android export it holds the custom proxy password
in plain text.
"""

import ipaddress
import json
import platform
import re
import time
import unicodedata
import uuid
from datetime import datetime, timezone
from urllib.parse import urlparse

from . import api_bypass, byedpi, country_spoof
from .awg import AWG_EXTRA_FIELDS, get_vpn_next_default, parse_awg_string
from .engine_settings import (
    current_custom_dns, current_obfuscation, is_denied_resolver,
    sync_dns_to_engine, sync_obfuscation_to_engine,
)
from .profiles import ProfileService, ProfileValidationError
from .sentry import CONSENT_DEFAULTS
from .split import model as split_model

FORMAT_VERSION = 1
MAX_CONTENT_BYTES = 5 * 1024 * 1024
MAX_PROFILES = 500
MAX_RECENTS = 500
MAX_SPLIT_ITEMS = 5000
MAX_OBFUSCATION_PROFILES = 200
MAX_SIGNATURE_LENGTH = 8192
MAX_DNS_SERVERS = 4

GENERAL = "GENERAL_SETTINGS"
OBFUSCATION = "OBFUSCATION"
API_BYPASS = "API_BYPASS"
PROFILES = "PROFILES"
RECENTS = "RECENT_CONNECTIONS"
QUICK_CONNECT = "QUICK_CONNECT"
SPLIT = "SPLIT_TUNNELING"
VPN_PORT = "VPN_PORT"
DNS = "DNS"
SPOOF = "SPOOF_COUNTRY"
OTA = "OTA_UPDATES"
SENTRY = "SENTRY_ANALYTICS"
# Names and order of Android's BackupCategory.
CATEGORIES = (GENERAL, OBFUSCATION, API_BYPASS, PROFILES, RECENTS, QUICK_CONNECT,
              SPLIT, VPN_PORT, DNS, SPOOF, OTA, SENTRY)

# (desktop gui_theme, Android AppTheme)
APP_THEMES = (
    ("system", "SYSTEM"), ("Light", "LIGHT"), ("Dark", "DARK"), ("Amoled", "AMOLED"),
    ("GoldLight", "GOLD_LIGHT"), ("GoldDark", "GOLD_DARK"), ("GoldAmoled", "GOLD_AMOLED"),
    ("Surfshark", "SURFSHARK"), ("Nord", "NORD"), ("IPVanish", "IPVANISH"),
    ("PureVPN", "PUREVPN"), ("Mullvad", "MULLVAD"), ("Windscribe", "WINDSCRIBE"),
    ("Nothing", "NOTHING"),
)
_THEME_TO_ANDROID = dict(APP_THEMES)
_THEME_FROM_ANDROID = {android: desktop for desktop, android in APP_THEMES}

LOAD_DISPLAY_MODES = ("all", "line", "percent", "hidden")
OTA_FREQUENCIES = ("hourly", "daily", "weekly", "monthly", "disabled")

# (backup key, argument of api_bypass.set_proxy_settings)
PROXY_FIELDS = (
    ("api_proxy_host", "host"), ("api_proxy_port", "port"), ("api_proxy_type", "proxy_type"),
    ("api_proxy_username", "username"), ("api_proxy_password", "password"),
)

ANDROID_STANDARD_ID = "standard_1"
STANDARD_CONFIG = "vpn-next-default"
DESKTOP_ID_PREFIX = "desktop_"
BUILTIN_CONFIGS = (STANDARD_CONFIG, "preset-off", "preset-low", "preset-medium", "preset-high")
AWG_INT_KEYS = ("jc", "jmin", "jmax", "s1", "s2", "s3", "s4")
AWG_HEADER_KEYS = ("h1", "h2", "h3", "h4")
AWG_SIGNATURE_KEYS = ("i1", "i2", "i3", "i4", "i5")
AWG_KEYS = AWG_INT_KEYS + AWG_HEADER_KEYS + AWG_SIGNATURE_KEYS
# Android keeps these in its obfuscation profiles only, not among the live awg_* preferences.
AWG_EXTRA_KEYS = tuple(AWG_EXTRA_FIELDS)
AWG_PARAM_KEYS = AWG_KEYS + AWG_EXTRA_KEYS
# A number or a "20-30" range.
AWG_RANGE_KEYS = AWG_HEADER_KEYS + tuple(key for key in AWG_EXTRA_KEYS if key != "headerprotectionkey")
ANDROID_PROTOCOL = "AmneziaWG"
_PROFILE_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")


class BackupError(ValueError):
    """Raised when a backup cannot be read or nothing was selected."""


class _Report:
    def __init__(self):
        self.applied = set()
        self.skipped = []

    def skip(self, category, item, reason="invalid"):
        """Remember what was left out. Takes key names only, never values."""
        entry = {"category": category, "item": item, "reason": reason}
        if entry not in self.skipped:
            self.skipped.append(entry)

    def store(self, db, category, key, value):
        db.set_setting(key, value)
        self.applied.add(category)


# ----------------------------------------------------------------- values

def _clean_text(value, limit):
    """A free text field without control characters or lone surrogates."""
    if not isinstance(value, str):
        return ""
    kept = "".join(ch for ch in value if unicodedata.category(ch) not in ("Cc", "Cs"))
    return kept.strip()[:limit]


def _is_encodable(text):
    """Lone surrogates survive JSON parsing but cannot be stored."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _bool_text(value):
    """Kotlin's String.toBoolean(), which Android uses when it imports."""
    return "true" if str(value).strip().lower() == "true" else "false"


def _json_list(value, limit):
    """The strings of a JSON array (how Android stores string sets), or None."""
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError, RecursionError):
        return None
    if not isinstance(parsed, list) or len(parsed) > limit:
        return None
    return [item for item in parsed if isinstance(item, str) and _is_encodable(item)]


def _to_millis(timestamp):
    """SQLite CURRENT_TIMESTAMP (UTC) as Android epoch milliseconds."""
    try:
        parsed = datetime.fromisoformat(str(timestamp))
    except ValueError:
        return 0
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return int(parsed.timestamp() * 1000)


def _from_millis(value, fallback):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        value = fallback
    try:
        moment = datetime.fromtimestamp(value / 1000, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        moment = datetime.fromtimestamp(fallback / 1000, tz=timezone.utc)
    return moment.strftime("%Y-%m-%d %H:%M:%S")


def _now_millis():
    return int(time.time() * 1000)


# ---------------------------------------------------------------- general

def _export_general(db, settings):
    settings["kill_switch"] = _bool_text(db.get_setting("kill_switch", "false"))
    settings["auto_connect"] = _bool_text(db.get_setting("auto_connect", "false"))
    settings["notifications"] = _bool_text(db.get_setting("notifications_enabled", "true"))
    theme = _THEME_TO_ANDROID.get(db.get_setting("gui_theme", "system"))
    if theme:
        settings["app_theme"] = theme
    mode = str(db.get_setting("server_load_display_mode", "all")).lower()
    if mode in LOAD_DISPLAY_MODES:
        settings["server_load_display_mode"] = mode.upper()


def _import_general(db, settings, report):
    for source, target in (("kill_switch", "kill_switch"), ("auto_connect", "auto_connect"),
                           ("notifications", "notifications_enabled")):
        if source in settings:
            report.store(db, GENERAL, target, _bool_text(settings[source]))
    if "app_theme" in settings:
        theme = _THEME_FROM_ANDROID.get(settings["app_theme"])
        if theme:
            report.store(db, GENERAL, "gui_theme", theme)
        else:
            report.skip(GENERAL, "app_theme")
    if "server_load_display_mode" in settings:
        mode = settings["server_load_display_mode"].lower()
        if mode in LOAD_DISPLAY_MODES:
            report.store(db, GENERAL, "server_load_display_mode", mode)
        else:
            report.skip(GENERAL, "server_load_display_mode")


# ------------------------------------------------------------- API bypass

def _export_api_bypass(db, settings):
    settings["api_bypass_enabled"] = "true" if api_bypass.is_enabled(db) else "false"
    settings["api_bypass_strategy"] = api_bypass.get_strategy(db)
    saved = byedpi.get_settings(db)
    settings.update(byedpi_flags=saved["flags"], byedpi_sni=saved["sni"])
    proxy = api_bypass.get_proxy_settings(db)
    if proxy["host"]:
        settings.update(
            api_proxy_host=proxy["host"], api_proxy_port=str(proxy["port"]),
            api_proxy_type=proxy["type"], api_proxy_username=proxy["username"],
            api_proxy_password=proxy["password"],
        )


def _import_api_bypass(db, settings, report):
    # Unsafe flags are refused when ciadpi is started, so they are kept here as typed.
    for key, argument, limit in (("byedpi_flags", "flags", byedpi.MAX_FLAGS_LENGTH),
                                 ("byedpi_sni", "sni", byedpi.MAX_SNI_LENGTH)):
        if key not in settings:
            continue
        value = _clean_text(re.sub(r"[\t\r\n]+", " ", settings[key]), limit + 1)
        if len(value) <= limit:
            byedpi.set_settings(db, **{argument: value})
            report.applied.add(API_BYPASS)
        else:
            report.skip(API_BYPASS, key)
    # The proxy goes first so an enabled bypass never points at the previous one.
    for key, argument in PROXY_FIELDS:
        if key not in settings:
            continue
        try:
            api_bypass.set_proxy_settings(db=db, **{argument: settings[key]})
            report.applied.add(API_BYPASS)
        except api_bypass.BypassError:
            report.skip(API_BYPASS, key)
    if "api_bypass_strategy" in settings:
        try:
            api_bypass.set_strategy(settings["api_bypass_strategy"], db)
            report.applied.add(API_BYPASS)
        except api_bypass.BypassError:
            report.skip(API_BYPASS, "api_bypass_strategy", "unsupported")
    if "api_bypass_enabled" in settings:
        api_bypass.set_enabled(_bool_text(settings["api_bypass_enabled"]) == "true", db)
        report.applied.add(API_BYPASS)


# ------------------------------------------------------------ obfuscation

def awg_value(key, value):
    """One AmneziaWG parameter, or None when it must not reach the engine config."""
    if key in AWG_INT_KEYS:
        text = str(value).strip()
        if isinstance(value, bool) or not re.fullmatch(r"[0-9]{1,5}", text):
            return None
        return int(text) if int(text) <= 65535 else None
    if not isinstance(value, str):
        return None
    text = value.strip()
    if key in AWG_RANGE_KEYS:
        return text if re.fullmatch(r"[0-9]{1,10}(-[0-9]{1,10})?", text) else None
    # Stored as "K=V, K=V" and written to the engine config one per line, so a
    # comma or a line break would turn into extra parameters.
    if len(text) > MAX_SIGNATURE_LENGTH or "," in text or not text.isprintable():
        return None
    return text


def _engine_params():
    """What a parameter a stored config leaves out means to the engine."""
    params = dict.fromkeys(AWG_INT_KEYS, 0)
    params.update(h1="1", h2="2", h3="3", h4="4")
    params.update(dict.fromkeys(AWG_SIGNATURE_KEYS + AWG_EXTRA_KEYS, ""))
    return params


def _standard_params():
    """Android's standard profile, also its fallback for absent values."""
    params = dict.fromkeys(AWG_EXTRA_KEYS, "")
    params.update({
        key.lower(): int(value) if key.lower() in AWG_INT_KEYS else value
        for key, value in get_vpn_next_default().items()
    })
    return params


def _overlay(params, source, prefix=""):
    """Copy the AWG values in source over params. Returns the first bad key."""
    for key in AWG_KEYS:
        name = prefix + key
        if name not in source:
            continue
        # An empty number means the default; an empty signature packet is a value.
        if source[name] == "" and key not in AWG_SIGNATURE_KEYS:
            continue
        value = awg_value(key, source[name])
        if value is None:
            return name
        params[key] = value
    return None


def stored_params(text):
    params = _engine_params()
    for key, value in parse_awg_string(text or "").items():
        name = key.lower()
        if name in params:
            checked = awg_value(name, value)
            if checked is not None:
                params[name] = checked
    return params


def serialize_params(params):
    return ", ".join(f"{key.upper()}={params[key]}" for key in AWG_PARAM_KEYS if params.get(key, "") != "")


def _configs_by_name(db):
    # Not get_awg_config(): it reads an all-digit name as a row id.
    return {config["name"]: config for config in db.get_awg_configs()}


def _obfuscation_id(name):
    return ANDROID_STANDARD_ID if name == STANDARD_CONFIG else DESKTOP_ID_PREFIX + name


def _selected_config(db, configs):
    name = current_obfuscation(db)[1]
    return name if name in configs else STANDARD_CONFIG


def _android_obfuscation_profile(config):
    level = config.get("junk_level")
    profile = {"id": _obfuscation_id(config["name"]), "name": config["name"], "isReadOnly": False}
    params = stored_params(config["params"])
    profile.update({key: params[key] for key in AWG_KEYS})
    profile.update({field: params[key] for key, field in AWG_EXTRA_FIELDS.items()})
    profile["junkLevel"] = level if level in (0, 1, 2, 3) else 3
    return profile


def _export_obfuscation(db, settings):
    configs = _configs_by_name(db)
    selected = _selected_config(db, configs)
    referenced = {selected} | {profile.get("awg_config") for profile in db.get_profiles()}
    # Android has one built-in profile, so presets that are in use travel as custom ones.
    custom = [
        _android_obfuscation_profile(config) for name, config in configs.items()
        if name != STANDARD_CONFIG and (name not in BUILTIN_CONFIGS or name in referenced)
    ]
    settings["obfuscation_enabled"] = current_obfuscation(db)[0]
    settings["obfuscation_advanced_mode"] = db.get_setting("obfuscation_advanced_mode", "false")
    settings["custom_profiles"] = json.dumps(custom, ensure_ascii=False)
    settings["desktop_obfuscation_config"] = selected

    current = configs.get(selected)
    if db.get_setting("active_awg_mode") == "custom":
        params = stored_params(db.get_setting("active_awg_custom_params", ""))
    else:
        params = stored_params(current["params"]) if current else _standard_params()
    for key in AWG_KEYS:
        settings[f"awg_{key}"] = str(params[key])
    level = current.get("junk_level") if current else 0
    settings["awg_junk_level"] = str(level if level in (0, 1, 2, 3) else 3)


def _read_obfuscation_profile(entry):
    if not isinstance(entry, dict):
        return None
    profile_id = _clean_text(entry.get("id"), 160)
    name = _clean_text(entry.get("name"), 80)
    if not profile_id or not name:
        return None
    params = _standard_params()
    if _overlay(params, entry):
        return None
    for key, field in AWG_EXTRA_FIELDS.items():
        if entry.get(field, "") == "":
            continue
        value = awg_value(key, entry[field])
        if value is None:
            return None
        params[key] = value
    level = entry.get("junkLevel", 3)
    level = int(level) if level in (0, 1, 2, 3) else 3
    return {"id": profile_id, "name": name, "params": params, "junk_level": level}


def _file_obfuscation_profiles(settings, report):
    """The custom profiles inside the file, or None when it carries no list."""
    if "custom_profiles" not in settings:
        return None
    try:
        entries = json.loads(settings["custom_profiles"])
    except (ValueError, RecursionError):
        entries = None
    if not isinstance(entries, list) or len(entries) > MAX_OBFUSCATION_PROFILES:
        report.skip(OBFUSCATION, "custom_profiles")
        return None
    profiles = []
    for entry in entries:
        profile = _read_obfuscation_profile(entry)
        if profile:
            profiles.append(profile)
        else:
            report.skip(OBFUSCATION, "custom_profiles")
    return profiles


def _free_name(name, taken):
    """A name that does not collide and is never mistaken for a row id."""
    if name.isdigit():
        name = f"profile {name}"
    candidate, number = name, 2
    while candidate in taken:
        candidate, number = f"{name} ({number})", number + 1
    return candidate


def _restore_obfuscation_configs(db, profiles):
    """Store the file's configs. Returns ({file id: config name}, replaced names)."""
    existing = _configs_by_name(db)
    names = {ANDROID_STANDARD_ID: STANDARD_CONFIG}
    taken = set(BUILTIN_CONFIGS)
    for profile in profiles:
        name = profile["name"]
        builtin = existing.get(name) if name in BUILTIN_CONFIGS else None
        if builtin and stored_params(builtin["params"]) == profile["params"]:
            names[profile["id"]] = name
            continue
        name = _free_name(name, taken)  # Built-in configs are never overwritten.
        taken.add(name)
        db.add_awg_config(name, serialize_params(profile["params"]), profile["junk_level"])
        names[profile["id"]] = name
    return names, set(existing) - taken


def _drop_replaced_configs(db, replaced):
    """Delete replaced custom configs that nothing points at any more."""
    used = {profile.get("awg_config") for profile in db.get_profiles()}
    used.update((current_obfuscation(db)[1], db.get_setting("obfuscation_config")))
    configs = _configs_by_name(db)
    for name in replaced - used:
        if name in configs:
            db.delete_awg_config(str(configs[name]["id"]))


def _select_obfuscation(db, settings, names, replaced, imported_name, report):
    """Android connects with the live awg_* values, so pick a config that equals them."""
    configs = _configs_by_name(db)
    hints = [
        name for name in (settings.get("desktop_obfuscation_config"),
                          names.get(settings.get("selected_profile_id")))
        if name in configs
    ]
    if not any(f"awg_{key}" in settings for key in AWG_KEYS):
        if hints:
            report.store(db, OBFUSCATION, "obfuscation_config", hints[0])
        return

    live = _standard_params()
    bad = _overlay(live, settings, "awg_")
    if bad:
        report.skip(OBFUSCATION, bad)
        return  # A partly restored parameter set would not connect.

    # The live values carry no extras, so among equal configs one without any is the closest.
    others = sorted(
        (name for name in configs if name not in replaced),
        key=lambda name: any(stored_params(configs[name]["params"])[key] for key in AWG_EXTRA_KEYS),
    )
    for name in hints + others:
        stored = stored_params(configs[name]["params"])
        if all(stored[key] == live[key] for key in AWG_KEYS):
            report.store(db, OBFUSCATION, "obfuscation_config", name)
            return
    # On Android the live values are the selected profile's. A desktop file only
    # differs after "set awg custom", which must not rewrite a saved config.
    target = None
    if "desktop_obfuscation_config" not in settings:
        target = next((name for name in hints if name not in BUILTIN_CONFIGS), None)
    if target is None:
        target = _free_name(imported_name, (set(configs) - replaced) | set(BUILTIN_CONFIGS))
    else:
        stored = stored_params(configs[target]["params"])
        live.update({key: stored[key] for key in AWG_EXTRA_KEYS})
    level = settings.get("awg_junk_level", "0")
    db.add_awg_config(target, serialize_params(live), int(level) if level in ("0", "1", "2", "3") else 3)
    report.store(db, OBFUSCATION, "obfuscation_config", target)


def _import_obfuscation(db, settings, report, imported_name):
    """Returns ({file profile id: config name}, configs the file replaces)."""
    names, replaced = {ANDROID_STANDARD_ID: STANDARD_CONFIG}, set()
    keys = {"obfuscation_enabled", "obfuscation_advanced_mode", "custom_profiles", "desktop_obfuscation_config"}
    keys.update(f"awg_{key}" for key in AWG_KEYS)
    if not keys & set(settings):
        return names, replaced

    enabled = current_obfuscation(db)[0]  # Read before configs are replaced.
    profiles = _file_obfuscation_profiles(settings, report)
    if profiles is not None:
        names, replaced = _restore_obfuscation_configs(db, profiles)
        report.applied.add(OBFUSCATION)
    _select_obfuscation(db, settings, names, replaced, imported_name, report)
    if "obfuscation_enabled" in settings:
        enabled = _bool_text(settings["obfuscation_enabled"])
        report.applied.add(OBFUSCATION)
    db.set_setting("obfuscation_enabled", enabled)
    if "obfuscation_advanced_mode" in settings:
        report.store(db, OBFUSCATION, "obfuscation_advanced_mode",
                     _bool_text(settings["obfuscation_advanced_mode"]))
    sync_obfuscation_to_engine(db)
    return names, replaced


# --------------------------------------------------------------- profiles

def _export_profiles(db):
    exported = []
    for row in db.get_profiles():
        target = row.get("target_type")
        exported.append({
            "id": row["id"],
            "name": row["name"],
            "protocol": ANDROID_PROTOCOL,
            "port": int(row.get("port") or 0),
            "isObfuscationEnabled": bool(row.get("obfuscation_enabled")),
            "obfuscationProfileId": _obfuscation_id(row["awg_config"]) if row.get("awg_config") else None,
            "autoOpenUrl": row.get("auto_open_url"),
            "targetServerId": row.get("server_id") if target == "server" else None,
            "targetCountry": row.get("country") if target in ("country", "city") else None,
            "targetCity": row.get("city") if target == "city" else None,
            "createdAt": _to_millis(row.get("created_at")),
        })
    return exported


def _matching_config_names(db, settings):
    """{file profile id: config name} when the configs themselves are not restored."""
    configs = _configs_by_name(db)
    names = {ANDROID_STANDARD_ID: STANDARD_CONFIG}
    for profile in _file_obfuscation_profiles(settings, _Report()) or []:
        if profile["name"] in configs:
            names[profile["id"]] = profile["name"]
    return names


def _config_for(profile_id, names, configs):
    if not isinstance(profile_id, str):
        return None
    name = names.get(profile_id)
    if name is None and profile_id.startswith(DESKTOP_ID_PREFIX):
        name = profile_id[len(DESKTOP_ID_PREFIX):]
    return name if name in configs else None


def _apply_selected_profile(db, settings, names, report):
    """selected_profile_id is Android's selected obfuscation profile."""
    if "selected_profile_id" not in settings:
        return
    name = _config_for(settings["selected_profile_id"], names, _configs_by_name(db))
    if name is None:
        report.skip(PROFILES, "selected_profile_id")
        return
    enabled = current_obfuscation(db)[0]
    report.store(db, PROFILES, "obfuscation_config", name)
    db.set_setting("obfuscation_enabled", enabled)
    sync_obfuscation_to_engine(db)


def _web_url(value):
    """An http(s) URL, or None. It is opened in the browser after connecting."""
    url = _clean_text(value, 4096)
    if not url or len(url) > 2048:
        return None
    try:
        parsed = urlparse(url)
    except ValueError:
        return None
    return url if parsed.scheme in ("http", "https") and parsed.netloc else None


def _import_profiles(db, entries, names, report):
    service = ProfileService(db)
    configs = _configs_by_name(db)
    now = _now_millis()
    rows, used_ids = [], set()
    for entry in entries:
        if not isinstance(entry, dict):
            report.skip(PROFILES, "profiles")
            continue
        if str(entry.get("protocol", "")).lower() != ANDROID_PROTOCOL.lower():
            report.skip(PROFILES, "profiles", "unsupported")
            continue
        try:
            server_id = _clean_text(entry.get("targetServerId"), 160)
            country = _clean_text(entry.get("targetCountry"), 8)
            city = _clean_text(entry.get("targetCity"), 120)
            url = _web_url(entry.get("autoOpenUrl"))
            if entry.get("autoOpenUrl") and url is None:
                report.skip(PROFILES, "autoOpenUrl")
            port = entry.get("port")
            if type(port) is not int or not 0 <= port <= 65535:
                port = 0
            profile = service.validate({
                "name": _clean_text(entry.get("name"), 80),
                "target_type": ("server" if server_id else "city" if city and country
                                else "country" if country else "fastest"),
                "country": country, "city": city, "server_id": server_id, "port": port,
                "obfuscation_enabled": entry.get("isObfuscationEnabled") is not False,
                "awg_config": _config_for(entry.get("obfuscationProfileId"), names, configs) or STANDARD_CONFIG,
                "auto_open_url": url,
            }, check_server=False)
        except ProfileValidationError:
            report.skip(PROFILES, "profiles")
            continue
        profile_id = entry.get("id")
        if not isinstance(profile_id, str) or not _PROFILE_ID.fullmatch(profile_id) or profile_id in used_ids:
            profile_id = str(uuid.uuid4())
        used_ids.add(profile_id)
        created = _from_millis(entry.get("createdAt"), now)
        rows.append(dict(profile, id=profile_id, created_at=created, updated_at=created,
                         obfuscation_enabled=int(profile["obfuscation_enabled"])))
    if entries and not rows:
        return  # Nothing usable: keep the profiles that are there.
    db.replace_profiles(rows)
    report.applied.add(PROFILES)


# ----------------------------------------------------------------- recents

def _export_recents(db):
    exported = []
    for row in db.get_recent_connections(limit=-1):
        country = row.get("country") or ""
        try:
            # Android remembers the exit country, which differs for Secure Core.
            country = json.loads(row.get("raw_json") or "{}").get("ExitCountry") or country
        except (ValueError, AttributeError):
            pass
        exported.append({
            "serverId": row["id"],
            "serverName": row.get("name") or "",
            "city": row.get("city") or "",
            "country": country,
            "lastConnectedAt": _to_millis(row.get("last_connected")),
        })
    return exported


def _import_recents(db, entries, report):
    now = _now_millis()
    latest = {}
    for entry in entries:
        server_id = _clean_text(entry.get("serverId"), 160) if isinstance(entry, dict) else ""
        if not server_id:
            report.skip(RECENTS, "recentConnections")
            continue
        stamp = _from_millis(entry.get("lastConnectedAt"), now)
        if server_id in latest and latest[server_id]["last_connected"] >= stamp:
            continue
        latest[server_id] = {
            "id": server_id,
            "last_connected": stamp,
            "name": _clean_text(entry.get("serverName"), 120) or None,
            "country": _clean_text(entry.get("country"), 8) or None,
            "city": _clean_text(entry.get("city"), 120) or None,
        }
    if entries and not latest:
        return
    db.replace_recent_connections(list(latest.values()))
    report.applied.add(RECENTS)


# ----------------------------------------------------------- quick connect

def _export_quick_connect(db, settings):
    strategy = db.get_setting("default_connect_strategy", "best")
    server = db.get_setting("default_connect_server", "")
    if strategy == "custom" and server:
        settings["quick_connect_strategy"] = "server"
        settings["quick_connect_target_id"] = server
    else:
        settings["quick_connect_strategy"] = "recent" if strategy == "recent" else "fastest"


def _import_quick_connect(db, settings, report):
    if "quick_connect_strategy" not in settings:
        return
    strategy = settings["quick_connect_strategy"].lower()
    server = _clean_text(settings.get("quick_connect_target_id"), 160)
    if strategy == "server" and server:
        report.store(db, QUICK_CONNECT, "default_connect_server", server)
        report.store(db, QUICK_CONNECT, "default_connect_strategy", "custom")
    elif strategy in ("fastest", "recent", "server"):
        report.store(db, QUICK_CONNECT, "default_connect_strategy",
                     "recent" if strategy == "recent" else "best")
    else:
        report.skip(QUICK_CONNECT, "quick_connect_strategy", "unsupported")


# --------------------------------------------------------- split tunneling

def _platform_id():
    return platform.system().lower()


def _export_split(db, settings):
    config = split_model.load_config()
    values = {
        item_type: [item["value"] for item in config["items"]
                    if item["type"] == item_type and item.get("enabled", True)]
        for item_type in split_model.ITEM_TYPES
    }
    enabled = split_model.master_enabled(config, db)
    include = config["mode"] == split_model.MODE_INCLUDE
    # Android decides include mode by application, and desktop applications
    # cannot be carried over: switched on there, it would tunnel nothing.
    settings["split_tunneling_enabled"] = "true" if enabled and not include else "false"
    settings["split_tunneling_mode"] = config["mode"]
    settings["excluded_ips"] = json.dumps(values[split_model.TYPE_IP])
    settings["excluded_domains"] = json.dumps(values[split_model.TYPE_DOMAIN], ensure_ascii=False)
    settings["desktop_platform"] = _platform_id()
    settings["desktop_excluded_apps"] = json.dumps(values[split_model.TYPE_APP], ensure_ascii=False)
    settings["desktop_split_enabled"] = "true" if enabled else "false"


def _import_split(db, settings, report):
    keys = ("split_tunneling_enabled", "split_tunneling_mode", "excluded_apps", "excluded_ips",
            "excluded_domains", "desktop_excluded_apps", "desktop_split_enabled")
    if not any(key in settings for key in keys):
        return
    config = split_model.load_config()
    was_enabled = split_model.master_enabled(config, db)

    # Application identifiers only mean something on the system that wrote them:
    # Android package names or Windows executables match nothing on Linux.
    source = settings.get("desktop_platform")
    app_key = "desktop_excluded_apps" if source else "excluded_apps"
    lists = [(split_model.TYPE_IP, "excluded_ips"), (split_model.TYPE_DOMAIN, "excluded_domains")]
    foreign_apps = False
    if source == _platform_id():
        lists.append((split_model.TYPE_APP, app_key))
    elif app_key in settings:
        foreign_apps = bool(_json_list(settings[app_key], MAX_SPLIT_ITEMS))

    items = list(config["items"])
    for item_type, key in lists:
        if key not in settings:
            continue
        values = _json_list(settings[key], MAX_SPLIT_ITEMS)
        if values is None:
            report.skip(SPLIT, key)
            continue
        imported = []
        for value in values:
            item = split_model.normalize_item({"type": item_type, "value": value})
            if item:
                imported.append(item)
            else:
                report.skip(SPLIT, key)
        restored = {item["value"] for item in imported}
        # Entries switched off here are in no backup, so they are not replaced.
        disabled = [item for item in items if item["type"] == item_type
                    and not item.get("enabled", True) and item["value"] not in restored]
        items = [item for item in items if item["type"] != item_type] + imported + disabled

    patch = {"items": items}
    mode = settings.get("split_tunneling_mode", "").lower()
    if mode in split_model.MODES:
        patch["mode"] = mode
    config = split_model.update_config(patch, db)

    enabled_key = "desktop_split_enabled" if source else "split_tunneling_enabled"
    enabled = _bool_text(settings[enabled_key]) == "true" if enabled_key in settings else was_enabled
    if foreign_apps:
        report.skip(SPLIT, app_key, "foreign_apps")
        if enabled and config["mode"] == split_model.MODE_INCLUDE:
            # Only listed traffic uses the VPN in include mode. With the
            # applications missing it stays off, so everything is tunneled.
            enabled = False
            report.skip(SPLIT, "split_tunneling_enabled", "include_left_off")
    split_model.set_master_enabled(enabled, db)
    report.applied.add(SPLIT)


# ------------------------------------------------- port, DNS, spoof, OTA

def _export_vpn_port(db, settings):
    port = str(db.get_setting("vpn_port", "0"))
    settings["vpn_port"] = port if re.fullmatch(r"[0-9]{1,5}", port) else "0"


def _import_vpn_port(db, settings, report):
    if "vpn_port" not in settings:
        return
    text = settings["vpn_port"].strip()
    if re.fullmatch(r"[0-9]{1,5}", text) and int(text) <= 65535:
        report.store(db, VPN_PORT, "vpn_port", str(int(text)))
    else:
        report.skip(VPN_PORT, "vpn_port")


def _split_servers(text):
    return [part.strip() for part in re.split(r"[,;]", text or "") if part.strip()]


def _is_ipv4(text):
    try:
        return ipaddress.ip_address(text).version == 4
    except ValueError:
        return False


def _export_dns(db, settings):
    if db.get_setting("custom_dns") is None and db.get_setting("active_dns_profile") is None:
        return
    servers = _split_servers(current_custom_dns(db))
    # Android takes a single IPv4 resolver; the whole list travels beside it.
    settings["custom_dns"] = next((server for server in servers if _is_ipv4(server)), "")
    settings["desktop_custom_dns"] = ", ".join(servers)


def _import_dns(db, settings, report):
    raw = settings.get("desktop_custom_dns", settings.get("custom_dns"))
    if raw is None:
        return
    try:
        # A "%zone" suffix may hold any text, so scoped addresses are refused.
        servers = None if "%" in raw else [
            str(ipaddress.ip_address(server)) for server in _split_servers(raw)]
    except ValueError:
        servers = None
    if servers is None or len(servers) > MAX_DNS_SERVERS or any(map(is_denied_resolver, servers)):
        report.skip(DNS, "custom_dns")
        return
    report.store(db, DNS, "custom_dns", ", ".join(servers))
    sync_dns_to_engine(db)


def _export_spoof(db, settings):
    settings["spoof_country_enabled"] = _bool_text(db.get_setting(country_spoof.KEY_ENABLED, "false"))
    settings["spoof_country_null"] = _bool_text(db.get_setting(country_spoof.KEY_NULL, "false"))
    settings["spoof_country_code"] = country_spoof.normalize_code(
        db.get_setting(country_spoof.KEY_CODE, "")) or ""


def _import_spoof(db, settings, report):
    for source, target in (("spoof_country_enabled", country_spoof.KEY_ENABLED),
                           ("spoof_country_null", country_spoof.KEY_NULL)):
        if source in settings:
            report.store(db, SPOOF, target, _bool_text(settings[source]))
    if "spoof_country_code" in settings:
        code = country_spoof.normalize_code(settings["spoof_country_code"])
        if code is None:
            report.skip(SPOOF, "spoof_country_code")
        else:
            report.store(db, SPOOF, country_spoof.KEY_CODE, code)


def _export_ota(db, settings):
    frequency = db.get_setting("ota_check_frequency", "daily")
    if frequency in OTA_FREQUENCIES:
        settings["ota_update_frequency"] = frequency


def _import_ota(db, settings, report):
    if "ota_update_frequency" not in settings:
        return
    frequency = settings["ota_update_frequency"].lower()
    if frequency in OTA_FREQUENCIES:
        report.store(db, OTA, "ota_check_frequency", frequency)
    else:
        report.skip(OTA, "ota_update_frequency")


def _export_sentry(db, settings):
    for key, default in CONSENT_DEFAULTS.items():
        settings[key] = _bool_text(db.get_setting(key, "true" if default else "false"))


def _import_sentry(db, settings, report):
    for key in CONSENT_DEFAULTS:
        if key in settings:
            report.store(db, SENTRY, key, _bool_text(settings[key]))


# ------------------------------------------------------------------ entry

_EXPORTERS = {
    GENERAL: _export_general, OBFUSCATION: _export_obfuscation, API_BYPASS: _export_api_bypass,
    QUICK_CONNECT: _export_quick_connect, SPLIT: _export_split, VPN_PORT: _export_vpn_port,
    DNS: _export_dns, SPOOF: _export_spoof, OTA: _export_ota, SENTRY: _export_sentry,
}
_IMPORTERS = {
    QUICK_CONNECT: _import_quick_connect, SPLIT: _import_split, VPN_PORT: _import_vpn_port,
    DNS: _import_dns, SPOOF: _import_spoof, OTA: _import_ota, SENTRY: _import_sentry,
}


def _selection(categories):
    if not isinstance(categories, (list, tuple)) or not categories:
        raise BackupError("Select at least one category")
    if any(category not in CATEGORIES for category in categories):
        raise BackupError("Unknown backup category")
    return set(categories)


def export_backup(db, categories):
    """The backup file for the chosen categories, as JSON text."""
    selected = _selection(categories)
    settings = {}
    for category in CATEGORIES:
        if category in selected and category in _EXPORTERS:
            _EXPORTERS[category](db, settings)
    if PROFILES in selected:
        chosen = _obfuscation_id(_selected_config(db, _configs_by_name(db)))
        # Android would not find a custom profile that is not in the file.
        if chosen == ANDROID_STANDARD_ID or OBFUSCATION in selected:
            settings["selected_profile_id"] = chosen
    return json.dumps({
        "version": FORMAT_VERSION,
        "timestamp": _now_millis(),
        "settings": settings or None,
        "profiles": _export_profiles(db) if PROFILES in selected else None,
        "recentConnections": _export_recents(db) if RECENTS in selected else None,
    }, indent=4, ensure_ascii=False)


def _load(content):
    """Parse and check the overall shape before anything is written."""
    if not isinstance(content, str) or len(content) > MAX_CONTENT_BYTES:
        raise BackupError("The backup file is missing or too large")
    try:
        data = json.loads(content.lstrip("\ufeff"))
    except (ValueError, RecursionError):
        raise BackupError("This file is not a settings backup") from None
    if not isinstance(data, dict) or not {"version", "settings", "profiles", "recentConnections"} & set(data):
        raise BackupError("This file is not a settings backup")
    settings = data.get("settings")
    settings = {} if settings is None else settings
    if not isinstance(settings, dict):
        raise BackupError("This file is not a settings backup")
    for key, limit in (("profiles", MAX_PROFILES), ("recentConnections", MAX_RECENTS)):
        entries = data.get(key)
        if entries is not None and (not isinstance(entries, list) or len(entries) > limit):
            raise BackupError("This file is not a settings backup")
    strings = {key: value for key, value in settings.items()
               if isinstance(value, str) and _is_encodable(value)}
    return strings, data.get("profiles"), data.get("recentConnections")


def import_backup(db, content, categories, imported_config_name=None):
    """Restore the chosen categories.

    Returns {"applied": [category], "skipped": [{category, item, reason}]}.
    Applying the stored values to a running tunnel is left to the caller.
    """
    selected = _selection(categories)
    settings, profiles, recents = _load(content)
    report = _Report()
    imported_name = _clean_text(imported_config_name, 80) or "imported"

    if GENERAL in selected:
        _import_general(db, settings, report)
    names, replaced = None, set()
    if OBFUSCATION in selected:
        names, replaced = _import_obfuscation(db, settings, report, imported_name)
    if API_BYPASS in selected:
        _import_api_bypass(db, settings, report)
    if PROFILES in selected:
        if names is None:
            names = _matching_config_names(db, settings)
        if OBFUSCATION not in selected:
            _apply_selected_profile(db, settings, names, report)
        if profiles is not None:
            _import_profiles(db, profiles, names, report)
    _drop_replaced_configs(db, replaced)
    if RECENTS in selected and recents is not None:
        _import_recents(db, recents, report)
    for category in CATEGORIES:
        if category in selected and category in _IMPORTERS:
            _IMPORTERS[category](db, settings, report)

    return {
        "applied": [category for category in CATEGORIES if category in report.applied],
        "skipped": report.skipped,
    }
