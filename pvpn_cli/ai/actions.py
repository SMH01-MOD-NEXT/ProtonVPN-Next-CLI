"""Carries out an approved proposal (AiActionExecutor.kt).

An action is not applied here. It is translated into requests to the existing API, which
the GUI sends one after another. That way every change gets the same validation, side
effects and administrator prompt as the matching settings screen, and a prompt repeats only
the request that needed it. The model chooses neither methods nor paths.

Each action is planned right before it runs, so it sees what the previous ones changed.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from pvpn_cli import api_bypass, backup, connection_health, ip_rotation, netshield, proxy_chain
from pvpn_cli.ai.assistant import THEMES, AssistantError, exit_country
from pvpn_cli.engine_settings import current_obfuscation
from pvpn_cli.profiles import ProfileService
from pvpn_cli.awg import AWG_EXTRA_FIELDS
from pvpn_cli.split import model as split_model
from pvpn_cli.vpn import ProtonVpnApi

STANDARD_AWG_CONFIG = "vpn-next-default"
# Field names of the assistant for the AmneziaWG settings beyond the classic ones (AiActionExecutor.kt).
AWG_EXTRA_ITEMS = {**AWG_EXTRA_FIELDS, "persistentkeepalive": "persistentKeepalive"}
COUNTRY_NAMES = {
    "NETHERLANDS": "NL", "НИДЕРЛАНДЫ": "NL", "HOLLAND": "NL",
    "USA": "US", "США": "US", "AMERICA": "US",
    "GERMANY": "DE", "ГЕРМАНИЯ": "DE", "JAPAN": "JP", "ЯПОНИЯ": "JP",
    "SWITZERLAND": "CH", "ШВЕЙЦАРИЯ": "CH", "UK": "GB",
    "UNITED KINGDOM": "GB", "ВЕЛИКОБРИТАНИЯ": "GB", "FRANCE": "FR",
    "ФРАНЦИЯ": "FR", "RUSSIA": "RU", "РОССИЯ": "RU", "UKRAINE": "UA", "УКРАИНА": "UA",
}
# set_setting key -> settings key of an on/off value.
BOOLEAN_SETTINGS = {
    "auto_connect": "auto_connect",
    "notifications": "notifications_enabled",
    "kill_switch": "kill_switch",
    "allow_lan": "allow_lan",
    "reconnect_hint": "reconnect_hint",
    "ip_rotation_enabled": ip_rotation.KEY_ENABLED,
    "ip_rotation_keep_country": ip_rotation.KEY_KEEP_COUNTRY,
    "obfuscation_enabled": "obfuscation_enabled",
    "obfuscation_advanced": "obfuscation_advanced_mode",
    "spoof_country_enabled": "spoof_country",
    "spoof_country_null": "spoof_country_null",
    "traffic_stats": "traffic_stats_enabled",
    **{key: key for key in connection_health.BEHAVIOR_DEFAULTS},
}
RECONNECT_SETTINGS = frozenset({"allow_lan", "custom_dns", "vpn_port", "obfuscation_enabled",
                                "obfuscation_config"})


class _Plan:
    def __init__(self):
        self.steps: List[Dict[str, Any]] = []
        self.warnings: List[Dict[str, Any]] = []

    def post(self, path: str, body: Optional[Dict[str, Any]] = None, reconnect: bool = False):
        self.steps.append({"method": "POST", "path": path, "body": body or {}, "reconnect": reconnect})

    def settings(self, **values: str):
        self.post("/api/settings", values, reconnect=bool(RECONNECT_SETTINGS & values.keys()))


# ------------------------------------------------------------------ values

def _text(value: Any) -> str:
    return "" if value is None else str(value).strip()


def _boolean(value: Any) -> bool:
    if isinstance(value, (bool, int, float)):
        return bool(value)
    return _text(value).lower() in ("true", "1")


def _flag(value: Any) -> str:
    return "true" if _boolean(value) else "false"


def _integer(value: Any, key: str, low: int, high: int) -> int:
    try:
        number = int(_text(value))
    except ValueError:
        raise AssistantError("invalid_value", key=key) from None
    if not low <= number <= high:
        raise AssistantError("invalid_value", key=key)
    return number


def country_code(name: str) -> str:
    return COUNTRY_NAMES.get(name.strip().upper(), name.strip().upper())


def _require_session(db) -> None:
    session = db.get_session()
    if not session or not session.get("access_token"):
        raise AssistantError("no_session")


# ------------------------------------------------------------------ servers

def _english_city(server: Dict[str, Any]) -> str:
    try:
        return str(json.loads(server.get("raw_json") or "{}").get("City") or "")
    except (ValueError, AttributeError):
        return ""


def _in_city(server: Dict[str, Any], city: str) -> bool:
    wanted = city.casefold()
    return wanted in ((server.get("city") or "").casefold(), _english_city(server).casefold())


def _find_server(servers, name_or_id: str) -> Optional[Dict[str, Any]]:
    wanted = name_or_id.casefold()
    return next((s for s in servers
                 if wanted in (str(s["id"]).casefold(), str(s["name"]).casefold())), None)


def _connect(db, item: Dict[str, Any], plan: _Plan) -> None:
    servers = db.get_all_servers()
    if not servers:
        raise AssistantError("server_list_empty")
    _require_session(db)
    name, city, country = (_text(item.get(k)) for k in ("serverName", "city", "country"))
    if name:
        target = _find_server(servers, name)
    else:
        max_tier = ProtonVpnApi().get_max_tier()
        allowed = [s for s in servers if int(s.get("tier") or 0) <= max_tier]
        if city:
            allowed = [s for s in allowed if _in_city(s, city)]
        elif country:
            code = country_code(country)
            allowed = [s for s in allowed if exit_country(s) == code]
        target = min(allowed, key=lambda s: int(s.get("load") or 0), default=None)
    if target is None:
        raise AssistantError("location_not_found")
    plan.post("/api/vpn/connect", {"server": target["id"]})


# ------------------------------------------------------------------ profiles

def _find_profile(db, item: Dict[str, Any]) -> Dict[str, Any]:
    service = ProfileService(db)
    profile_id = _text(item.get("profileId"))
    found = service.get_profile(profile_id) if profile_id else None
    if not found:
        name = (_text(item.get("profileName")) or _text(item.get("name"))).casefold()
        matches = [p for p in service.list_profiles() if p["name"].casefold() == name]
        found = matches[0] if len(matches) == 1 else None
    if not found:
        raise AssistantError("profile_not_found")
    return found


def _profile_body(db, item: Dict[str, Any], existing: Optional[Dict[str, Any]],
                  default_name: str) -> Dict[str, Any]:
    """Desktop profile fields from an action. Fields the action leaves out keep their
    value; an explicit null clears them."""
    old = existing or {}
    old_target = old.get("target_type", "fastest")
    servers = db.get_all_servers()

    server_id = old.get("server_id") if old_target == "server" else None
    if "serverId" in item or "serverName" in item:
        wanted = _text(item.get("serverId")) or _text(item.get("serverName"))
        match = _find_server(servers, wanted) if wanted else None
        server_id = match["id"] if match else wanted or None
    country = old.get("country")
    if "country" in item:
        country = country_code(_text(item["country"])) if _text(item["country"]) else None
    city = old.get("city")
    if "city" in item:
        city = _text(item["city"]) or None

    if server_id:
        target_type = "server"
    elif city:
        target_type = "city"
        # Profiles store the city as the server list names it (localized).
        match = next((s for s in servers if _in_city(s, city)
                      and (not country or s.get("country") == country)), None)
        if match:
            country, city = match["country"], match["city"]
    else:
        target_type = "country" if country else "fastest"

    awg_config = old.get("awg_config") or STANDARD_AWG_CONFIG
    if "obfuscationProfileId" in item:
        wanted = _text(item["obfuscationProfileId"])
        awg_config = wanted if wanted in _configs(db) else STANDARD_AWG_CONFIG
    url = old.get("auto_open_url") or ""
    if "connectAndGoUrl" in item:
        url = _text(item["connectAndGoUrl"])
    return {
        "name": _text(item.get("name")) or old.get("name") or default_name,
        "target_type": target_type,
        "country": country or "",
        "city": city or "",
        "server_id": server_id or "",
        "protocol": "amneziawg",
        "port": (_integer(item["port"] or 0, "port", 0, 65535) if "port" in item
                 else old.get("port", 0)),
        "obfuscation_enabled": (_boolean(item["obfuscationEnabled"]) if "obfuscationEnabled" in item
                                else old.get("obfuscation_enabled", False)),
        "awg_config": awg_config,
        "auto_open_url": url,
    }


# ------------------------------------------------------------------ obfuscation

def _is_built_in_config(name: str) -> bool:
    return name == STANDARD_AWG_CONFIG or name.startswith("preset-")


def _configs(db) -> Dict[str, Dict[str, Any]]:
    # Not get_awg_config(): it reads an all-digit name as a row id.
    return {config["name"]: config for config in db.get_awg_configs()}


def _awg_params(db, item: Dict[str, Any], selected: str, new_name: str, plan: _Plan) -> str:
    """Plans the parameter changes and returns the name of the configuration holding them.

    Built-in configurations are never edited: the changes then go into a new one.
    """
    configs = _configs(db)
    current = configs.get(selected)
    params = backup.stored_params(current["params"] if current else STANDARD_AWG_CONFIG)
    for key in backup.AWG_PARAM_KEYS:
        value = item.get(AWG_EXTRA_ITEMS.get(key, key))
        clearable = key in backup.AWG_SIGNATURE_KEYS + backup.AWG_EXTRA_KEYS
        if value is None or (value == "" and not clearable):
            continue
        checked = "" if value == "" and key in backup.AWG_EXTRA_KEYS else backup.awg_value(key, value)
        if checked is None:
            raise AssistantError("invalid_value", key=key)
        params[key] = checked

    name = selected
    if not current or _is_built_in_config(selected):
        name, number = new_name, 2
        while name in configs or _is_built_in_config(name):
            name, number = f"{new_name} {number}", number + 1
    level = item.get("junkLevel")
    if level not in (0, 1, 2, 3):
        level = current.get("junk_level", 3) if current and name == selected else 3
    plan.post("/api/awg", {"name": name, "params": backup.serialize_params(params),
                           "junk_level": level}, reconnect=True)
    return name


def _leave_proxy_chain(db, plan: _Plan) -> None:
    """The chain and AmneziaWG obfuscation exclude each other, as on the obfuscation screen."""
    if proxy_chain.is_enabled(db):
        plan.post("/api/settings/proxy-chain", {"enabled": False}, reconnect=True)


def _set_awg(db, item: Dict[str, Any], options: Dict[str, str], plan: _Plan) -> None:
    selected = current_obfuscation(db)[1]
    name = _awg_params(db, item, selected, options["awg_config_name"], plan)
    if name != selected:
        plan.settings(obfuscation_config=name)


def _set_obfuscation(db, item: Dict[str, Any], options: Dict[str, str], plan: _Plan) -> None:
    values = {"obfuscation_enabled": _flag(item.get("enabled"))}
    if item.get("advanced") is not None:
        values["obfuscation_advanced_mode"] = _flag(item["advanced"])
    current = current_obfuscation(db)[1]
    selected = _text(item.get("profileId")) or current
    if selected != current and selected not in _configs(db):
        raise AssistantError("obfuscation_profile_not_found", name=selected)
    if isinstance(item.get("params"), dict):
        selected = _awg_params(db, item["params"], selected, options["awg_config_name"], plan)
    if selected != current:
        values["obfuscation_config"] = selected
    if _boolean(item.get("enabled")):
        _leave_proxy_chain(db, plan)
    plan.settings(**values)


# ------------------------------------------------------------------ settings

def _theme(value: Any, plan: _Plan) -> None:
    wanted = _text(value).upper().replace("_", "")
    theme = next((desktop for desktop in THEMES.values() if desktop.upper() == wanted), None)
    if theme is None:
        raise AssistantError("unknown_theme", value=_text(value))
    # The GUI owns the applied theme, so it also saves it.
    plan.steps.append({"client": "theme", "value": theme})


def _netshield(value: Any, plan: _Plan) -> None:
    level = _text(value).lower()
    if level == "disabled":
        plan.post("/api/netshield", {"enabled": "false"}, reconnect=True)
    elif level in netshield.LEVELS:
        plan.post("/api/netshield", {"level": level, "enabled": "true"}, reconnect=True)
    else:
        raise AssistantError("unknown_netshield", value=_text(value))


def _split(body: Dict[str, Any], plan: _Plan) -> None:
    mode = body.get("mode")
    if mode is not None and mode not in ("exclude", "include"):
        raise AssistantError("invalid_value", key="mode")
    plan.post("/api/settings/split", body, reconnect=True)


def _split_app(item: Dict[str, Any], add: bool, plan: _Plan) -> None:
    try:
        value = split_model.normalize_app(_text(item.get("packageName")))
    except split_model.SplitConfigError:
        raise AssistantError("invalid_value", key="packageName") from None
    items = split_model.load_config().get("items", [])
    others = [i for i in items if not (i.get("type") == "app" and i.get("value") == value)]
    if add:
        others.append({"type": "app", "value": value, "enabled": True})
    _split({"items": others}, plan)


def _proxy_chain_enabled(value: Any, plan: _Plan) -> None:
    enabled = _boolean(value)
    plan.post("/api/settings/proxy-chain", {"enabled": enabled}, reconnect=True)
    if enabled:  # setProxyChainEnabled: the chain replaces AmneziaWG obfuscation.
        plan.settings(obfuscation_enabled="false")


def _set_setting(db, item: Dict[str, Any], plan: _Plan) -> None:
    key = _text(item.get("key")).lower()
    value = item.get("value")
    known = key in BOOLEAN_SETTINGS or key in (
        "vpn_port", "custom_dns", "split_tunneling_enabled", "split_tunneling_mode",
        "server_load_display", "theme", "netshield", "ip_rotation_interval", "proxy_chain_enabled",
        "proxy_chain_config", "api_bypass_enabled", "api_bypass_strategy", "spoof_country_code",
        "connection_verification_mode", "handshake_timeout")
    if not known:
        raise AssistantError("unsupported_setting", key=key)
    if value is None:  # A missing value must not read as "off".
        raise AssistantError("invalid_value", key=key)

    if key in BOOLEAN_SETTINGS:
        if key == "obfuscation_enabled" and _boolean(value):
            _leave_proxy_chain(db, plan)
        plan.settings(**{BOOLEAN_SETTINGS[key]: _flag(value)})
    elif key == "vpn_port":
        plan.settings(vpn_port=str(_integer(value, key, 0, 65535)))
    elif key == "custom_dns":
        plan.settings(custom_dns=_text(value))
    elif key == "split_tunneling_enabled":
        _split({"enabled": _boolean(value)}, plan)
    elif key == "split_tunneling_mode":
        _split({"mode": _text(value).lower()}, plan)
    elif key == "server_load_display":
        mode = _text(value).lower()
        if mode not in ("all", "line", "percent", "hidden"):
            raise AssistantError("invalid_value", key=key)
        plan.settings(server_load_display_mode=mode)
    elif key == "theme":
        _theme(value, plan)
    elif key == "netshield":
        _netshield(value, plan)
    elif key == "ip_rotation_interval":
        minutes = _integer(value, key, 1, 1440)
        if str(minutes) not in {str(choice) for choice in ip_rotation.INTERVAL_CHOICES}:
            raise AssistantError("invalid_value", key=key)
        plan.settings(**{ip_rotation.KEY_INTERVAL: str(minutes)})
    elif key == "proxy_chain_enabled":
        _proxy_chain_enabled(value, plan)
    elif key == "proxy_chain_config":
        hops = [line.strip() for line in _text(value).splitlines() if line.strip()]
        plan.post("/api/settings/proxy-chain", {"hops": hops}, reconnect=True)
    elif key == "api_bypass_enabled":
        plan.post("/api/settings/bypass", {"enabled": _boolean(value)})
    elif key == "api_bypass_strategy":
        # Choosing a strategy switches the bypass on in the API; keep the current switch.
        plan.post("/api/settings/bypass",
                  {"strategy": _text(value).lower(), "enabled": api_bypass.is_enabled(db)})
    elif key == "spoof_country_code":
        plan.settings(spoof_country_code=_text(value).upper())
    elif key == "connection_verification_mode":
        mode = _text(value).lower()
        if mode not in ("disabled", "handshake", "relaxed", "balanced", "aggressive"):
            raise AssistantError("invalid_value", key=key)
        plan.settings(connection_verification_mode="handshake" if mode == "relaxed" else mode)
    else:  # handshake_timeout
        plan.settings(handshake_timeout_seconds=str(_integer(value, key, 3, 30)))


# ------------------------------------------------------------------ actions

def plan_action(db, item: Dict[str, Any], locale: str = "", awg_config_name: str = "",
                profile_name: str = "") -> Dict[str, Any]:
    """The requests that carry out one action of a proposal.

    awg_config_name and profile_name are the localized names for things the action creates.
    """
    options = {"awg_config_name": awg_config_name.strip()[:80] or "AI",
               "profile_name": profile_name.strip()[:80] or "AI Profile"}
    plan = _Plan()
    action = _text(item.get("action"))

    if action == "set_setting":
        _set_setting(db, item, plan)
    elif action == "set_vpn_port":
        plan.settings(vpn_port=str(_integer(item.get("value"), "vpn_port", 0, 65535)))
    elif action == "set_kill_switch":
        _set_setting(db, {"key": "kill_switch", "value": item.get("enabled")}, plan)
    elif action == "set_dns":
        _set_setting(db, {"key": "custom_dns", "value": item.get("value")}, plan)
    elif action == "set_theme":
        _theme(item.get("value"), plan)
    elif action == "set_netshield":
        _netshield(item.get("value"), plan)
    elif action == "set_split_tunneling":
        _split({"enabled": _boolean(item.get("enabled")),
                "mode": _text(item.get("mode")).lower() or "exclude"}, plan)
    elif action in ("add_split_tunneling_app", "remove_split_tunneling_app"):
        _split_app(item, action.startswith("add_"), plan)
    elif action == "set_obfuscation":
        _set_obfuscation(db, item, options, plan)
    elif action == "set_awg_params":
        _set_awg(db, item, options, plan)
    elif action == "connect":
        _connect(db, item, plan)
    elif action == "disconnect":
        plan.post("/api/vpn/disconnect")
    elif action == "refresh_servers":
        _require_session(db)
        plan.post("/api/servers/fetch", {"locale": locale} if locale else {})
        # Android refreshes the list together with the loads.
        plan.post("/api/servers/loads")
    elif action == "refresh_certificate":
        _require_session(db)
        plan.post("/api/cert/register")
    elif action == "refresh_session":
        _require_session(db)
        plan.post("/api/ai/refresh-session")
    elif action == "set_certificate_type":
        kind = _text(item.get("type")).lower()
        if kind not in ("temporary", "extended"):
            raise AssistantError("invalid_value", key="type")
        _require_session(db)
        plan.settings(extended_cert="true" if kind == "extended" else "false")
        plan.post("/api/cert/register")
    elif action == "create_profile":
        plan.post("/api/profiles", _profile_body(db, item, None, options["profile_name"]))
    elif action == "update_profile":
        existing = _find_profile(db, item)
        plan.post(f"/api/profiles/{existing['id']}",
                  _profile_body(db, item, existing, options["profile_name"]))
    elif action == "delete_profile":
        existing = _find_profile(db, item)
        plan.steps.append({"method": "DELETE", "path": f"/api/profiles/{existing['id']}",
                           "body": {}, "reconnect": False})
    else:
        raise AssistantError("unknown_action", action=action)
    return {"steps": plan.steps, "warnings": plan.warnings}
