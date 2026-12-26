"""Turns a request into a reviewable proposal (AiManager.kt, AiProposal.kt).

Nothing here changes the app. A proposal is only carried out after the user approves
it, see actions.py. The model's answer is untrusted input and is validated as such.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from pvpn_cli import ip_rotation, netshield
from pvpn_cli.ai import client, providers
from pvpn_cli.engine_settings import current_custom_dns, current_obfuscation
from pvpn_cli.profiles import ProfileService

MAX_ACTIONS = 50
DESTRUCTIVE_ACTIONS = frozenset({"delete_profile", "disconnect", "reset_settings"})

# AppTheme names of the Android app -> gui_theme values of the desktop app.
THEMES = {
    "SYSTEM": "system", "LIGHT": "Light", "DARK": "Dark", "AMOLED": "Amoled",
    "GOLD_LIGHT": "GoldLight", "GOLD_DARK": "GoldDark", "GOLD_AMOLED": "GoldAmoled",
    "SURFSHARK": "Surfshark", "NORD": "Nord", "IPVANISH": "IPVanish", "PUREVPN": "PureVPN",
    "MULLVAD": "Mullvad", "WINDSCRIBE": "Windscribe", "NOTHING": "Nothing",
}

SYSTEM_PROMPT = """\
You are the in-app configuration assistant for Proton VPN-Next on desktop.
Convert the user's request into a REVIEWABLE proposal. Never claim an action was already executed.
Return JSON only in this exact top-level shape:
{"title":"Short title","summary":"One concise sentence","actions":[{...}]}

Supported actions:
- {"action":"create_profile","name":String,"serverId":String?,"city":String?,"country":String?,"port":Int?,"obfuscationEnabled":Boolean?,"obfuscationProfileId":String?,"connectAndGoUrl":String?}
- {"action":"update_profile","profileId":String?,"profileName":String?, plus any create_profile fields to change}
- {"action":"delete_profile","profileId":String?,"profileName":String?}
- {"action":"set_setting","key":String,"value":Any}
- {"action":"set_obfuscation","enabled":Boolean,"advanced":Boolean?,"profileId":String?,"params":Object?}
- {"action":"set_awg_params", any AmneziaWG fields: jc,jmin,jmax,s1,s2,s3,s4,h1-h4,i1-i5,junkLevel}
- {"action":"refresh_servers"} (refreshes both country/server list and loads)
- {"action":"connect","serverName":String?,"city":String?,"country":String?}
- {"action":"disconnect"}
- {"action":"set_split_tunneling","enabled":Boolean,"mode":"exclude"|"include"}
- {"action":"add_split_tunneling_app","packageName":String}
- {"action":"remove_split_tunneling_app","packageName":String}
- {"action":"refresh_certificate"}, {"action":"refresh_session"}, {"action":"set_certificate_type","type":"temporary"|"extended"}

set_setting keys:
auto_connect, notifications, kill_switch, allow_lan, reconnect_hint, vpn_port, custom_dns,
split_tunneling_enabled, split_tunneling_mode, server_load_display, theme, netshield,
ip_rotation_enabled, ip_rotation_interval (5|15|30|60), ip_rotation_keep_country,
obfuscation_enabled, obfuscation_advanced, proxy_chain_enabled, proxy_chain_config,
api_bypass_enabled, api_bypass_strategy, spoof_country_enabled, spoof_country_null,
spoof_country_code, traffic_stats, connection_verification_mode (disabled|handshake|balanced|aggressive),
connection_verification_required, connection_preflight_required, connection_failure_detection,
connection_auto_reconnect, handshake_timeout (3..30 seconds).

Rules:
1. Only manage this app and VPN connections. Use {"action":"set_setting","key":"unsupported","value":"reason"} only when a request is app-related but unavailable.
2. Use profile IDs from context when editing/deleting. If only a unique profile name exists, profileName is acceptable.
3. For create_profile and update_profile, always return a complete preview: name, protocol, country, city, serverId, serverName, port, obfuscationEnabled, obfuscationProfileId, obfuscationProfileName, and connectAndGoUrl. Use null for deliberately automatic/disabled values. Never omit these fields.
4. Use country ISO codes when possible. Port 0 means automatic. If serverId/serverName are null, the profile uses the fastest matching server.
5. For a request to refresh load or countries, use refresh_servers.
6. Keep titles and summaries in the user's language.
7. An obfuscation profile is identified by its name. packageName is an executable name taken from the running applications, or an absolute path the user gave.
"""


class AssistantError(Exception):
    def __init__(self, code: str, **params: Any):
        super().__init__(code)
        self.code = code
        self.params = params


# ------------------------------------------------------------------ context

def exit_country(server: Dict[str, Any]) -> str:
    """The country the traffic leaves from. The country column holds the entry country, which
    differs for Secure Core servers."""
    try:
        exit_code = json.loads(server.get("raw_json") or "{}").get("ExitCountry")
    except (ValueError, AttributeError):
        exit_code = None
    return str(exit_code or server.get("country") or "").upper()

def _running_applications() -> List[str]:
    """Executable names only: paths and user names stay on this machine."""
    from pvpn_cli.split import manager as split_manager

    try:
        processes = split_manager.list_processes()
    except OSError:
        return []
    return list(dict.fromkeys(p["name"] for p in processes if p.get("name")))


def build_context(db) -> str:
    """What the model is told about this installation."""
    servers = db.get_all_servers()
    server_names = {server["id"]: server["name"] for server in servers}
    profiles = "; ".join(
        f"{p['name']}[id={p['id']}, country={p['country']}, city={p['city']}, "
        f"server={server_names.get(p['server_id'], p['server_id'])}, port={p['port']}, "
        f"obfuscation={str(p['obfuscation_enabled']).lower()}]"
        for p in ProfileService(db).list_profiles()
    ) or "none"

    loads: Dict[str, List[int]] = {}
    for server in servers:
        loads.setdefault(exit_country(server), []).append(int(server.get("load") or 0))
    countries = ", ".join(
        f"{code}({len(values)}, avgLoad={sum(values) // len(values)})"
        for code, values in sorted(loads.items())
    ) or "none"

    theme = db.get_setting("gui_theme", "system")
    theme = next((android for android, desktop in THEMES.items() if desktop == theme), theme)
    shield = netshield.current_level(db).upper() if netshield.is_enabled(db) else "DISABLED"
    rotation = db.get_setting(ip_rotation.KEY_ENABLED, "false")
    interval = db.get_setting(ip_rotation.KEY_INTERVAL, str(ip_rotation.DEFAULT_INTERVAL_MINUTES))
    obfuscation_profiles = ", ".join(c["name"] for c in db.get_awg_configs()) or "none"
    return (
        f"Profiles: {profiles}\n"
        f"Countries and current loads: {countries}\n"
        f"Current settings: port={db.get_setting('vpn_port', '0')}, "
        f"DNS={current_custom_dns(db) or 'default'}, theme={theme}, NetShield={shield}, "
        f"obfuscation={current_obfuscation(db)[0]}, IP rotation={rotation} every {interval} min.\n"
        f"Obfuscation profiles: {obfuscation_profiles}"
    )


def system_prompt(db) -> str:
    applications = ", ".join(_running_applications()) or "none"
    return (f"{SYSTEM_PROMPT}\nCurrent app context:\n{build_context(db)}\n\n"
            f"Running applications:\n{applications}")


# ------------------------------------------------------------------ proposals

def _text(item: Dict[str, Any], key: str) -> str:
    value = item.get(key)
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value) if isinstance(value, (str, int, float)) else ""


def _optional(item: Dict[str, Any], key: str) -> Optional[str]:
    return _text(item, key).strip() or None


def _profile_preview(item: Dict[str, Any]) -> Dict[str, Any]:
    try:
        port = int(_text(item, "port"))
    except ValueError:
        port = 0
    return {
        "name": _optional(item, "name") or _optional(item, "profileName"),
        "protocol": _optional(item, "protocol") or "AmneziaWG",
        "country": _optional(item, "country"),
        "city": _optional(item, "city"),
        "serverId": _optional(item, "serverId"),
        "serverName": _optional(item, "serverName"),
        "port": port,
        "obfuscationEnabled": _text(item, "obfuscationEnabled").lower() == "true",
        "obfuscationProfileId": _optional(item, "obfuscationProfileId"),
        "obfuscationProfileName": _optional(item, "obfuscationProfileName"),
        "connectAndGoUrl": _optional(item, "connectAndGoUrl"),
    }


def parse_proposal(raw: str) -> Dict[str, Any]:
    """Validates the model's answer. Titles and summaries it left out stay None, so the GUI
    can build them in the interface language."""
    text = raw.strip()
    for fence in ("```json", "```"):
        if text.startswith(fence):
            text = text[len(fence):]
    if text.endswith("```"):
        text = text[:-3]
    try:
        root = json.loads(text.strip())
    except (ValueError, RecursionError):
        raise AssistantError("invalid_proposal") from None

    if isinstance(root, list):
        items = root
    elif isinstance(root, dict):
        items = root["actions"] if isinstance(root.get("actions"), list) else [root]
    else:
        raise AssistantError("invalid_proposal")
    if not items or len(items) > MAX_ACTIONS:
        raise AssistantError("invalid_proposal")

    actions = []
    for item in items:
        kind = item.get("action") if isinstance(item, dict) else None
        if not isinstance(kind, str) or not kind:
            raise AssistantError("invalid_proposal")
        actions.append({
            "type": kind,
            "payload": item,
            "destructive": kind in DESTRUCTIVE_ACTIONS,
            "profile": _profile_preview(item) if kind in ("create_profile", "update_profile") else None,
        })

    top = root if isinstance(root, dict) else {}
    return {"title": _optional(top, "title"), "summary": _optional(top, "summary"), "actions": actions}


def refinement_prompt(query: str, current: Dict[str, Any]) -> str:
    context = json.dumps({
        "title": current.get("title"),
        "summary": current.get("summary"),
        "actions": [a.get("payload") for a in current.get("actions") or [] if isinstance(a, dict)],
    }, ensure_ascii=False)
    return (f"Current proposal: {context}\n"
            f"User requested this change to the proposal: {query}\n"
            "Return a complete replacement proposal, not a partial patch.")


def propose(db, query: str, current: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    if db.get_setting("ai_enabled", "false") != "true":
        raise AssistantError("disabled")
    api_key = db.get_setting(providers.KEY_API_KEY, "")
    if not api_key.strip():
        raise AssistantError("no_api_key")
    provider = providers.selected(db)
    model = providers.selected_model(db, provider)
    if not model:
        raise AssistantError("no_model")
    use_bypass = db.get_setting(providers.KEY_BYPASS, "true") == "true"
    user_prompt = refinement_prompt(query, current) if current else query
    try:
        answer = client.query(db, provider, model, api_key, system_prompt(db), user_prompt, use_bypass)
    except client.AiRequestError as exc:
        print(f"[WARNING] AI request failed: {exc}", flush=True)
        raise AssistantError("no_response", detail=str(exc)) from None
    return parse_proposal(answer)
