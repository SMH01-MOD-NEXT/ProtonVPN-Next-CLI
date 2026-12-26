"""AmneziaWG settings for the Proton endpoint behind a proxy chain (ChainAwgSettings.kt).

They are kept apart from the direct AmneziaWG mode: own values, tuning mode, selected configuration and saved
configurations. proxy_chain_ignore_awg (on by default) keeps the endpoint plain WireGuard.

The parameters end up line by line in the configuration of the engine, which runs as root, so everything that
is stored here is checked.
"""

import json

from . import proxy_chain
from .awg import get_vpn_next_default

KEY_IGNORE = "proxy_chain_ignore_awg"
KEY_SETTINGS = "proxy_chain_awg"
STANDARD_CONFIG = "vpn-next-default"

MAX_CONFIGS = 200
MAX_NAME_LENGTH = 80
MAX_PARAMS_LENGTH = 64 * 1024


def standard_params() -> str:
    return ", ".join(f"{key}={value}" for key, value in get_vpn_next_default().items() if value != "")


def defaults() -> dict:
    return {
        "advanced_mode": False,
        "selected": STANDARD_CONFIG,
        "params": standard_params(),
        "junk_level": 0,
        "configs": [],
    }


def _params(value):
    if not isinstance(value, str) or len(value) > MAX_PARAMS_LENGTH or not value.isprintable():
        return None
    return value


def _junk_level(value):
    return value if type(value) is int and value in (0, 1, 2, 3) else 3


def _config(entry):
    if not isinstance(entry, dict):
        return None
    name = entry.get("name")
    params = _params(entry.get("params"))
    if not isinstance(name, str) or not name.strip() or len(name) > MAX_NAME_LENGTH or not name.isprintable():
        return None
    if params is None:
        return None
    return {"name": name, "params": params, "junk_level": _junk_level(entry.get("junk_level"))}


def normalize(data):
    """The stored form of the settings, or None when they are not valid."""
    if not isinstance(data, dict):
        return None
    entries = data.get("configs", [])
    if not isinstance(entries, list) or len(entries) > MAX_CONFIGS:
        return None
    configs, names = [], {STANDARD_CONFIG}
    for entry in entries:
        config = _config(entry)
        if config is None or config["name"] in names:
            return None
        names.add(config["name"])
        configs.append(config)
    params = _params(data.get("params"))
    selected = data.get("selected")
    if params is None or not isinstance(selected, str) or selected not in names:
        return None
    return {
        "advanced_mode": data.get("advanced_mode") is True,
        "selected": selected,
        "params": params,
        "junk_level": _junk_level(data.get("junk_level")),
        "configs": configs,
    }


def load(db) -> dict:
    """Missing or unreadable data falls back to the standard configuration."""
    try:
        data = json.loads(db.get_setting(KEY_SETTINGS, "") or "")
    except (ValueError, RecursionError):
        data = None
    return normalize(data) or defaults()


def save(db, data) -> bool:
    settings = normalize(data)
    if settings is None:
        return False
    db.set_setting(KEY_SETTINGS, json.dumps(settings, ensure_ascii=False))
    return True


def endpoint_uses_awg(db) -> bool:
    return proxy_chain.is_enabled(db) and db.get_setting(KEY_IGNORE, "true") == "false"
