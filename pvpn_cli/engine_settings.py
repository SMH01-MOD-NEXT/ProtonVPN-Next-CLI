"""Bridges between the settings the GUI stores and what `connect` reads.

Shared by the REST API and the settings backup, so both apply a value the same
way.
"""

import ipaddress
import json

PREDEFINED_DNS = {
    "cloudflare": "1.1.1.1, 1.0.0.1",
    "adguard": "94.140.14.14, 94.140.15.15",
    "google": "8.8.8.8, 8.8.4.4",
    "proton": "10.2.0.1",
}

# Profile holding the server list typed into the GUI DNS screen.
GUI_DNS_PROFILE = "gui-custom"

# DnsProviders.kt: resolvers under RU jurisdiction are never accepted, not even
# from a restored backup, because they answer with national filtering results.
DENIED_RESOLVERS = frozenset({
    # Yandex.DNS
    "77.88.8.8", "77.88.8.1", "77.88.8.88", "77.88.8.2", "77.88.8.7", "77.88.8.3",
    # SkyDNS
    "193.58.251.251",
    # Comss.one DNS
    "83.220.169.155", "212.109.195.93",
    # Major RU ISP resolvers (Rostelecom, MTS, Beeline, MegaFon)
    "213.158.0.6", "212.48.193.36", "195.34.32.116", "195.34.32.117",
    "212.188.4.10", "213.87.0.1",
    "217.118.66.243", "213.234.192.8",
    "83.149.32.15",
})
DENIED_PREFIXES = ("77.88.8.", "2a02:6b8::feed")


def is_denied_resolver(address: str) -> bool:
    """True when `address` is a resolver we refuse to send queries to."""
    text = str(address or "").strip().lower().strip("[]")
    if not text:
        return False
    try:
        # Canonical form, so a padded or IPv4-mapped spelling cannot slip through.
        parsed = ipaddress.ip_address(text)
        text = str(getattr(parsed, "ipv4_mapped", None) or parsed)
    except ValueError:
        pass
    return text in DENIED_RESOLVERS or text.startswith(DENIED_PREFIXES)


def load_custom_dns_profiles(db):
    try:
        profiles = json.loads(db.get_setting("custom_dns_profiles", "{}"))
    except (TypeError, ValueError):
        return {}
    return profiles if isinstance(profiles, dict) else {}


def sync_obfuscation_to_engine(db):
    """The GUI stores a flag plus a config name, but `connect` reads
    active_awg_mode/active_awg_config_id. Without this bridge the toggle is
    written to the database and then ignored by every connection."""
    if db.get_setting("obfuscation_enabled", "false") != "true":
        db.set_setting("active_awg_mode", "none")
        return "-> Obfuscation disabled"
    name = db.get_setting("obfuscation_config", "vpn-next-default")
    cfg = db.get_awg_config(name)
    if not cfg:
        db.set_setting("active_awg_mode", "none")
        return f"-> AWG config '{name}' not found, so obfuscation stays disabled"
    db.set_setting("active_awg_mode", "config")
    db.set_setting("active_awg_config_id", str(cfg["id"]))
    return f"-> Obfuscation enabled with AWG config: {cfg['name']}"


def sync_dns_to_engine(db):
    """`connect` resolves DNS through active_dns_profile/custom_dns_profiles,
    so the raw string from the GUI has to be mapped onto a profile."""
    raw = (db.get_setting("custom_dns", "") or "").strip()
    if not raw:
        db.set_setting("active_dns_profile", "proton")
        return "-> DNS profile set to: proton (10.2.0.1)"
    servers = ", ".join(p.strip() for p in raw.replace(";", ",").split(",") if p.strip())
    for name, known in PREDEFINED_DNS.items():
        if known.lower() == servers.lower():
            db.set_setting("active_dns_profile", name)
            return f"-> DNS profile set to: {name}"
    profiles = load_custom_dns_profiles(db)
    profiles[GUI_DNS_PROFILE] = servers
    db.set_setting("custom_dns_profiles", json.dumps(profiles))
    db.set_setting("active_dns_profile", GUI_DNS_PROFILE)
    return f"-> DNS profile set to: {GUI_DNS_PROFILE} ({servers})"


def current_obfuscation(db):
    """Report what `connect` would really use so the GUI cannot show a toggle
    that contradicts the database, for example after a CLI command."""
    mode = db.get_setting("active_awg_mode", "none")
    name = db.get_setting("obfuscation_config", "vpn-next-default")
    if mode == "config":
        cfg_id = db.get_setting("active_awg_config_id")
        cfg = db.get_awg_config(cfg_id) if cfg_id else None
        return ("true", cfg["name"]) if cfg else ("false", name)
    if mode == "custom":
        return "true", name
    return "false", name


def current_custom_dns(db):
    active = db.get_setting("active_dns_profile", "cloudflare")
    if active == "proton":
        return ""
    if active in PREDEFINED_DNS:
        return PREDEFINED_DNS[active]
    return load_custom_dns_profiles(db).get(active, "")
