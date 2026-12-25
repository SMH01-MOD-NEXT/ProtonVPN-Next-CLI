"""Scheduled IP rotation.

Port of the Android client: IpRotationSelector.kt picks the next server and the
rotation job in AmneziaVpnManager.kt decides when to move to it.
"""

import json
import random

KEY_ENABLED = "ip_rotation_enabled"
KEY_INTERVAL = "ip_rotation_interval_minutes"
KEY_KEEP_COUNTRY = "ip_rotation_keep_country"
# Connect arguments of the running tunnel, so a rotation keeps its port and obfuscation.
KEY_OVERRIDES = "last_connect_overrides"

INTERVAL_CHOICES = ("5", "15", "30", "60")
DEFAULT_INTERVAL_MINUTES = 15
CANDIDATE_POOL_SIZE = 5


def normalize_interval(value):
    text = str(value).strip()
    return int(text) if text in INTERVAL_CHOICES else DEFAULT_INTERVAL_MINUTES


def _parse(row):
    try:
        logical = json.loads(row["raw_json"])
    except (KeyError, TypeError, ValueError):
        return None
    return logical if isinstance(logical, dict) else None


def _connectable(logical):
    """Whether the node `pvpn connect` dials (the first one) is online and has a key."""
    nodes = logical.get("Servers") or []
    if not nodes:
        return False
    node = nodes[0]
    return bool(node.get("Status") == 1 and node.get("X25519PublicKey") and node.get("EntryIP"))


def select_server(rows, current_name, user_tier, keep_country, choice=random.choice):
    """Pick one of the least loaded servers other than the current one, or None.

    `rows` are Database.get_all_servers() entries.
    """
    servers = [(row, _parse(row)) for row in rows]
    current = next((item for item in servers if item[0].get("name") == current_name), None)
    if current is None or current[1] is None:
        return None
    country = current[1].get("ExitCountry")
    # The running tunnel proves its own tier is available, even if the tier lookup failed.
    max_tier = max(user_tier, current[1].get("Tier", 0))

    candidates = [
        row for row, logical in servers
        if logical is not None
        and row.get("name") != current_name
        and logical.get("Tier", 0) <= max_tier
        and (not keep_country or logical.get("ExitCountry") == country)
        and _connectable(logical)
    ]
    candidates.sort(key=lambda row: row.get("load") or 0)
    pool = candidates[:CANDIDATE_POOL_SIZE]
    return choice(pool) if pool else None


class RotationTimer:
    """Counts the interval down and restarts it whenever the tunnel or the interval changes."""

    def __init__(self):
        self._key = None
        self._deadline = 0.0

    def due(self, now, interval_minutes, tunnel_id):
        """`tunnel_id` identifies the connected tunnel; None means rotation is off or idle."""
        key = None if tunnel_id is None else (interval_minutes, tunnel_id)
        if key != self._key:
            self._key = key
            self._deadline = now + interval_minutes * 60
            return False
        if key is None or now < self._deadline:
            return False
        # Counting starts again, so a skipped or failed rotation is retried later.
        self._deadline = now + interval_minutes * 60
        return True


def save_overrides(db, server_name, connect_options):
    """Remember the options of a successful GUI connection to `server_name`."""
    db.set_setting(KEY_OVERRIDES, json.dumps({"server": server_name, "args": list(connect_options)}))


def load_overrides(db, server_name):
    """Options saved for the running tunnel; empty when it was started elsewhere."""
    try:
        stored = json.loads(db.get_setting(KEY_OVERRIDES, "") or "{}")
    except ValueError:
        return []
    if not isinstance(stored, dict) or stored.get("server") != server_name:
        return []
    return [item for item in stored.get("args", []) if isinstance(item, str)]
