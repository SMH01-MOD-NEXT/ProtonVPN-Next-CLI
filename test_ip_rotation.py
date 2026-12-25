"""Tests for scheduled IP rotation (Android IpRotationSelector and rotation job)."""

import json
import unittest
from unittest import mock

from pvpn_cli import api, ip_rotation


def server(name, country="NL", tier=0, load=10, status=1, key="key"):
    raw = {
        "Name": name,
        "ExitCountry": country,
        "Tier": tier,
        "Servers": [{"Status": status, "X25519PublicKey": key, "EntryIP": "192.0.2.1"}],
    }
    return {"id": f"id-{name}", "name": name, "load": load, "raw_json": json.dumps(raw)}


class MemoryDb:
    def __init__(self):
        self.values = {}

    def get_setting(self, key, default=None):
        return self.values.get(key, default)

    def set_setting(self, key, value):
        self.values[key] = value


def pick(rows, keep_country=True, tier=0, current="NL#1"):
    """Return the whole candidate pool instead of a random member."""
    seen = []
    ip_rotation.select_server(rows, current, tier, keep_country, choice=lambda pool: seen.extend(pool))
    return [row["name"] for row in seen]


class SelectServerTest(unittest.TestCase):
    def test_excludes_current_and_keeps_country(self):
        rows = [server("NL#1"), server("NL#2"), server("DE#1", country="DE")]
        self.assertEqual(pick(rows), ["NL#2"])
        self.assertEqual(sorted(pick(rows, keep_country=False)), ["DE#1", "NL#2"])

    def test_respects_tier_offline_nodes_and_missing_keys(self):
        rows = [
            server("NL#1"),
            server("NL#2", tier=2),
            server("NL#3", status=0),
            server("NL#4", key=""),
            server("NL#5"),
        ]
        self.assertEqual(pick(rows), ["NL#5"])
        self.assertEqual(sorted(pick(rows, tier=2)), ["NL#2", "NL#5"])

    def test_tier_of_the_running_tunnel_is_allowed(self):
        rows = [server("NL#1", tier=2), server("NL#2", tier=2)]
        self.assertEqual(pick(rows, tier=0), ["NL#2"])

    def test_pool_holds_the_five_least_loaded(self):
        rows = [server("NL#1")] + [server(f"NL#{i}", load=i) for i in range(2, 12)]
        self.assertEqual(pick(rows), ["NL#2", "NL#3", "NL#4", "NL#5", "NL#6"])

    def test_no_candidate_or_unknown_current_server(self):
        self.assertIsNone(ip_rotation.select_server([server("NL#1")], "NL#1", 0, True))
        self.assertIsNone(ip_rotation.select_server([server("NL#2")], "NL#1", 0, False))


class RotationTimerTest(unittest.TestCase):
    def test_fires_after_the_interval_and_counts_again(self):
        timer = ip_rotation.RotationTimer()
        self.assertFalse(timer.due(0, 5, "a"))
        self.assertFalse(timer.due(299, 5, "a"))
        self.assertTrue(timer.due(300, 5, "a"))
        self.assertFalse(timer.due(301, 5, "a"))
        self.assertTrue(timer.due(600, 5, "a"))

    def test_restarts_on_new_tunnel_or_interval(self):
        timer = ip_rotation.RotationTimer()
        timer.due(0, 5, "a")
        self.assertFalse(timer.due(300, 5, "b"))
        self.assertFalse(timer.due(600, 15, "b"))
        self.assertTrue(timer.due(1500, 15, "b"))

    def test_idle_never_fires(self):
        timer = ip_rotation.RotationTimer()
        self.assertFalse(timer.due(0, 5, None))
        self.assertFalse(timer.due(10_000, 5, None))


class SettingsTest(unittest.TestCase):
    def test_interval_falls_back_to_default(self):
        self.assertEqual(ip_rotation.normalize_interval("30"), 30)
        self.assertEqual(ip_rotation.normalize_interval("7"), 15)

    def test_overrides_apply_only_to_their_server(self):
        db = MemoryDb()
        ip_rotation.save_overrides(db, "NL#1", ["--port=443"])
        self.assertEqual(ip_rotation.load_overrides(db, "NL#1"), ["--port=443"])
        self.assertEqual(ip_rotation.load_overrides(db, "NL#2"), [])


class RotateIpTest(unittest.TestCase):
    def rotate(self, db, **run_cli):
        db.get_all_servers = lambda: [server("NL#1"), server("NL#2")]
        with mock.patch.object(api, "Database", return_value=db), \
                mock.patch.object(api, "ProtonVpnApi") as vpn, \
                mock.patch.object(api, "tunnel_is_active", return_value=True), \
                mock.patch.object(api, "tunnel_is_verified", return_value=True), \
                mock.patch.object(api, "run_cli_elevated", **run_cli) as cli:
            vpn.return_value.get_max_tier.return_value = 0
            api.rotate_ip()
        self.assertFalse(api.connection_operation_lock.locked())
        return cli

    def test_keeps_port_and_obfuscation_of_the_running_tunnel(self):
        db = MemoryDb()
        db.set_setting("active_server_name", "NL#1")
        ip_rotation.save_overrides(db, "NL#1", ["awg=off", "--port=443"])
        cli = self.rotate(db)
        cli.assert_called_once_with(["connect", "id-NL#2", "awg=off", "--port=443"])
        self.assertEqual(ip_rotation.load_overrides(db, "NL#2"), ["awg=off", "--port=443"])

    def test_missing_elevation_is_not_an_error(self):
        db = MemoryDb()
        db.set_setting("active_server_name", "NL#1")
        self.rotate(db, side_effect=api.SudoRequiredError("password"))


if __name__ == "__main__":
    unittest.main()
