"""Settings backup and restore, including files written by the Android app."""

import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

os.environ["PVPN_DISABLE_SENTRY"] = "1"

from pvpn_cli import api as api_module
from pvpn_cli import api_bypass, backup
from pvpn_cli.awg import AWG_EXTRA_FIELDS, DEFAULT_I1
from pvpn_cli.database import Database
from pvpn_cli.split import model as split_model

AWG2_FIELDS = {
    "headerProtectionKey": "A" * 43 + "=", "contentPaddingAddition": "10-20", "rekeyAfterTime": "100-140",
    "rekeyTimeout": "5", "rejectAfterTime": "180", "keepaliveTimeout": "10", "maxHandshakeAttempts": "18",
    "persistentKeepaliveInterval": "20-30",
}

SERVERS = [
    {"ID": "nl-1", "Name": "NL-FREE#1", "EntryCountry": "NL", "City": "Amsterdam", "Tier": 0, "Load": 35, "Servers": []},
    {"ID": "sc-1", "Name": "CH-US#1", "EntryCountry": "CH", "ExitCountry": "US", "City": "Zurich", "Tier": 2,
     "Load": 7, "Servers": []},
]


def android_obfuscation_profile(profile_id, name, **values):
    profile = {
        "id": profile_id, "name": name, "isReadOnly": False, "jc": 3, "jmin": 1, "jmax": 3,
        "s1": 0, "s2": 0, "s3": 0, "s4": 0, "h1": "1", "h2": "2", "h3": "3", "h4": "4",
        "i1": "<b 0x01>", "i2": "", "i3": "", "i4": "", "i5": "",
        "headerProtectionKey": "", "junkLevel": 3,
    }
    profile.update(values)
    return profile


def android_vpn_profile(profile_id, name, **values):
    profile = {
        "id": profile_id, "name": name, "protocol": "AmneziaWG", "port": 0,
        "isObfuscationEnabled": True, "obfuscationProfileId": "standard_1", "autoOpenUrl": None,
        "targetServerId": None, "targetCountry": None, "targetCity": None, "createdAt": 1750000000000,
    }
    profile.update(values)
    return profile


def backup_file(settings=None, profiles=None, recents=None):
    return json.dumps({
        "version": 1, "timestamp": 1750000000000, "settings": settings,
        "profiles": profiles, "recentConnections": recents,
    })


class BackupTestCase(unittest.TestCase):
    def setUp(self):
        self.previous_config = os.environ.get("PVPN_CONFIG_DIR")
        self.directories = []
        self.db = self.fresh_installation()

    def tearDown(self):
        if self.previous_config is None:
            os.environ.pop("PVPN_CONFIG_DIR", None)
        else:
            os.environ["PVPN_CONFIG_DIR"] = self.previous_config
        for directory in self.directories:
            shutil.rmtree(directory, ignore_errors=True)

    def fresh_installation(self):
        directory = tempfile.mkdtemp(prefix="pvpn-backup-")
        self.directories.append(directory)
        os.environ["PVPN_CONFIG_DIR"] = directory
        db = Database()
        db.save_servers(SERVERS)
        return db

    def restore(self, content, categories=backup.CATEGORIES, name=None):
        return backup.import_backup(self.db, content, list(categories), name)

    def export(self, categories=backup.CATEGORIES):
        return json.loads(backup.export_backup(self.db, list(categories)))

    def config(self, name):
        return {config["name"]: config for config in self.db.get_awg_configs()}.get(name)

    def set_split(self, mode, items, enabled=True):
        split_model.update_config({"mode": mode, "items": items}, self.db)
        split_model.set_master_enabled(enabled, self.db)


class AndroidImportTest(BackupTestCase):
    def test_plain_settings_use_the_desktop_names(self):
        report = self.restore(backup_file({
            "kill_switch": "true", "auto_connect": "false", "notifications": "false",
            "app_theme": "GOLD_LIGHT", "server_load_display_mode": "PERCENT",
            "vpn_port": "443", "spoof_country_enabled": "true", "spoof_country_code": "de",
            "ota_update_frequency": "weekly", "ota_update_channel": "nightly",
            "analytics_enabled": "true", "crash_reports_enabled": "false",
            "quick_connect_strategy": "server", "quick_connect_target_id": "nl-1",
        }))

        for key, value in {
            "kill_switch": "true", "auto_connect": "false", "notifications_enabled": "false",
            "gui_theme": "GoldLight", "server_load_display_mode": "percent", "vpn_port": "443",
            "spoof_country": "true", "spoof_country_code": "DE", "ota_check_frequency": "weekly",
            "analytics_enabled": "true", "crash_reports_enabled": "false",
            "default_connect_strategy": "custom", "default_connect_server": "nl-1",
        }.items():
            self.assertEqual(value, self.db.get_setting(key), key)
        self.assertEqual([], report["skipped"])

    def test_only_the_chosen_categories_are_written(self):
        report = self.restore(
            backup_file({"kill_switch": "true", "vpn_port": "443"}), [backup.VPN_PORT])

        self.assertEqual([backup.VPN_PORT], report["applied"])
        self.assertIsNone(self.db.get_setting("kill_switch"))

    def test_api_bypass_and_proxy(self):
        self.restore(backup_file({
            "api_bypass_enabled": "true", "api_bypass_strategy": "custom_proxy",
            "api_proxy_host": "10.0.0.2", "api_proxy_port": "8080", "api_proxy_type": "http",
            "api_proxy_username": "user", "api_proxy_password": "secret",
        }))

        self.assertTrue(api_bypass.is_enabled(self.db))
        self.assertEqual("custom_proxy", api_bypass.get_strategy(self.db))
        self.assertEqual(
            {"host": "10.0.0.2", "port": 8080, "type": "http", "username": "user", "password": "secret"},
            api_bypass.get_proxy_settings(self.db))

    def test_byedpi_is_restored(self):
        flags = '-s1 -d1 -l:"\\x16 \\x03" -n {sni}'
        with mock.patch.object(api_bypass.byedpi, "is_available", return_value=True):
            self.restore(backup_file({
                "api_bypass_strategy": "byedpi", "byedpi_flags": flags, "byedpi_sni": "example.org"}))

        self.assertEqual("byedpi", api_bypass.get_strategy(self.db))
        self.assertEqual({"flags": flags, "sni": "example.org"},
                         api_bypass.byedpi.get_settings(self.db))

    def test_byedpi_without_its_binary_keeps_the_current_strategy(self):
        with mock.patch.object(api_bypass.byedpi, "is_available", return_value=False):
            report = self.restore(backup_file({
                "api_bypass_strategy": "byedpi", "byedpi_flags": "x" * 5000, "byedpi_sni": "y" * 300}))

        self.assertNotEqual("byedpi", api_bypass.get_strategy(self.db))
        for item, reason in (("api_bypass_strategy", "unsupported"), ("byedpi_flags", "invalid"),
                             ("byedpi_sni", "invalid")):
            self.assertIn({"category": backup.API_BYPASS, "item": item, "reason": reason},
                          report["skipped"])

    def test_obfuscation_profiles_selection_and_engine_mode(self):
        custom = android_obfuscation_profile("abc", "Stealth", jc=7, i1="<b 0xff>")
        self.restore(backup_file({
            "obfuscation_enabled": "true", "custom_profiles": json.dumps([custom]),
            "selected_profile_id": "abc", "awg_jc": "7", "awg_jmin": "1", "awg_jmax": "3",
            "awg_i1": "<b 0xff>", "awg_junk_level": "3",
        }))

        self.assertEqual("Stealth", self.db.get_setting("obfuscation_config"))
        self.assertEqual("config", self.db.get_setting("active_awg_mode"))
        self.assertEqual(str(self.config("Stealth")["id"]), self.db.get_setting("active_awg_config_id"))
        self.assertIn("JC=7", self.config("Stealth")["params"])

    def restore_selected_awg2_profile(self, **live):
        custom = android_obfuscation_profile("abc", "Stealth", **AWG2_FIELDS)
        return self.restore(backup_file({
            "obfuscation_advanced_mode": "true", "custom_profiles": json.dumps([custom]),
            "selected_profile_id": "abc", "awg_jc": "3", "awg_jmin": "1", "awg_jmax": "3", "awg_i1": "<b 0x01>",
            **live,
        }))

    def test_awg2_settings_of_the_selected_profile_survive(self):
        report = self.restore_selected_awg2_profile()

        self.assertEqual([], report["skipped"])
        self.assertEqual("true", self.db.get_setting("obfuscation_advanced_mode"))
        self.assertEqual("Stealth", self.db.get_setting("obfuscation_config"))
        params = backup.stored_params(self.config("Stealth")["params"])
        for key, field in AWG_EXTRA_FIELDS.items():
            self.assertEqual(AWG2_FIELDS[field], params[key], key)

    def test_live_values_edit_the_selected_profile_and_keep_its_awg2_settings(self):
        self.restore_selected_awg2_profile(awg_jc="9")

        self.assertEqual("Stealth", self.db.get_setting("obfuscation_config"))
        params = backup.stored_params(self.config("Stealth")["params"])
        self.assertEqual((9, "5"), (params["jc"], params["rekeytimeout"]))

    def test_live_values_prefer_a_profile_without_awg2_settings(self):
        profiles = [
            android_obfuscation_profile("a", "Tuned", **AWG2_FIELDS),
            android_obfuscation_profile("b", "Plain"),
        ]

        self.restore(backup_file({
            "custom_profiles": json.dumps(profiles),
            "awg_jc": "3", "awg_jmin": "1", "awg_jmax": "3", "awg_i1": "<b 0x01>",
        }))

        self.assertEqual("Plain", self.db.get_setting("obfuscation_config"))

    def test_live_values_without_a_profile_become_a_config(self):
        self.restore(backup_file({"awg_jc": "9", "awg_jmax": "50"}), name="Imported")

        self.assertEqual("Imported", self.db.get_setting("obfuscation_config"))
        self.assertIn("JC=9", self.config("Imported")["params"])
        self.assertIn("I1=" + DEFAULT_I1, self.config("Imported")["params"])

    def test_builtin_configs_are_never_overwritten(self):
        before = self.config("preset-high")["params"]
        custom = android_obfuscation_profile("abc", "preset-high", jc=1)

        self.restore(backup_file({"custom_profiles": json.dumps([custom])}))

        self.assertEqual(before, self.config("preset-high")["params"])
        self.assertIn("JC=1", self.config("preset-high (2)")["params"])

    def test_a_numeric_name_is_not_mistaken_for_an_id(self):
        custom = android_obfuscation_profile("abc", "1", jc=5)

        self.restore(backup_file({"custom_profiles": json.dumps([custom])}))

        self.assertIn("JC=5", self.config("profile 1")["params"])

    def test_replaced_configs_go_unless_something_still_uses_them(self):
        self.db.add_awg_config("Old", "JC=5", 3)
        self.db.add_awg_config("Used", "JC=6", 3)
        profile = android_vpn_profile("p1", "Work", obfuscationProfileId="desktop_Used")
        self.restore(backup_file(profiles=[profile]), [backup.PROFILES])
        custom = android_obfuscation_profile("abc", "Stealth")

        self.restore(backup_file({"custom_profiles": json.dumps([custom])}), [backup.OBFUSCATION])

        self.assertIsNone(self.config("Old"))
        self.assertIsNotNone(self.config("Used"))
        self.assertIsNotNone(self.config("Stealth"))

    def test_unusable_lists_do_not_empty_the_existing_ones(self):
        self.restore(backup_file(profiles=[android_vpn_profile("p1", "Work")]), [backup.PROFILES])
        self.db.add_recent_connection("nl-1")

        report = self.restore(backup_file(
            profiles=[android_vpn_profile("p2", "Other", protocol="OpenVPN")], recents=[{}]))

        self.assertNotIn(backup.PROFILES, report["applied"])
        self.assertEqual(["p1"], [row["id"] for row in self.db.get_profiles()])
        self.assertEqual(["nl-1"], [row["id"] for row in self.db.get_recent_connections(limit=-1)])

    def test_empty_number_fields_mean_the_defaults(self):
        custom = android_obfuscation_profile("abc", "Blank", h1="", jc="")

        self.restore(backup_file({"custom_profiles": json.dumps([custom])}), [backup.OBFUSCATION])

        self.assertIn("JC=3", self.config("Blank")["params"])
        self.assertIn("H1=1", self.config("Blank")["params"])

    def test_custom_engine_values_do_not_rewrite_a_saved_config(self):
        self.db.add_awg_config("Stealth", "JC=7", 3)
        self.db.set_setting("obfuscation_config", "Stealth")
        self.db.set_setting("active_awg_mode", "custom")
        self.db.set_setting("active_awg_custom_params", "JC=8")
        content = backup.export_backup(self.db, [backup.OBFUSCATION])

        self.restore(content, [backup.OBFUSCATION])

        self.assertIn("JC=7,", self.config("Stealth")["params"])
        self.assertEqual("imported", self.db.get_setting("obfuscation_config"))
        self.assertIn("JC=8", self.config("imported")["params"])

    def test_vpn_profiles_and_recents(self):
        custom = android_obfuscation_profile("abc", "Stealth")
        report = self.restore(backup_file(
            {"custom_profiles": json.dumps([custom])},
            profiles=[
                android_vpn_profile("p1", "Pinned", targetServerId="nl-1", obfuscationProfileId="abc", port=443),
                android_vpn_profile("p2", "Away", targetCountry="JP", targetCity="Tokyo",
                                    autoOpenUrl="https://example.com/"),
                android_vpn_profile("p3", "Other", protocol="OpenVPN"),
            ],
            recents=[
                {"serverId": "nl-1", "serverName": "NL-FREE#1", "city": "Amsterdam", "country": "NL",
                 "lastConnectedAt": 1750000000000},
                {"serverId": "gone", "serverName": "JP#1", "city": "Tokyo", "country": "JP",
                 "lastConnectedAt": 1750000100000},
                {"serverId": "nl-1", "serverName": "NL-FREE#1", "city": "Amsterdam", "country": "NL",
                 "lastConnectedAt": 1750000200000},
            ]))

        profiles = {row["id"]: row for row in self.db.get_profiles()}
        self.assertEqual({"p1", "p2"}, set(profiles))
        self.assertEqual(("server", "nl-1", "Stealth", 443), tuple(
            profiles["p1"][key] for key in ("target_type", "server_id", "awg_config", "port")))
        self.assertEqual(("city", "JP", "Tokyo"), tuple(
            profiles["p2"][key] for key in ("target_type", "country", "city")))
        self.assertEqual("2025-06-15 15:06:40", profiles["p1"]["created_at"])
        self.assertEqual(["nl-1", "gone"], [row["id"] for row in self.db.get_recent_connections(limit=-1)])
        self.assertIn(
            {"category": backup.PROFILES, "item": "profiles", "reason": "unsupported"}, report["skipped"])

    def test_selected_profile_applies_without_the_obfuscation_category(self):
        self.db.add_awg_config("Stealth", "JC=7", 3)
        custom = android_obfuscation_profile("abc", "Stealth")

        self.restore(backup_file(
            {"custom_profiles": json.dumps([custom]), "selected_profile_id": "abc"}), [backup.PROFILES])

        self.assertEqual("Stealth", self.db.get_setting("obfuscation_config"))
        self.assertEqual("JC=7", self.config("Stealth")["params"])

    def test_absent_profile_list_keeps_the_profiles(self):
        self.db.replace_profiles([{
            "id": "keep", "name": "Keep", "target_type": "fastest", "country": None, "city": None,
            "server_id": None, "protocol": "amneziawg", "port": 0, "obfuscation_enabled": 1,
            "awg_config": "vpn-next-default", "auto_open_url": None,
            "created_at": "2025-01-01 00:00:00", "updated_at": "2025-01-01 00:00:00",
        }])

        self.restore(backup_file({}, profiles=None))

        self.assertEqual(["keep"], [row["id"] for row in self.db.get_profiles()])

    def test_exclude_mode_keeps_desktop_apps_and_takes_addresses(self):
        self.set_split("exclude", [{"type": "app", "value": "/usr/bin/firefox"}])

        report = self.restore(backup_file({
            "split_tunneling_enabled": "true", "split_tunneling_mode": "exclude",
            "excluded_apps": json.dumps(["com.android.chrome"]),
            "excluded_ips": json.dumps(["10.1.2.3/32"]), "excluded_domains": json.dumps(["example.com"]),
        }))

        values = {item["value"] for item in split_model.load_config()["items"]}
        self.assertEqual({"/usr/bin/firefox", "10.1.2.3/32", "example.com"}, values)
        self.assertTrue(split_model.master_enabled(db=self.db))
        self.assertIn(
            {"category": backup.SPLIT, "item": "excluded_apps", "reason": "foreign_apps"}, report["skipped"])

    def test_include_mode_with_android_apps_stays_off(self):
        report = self.restore(backup_file({
            "split_tunneling_enabled": "true", "split_tunneling_mode": "include",
            "excluded_apps": json.dumps(["com.android.chrome"]),
            "excluded_ips": json.dumps(["10.1.2.3/32"]),
        }))

        config = split_model.load_config()
        self.assertEqual("include", config["mode"])
        self.assertFalse(split_model.master_enabled(db=self.db))
        self.assertIn(
            {"category": backup.SPLIT, "item": "split_tunneling_enabled", "reason": "include_left_off"},
            report["skipped"])


class UntrustedInputTest(BackupTestCase):
    def test_a_file_that_is_not_a_backup_changes_nothing(self):
        for content in (None, "", "[]", "{}", "nonsense", "[" * 100000,
                        json.dumps({"version": 1, "settings": []}),
                        json.dumps({"version": 1, "profiles": {}}),
                        json.dumps({"version": 1, "profiles": [{}] * (backup.MAX_PROFILES + 1)}),
                        " " * (backup.MAX_CONTENT_BYTES + 1)):
            with self.assertRaises(backup.BackupError):
                self.restore(content)
        self.assertIsNone(self.db.get_setting("kill_switch"))

    def test_categories_are_required(self):
        for categories in ([], ["NOPE"], "DNS", None):
            with self.assertRaises(backup.BackupError):
                backup.export_backup(self.db, categories)

    def test_signature_packets_cannot_add_engine_config_lines(self):
        for payload in ("x\nPostUp = id", "x, JC=100", "x\u2028y"):
            custom = android_obfuscation_profile("abc", "Evil", i1=payload)
            self.restore(backup_file(
                {"custom_profiles": json.dumps([custom]), "awg_i1": payload}), [backup.OBFUSCATION])

        self.assertIsNone(self.config("Evil"))
        self.assertIsNone(self.db.get_setting("obfuscation_config"))

    def test_awg2_settings_cannot_add_engine_config_lines(self):
        for field in AWG2_FIELDS:
            for payload in ("5\nPostUp = id", "5, JC=100"):
                custom = android_obfuscation_profile("abc", "Evil", **{field: payload})

                self.restore(backup_file({"custom_profiles": json.dumps([custom])}), [backup.OBFUSCATION])

                self.assertIsNone(self.config("Evil"), field)

    def test_denied_and_malformed_resolvers_are_refused(self):
        for value in ("77.88.8.8", "1.1.1.1, 213.87.0.1", "::ffff:77.88.8.8", "fe80::1%x y",
                      "dns.example.com", "1.1.1.1\n8.8.8.8"):
            report = self.restore(backup_file({"custom_dns": value}), [backup.DNS])
            self.assertEqual([], report["applied"], value)
        self.assertIsNone(self.db.get_setting("custom_dns"))

    def test_only_web_links_survive(self):
        self.restore(backup_file(profiles=[
            android_vpn_profile("p1", "Script", autoOpenUrl="javascript:alert(1)"),
            android_vpn_profile("p2", "Broken", autoOpenUrl="http://[broken"),
            android_vpn_profile("../../p", "Id", port="80"),
        ]))

        rows = self.db.get_profiles()
        self.assertEqual(3, len(rows))
        self.assertEqual([None, None, None], [row["auto_open_url"] for row in rows])
        self.assertNotIn("../../p", [row["id"] for row in rows])

    def test_wrong_types_are_skipped(self):
        self.restore(backup_file(
            {"kill_switch": True, "vpn_port": "70000", "spoof_country_code": "USA",
             "api_proxy_password": "\ud800"},
            profiles=["text", android_vpn_profile("p1", "\ud800")],
            recents=[7, {"serverId": ""}]))

        self.assertIsNone(self.db.get_setting("kill_switch"))
        self.assertIsNone(self.db.get_setting("vpn_port"))
        self.assertEqual([], self.db.get_profiles())


class ExportTest(BackupTestCase):
    def test_android_shape(self):
        self.db.set_setting("gui_theme", "GoldDark")
        self.db.set_setting("obfuscation_enabled", "true")
        self.db.set_setting("obfuscation_config", "preset-medium")
        api_module.sync_obfuscation_to_engine(self.db)
        self.db.add_recent_connection("sc-1")

        data = self.export()

        self.assertEqual(1, data["version"])
        self.assertTrue(all(isinstance(value, str) for value in data["settings"].values()))
        self.assertEqual("GOLD_DARK", data["settings"]["app_theme"])
        self.assertEqual("desktop_preset-medium", data["settings"]["selected_profile_id"])
        self.assertEqual("10", data["settings"]["awg_jc"])
        custom = json.loads(data["settings"]["custom_profiles"])
        self.assertEqual(["desktop_preset-medium"], [profile["id"] for profile in custom])
        self.assertIn("persistentKeepaliveInterval", custom[0])
        self.assertEqual("US", data["recentConnections"][0]["country"])
        self.assertEqual([], data["profiles"])

    def test_unselected_parts_are_null(self):
        data = self.export([backup.VPN_PORT])

        self.assertEqual({"vpn_port": "0"}, data["settings"])
        self.assertIsNone(data["profiles"])
        self.assertIsNone(data["recentConnections"])

    def test_include_mode_is_not_switched_on_for_android(self):
        self.set_split("include", [{"type": "app", "value": "/usr/bin/firefox"}])

        settings = self.export([backup.SPLIT])["settings"]

        self.assertEqual("false", settings["split_tunneling_enabled"])
        self.assertEqual("true", settings["desktop_split_enabled"])
        self.assertNotIn("excluded_apps", settings)

    def test_round_trip_to_a_new_installation(self):
        self.db.add_awg_config("Stealth", "JC=7, JMIN=1, JMAX=3, H1=1, H2=2, H3=3, H4=4", 3)
        self.db.set_setting("obfuscation_enabled", "true")
        self.db.set_setting("obfuscation_config", "Stealth")
        api_module.sync_obfuscation_to_engine(self.db)
        self.db.set_setting("custom_dns", "9.9.9.9, 149.112.112.112")
        api_module.sync_dns_to_engine(self.db)
        self.db.set_setting("kill_switch", "true")
        self.db.add_recent_connection("nl-1")
        api_module.ProfileService(self.db).create_profile({
            "name": "Work", "target_type": "server", "server_id": "nl-1", "awg_config": "Stealth",
        })
        self.set_split("include", [{"type": "app", "value": "/usr/bin/firefox"},
                                   {"type": "ip", "value": "10.0.0.0/8"}])
        original = backup.export_backup(self.db, list(backup.CATEGORIES))

        self.db = self.fresh_installation()
        report = self.restore(original)

        self.assertEqual([], report["skipped"])
        self.assertEqual("Stealth", self.db.get_setting("obfuscation_config"))
        self.assertEqual("9.9.9.9, 149.112.112.112", api_module.current_custom_dns(self.db))
        self.assertEqual("true", self.db.get_setting("kill_switch"))
        self.assertEqual(["Stealth"], [row["awg_config"] for row in self.db.get_profiles()])
        self.assertEqual(["nl-1"], [row["id"] for row in self.db.get_recent_connections(limit=-1)])
        self.assertTrue(split_model.master_enabled(db=self.db))
        self.assertEqual({"/usr/bin/firefox", "10.0.0.0/8"},
                         {item["value"] for item in split_model.load_config()["items"]})


class Awg2RoundTripTest(BackupTestCase):
    def test_awg2_settings_round_trip_through_the_android_profile_fields(self):
        key = AWG2_FIELDS["headerProtectionKey"]
        self.db.add_awg_config("Stealth", f"JC=7, H1=1, H2=2, H3=3, H4=4, HEADERPROTECTIONKEY={key}, "
                                          "REKEYTIMEOUT=5, PERSISTENTKEEPALIVE=20-30", 3)
        self.db.set_setting("obfuscation_enabled", "true")
        self.db.set_setting("obfuscation_config", "Stealth")
        self.db.set_setting("obfuscation_advanced_mode", "true")
        api_module.sync_obfuscation_to_engine(self.db)

        data = self.export([backup.OBFUSCATION])

        self.assertEqual("true", data["settings"]["obfuscation_advanced_mode"])
        profile = json.loads(data["settings"]["custom_profiles"])[0]
        self.assertEqual((key, "5", "20-30", ""), tuple(profile[field] for field in (
            "headerProtectionKey", "rekeyTimeout", "persistentKeepaliveInterval", "rekeyAfterTime")))

        self.db = self.fresh_installation()
        report = self.restore(json.dumps(data), [backup.OBFUSCATION])

        self.assertEqual([], report["skipped"])
        self.assertEqual("true", self.db.get_setting("obfuscation_advanced_mode"))
        params = backup.stored_params(self.config("Stealth")["params"])
        self.assertEqual((key, "5", "20-30"), (
            params["headerprotectionkey"], params["rekeytimeout"], params["persistentkeepalive"]))


class BackupRouteTest(BackupTestCase):
    def setUp(self):
        super().setUp()
        api_module.app.config["TESTING"] = True
        self.client = api_module.app.test_client()
        # The real check looks for a running engine and would touch this machine's routes.
        patcher = mock.patch("pvpn_cli.split.manager.engine_running", return_value=False)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_export_then_import(self):
        exported = self.client.post("/api/settings/backup/export", json={"categories": ["VPN_PORT"]})
        self.assertEqual(200, exported.status_code)

        response = self.client.post("/api/settings/backup/import", json={
            "content": exported.get_json()["content"], "categories": ["VPN_PORT"],
        })

        self.assertEqual(200, response.status_code)
        self.assertEqual(["VPN_PORT"], response.get_json()["applied"])

    def test_bad_requests(self):
        for path, body in (("export", []), ("export", {"categories": []}),
                           ("import", {"content": "{}", "categories": ["VPN_PORT"]})):
            response = self.client.post(f"/api/settings/backup/{path}", json=body)
            self.assertEqual(400, response.status_code)
            self.assertFalse(response.get_json()["success"])

    def test_a_changed_kill_switch_applies_at_once(self):
        with mock.patch.object(api_module, "apply_kill_switch_now", return_value=None) as apply, \
                mock.patch.object(api_module.sys, "platform", "linux"):
            for _ in range(2):
                self.client.post("/api/settings/backup/import", json={
                    "content": backup_file({"kill_switch": "true"}),
                    "categories": ["GENERAL_SETTINGS"],
                })

        apply.assert_called_once_with(True)


if __name__ == "__main__":
    unittest.main()
