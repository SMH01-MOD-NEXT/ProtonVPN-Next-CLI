"""Unit tests for the split-tunneling configuration and planning layer."""

import os
import tempfile
import unittest
from unittest import mock

from pvpn_cli.split import manager, model


class FakeDatabase:
    def __init__(self, enabled=True):
        self.enabled = enabled

    def get_setting(self, key, default=None):
        if key == "split_tunneling":
            return "true" if self.enabled else "false"
        return default

    def set_setting(self, key, value):
        if key == "split_tunneling":
            self.enabled = str(value).lower() == "true"


class SplitModelTest(unittest.TestCase):
    def setUp(self):
        self.config_dir = tempfile.TemporaryDirectory(prefix="pvpn-split-test-")
        self.env = mock.patch.dict(
            os.environ, {"PVPN_CONFIG_DIR": self.config_dir.name}, clear=False
        )
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.config_dir.cleanup()

    def test_update_config_enabled_switches_the_database_master(self):
        db = FakeDatabase(enabled=True)
        model.update_config(
            {"enabled": True, "items": [{"type": "domain", "value": "2ip.io"}]}, db=db
        )
        self.assertTrue(model.master_enabled(db=db))
        model.update_config({"enabled": False}, db=db)
        self.assertFalse(db.enabled)
        self.assertFalse(model.master_enabled(db=db))
        targets = model.build_targets(db=db, resolve_domains=False)
        self.assertEqual([], targets.domains)
        self.assertEqual([], targets.v4)

    def test_guess_type_does_not_confuse_dot_com_domain_with_application(self):
        self.assertEqual(model.TYPE_DOMAIN, model.guess_type("example.com"))
        self.assertEqual(model.TYPE_APP, model.guess_type("firefox.exe"))
        self.assertEqual(model.TYPE_IP, model.guess_type("2001:db8::/32"))

    def test_legacy_config_is_migrated_and_cidr_is_normalized(self):
        saved = model.save_config(
            {
                "exclude_lan": True,
                "split_items": [
                    {"type": "ip", "value": "10.0.0.5"},
                    {"type": "domain", "value": "Example.COM."},
                ],
            }
        )
        self.assertEqual(model.SCHEMA_VERSION, saved["version"])
        self.assertEqual("10.0.0.5/32", saved["items"][0]["value"])
        self.assertEqual("example.com", saved["items"][1]["value"])
        self.assertTrue(all(item.get("id") for item in saved["items"]))

    def test_disabled_rules_are_preserved_but_not_planned(self):
        config = model.save_config(
            {
                "enabled": False,
                "items": [{"type": "ip", "value": "10.0.0.0/8"}],
            }
        )
        self.assertEqual(1, len(config["items"]))
        targets = model.build_targets(config=config, db=FakeDatabase(False))
        self.assertTrue(targets.empty())

    def test_include_mode_uses_tunnel_only_for_selected_prefixes(self):
        config = {
            "enabled": True,
            "mode": model.MODE_INCLUDE,
            "items": [
                {"type": "ip", "value": "10.0.0.0/8", "enabled": True},
                {"type": "ip", "value": "2001:db8::/32", "enabled": True},
            ],
        }
        targets = model.build_targets(config=config, db=FakeDatabase(True))
        self.assertEqual(["10.0.0.0/8"], targets.v4)
        self.assertEqual(["2001:db8::/32"], targets.v6)
        self.assertFalse(manager.routes_all_traffic(targets))

    def test_exclude_lan_contains_ipv4_and_ipv6_local_ranges(self):
        config = {
            "enabled": True,
            "mode": model.MODE_EXCLUDE,
            "exclude_lan": True,
            "items": [],
        }
        targets = model.build_targets(config=config, db=FakeDatabase(True))
        self.assertIn("10.0.0.0/8", targets.v4)
        self.assertIn("fc00::/7", targets.v6)
        self.assertTrue(manager.routes_all_traffic(targets))


class LinuxRouteTagTest(unittest.TestCase):
    """Main-table routes must be removable even when the state file is gone."""

    def setUp(self):
        self.config_dir = tempfile.TemporaryDirectory(prefix="pvpn-split-tag-")
        self.env = mock.patch.dict(
            os.environ, {"PVPN_CONFIG_DIR": self.config_dir.name}, clear=False
        )
        self.env.start()
        from pvpn_cli.split.linux import LinuxSplitBackend

        self.backend = LinuxSplitBackend()
        self.calls = []

        def fake_run(args, check=False, quiet=False):
            self.calls.append(list(args))
            return 0

        self.backend._run = fake_run
        self.backend._remove_marking = lambda: None
        self.backend.release_cgroup = lambda: None

    def tearDown(self):
        self.env.stop()
        self.config_dir.cleanup()

    def test_network_routes_carry_the_split_protocol_tag(self):
        self.assertTrue(
            self.backend._network_route("188.40.167.81/32", False, "awg0", "192.168.0.1", "wlo1")
        )
        self.assertEqual(
            [
                "ip", "-4", "route", "replace", "188.40.167.81/32",
                "via", "192.168.0.1", "dev", "wlo1", "proto", str(model.ROUTE_PROTO),
            ],
            self.calls[-1],
        )
        self.assertTrue(self.backend._network_route("2001:db8::/32", True, "awg0", None, None))
        self.assertEqual(["proto", str(model.ROUTE_PROTO)], self.calls[-1][-2:])

    def test_teardown_flushes_tagged_routes_without_a_state_file(self):
        self.backend.teardown({})
        for flag in ("-4", "-6"):
            self.assertIn(
                ["ip", flag, "route", "flush", "table", "main", "proto", str(model.ROUTE_PROTO)],
                self.calls,
            )


class ManagerPrivilegeTest(unittest.TestCase):
    """An unprivileged caller must never drop the record of live routes."""

    def setUp(self):
        self.config_dir = tempfile.TemporaryDirectory(prefix="pvpn-split-priv-")
        self.env = mock.patch.dict(
            os.environ, {"PVPN_CONFIG_DIR": self.config_dir.name}, clear=False
        )
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.config_dir.cleanup()

    def test_unprivileged_apply_and_teardown_keep_state_and_kernel_untouched(self):
        model.write_state({"networks": ["188.40.167.81/32"], "tunnel_interface": "awg0"})
        backend = mock.Mock()
        with mock.patch.object(manager, "has_privileges", return_value=False), \
                mock.patch.object(manager, "get_backend", return_value=backend), \
                mock.patch.object(manager, "stop_agent") as stop_agent:
            with self.assertRaises(manager.SplitPrivilegeError):
                manager.apply(tunnel_interface="awg0", db=FakeDatabase(enabled=False))
            manager.teardown(log=lambda message: None)
        backend.teardown.assert_not_called()
        backend.apply.assert_not_called()
        stop_agent.assert_not_called()
        self.assertEqual(["188.40.167.81/32"], model.read_state().get("networks"))

    def test_reapply_without_engine_is_a_noop(self):
        with mock.patch.object(manager, "engine_running", return_value=False):
            self.assertFalse(manager.reapply()["applied"])

    def test_live_tunnel_works_without_split_state(self):
        import json

        with open(os.path.join(self.config_dir.name, "routing_state.json"), "w") as handle:
            json.dump({"tun_iface": "awg0"}, handle)
        with mock.patch.object(manager, "engine_running", return_value=True), \
                mock.patch.object(manager, "_interface_address", return_value="10.2.0.2"):
            tunnel = manager.live_tunnel()
        self.assertEqual("awg0", tunnel["tunnel_interface"])
        self.assertEqual("10.2.0.2", tunnel["tunnel_ip4"])



@unittest.skipIf(not hasattr(os, "geteuid"), "POSIX ownership")
class ConfigOwnershipTest(unittest.TestCase):
    """A save made by root must stay readable for the desktop user."""

    def setUp(self):
        self.config_dir = tempfile.TemporaryDirectory(prefix="pvpn-split-owner-")
        self.addCleanup(self.config_dir.cleanup)
        env = mock.patch.dict(os.environ, {"PVPN_CONFIG_DIR": self.config_dir.name}, clear=False)
        env.start()
        self.addCleanup(env.stop)

    def test_root_hands_the_config_back_to_the_directory_owner(self):
        info = os.stat(self.config_dir.name)
        if info.st_uid == 0:
            self.skipTest("the test directory belongs to root")
        with mock.patch.object(model.os, "geteuid", return_value=0), \
                mock.patch.object(model.os, "chown") as chown:
            model.save_config(model.default_config())
        self.assertEqual(1, chown.call_count)
        path, uid, gid = chown.call_args[0]
        self.assertTrue(os.path.basename(path).startswith(".split_tunnel-"))
        self.assertEqual((info.st_uid, info.st_gid), (uid, gid))

    def test_desktop_user_save_keeps_ownership_untouched(self):
        with mock.patch.object(model.os, "geteuid", return_value=1000), \
                mock.patch.object(model.os, "chown") as chown:
            model.save_config(model.default_config())
        chown.assert_not_called()


class SplitDomainZoneTest(unittest.TestCase):
    """Whole-zone rules (*.ru, *.рф) ported from the Android client."""

    def setUp(self):
        self.config_dir = tempfile.TemporaryDirectory(prefix="pvpn-split-zone-")
        self.env = mock.patch.dict(
            os.environ, {"PVPN_CONFIG_DIR": self.config_dir.name}, clear=False
        )
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.config_dir.cleanup()

    def test_normalize_domain_accepts_zones(self):
        self.assertEqual("*.ru", model.normalize_domain("*.ru"))
        self.assertEqual("*.ru", model.normalize_domain(".RU"))
        self.assertEqual("*.xn--p1ai", model.normalize_domain("*.\u0440\u0444"))
        self.assertEqual("example.com", model.normalize_domain("https://Example.COM/path"))

    def test_normalize_domain_rejects_bad_wildcards(self):
        for value in ("*", "*.", "a.*.ru", "localhost", "1.2.3.4"):
            with self.assertRaises(model.SplitConfigError, msg=value):
                model.normalize_domain(value)

    def test_display_domain_decodes_idna(self):
        self.assertEqual("*.\u0440\u0444", model.display_domain("*.xn--p1ai"))
        self.assertTrue(model.is_domain_zone("*.ru"))
        self.assertFalse(model.is_domain_zone("example.ru"))

    def test_zones_become_engine_suffixes(self):
        db = FakeDatabase(enabled=True)
        model.update_config(
            {
                "enabled": True,
                "items": [
                    {"type": "domain", "value": "*.ru"},
                    {"type": "domain", "value": "*.\u0440\u0444"},
                ],
            },
            db=db,
        )
        targets = model.build_targets(db=db, resolve_domains=False)
        self.assertEqual(["ru", "xn--p1ai"], sorted(targets.domain_suffixes))
        self.assertNotIn("*.ru", targets.domains)
        self.assertTrue(model.engine_routes_domains(targets))
        section = model.engine_section(targets, "eth0", model.FWMARK)
        self.assertIn("[SplitTunnel]", section)
        self.assertIn("DomainSuffix = ru", section)
        self.assertIn("DomainSuffix = xn--p1ai", section)
        self.assertIn("BypassInterface = eth0", section)
        self.assertIn("BypassMark = %d" % model.FWMARK, section)

    def test_engine_section_is_empty_without_domain_rules(self):
        db = FakeDatabase(enabled=True)
        model.update_config(
            {"enabled": True, "items": [{"type": "ip", "value": "203.0.113.0/24"}]}, db=db
        )
        targets = model.build_targets(db=db, resolve_domains=False)
        self.assertEqual("", model.engine_section(targets, "eth0"))

    def test_engine_section_drops_injected_interface(self):
        db = FakeDatabase(enabled=True)
        model.update_config({"enabled": True, "items": [{"type": "domain", "value": "*.ru"}]}, db=db)
        targets = model.build_targets(db=db, resolve_domains=False)
        section = model.engine_section(targets, "eth0\nMode = include")
        self.assertNotIn("BypassInterface", section)
        self.assertEqual(1, section.count("Mode = "))


if __name__ == "__main__":
    unittest.main()
