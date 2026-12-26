"""Tests for the AmneziaWG settings of the Proton endpoint behind a proxy chain."""

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

os.environ["PVPN_DISABLE_SENTRY"] = "1"

from pvpn_cli import api as api_module
from pvpn_cli import chain_awg, proxy_chain
from pvpn_cli.cli.commands import connection
from pvpn_cli.database import Database

URL = "/api/settings/proxy-chain/awg"
SERVER = {"Name": "NL#1", "Servers": [{"EntryIP": "185.1.2.3", "X25519PublicKey": "public"}]}
CHAIN = ("[ProxyChain]\nProxy = cHJveHk=\n", "198.51.100.7", [{"name": "proxy"}])


def settings(**changes):
    values = chain_awg.defaults()
    values.update(changes)
    return values


class ConfigDirTestCase(unittest.TestCase):
    def setUp(self):
        self.config_dir = tempfile.mkdtemp(prefix="pvpn-chain-awg-")
        self.addCleanup(shutil.rmtree, self.config_dir, ignore_errors=True)
        environment = mock.patch.dict(os.environ, {"PVPN_CONFIG_DIR": self.config_dir})
        environment.start()
        self.addCleanup(environment.stop)
        self.db = Database()


class SettingsTest(ConfigDirTestCase):
    def test_defaults_when_nothing_readable_is_stored(self):
        self.assertEqual(chain_awg.defaults(), chain_awg.load(self.db))
        for stored in ("{broken", "[]", json.dumps({"params": "jc=1"})):
            with self.subTest(stored=stored):
                self.db.set_setting(chain_awg.KEY_SETTINGS, stored)
                self.assertEqual(chain_awg.defaults(), chain_awg.load(self.db))

    def test_save_and_load(self):
        value = settings(advanced_mode=True, selected="Chain", params="JC=5, REKEYTIMEOUT=7", junk_level=2,
                         configs=[{"name": "Chain", "params": "JC=5", "junk_level": 1}])

        self.assertTrue(chain_awg.save(self.db, value))

        self.assertEqual(value, chain_awg.load(self.db))

    def test_unknown_junk_level_falls_back_to_the_default_of_custom_configs(self):
        for level in (True, "2", 7, -1, None):
            with self.subTest(level=level):
                self.assertEqual(3, chain_awg.normalize(settings(junk_level=level))["junk_level"])

    def test_invalid_settings_are_not_saved(self):
        config = {"name": "Chain", "params": "JC=5"}
        many = [dict(config, name=str(index)) for index in range(chain_awg.MAX_CONFIGS + 1)]
        invalid = {
            "not an object": [],
            "configs not a list": settings(configs="x"),
            "too many configs": settings(configs=many),
            "duplicate name": settings(configs=[config, config]),
            "reserved name": settings(configs=[dict(config, name=chain_awg.STANDARD_CONFIG)]),
            "blank name": settings(configs=[dict(config, name="  ")]),
            "long name": settings(configs=[dict(config, name="n" * (chain_awg.MAX_NAME_LENGTH + 1))]),
            "line break in params": settings(params="JC=5\nPrivateKey = x"),
            "line break in a saved config": settings(configs=[dict(config, params="I1=a\nb")]),
            "long params": settings(params="j" * (chain_awg.MAX_PARAMS_LENGTH + 1)),
            "unknown selection": settings(selected="Missing"),
        }
        for name, value in invalid.items():
            with self.subTest(name):
                self.assertFalse(chain_awg.save(self.db, value))
        self.assertEqual("", self.db.get_setting(chain_awg.KEY_SETTINGS, ""))

    def test_only_an_enabled_chain_that_does_not_ignore_awg_uses_it(self):
        self.db.set_setting(chain_awg.KEY_IGNORE, "false")
        self.assertFalse(chain_awg.endpoint_uses_awg(self.db))
        self.db.set_setting(proxy_chain.KEY_ENABLED, "true")
        self.assertTrue(chain_awg.endpoint_uses_awg(self.db))
        self.db.set_setting(chain_awg.KEY_IGNORE, "true")
        self.assertFalse(chain_awg.endpoint_uses_awg(self.db))


class ApiTest(ConfigDirTestCase):
    def test_settings_round_trip_and_invalid_input(self):
        client = api_module.app.test_client()
        self.assertEqual(chain_awg.defaults(), client.get(URL).get_json()["awg"])
        value = settings(params="JC=5", junk_level=1)
        self.assertEqual(value, client.post(URL, json=value).get_json()["awg"])

        response = client.post(URL, json=settings(params="JC=5\nx"))

        self.assertEqual(400, response.status_code)
        self.assertFalse(response.get_json()["success"])
        self.assertEqual(value, client.get(URL).get_json()["awg"])


class ConnectConfigTest(ConfigDirTestCase):
    def connection_config(self, awg_str):
        """Runs connect up to the start of the engine and returns the configuration written for it."""
        engine = os.path.join(self.config_dir, "missing-engine")
        with mock.patch.object(connection, "ProtonVpnApi") as vpn, \
                mock.patch.object(connection, "get_config_dir", return_value=self.config_dir), \
                mock.patch.object(connection, "get_engine_path", return_value=engine), \
                mock.patch.object(Database, "get_session", return_value={"wg_private_key": "private"}), \
                mock.patch.object(proxy_chain, "prepare", return_value=CHAIN), \
                contextlib.redirect_stdout(io.StringIO()):
            vpn.return_value.get_server_by_name.return_value = SERVER
            with self.assertRaises(SystemExit):
                connection._connect("NL#1", awg_str)
        with open(os.path.join(self.config_dir, "connection.conf"), encoding="utf-8") as handle:
            return handle.read().splitlines()

    def test_chain_endpoint_takes_its_own_parameters(self):
        self.db.set_setting(proxy_chain.KEY_ENABLED, "true")
        self.db.set_setting(chain_awg.KEY_IGNORE, "false")
        chain_awg.save(self.db, settings(params="JC=5, HEADERPROTECTIONKEY=abc=, PERSISTENTKEEPALIVE=15-20"))

        lines = self.connection_config("jc=9")

        self.assertIn("Jc = 5", lines)
        self.assertNotIn("Jc = 9", lines)
        self.assertIn("Headerprotectionkey = abc=", lines)
        self.assertNotIn("Persistentkeepalive = 15-20", lines)
        self.assertGreater(lines.index("PersistentKeepalive = 15-20"), lines.index("[Peer]"))
        self.assertGreater(lines.index("EndpointObfuscation = true"), lines.index("[ProxyChain]"))

    def test_ignored_chain_keeps_the_direct_parameters(self):
        self.db.set_setting(proxy_chain.KEY_ENABLED, "true")
        chain_awg.save(self.db, settings(params="JC=5"))

        lines = self.connection_config("jc=9, i1=a\nPostUp = x")

        self.assertIn("Jc = 9", lines)
        self.assertIn("PersistentKeepalive = 25", lines)
        self.assertNotIn("EndpointObfuscation = true", lines)
        self.assertNotIn("PostUp = x", lines)


if __name__ == "__main__":
    unittest.main()
