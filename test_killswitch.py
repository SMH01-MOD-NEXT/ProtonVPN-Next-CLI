import contextlib
import io
import os
import tempfile
import unittest
from unittest import mock

from pvpn_cli import killswitch
from pvpn_cli.cli.commands import connection
from pvpn_cli.privileged_service import _validate_action_args
from pvpn_cli.routing import RoutingManager

ENDPOINT = ["185.1.2.3"]


def _completed(returncode=0, stderr=""):
    return mock.Mock(returncode=returncode, stdout="", stderr=stderr)


class RulesetTest(unittest.TestCase):
    def test_replacement_is_atomic_and_drops_by_default(self):
        script = killswitch.build_ruleset("awg0", ENDPOINT)
        lines = script.splitlines()
        self.assertEqual("table inet pvpn_killswitch {}", lines[0])
        self.assertEqual("delete table inet pvpn_killswitch", lines[1])
        self.assertIn("type filter hook output priority 0; policy drop;", script)
        self.assertIn('oifname "lo" accept', script)
        self.assertIn('oifname "awg0" accept', script)
        self.assertIn("ip daddr { 185.1.2.3/32 } accept", script)
        self.assertIn("udp sport 68 udp dport 67 accept", script)

    def test_lan_is_allowed_only_on_request(self):
        closed = killswitch.build_ruleset("awg0", ENDPOINT)
        self.assertNotIn("192.168.0.0/16", closed)
        opened = killswitch.build_ruleset("awg0", ENDPOINT, allow_lan=True)
        self.assertIn("192.168.0.0/16", opened)
        self.assertIn("fe80::/10", opened)

    def test_split_bypass_and_excluded_addresses_pass(self):
        script = killswitch.build_ruleset(
            "awg0", ENDPOINT, bypass_ips=["1.1.1.1", "2606:4700::/32", "junk"]
        )
        self.assertIn("meta mark 0x51820 accept", script)
        self.assertIn("ip daddr { 1.1.1.1/32 } accept", script)
        self.assertIn("ip6 daddr { 2606:4700::/32 } accept", script)
        self.assertNotIn("junk", script)

    def test_untrusted_values_cannot_inject_rules(self):
        with self.assertRaises(killswitch.KillSwitchError):
            killswitch.build_ruleset('awg0" accept; flush ruleset', ENDPOINT)
        with self.assertRaises(killswitch.KillSwitchError):
            killswitch.build_ruleset("awg0", ["185.1.2.3; flush ruleset"])
        with self.assertRaises(killswitch.KillSwitchError):
            killswitch.build_ruleset("awg0", [])


class NftCommandTest(unittest.TestCase):
    def test_engage_pipes_the_script_to_nft(self):
        with mock.patch.object(killswitch, "nft_binary", return_value="/usr/bin/nft"), \
                mock.patch.object(killswitch.subprocess, "run", return_value=_completed()) as run:
            killswitch.engage("awg0", ENDPOINT, elevate=lambda cmd: ["sudo"] + cmd)
        args, kwargs = run.call_args
        self.assertEqual(["sudo", "/usr/bin/nft", "-f", "-"], args[0])
        self.assertIn("policy drop;", kwargs["input"])

    def test_engage_reports_nft_errors(self):
        with mock.patch.object(killswitch, "nft_binary", return_value="/usr/bin/nft"), \
                mock.patch.object(killswitch.subprocess, "run", return_value=_completed(1, "Error: syntax")):
            with self.assertRaises(killswitch.KillSwitchError) as ctx:
                killswitch.engage("awg0", ENDPOINT)
        self.assertIn("syntax", str(ctx.exception))

    def test_missing_nft_fails_engage_but_not_release(self):
        with mock.patch.object(killswitch, "nft_binary", return_value=None):
            with self.assertRaises(killswitch.KillSwitchError):
                killswitch.engage("awg0", ENDPOINT)
            self.assertFalse(killswitch.release())
            self.assertFalse(killswitch.is_engaged())

    def test_release_is_idempotent(self):
        with mock.patch.object(killswitch, "nft_binary", return_value="/usr/bin/nft"), \
                mock.patch.object(killswitch.subprocess, "run", return_value=_completed(1)) as run:
            self.assertFalse(killswitch.release())
        self.assertEqual(["/usr/bin/nft", "delete", "table", "inet", "pvpn_killswitch"], run.call_args[0][0])
        with mock.patch.object(killswitch, "nft_binary", return_value="/usr/bin/nft"), \
                mock.patch.object(killswitch.subprocess, "run", return_value=_completed(0)):
            self.assertTrue(killswitch.release())


class BrokerActionTest(unittest.TestCase):
    def test_killswitch_accepts_only_on_and_off(self):
        self.assertEqual(["killswitch", "on"], _validate_action_args("killswitch", ["killswitch", "on"]))
        self.assertEqual(["killswitch", "off"], _validate_action_args("killswitch", ["killswitch", "off"]))
        for bad in (["killswitch"], ["killswitch", "on", "extra"], ["killswitch", "--flush"], ["disconnect"]):
            with self.assertRaises(ValueError):
                _validate_action_args("killswitch", bad)


class RoutingIntegrationTest(unittest.TestCase):
    def setUp(self):
        self.rm = RoutingManager("")
        self.rm.is_windows = False
        self.rm.state_file = "/nonexistent/pvpn-next/routing_state.json"

    def test_teardown_releases_unless_kept(self):
        with mock.patch.object(self.rm, "_teardown_split_tunneling"), \
                mock.patch.object(self.rm, "_release_killswitch") as release:
            self.rm.teardown_routing()
            self.rm.teardown_routing(keep_killswitch=True)
        self.assertEqual(1, release.call_count)

    def test_engage_follows_the_setting_and_split_mode(self):
        with mock.patch("pvpn_cli.killswitch.engage") as engage, \
                mock.patch("pvpn_cli.killswitch.release") as release, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(self.rm._engage_killswitch("awg0", "185.1.2.3", False, [], True, enabled=False))
            self.assertFalse(self.rm._engage_killswitch("awg0", "185.1.2.3", False, [], False, enabled=True))
            engage.assert_not_called()
            self.assertTrue(self.rm._engage_killswitch("awg0", "185.1.2.3", True, ["1.1.1.1"], True, enabled=True))
        engage.assert_called_once()
        self.assertEqual((["awg0", ["185.1.2.3"]]), list(engage.call_args[0]))
        self.assertTrue(engage.call_args[1]["allow_lan"])
        self.assertEqual(2, release.call_count)

    def test_engage_failure_does_not_abort_the_connection(self):
        with mock.patch("pvpn_cli.killswitch.engage", side_effect=killswitch.KillSwitchError("no nft")), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertFalse(self.rm._engage_killswitch("awg0", "185.1.2.3", False, [], True, enabled=True))
        self.assertIn("Kill switch could not be enabled", out.getvalue())


class ReplacementKillSwitchTest(unittest.TestCase):
    def connect_over_existing_tunnel(self, connect):
        with tempfile.TemporaryDirectory() as directory:
            state_file = os.path.join(directory, "routing_state.json")
            open(state_file, "w").close()
            with mock.patch.object(connection, "get_config_dir", return_value=directory), \
                    mock.patch.object(connection, "_connect", side_effect=lambda *_: connect(state_file)), \
                    mock.patch.object(connection, "_release_killswitch") as release:
                try:
                    connection.do_connect("NL#2", None)
                except SystemExit:
                    pass
            return release

    def test_released_when_the_new_tunnel_never_started(self):
        def fail(state_file):
            os.remove(state_file)
            raise SystemExit(1)

        self.connect_over_existing_tunnel(fail).assert_called_once_with()

    def test_kept_when_the_new_tunnel_is_set_up(self):
        self.connect_over_existing_tunnel(lambda _state_file: None).assert_not_called()


if __name__ == "__main__":
    unittest.main()
