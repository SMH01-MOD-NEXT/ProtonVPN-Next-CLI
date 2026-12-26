import contextlib
import io
import os
import shutil
import tempfile
import unittest
from unittest import mock

os.environ["PVPN_DISABLE_SENTRY"] = "1"

from pvpn_cli import api as api_module
from pvpn_cli import connection_health as health
from pvpn_cli.cli.commands import connection
from pvpn_cli.database import Database

DNS_TIMEOUT = "+0300 ERROR [12 5s] dns: exchange failed for example.com. IN A: context deadline exceeded"
HANDSHAKE = "DEBUG endpoint/wireguard[proxy]: peer(a) - received handshake response"


class FakeSocket:
    def __init__(self, fail=()):
        self.calls, self.fail = [], fail

    def setsockopt(self, *args):
        if "setsockopt" in self.fail:
            raise PermissionError("not allowed")
        self.calls.append(("device", args[-1]))

    def bind(self, address):
        self.calls.append(("bind", address))

    def settimeout(self, value):
        pass

    def connect(self, address):
        self.calls.append(("connect", address))

    def close(self):
        pass


class FakeContext:
    def __init__(self, broken=()):
        self.broken = broken

    def wrap_socket(self, sock, server_hostname):
        if server_hostname in self.broken:
            raise OSError("handshake timed out")
        return mock.MagicMock()


def probe(context, sock, platform_name="linux"):
    return health.probe_tunnel(socket_factory=lambda *_: sock, context_factory=lambda: context,
                               platform_name=platform_name)


class ProbeTest(unittest.TestCase):
    def test_probe_is_pinned_to_the_tunnel(self):
        sock = FakeSocket()
        self.assertTrue(probe(FakeContext(), sock))
        self.assertEqual(sock.calls, [("device", b"awg0\0"), ("connect", ("1.1.1.1", 443))])

        sock = FakeSocket()
        self.assertTrue(probe(FakeContext(), sock, platform_name="win32"))
        self.assertEqual(sock.calls[0], ("bind", ("10.2.0.2", 0)))

    def test_a_completed_tls_handshake_is_required(self):
        self.assertTrue(probe(FakeContext(broken=("one.one.one.one",)), FakeSocket()))
        self.assertFalse(probe(FakeContext(broken=("one.one.one.one", "dns.google")), FakeSocket()))

    def test_nothing_is_sent_when_the_socket_cannot_be_pinned(self):
        sock = FakeSocket(fail=("setsockopt",))
        self.assertFalse(probe(FakeContext(), sock))
        self.assertEqual(sock.calls, [])


class WaitTest(unittest.TestCase):
    def wait(self, mode, results, cancelled=lambda: False):
        clock = [0.0]
        outcomes = iter(results)

        def fake_probe(timeout):
            clock[0] += 3.0
            return next(outcomes, False)

        usable = health.wait_until_usable(mode, cancelled, fake_probe, lambda: clock[0], lambda _: None)
        return usable, clock[0]

    def test_returns_as_soon_as_the_tunnel_answers(self):
        self.assertEqual(self.wait("balanced", [False, True]), (True, 6.0))

    def test_gives_up_at_the_deadline_of_the_mode(self):
        self.assertEqual(self.wait("balanced", []), (False, 9.0))
        self.assertEqual(self.wait("aggressive", []), (False, 6.0))

    def test_cancel_stops_probing(self):
        self.assertEqual(self.wait("balanced", [True], cancelled=lambda: True), (False, 0.0))


class CommandLineWaitTest(unittest.TestCase):
    def wait(self, mode, required, gui=False):
        db = mock.Mock()
        db.get_setting.side_effect = lambda key, default="": (
            "true" if required and key == "connection_verification_required" else default)
        environment = {"PVPN_GUI_MODE": "1" if gui else ""}
        with mock.patch.dict(os.environ, environment), \
                mock.patch.object(health, "wait_until_usable", return_value=True) as wait, \
                contextlib.redirect_stdout(io.StringIO()):
            connection._wait_for_usable_tunnel(db, mode)
        return wait.call_count

    def test_only_required_health_modes_wait_outside_the_gui(self):
        self.assertEqual(1, self.wait("balanced", required=True))
        self.assertEqual(1, self.wait("aggressive", required=True))
        self.assertEqual(0, self.wait("balanced", required=False))
        self.assertEqual(0, self.wait("handshake", required=True))
        self.assertEqual(0, self.wait("balanced", required=True, gui=True))


class TransportFailureTest(unittest.TestCase):
    def test_only_transport_errors_on_tunnel_paths_count(self):
        self.assertTrue(health.is_transport_failure(DNS_TIMEOUT))
        self.assertTrue(health.is_transport_failure("ERROR outbound/vless[hop]: write: broken pipe"))
        self.assertTrue(health.is_transport_failure("ERROR endpoint/wireguard[proxy]: network is unreachable"))
        self.assertFalse(health.is_transport_failure("ERROR dns: exchange failed: NXDOMAIN"))
        self.assertFalse(health.is_transport_failure("ERROR inbound/tun: i/o timeout"))
        self.assertFalse(health.is_transport_failure(HANDSHAKE))


class TransportMonitorTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="pvpn-health-")
        self.errors = os.path.join(self.dir, "client.log")
        self.handshakes = os.path.join(self.dir, "awg.log")
        self.write(self.errors, DNS_TIMEOUT, DNS_TIMEOUT)
        self.monitor = health.TransportMonitor()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def write(self, path, *lines, mode="a"):
        with open(path, mode, encoding="utf-8") as handle:
            handle.write("".join(line + "\n" for line in lines))

    def poll(self, now, mode="balanced"):
        return self.monitor.poll(mode, self.errors, self.handshakes, now)

    def test_earlier_lines_are_ignored_and_two_failures_reconnect(self):
        self.assertFalse(self.poll(100))
        self.write(self.errors, DNS_TIMEOUT)
        self.assertFalse(self.poll(101))
        self.write(self.errors, DNS_TIMEOUT)
        self.assertTrue(self.poll(102))

    def test_aggressive_mode_reconnects_on_the_first_failure(self):
        self.poll(100, "aggressive")
        self.write(self.errors, DNS_TIMEOUT)
        self.assertTrue(self.poll(101, "aggressive"))

    def test_failures_outside_the_window_do_not_add_up(self):
        self.poll(100)
        self.write(self.errors, DNS_TIMEOUT)
        self.poll(101)
        self.write(self.errors, DNS_TIMEOUT)
        self.assertFalse(self.poll(120))

    def test_a_handshake_response_resets_the_count(self):
        self.poll(100)
        self.write(self.errors, DNS_TIMEOUT)
        self.poll(101)
        self.write(self.handshakes, HANDSHAKE)
        self.write(self.errors, DNS_TIMEOUT)
        self.assertFalse(self.poll(102))

    def test_cooldown_survives_a_reset_and_old_failures_do_not_fire_later(self):
        self.poll(100, "aggressive")
        self.monitor.reconnecting(100)
        self.monitor.reset()
        self.poll(101, "aggressive")
        self.write(self.errors, DNS_TIMEOUT)
        self.assertFalse(self.poll(102, "aggressive"))
        self.assertFalse(self.poll(110, "aggressive"))
        self.write(self.errors, DNS_TIMEOUT)
        self.assertTrue(self.poll(111, "aggressive"))

    def test_truncated_log_and_partial_lines(self):
        self.poll(100, "aggressive")
        self.write(self.errors, DNS_TIMEOUT, mode="w")
        self.assertTrue(self.poll(101, "aggressive"))
        with open(self.errors, "a", encoding="utf-8") as handle:
            handle.write(DNS_TIMEOUT[:40])
        self.assertFalse(self.poll(102, "aggressive"))
        self.write(self.errors, DNS_TIMEOUT[40:])
        self.assertTrue(self.poll(103, "aggressive"))


class PreflightTest(unittest.TestCase):
    def test_tcp_proxy_must_answer(self):
        hop = {"protocol": "vless", "port": 443}
        self.assertTrue(health.proxy_is_reachable(hop, "192.0.2.1", connect=mock.MagicMock()))
        refused = mock.Mock(side_effect=ConnectionRefusedError)
        self.assertFalse(health.proxy_is_reachable(hop, "192.0.2.1", connect=refused))

    def test_udp_proxy_is_not_probed_over_tcp(self):
        connect = mock.Mock(side_effect=AssertionError("must not connect"))
        self.assertTrue(health.proxy_is_reachable({"protocol": "hysteria2", "port": 443}, "192.0.2.1", connect))


class WatcherTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="pvpn-watch-")
        os.environ["PVPN_CONFIG_DIR"] = self.dir
        self.db = Database()
        self.monitor = mock.Mock()
        self.monitor.poll.return_value = True

    def tearDown(self):
        os.environ.pop("PVPN_CONFIG_DIR", None)
        shutil.rmtree(self.dir, ignore_errors=True)

    def watch(self, mode="balanced", usable=False):
        with mock.patch.object(api_module, "tunnel_is_active", return_value=True), \
                mock.patch.object(api_module.connection_health, "probe_tunnel", return_value=usable), \
                mock.patch.object(api_module, "reconnect_unhealthy_tunnel") as reconnect:
            api_module.watch_transport(self.monitor, mode)
        return reconnect.call_count

    def test_reconnects_only_when_the_probe_also_fails(self):
        self.assertEqual(self.watch(usable=True), 0)
        self.monitor.recovered.assert_called_once()
        self.assertEqual(self.watch(), 1)

    def test_switches_are_respected(self):
        self.db.set_setting("connection_auto_reconnect", "false")
        self.assertEqual(self.watch(), 0)
        self.db.set_setting("connection_auto_reconnect", "true")
        self.db.set_setting("connection_failure_detection", "false")
        self.assertEqual(self.watch(), 0)
        self.assertEqual(self.watch(mode="disabled"), 0)

    def test_behavior_settings_round_trip(self):
        client = api_module.app.test_client()
        response = client.post("/api/settings", json={"connection_verification_mode": "aggressive",
                                                      "connection_verification_required": True})
        self.assertTrue(response.get_json()["success"])
        settings = client.get("/api/settings").get_json()["settings"]
        self.assertEqual(settings["connection_verification_mode"], "aggressive")
        self.assertEqual(settings["connection_verification_required"], "true")
        self.assertEqual(settings["connection_failure_detection"], "true")
        behavior = health.read_behavior(Database())
        self.assertTrue(behavior.require_verification and behavior.auto_reconnect)
        self.assertFalse(api_module.handshake_verification_enabled())


if __name__ == "__main__":
    unittest.main()
