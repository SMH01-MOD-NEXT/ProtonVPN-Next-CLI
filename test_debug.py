"""Tests for the developer tools behind the Debug screen."""

import base64
import contextlib
import datetime
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

os.environ["PVPN_DISABLE_SENTRY"] = "1"

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from pvpn_cli import api as api_module
from pvpn_cli import debug_routes
from pvpn_cli.auth import ProtonAuthApi
from pvpn_cli.database import Database
from pvpn_cli.vpn import ProtonVpnApi

KEY = base64.b64encode(bytes(range(32))).decode()
TOKEN = "secret"
HEADERS = {"Authorization": f"Bearer {TOKEN}"}
ENDPOINTS = (
    ("get", "/api/debug/info"), ("get", "/api/debug/session"), ("post", "/api/debug/session"),
    ("post", "/api/debug/session/refresh"), ("post", "/api/debug/cert/expire"),
    ("get", "/api/debug/config"), ("get", "/api/debug/domains"), ("post", "/api/debug/reset"),
)


def android_session(**changes):
    data = {"accessToken": "access", "refreshToken": "refresh", "sessionId": "uid", "userId": "user",
            "wgPrivateKey": KEY, "wgCertificate": "CERT", "certExpiresAt": 2000, "certRefreshAt": 1000}
    data.update(changes)
    return json.dumps({key: value for key, value in data.items() if value is not None})


def certificate_pem():
    key = ed25519.Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "test")])
    start = datetime.datetime(2026, 1, 2, 12, 0, tzinfo=datetime.timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(1).not_valid_before(start).not_valid_after(start + datetime.timedelta(days=30))
                   .sign(key, None))
    return certificate.public_bytes(serialization.Encoding.PEM).decode(), start


class DebugTestCase(unittest.TestCase):
    debug = True
    token = TOKEN

    def setUp(self):
        self.config_dir = tempfile.mkdtemp(prefix="pvpn-debug-")
        self.addCleanup(shutil.rmtree, self.config_dir, ignore_errors=True)
        environment = mock.patch.dict(os.environ, {"PVPN_CONFIG_DIR": self.config_dir})
        environment.start()
        self.addCleanup(environment.stop)
        for name, value in (("global_debug_mode", self.debug), ("global_api_token", self.token)):
            patcher = mock.patch.object(api_module, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.db = Database()
        self.client = api_module.app.test_client()

    def call(self, method, url, **kwargs):
        with contextlib.redirect_stdout(io.StringIO()):
            return getattr(self.client, method)(url, headers=HEADERS, **kwargs)

    def login(self):
        self.db.save_session("access", "refresh", "uid", "user")
        self.db.update_certificate(KEY, "CERT", 2000, 1000)


class ReleaseBuildTest(DebugTestCase):
    debug = False

    def test_endpoints_do_not_exist_without_the_debug_flag(self):
        self.login()
        for method, url in ENDPOINTS:
            self.assertEqual(self.call(method, url).status_code, 404, url)
        self.assertEqual(self.db.get_session()["access_token"], "access")


class UnprotectedApiTest(DebugTestCase):
    token = None

    def test_endpoints_do_not_exist_without_an_api_token(self):
        self.login()
        for method, url in ENDPOINTS:
            self.assertEqual(getattr(self.client, method)(url).status_code, 404, url)


class AccessTest(DebugTestCase):
    def test_the_token_is_still_required(self):
        self.assertEqual(self.client.get("/api/debug/session").status_code, 401)


class SessionTest(DebugTestCase):
    def test_export_uses_the_android_format_without_defaults(self):
        self.db.save_session("access", "refresh", "uid", "")
        with mock.patch.object(ProtonVpnApi, "fetch_max_tier", return_value=0):
            text = self.call("get", "/api/debug/session").get_json()["session"]

        self.assertEqual(text, '{"accessToken":"access","refreshToken":"refresh","sessionId":"uid","userId":""}')

    def test_export_round_trips_through_import(self):
        self.login()
        self.db.set_setting("extended_cert", "true")
        with mock.patch.object(ProtonVpnApi, "fetch_max_tier", return_value=2):
            text = self.call("get", "/api/debug/session").get_json()["session"]

        parsed = debug_routes.parse_session(text)

        self.assertEqual(parsed["wgPrivateKey"], KEY)
        self.assertEqual((parsed["userTier"], parsed["certExpiresAt"], parsed["certRefreshAt"]), (2, 2000, 1000))
        self.assertTrue(parsed["isExtendedCertEnabled"])

    def test_export_without_a_session_fails(self):
        with mock.patch.object(ProtonVpnApi, "fetch_max_tier", return_value=None):
            response = self.call("get", "/api/debug/session")

        self.assertEqual(response.status_code, 400)

    def test_invalid_sessions_are_rejected(self):
        invalid = (
            None, "", "[]", "{", android_session(extra=1), android_session(accessToken=""),
            android_session(accessToken="a\r\nX: y"), android_session(refreshToken=None),
            android_session(userId=None), android_session(wgPrivateKey="a\nPostUp = x"),
            android_session(wgPrivateKey=base64.b64encode(b"short").decode()),
            android_session(certExpiresAt=True), android_session(certExpiresAt=2 ** 70),
            android_session(isExtendedCertEnabled="yes"), "[" * 100000,
        )
        self.login()
        for text in invalid:
            response = self.call("post", "/api/debug/session", json={"session": text})
            self.assertEqual(response.get_json()["code"], "invalid_session", str(text)[:80])
        self.assertEqual(self.db.get_session()["access_token"], "access")

    def test_android_only_fields_are_accepted(self):
        parsed = debug_routes.parse_session(android_session(id=1, vpnDns="10.2.0.1", wgPublicKeyPem="PEM"))

        self.assertEqual(parsed["accessToken"], "access")

    def test_import_replaces_the_session_and_does_not_inherit_the_certificate(self):
        self.login()
        text = android_session(accessToken="other", wgPrivateKey=None, wgCertificate=None)
        with mock.patch.object(ProtonVpnApi, "fetch_servers") as fetch:
            response = self.call("post", "/api/debug/session", json={"session": text})

        self.assertTrue(response.get_json()["success"])
        fetch.assert_called_once_with()
        stored = self.db.get_session()
        self.assertEqual(stored["access_token"], "other")
        self.assertIsNone(stored["wg_private_key"])

    def test_import_keeps_the_session_when_the_servers_cannot_be_fetched(self):
        with mock.patch.object(ProtonVpnApi, "fetch_servers", side_effect=Exception("offline")):
            response = self.call("post", "/api/debug/session", json={"session": android_session()})

        self.assertEqual(response.get_json(), {"success": False, "error": "offline"})
        self.assertEqual(self.db.get_session()["wg_private_key"], KEY)

    def test_import_waits_for_no_vpn_operation(self):
        self.assertTrue(api_module.connection_operation_lock.acquire(blocking=False))
        self.addCleanup(api_module.connection_operation_lock.release)

        response = self.call("post", "/api/debug/session", json={"session": android_session()})

        self.assertEqual(response.status_code, 409)
        self.assertIsNone(self.db.get_session())


class CertificateTest(DebugTestCase):
    def test_info_reads_the_dates_from_the_certificate(self):
        pem, start = certificate_pem()
        self.db.save_session("access", "refresh", "uid", "user")
        self.db.update_certificate(KEY, pem, 2000, 1000)
        with mock.patch.object(ProtonVpnApi, "fetch_max_tier", return_value=None):
            info = self.call("get", "/api/debug/info").get_json()

        self.assertEqual(info["session"]["issued"], start.astimezone().strftime("%Y-%m-%d %H:%M:%S"))
        self.assertIsNone(info["session"]["tier"])
        self.assertEqual(info["session"]["session_id"], "uid")
        self.assertEqual(set(info["device"]), {"model", "brand", "os"})

    def test_info_without_a_session(self):
        self.assertIsNone(self.call("get", "/api/debug/info").get_json()["session"])

    def test_expiring_the_certificate_keeps_the_key(self):
        self.login()
        with mock.patch.object(debug_routes.time, "time", return_value=10_000):
            self.assertTrue(self.call("post", "/api/debug/cert/expire").get_json()["success"])

        stored = self.db.get_session()
        self.assertEqual((stored["cert_expires_at"], stored["cert_refresh_at"]), (9995, 9995))
        self.assertEqual((stored["wg_private_key"], stored["wg_certificate"]), (KEY, "CERT"))


class ExportTest(DebugTestCase):
    SERVER = [{"ID": "1", "Name": "NL FREE/#1",
               "Servers": [{"EntryIP": "185.1.2.3", "X25519PublicKey": "public"}]}]

    def test_config_is_the_engine_configuration_of_the_server(self):
        self.login()
        self.db.save_servers(self.SERVER)
        self.db.set_setting("active_awg_mode", "custom")
        self.db.set_setting("active_awg_custom_params", "jc=4")

        data = self.call("get", "/api/debug/config?server_id=1").get_json()

        self.assertEqual(data["file_name"], "proton_NL_FREE_#1.conf")
        lines = data["content"].splitlines()
        for line in ("[Interface]", f"PrivateKey = {KEY}", "Jc = 4", "[Peer]", "Endpoint = 185.1.2.3:51820"):
            self.assertIn(line, lines)

    def test_unknown_server(self):
        self.assertEqual(self.call("get", "/api/debug/config?server_id=9").status_code, 404)

    def test_domains_are_asked_for_with_the_session(self):
        self.login()
        with mock.patch.object(ProtonAuthApi, "_get", return_value={"Code": 1000, "Domains": ["proton.me"]}) as get:
            data = self.call("get", "/api/debug/domains").get_json()

        self.assertEqual(data["domains"], ["proton.me"])
        url, headers = get.call_args.args
        self.assertTrue(url.endswith("/core/v4/domains/available?Type=login"))
        self.assertEqual(headers["x-pm-uid"], "uid")


class ResetTest(DebugTestCase):
    def test_reset_deletes_everything_and_restores_the_defaults(self):
        self.login()
        self.db.set_setting("kill_switch", "true")
        self.db.save_servers(ExportTest.SERVER)
        leftovers = [os.path.join(self.config_dir, name)
                     for name in ("connection.conf", "split_tunnel.json", "netshield")]
        for path in leftovers[:2]:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("data")
        os.mkdir(leftovers[2])
        with mock.patch.object(api_module, "tunnel_is_active", return_value=False):
            self.assertTrue(self.call("post", "/api/debug/reset").get_json()["success"])

        self.assertIsNone(self.db.get_session())
        self.assertIsNone(self.db.get_setting("kill_switch"))
        self.assertEqual(self.db.get_server_count(), 0)
        self.assertTrue(self.db.get_awg_configs())
        self.assertEqual([path for path in leftovers if os.path.exists(path)], [])

    def test_reset_is_refused_while_the_tunnel_is_up(self):
        self.login()
        with mock.patch.object(api_module, "tunnel_is_active", return_value=True):
            response = self.call("post", "/api/debug/reset")

        self.assertEqual(response.status_code, 409)
        self.assertIsNotNone(self.db.get_session())


if __name__ == "__main__":
    unittest.main()
