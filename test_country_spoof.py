"""Tests for country spoofing (x-pm-country on Proton API requests)."""

import os
import shutil
import tempfile
import unittest
import urllib.request
from unittest import mock

os.environ["PVPN_DISABLE_SENTRY"] = "1"

from pvpn_cli import api_bypass as ab
from pvpn_cli import country_spoof as cs


class FakeDb:
    def __init__(self, values=None):
        self.values = dict(values or {})

    def get_setting(self, key, default=None):
        return self.values.get(key, default)

    def set_setting(self, key, value):
        self.values[key] = value


def enabled_db(code="US", null="false"):
    return FakeDb({cs.KEY_ENABLED: "true", cs.KEY_NULL: null, cs.KEY_CODE: code})


def header_of(req):
    return req.get_header(cs.HEADER.capitalize())


class NormalizeCodeTest(unittest.TestCase):
    def test_uppercases_and_trims(self):
        self.assertEqual("DE", cs.normalize_code(" de "))

    def test_partial_and_empty_codes_are_storable(self):
        self.assertEqual("", cs.normalize_code(""))
        self.assertEqual("", cs.normalize_code(None))
        self.assertEqual("U", cs.normalize_code("u"))

    def test_rejects_anything_but_two_ascii_letters(self):
        for bad in ("USA", "U1", "\u0420\u0423", "U\rX", "U\nX", "--", 12):
            self.assertIsNone(cs.normalize_code(bad), repr(bad))

    def test_surrounding_whitespace_never_reaches_the_header(self):
        self.assertEqual("U", cs.normalize_code("U\r\n"))


class HeaderValueTest(unittest.TestCase):
    def test_disabled_sends_nothing(self):
        self.assertIsNone(cs.header_value(FakeDb({cs.KEY_CODE: "US"})))

    def test_enabled_sends_the_code(self):
        self.assertEqual("US", cs.header_value(enabled_db("us")))

    def test_null_spoof_sends_nothing(self):
        self.assertIsNone(cs.header_value(enabled_db("US", null="true")))

    def test_incomplete_or_invalid_code_sends_nothing(self):
        self.assertIsNone(cs.header_value(enabled_db("U")))
        self.assertIsNone(cs.header_value(enabled_db("")))
        self.assertIsNone(cs.header_value(enabled_db("U\r\nX")))


class ApplyTest(unittest.TestCase):
    def test_proton_request_gets_the_header(self):
        req = urllib.request.Request("https://vpn-api.proton.me/vpn/v2/logicals")
        cs.apply(req, enabled_db("NL"), ab.is_proton_api_host)
        self.assertEqual("NL", header_of(req))

    def test_other_hosts_are_untouched(self):
        req = urllib.request.Request("https://example.com/")
        cs.apply(req, enabled_db("NL"), ab.is_proton_api_host)
        self.assertIsNone(header_of(req))

    def test_stale_header_is_removed_when_disabled(self):
        req = urllib.request.Request("https://vpn-api.proton.me/vpn/v1/loads")
        req.add_header(cs.HEADER, "US")
        cs.apply(req, FakeDb(), ab.is_proton_api_host)
        self.assertIsNone(header_of(req))


class UrlopenIntegrationTest(unittest.TestCase):
    def open_and_capture(self, db, url="https://vpn-api.proton.me/vpn/v2/logicals"):
        captured = {}

        def fake_open(opener, req, timeout):
            captured["req"] = req
            return "response"

        route = {"url": url, "kind": "direct", "host": "vpn-api.proton.me"}
        with mock.patch.object(ab, "resolve_route", return_value=route), \
                mock.patch.object(ab, "_open", side_effect=fake_open):
            self.assertEqual("response", ab.urlopen(urllib.request.Request(url), db=db))
        return captured["req"]

    def test_bypass_urlopen_adds_the_header(self):
        self.assertEqual("FR", header_of(self.open_and_capture(enabled_db("FR"))))

    def test_header_uses_the_original_host_before_a_proxy_rewrite(self):
        captured = {}

        def fake_open(opener, req, timeout):
            captured["req"] = req
            return "response"

        route = {"url": "https://proxy.example/api/vpn/v2/logicals", "kind": "reverse_proxy", "host": "vpn-api.proton.me"}
        with mock.patch.object(ab, "resolve_route", return_value=route), \
                mock.patch.object(ab, "_open", side_effect=fake_open):
            ab.urlopen(urllib.request.Request("https://vpn-api.proton.me/vpn/v2/logicals"), db=enabled_db("FR"))
        self.assertEqual("FR", header_of(captured["req"]))
        self.assertEqual("https://proxy.example/api/vpn/v2/logicals", captured["req"].full_url)

    def test_disabled_spoofing_sends_no_header(self):
        self.assertIsNone(header_of(self.open_and_capture(FakeDb())))


class SettingsApiTest(unittest.TestCase):
    def setUp(self):
        self.config_dir = tempfile.mkdtemp(prefix="pvpn-spoof-")
        os.environ["PVPN_CONFIG_DIR"] = self.config_dir
        from pvpn_cli import api as api_module
        self.client = api_module.app.test_client()

    def tearDown(self):
        os.environ.pop("PVPN_CONFIG_DIR", None)
        shutil.rmtree(self.config_dir, ignore_errors=True)

    def test_round_trip(self):
        res = self.client.post("/api/settings", json={cs.KEY_ENABLED: True, cs.KEY_NULL: False, cs.KEY_CODE: "de"})
        self.assertEqual(200, res.status_code, res.get_data(as_text=True))
        settings = self.client.get("/api/settings").get_json()["settings"]
        self.assertEqual("true", settings[cs.KEY_ENABLED])
        self.assertEqual("false", settings[cs.KEY_NULL])
        self.assertEqual("DE", settings[cs.KEY_CODE])

    def test_defaults(self):
        settings = self.client.get("/api/settings").get_json()["settings"]
        self.assertEqual("false", settings[cs.KEY_ENABLED])
        self.assertEqual("false", settings[cs.KEY_NULL])
        self.assertEqual("", settings[cs.KEY_CODE])

    def test_invalid_code_is_rejected(self):
        res = self.client.post("/api/settings", json={cs.KEY_CODE: "U\r\nX"})
        self.assertEqual(400, res.status_code)
        res = self.client.post("/api/settings", json={cs.KEY_ENABLED: "maybe"})
        self.assertEqual(400, res.status_code)


if __name__ == "__main__":
    unittest.main()
