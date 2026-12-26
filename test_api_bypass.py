"""Tests for the API block bypass (port of the Android strategies)."""

import base64
import hashlib
import json
import os
import socket
import struct
import tempfile
import threading
import time
import unittest
from datetime import datetime
from unittest import mock

os.environ.setdefault("PVPN_DISABLE_SENTRY", "1")

from pvpn_cli import api_bypass as ab

NOW = datetime(2026, 12, 12, 12, 0).timestamp()
API_URL = "https://vpn-api.proton.me/vpn/v2"
CONFIG = {
    "version": 2,
    "updatedAt": "2026-12-12T10:00:00Z",
    "events": [
        {"id": "a", "name": "Alpha", "url": "https://a.example.net/api", "enabled": True,
         "expiresAt": "31-12-2026"},
        {"id": "old", "name": "Old", "url": "https://old.example.net", "enabled": True,
         "expiresAt": "01-12-2026"},
        {"id": "off", "name": "Off", "url": "https://off.example.net", "enabled": False},
        {"id": "plain", "name": "Plain", "url": "http://plain.example.net", "enabled": True},
        {"id": "a", "name": "Duplicate", "url": "https://dup.example.net", "enabled": True},
    ],
    "event": {"id": "deno", "name": "Deno", "url": "https://deno.example.net/api/",
              "enabled": True, "expiresAt": "forever"},
}


class FakeDb:
    def __init__(self, values=None):
        self.values = dict(values or {})

    def get_setting(self, key, default=None):
        return self.values.get(key, default)

    def set_setting(self, key, value):
        self.values[key] = value


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as handle:
        handle.write(text)


class ProxyUrlTest(unittest.TestCase):
    def test_path_routing_keeps_path_and_query(self):
        self.assertEqual(
            "https://pkvnext.smh01.workers.dev/api/vpn/v2/logicals?Tier=0",
            ab.proxy_api_url("https://vpn-api.proton.me/vpn/v2/logicals?Tier=0", ab.CLOUDFLARE_URL, "path"))

    def test_verify_host_gets_prefix(self):
        self.assertEqual("https://pkvnext.smh01.workers.dev/api/verify/foo",
                         ab.proxy_api_url("https://verify.proton.me/foo", ab.CLOUDFLARE_URL, "path"))

    def test_auto_routing_uses_query_for_vercel(self):
        self.assertEqual(
            "https://x.vercel.app/api?__path=/verify-api/core/v4/captcha&x=1",
            ab.proxy_api_url("https://verify-api.proton.me/core/v4/captcha?x=1",
                             "https://x.vercel.app/api?__path=", "auto"))

    def test_proton_host_detection(self):
        self.assertTrue(ab.is_proton_api_host("vpn-api.proton.me"))
        self.assertTrue(ab.is_proton_api_host("api.protonvpn.ch"))
        self.assertFalse(ab.is_proton_api_host("notproton.me"))
        self.assertFalse(ab.is_proton_api_host("example.com"))


class SettingsTest(unittest.TestCase):
    def test_legacy_values_migrate(self):
        cases = {"1": (True, ab.STRATEGY_CLOUDFLARE), "2": (True, ab.STRATEGY_CLOUDFLARE),
                 "netlify": (True, ab.STRATEGY_CLOUDFLARE), "3": (True, ab.STRATEGY_DENO),
                 "0": (False, ab.DEFAULT_STRATEGY)}
        for legacy, (enabled, strategy) in cases.items():
            db = FakeDb({ab.KEY_LEGACY: legacy})
            self.assertEqual(enabled, ab.is_enabled(db), legacy)
            self.assertEqual(strategy, ab.get_strategy(db), legacy)

    def test_apply_choice(self):
        db = FakeDb()
        self.assertEqual((True, ab.STRATEGY_CLOUDFLARE), ab.apply_choice("cf", db))
        self.assertEqual("cloudflare", ab.status_value(db))
        self.assertEqual((False, ab.STRATEGY_CLOUDFLARE), ab.apply_choice("off", db))
        self.assertEqual("0", ab.status_value(db))
        self.assertEqual((True, ab.STRATEGY_CLOUDFLARE), ab.apply_choice("on", db))
        with self.assertRaises(ab.BypassError):
            ab.apply_choice("bogus", db)
        self.assertEqual(ab.STRATEGY_CLOUDFLARE, ab.get_strategy(db))
        with mock.patch.object(ab.byedpi, "is_available", return_value=True):
            self.assertEqual((True, ab.STRATEGY_BYEDPI), ab.apply_choice("bbd", db))

    def test_proxy_validation(self):
        db = FakeDb()
        self.assertEqual("::1", ab.set_proxy_settings("[::1]", "1081", "socks5", db=db)["host"])
        for kwargs in ({"host": "bad host"}, {"host": "u@h"}, {"port": "0"}, {"port": "x"},
                       {"proxy_type": "ftp"}, {"password": "p" * 256}):
            with self.assertRaises(ab.BypassError, msg=str(kwargs)):
                ab.set_proxy_settings(db=db, **kwargs)
        proxy = ab.get_proxy_settings(db)
        self.assertEqual(("::1", 1081, "socks"), (proxy["host"], proxy["port"], proxy["type"]))

    def test_http_proxy_credentials_are_quoted(self):
        handler = ab._proxy_handlers({"type": "http", "host": "127.0.0.1", "port": 8080,
                                      "username": "u s", "password": "p@"})[0]
        self.assertEqual("http://u%20s:p%40@127.0.0.1:8080", handler.proxies["https"])


class EventTest(unittest.TestCase):
    def setUp(self):
        self.entries = ab.usable_events(CONFIG)

    def test_catalogue_parsing(self):
        self.assertEqual(["a", "old", "deno"], [ab.stable_id(e) for e in self.entries])
        alpha, old, deno = self.entries
        self.assertEqual(datetime(2026, 12, 31, 23, 59, 59, 999000).timestamp(), ab.expiry_ts(alpha))
        self.assertTrue(ab.never_expires(deno))
        self.assertTrue(ab.is_expired(old, NOW))
        self.assertIsNone(ab.active_url(old, NOW))
        self.assertEqual("https://a.example.net/api/", ab.active_url(alpha, NOW))

    def test_selection_and_route(self):
        self.assertEqual("a", ab.stable_id(ab.selection_for_refresh(self.entries, "", False, NOW)))
        self.assertIsNone(ab.selection_for_refresh(self.entries, "gone", False, NOW))
        self.assertEqual("deno", ab.stable_id(ab.selection_for_refresh(self.entries, "", True, NOW)))
        self.assertEqual(("https://a.example.net/api/", "auto"),
                         ab.route_for_selection(self.entries, "a", NOW))
        self.assertEqual((ab.CLOUDFLARE_URL, "path"), ab.route_for_selection(self.entries, "old", NOW))

    def test_refresh_skips_broken_mirror_and_selects(self):
        db = FakeDb()
        ab.apply_choice("event", db)
        calls = []

        def fetch(url):
            calls.append(url)
            if len(calls) == 1:
                raise OSError("mirror down")
            return CONFIG

        self.assertEqual(ab.RESULT_UPDATED, ab.refresh_event_bypass(db, fetch=fetch, now=NOW, check_blocked=False))
        self.assertEqual(2, len(calls))
        self.assertIn("?t=", calls[0])
        self.assertEqual("a", db.get_setting(ab.KEY_EVENT_SELECTED))
        self.assertEqual(("https://a.example.net/api/", "auto"), ab.event_route(db, NOW))
        self.assertIsNone(ab.event_fallback_reason(db, NOW))
        self.assertFalse(ab.select_event("old", db, NOW))
        self.assertTrue(ab.select_event("deno", db, NOW))
        self.assertEqual("https://deno.example.net/api/", ab.event_route(db, NOW)[0])
        db.set_setting(ab.KEY_EVENT_SELECTED, "old")
        self.assertEqual("expired", ab.event_fallback_reason(db, NOW))
        db.set_setting(ab.KEY_EVENT_SELECTED, "missing")
        self.assertEqual("unavailable", ab.event_fallback_reason(db, NOW))

    def test_unsupported_version_is_unreachable(self):
        db = FakeDb()
        result = ab.refresh_event_bypass(db, fetch=lambda url: {"version": 3}, now=NOW, check_blocked=False)
        self.assertEqual(ab.RESULT_UNREACHABLE, result)

    def test_legacy_deno_moves_to_event(self):
        db = FakeDb({ab.KEY_LEGACY: "3"})
        ab.refresh_event_bypass(db, fetch=lambda url: CONFIG, now=NOW, check_blocked=False)
        self.assertEqual(ab.STRATEGY_EVENT, ab.get_strategy(db))
        self.assertEqual("deno", db.get_setting(ab.KEY_EVENT_SELECTED))


class RouteTest(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(ab, "any_vpn_active", return_value=False)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_route_kinds(self):
        db = FakeDb()
        self.assertEqual("direct", ab.resolve_route(API_URL, db)["kind"])
        ab.apply_choice("cloudflare", db)
        route = ab.resolve_route(API_URL, db)
        self.assertEqual("reverse_proxy", route["kind"])
        self.assertEqual(ab.CLOUDFLARE_URL + "/vpn/v2", route["url"])
        self.assertEqual("direct", ab.resolve_route("https://example.com/x", db)["kind"])
        ab.apply_choice("event", db)
        self.assertTrue(ab.resolve_route(API_URL, db)["url"].startswith(ab.CLOUDFLARE_URL))
        ab.apply_choice("mirrors", db)
        self.assertEqual("mirrors", ab.resolve_route(API_URL, db)["kind"])
        ab.set_proxy_settings("127.0.0.1", 1080, "socks", db=db)
        ab.apply_choice("custom", db)
        self.assertEqual("custom_proxy", ab.resolve_route(API_URL, db)["kind"])

    def test_active_vpn_pauses_bypass(self):
        db = FakeDb()
        ab.apply_choice("cloudflare", db)
        with mock.patch.object(ab, "any_vpn_active", return_value=True):
            self.assertEqual("direct", ab.resolve_route(API_URL, db)["kind"])


class VpnDetectionTest(unittest.TestCase):
    def test_tun_and_wireguard_count_tap_and_down_do_not(self):
        root = tempfile.mkdtemp()
        write(os.path.join(root, "awg0", "flags"), "0x1091\n")
        write(os.path.join(root, "awg0", "tun_flags"), "0x1001\n")
        write(os.path.join(root, "wg0", "flags"), "0x91\n")
        write(os.path.join(root, "wg0", "uevent"), "DEVTYPE=wireguard\nINTERFACE=wg0\n")
        write(os.path.join(root, "tap0", "flags"), "0x1003\n")
        write(os.path.join(root, "tap0", "tun_flags"), "0x1002\n")
        write(os.path.join(root, "down0", "flags"), "0x1002\n")
        write(os.path.join(root, "down0", "tun_flags"), "0x1001\n")
        write(os.path.join(root, "eth0", "flags"), "0x1003\n")
        self.assertEqual(["awg0", "wg0"], ab.vpn_interfaces(root))
        self.assertTrue(ab.any_vpn_active(root))
        self.assertTrue(ab.third_party_vpn_active(root))
        os.remove(os.path.join(root, "wg0", "uevent"))
        self.assertFalse(ab.third_party_vpn_active(root))

    def test_default_route_detection(self):
        proc = tempfile.mkdtemp()
        header = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
        write(os.path.join(proc, "route"), header + "eth0\t0000A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n")
        zeros = "0" * 32
        write(os.path.join(proc, "ipv6_route"),
              f"{zeros} 00 {zeros} 00 {zeros} ffffffff 00000001 00000000 00200200       lo\n")
        self.assertFalse(ab.has_default_route(proc))
        write(os.path.join(proc, "route"), header + "eth0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n")
        self.assertTrue(ab.has_default_route(proc))
        self.assertTrue(ab.has_default_route(os.path.join(proc, "missing")))


def recv_exact(conn, size):
    data = b""
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise OSError("closed")
        data += chunk
    return data


class FakeSocks5:
    """One-shot SOCKS5 server that upper-cases what it receives after CONNECT."""

    def __init__(self, credentials=None):
        self.credentials = credentials
        self.seen = {}
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        conn, _ = self.listener.accept()
        with conn, self.listener:
            count = recv_exact(conn, 2)[1]
            self.seen["methods"] = recv_exact(conn, count)
            if self.credentials:
                conn.sendall(b"\x05\x02")
                user = recv_exact(conn, recv_exact(conn, 2)[1])
                secret = recv_exact(conn, recv_exact(conn, 1)[0])
                if (user, secret) != self.credentials:
                    conn.sendall(b"\x01\x01")
                    return
                conn.sendall(b"\x01\x00")
            else:
                conn.sendall(b"\x05\x00")
            address_type = recv_exact(conn, 4)[3]
            if address_type == 3:
                host = recv_exact(conn, recv_exact(conn, 1)[0]).decode()
            else:
                host = socket.inet_ntoa(recv_exact(conn, 4))
            self.seen["dest"] = (host, struct.unpack(">H", recv_exact(conn, 2))[0])
            conn.sendall(b"\x05\x00\x00\x01" + bytes(4) + b"\x00\x00")
            conn.sendall(conn.recv(16).upper())


class Socks5Test(unittest.TestCase):
    def test_connect_with_authentication(self):
        server = FakeSocks5((b"me", b"pw"))
        with ab.socks5_connect("127.0.0.1", server.port, "vpn-api.proton.me", 443, "me", "pw", timeout=5) as sock:
            sock.sendall(b"ping")
            self.assertEqual(b"PING", sock.recv(16))
        self.assertEqual(b"\x00\x02", server.seen["methods"])
        self.assertEqual(("vpn-api.proton.me", 443), server.seen["dest"])

    def test_ip_literal_without_authentication(self):
        server = FakeSocks5()
        with ab.socks5_connect("127.0.0.1", server.port, "203.0.113.5", 8443, timeout=5) as sock:
            sock.sendall(b"x")
            self.assertEqual(b"X", sock.recv(16))
        self.assertEqual(("203.0.113.5", 8443), server.seen["dest"])

    def test_wrong_password_is_rejected(self):
        server = FakeSocks5((b"me", b"pw"))
        with self.assertRaises(OSError):
            ab.socks5_connect("127.0.0.1", server.port, "vpn-api.proton.me", 443, "me", "bad", timeout=5)


class FakeResponse:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode()

    def read(self, size=-1):
        return self.payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class DohTest(unittest.TestCase):
    def test_query_domain_matches_android(self):
        encoded = base64.b32encode(b"vpn-api.proton.me").decode().rstrip("=")
        self.assertEqual(encoded, ab.proton_base32(b"vpn-api.proton.me"))
        self.assertEqual(f"UID.d{encoded}.protonpro.xyz", ab.doh_query_domain("vpn-api.proton.me", "UID"))

    def test_txt_records_fall_through_to_next_provider(self):
        answer = {"Status": 0, "Answer": [{"type": 16, "data": '"192.0.2.10"'},
                                          {"type": 5, "data": "alias.example"},
                                          {"type": 16, "data": "2001:db8::1"}]}
        with mock.patch.object(ab.urllib.request, "urlopen",
                               side_effect=[OSError("blocked"), FakeResponse(answer)]) as opened:
            self.assertEqual(["192.0.2.10", "2001:db8::1"], ab.doh_txt_records("name.example"))
        self.assertEqual(2, opened.call_count)

    def test_discovered_ips_are_cached_with_ttl(self):
        db = FakeDb()
        found = ab.discover_mirror_ips("vpn-api.proton.me", db,
                                       txt_lookup=lambda name: ["2001:db8::2", "bogus", "198.51.100.7", "198.51.100.7"])
        self.assertEqual(["198.51.100.7", "2001:db8::2"], found)
        self.assertEqual(found, ab.cached_mirror_ips("vpn-api.proton.me", db))
        self.assertEqual([], ab.cached_mirror_ips("vpn-api.proton.me", db, now=time.time() + 2 * ab.DOH_FALLBACK_TTL))


try:
    import datetime as dt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    HAVE_CRYPTOGRAPHY = True
except ImportError:
    HAVE_CRYPTOGRAPHY = False


@unittest.skipUnless(HAVE_CRYPTOGRAPHY, "cryptography is not installed")
class PinTest(unittest.TestCase):
    def test_spki_pin_and_leaf_check(self):
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test.invalid")])
        now = dt.datetime.now(dt.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(1).not_valid_before(now)
                .not_valid_after(now + dt.timedelta(days=1)).sign(key, hashes.SHA256()))
        der = cert.public_bytes(serialization.Encoding.DER)
        spki = key.public_key().public_bytes(serialization.Encoding.DER,
                                             serialization.PublicFormat.SubjectPublicKeyInfo)
        expected = base64.b64encode(hashlib.sha256(spki).digest()).decode()
        self.assertEqual(expected, ab.spki_pin(der))
        self.assertFalse(ab.is_pinned_proton_leaf(der))
        self.assertFalse(ab.is_pinned_proton_leaf(None))
        with mock.patch.object(ab, "PROTON_LEAF_PINS", frozenset({expected})):
            self.assertTrue(ab.is_pinned_proton_leaf(der))


class CaptchaRoutingTest(unittest.TestCase):
    def test_upstream_url(self):
        from pvpn_cli import captcha
        self.assertEqual("https://verify-api.proton.me/captcha/v1", captcha.upstream_url("/verify-api/captcha/v1"))
        self.assertEqual("https://verify.proton.me/foo?x=1", captcha.upstream_url("/verify/foo?x=1"))
        self.assertEqual("https://verify.proton.me/?embed=true", captcha.upstream_url("/verify?embed=true"))

    def test_reverse_proxy_base(self):
        from pvpn_cli import captcha
        proxied = {"kind": "reverse_proxy", "url": ab.CLOUDFLARE_URL + "/verify/__probe"}
        with mock.patch.object(captcha.api_bypass, "resolve_route", return_value=proxied):
            self.assertEqual(ab.CLOUDFLARE_URL, captcha.reverse_proxy_base())
        with mock.patch.object(captcha.api_bypass, "resolve_route", return_value={"kind": "direct"}):
            self.assertEqual(captcha.VERIFY_URL, captcha.reverse_proxy_base())


if __name__ == "__main__":
    unittest.main()
