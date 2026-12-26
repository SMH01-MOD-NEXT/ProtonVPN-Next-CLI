import base64
import datetime
import http.server
import ipaddress
import os
import shutil
import socket
import ssl
import struct
import tempfile
import threading
import time
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from pvpn_cli import doh, dns_wire
from pvpn_cli.database import Database
from pvpn_cli.dns_providers import DnsProvider


class DoHResolverTest(unittest.TestCase):
    def test_public_hostname_uses_doh_resolver(self):
        expected = socket.getaddrinfo("203.0.113.10", 443, socket.AF_INET, socket.SOCK_STREAM)
        with mock.patch.object(doh._RESOLVER, "resolve", return_value=["203.0.113.10"]) as resolve:
            actual = doh._secure_getaddrinfo(
                "vpn-api.proton.me",
                443,
                socket.AF_INET,
                socket.SOCK_STREAM,
            )
        resolve.assert_called_once_with("vpn-api.proton.me", socket.AF_INET)
        self.assertEqual(expected, actual)

    def test_numeric_bootstrap_address_bypasses_recursive_doh(self):
        with mock.patch.object(doh._RESOLVER, "resolve") as resolve:
            result = doh._secure_getaddrinfo("1.1.1.1", 443, socket.AF_INET, socket.SOCK_STREAM)
        resolve.assert_not_called()
        self.assertTrue(result)

    def test_resolution_fails_closed_without_plain_dns_fallback(self):
        error = doh.DoHResolutionError(socket.EAI_AGAIN, "DoH unavailable")
        with mock.patch.object(doh._RESOLVER, "resolve", side_effect=error):
            with self.assertRaises(doh.DoHResolutionError):
                doh._secure_getaddrinfo(
                    "vpn-api.proton.me",
                    443,
                    socket.AF_INET,
                    socket.SOCK_STREAM,
                )

    def test_installation_is_mandatory_and_idempotent(self):
        doh.install_doh()
        first = socket.getaddrinfo
        doh.install_doh()
        self.assertIs(first, socket.getaddrinfo)
        self.assertIs(socket.getaddrinfo, doh._secure_getaddrinfo)


def provider(name, **overrides):
    values = dict(id=name, display_name=name, jurisdiction="XX", doh_hostname="dns.test", doh_path="/dns-query",
                  doh_by_ip=True, dot_hostname="dns.test", addresses=("127.0.0.1",))
    values.update(overrides)
    return DnsProvider(**values)


class ScriptedResolver(doh.DoHResolver):
    """Orchestration only: each provider answers from a table instead of the network."""

    def __init__(self, names, doh_replies, dot_replies=None, preferred="", dot=True, **kwargs):
        super().__init__(providers=tuple(provider(name) for name in names),
                         preferences=lambda: (preferred, dot), **kwargs)
        self.doh_replies = doh_replies
        self.dot_replies = dot_replies or {}
        self.dot_calls = []

    @staticmethod
    def _play(reply):
        if callable(reply):
            reply = reply()
        if isinstance(reply, Exception):
            raise reply
        return reply

    def _doh_lookup(self, item, hostname, record_types):
        return self._play(self.doh_replies[item.id])

    def _dot_lookup(self, item, address, hostname, record_types, timeout):
        self.dot_calls.append(item.id)
        return self._play(self.dot_replies.get(item.id, OSError("unreachable")))


class ResolverOrderTest(unittest.TestCase):
    ANSWER = (["203.0.113.7"], 60)

    def test_one_working_provider_is_enough(self):
        resolver = ScriptedResolver(["a", "b"], {"a": OSError("blocked"), "b": self.ANSWER})
        self.assertEqual(["203.0.113.7"], resolver.resolve("example.com"))
        self.assertEqual([], resolver.dot_calls)

    def test_a_blocked_answer_does_not_win(self):
        def later():
            time.sleep(0.05)
            return self.ANSWER

        resolver = ScriptedResolver(["a", "b"], {"a": (["0.0.0.0", "127.0.0.1"], 60), "b": later})
        self.assertEqual(["203.0.113.7"], resolver.resolve("example.com"))

    def test_no_such_name_ends_the_lookup(self):
        resolver = ScriptedResolver(["a"], {"a": ([], 0)}, {"a": self.ANSWER})
        with self.assertRaises(doh.DoHResolutionError) as raised:
            resolver.resolve("example.com")
        self.assertEqual(socket.EAI_NONAME, raised.exception.errno)
        self.assertEqual([], resolver.dot_calls)

    def test_a_negative_answer_can_be_contradicted(self):
        def later():
            time.sleep(0.05)
            return self.ANSWER

        resolver = ScriptedResolver(["a", "b"], {"a": ([], 0), "b": later})
        self.assertEqual(["203.0.113.7"], resolver.resolve("example.com"))

    def test_dot_takes_over_starting_with_the_preferred_provider(self):
        resolver = ScriptedResolver(
            ["a", "b", "c"], dict.fromkeys("abc", OSError("filtered")), {"b": self.ANSWER}, preferred="c")
        self.assertEqual(["203.0.113.7"], resolver.resolve("example.com"))
        self.assertEqual(["c", "a", "b"], resolver.dot_calls)

    def test_without_the_dot_fallback_a_filtered_doh_fails_closed(self):
        resolver = ScriptedResolver(["a"], {"a": OSError("filtered")}, {"a": self.ANSWER}, dot=False)
        with self.assertRaises(doh.DoHResolutionError) as raised:
            resolver.resolve("example.com")
        self.assertEqual(socket.EAI_AGAIN, raised.exception.errno)
        self.assertEqual([], resolver.dot_calls)

    def test_an_http2_only_provider_is_left_to_dot(self):
        resolver = ScriptedResolver([], {}, {"q": self.ANSWER})
        resolver._providers = (provider("q", doh_needs_http2=True),)
        self.assertEqual(["203.0.113.7"], resolver.resolve("example.com"))
        self.assertEqual(["q"], resolver.dot_calls)

    def test_ipv4_addresses_come_first(self):
        resolver = ScriptedResolver(["a"], {"a": (["2001:db8::1", "203.0.113.7"], 60)})
        self.assertEqual(["203.0.113.7", "2001:db8::1"], resolver.resolve("example.com"))


class PreferencesTest(unittest.TestCase):
    def setUp(self):
        self.config_dir = tempfile.mkdtemp()
        os.environ["PVPN_CONFIG_DIR"] = self.config_dir

    def tearDown(self):
        os.environ.pop("PVPN_CONFIG_DIR", None)
        shutil.rmtree(self.config_dir, ignore_errors=True)

    def test_stored_choice_is_read(self):
        with mock.patch.object(doh, "is_russian_region", return_value=False):
            self.assertEqual(("", True), doh.read_preferences())
            Database().set_setting("dns_provider_id", "google")
            Database().set_setting("dns_dot_fallback", "false")
            self.assertEqual(("google", False), doh.read_preferences())

    def test_russia_keeps_the_dot_fallback_on(self):
        Database().set_setting("dns_dot_fallback", "false")
        with mock.patch.object(doh, "is_russian_region", return_value=True):
            self.assertTrue(doh.read_preferences()[1])


def response(query, rcode=0, addresses=()):
    """A reply to query carrying one record per address, names compressed like real servers do."""
    question = query[12:]
    record_type = struct.unpack("!H", question[-4:-2])[0]
    records = b""
    count = 0
    for address in addresses:
        packed = ipaddress.ip_address(address).packed
        if (len(packed) == 4) != (record_type == dns_wire.TYPE_A):
            continue
        records += struct.pack("!3HIH", 0xC00C, record_type, dns_wire.CLASS_IN, 120, len(packed)) + packed
        count += 1
    header = query[:2] + struct.pack("!5H", 0x8180 | rcode, 1, count, 0, 0)
    return header + question + records


class WireFormatTest(unittest.TestCase):
    def test_round_trip(self):
        query = dns_wire.build_query("example.com", dns_wire.TYPE_AAAA, 7)
        reply = response(query, addresses=["2001:db8::2", "192.0.2.1"])
        self.assertEqual((0, ["2001:db8::2"], 120), dns_wire.parse_response(reply, dns_wire.TYPE_AAAA, 7))

    def test_bad_messages_are_rejected(self):
        query = dns_wire.build_query("example.com", dns_wire.TYPE_A, 7)
        reply = response(query, addresses=["192.0.2.1"])
        for message, query_id in ((query, 7), (reply[:-1], 7), (reply, 8), (b"\x00", 0)):
            with self.assertRaises(dns_wire.DnsFormatError):
                dns_wire.parse_response(message, dns_wire.TYPE_A, query_id)
        with self.assertRaises(dns_wire.DnsFormatError):
            dns_wire.build_query("a..b", dns_wire.TYPE_A)


class _DohHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        encoded = parse_qs(urlsplit(self.path).query)["dns"][0]
        query = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        body = response(query, addresses=["192.0.2.1", "2001:db8::2"])
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class TransportTest(unittest.TestCase):
    """The real DoH and DoT clients against TLS servers on the loopback interface."""

    @classmethod
    def setUpClass(cls):
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "dns.test")])
        now = datetime.datetime.now(datetime.timezone.utc)
        certificate = (
            x509.CertificateBuilder()
            .subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName(
                [x509.DNSName("dns.test"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256())
        )
        pem = certificate.public_bytes(serialization.Encoding.PEM)
        with tempfile.NamedTemporaryFile(delete=False) as chain:
            chain.write(pem + key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        cls.server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        try:
            cls.server_context.load_cert_chain(chain.name)
        finally:
            os.unlink(chain.name)
        cls.client_context = ssl.create_default_context(cadata=pem.decode("ascii"))

        cls.https = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _DohHandler)
        cls.https.socket = cls.server_context.wrap_socket(cls.https.socket, server_side=True)
        threading.Thread(target=cls.https.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.https.shutdown()
        cls.https.server_close()

    def serve_dot_once(self):
        listener = socket.create_server(("127.0.0.1", 0))

        def serve():
            with listener, self.server_context.wrap_socket(listener.accept()[0], server_side=True) as client:
                with client.makefile("rb") as stream:
                    queries = [stream.read(struct.unpack("!H", stream.read(2))[0]) for _ in range(2)]
                for query in reversed(queries):  # Out of order, as RFC 7858 permits.
                    reply = response(query, addresses=["192.0.2.9", "2001:db8::9"])
                    client.sendall(struct.pack("!H", len(reply)) + reply)

        threading.Thread(target=serve, daemon=True).start()
        return listener.getsockname()[1]

    def resolver(self, **kwargs):
        return doh.DoHResolver(ssl_context=self.client_context, preferences=lambda: ("", True), **kwargs)

    def test_doh_validates_the_address_or_the_hostname(self):
        for by_ip in (True, False):
            resolver = self.resolver(providers=(provider("local", doh_by_ip=by_ip),),
                                     doh_port=self.https.server_address[1])
            self.assertEqual(["192.0.2.1", "2001:db8::2"], resolver.resolve("example.com"))

    def test_dot_asks_both_families_over_one_connection(self):
        item = provider("local")
        resolver = self.resolver(providers=(item,), dot_port=self.serve_dot_once())
        addresses, ttl = resolver._dot_lookup(
            item, "127.0.0.1", "example.com", [dns_wire.TYPE_A, dns_wire.TYPE_AAAA], 3)
        self.assertEqual((["192.0.2.9", "2001:db8::9"], 120), (sorted(addresses), ttl))

    def test_an_untrusted_certificate_is_refused(self):
        resolver = doh.DoHResolver(providers=(provider("local"),), preferences=lambda: ("", False),
                                   doh_port=self.https.server_address[1])
        with self.assertRaises(doh.DoHResolutionError) as raised:
            resolver.resolve("example.com")
        self.assertIn("CERTIFICATE_VERIFY_FAILED", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
