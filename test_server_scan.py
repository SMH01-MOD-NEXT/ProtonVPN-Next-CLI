"""Tests for the server scan prober: crypto vectors, a full Noise_IKpsk2
exchange against a local responder (with AmneziaWG framing) and BaselineGate."""

import base64
import secrets
import socket
import struct
import threading
import unittest

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

from pvpn_cli import server_probe as p
from pvpn_cli.server_scan import BaselineGate, availability_badges, classify, normalize_preferences


class Responder(threading.Thread):
    """Minimal WireGuard responder: answers initiations and echoes transport data."""

    def __init__(self, static_private, obfuscation, reply_transport=True):
        super().__init__(daemon=True)
        self.static_private = static_private
        self.static_public = p.public_key(static_private)
        self.obf = obfuscation
        self.reply_transport = reply_transport
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()
        self.sessions = {}
        self.transport_seen = 0
        self.transport_sizes = []

    def run(self):
        while not self.stop.is_set():
            try:
                data, source = self.sock.recvfrom(8192)
            except socket.timeout:
                continue
            init_len = self.obf.init_padding + p.INITIATION_SIZE
            if len(data) == init_len:
                msg = self._unprotect(data, self.obf.init_padding, p.INITIATION_SIZE)
                if p._u32(msg, 0) in self.obf.init_type:
                    self._initiation(msg, source)
                    continue
            offset = self.obf.transport_padding
            if len(data) >= offset + p.TRANSPORT_MIN_SIZE:
                msg = self._unprotect(data, offset, p.TRANSPORT_HEADER_SIZE)
                if p._u32(msg, 0) in self.obf.transport_type:
                    self.transport_sizes.append(len(msg))
                    self._transport(msg, source)

    def _unprotect(self, datagram, offset, size):
        """Header protection written out independently of the prober: the nonce is the datagram's first
        12 bytes and the ChaCha20 keystream covers the first size bytes of the message."""
        message = datagram[offset:]
        key = self.obf.header_protection_key
        if key is None:
            return message
        stream = Cipher(algorithms.ChaCha20(key, bytes(4) + datagram[:12]), mode=None).encryptor().update(bytes(size))
        return bytes(a ^ b for a, b in zip(message, stream)) + message[size:]

    def _protect(self, message, padding, size):
        prefix = secrets.token_bytes(padding)
        key = self.obf.header_protection_key
        if key is None:
            return prefix + message
        stream = Cipher(algorithms.ChaCha20(key, bytes(4) + prefix[:12]), mode=None).encryptor().update(bytes(size))
        return prefix + bytes(a ^ b for a, b in zip(message, stream)) + message[size:]

    def _initiation(self, msg, source):
        epub = msg[8:40]
        ck = p.kdf(p._INITIAL_CHAIN_KEY, epub, 1)[0]
        h = p.blake2s_hash(p.blake2s_hash(p._INITIAL_HASH, self.static_public), epub)
        ck, k = p.kdf(ck, p.dh(self.static_private, epub), 2)
        spub = p.aead_open(k, 0, msg[40:88], h)
        if spub is None:
            return
        h = p.blake2s_hash(h, msg[40:88])
        ck, k = p.kdf(ck, p.dh(self.static_private, spub), 2)
        if p.aead_open(k, 0, msg[88:116], h) is None:
            return
        h = p.blake2s_hash(h, msg[88:116])
        assert p.blake2s_mac(p.blake2s_hash(b"mac1----", self.static_public), msg[:116]) == msg[116:132]

        er = p.generate_private_key()
        e = p.public_key(er)
        own_index = secrets.randbits(32)
        response = bytearray(p.RESPONSE_SIZE)
        struct.pack_into("<III", response, 0, self.obf.response_type.pick(), own_index, p._u32(msg, 4))
        response[12:44] = e
        h = p.blake2s_hash(h, e)
        ck = p.kdf(ck, e, 1)[0]
        ck = p.kdf(ck, p.dh(er, epub), 1)[0]
        ck = p.kdf(ck, p.dh(er, spub), 1)[0]
        ck, t, k = p.kdf(ck, bytes(32), 3)
        h = p.blake2s_hash(h, t)
        response[44:60] = p.aead_seal(k, 0, b"", h)
        response[60:76] = p.blake2s_mac(p.blake2s_hash(b"mac1----", spub), bytes(response[:60]))
        receive_key, send_key = p.kdf(ck, b"", 2)
        self.sessions[own_index] = (p._u32(msg, 4), send_key, receive_key)
        self.sock.sendto(self._protect(bytes(response), self.obf.response_padding, p.RESPONSE_SIZE), source)

    def _transport(self, msg, source):
        session = self.sessions.get(p._u32(msg, 4))
        if session is None:
            return
        remote_index, send_key, receive_key = session
        counter = struct.unpack_from("<Q", msg, 8)[0]
        plain = p.aead_open(receive_key, counter, msg[16:], None)
        if not plain or plain[0] == 0:
            return  # Garbage, or a keepalive: empty, or only content padding.
        self.transport_seen += 1
        assert plain[9] == 17 and plain[16:20] == bytes([10, 2, 0, 1])
        if self.reply_transport:
            reply = struct.pack("<IIQ", self.obf.transport_type.pick(), remote_index, 0) + \
                p.aead_seal(send_key, 0, b"dns-reply-padded", None)
            self.sock.sendto(self._protect(reply, self.obf.transport_padding, p.TRANSPORT_HEADER_SIZE), source)


AWG_PARAMS = {"Jc": "2", "Jmin": "10", "Jmax": "20", "S1": "15", "S2": "18", "S3": "0", "S4": "7",
              "H1": "100-200", "H2": "300", "H3": "400", "H4": "500-600", "I1": "<b 0xc0ffee><r 8><t>"}


class ProberTest(unittest.TestCase):
    def run_probe(self, obfuscation, server_key=None, data_check=True, reply_transport=True, timeout_ms=800):
        server_private = p.generate_private_key()
        responder = Responder(server_private, obfuscation, reply_transport)
        responder.start()
        try:
            prober = p.WireGuardProber(p.generate_private_key(), p.HandshakeTimestampSource(), threading.Event())
            config = p.ProbeConfig([responder.port], timeout_ms, 2, obfuscation, 1408,
                                   ("10.2.0.2", "10.2.0.1") if data_check else None)
            key = server_key or p.public_key(server_private)
            return prober.probe(key, "127.0.0.1", config), responder
        finally:
            responder.stop.set()
            responder.join()
            responder.sock.close()

    def test_hchacha20_vector(self):
        key = bytes(range(32))
        nonce = bytes.fromhex("000000090000004a0000000031415927")
        self.assertEqual(p.hchacha20(key, nonce).hex(),
                         "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")

    def test_standard_handshake_and_data_plane(self):
        outcome, responder = self.run_probe(p.STANDARD_OBFUSCATION)
        self.assertEqual(outcome.kind, p.VERIFIED)
        self.assertEqual(outcome.data_plane, p.DATA_VERIFIED)
        self.assertEqual(outcome.ports, [responder.port])
        self.assertGreaterEqual(responder.transport_seen, 1)

    def test_awg_framing(self):
        outcome, _ = self.run_probe(p.AwgObfuscation.from_params(AWG_PARAMS))
        self.assertEqual(outcome.kind, p.VERIFIED)
        self.assertEqual(outcome.data_plane, p.DATA_VERIFIED)

    def test_awg2_header_protection_and_content_padding(self):
        params = dict(AWG_PARAMS, S3="14", S4="16", Headerprotectionkey=base64.b64encode(bytes(range(32))).decode(),
                      Contentpaddingaddition="32")
        outcome, responder = self.run_probe(p.AwgObfuscation.from_params(params))
        self.assertEqual(outcome.kind, p.VERIFIED)
        self.assertEqual(outcome.data_plane, p.DATA_VERIFIED)
        # Header + 57 byte DNS query + 32 padding bytes + tag.
        self.assertEqual(responder.transport_sizes[0], p.TRANSPORT_MIN_SIZE + 57 + 32)

    def test_header_protection_key_formats(self):
        paddings = {"S1": "12", "S2": "12", "S3": "12", "S4": "12"}
        raw = bytes(range(32))
        for value in (raw.hex(), base64.b64encode(raw).decode()):
            obfuscation = p.AwgObfuscation.from_params(dict(paddings, Headerprotectionkey=value))
            self.assertEqual(obfuscation.header_protection_key, raw)
        disabled = p.AwgObfuscation.from_params({"Headerprotectionkey": bytes(32).hex()})
        self.assertIsNone(disabled.header_protection_key)
        with self.assertRaises(p.AwgConfigError):
            p.AwgObfuscation.from_params(dict(paddings, Headerprotectionkey="c2hvcnQ="))
        with self.assertRaises(p.AwgConfigError):
            p.AwgObfuscation.from_params(dict(paddings, S4="11", Headerprotectionkey=raw.hex()))
        with self.assertRaises(p.AwgConfigError):
            p.AwgObfuscation.from_params({"Contentpaddingaddition": "9-3"})

    def test_data_plane_blocked(self):
        outcome, _ = self.run_probe(p.STANDARD_OBFUSCATION, reply_transport=False, timeout_ms=400)
        self.assertEqual(outcome.kind, p.VERIFIED)
        self.assertEqual(outcome.data_plane, p.DATA_BLOCKED)

    def test_wrong_server_key_gets_no_response(self):
        outcome, _ = self.run_probe(p.STANDARD_OBFUSCATION, server_key=p.public_key(p.generate_private_key()),
                                    data_check=False, timeout_ms=300)
        self.assertEqual(outcome.kind, p.NO_RESPONSE)

    def test_cancellation(self):
        cancel = threading.Event()
        cancel.set()
        prober = p.WireGuardProber(p.generate_private_key(), p.HandshakeTimestampSource(), cancel)
        config = p.ProbeConfig([9], 1000, 1, p.STANDARD_OBFUSCATION, 1408)
        with self.assertRaises(p.ScanCancelled):
            prober.probe(p.public_key(p.generate_private_key()), "127.0.0.1", config)

    def test_invalid_awg_parameters(self):
        with self.assertRaises(p.AwgConfigError):
            p.AwgObfuscation.from_params({"Jc": "-1"})
        with self.assertRaises(p.AwgConfigError):
            p.AwgObfuscation.from_params({"I1": "<b 0xzz>"})
        with self.assertRaises(p.AwgConfigError):
            p.AwgObfuscation.from_params({"H2": "9-3"})

    def test_timestamps_increase(self):
        source = p.HandshakeTimestampSource(lambda: 1_000_000_000)
        self.assertLess(source.next("k"), source.next("k"))

    def test_dns_packet_checksums(self):
        packet = p.build_ipv4_dns_query(bytes([10, 2, 0, 2]), bytes([10, 2, 0, 1]), 40000, 0x1234)
        self.assertEqual(p._checksum(packet[:20]), 0)
        udp_length = len(packet) - 20
        self.assertEqual(p._checksum(packet[20:], p._sum_words(packet[12:20]) + 17 + udp_length), 0)


class ScanLogicTest(unittest.TestCase):
    def test_baseline_gate(self):
        gate = BaselineGate()
        gate.hold(1.0, 2.0, "a")
        gate.hold(1.5, 5.0, "b")
        confirmed, unconfirmed = gate.on_baseline(True, 3.0, 3.5)
        self.assertEqual((confirmed, unconfirmed), (["a"], []))
        gate.hold(6.0, 7.0, "c")
        confirmed, unconfirmed = gate.on_baseline(False, 5.5, 6.5)
        self.assertEqual((confirmed, sorted(unconfirmed)), ([], ["b", "c"]))
        gate.hold(6.2, 8.0, "d")
        self.assertEqual(gate.on_baseline(True, 9.0, 9.5), ([], ["d"]))
        gate.hold(10.0, 11.0, "e")
        self.assertEqual(gate.drain(), ["e"])

    def test_classify(self):
        self.assertEqual(classify(p.Outcome(p.NO_RESPONSE), p.REACHABLE), ("BLOCKED", "PROTOCOL_BLOCKED", True))
        self.assertEqual(classify(p.Outcome(p.COOKIE_ONLY), p.UNKNOWN), ("UNKNOWN", "SERVER_BUSY", False))
        verified = p.Outcome(p.VERIFIED, [443], 443, 10, p.DATA_INCONCLUSIVE)
        self.assertEqual(classify(verified, p.UNKNOWN), ("UNKNOWN", "DATA_UNVERIFIED", False))

    def test_preferences_are_normalized(self):
        prefs = normalize_preferences({"threads": 999, "timeoutMs": 1, "portMode": "x", "customPort": "80"})
        self.assertEqual((prefs["threads"], prefs["timeoutMs"], prefs["portMode"], prefs["customPort"]),
                         (256, 300, "CONNECTION", 80))


class FakeBadgeDb:
    """Servers table rows + probe results for availability_badges()."""

    def __init__(self, servers, results, max_tier=2):
        self.servers = servers
        self.results = results
        self.max_tier = max_tier

    def get_all_servers(self):
        import json
        rows = []
        for sid, country, city, tier, physical in self.servers:
            raw = {"ID": sid, "ExitCountry": country, "City": city + " (en)", "Tier": tier,
                   "Servers": [{"ID": pid, "Status": status} for pid, status in physical]}
            rows.append({"id": sid, "country": country, "city": city, "tier": tier, "raw_json": json.dumps(raw)})
        return rows

    def get_server_probe_results(self, logical_server_id=None):
        return [{"physicalServerId": pid, "availability": status} for pid, status in self.results.items()]

    def get_setting(self, key, default=None):
        return str(self.max_tier) if key == "max_tier" else default


class AvailabilityBadgesTest(unittest.TestCase):
    SERVERS = [
        ("de1", "DE", "Берлин", 2, [("p1", 1), ("p2", 1)]),
        ("de2", "DE", "Берлин", 2, [("p3", 1)]),
        ("de3", "DE", "Франкфурт", 2, [("p4", 1)]),
        ("de4", "DE", "Франкфурт", 9, [("p5", 1)]),   # higher plan: ignored for groups
        ("de5", "DE", "Франкфурт", 2, [("p6", 0)]),   # offline: ignored for groups
        ("nl1", "NL", "Амстердам", 2, [("p7", 1)]),
    ]

    def badges(self, results):
        return availability_badges(FakeBadgeDb(self.SERVERS, results))

    def test_empty_without_results(self):
        self.assertEqual(self.badges({}), {"countries": {}, "cities": {}, "servers": {}})

    def test_server_badges(self):
        servers = self.badges({"p1": "BLOCKED", "p2": "AVAILABLE", "p3": "BLOCKED", "p4": "UNKNOWN"})["servers"]
        self.assertEqual(servers, {"de1": "ALL_AVAILABLE", "de2": "ALL_BLOCKED", "de3": "UNKNOWN"})

    def test_server_with_blocked_and_unknown_is_unknown(self):
        self.assertEqual(self.badges({"p1": "BLOCKED", "p2": "UNKNOWN"})["servers"]["de1"], "UNKNOWN")

    def test_groups_need_every_scannable_server(self):
        result = self.badges({"p1": "AVAILABLE", "p3": "AVAILABLE", "p4": "AVAILABLE", "p5": "BLOCKED"})
        self.assertEqual(result["cities"]["DE|Берлин"], "ALL_AVAILABLE")
        self.assertEqual(result["cities"]["DE|Франкфурт"], "ALL_AVAILABLE")
        self.assertEqual(result["countries"]["DE"], "ALL_AVAILABLE")
        self.assertNotIn("NL", result["countries"])
        self.assertEqual(result["servers"]["de4"], "ALL_BLOCKED")

    def test_partial_scan_never_claims_a_whole_country(self):
        result = self.badges({"p1": "AVAILABLE"})
        self.assertEqual(result["cities"]["DE|Берлин"], "PARTIAL")
        self.assertEqual(result["countries"]["DE"], "PARTIAL")
        self.assertNotIn("DE|Франкфурт", result["cities"])
        blocked = self.badges({"p1": "BLOCKED", "p2": "BLOCKED"})
        self.assertEqual(blocked["countries"]["DE"], "UNKNOWN")

    def test_all_blocked_group(self):
        result = self.badges({"p1": "BLOCKED", "p2": "BLOCKED", "p3": "BLOCKED", "p7": "BLOCKED"})
        self.assertEqual(result["cities"]["DE|Берлин"], "ALL_BLOCKED")
        self.assertEqual(result["countries"]["NL"], "ALL_BLOCKED")
        self.assertEqual(result["countries"]["DE"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
