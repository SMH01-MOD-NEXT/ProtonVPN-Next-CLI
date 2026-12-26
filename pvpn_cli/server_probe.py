"""Censorship probe for Proton WireGuard servers, ported from the Android client
(data/network/probe: WireGuardCrypto, WireGuardHandshake, AwgObfuscation,
DnsProbePacket, WireGuardProber and AndroidProbeNetwork).

Every physical server gets a real Noise_IKpsk2 handshake over a plain UDP
socket, built exactly like the tunnel's own packets. A handshake response that
decrypts correctly can only be produced by the holder of the server's private
key, so a censor cannot fake an "available" verdict.

Security-sensitive: the prober holds a copy of the account's WireGuard private
key for the duration of a scan. Proton servers drop initiations from unknown
keys, so the probe has to use exactly the key of the real tunnel.
"""

import base64
import binascii
import errno
import hashlib
import hmac
import secrets
import socket
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

KEY_SIZE = 32
MAC_SIZE = 16
AEAD_TAG_SIZE = 16
UINT32_MAX = 0xFFFFFFFF
TAI64N_GRANULARITY_NANOS = 0x1000000
_TAI64N_EPOCH_OFFSET = 0x400000000000000A
_RAW = serialization.Encoding.Raw


class ScanCancelled(Exception):
    """Raised inside a probe once the scan was stopped."""


class AwgConfigError(Exception):
    """The stored AmneziaWG parameters cannot be used for probing."""


# --------------------------------------------------------------------------
# Crypto primitives (WireGuardCrypto.kt)
# --------------------------------------------------------------------------

def blake2s_hash(*parts: bytes) -> bytes:
    digest = hashlib.blake2s()
    for part in parts:
        digest.update(part)
    return digest.digest()


def blake2s_mac(key: bytes, data: bytes) -> bytes:
    return hashlib.blake2s(data, key=key, digest_size=MAC_SIZE).digest()


def hmac_blake2s(key: bytes, *parts: bytes) -> bytes:
    return hmac.new(key, b"".join(parts), hashlib.blake2s).digest()


def kdf(chaining_key: bytes, data: bytes, outputs: int) -> list:
    if not 1 <= outputs <= 3:
        raise ValueError("KDF supports one to three outputs")
    prk = hmac_blake2s(chaining_key, data)
    result, previous = [], b""
    for index in range(1, outputs + 1):
        previous = hmac_blake2s(prk, previous, bytes([index]))
        result.append(previous)
    return result


def generate_private_key() -> bytes:
    return X25519PrivateKey.generate().private_bytes(
        _RAW, serialization.PrivateFormat.Raw, serialization.NoEncryption())


def public_key(private_key: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(private_key).public_key().public_bytes(
        _RAW, serialization.PublicFormat.Raw)


def dh(private_key: bytes, peer_public: bytes):
    """X25519; None for unusable keys (wrong size or an all-zero shared secret)."""
    if len(private_key) != KEY_SIZE or len(peer_public) != KEY_SIZE:
        return None
    try:
        return X25519PrivateKey.from_private_bytes(private_key).exchange(
            X25519PublicKey.from_public_bytes(peer_public))
    except ValueError:
        return None


def _counter_nonce(counter: int) -> bytes:
    return b"\x00" * 4 + struct.pack("<Q", counter)


def aead_seal(key: bytes, counter: int, plaintext: bytes, associated_data) -> bytes:
    return ChaCha20Poly1305(key).encrypt(_counter_nonce(counter), plaintext, associated_data)


def aead_open(key: bytes, counter: int, ciphertext: bytes, associated_data):
    try:
        return ChaCha20Poly1305(key).decrypt(_counter_nonce(counter), ciphertext, associated_data)
    except InvalidTag:
        return None


def _rotl(value: int, count: int) -> int:
    return ((value << count) & UINT32_MAX) | (value >> (32 - count))


def _quarter_round(state, a, b, c, d):
    state[a] = (state[a] + state[b]) & UINT32_MAX
    state[d] = _rotl(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & UINT32_MAX
    state[b] = _rotl(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & UINT32_MAX
    state[d] = _rotl(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & UINT32_MAX
    state[b] = _rotl(state[b] ^ state[c], 7)


def hchacha20(key: bytes, nonce: bytes) -> bytes:
    if len(key) != KEY_SIZE or len(nonce) != 16:
        raise ValueError("Invalid HChaCha20 input")
    state = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    state += list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce))
    for _ in range(10):
        _quarter_round(state, 0, 4, 8, 12)
        _quarter_round(state, 1, 5, 9, 13)
        _quarter_round(state, 2, 6, 10, 14)
        _quarter_round(state, 3, 7, 11, 15)
        _quarter_round(state, 0, 5, 10, 15)
        _quarter_round(state, 1, 6, 11, 12)
        _quarter_round(state, 2, 7, 8, 13)
        _quarter_round(state, 3, 4, 9, 14)
    return struct.pack("<8I", *(state[0:4] + state[12:16]))


def xaead_open(key: bytes, nonce: bytes, ciphertext: bytes, associated_data):
    if len(nonce) != 24:
        return None
    sub_key = hchacha20(key, nonce[:16])
    try:
        return ChaCha20Poly1305(sub_key).decrypt(b"\x00" * 4 + nonce[16:24], ciphertext, associated_data)
    except InvalidTag:
        return None


def tai64n(unix_nanos: int) -> bytes:
    seconds, nanos = divmod(unix_nanos, 1_000_000_000)
    return struct.pack(">QI", _TAI64N_EPOCH_OFFSET + seconds, nanos & ~0xFFFFFF & UINT32_MAX)


class HandshakeTimestampSource:
    """Strictly increasing TAI64N timestamps per server key. WireGuard ignores an
    initiation whose timestamp is not newer than the last accepted one."""

    def __init__(self, unix_nanos=time.time_ns):
        self._unix_nanos = unix_nanos
        self._last = {}
        self._lock = threading.Lock()

    def next(self, server_key: str) -> bytes:
        with self._lock:
            now = self._unix_nanos()
            previous = self._last.get(server_key)
            value = now if previous is None else max(now, previous + TAI64N_GRANULARITY_NANOS)
            self._last[server_key] = value
        return tai64n(value)


# --------------------------------------------------------------------------
# Noise_IKpsk2 initiator (WireGuardHandshake.kt)
# --------------------------------------------------------------------------

INITIATION_SIZE = 148
RESPONSE_SIZE = 92
COOKIE_REPLY_SIZE = 64
TRANSPORT_HEADER_SIZE = 16
TRANSPORT_MIN_SIZE = TRANSPORT_HEADER_SIZE + AEAD_TAG_SIZE
MESSAGE_INITIATION, MESSAGE_RESPONSE, MESSAGE_COOKIE_REPLY, MESSAGE_TRANSPORT = 1, 2, 3, 4
_MAC1_OFFSET = 116
_MAC2_OFFSET = 132
_LABEL_MAC1 = b"mac1----"
_LABEL_COOKIE = b"cookie--"
_INITIAL_CHAIN_KEY = blake2s_hash(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s")
_INITIAL_HASH = blake2s_hash(_INITIAL_CHAIN_KEY, b"WireGuard v1 zx2c4 Jason@zx2c4.com")
_ZERO_PRESHARED_KEY = bytes(KEY_SIZE)


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


class PeerKeys:
    def __init__(self, static_private: bytes, remote_static: bytes):
        self.static_private = static_private
        self.remote_static = remote_static
        self.static_public = public_key(static_private)
        self.static_static = dh(static_private, remote_static)
        self.mac1_key = blake2s_hash(_LABEL_MAC1, remote_static)
        self.cookie_key = blake2s_hash(_LABEL_COOKIE, remote_static)
        self.initial_hash = blake2s_hash(_INITIAL_HASH, remote_static)


class InitiatorState:
    __slots__ = ("sender_index", "ephemeral_private", "chain_key", "hash", "mac1")

    def __init__(self, sender_index, ephemeral_private, chain_key, hash_value, mac1):
        self.sender_index = sender_index
        self.ephemeral_private = ephemeral_private
        self.chain_key = chain_key
        self.hash = hash_value
        self.mac1 = mac1


class TransportKeys:
    __slots__ = ("local_index", "remote_index", "send_key", "receive_key")

    def __init__(self, local_index, remote_index, send_key, receive_key):
        self.local_index = local_index
        self.remote_index = remote_index
        self.send_key = send_key
        self.receive_key = receive_key


def create_initiation(keys: PeerKeys, sender_index: int, timestamp: bytes, message_type: int, cookie):
    if keys.static_static is None:
        return None
    message = bytearray(INITIATION_SIZE)
    struct.pack_into("<II", message, 0, message_type & UINT32_MAX, sender_index)
    ephemeral_private = generate_private_key()
    ephemeral_public = public_key(ephemeral_private)
    message[8:40] = ephemeral_public
    chain_key = kdf(_INITIAL_CHAIN_KEY, ephemeral_public, 1)[0]
    hash_value = blake2s_hash(keys.initial_hash, ephemeral_public)

    ephemeral_static = dh(ephemeral_private, keys.remote_static)
    if ephemeral_static is None:
        return None
    chain_key, key = kdf(chain_key, ephemeral_static, 2)
    encrypted_static = aead_seal(key, 0, keys.static_public, hash_value)
    message[40:88] = encrypted_static
    hash_value = blake2s_hash(hash_value, encrypted_static)

    chain_key, key = kdf(chain_key, keys.static_static, 2)
    encrypted_timestamp = aead_seal(key, 0, timestamp, hash_value)
    message[88:116] = encrypted_timestamp
    hash_value = blake2s_hash(hash_value, encrypted_timestamp)

    mac1 = blake2s_mac(keys.mac1_key, bytes(message[:_MAC1_OFFSET]))
    message[_MAC1_OFFSET:_MAC2_OFFSET] = mac1
    if cookie is not None:
        message[_MAC2_OFFSET:INITIATION_SIZE] = blake2s_mac(cookie, bytes(message[:_MAC2_OFFSET]))
    return bytes(message), InitiatorState(sender_index, ephemeral_private, chain_key, hash_value, mac1)


def consume_response(keys: PeerKeys, state: InitiatorState, message: bytes):
    """Transport keys only if the response was produced by the real server."""
    if len(message) != RESPONSE_SIZE or _u32(message, 8) != state.sender_index:
        return None
    responder_index = _u32(message, 4)
    ephemeral = message[12:44]
    hash_value = blake2s_hash(state.hash, ephemeral)
    chain_key = kdf(state.chain_key, ephemeral, 1)[0]
    ephemeral_ephemeral = dh(state.ephemeral_private, ephemeral)
    if ephemeral_ephemeral is None:
        return None
    chain_key = kdf(chain_key, ephemeral_ephemeral, 1)[0]
    static_ephemeral = dh(keys.static_private, ephemeral)
    if static_ephemeral is None:
        return None
    chain_key = kdf(chain_key, static_ephemeral, 1)[0]
    chain_key, tau, key = kdf(chain_key, _ZERO_PRESHARED_KEY, 3)
    hash_value = blake2s_hash(hash_value, tau)
    if aead_open(key, 0, message[44:60], hash_value) is None:
        return None
    send_key, receive_key = kdf(chain_key, b"", 2)
    return TransportKeys(state.sender_index, responder_index, send_key, receive_key)


def consume_cookie_reply(keys: PeerKeys, state: InitiatorState, message: bytes):
    if len(message) != COOKIE_REPLY_SIZE or _u32(message, 4) != state.sender_index:
        return None
    return xaead_open(keys.cookie_key, message[8:32], message[32:64], state.mac1)


def seal_transport(keys: TransportKeys, counter: int, message_type: int, plaintext: bytes, padding: int) -> bytes:
    encrypted = aead_seal(keys.send_key, counter, plaintext + bytes(padding), None)
    return struct.pack("<IIQ", message_type & UINT32_MAX, keys.remote_index, counter) + encrypted


def open_transport(keys: TransportKeys, message: bytes):
    if len(message) < TRANSPORT_MIN_SIZE or _u32(message, 4) != keys.local_index:
        return None
    counter = struct.unpack_from("<Q", message, 8)[0]
    return aead_open(keys.receive_key, counter, message[TRANSPORT_HEADER_SIZE:], None)


# --------------------------------------------------------------------------
# AmneziaWG framing (AwgObfuscation.kt)
# --------------------------------------------------------------------------

_MAX_DATAGRAM_SIZE = 65_507
_MAX_PADDING = 65_000
_PADDING_MULTIPLE = 16
_PROTECTION_NONCE_SIZE = 12
# DefaultUdpWindow in amneziawg-go: the UDP window of a peer that has not carried transport data yet.
DEFAULT_UDP_WINDOW = 500
_LETTERS = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
_DIGITS = b"0123456789"


def _decode_hex(value: str):
    if len(value) % 2:
        return None
    try:
        return bytes.fromhex(value)
    except ValueError:
        return None


class AwgTypeRange:
    def __init__(self, low: int, high: int):
        self.low = low
        self.high = high

    def __contains__(self, value: int) -> bool:
        return self.low <= value <= self.high

    def pick(self) -> int:
        span = self.high - self.low + 1
        return self.low + (secrets.randbelow(span) if span > 1 else 0)

    @classmethod
    def parse(cls, spec, default_type: int):
        trimmed = (spec or "").strip()
        if not trimmed:
            return cls(default_type, default_type)
        parts = trimmed.split("-")
        if len(parts) > 2:
            raise AwgConfigError(f"Invalid header range: {trimmed}")
        try:
            values = [int(part.strip()) for part in parts]
        except ValueError:
            raise AwgConfigError(f"Invalid header range: {trimmed}") from None
        if any(not 0 <= value <= UINT32_MAX for value in values) or values[0] > values[-1]:
            raise AwgConfigError(f"Invalid header range: {trimmed}")
        return cls(values[0], values[-1])


class AwgSpecialPacket:
    """An I1-I5 decoy packet: <b 0x..>, <t>, <r N>, <rc N>, <rd N>, <d>, <ds>, <dz N>."""

    def __init__(self, parts):
        self._parts = parts

    def build(self, unix_seconds: int) -> bytes:
        out = bytearray()
        for kind, value in self._parts:
            if kind == "literal":
                out += value
            elif kind == "timestamp":
                out += struct.pack(">I", unix_seconds & UINT32_MAX)
            elif kind == "random":
                out += secrets.token_bytes(value)
            elif kind == "letters":
                out += bytes(_LETTERS[b % len(_LETTERS)] for b in secrets.token_bytes(value))
            elif kind == "digits":
                out += bytes(_DIGITS[b % len(_DIGITS)] for b in secrets.token_bytes(value))
            elif kind == "zeros":
                out += bytes(value)
        return bytes(out)

    @classmethod
    def parse(cls, spec: str):
        parts, errors, remaining = [], [], spec
        while True:
            start = remaining.find("<")
            if start < 0:
                break
            end = remaining.find(">", start)
            if end < 0:
                raise AwgConfigError("missing enclosing >")
            fields = remaining[start + 1:end].split()
            remaining = remaining[end + 1:]
            if not fields:
                errors.append("empty tag")
                continue
            value = fields[1] if len(fields) > 1 else ""
            part = cls._part(fields[0], value)
            if part is None:
                errors.append(f"invalid tag <{fields[0]}>")
            else:
                parts.append(part)
        if errors:
            raise AwgConfigError("; ".join(errors))
        return cls(parts) if parts else None

    @staticmethod
    def _part(tag: str, value: str):
        def length():
            try:
                number = int(value)
            except ValueError:
                return None
            return number if 0 <= number <= _MAX_DATAGRAM_SIZE else None

        if tag == "b":
            hex_value = value[2:] if value.startswith("0x") else value
            literal = _decode_hex(hex_value) if hex_value else None
            return ("literal", literal) if literal is not None else None
        if tag == "t":
            return ("timestamp", None)
        if tag in ("d", "ds"):
            return ("zeros", 0)
        kinds = {"r": "random", "rc": "letters", "rd": "digits", "dz": "zeros"}
        if tag in kinds:
            size = length()
            return (kinds[tag], size) if size is not None else None
        return None


def _protection_keystream(key: bytes, nonce: bytes, size: int) -> bytes:
    # The IV of this ChaCha20 is the block counter (zero) followed by the 12 byte nonce.
    return Cipher(algorithms.ChaCha20(key, bytes(4) + nonce), mode=None).encryptor().update(bytes(size))


def _xor(data: bytes, keystream: bytes) -> bytes:
    """data with its first len(keystream) bytes XORed with the keystream."""
    head = bytes(a ^ b for a, b in zip(data, keystream))
    return head + data[len(head):]


def _parse_protection_key(value: str):
    """64 hex characters or base64 of 32 bytes; an all-zero key means "disabled", as in amneziawg-go."""
    trimmed = value.strip()
    if not trimmed:
        return None
    key = _decode_hex(trimmed)
    if key is None:
        try:
            key = base64.b64decode(trimmed + "=" * (-len(trimmed) % 4), validate=True)
        except (binascii.Error, ValueError):
            key = None
    if key is None or len(key) != 32:
        raise AwgConfigError("Invalid header protection key")
    return key if any(key) else None


def _parse_content_padding(value: str):
    """"x" or "x-y" extra bytes; blank or "0" keeps the standard padding."""
    if not value.strip():
        return None
    try:
        padding = AwgTypeRange.parse(value, 0)
    except AwgConfigError:
        raise AwgConfigError("Invalid content padding addition") from None
    return None if padding.high == 0 else padding


class AwgObfuscation:
    RESPONSE, COOKIE_REPLY, TRANSPORT = "response", "cookie", "transport"

    def __init__(self, junk_count=0, junk_min=0, junk_max=0, init_padding=0, response_padding=0,
                 cookie_padding=0, transport_padding=0, init_type=None, response_type=None,
                 cookie_type=None, transport_type=None, special_packets=(), header_protection_key=None,
                 content_padding=None):
        self.junk_count = junk_count
        self.junk_min = junk_min
        self.junk_max = junk_max
        self.init_padding = init_padding
        self.response_padding = response_padding
        self.cookie_padding = cookie_padding
        self.transport_padding = transport_padding
        self.init_type = init_type or AwgTypeRange(MESSAGE_INITIATION, MESSAGE_INITIATION)
        self.response_type = response_type or AwgTypeRange(MESSAGE_RESPONSE, MESSAGE_RESPONSE)
        self.cookie_type = cookie_type or AwgTypeRange(MESSAGE_COOKIE_REPLY, MESSAGE_COOKIE_REPLY)
        self.transport_type = transport_type or AwgTypeRange(MESSAGE_TRANSPORT, MESSAGE_TRANSPORT)
        self.special_packets = list(special_packets)
        self.header_protection_key = header_protection_key
        self.content_padding = content_padding

    @classmethod
    def from_params(cls, params: dict):
        """Builds the framing from parse_awg_string() output (Jc, Jmin, ..., I5)."""
        def number(key):
            raw = str(params.get(key, "") or "0").strip()
            try:
                return int(raw)
            except ValueError:
                raise AwgConfigError(f"Invalid {key}: {raw}") from None

        jc, jmin, jmax = number("Jc"), number("Jmin"), number("Jmax")
        paddings = [number(f"S{index}") for index in range(1, 5)]
        if any(value < 0 for value in [jc, jmin, jmax] + paddings):
            raise AwgConfigError("Negative AmneziaWG parameter")
        if jmin > _MAX_DATAGRAM_SIZE or jmax > _MAX_DATAGRAM_SIZE:
            raise AwgConfigError("Junk packets are larger than a UDP datagram")
        if any(value > _MAX_PADDING for value in paddings):
            raise AwgConfigError("Padding is too large")
        protection_key = _parse_protection_key(str(params.get("Headerprotectionkey", "") or ""))
        if protection_key is not None and any(value < _PROTECTION_NONCE_SIZE for value in paddings):
            raise AwgConfigError(f"Header protection requires S1-S4 of at least {_PROTECTION_NONCE_SIZE}")
        specials = []
        for index in range(1, 6):
            spec = str(params.get(f"I{index}", "") or "")
            if spec.strip():
                packet = AwgSpecialPacket.parse(spec)
                if packet is not None:
                    specials.append(packet)
        return cls(
            junk_count=jc, junk_min=jmin, junk_max=jmax,
            init_padding=paddings[0], response_padding=paddings[1],
            cookie_padding=paddings[2], transport_padding=paddings[3],
            init_type=AwgTypeRange.parse(params.get("H1"), MESSAGE_INITIATION),
            response_type=AwgTypeRange.parse(params.get("H2"), MESSAGE_RESPONSE),
            cookie_type=AwgTypeRange.parse(params.get("H3"), MESSAGE_COOKIE_REPLY),
            transport_type=AwgTypeRange.parse(params.get("H4"), MESSAGE_TRANSPORT),
            special_packets=specials,
            header_protection_key=protection_key,
            content_padding=_parse_content_padding(str(params.get("Contentpaddingaddition", "") or "")),
        )

    def initiation_type(self) -> int:
        return self.init_type.pick()

    def transport_message_type(self) -> int:
        return self.transport_type.pick()

    def transport_content_padding(self, packet_size: int, mtu: int, udp_window: int) -> int:
        """Zero bytes the tunnel appends to a payload before sealing it, as the send path of amneziawg-go does:
        a size from the content padding range that fits the UDP window of the peer (which already includes this
        packet), or else up to the next multiple of 16 within the MTU."""
        if self.content_padding is None:
            last_unit = packet_size % mtu if packet_size > mtu else packet_size
            padded = (last_unit + _PADDING_MULTIPLE - 1) // _PADDING_MULTIPLE * _PADDING_MULTIPLE
            return min(padded, mtu) - last_unit
        datagram = self.transport_padding + TRANSPORT_MIN_SIZE + packet_size
        if udp_window < datagram:
            return 0
        return min(self.content_padding.pick(), udp_window - datagram)

    def udp_window_after_send(self, udp_window: int, packet_size: int) -> int:
        """The largest datagram of the session so far, counted before content padding."""
        return max(udp_window, self.transport_padding + TRANSPORT_MIN_SIZE + packet_size)

    def udp_window_after_receive(self, udp_window: int, payload_size: int) -> int:
        return max(udp_window, self.transport_padding + TRANSPORT_HEADER_SIZE + payload_size)

    def decoys(self, unix_seconds: int) -> list:
        result = [packet.build(unix_seconds) for packet in self.special_packets]
        for _ in range(self.junk_count):
            extra = secrets.randbelow(self.junk_max - self.junk_min) if self.junk_max > self.junk_min else 0
            result.append(secrets.token_bytes(self.junk_min + extra))
        return result

    def wrap_initiation(self, message: bytes) -> bytes:
        return self._wrap(message, self.init_padding, len(message))

    def wrap_transport(self, message: bytes) -> bytes:
        return self._wrap(message, self.transport_padding, TRANSPORT_HEADER_SIZE)

    def _wrap(self, message: bytes, padding: int, protected_bytes: int) -> bytes:
        prefix = secrets.token_bytes(padding)
        if self.header_protection_key is not None:
            # Security: header protection hides the WireGuard header from DPI; the nonce is the start of
            # the random padding, exactly as in amneziawg-go.
            keystream = _protection_keystream(
                self.header_protection_key, prefix[:_PROTECTION_NONCE_SIZE], protected_bytes)
            message = _xor(message, keystream)
        return prefix + message

    def unwrap(self, datagram: bytes):
        """(kind, message) for a datagram that looks like an AmneziaWG reply, else None.

        Padding and header protection are removed from the returned message."""
        length = len(datagram)
        keystream = b""
        if self.header_protection_key is not None:
            if length < _PROTECTION_NONCE_SIZE:
                return None
            keystream = _protection_keystream(
                self.header_protection_key, datagram[:_PROTECTION_NONCE_SIZE], RESPONSE_SIZE)

        def matches(offset, message_type):
            if length < offset + 4:
                return False
            return _u32(_xor(datagram[offset:offset + 4], keystream[:4]), 0) in message_type

        if length == self.response_padding + RESPONSE_SIZE and matches(self.response_padding, self.response_type):
            return self.RESPONSE, _xor(datagram[self.response_padding:], keystream)
        if length == self.cookie_padding + COOKIE_REPLY_SIZE and matches(self.cookie_padding, self.cookie_type):
            return self.COOKIE_REPLY, _xor(datagram[self.cookie_padding:], keystream[:COOKIE_REPLY_SIZE])
        if length >= self.transport_padding + TRANSPORT_MIN_SIZE and \
                matches(self.transport_padding, self.transport_type):
            return self.TRANSPORT, _xor(datagram[self.transport_padding:], keystream[:TRANSPORT_HEADER_SIZE])
        return None


STANDARD_OBFUSCATION = AwgObfuscation()


# --------------------------------------------------------------------------
# DNS probe packets (DnsProbePacket.kt)
# --------------------------------------------------------------------------

DNS_PORT = 53


def build_dns_query(query_id: int) -> bytes:
    header = struct.pack(">HHHHHH", query_id & 0xFFFF, 0x0100, 1, 0, 0, 0)
    name = b"".join(bytes([len(label)]) + label for label in (b"example", b"com")) + b"\x00"
    return header + name + struct.pack(">HH", 1, 1)


def _sum_words(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    return sum(struct.unpack(f">{len(data) // 2}H", data))


def _checksum(data: bytes, initial: int = 0) -> int:
    total = initial + _sum_words(data)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def build_ipv4_dns_query(source: bytes, destination: bytes, source_port: int, query_id: int) -> bytes:
    dns = build_dns_query(query_id)
    udp_length = 8 + len(dns)
    header = bytearray(struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + udp_length, query_id & 0xFFFF,
                                   0x4000, 64, 17, 0, source, destination))
    struct.pack_into(">H", header, 10, _checksum(bytes(header)))
    udp = bytearray(struct.pack(">HHHH", source_port, DNS_PORT, udp_length, 0)) + dns
    pseudo = _sum_words(source + destination) + 17 + udp_length
    udp_checksum = _checksum(bytes(udp), pseudo)
    struct.pack_into(">H", udp, 6, udp_checksum or 0xFFFF)
    return bytes(header) + bytes(udp)


def is_dns_response(data: bytes, query_id: int) -> bool:
    return len(data) >= 12 and struct.unpack_from(">H", data, 0)[0] == (query_id & 0xFFFF) and bool(data[2] & 0x80)


# --------------------------------------------------------------------------
# Network helpers (AndroidProbeNetwork.kt)
# --------------------------------------------------------------------------

REACHABLE, UNREACHABLE, UNKNOWN = "reachable", "unreachable", "unknown"
_BASELINE_TCP_TARGETS = ("1.1.1.1", "8.8.8.8")
_BASELINE_DNS_TARGETS = ("77.88.8.8", "1.1.1.1")
_UNREACHABLE_ERRNOS = {code for code in (
    getattr(errno, "EHOSTUNREACH", None), getattr(errno, "ETIMEDOUT", None),
    getattr(errno, "WSAEHOSTUNREACH", None), getattr(errno, "WSAETIMEDOUT", None),
) if code is not None}


def resolve_ipv4(host: str):
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_DGRAM)
    except (OSError, UnicodeError):
        return None
    return infos[0][4][0] if infos else None


def parse_ipv4_literal(value):
    parts = (value or "").strip().split(".")
    if len(parts) != 4 or not all(p.isdigit() and 0 < len(p) <= 3 and int(p) <= 255 for p in parts):
        return None
    return ".".join(str(int(p)) for p in parts)


def tcp_reachability(address: str, port: int, timeout_ms: int) -> str:
    try:
        with socket.create_connection((address, port), timeout=timeout_ms / 1000):
            return REACHABLE
    except ConnectionRefusedError:
        # A RST proves that packets reach the address.
        return REACHABLE
    except socket.timeout:
        return UNREACHABLE
    except OSError as error:
        return UNREACHABLE if error.errno in _UNREACHABLE_ERRNOS else UNKNOWN


def _dns_answers(server: str, timeout_ms: int) -> bool:
    query_id = secrets.randbelow(0x10000)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(build_dns_query(query_id), (server, DNS_PORT))
            deadline = time.monotonic() + timeout_ms / 1000
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                sock.settimeout(remaining)
                data, source = sock.recvfrom(512)
                if source[0] == server and is_dns_response(data, query_id):
                    return True
    except OSError:
        return False


def is_internet_reachable(timeout_ms: int) -> bool:
    """Independent control check: any of two TCP and two DNS targets answering."""
    with ThreadPoolExecutor(max_workers=4) as pool:
        checks = [pool.submit(lambda t=t: tcp_reachability(t, 443, timeout_ms) == REACHABLE)
                  for t in _BASELINE_TCP_TARGETS]
        checks += [pool.submit(_dns_answers, t, timeout_ms) for t in _BASELINE_DNS_TARGETS]
        return any(check.result() for check in checks)


# --------------------------------------------------------------------------
# Prober (WireGuardProber.kt)
# --------------------------------------------------------------------------

VERIFIED, COOKIE_ONLY, INVALID_RESPONSE, NO_RESPONSE, INVALID_KEY, FAILED = (
    "verified", "cookie_only", "invalid_response", "no_response", "invalid_key", "failed")
DATA_NOT_CHECKED, DATA_VERIFIED, DATA_BLOCKED, DATA_INCONCLUSIVE = (
    "not_checked", "verified", "blocked", "inconclusive")

_RECEIVE_BUFFER_SIZE = 8192
_RECEIVE_SLICE = 0.1
_INITIATION_SPACING = 0.04  # wireguard-go drops initiations that arrive less than 20 ms apart.
_PORT_GRACE = 0.3
_MAX_COOKIE_RETRIES = 1


class Outcome:
    __slots__ = ("kind", "ports", "best_port", "latency_ms", "data_plane", "reason")

    def __init__(self, kind, ports=(), best_port=None, latency_ms=None, data_plane=DATA_NOT_CHECKED, reason=None):
        self.kind = kind
        self.ports = list(ports)
        self.best_port = best_port
        self.latency_ms = latency_ms
        self.data_plane = data_plane
        self.reason = reason


class ProbeConfig:
    def __init__(self, ports, timeout_ms, attempts, obfuscation, mtu, data_check=None):
        if not ports or attempts <= 0 or timeout_ms <= 0 or mtu <= 0:
            raise ValueError("Invalid probe configuration")
        self.ports = list(ports)
        self.timeout_ms = timeout_ms
        self.attempts = attempts
        self.obfuscation = obfuscation
        self.mtu = mtu
        # (tunnel address, DNS address) as dotted quads, or None.
        self.data_check = data_check


class WireGuardProber:
    def __init__(self, static_private_key: bytes, timestamps: HandshakeTimestampSource, cancel_event: threading.Event):
        self._static_private = bytes(static_private_key)
        self._timestamps = timestamps
        self._cancel = cancel_event

    def probe(self, server_public_key: bytes, address: str, config: ProbeConfig) -> Outcome:
        keys = PeerKeys(self._static_private, server_public_key)
        if keys.static_static is None:
            return Outcome(INVALID_KEY)
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        except OSError as error:
            return Outcome(FAILED, reason=type(error).__name__)
        try:
            server_key = server_public_key.hex()
            return _ProbeRun(sock, keys, server_key, address, config, self._timestamps, self._cancel).execute()
        except OSError as error:
            return Outcome(FAILED, reason=type(error).__name__)
        finally:
            sock.close()


class _Initiation:
    __slots__ = ("port", "state", "sent_at", "cookie_retries", "sequence")

    def __init__(self, port, state, sent_at, cookie_retries, sequence):
        self.port = port
        self.state = state
        self.sent_at = sent_at
        self.cookie_retries = cookie_retries
        self.sequence = sequence


class _Session:
    __slots__ = ("port", "latency_ms", "sequence", "keys")

    def __init__(self, port, latency_ms, sequence, keys):
        self.port = port
        self.latency_ms = latency_ms
        self.sequence = sequence
        self.keys = keys


class _ProbeRun:
    def __init__(self, sock, keys, server_key, address, config, timestamps, cancel):
        self.sock = sock
        self.keys = keys
        self.server_key = server_key
        self.address = address
        self.config = config
        self.timestamps = timestamps
        self.cancel = cancel
        self.timeout = config.timeout_ms / 1000
        self.pending = {}
        self.sessions = {}
        self.cookies = {}
        self.sequence = 0
        self.saw_cookie = False
        self.saw_invalid = False
        self.last_from_target = False
        self.data = b""

    def _sleep(self, seconds):
        if self.cancel.wait(seconds):
            raise ScanCancelled()

    def execute(self) -> Outcome:
        attempt = 0
        while attempt < self.config.attempts and not self.sessions:
            for index, port in enumerate(self.config.ports):
                if index > 0:
                    self._sleep(_INITIATION_SPACING)
                self._send_initiation(port, self.cookies.get(port), 0)
            self._await_handshakes()
            attempt += 1
        if not self.sessions:
            if self.saw_cookie:
                return Outcome(COOKIE_ONLY)
            return Outcome(INVALID_RESPONSE if self.saw_invalid else NO_RESPONSE)
        best = min(self.sessions.values(), key=lambda s: s.latency_ms)
        data_plane = self._check_data_plane(best.port) if self.config.data_check else DATA_NOT_CHECKED
        return Outcome(VERIFIED, sorted(self.sessions), best.port, best.latency_ms, data_plane)

    def _await_handshakes(self):
        deadline = time.monotonic() + self.timeout
        grace_started = False
        obfuscation = self.config.obfuscation
        while True:
            if not self._receive(deadline):
                return
            received_at = time.monotonic()
            message = obfuscation.unwrap(self.data)
            if message is None:
                if self.last_from_target:
                    self.saw_invalid = True
                continue
            kind, payload = message
            if kind == AwgObfuscation.RESPONSE:
                initiation = self.pending.get(_u32(payload, 8))
                transport = consume_response(self.keys, initiation.state, payload) if initiation else None
                if transport is None:
                    if self.last_from_target:
                        self.saw_invalid = True
                    continue
                self.pending.pop(initiation.state.sender_index, None)
                if initiation.port not in self.sessions:
                    latency_ms = int((received_at - initiation.sent_at) * 1000)
                    self.sessions[initiation.port] = _Session(initiation.port, latency_ms, initiation.sequence, transport)
                if len(self.sessions) == len(self.config.ports):
                    return
                if not grace_started:
                    # One verified port settles the verdict; the other ports get a short grace period.
                    grace_started = True
                    deadline = min(deadline, received_at + _PORT_GRACE)
            elif kind == AwgObfuscation.COOKIE_REPLY:
                initiation = self.pending.get(_u32(payload, 4))
                cookie = consume_cookie_reply(self.keys, initiation.state, payload) if initiation else None
                if cookie is None:
                    if self.last_from_target:
                        self.saw_invalid = True
                    continue
                self.saw_cookie = True
                self.pending.pop(initiation.state.sender_index, None)
                self.cookies[initiation.port] = cookie
                if initiation.port not in self.sessions and initiation.cookie_retries < _MAX_COOKIE_RETRIES:
                    self._sleep(_INITIATION_SPACING)
                    self._send_initiation(initiation.port, cookie, initiation.cookie_retries + 1)
                    deadline = max(deadline, time.monotonic() + self.timeout)

    def _check_data_plane(self, best_port):
        # The server keeps only the keys of the newest initiation it accepted, so the newest
        # session is tried first, then a fresh handshake on the fastest port.
        latest = max(self.sessions.values(), key=lambda s: s.sequence)
        if self._exchange(latest.keys, latest.port):
            return DATA_VERIFIED
        self._sleep(_INITIATION_SPACING)
        fresh = self._fresh_handshake(best_port)
        if fresh is None:
            return DATA_INCONCLUSIVE
        return DATA_VERIFIED if self._exchange(fresh, best_port) else DATA_BLOCKED

    def _exchange(self, session: TransportKeys, port: int) -> bool:
        """Sends DNS queries through the session; any authenticated, non-empty reply proves data flow."""
        tunnel_address, dns_address = self.config.data_check
        obfuscation = self.config.obfuscation
        counter = 0
        window = DEFAULT_UDP_WINDOW
        for _ in range(self.config.attempts):
            packet = build_ipv4_dns_query(socket.inet_aton(tunnel_address), socket.inet_aton(dns_address),
                                          40_000 + secrets.randbelow(20_000), secrets.randbelow(0x10000))
            window = obfuscation.udp_window_after_send(window, len(packet))
            self._send(self._transport_datagram(session, counter, packet, window), port)
            counter += 1
            deadline = time.monotonic() + self.timeout
            while self._receive(deadline):
                reply = self.config.obfuscation.unwrap(self.data)
                if reply is None or reply[0] != AwgObfuscation.TRANSPORT:
                    continue
                payload = open_transport(session, reply[1])
                if payload is None:
                    continue
                window = obfuscation.udp_window_after_receive(window, len(payload))
                if payload:
                    self._send_keepalive(session, counter, port, window)
                    return True
        return False

    def _send_keepalive(self, session, counter, port, window):
        """Acknowledges the reply like wireguard-go's passive keepalive, so the server does not
        keep retrying handshakes towards the closed probe socket for 90 seconds."""
        try:
            window = self.config.obfuscation.udp_window_after_send(window, 0)
            self._send(self._transport_datagram(session, counter, b"", window), port)
        except OSError:
            pass  # Best effort: the data plane has already been verified.

    def _transport_datagram(self, session, counter, packet, window):
        obfuscation = self.config.obfuscation
        message = seal_transport(session, counter, obfuscation.transport_message_type(), packet,
                                 obfuscation.transport_content_padding(len(packet), self.config.mtu, window))
        return obfuscation.wrap_transport(message)

    def _fresh_handshake(self, port):
        cookie = self.cookies.get(port)
        for round_index in range(_MAX_COOKIE_RETRIES + 1):
            if round_index > 0:
                self._sleep(_INITIATION_SPACING)
            initiation = self._send_initiation(port, cookie, round_index)
            if initiation is None:
                return None
            index = initiation.state.sender_index
            deadline = time.monotonic() + self.timeout
            retry = False
            while not retry and self._receive(deadline):
                message = self.config.obfuscation.unwrap(self.data)
                if message is None:
                    continue
                kind, payload = message
                if kind == AwgObfuscation.RESPONSE and _u32(payload, 8) == index:
                    keys = consume_response(self.keys, initiation.state, payload)
                    if keys is not None:
                        return keys
                elif kind == AwgObfuscation.COOKIE_REPLY and _u32(payload, 4) == index:
                    new_cookie = consume_cookie_reply(self.keys, initiation.state, payload)
                    if new_cookie is not None:
                        cookie = new_cookie
                        retry = True
            self.pending.pop(index, None)
            if not retry:
                return None
        return None

    def _send_initiation(self, port, cookie, cookie_retries):
        sender_index = secrets.randbits(32)
        while sender_index in self.pending:
            sender_index = secrets.randbits(32)
        obfuscation = self.config.obfuscation
        created = create_initiation(self.keys, sender_index, self.timestamps.next(self.server_key),
                                    obfuscation.initiation_type(), cookie)
        if created is None:
            return None
        message, state = created
        for decoy in obfuscation.decoys(int(time.time())):
            self._send(decoy, port)
        datagram = obfuscation.wrap_initiation(message)
        sent_at = time.monotonic()
        self._send(datagram, port)
        initiation = _Initiation(port, state, sent_at, cookie_retries, self.sequence)
        self.sequence += 1
        self.pending[sender_index] = initiation
        return initiation

    def _send(self, payload: bytes, port: int):
        self.sock.sendto(payload, (self.address, port))

    def _receive(self, deadline: float) -> bool:
        """Stores the next datagram in self.data; False on timeout. Replies from other source
        addresses are still processed: they are authenticated cryptographically."""
        while True:
            if self.cancel.is_set():
                raise ScanCancelled()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            self.sock.settimeout(min(remaining, _RECEIVE_SLICE))
            try:
                data, source = self.sock.recvfrom(_RECEIVE_BUFFER_SIZE)
            except socket.timeout:
                continue
            except (ConnectionResetError, ConnectionRefusedError):
                # ICMP port unreachable surfaces here (on Windows even for unconnected sockets).
                continue
            self.last_from_target = source[0] == self.address
            self.data = data
            return True
