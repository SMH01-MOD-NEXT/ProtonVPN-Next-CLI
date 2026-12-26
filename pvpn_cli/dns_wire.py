"""The part of the DNS wire format (RFC 1035) needed to ask for addresses over DoH and DoT."""

from __future__ import annotations

import socket
import struct
from typing import List, Optional, Tuple

TYPE_A = 1
TYPE_AAAA = 28
CLASS_IN = 1
RCODE_OK = 0
RCODE_NXDOMAIN = 3

_FAMILIES = {TYPE_A: (socket.AF_INET, 4), TYPE_AAAA: (socket.AF_INET6, 16)}


class DnsFormatError(ValueError):
    """A message that is malformed, truncated or not the answer that was asked for."""


def build_query(hostname: str, record_type: int, query_id: int = 0) -> bytes:
    name = bytearray()
    for label in hostname.strip(".").split("."):
        encoded = label.encode("ascii")
        if not 1 <= len(encoded) <= 63:
            raise DnsFormatError(f"Invalid DNS label in {hostname!r}")
        name.append(len(encoded))
        name += encoded
    name.append(0)
    header = struct.pack("!6H", query_id, 0x0100, 1, 0, 0, 0)  # Recursion desired, one question.
    return header + bytes(name) + struct.pack("!2H", record_type, CLASS_IN)


def _skip_name(message: bytes, offset: int) -> int:
    while offset < len(message):
        length = message[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:  # A compression pointer ends the name.
            return offset + 2
        if length & 0xC0:
            break
        offset += 1 + length
    raise DnsFormatError("Malformed name")


def parse_response(message: bytes, record_type: int,
                   query_id: Optional[int] = None) -> Tuple[int, List[str], Optional[int]]:
    """Return the response code, the addresses of record_type and their smallest TTL."""
    if len(message) < 12:
        raise DnsFormatError("Short message")
    identifier, flags, questions, answers, _, _ = struct.unpack_from("!6H", message)
    if not flags & 0x8000 or flags & 0x0200:
        raise DnsFormatError("Not a complete response")
    if query_id is not None and identifier != query_id:
        raise DnsFormatError("Unexpected response id")

    offset = 12
    for _ in range(questions):
        offset = _skip_name(message, offset) + 4

    family, size = _FAMILIES[record_type]
    addresses: List[str] = []
    ttls: List[int] = []
    for _ in range(answers):
        offset = _skip_name(message, offset)
        if offset + 10 > len(message):
            raise DnsFormatError("Truncated record")
        kind, record_class, ttl, length = struct.unpack_from("!2HIH", message, offset)
        offset += 10
        if offset + length > len(message):
            raise DnsFormatError("Truncated record data")
        # CNAME records are skipped: resolvers send the flattened addresses alongside them.
        if kind == record_type and record_class == CLASS_IN and length == size:
            addresses.append(socket.inet_ntop(family, message[offset:offset + length]))
            ttls.append(ttl)
        offset += length
    return flags & 0x000F, addresses, min(ttls) if ttls else None
