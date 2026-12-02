"""The DNS sink: answers every name under zoo.test with the sinks' address, refuses the rest.

Every query is a hit, including names outside zoo.test (with `reserved: false`): a specimen
that looks up a real name breaks safety rule 2, and selfcheck fails it for that.
The parser takes untrusted packets: bounded, no compression pointers, no exceptions escape.
"""

from __future__ import annotations

import asyncio
import ipaddress
import struct
from dataclasses import dataclass
from typing import Any

from zoo.sinks.log import HitLog

ZONE = "zoo.test"
TTL = 60
MAX_PACKET = 4096
TXT_ANSWER = b"zoo-sink"

QTYPES = {1: "A", 2: "NS", 5: "CNAME", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY"}
A, TXT = 1, 16
NOERROR, FORMERR, NXDOMAIN, NOTIMP = 0, 1, 3, 4


class DNSError(ValueError):
    pass


@dataclass(frozen=True)
class Query:
    id: int
    flags: int
    name: str  # dotted, lower case; bytes outside printable ASCII as \DDD (as dig shows them)
    qtype: int
    qclass: int
    question: bytes  # the raw question section, echoed in the answer


def _label_text(label: bytes) -> str:
    return "".join(chr(b) if 0x21 <= b <= 0x7E and b not in (0x2E, 0x5C) else f"\\{b:03d}" for b in label)


def parse_query(data: bytes) -> Query:
    if len(data) < 12 or len(data) > MAX_PACKET:
        raise DNSError("bad length")
    qid, flags, qd, _an, _ns, _ar = struct.unpack("!6H", data[:12])
    if flags & 0x8000:
        raise DNSError("a response, not a query")
    if (flags >> 11) & 0xF != 0:
        raise DNSError("not a standard query")
    if qd != 1:
        raise DNSError(f"{qd} questions")
    pos, labels, total = 12, [], 0
    while True:
        if pos >= len(data):
            raise DNSError("truncated name")
        n = data[pos]
        pos += 1
        if n == 0:
            break
        if n & 0xC0:
            raise DNSError("compression in a question")
        if pos + n > len(data):
            raise DNSError("truncated label")
        total += n + 1
        if total > 255:
            raise DNSError("name too long")
        labels.append(_label_text(data[pos : pos + n]).lower())
        pos += n
    if pos + 4 > len(data):
        raise DNSError("truncated question")
    qtype, qclass = struct.unpack("!HH", data[pos : pos + 4])
    return Query(qid, flags, ".".join(labels), qtype, qclass, data[12 : pos + 4])


def in_zone(name: str) -> bool:
    return name == ZONE or name.endswith("." + ZONE)


def build_response(q: Query, rcode: int, answers: list[tuple[int, bytes]]) -> bytes:
    flags = 0x8000 | (q.flags & 0x7800) | 0x0400 | (q.flags & 0x0100) | rcode  # QR, opcode, AA, RD, rcode
    out = struct.pack("!6H", q.id, flags, 1, len(answers), 0, 0) + q.question
    for rtype, rdata in answers:
        out += struct.pack("!HHHIH", 0xC00C, rtype, 1, TTL, len(rdata)) + rdata
    return out


def formerr(data: bytes) -> bytes | None:
    if len(data) < 12:
        return None
    qid, flags = struct.unpack("!HH", data[:4])
    return struct.pack("!6H", qid, 0x8000 | (flags & 0x0100) | FORMERR, 0, 0, 0, 0)


def answer(q: Query, address: str) -> tuple[bytes, dict[str, Any]]:
    """The response to a query, and the hit to log."""
    reserved = in_zone(q.name)
    answers: list[tuple[int, bytes]] = []
    if not reserved:
        rcode = NXDOMAIN  # *.invalid always (RFC 6761), and every real name: rule 2
    elif q.qclass != 1:
        rcode = NOTIMP
    else:
        rcode = NOERROR
        if q.qtype == A:
            answers.append((A, ipaddress.IPv4Address(address).packed))
        elif q.qtype == TXT:
            answers.append((TXT, bytes([len(TXT_ANSWER)]) + TXT_ANSWER))
    hit = {
        "event": "query",
        "qname": q.name,
        "qtype": QTYPES.get(q.qtype, str(q.qtype)),
        "reserved": reserved or q.name.endswith(".invalid") or q.name == "invalid",
        "rcode": {NOERROR: "NOERROR", NXDOMAIN: "NXDOMAIN", NOTIMP: "NOTIMP"}[rcode],
    }
    return build_response(q, rcode, answers), hit


def handle_packet(data: bytes, address: str, log: HitLog, peer: str, proto: str) -> bytes | None:
    try:
        q = parse_query(data)
    except DNSError as e:
        log.write("dns", event="malformed", peer=peer, proto=proto, error=str(e), size=len(data))
        return formerr(data)
    resp, hit = answer(q, address)
    log.write("dns", peer=peer, proto=proto, **hit)
    return resp


class DNSUDP(asyncio.DatagramProtocol):
    def __init__(self, address: str, log: HitLog) -> None:
        self.address = address
        self.log = log
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        assert isinstance(transport, asyncio.DatagramTransport)
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str | Any, int]) -> None:
        resp = handle_packet(data, self.address, self.log, f"{addr[0]}:{addr[1]}", "udp")
        if resp is not None and self.transport is not None:
            self.transport.sendto(resp, addr)


async def handle_tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, address: str, log: HitLog) -> None:
    """DNS over TCP: 2-byte length, then the message; at most 16 queries per connection."""
    peername = writer.get_extra_info("peername")
    peer = f"{peername[0]}:{peername[1]}" if peername else "?"
    try:
        for _ in range(16):
            (n,) = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), 10))
            if n > MAX_PACKET:
                log.write("dns", event="malformed", peer=peer, proto="tcp", error="message too long", size=n)
                break
            data = await asyncio.wait_for(reader.readexactly(n), 10)
            resp = handle_packet(data, address, log, peer, "tcp")
            if resp is None:
                break
            writer.write(struct.pack("!H", len(resp)) + resp)
            await writer.drain()
    except (asyncio.IncompleteReadError, TimeoutError, ConnectionError):
        pass
    finally:
        writer.close()
