"""Writes small capture files by hand, for testing flowspool-probe.

No real traffic is involved: every address is from the ranges reserved for
documentation (RFC 5737) and every name ends in .example (RFC 2606). Checksums
are left at zero; nothing here checks them.

Run directly to write the standard test capture:  python tests/pcapgen.py out.pcap
"""

from __future__ import annotations

import ipaddress
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path

CLIENT = "192.0.2.10"
RESOLVER = "192.0.2.1"
TLS_SERVER = "198.51.100.20"
WEB_SERVER = "198.51.100.30"
MID_SERVER = "198.51.100.40"
UDP_PEER = "203.0.113.5"
RST_SERVER = "203.0.113.9"

# The standard capture starts here (2026-01-01 00:00:00 UTC) so that the
# 10-second snapshot boundaries fall on round numbers.
T0 = 1767225600.0

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10

_MAC_A = bytes.fromhex("020000000001")
_MAC_B = bytes.fromhex("020000000002")


def _ipv4(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(payload), 0, 0x4000, 64, proto, 0,
        ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed,
    )  # fmt: skip
    return header + payload


def _ethernet(ip_packet: bytes) -> bytes:
    return _MAC_B + _MAC_A + b"\x08\x00" + ip_packet


def tcp_frame(src, sport, dst, dport, flags, payload=b"", seq=0, ack=0) -> bytes:
    segment = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0)
    return _ethernet(_ipv4(src, dst, 6, segment + payload))


def udp_frame(src, sport, dst, dport, payload: bytes) -> bytes:
    datagram = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    return _ethernet(_ipv4(src, dst, 17, datagram))


def dns_query(name: str, txid: int = 0x1234) -> bytes:
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0"
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!HH", 1, 1)


def dns_answer(name: str, address: str, txid: int = 0x1234) -> bytes:
    query = dns_query(name, txid)
    header = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
    answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 300, 4) + ipaddress.IPv4Address(address).packed
    return header + query[12:] + answer


def tls_client_hello(server_name: str) -> bytes:
    """A minimal TLS 1.2 ClientHello carrying a server name."""
    name = server_name.encode()
    sni = struct.pack("!HBH", len(name) + 3, 0, len(name)) + name
    extensions = struct.pack("!HH", 0x0000, len(sni)) + sni
    groups = struct.pack("!HHH", 2, 0x001D, 0)[:4] + b"\x00\x1d"
    extensions += struct.pack("!HH", 0x000A, len(groups)) + groups
    body = (
        b"\x03\x03" + bytes(range(32))  # version, random
        + b"\x00"  # session id
        + struct.pack("!H", 4) + b"\x13\x01\xc0\x2f"  # cipher suites
        + b"\x01\x00"  # compression
        + struct.pack("!H", len(extensions)) + extensions
    )  # fmt: skip
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


@dataclass
class Capture:
    """Packets with their times, written in classic pcap format."""

    packets: list[tuple[float, bytes]] = field(default_factory=list)

    def add(self, when: float, frame: bytes) -> None:
        self.packets.append((when, frame))

    def write(self, path: Path) -> Path:
        out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
        for when, frame in sorted(self.packets, key=lambda item: item[0]):
            seconds = int(when)
            micros = int(round((when - seconds) * 1e6))
            out.append(struct.pack("<IIII", seconds, micros, len(frame), len(frame)) + frame)
        path.write_bytes(b"".join(out))
        return path


def standard_capture() -> Capture:
    """Six flows covering the cases the probe must handle.

    1. DNS lookup of www.example (UDP, ends by idle timeout later).
    2. TLS to www.example with a full handshake, closed with FIN both ways.
    3. HTTP request for shop.example.
    4. A TLS flow seen from its middle, first packet from the server.
    5. A single UDP packet that goes idle.
    6. A TCP connection refused with RST.
    """
    cap = Capture()
    t = T0

    # 1. DNS
    cap.add(t + 1.0, udp_frame(CLIENT, 51000, RESOLVER, 53, dns_query("www.example")))
    cap.add(t + 1.05, udp_frame(RESOLVER, 53, CLIENT, 51000, dns_answer("www.example", TLS_SERVER)))

    # 2. TLS with handshake, then close
    c, s = (CLIENT, 51001), (TLS_SERVER, 443)
    cap.add(t + 2.0, tcp_frame(*c, *s, SYN, seq=1000))
    cap.add(t + 2.02, tcp_frame(*s, *c, SYN | ACK, seq=5000, ack=1001))
    cap.add(t + 2.04, tcp_frame(*c, *s, ACK, seq=1001, ack=5001))
    hello = tls_client_hello("www.example")
    cap.add(t + 2.05, tcp_frame(*c, *s, PSH | ACK, hello, seq=1001, ack=5001))
    cap.add(t + 2.10, tcp_frame(*s, *c, PSH | ACK, b"\x16\x03\x03" + b"\x00" * 1200,
                                seq=5001, ack=1001 + len(hello)))  # fmt: skip
    for i in range(5):
        cap.add(t + 12.0 + i, tcp_frame(*s, *c, PSH | ACK, b"\x17\x03\x03" + b"\x00" * 997))
    cap.add(t + 25.0, tcp_frame(*c, *s, FIN | ACK))
    cap.add(t + 25.02, tcp_frame(*s, *c, FIN | ACK))
    cap.add(t + 25.04, tcp_frame(*c, *s, ACK))

    # 3. HTTP
    c, s = (CLIENT, 51002), (WEB_SERVER, 80)
    cap.add(t + 3.0, tcp_frame(*c, *s, SYN))
    cap.add(t + 3.01, tcp_frame(*s, *c, SYN | ACK))
    cap.add(t + 3.02, tcp_frame(*c, *s, ACK))
    request = b"GET / HTTP/1.1\r\nHost: shop.example\r\nUser-Agent: ExampleAgent/1.0\r\n\r\n"
    cap.add(t + 3.03, tcp_frame(*c, *s, PSH | ACK, request))
    response = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nhello"
    cap.add(t + 3.06, tcp_frame(*s, *c, PSH | ACK, response))

    # 4. Seen from the middle: the server's packet arrives first.
    c, s = (CLIENT, 52000), (MID_SERVER, 443)
    cap.add(t + 4.0, tcp_frame(*s, *c, PSH | ACK, b"\x17\x03\x03\x00\x10" + b"\x00" * 16))
    cap.add(t + 4.1, tcp_frame(*c, *s, ACK))

    # 5. A lone UDP packet
    cap.add(t + 5.0, udp_frame(CLIENT, 53000, UDP_PEER, 40000, b"\x00" * 20))

    # 6. Refused
    c, s = (CLIENT, 51003), (RST_SERVER, 8443)
    cap.add(t + 6.0, tcp_frame(*c, *s, SYN))
    cap.add(t + 6.01, tcp_frame(*s, *c, RST | ACK))

    # Something late, so the clock reaches past the idle timeouts used in tests.
    cap.add(t + 61.0, udp_frame(CLIENT, 51010, RESOLVER, 53, dns_query("late.example", 7)))
    return cap


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: pcapgen.py OUTPUT.pcap")
    standard_capture().write(Path(sys.argv[1]))
