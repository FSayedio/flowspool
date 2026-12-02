"""Writes small capture files by hand, for testing flowspool-probe.

No real traffic is involved: every address is from the ranges reserved for
documentation (RFC 5737) and every name ends in .example (RFC 2606). Checksums
are left at zero; nothing here checks them.

Run directly to write the standard test capture:  python tests/pcapgen.py out.pcap
"""

from __future__ import annotations

import ipaddress
import random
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


# ---------------------------------------------------------------------------
# Malformed inputs, for checking the probe never reads outside a packet.
# Still documentation addresses and .example names only.

LINKTYPE_NULL, LINKTYPE_ETHERNET, LINKTYPE_RAW = 0, 1, 101
LINKTYPE_LINUX_SLL, LINKTYPE_LINUX_SLL2 = 113, 276


def write_raw(path: Path, records, linktype: int = LINKTYPE_ETHERNET, snaplen: int = 65535,
              tail: bytes = b"") -> Path:  # fmt: skip
    """Write records exactly as given: (time, data, caplen, wire length).

    caplen and wire length may disagree with len(data), and `tail` is appended
    as is, so files can be broken on purpose.
    """
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, linktype)]
    for when, data, caplen, length in records:
        seconds = int(when)
        micros = int(round((when - seconds) * 1e6))
        out.append(struct.pack("<IIII", seconds, micros, caplen, length) + data)
    path.write_bytes(b"".join(out) + tail)
    return path


def frames(data_list, start: float = T0 + 1, step: float = 0.01):
    """Records for frames whose capture and wire lengths are their real length."""
    return [(start + i * step, d, len(d), len(d)) for i, d in enumerate(data_list)]


def ipv4_header(src, dst, proto, payload_len, ihl=5, total=None, flags_offset=0x4000) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x40 | (ihl & 0x0F), 0, 20 + payload_len if total is None else total, 0,
        flags_offset, 64, proto, 0,
        ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed,
    )  # fmt: skip
    return header + b"\0" * max(0, ihl * 4 - 20)


def ipv6_header(src, dst, next_header, payload_len) -> bytes:
    return (
        struct.pack("!IHBB", 0x60000000, payload_len, next_header, 64)
        + ipaddress.IPv6Address(src).packed
        + ipaddress.IPv6Address(dst).packed
    )


def eth(payload: bytes, ethertype: int = 0x0800, tags: tuple[int, ...] = ()) -> bytes:
    head = _MAC_B + _MAC_A
    for tpid in tags:
        head += struct.pack("!HH", tpid, 100)
    return head + struct.pack("!H", ethertype) + payload


def udp_payload(sport: int, dport: int, payload: bytes, length: int | None = None) -> bytes:
    return (
        struct.pack("!HHHH", sport, dport, 8 + len(payload) if length is None else length, 0)
        + payload
    )


V6_CLIENT, V6_SERVER = "2001:db8::10", "2001:db8::53"


def ext_header(next_header: int, length_units: int = 0) -> bytes:
    """A hop-by-hop, routing or destination-options header (8 * (1 + units) bytes)."""
    return bytes([next_header, length_units]) + b"\0" * (6 + 8 * length_units)


def malformed_captures(folder: Path) -> dict[str, Path]:
    """Every malformed capture, by name. The probe must survive all of them."""
    dns = udp_frame(CLIENT, 51000, RESOLVER, 53, dns_query("www.example"))
    hello = tcp_frame(CLIENT, 51001, TLS_SERVER, 443, PSH | ACK, tls_client_hello("www.example"))
    http = tcp_frame(
        CLIENT, 51002, WEB_SERVER, 80, PSH | ACK, b"GET / HTTP/1.1\r\nHost: shop.example\r\n\r\n"
    )
    v6_udp = eth(
        ipv6_header(V6_CLIENT, V6_SERVER, 17, 8 + 29)
        + udp_payload(50000, 53, dns_query("www.example")),
        0x86DD,
    )
    icmp = _ethernet(_ipv4(CLIENT, RESOLVER, 1, b"\x08\x00\x00\x00\x00\x01\x00\x01" + b"\0" * 8))
    out: dict[str, Path] = {}

    # Every prefix of five ordinary packets: cut anywhere, including mid-header.
    cuts = []
    for frame in (dns, hello, http, v6_udp, icmp):
        for size in range(len(frame)):
            cuts.append(frame[:size])
    out["truncated_frames"] = write_raw(folder / "truncated.pcap", frames(cuts))
    # The same cuts, but each claiming the full length on the wire.
    out["truncated_capture_length"] = write_raw(
        folder / "truncated_caplen.pcap",
        [(T0 + 1 + i * 0.01, c, len(c), 1514) for i, c in enumerate(cuts)],
    )

    out["zero_length"] = write_raw(folder / "zero.pcap", [
        (T0 + 1, b"", 0, 0), (T0 + 1.1, b"", 0, 1500), (T0 + 1.2, dns, len(dns), len(dns)),
    ])  # fmt: skip
    out["oversized_wire_length"] = write_raw(folder / "oversized.pcap", [
        (T0 + 1, dns, len(dns), 0xFFFFFFFF), (T0 + 1.1, dns, len(dns), 0xFFFFFFFF),
    ])  # fmt: skip

    # IPv4 header lengths 0 to 15 words over a short packet, and bad total lengths.
    payload = udp_payload(51000, 53, dns_query("www.example"))
    bad_ip = [
        eth(ipv4_header(CLIENT, RESOLVER, 17, len(payload), ihl=ihl)[:20] + payload)
        for ihl in range(16)
    ]
    bad_ip += [
        eth(ipv4_header(CLIENT, RESOLVER, 17, len(payload), total=0) + payload),
        eth(ipv4_header(CLIENT, RESOLVER, 17, len(payload), total=65535) + payload),
        eth(ipv4_header(CLIENT, RESOLVER, 17, 0, total=20)),  # no transport header at all
        eth(b"\x60" + ipv4_header(CLIENT, RESOLVER, 17, len(payload))[1:] + payload),  # says v6
        eth(ipv4_header(CLIENT, RESOLVER, 17, 8) + udp_payload(51000, 53, b"", length=0)),
        eth(ipv4_header(CLIENT, RESOLVER, 17, 8) + udp_payload(51000, 53, b"", length=65535)),
        eth(
            ipv4_header(CLIENT, TLS_SERVER, 6, 20)
            + struct.pack("!HHIIBBHHH", 51001, 443, 0, 0, 0xF0, SYN, 0, 0, 0)
        ),
    ]
    out["bad_ip_lengths"] = write_raw(folder / "bad_ip.pcap", frames(bad_ip))

    # IPv6 extension headers: a valid chain, too many, and lengths past the end.
    tcp_syn = struct.pack("!HHIIBBHHH", 50001, 443, 1, 0, 5 << 4, SYN, 65535, 0, 0)
    valid = ext_header(43) + ext_header(60) + bytes([6, 0, 0, 0, 0, 0, 0, 1]) + tcp_syn
    v6 = [
        eth(ipv6_header(V6_CLIENT, V6_SERVER, 0, len(valid)) + valid, 0x86DD),  # 0 → 43 → 60 → TCP
        # The first fragment of a TCP packet (fragment header, offset 0).
        eth(
            ipv6_header(V6_CLIENT, V6_SERVER, 44, 8 + len(tcp_syn))
            + bytes([6, 0, 0, 0, 0, 0, 0, 2])
            + tcp_syn[:2]
            + struct.pack("!H", 444)
            + tcp_syn[4:],
            0x86DD,
        ),
        eth(
            ipv6_header(V6_CLIENT, V6_SERVER, 60, 0)
            + b"".join(ext_header(60) for _ in range(11))
            + ext_header(17)
            + udp_payload(50002, 53, b"x"),
            0x86DD,
        ),  # 12 headers  # fmt: skip
        eth(ipv6_header(V6_CLIENT, V6_SERVER, 0, 8) + bytes([17, 255]) + b"\0" * 6, 0x86DD),
        eth(ipv6_header(V6_CLIENT, V6_SERVER, 51, 8) + bytes([17, 255]) + b"\0" * 6, 0x86DD),
        eth(
            ipv6_header(V6_CLIENT, V6_SERVER, 44, 8) + bytes([17, 0, 0x01, 0x00, 0, 0, 0, 1]),
            0x86DD,
        ),
        eth(ipv6_header(V6_CLIENT, V6_SERVER, 0, 4) + bytes([17, 0, 0, 0]), 0x86DD),
        eth(ipv6_header(V6_CLIENT, V6_SERVER, 59, 0), 0x86DD),  # "no next header"
    ]
    out["ipv6_extension_headers"] = write_raw(folder / "ipv6_ext.pcap", frames(v6))

    # Fragments: the first (with ports) and later ones (without).
    frag_payload = udp_payload(51005, 53, dns_query("frag.example"))
    fragments = [
        eth(
            ipv4_header(CLIENT, RESOLVER, 17, len(frag_payload), flags_offset=0x2000) + frag_payload
        ),
        eth(ipv4_header(CLIENT, RESOLVER, 17, 64, flags_offset=0x2000 | 185) + b"\xaa" * 64),
        eth(ipv4_header(CLIENT, RESOLVER, 17, 64, flags_offset=1) + b"\xbb" * 64),
        eth(ipv4_header(CLIENT, TLS_SERVER, 6, 4, flags_offset=0x2000) + b"\x01\x02\x03\x04"),
    ]
    out["fragments"] = write_raw(folder / "fragments.pcap", frames(fragments))

    # VLAN tags: one, two (QinQ), five, cut inside a tag, and a non-IP payload.
    vlan_dns = _ipv4(CLIENT, RESOLVER, 17, udp_payload(51006, 53, dns_query("vlan.example")))
    qinq_dns = _ipv4(CLIENT, RESOLVER, 17, udp_payload(51007, 53, dns_query("qinq.example")))
    vlans = [
        eth(vlan_dns, tags=(0x8100,)),
        eth(qinq_dns, tags=(0x88A8, 0x8100)),
        eth(vlan_dns, tags=(0x8100,) * 5),
        (_MAC_B + _MAC_A + b"\x81\x00\x00"),
        eth(b"\x00" * 30, ethertype=0x0806, tags=(0x8100,)),
    ]
    out["vlan_tags"] = write_raw(folder / "vlan.pcap", frames(vlans))

    # Other link types, whole and cut short.
    ip_dns = _ipv4(CLIENT, RESOLVER, 17, udp_payload(51008, 53, dns_query("raw.example")))
    out["raw_ip"] = write_raw(
        folder / "raw.pcap", frames([ip_dns, ip_dns[:1], ip_dns[:19], b""]), LINKTYPE_RAW
    )
    out["null_loopback"] = write_raw(
        folder / "null.pcap",
        frames([b"\x02\0\0\0" + ip_dns, b"\x02\0\0", b"\x02\0\0\0\x45"]),
        LINKTYPE_NULL,
    )
    sll = struct.pack("!HHH8sH", 0, 1, 6, _MAC_A + b"\0\0", 0x0800)
    out["linux_sll"] = write_raw(
        folder / "sll.pcap", frames([sll + ip_dns, sll[:15], sll]), LINKTYPE_LINUX_SLL
    )
    sll2 = struct.pack("!HHIHBB8s", 0x0800, 0, 2, 1, 0, 6, _MAC_A + b"\0\0")
    out["linux_sll2"] = write_raw(
        folder / "sll2.pcap", frames([sll2 + ip_dns, sll2[:19], sll2]), LINKTYPE_LINUX_SLL2
    )

    # Random bytes after IPv4 and IPv6 Ethernet headers (fixed seed, so repeatable).
    rng = random.Random(5737)
    noise = []
    for _ in range(600):
        body = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 200)))
        if body and rng.random() < 0.5:  # make most of them look like IPv4 or IPv6
            body = bytes([rng.choice((0x45, 0x46, 0x4F, 0x60))]) + body[1:]
        noise.append(eth(body, rng.choice((0x0800, 0x86DD, 0x8100))))
    out["random_bytes"] = write_raw(folder / "random.pcap", frames(noise))

    # Very long names in TLS and DNS (253 characters, the longest a DNS name can be).
    long_name = ".".join(["a" * 61] * 4)[:241] + ".x.example"
    out["long_names"] = write_raw(folder / "long_names.pcap", frames([
        tcp_frame(CLIENT, 51020, TLS_SERVER, 443, SYN),
        tcp_frame(TLS_SERVER, 443, CLIENT, 51020, SYN | ACK),
        tcp_frame(CLIENT, 51020, TLS_SERVER, 443, PSH | ACK, tls_client_hello(long_name)),
        udp_frame(CLIENT, 51021, RESOLVER, 53, dns_query(long_name)),
    ]))  # fmt: skip

    # Files that end partway through: inside a record header, and inside a packet.
    good = frames([dns, hello, http])
    out["ends_in_record_header"] = write_raw(
        folder / "end_header.pcap", good, tail=b"\x01\x02\x03\x04\x05"
    )
    out["ends_mid_packet"] = write_raw(
        folder / "end_packet.pcap",
        good,
        tail=struct.pack("<IIII", int(T0) + 2, 0, 200, 200) + dns[:50],
    )
    out["capture_length_over_limit"] = write_raw(
        folder / "over_limit.pcap", good + [(T0 + 2, b"\0" * 64, 300000, 300000)], snaplen=262144
    )
    return out


def many_flows(path: Path, count: int) -> Path:
    """`count` separate UDP flows, one packet each."""
    packets = [udp_frame(CLIENT, 20000 + i, RESOLVER, 53, b"\0" * 12) for i in range(count)]
    return write_raw(path, frames(packets, step=0.001))
