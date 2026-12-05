"""Phase A tests: payload-only IATs, IPv6, TLS SNI extraction, and DNS caching."""

import struct
from pathlib import Path

from aegis.capture.flows import FlowKey, FlowTracker, NetworkFlow
from aegis.capture.reader import PcapReader, extract_tls_sni


def _build_tls_client_hello(sni: str) -> bytes:
    sni_bytes = sni.encode("ascii")
    sni_list = struct.pack("!HBH", 3 + len(sni_bytes), 0, len(sni_bytes)) + sni_bytes
    ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    body = (
        b"\x03\x03"
        + b"\x00" * 32
        + b"\x00"
        + struct.pack("!HH", 2, 0x1301)
        + b"\x01\x00"
        + struct.pack("!H", len(ext))
        + ext
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def test_payload_iats_exclude_zero_payload_acks():
    key = FlowKey.from_packet_fields("10.0.0.1", 50000, "10.0.0.2", 443, "tcp")
    flow = NetworkFlow(key=key)
    base = 1700000000.0
    for i in range(10):
        flow.add_packet(base + i * 0.050, 120, "10.0.0.2", 443, "PA", payload_size=80)
        flow.add_packet(base + i * 0.050 + 0.001, 54, "10.0.0.2", 443, "A", payload_size=0)

    iats = flow.payload_reverse_iats
    assert len(iats) == 9
    assert all(49.0 <= x <= 51.0 for x in iats)


def test_extract_tls_sni():
    hello = _build_tls_client_hello("api.openai.com")
    assert extract_tls_sni(hello) == "api.openai.com"
    assert extract_tls_sni(b"GET / HTTP/1.1\r\n") == ""


def test_ipv6_and_sni_pcap_read(tmp_path: Path):
    from scapy.all import Ether, IPv6, Raw, TCP, wrpcap

    hello = _build_tls_client_hello("api.anthropic.com")
    pkts = []
    base = 1700000000.0
    p0 = Ether() / IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(sport=51000, dport=443, flags="PA") / Raw(load=hello)
    p0.time = base
    pkts.append(p0)
    for i in range(1, 25):
        p = Ether() / IPv6(src="2001:db8::2", dst="2001:db8::1") / TCP(sport=443, dport=51000, flags="PA") / Raw(load=b"x" * 60)
        p.time = base + i * 0.045
        pkts.append(p)

    pcap_path = tmp_path / "ipv6_sni.pcap"
    wrpcap(str(pcap_path), pkts)

    tracker = FlowTracker()
    flows = PcapReader(tracker).read_pcap(pcap_path)
    assert len(flows) == 1
    assert flows[0].server_name == "api.anthropic.com"
    assert flows[0].packet_count == 25


def test_dns_cache_populates_flow_server_name():
    tracker = FlowTracker()
    tracker.record_dns("198.51.100.10", "api.openai.com.")
    flow = tracker.process_packet(1700000000.0, "10.0.0.1", 50000, "198.51.100.10", 443, "tcp", 100, "PA", 50)
    assert flow.server_name == "api.openai.com"
