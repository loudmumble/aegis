"""PCAP/PCAPNG file reader using scapy for offline analysis with IPv6, TLS SNI, and DNS metadata."""

from pathlib import Path
import struct

from .flows import FlowTracker, NetworkFlow


def extract_tls_sni(payload: bytes) -> str:
    """Extract plaintext SNI hostname from a TLS ClientHello payload, or ''."""
    if len(payload) < 5 or payload[0] != 0x16:
        return ""
    rec_len = struct.unpack("!H", payload[3:5])[0]
    hs = payload[5 : 5 + min(rec_len, len(payload) - 5)]
    if len(hs) < 38 or hs[0] != 0x01:
        return ""
    pos = 4 + 2 + 32
    if pos >= len(hs):
        return ""
    sess_len = hs[pos]
    pos += 1 + sess_len
    if pos + 2 > len(hs):
        return ""
    cipher_len = struct.unpack("!H", hs[pos : pos + 2])[0]
    pos += 2 + cipher_len
    if pos + 1 > len(hs):
        return ""
    comp_len = hs[pos]
    pos += 1 + comp_len
    if pos + 2 > len(hs):
        return ""
    ext_total = struct.unpack("!H", hs[pos : pos + 2])[0]
    pos += 2
    ext_end = min(len(hs), pos + ext_total)
    while pos + 4 <= ext_end:
        ext_type, ext_len = struct.unpack("!HH", hs[pos : pos + 4])
        pos += 4
        if pos + ext_len > ext_end:
            break
        if ext_type == 0x0000 and ext_len >= 5:
            sn_pos = pos + 2
            if sn_pos + 3 <= pos + ext_len and hs[sn_pos] == 0x00:
                name_len = struct.unpack("!H", hs[sn_pos + 1 : sn_pos + 3])[0]
                name_start = sn_pos + 3
                if name_start + name_len <= pos + ext_len and name_len > 0:
                    return hs[name_start : name_start + name_len].decode("ascii", errors="ignore").lower()
        pos += ext_len
    return ""


def extract_dns_records_from_packet(pkt) -> dict[str, str]:
    """Extract IP -> hostname mappings from Scapy DNS response packets."""
    records: dict[str, str] = {}
    try:
        from scapy.all import DNS, DNSRR
    except ImportError:
        return records
    if not pkt.haslayer(DNS):
        return records
    dns = pkt[DNS]
    if getattr(dns, "qr", 0) != 1 or not getattr(dns, "ancount", 0):
        return records
    ans = dns.an
    count = 0
    while ans is not None and count < 64:
        if isinstance(ans, DNSRR) and getattr(ans, "type", 0) in (1, 28):
            rrname = getattr(ans, "rrname", b"")
            if isinstance(rrname, bytes):
                rrname = rrname.decode("ascii", errors="ignore")
            rdata = getattr(ans, "rdata", "")
            if rrname and isinstance(rdata, str) and rdata:
                records[rdata] = rrname.rstrip(".").lower()
        ans = getattr(ans, "payload", None)
        if ans is None or not isinstance(ans, DNSRR):
            break
        count += 1
    return records


class PcapReader:
    """Read PCAP/PCAPNG files and extract flows."""

    def __init__(self, tracker: FlowTracker):
        self.tracker: FlowTracker = tracker

    def read_pcap(self, pcap_path: Path) -> list[NetworkFlow]:
        """Stream-read a PCAP/PCAPNG file and return extracted flows (IPv4 + IPv6)."""
        try:
            from scapy.all import PcapReader as ScapyPcapReader, TCP, UDP, IP, IPv6
        except ImportError:
            raise RuntimeError(
                "scapy is required for PCAP reading. Install with: pip install scapy"
            )

        if not pcap_path.exists():
            raise FileNotFoundError(f"PCAP file not found: {pcap_path}")

        last_time: float | None = None
        with ScapyPcapReader(str(pcap_path)) as reader:
            for pkt in reader:
                last_time = float(pkt.time)
                if pkt.haslayer(IP):
                    ip_layer = pkt[IP]
                    src_ip = ip_layer.src
                    dst_ip = ip_layer.dst
                elif pkt.haslayer(IPv6):
                    ip_layer = pkt[IPv6]
                    src_ip = ip_layer.src
                    dst_ip = ip_layer.dst
                else:
                    continue

                size = len(pkt)
                timestamp = last_time

                for ip_addr, host in extract_dns_records_from_packet(pkt).items():
                    self.tracker.record_dns(ip_addr, host)

                if pkt.haslayer(TCP):
                    tcp = pkt[TCP]
                    flags = str(tcp.flags)
                    raw_payload = bytes(tcp.payload) if tcp.payload else b""
                    flow = self.tracker.process_packet(
                        timestamp=timestamp,
                        src_ip=src_ip,
                        src_port=tcp.sport,
                        dst_ip=dst_ip,
                        dst_port=tcp.dport,
                        protocol="tcp",
                        size=size,
                        flags=flags,
                        payload_size=len(raw_payload),
                    )
                    if not flow.server_name and len(raw_payload) > 5:
                        sni = extract_tls_sni(raw_payload)
                        if sni:
                            flow.server_name = sni
                elif pkt.haslayer(UDP):
                    udp = pkt[UDP]
                    payload_size = len(udp.payload) if udp.payload else 0
                    self.tracker.process_packet(
                        timestamp=timestamp,
                        src_ip=src_ip,
                        src_port=udp.sport,
                        dst_ip=dst_ip,
                        dst_port=udp.dport,
                        protocol="udp",
                        size=size,
                        payload_size=payload_size,
                    )

        # Expire all remaining flows
        if last_time is not None:
            self.tracker.expire_flows(last_time + self.tracker.flow_timeout + 1)

        all_flows = self.tracker.completed_flows + self.tracker.get_active_flows()
        return all_flows

    @staticmethod
    def generate_test_pcap(output_path: Path, pattern: str = "agent") -> Path:
        """Generate a synthetic PCAP for testing cadence detection.

        Patterns:
            'agent': Regular timing (LLM-like), small IAT variance
            'human': Irregular timing with think-time gaps
            'mixed': Human session that transitions to agent behavior
        """
        try:
            from scapy.all import wrpcap, Ether, IP, TCP, Raw
        except ImportError:
            raise RuntimeError("scapy required for PCAP generation")

        import random

        packets = []
        base_time = 1000000000.0  # Arbitrary epoch

        src_ip = "10.0.0.50"
        dst_ip = "192.168.1.100"
        src_port = 54321
        dst_port = 443

        if pattern == "agent":
            # LLM streaming response: very regular inter-token timing ~45ms ± 3ms
            t = base_time
            for i in range(200):
                # Forward: client request chunk
                if i % 20 == 0:
                    pkt = (
                        Ether()
                        / IP(src=src_ip, dst=dst_ip)
                        / TCP(sport=src_port, dport=dst_port, flags="PA")
                        / Raw(load=b"X" * random.randint(100, 300))
                    )
                    pkt.time = t
                    packets.append(pkt)
                    t += random.uniform(0.001, 0.005)

                # Reverse: streaming token response
                iat = random.gauss(0.045, 0.003)  # ~45ms very regular
                iat = max(iat, 0.010)
                t += iat
                pkt = (
                    Ether()
                    / IP(src=dst_ip, dst=src_ip)
                    / TCP(sport=dst_port, dport=src_port, flags="PA")
                    / Raw(load=b"T" * random.randint(20, 80))
                )
                pkt.time = t
                packets.append(pkt)

        elif pattern == "human":
            # Human SSH session: irregular timing, think pauses, varying command sizes
            t = base_time
            for i in range(100):
                # Human types a command (variable think time)
                think_time = random.expovariate(0.5)  # Mean 2s, exponential
                think_time = min(think_time, 15.0)
                t += think_time

                pkt = (
                    Ether()
                    / IP(src=src_ip, dst=dst_ip)
                    / TCP(sport=src_port, dport=dst_port, flags="PA")
                    / Raw(load=b"C" * random.randint(10, 200))
                )
                pkt.time = t
                packets.append(pkt)

                # Response: variable delay
                resp_delay = random.uniform(0.05, 2.0)
                t += resp_delay
                pkt = (
                    Ether()
                    / IP(src=dst_ip, dst=src_ip)
                    / TCP(sport=dst_port, dport=src_port, flags="PA")
                    / Raw(load=b"R" * random.randint(50, 5000))
                )
                pkt.time = t
                packets.append(pkt)

        elif pattern == "mixed":
            # Starts human, transitions to agent mid-session
            t = base_time

            # Phase 1: Human (50 exchanges)
            for _ in range(50):
                t += random.expovariate(0.5)
                pkt = (
                    Ether()
                    / IP(src=src_ip, dst=dst_ip)
                    / TCP(sport=src_port, dport=dst_port, flags="PA")
                    / Raw(load=b"H" * random.randint(10, 200))
                )
                pkt.time = t
                packets.append(pkt)

                t += random.uniform(0.05, 2.0)
                pkt = (
                    Ether()
                    / IP(src=dst_ip, dst=src_ip)
                    / TCP(sport=dst_port, dport=src_port, flags="PA")
                    / Raw(load=b"R" * random.randint(50, 1000))
                )
                pkt.time = t
                packets.append(pkt)

            # Phase 2: Agent takes over (150 tokens)
            for i in range(150):
                if i % 25 == 0:
                    pkt = (
                        Ether()
                        / IP(src=src_ip, dst=dst_ip)
                        / TCP(sport=src_port, dport=dst_port, flags="PA")
                        / Raw(load=b"A" * random.randint(200, 500))
                    )
                    pkt.time = t
                    packets.append(pkt)
                    t += random.uniform(0.001, 0.005)

                iat = random.gauss(0.045, 0.003)
                iat = max(iat, 0.010)
                t += iat
                pkt = (
                    Ether()
                    / IP(src=dst_ip, dst=src_ip)
                    / TCP(sport=dst_port, dport=src_port, flags="PA")
                    / Raw(load=b"T" * random.randint(20, 80))
                )
                pkt.time = t
                packets.append(pkt)
        else:
            raise ValueError(f"Unknown pattern: {pattern}. Use: agent, human, mixed")

        output_path.parent.mkdir(parents=True, exist_ok=True)
        wrpcap(str(output_path), packets)
        return output_path
