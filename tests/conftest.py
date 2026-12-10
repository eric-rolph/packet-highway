"""Shared fixtures and synthetic packet builders for Packet Highway tests."""
from __future__ import annotations

import struct
import sys
from pathlib import Path

import pytest
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def build_tls_client_hello(hostname: str, extra_prefix_ext: bool = False) -> bytes:
    """Build a minimal valid TLS 1.2 ClientHello record carrying an SNI extension."""
    host_bytes = hostname.encode("ascii")
    # server_name entry: name_type(1=0x00) + name_len(2) + host_bytes
    sn_entry = b"\x00" + struct.pack("!H", len(host_bytes)) + host_bytes
    sn_list = struct.pack("!H", len(sn_entry)) + sn_entry
    sni_ext = struct.pack("!HH", 0x0000, len(sn_list)) + sn_list

    extensions = b""
    if extra_prefix_ext:
        # Add a benign supported_groups (0x000a) extension before SNI
        body = b"\x00\x02\x00\x1d"
        extensions += struct.pack("!HH", 0x000A, len(body)) + body
    extensions += sni_ext

    # ClientHello body: version(2) + random(32) + session_id(1) + ciphers(4) + comp(2) + exts
    body = (
        b"\x03\x03"
        + (b"\x11" * 32)
        + b"\x00"
        + b"\x00\x02\x13\x01"
        + b"\x01\x00"
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    return record


def build_raw_pcap_bytes(frames: list[tuple[float, bytes]]) -> bytes:
    """Build a standard libpcap (linktype Ethernet=1) byte buffer from raw frames."""
    # Global header: magic, major=2, minor=4, thiszone=0, sigfigs=0, snaplen=65535, network=1
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for ts, frame in frames:
        sec = int(ts)
        usec = int(round((ts - sec) * 1_000_000))
        out.extend(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
        out.extend(frame)
    return bytes(out)


@pytest.fixture
def sample_packets() -> list:
    """Small deterministic mixed-protocol packet list with intentionally unsorted timestamps."""
    home = "192.168.1.50"
    web = "93.184.216.34"
    dns_srv = "1.1.1.1"
    ssh_srv = "203.0.113.7"

    p_dns_q = (
        Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:ff")
        / IP(src=home, dst=dns_srv, ttl=64)
        / UDP(sport=54321, dport=53)
        / DNS(id=0x1234, qr=0, rd=1, qd=DNSQR(qname="example.com"))
    )
    p_dns_q.time = 1000.0

    p_dns_a = (
        Ether(src="aa:bb:cc:dd:ee:ff", dst="aa:bb:cc:dd:ee:01")
        / IP(src=dns_srv, dst=home, ttl=57)
        / UDP(sport=53, dport=54321)
        / DNS(
            id=0x1234,
            qr=1,
            rcode=0,
            qd=DNSQR(qname="example.com"),
            an=DNSRR(rrname="example.com", rdata=web),
        )
    )
    p_dns_a.time = 1000.05

    p_syn = (
        Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:ff")
        / IP(src=home, dst=web, ttl=64)
        / TCP(sport=50000, dport=443, flags="S", seq=100)
    )
    p_syn.time = 1000.2

    p_tls = (
        Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:ff")
        / IP(src=home, dst=web, ttl=64)
        / TCP(sport=50000, dport=443, flags="PA", seq=101)
        / Raw(build_tls_client_hello("example.com"))
    )
    p_tls.time = 1000.5

    p_ssh = (
        Ether(src="aa:bb:cc:dd:ee:ff", dst="aa:bb:cc:dd:ee:01")
        / IP(src=ssh_srv, dst=home, ttl=55)
        / TCP(sport=22, dport=51234, flags="PA", seq=900)
        / Raw(b"x" * 120)
    )
    p_ssh.time = 1001.0

    p_icmp = (
        Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:ff")
        / IP(src=home, dst=dns_srv, ttl=64)
        / ICMP(type=8, code=0)
    )
    p_icmp.time = 1001.5

    p_arp = Ether(src="aa:bb:cc:dd:ee:01", dst="ff:ff:ff:ff:ff:ff") / ARP(
        psrc=home, pdst="192.168.1.1"
    )
    p_arp.time = 1002.0

    # Deliberately out-of-order to verify timeline sorting during PCAP parsing
    return [p_tls, p_dns_q, p_arp, p_dns_a, p_icmp, p_syn, p_ssh]


@pytest.fixture
def sample_pcap_file(tmp_path: Path, sample_packets: list) -> Path:
    """Write `sample_packets` to a real .pcap file inside `tmp_path`."""
    pcap_path = tmp_path / "mini.pcap"
    wrpcap(str(pcap_path), sample_packets)
    return pcap_path
