"""Tests for backend.packets: classification, direction inference, SNI, summarization, and PCAP parsing."""
from __future__ import annotations

import struct
from pathlib import Path
from types import SimpleNamespace

import pytest
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from backend import packets as pkt_mod
from backend.packets import (
    PORT_CLASSES,
    _extract_sni,
    _find_l4,
    classify,
    get_local_ips,
    infer_dir,
    list_interfaces,
    parse_pcap_bytes,
    parse_pcap_path,
    summarize_packet,
)
from tests.conftest import build_raw_pcap_bytes, build_tls_client_hello


# ---------------------------------------------------------------------------
# Protocol classification & frontend vehicle-taxonomy alignment
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("transport", "sport", "dport", "expected"),
    [
        ("UDP", 51000, 53, "DNS"),
        ("UDP", 5353, 5353, "DNS"),
        ("UDP", 5355, 49152, "DNS"),
        ("TCP", 50000, 443, "HTTPS"),
        ("UDP", 50000, 443, "HTTPS"),  # QUIC
        ("TCP", 8443, 50000, "HTTPS"),
        ("TCP", 50000, 80, "HTTP"),
        ("TCP", 50000, 8080, "HTTP"),
        ("TCP", 50000, 8000, "HTTP"),
        ("TCP", 50000, 8008, "HTTP"),
        ("TCP", 50000, 22, "SSH"),
        ("TCP", 50000, 23, "TCP"),  # telnet intentionally stays plain TCP
        ("TCP", 50000, 3389, "RDP"),
        ("TCP", 50000, 445, "SMB"),
        ("UDP", 137, 137, "SMB"),
        ("TCP", 50000, 21, "FTP"),
        ("TCP", 20, 50000, "FTP"),
        ("UDP", 50000, 161, "SNMP"),
        ("UDP", 162, 50000, "SNMP"),
        ("UDP", 68, 67, "DHCP"),
        ("UDP", 546, 547, "DHCP"),
        ("UDP", 50000, 123, "NTP"),
        ("UDP", 50000, 514, "SYSLOG"),
        ("TCP", 50000, 6514, "SYSLOG"),
        ("UDP", 50000, 51820, "VPN"),
        ("UDP", 50000, 1194, "VPN"),
        ("UDP", 500, 4500, "VPN"),
        ("TCP", 50000, 25, "MAIL"),
        ("TCP", 50000, 587, "MAIL"),
        ("TCP", 50000, 993, "MAIL"),
        ("ICMP", None, None, "ICMP"),
        ("ICMP", 53, 443, "ICMP"),  # ICMP wins regardless of ports
        ("TCP", 50000, 12345, "TCP"),
        ("UDP", 50000, 12345, "UDP"),
        ("ARP", None, None, "ARP"),
        ("GRE", None, None, "OTHER"),
        ("OTHER", None, None, "OTHER"),
    ],
)
def test_classify_protocols(transport, sport, dport, expected):
    assert classify(transport, sport, dport) == expected


def test_classify_port_precedence():
    """Earlier entries in PORT_CLASSES win when both src and dst are well-known."""
    assert classify("TCP", 53, 443) == "DNS"
    assert classify("TCP", 443, 80) == "HTTPS"
    assert classify("TCP", 80, 22) == "HTTP"


def test_port_classes_cover_frontend_taxonomy():
    """Every protocol emitted by PORT_CLASSES is known to frontend/src/config.js."""
    config_js = (Path(__file__).resolve().parent.parent / "frontend" / "src" / "config.js").read_text(
        encoding="utf-8"
    )
    for proto_name, _ports in PORT_CLASSES:
        assert f"{proto_name}:" in config_js


# ---------------------------------------------------------------------------
# Direction inference
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("src", "dst", "ref_ips", "expected"),
    [
        ("192.168.1.50", "8.8.8.8", {"192.168.1.50"}, "out"),
        ("8.8.8.8", "192.168.1.50", {"192.168.1.50"}, "in"),
        ("192.168.1.50", "192.168.1.50", {"192.168.1.50"}, "out"),
        ("10.0.0.5", "93.184.216.34", set(), "out"),  # private -> public
        ("93.184.216.34", "10.0.0.5", set(), "in"),   # public -> private
        ("10.0.0.5", "10.0.0.9", set(), "out"),       # private -> private default
        ("1.1.1.1", "8.8.8.8", set(), "out"),         # public -> public default
        (None, "8.8.8.8", set(), "out"),
        ("not-an-ip", "also-bad", set(), "out"),
    ],
)
def test_infer_dir(src, dst, ref_ips, expected):
    assert infer_dir(src, dst, ref_ips) == expected


# ---------------------------------------------------------------------------
# TLS SNI extraction
# ---------------------------------------------------------------------------


def test_extract_sni_valid_client_hello():
    payload = build_tls_client_hello("api.example.com")
    assert _extract_sni(payload) == "api.example.com"


def test_extract_sni_with_preceding_extensions():
    payload = build_tls_client_hello("cdn.shopfast.net", extra_prefix_ext=True)
    assert _extract_sni(payload) == "cdn.shopfast.net"


@pytest.mark.parametrize(
    "bad_payload",
    [
        b"",
        b"\x16\x03\x01" + b"\x00" * 10,  # too short
        b"\x17\x03\x03" + b"\x00" * 80,  # application data, not handshake
        b"\x16\x03\x01\x00\x50\x02" + b"\x00" * 80,  # ServerHello (0x02), not ClientHello
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n" + b" " * 40,
    ],
    ids=["empty", "too_short", "app_data", "server_hello", "http_plaintext"],
)
def test_extract_sni_rejects_non_client_hello(bad_payload):
    assert _extract_sni(bad_payload) is None


# ---------------------------------------------------------------------------
# Packet summarization & L4 traversal
# ---------------------------------------------------------------------------


def test_summarize_ipv4_https_with_sni():
    pkt = (
        Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:ff")
        / IP(src="192.168.1.50", dst="93.184.216.34", ttl=64)
        / TCP(sport=51234, dport=443, flags="PA", seq=4242)
        / Raw(build_tls_client_hello("github.com"))
    )
    pkt.time = 1234.5

    s = summarize_packet(pkt, pid=7, ref_ips={"192.168.1.50"})
    assert s is not None
    assert s["id"] == 7
    assert s["ts"] == pytest.approx(1234.5)
    assert s["src"] == "192.168.1.50"
    assert s["dst"] == "93.184.216.34"
    assert s["smac"] == "aa:bb:cc:dd:ee:01"
    assert s["dmac"] == "aa:bb:cc:dd:ee:ff"
    assert s["sport"] == 51234
    assert s["dport"] == 443
    assert s["transport"] == "TCP"
    assert s["proto"] == "HTTPS"
    assert s["flags"] == "PA"
    assert s["ttl"] == 64
    assert s["seq"] == 4242
    assert s["plen"] > 50
    assert s["sni"] == "github.com"
    assert s["dir"] == "out"
    assert s["size"] == len(pkt)


def test_summarize_tls_sni_on_non_443_port():
    """Broadened TLS SNI extraction inspects any TCP payload starting with 0x16."""
    pkt = (
        Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:ff")
        / IP(src="192.168.1.50", dst="93.184.216.34", ttl=64)
        / TCP(sport=51234, dport=8443, flags="PA", seq=10)
        / Raw(build_tls_client_hello("alt-tls.example.org"))
    )
    pkt.time = 1235.0
    s = summarize_packet(pkt, pid=8, ref_ips={"192.168.1.50"})
    assert s is not None
    assert s["proto"] == "HTTPS"
    assert s["sni"] == "alt-tls.example.org"


def test_summarize_dns_nxdomain_response():
    pkt = (
        Ether(src="aa:bb:cc:dd:ee:ff", dst="aa:bb:cc:dd:ee:01")
        / IP(src="1.1.1.1", dst="192.168.1.50", ttl=56)
        / UDP(sport=53, dport=55555)
        / DNS(id=999, qr=1, rcode=3, qd=DNSQR(qname="dead.startup.app."))
    )
    pkt.time = 50.0

    s = summarize_packet(pkt, pid=1, ref_ips={"192.168.1.50"})
    assert s is not None
    assert s["proto"] == "DNS"
    assert s["transport"] == "UDP"
    assert s["dns_id"] == 999
    assert s["dns_qr"] == 1
    assert s["dns_rcode"] == 3
    assert s["dns_qname"] == "dead.startup.app"
    assert s["dir"] == "in"


def test_summarize_ipv6_and_icmpv6():
    pkt = (
        Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:02")
        / IPv6(src="2001:db8::1", dst="2001:db8::2", hlim=60)
        / ICMPv6EchoRequest()
    )
    pkt.time = 10.0

    s = summarize_packet(pkt, pid=2, ref_ips={"2001:db8::1"})
    assert s is not None
    assert s["transport"] == "ICMP"
    assert s["proto"] == "ICMP"
    assert s["ttl"] == 60
    assert s["icmp_type"] == 128
    assert s["dir"] == "out"


def test_summarize_arp():
    pkt = Ether(src="aa:bb:cc:dd:ee:01", dst="ff:ff:ff:ff:ff:ff") / ARP(
        psrc="192.168.1.50", pdst="192.168.1.1"
    )
    pkt.time = 20.0
    s = summarize_packet(pkt, pid=3, ref_ips={"192.168.1.50"})
    assert s is not None
    assert s["transport"] == "ARP"
    assert s["proto"] == "ARP"
    assert s["src"] == "192.168.1.50"
    assert s["dst"] == "192.168.1.1"


def test_summarize_ipsec_esp_classified_as_vpn():
    pkt = (
        Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:ff")
        / IP(src="192.168.1.50", dst="203.0.113.9", proto=50)
        / Raw(b"\x00" * 40)
    )
    pkt.time = 30.0
    s = summarize_packet(pkt, pid=4, ref_ips={"192.168.1.50"})
    assert s is not None
    assert s["transport"] == "OTHER"
    assert s["proto"] == "VPN"


def test_find_l4_stops_at_nested_ip_tunnel():
    """Outer IP-in-IP must not leak inner TCP ports onto the outer summary."""
    inner = IP(src="10.10.10.1", dst="10.10.10.2") / TCP(sport=12345, dport=443, flags="S")
    outer = IP(src="198.51.100.1", dst="198.51.100.2", proto=4) / inner
    assert _find_l4(outer) is None

    pkt = Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:ff") / outer
    pkt.time = 40.0
    s = summarize_packet(pkt, pid=5, ref_ips=set())
    assert s is not None
    assert s["src"] == "198.51.100.1"
    assert s["dst"] == "198.51.100.2"
    assert s["sport"] is None
    assert s["dport"] is None
    assert s["transport"] == "OTHER"


def test_summarize_malformed_returns_none():
    assert summarize_packet(object(), pid=0, ref_ips=set()) is None


# ---------------------------------------------------------------------------
# PCAP parsing, vantage inference, timeline sorting & scrub/seek invariants
# ---------------------------------------------------------------------------


def test_parse_pcap_path_sorts_timeline_and_infers_vantage(sample_pcap_file: Path):
    result = parse_pcap_path(str(sample_pcap_file))
    meta = result["meta"]
    pkts = result["packets"]

    assert meta["count"] == 7
    assert meta["truncated"] is False
    assert meta["vantage"] == "192.168.1.50"
    assert meta["start"] == pytest.approx(1000.0)
    assert meta["end"] == pytest.approx(1002.0)
    assert meta["duration"] == pytest.approx(2.0)

    # Monotonically non-decreasing timestamps (required for frontend binary-search seek)
    timestamps = [p["ts"] for p in pkts]
    assert timestamps == sorted(timestamps)

    # Verify direction oriented relative to inferred vantage point
    by_proto = {p["proto"]: p for p in pkts}
    assert by_proto["SSH"]["dir"] == "in"
    assert by_proto["ICMP"]["dir"] == "out"
    assert by_proto["HTTPS"]["sni"] == "example.com"


def test_parse_pcap_bytes_from_raw_pcap_header():
    """Parse a minimal .pcap constructed from raw libpcap binary header bytes."""
    f1 = bytes(
        Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
        / IP(src="10.1.2.3", dst="8.8.8.8", ttl=64)
        / UDP(sport=50001, dport=53)
        / DNS(id=77, qr=0, rd=1, qd=DNSQR(qname="openai.com"))
    )
    f2 = bytes(
        Ether(src="66:77:88:99:aa:bb", dst="00:11:22:33:44:55")
        / IP(src="8.8.8.8", dst="10.1.2.3", ttl=58)
        / ICMP(type=0, code=0)
    )
    raw = build_raw_pcap_bytes([(200.5, f2), (200.0, f1)])

    result = parse_pcap_bytes(raw)
    assert result["meta"]["count"] == 2
    assert result["meta"]["vantage"] == "10.1.2.3"
    assert result["meta"]["start"] == pytest.approx(200.0)
    assert result["meta"]["end"] == pytest.approx(200.5)
    assert result["packets"][0]["proto"] == "DNS"
    assert result["packets"][0]["dns_qname"] == "openai.com"
    assert result["packets"][0]["dir"] == "out"
    assert result["packets"][1]["proto"] == "ICMP"
    assert result["packets"][1]["dir"] == "in"


def test_parse_pcap_vantage_ignores_multicast_and_broadcast(tmp_path: Path):
    """Multicast/broadcast chatter should never be chosen as the vantage point."""
    pkts = []
    for i in range(10):
        p = (
            Ether(src="aa:bb:cc:dd:ee:01", dst="01:00:5e:7f:ff:fa")
            / IP(src="192.168.1.99", dst="239.255.255.250")
            / UDP(sport=50000 + i, dport=1900)
        )
        p.time = 10.0 + i * 0.1
        pkts.append(p)
    path = tmp_path / "mcast.pcap"
    wrpcap(str(path), pkts)

    res = parse_pcap_path(str(path))
    assert res["meta"]["vantage"] == "192.168.1.99"
    assert all(p["dir"] == "out" for p in res["packets"])


def test_parse_pcap_respects_limit_and_sets_truncated(sample_pcap_file: Path):
    res = parse_pcap_path(str(sample_pcap_file), limit=3)
    assert res["meta"]["count"] == 3
    assert res["meta"]["limit"] == 3
    assert res["meta"]["truncated"] is True


def test_parse_single_packet_pcap_has_positive_duration(tmp_path: Path):
    """Single-packet capture clamps duration to 0.001 so scrubber progress never divides by zero."""
    p = (
        Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:ff")
        / IP(src="192.168.1.50", dst="1.1.1.1")
        / ICMP()
    )
    p.time = 500.0
    path = tmp_path / "single.pcap"
    wrpcap(str(path), [p])

    res = parse_pcap_path(str(path))
    assert res["meta"]["count"] == 1
    assert res["meta"]["duration"] == pytest.approx(0.001)


def test_parse_empty_pcap_raises_value_error():
    empty_pcap = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    with pytest.raises(ValueError, match="No parseable packets"):
        parse_pcap_bytes(empty_pcap)


def test_parse_corrupt_pcap_raises():
    with pytest.raises(Exception):
        parse_pcap_bytes(b"not a valid pcap at all")


def test_timeline_scrub_seek_binary_search_contract(sample_pcap_file: Path):
    """Verify Playback.seek / seekFrac binary-search contract on parsed PCAP timelines."""
    res = parse_pcap_path(str(sample_pcap_file))
    meta = res["meta"]
    pkts = res["packets"]

    def seek(target_t: float) -> int:
        clamped = min(max(target_t, meta["start"]), meta["end"])
        lo, hi = 0, len(pkts)
        while lo < hi:
            mid = (lo + hi) >> 1
            if pkts[mid]["ts"] < clamped:
                lo = mid + 1
            else:
                hi = mid
        return lo

    assert seek(meta["start"] - 10.0) == 0
    assert seek(meta["start"]) == 0
    mid_idx = seek(meta["start"] + 0.5 * meta["duration"])  # t = 1001.0
    assert pkts[mid_idx]["ts"] >= 1001.0
    assert all(p["ts"] < 1001.0 for p in pkts[:mid_idx])
    end_idx = seek(meta["end"] + 10.0)
    assert pkts[end_idx]["ts"] == meta["end"]


# ---------------------------------------------------------------------------
# Interface listing & local IPs (mocked scapy interfaces)
# ---------------------------------------------------------------------------


def test_list_interfaces_formats_and_caps_ips(monkeypatch):
    fake_ifaces = [
        SimpleNamespace(
            name="eth0",
            description="Ethernet 0",
            mac="00:11:22:33:44:55",
            ips={4: ["192.168.1.50", "10.0.0.1", "10.0.0.2"], 6: ["fe80::1", "2001:db8::1"]},
        ),
        SimpleNamespace(name="lo", description="", mac=None, ips={4: ["127.0.0.1"], 6: []}),
    ]
    monkeypatch.setattr("scapy.interfaces.get_working_ifaces", lambda: fake_ifaces)

    result = list_interfaces()
    assert len(result) == 2
    assert result[0]["id"] == "eth0"
    assert result[0]["description"] == "Ethernet 0"
    assert len(result[0]["ips"]) == 4  # capped at 4
    assert result[1]["description"] == "lo"  # falls back to name


def test_get_local_ips_always_includes_loopback(monkeypatch):
    monkeypatch.setattr("scapy.interfaces.get_working_ifaces", lambda: [])
    ips = get_local_ips()
    assert "127.0.0.1" in ips
    assert "::1" in ips
