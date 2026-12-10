"""Tests for backend.synth: deterministic synthetic traffic, DemoStream, and sample PCAP builder."""
from __future__ import annotations

import random

import pytest

from backend import synth
from backend.packets import parse_pcap_bytes
from backend.synth import HOME_IP, DemoStream, build_sample_pcap_bytes, gen_events


REQUIRED_EVENT_KEYS = {
    "ts",
    "src",
    "dst",
    "smac",
    "dmac",
    "sport",
    "dport",
    "transport",
    "proto",
    "size",
    "flags",
    "ttl",
    "icmp_type",
    "icmp_code",
    "dns_id",
    "dns_qr",
    "dns_rcode",
    "dns_qname",
    "seq",
    "plen",
    "sni",
    "dir",
}


def test_gen_events_is_deterministic_with_seed():
    e1 = gen_events(1000.0, 5.0, random.Random(123))
    e2 = gen_events(1000.0, 5.0, random.Random(123))
    assert len(e1) > 20
    assert e1 == e2


def test_gen_events_schema_ordering_and_invariants():
    events = gen_events(500.0, 20.0, random.Random(42))
    assert len(events) > 100

    # Strictly sorted by timestamp
    timestamps = [e["ts"] for e in events]
    assert timestamps == sorted(timestamps)

    # Consistent TTL per source host within a run
    seen_ttl: dict[str, int] = {}
    protos = set()
    for e in events:
        assert REQUIRED_EVENT_KEYS.issubset(e.keys())
        assert e["size"] > 0
        protos.add(e["proto"])

        if e["src"] == HOME_IP:
            assert e["dir"] == "out"
        else:
            assert e["dir"] == "in"

        if e["src"] in seen_ttl:
            assert seen_ttl[e["src"]] == e["ttl"]
        else:
            seen_ttl[e["src"]] = e["ttl"]

    # Over 20s we expect diverse protocols (DNS + web traffic at minimum)
    assert {"DNS", "HTTPS"}.issubset(protos)


def test_demo_stream_emits_only_past_and_present_events():
    stream = DemoStream()
    stream.rng = random.Random(99)
    base = 10_000.0
    stream.cursor = base

    batch1 = stream.next_batch(base + 0.5)
    assert all(e["ts"] <= base + 0.5 for e in batch1)
    assert [e["ts"] for e in batch1] == sorted(e["ts"] for e in batch1)

    batch2 = stream.next_batch(base + 1.5)
    assert all(base + 0.5 < e["ts"] <= base + 1.5 for e in batch2)
    assert len(batch1) + len(batch2) > 5


def test_build_sample_pcap_bytes_caches_and_roundtrips():
    # Use a short duration and unique seed so this test stays fast and deterministic
    key = (2.0, 777)
    synth._sample_cache.pop(key, None)

    data1 = build_sample_pcap_bytes(duration=2.0, seed=777)
    data2 = build_sample_pcap_bytes(duration=2.0, seed=777)
    assert data1 is data2  # served from cache
    assert len(data1) > 24
    # Standard pcap magic number (little-endian or big-endian)
    assert data1[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4")

    parsed = parse_pcap_bytes(data1)
    assert parsed["meta"]["count"] > 10
    assert parsed["meta"]["vantage"] == HOME_IP
    assert parsed["meta"]["duration"] > 0
    # Verify DNS headers survived the Scapy write -> PcapReader round-trip
    dns_pkts = [p for p in parsed["packets"] if p["proto"] == "DNS"]
    if dns_pkts:
        assert any(p["dns_id"] is not None and p["dns_qname"] for p in dns_pkts)
