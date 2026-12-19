"""Tests for backend.app (HTTP + WebSocket API) and backend.live.LiveSession."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from backend import app as app_mod
from backend import live as live_mod
from backend.app import MAX_UPLOAD, _hostname, _origin_allowed, app
from backend.live import QUEUE_CAP, LiveSession
from backend.synth import build_sample_pcap_bytes


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


# ---------------------------------------------------------------------------
# HTTP endpoints
# ---------------------------------------------------------------------------


def test_root_serves_frontend_with_no_cache(client: TestClient):
    res = client.get("/")
    assert res.status_code == 200
    assert "text/html" in res.headers["content-type"]
    assert res.headers.get("cache-control") == "no-cache"


def test_api_interfaces_returns_list(client: TestClient, monkeypatch):
    fake = [{"id": "eth0", "description": "Ethernet", "mac": "aa:bb:cc:dd:ee:ff", "ips": ["192.168.1.50"]}]
    monkeypatch.setattr(app_mod, "list_interfaces", lambda: fake)

    res = client.get("/api/interfaces")
    assert res.status_code == 200
    assert res.json() == fake
    assert res.headers.get("cache-control") != "no-cache"


def test_api_pcap_upload_success(client: TestClient, sample_pcap_file: Path):
    with sample_pcap_file.open("rb") as f:
        res = client.post(
            "/api/pcap?limit=100",
            files={"file": ("capture.pcap", f, "application/vnd.tcpdump.pcap")},
        )
    assert res.status_code == 200
    body = res.json()
    assert body["meta"]["filename"] == "capture.pcap"
    assert body["meta"]["count"] == 7
    assert body["meta"]["vantage"] == "192.168.1.50"
    assert len(body["packets"]) == 7


def test_api_pcap_rejects_invalid_limit(client: TestClient, sample_pcap_file: Path):
    with sample_pcap_file.open("rb") as f:
        res = client.post(
            "/api/pcap?limit=50",  # below ge=100
            files={"file": ("capture.pcap", f, "application/octet-stream")},
        )
    assert res.status_code == 422


def test_api_pcap_rejects_empty_file(client: TestClient):
    res = client.post(
        "/api/pcap",
        files={"file": ("empty.pcap", b"", "application/octet-stream")},
    )
    assert res.status_code == 400
    assert res.json()["error"] == "Empty file."


def test_api_pcap_rejects_corrupt_file(client: TestClient):
    res = client.post(
        "/api/pcap",
        files={"file": ("bad.pcap", b"definitely not a pcap", "application/octet-stream")},
    )
    assert res.status_code == 400
    assert "Could not parse capture" in res.json()["error"]


def test_api_pcap_rejects_oversized_content_length(client: TestClient):
    res = client.post(
        "/api/pcap",
        files={"file": ("huge.pcap", b"x", "application/octet-stream")},
        headers={"content-length": str(MAX_UPLOAD + 2_000_000)},
    )
    assert res.status_code == 413
    assert "250 MB" in res.json()["error"]


def test_api_sample_and_sample_pcap(client: TestClient, monkeypatch):
    # Use a fast 1.5s sample capture so the HTTP round-trip stays well under a second
    fast_bytes = build_sample_pcap_bytes(duration=1.5, seed=11)
    monkeypatch.setattr(app_mod, "build_sample_pcap_bytes", lambda: fast_bytes)

    res_json = client.get("/api/sample?limit=500")
    assert res_json.status_code == 200
    body = res_json.json()
    assert body["meta"]["filename"] == "sample-traffic.pcap"
    assert body["meta"]["count"] > 0
    assert len(body["packets"]) == body["meta"]["count"]

    res_bin = client.get("/api/sample.pcap")
    assert res_bin.status_code == 200
    assert res_bin.headers["content-type"] == "application/vnd.tcpdump.pcap"
    assert "sample-traffic.pcap" in res_bin.headers["content-disposition"]
    assert res_bin.content == fast_bytes


# ---------------------------------------------------------------------------
# Origin security checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, ""),
        ("", ""),
        ("localhost:8000", "localhost"),
        ("127.0.0.1:8000", "127.0.0.1"),
        ("[::1]:8000", "::1"),
        ("::1", "::1"),
        ("Example.COM:443", "example.com"),
    ],
)
def test_hostname_parsing(raw, expected):
    assert _hostname(raw) == expected


@pytest.mark.parametrize(
    ("headers", "allowed"),
    [
        ({"host": "127.0.0.1:8000"}, True),  # no Origin header (non-browser client)
        ({"host": "127.0.0.1:8000", "origin": "http://127.0.0.1:8000"}, True),
        ({"host": "127.0.0.1:8000", "origin": "http://localhost:8000"}, True),  # loopback alias
        ({"host": "[::1]:8000", "origin": "http://localhost:3000"}, True),
        ({"host": "127.0.0.1:8000", "origin": "https://evil.example.com"}, False),
        ({"host": "myhost.lan:8000", "origin": "http://other.lan:8000"}, False),
    ],
)
def test_origin_allowed(headers, allowed):
    fake_ws = SimpleNamespace(headers=headers)
    assert _origin_allowed(fake_ws) is allowed


# ---------------------------------------------------------------------------
# WebSocket /ws/live contract & LiveSession unit tests
# ---------------------------------------------------------------------------


def test_ws_live_rejects_cross_origin(client: TestClient):
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(
            "/ws/live?demo=1",
            headers={"origin": "https://evil.example"},
        ):
            pass
    assert exc_info.value.code == 1008


def test_ws_live_demo_streams_hello_and_packet_batches(client: TestClient, monkeypatch):
    import time

    monkeypatch.setattr(live_mod, "BATCH_INTERVAL", 0.02)
    monkeypatch.setattr(live_mod, "_LOCAL_IPS", {"127.0.0.1", "192.168.1.50"})
    monkeypatch.setattr(live_mod, "_LOCAL_IPS_TS", time.monotonic())

    with client.websocket_connect(
        "/ws/live?demo=1",
        headers={"origin": "http://testserver"},
    ) as ws:
        hello = json.loads(ws.receive_text())
        assert hello["type"] == "hello"
        assert hello["mode"] == "demo"
        assert "127.0.0.1" in hello["local_ips"]

        # Wait for the first non-empty packet batch from DemoStream
        batch = json.loads(ws.receive_text())
        assert batch["type"] == "packets"
        assert isinstance(batch["items"], list)
        assert len(batch["items"]) > 0
        ids = [item["id"] for item in batch["items"]]
        assert ids == list(range(ids[0], ids[0] + len(ids)))
        assert {"ts", "src", "dst", "proto", "transport", "size", "dir"}.issubset(
            batch["items"][0].keys()
        )


def test_live_session_enqueue_respects_queue_cap():
    session = LiveSession(ws=SimpleNamespace(), iface=None, bpf=None, demo=False)
    for i in range(QUEUE_CAP + 5):
        session._enqueue({"id": i})
    assert session.queue.qsize() == QUEUE_CAP
    assert session.dropped == 5


def test_live_session_reports_sniffer_start_failure(monkeypatch):
    sent: list[dict] = []

    class FakeWS:
        async def send_text(self, text: str) -> None:
            sent.append(json.loads(text))

    class FailingSniffer:
        def __init__(self, **kwargs):
            pass

        def start(self):
            raise RuntimeError("Npcap missing")

    monkeypatch.setattr("scapy.sendrecv.AsyncSniffer", FailingSniffer)

    session = LiveSession(ws=FakeWS(), iface="eth0", bpf="tcp", demo=False)
    asyncio.run(session._pump_sniffer({"127.0.0.1"}))

    assert len(sent) == 1
    assert sent[0]["type"] == "error"
    assert "Capture failed to start" in sent[0]["message"]
    assert "Npcap missing" in sent[0]["message"]


def test_live_session_run_exits_cleanly_on_fatal_sniffer_error(monkeypatch):
    import time

    sent: list[dict] = []
    closed = {"count": 0}

    class HangingWS:
        async def send_text(self, text: str) -> None:
            sent.append(json.loads(text))

        async def receive_text(self) -> str:
            await asyncio.Future()  # simulates client waiting quietly with no inbound WS frames
            return ""

        async def close(self) -> None:
            closed["count"] += 1

    class FailingSniffer:
        def __init__(self, **kwargs):
            pass

        def start(self):
            raise RuntimeError("Npcap missing")

    monkeypatch.setattr(live_mod, "_LOCAL_IPS", {"127.0.0.1"})
    monkeypatch.setattr(live_mod, "_LOCAL_IPS_TS", time.monotonic())
    monkeypatch.setattr("scapy.sendrecv.AsyncSniffer", FailingSniffer)

    async def run_with_timeout():
        session = LiveSession(ws=HangingWS(), iface="eth0", bpf=None, demo=False)
        await asyncio.wait_for(session.run(), timeout=1.0)

    asyncio.run(run_with_timeout())
    assert sent[0]["type"] == "hello"
    assert sent[1]["type"] == "error"
    assert "Capture failed to start" in sent[1]["message"]
    assert closed["count"] == 1


def test_live_session_set_filter_joins_old_sniffer_before_restarting(monkeypatch):
    events: list[str] = []

    class FakeThread:
        def __init__(self):
            self._alive = True

        def is_alive(self) -> bool:
            return self._alive

        def join(self, timeout: float | None = None) -> None:
            events.append("thread.join")
            self._alive = False

    class FakeSniffer:
        def __init__(self):
            self.thread = FakeThread()

        def stop(self, join: bool = False) -> None:
            events.append(f"sniffer.stop(join={join})")
            if join:
                self.thread._alive = False

    class FakeWS:
        async def send_text(self, text: str) -> None:
            events.append(f"ws:{json.loads(text)['type']}")

    async def run_test():
        session = LiveSession(ws=FakeWS(), iface="eth0", bpf="udp", demo=False)
        session.sniffer = FakeSniffer()

        async def dummy_pump():
            await asyncio.sleep(10)

        async def fake_pump_sniffer(local_ips):
            events.append("new_pump_started")
            await asyncio.sleep(10)

        monkeypatch.setattr(session, "_pump_sniffer", fake_pump_sniffer)
        pump = asyncio.create_task(dummy_pump())
        new_pump = await session._handle_client_control(
            json.dumps({"type": "set_filter", "bpf": "tcp"}),
            pump,
            {"127.0.0.1"},
        )
        await asyncio.sleep(0)
        new_pump.cancel()
        with pytest.raises(asyncio.CancelledError):
            await new_pump

    asyncio.run(run_test())
    stop_idx = events.index("sniffer.stop(join=True)")
    start_idx = events.index("new_pump_started")
    assert stop_idx < start_idx


def test_live_session_export_pcap_and_set_filter_controls(sample_packets, monkeypatch):
    import base64
    from backend.packets import parse_pcap_bytes

    sent: list[dict] = []

    class FakeWS:
        async def send_text(self, text: str) -> None:
            sent.append(json.loads(text))

    async def run_controls():
        session = LiveSession(ws=FakeWS(), iface="eth0", bpf=None, demo=False)

        async def dummy_pump():
            await asyncio.sleep(10)

        pump = asyncio.create_task(dummy_pump())
        try:
            # Malformed JSON is ignored safely
            pump = await session._handle_client_control("{not json", pump, {"127.0.0.1"})
            assert sent == []

            # Empty ring export sends an error
            pump = await session._handle_client_control(
                json.dumps({"type": "export_pcap"}), pump, {"127.0.0.1"}
            )
            assert sent[-1]["type"] == "error"

            # Populate ring buffer and export valid PCAP bytes
            session._pcap_ring.extend(sample_packets[:3])
            pump = await session._handle_client_control(
                json.dumps({"type": "export_pcap"}), pump, {"127.0.0.1"}
            )
            export_msg = sent[-1]
            assert export_msg["type"] == "pcap_export"
            assert export_msg["packet_count"] == 3
            raw = base64.b64decode(export_msg["data_base64"])
            parsed = parse_pcap_bytes(raw)
            assert parsed["meta"]["count"] == 3

            # set_filter hot-reloads BPF and restarts pump
            restarted = []

            async def fake_pump_sniffer(local_ips):
                restarted.append(session.bpf)
                await asyncio.sleep(10)

            monkeypatch.setattr(session, "_pump_sniffer", fake_pump_sniffer)
            pump = await session._handle_client_control(
                json.dumps({"type": "set_filter", "bpf": "tcp port 443"}),
                pump,
                {"127.0.0.1"},
            )
            await asyncio.sleep(0)
            assert session.bpf == "tcp port 443"
            assert sent[-1] == {"type": "filter_updated", "bpf": "tcp port 443"}
            assert restarted == ["tcp port 443"]
        finally:
            pump.cancel()
            try:
                await pump
            except asyncio.CancelledError:
                pass

    asyncio.run(run_controls())


def test_run_py_invokes_uvicorn_with_cli_args(monkeypatch):
    import sys
    import uvicorn
    import run as run_mod

    called = {}

    def fake_run(target_app, host, port, log_level):
        called.update(app=target_app, host=host, port=port, log_level=log_level)

    monkeypatch.setattr(uvicorn, "run", fake_run)
    monkeypatch.setattr(sys, "argv", ["run.py", "--host", "0.0.0.0", "--port", "9001"])

    run_mod.main()

    assert called["app"] is app
    assert called["host"] == "0.0.0.0"
    assert called["port"] == 9001
    assert called["log_level"] == "info"
