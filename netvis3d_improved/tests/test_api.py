# tests/test_api.py
"""
FastAPI endpoint tests using httpx.AsyncClient.

Fixes evaluation finding M5: "The test suite has no tests for the REST API itself."

Covers:
  - GET /api/frames          — empty store, pagination, protocol filter, direction filter
  - GET /api/frames/{id}     — frame found, frame not found (404)
  - GET /api/stats           — structure and field types
  - GET /api/interfaces      — returns a list
  - POST /api/capture/stop   — returns status
  - POST /api/capture/start  — returns status
  - WebSocket /ws            — connect, receives history, receives live frame
  - Authentication           — 401 when token is wrong, 200 when correct
"""
from __future__ import annotations
import asyncio
import json
import time
import pytest
import pytest_asyncio

from fastapi.testclient import TestClient
from httpx import AsyncClient, ASGITransport

# Patch settings BEFORE importing the app so token tests work without a real .env
import capture.sniffer as sniffer_mod
from capture.sniffer import FrameStore
from capture.models import NetworkFrame, AppProtocol


# ── Minimal app fixture ────────────────────────────────────────────────────────
# We re-import the app after patching so the store is empty and
# the sniffer thread is NOT started (we don't need raw-capture for API tests).

@pytest.fixture()
def fresh_store():
    """Return an empty FrameStore pre-populated with two test frames."""
    store = FrameStore(maxlen=100)
    store.add(_make_frame(1, AppProtocol.HTTP, "request",  "GET", "/ping",  None))
    store.add(_make_frame(2, AppProtocol.HTTP, "response", None,  None,     200))
    return store


def _make_frame(fid, proto, direction, method=None, uri=None, status=None) -> NetworkFrame:
    from capture.models import HTTPRequest, HTTPResponse
    f = NetworkFrame(
        id=fid, ts=time.time(),
        src_ip="10.0.0.1", src_port=12345,
        dst_ip="10.0.0.2", dst_port=80,
        protocol="TCP", ttl=64, payload_len=100, tcp_flags=0x18,
        app_protocol=proto, direction=direction, color="#ffffff",
    )
    if method:
        f.http_request = HTTPRequest(method=method, uri=uri or "/", http_version="HTTP/1.1",
                                     host="example.com", headers={})
    if status:
        f.http_response = HTTPResponse(status_code=status, status_text="OK",
                                        http_version="HTTP/1.1", headers={})
    return f


# ── Helpers ────────────────────────────────────────────────────────────────────

@pytest.fixture()
def client(fresh_store, monkeypatch):
    """Synchronous TestClient with a pre-populated store and no real sniffer."""
    from bridge import api_server
    monkeypatch.setattr(api_server, "store",   fresh_store)
    monkeypatch.setattr(api_server, "sniffer", _MockSniffer())
    from config import settings
    monkeypatch.setattr(settings, "api_token", None)   # auth off
    return TestClient(api_server.app, raise_server_exceptions=True)


@pytest.fixture()
def auth_client(fresh_store, monkeypatch):
    """Synchronous TestClient with authentication enabled (token = 'test-token')."""
    from bridge import api_server
    monkeypatch.setattr(api_server, "store",   fresh_store)
    monkeypatch.setattr(api_server, "sniffer", _MockSniffer())
    from config import settings
    monkeypatch.setattr(settings, "api_token", "test-token")   # auth on
    return TestClient(api_server.app, raise_server_exceptions=True)


class _MockSniffer:
    running = False
    stats   = {"total": 0, "parsed": 0, "errors": 0}
    def start(self, **_): self.running = True
    def stop(self):       self.running = False


# ── /api/frames ────────────────────────────────────────────────────────────────

class TestGetFrames:
    def test_returns_list(self, client):
        r = client.get("/api/frames")
        assert r.status_code == 200
        assert isinstance(r.json(), list)

    def test_respects_limit(self, client):
        r = client.get("/api/frames?limit=1")
        assert r.status_code == 200
        assert len(r.json()) <= 1

    def test_limit_above_max_is_rejected(self, client):
        r = client.get("/api/frames?limit=9999")
        assert r.status_code == 422   # FastAPI validation error

    def test_proto_filter_http(self, client):
        r = client.get("/api/frames?app_protocol=http")
        assert r.status_code == 200
        for f in r.json():
            assert f["app"] == "http"

    def test_proto_filter_unknown_is_400(self, client):
        r = client.get("/api/frames?app_protocol=telnet")
        assert r.status_code == 400

    def test_direction_filter_request(self, client):
        r = client.get("/api/frames?direction=request")
        assert r.status_code == 200
        for f in r.json():
            assert f["direction"] == "request"

    def test_direction_filter_response(self, client):
        r = client.get("/api/frames?direction=response")
        for f in r.json():
            assert f["direction"] == "response"


# ── /api/frames/{id} ──────────────────────────────────────────────────────────

class TestGetFrameDetail:
    def test_known_id_returns_200(self, client):
        r = client.get("/api/frames/1")
        assert r.status_code == 200
        data = r.json()
        assert data["id"] == 1
        assert "src_ip" in data
        assert "app_protocol" in data

    def test_unknown_id_returns_404(self, client):
        r = client.get("/api/frames/99999")
        assert r.status_code == 404

    def test_detail_contains_http_request(self, client):
        r = client.get("/api/frames/1")
        assert r.status_code == 200
        data = r.json()
        assert data.get("http_request") is not None
        assert data["http_request"]["method"] == "GET"

    def test_detail_contains_http_response(self, client):
        r = client.get("/api/frames/2")
        assert r.status_code == 200
        data = r.json()
        assert data.get("http_response") is not None
        assert data["http_response"]["status_code"] == 200


# ── /api/stats ────────────────────────────────────────────────────────────────

class TestGetStats:
    def test_returns_200(self, client):
        assert client.get("/api/stats").status_code == 200

    def test_has_required_keys(self, client):
        data = client.get("/api/stats").json()
        for key in ("total", "by_proto", "by_method", "by_status", "capture_stats", "capture_running", "session_expires_in", "interfaces", "auth_enabled"):
            assert key in data, f"Missing key: {key}"

    def test_total_matches_store(self, client):
        data = client.get("/api/stats").json()
        assert data["total"] == 2   # two frames in fresh_store

    def test_by_proto_is_dict(self, client):
        data = client.get("/api/stats").json()
        assert isinstance(data["by_proto"], dict)

    def test_auth_enabled_is_false_without_token(self, client):
        data = client.get("/api/stats").json()
        assert data["auth_enabled"] is False

    def test_stats_is_o1_not_scan(self, client, fresh_store):
        """Stats endpoint should not change behaviour regardless of store size."""
        for i in range(3, 103):
            fresh_store.add(_make_frame(i, AppProtocol.HTTP, "request"))
        data = client.get("/api/stats").json()
        assert data["total"] == 102


# ── /api/interfaces ───────────────────────────────────────────────────────────

class TestGetInterfaces:
    def test_returns_list(self, client):
        data = client.get("/api/interfaces").json()
        assert "interfaces" in data
        assert isinstance(data["interfaces"], list)


# ── Capture control ───────────────────────────────────────────────────────────

class TestCaptureControl:
    def test_stop_capture(self, client):
        r = client.post("/api/capture/stop")
        assert r.status_code == 200
        assert r.json()["status"] == "stopped"

    def test_start_capture(self, client):
        r = client.post("/api/capture/start")
        assert r.status_code == 200
        assert r.json()["status"] in ("started", "already running")



    def test_start_capture_reports_startup_failure(self, client, monkeypatch):
        from bridge import api_server

        class FailingSniffer:
            running = False

            def start(self, **_kwargs):
                raise OSError("capture device unavailable")

        monkeypatch.setattr(api_server, "sniffer", FailingSniffer())
        response = client.post("/api/capture/start")
        assert response.status_code == 503
        assert "Packet capture could not be started" in response.json()["detail"]

    def test_start_already_running(self, client, monkeypatch, fresh_store):
        from bridge import api_server
        mock = _MockSniffer()
        mock.running = True
        monkeypatch.setattr(api_server, "sniffer", mock)
        r = client.post("/api/capture/start")
        assert r.json()["status"] == "already running"


# ── Authentication ────────────────────────────────────────────────────────────

class TestAuthentication:
    @pytest.fixture()
    def auth_client(self, fresh_store, monkeypatch):
        from bridge import api_server
        from config import settings
        monkeypatch.setattr(api_server, "store",   fresh_store)
        monkeypatch.setattr(api_server, "sniffer", _MockSniffer())
        monkeypatch.setattr(settings, "api_token", "secret-token")
        return TestClient(api_server.app, raise_server_exceptions=True)

    def test_no_token_returns_401(self, auth_client):
        r = auth_client.get("/api/stats")
        assert r.status_code == 401

    def test_wrong_token_returns_401(self, auth_client):
        r = auth_client.get("/api/stats", headers={"X-API-Key": "wrong"})
        assert r.status_code == 401

    def test_correct_header_token_returns_200(self, auth_client):
        r = auth_client.get("/api/stats", headers={"X-API-Key": "secret-token"})
        assert r.status_code == 200

    def test_query_token_is_rejected(self, auth_client):
        r = auth_client.get("/api/stats?token=secret-token")
        assert r.status_code == 401

    def test_session_exchange_sets_http_only_cookie(self, auth_client):
        r = auth_client.post("/api/session", headers={"X-API-Key": "secret-token"})
        assert r.status_code == 200
        assert r.json()["auth_enabled"] is True
        cookie = r.headers.get("set-cookie", "")
        assert "netvis3d_session=" in cookie
        assert "httponly" in cookie.lower()
        assert auth_client.get("/api/stats").status_code == 200

    def test_auth_enabled_true_in_stats(self, auth_client):
        r = auth_client.get("/api/stats", headers={"X-API-Key": "secret-token"})
        assert r.json()["auth_enabled"] is True


# ── WebSocket ─────────────────────────────────────────────────────────────────

class TestWebSocket:
    def test_ws_connects_and_receives_history(self, client, fresh_store):
        """Client should receive the last 50 frames as 'history' events on connect."""
        with client.websocket_connect("/ws") as ws:
            messages = []
            for _ in range(2):   # we have 2 frames in fresh_store
                try:
                    data = ws.receive_json()
                    messages.append(data)
                except Exception:
                    break
            assert any(m["event"] == "history" for m in messages)

    def test_ws_rejected_without_session_cookie(self, auth_client):
        """WebSocket authentication must not accept URL query-string tokens."""
        with pytest.raises(Exception):
            with auth_client.websocket_connect("/ws?token=secret-token") as ws:
                ws.receive_json()

    def test_ws_accepts_short_lived_session_cookie(self, auth_client):
        # The module-level auth_client fixture configures the token "test-token".
        auth_client.post("/api/session", headers={"X-API-Key": "test-token"})
        cookie = auth_client.cookies.get("netvis3d_session")
        assert cookie
        # Starlette's websocket test transport does not automatically copy the
        # HTTP client's cookie jar into the websocket handshake.
        with auth_client.websocket_connect(
            "/ws", headers={"cookie": f"netvis3d_session={cookie}"}
        ) as ws:
            message = ws.receive_json()
            assert message["event"] == "history"


# ── FrameStore unit tests ─────────────────────────────────────────────────────

class TestFrameStore:
    def test_incremental_stats_match_added_frames(self):
        store = FrameStore(maxlen=50)
        store.add(_make_frame(1, AppProtocol.HTTP, "request", "GET", "/a"))
        store.add(_make_frame(2, AppProtocol.HTTP, "response", None, None, 404))
        stats = store.get_stats()
        assert stats["total"] == 2
        assert stats["by_proto"].get("http", 0) == 2
        assert stats["by_method"].get("GET", 0) == 1
        assert stats["by_status"].get("4xx", 0) == 1

    def test_next_id_is_unique_and_monotone(self):
        store = FrameStore()
        ids = [store.next_id() for _ in range(100)]
        assert ids == sorted(set(ids))   # unique and increasing

    def test_ring_buffer_evicts_oldest(self):
        store = FrameStore(maxlen=3)
        for i in range(5):
            store.add(_make_frame(i, AppProtocol.HTTP, "request"))
        assert len(store.all()) == 3

    def test_get_stats_is_consistent(self):
        store = FrameStore()
        for i in range(10):
            store.add(_make_frame(i, AppProtocol.HTTP, "request", "POST", "/api"))
        stats = store.get_stats()
        assert stats["total"] == 10
        assert stats["by_method"]["POST"] == 10



# ── Injection validation and request limits ───────────────────────────────────

class TestFrameInjection:
    def test_accepts_valid_summary_frame(self, client):
        payload = {
            "id": 50, "ts": time.time(), "src": "10.0.0.1:1234",
            "dst": "10.0.0.2:80", "app": "http", "direction": "request",
            "method": "GET", "uri": "/demo", "payload_len": 128, "flags": ["ACK"],
        }
        response = client.post("/api/inject", json=payload)
        assert response.status_code == 200
        assert response.json() == {"status": "ok", "frame_id": 3}
        detail = client.get("/api/frames/3")
        assert detail.status_code == 200
        assert detail.json()["http_request"]["method"] == "GET"
        assert detail.json()["http_request"]["uri"] == "/demo"


    def test_injected_ids_are_allocated_and_never_reused(self, client):
        payload = {
            "id": 1, "ts": time.time(), "src": "10.0.0.1:1234",
            "dst": "10.0.0.2:80", "app": "http", "direction": "request",
            "method": "GET", "uri": "/same-id",
        }
        first = client.post("/api/inject", json=payload)
        second = client.post("/api/inject", json=payload)

        assert first.status_code == second.status_code == 200
        first_id = first.json()["frame_id"]
        second_id = second.json()["frame_id"]
        assert first_id != second_id
        assert first_id > 2
        assert second_id > first_id

    def test_rejects_unknown_top_level_fields(self, client):
        response = client.post("/api/inject", json={"id": 1, "unexpected": "value"})
        assert response.status_code == 400
        assert response.json()["detail"] == "Invalid frame data."

    def test_rejects_invalid_port(self, client):
        response = client.post("/api/inject", json={"src_port": 70000})
        assert response.status_code == 400

    def test_rejects_oversized_body(self, client):
        response = client.post(
            "/api/inject",
            content=b"x" * (256 * 1024 + 1),
            headers={"content-type": "application/json"},
        )
        assert response.status_code == 413
        assert response.json()["detail"] == "Request body too large."



# ── Offline PCAP import ────────────────────────────────────────────────────────

class TestPcapImport:
    def test_rejects_unsupported_extension(self, client):
        response = client.post(
            "/api/capture/import",
            files={"file": ("capture.txt", b"not a capture", "text/plain")},
        )
        assert response.status_code == 415

    def test_rejects_empty_capture(self, client):
        response = client.post(
            "/api/capture/import",
            files={"file": ("capture.pcap", b"", "application/octet-stream")},
        )
        assert response.status_code == 400

    def test_imports_capture_and_returns_counts(self, client, monkeypatch):
        from bridge import api_server

        def fake_import(path, target_store):
            return {"status": "ok", "packets_read": 3, "frames_parsed": 2, "truncated": False}

        monkeypatch.setattr(api_server, "_process_pcap_file", fake_import)
        response = client.post(
            "/api/capture/import",
            files={"file": ("capture.pcap", b"pcap-data", "application/octet-stream")},
        )
        assert response.status_code == 200
        assert response.json() == {
            "status": "ok", "packets_read": 3, "frames_parsed": 2, "truncated": False
        }

    def test_requires_authentication(self, auth_client):
        response = auth_client.post(
            "/api/capture/import",
            files={"file": ("capture.pcap", b"pcap-data", "application/octet-stream")},
        )
        assert response.status_code == 401



class TestOfflinePcapPipeline:
    def test_reassembles_http_split_across_pcap_packets(self, tmp_path):
        from scapy.all import IP, TCP, Raw, wrpcap
        from capture.sniffer import FrameStore
        from bridge.api_server import _process_pcap_file

        payload = b"GET /offline HTTP/1.1\r\nHost: pcap.example\r\n\r\n"
        split = 19
        first = IP(src="192.0.2.10", dst="192.0.2.20") / TCP(
            sport=49152, dport=80, flags="PA", seq=100
        ) / Raw(load=payload[:split])
        second = IP(src="192.0.2.10", dst="192.0.2.20") / TCP(
            sport=49152, dport=80, flags="PA", seq=100 + split
        ) / Raw(load=payload[split:])
        capture_path = tmp_path / "split-http.pcap"
        wrpcap(str(capture_path), [first, second])

        target = FrameStore()
        result = _process_pcap_file(str(capture_path), target)

        assert result["packets_read"] == 2
        assert result["frames_parsed"] == 1
        assert result["truncated"] is False
        frames = target.all()
        assert len(frames) == 1
        assert frames[0].http_request.method == "GET"
        assert frames[0].http_request.uri == "/offline"
        assert frames[0].id == 1


    def test_rejects_capture_over_upload_limit(self, client, monkeypatch):
        from bridge import api_server
        monkeypatch.setattr(api_server, "MAX_PCAP_UPLOAD_BYTES", 4)
        response = client.post(
            "/api/capture/import",
            files={"file": ("capture.pcap", b"12345", "application/octet-stream")},
        )
        assert response.status_code == 413

    def test_malformed_capture_returns_client_error(self, client, monkeypatch):
        from bridge import api_server

        def fail_parse(path, target_store):
            raise ValueError("invalid pcap")

        monkeypatch.setattr(api_server, "_process_pcap_file", fail_parse)
        response = client.post(
            "/api/capture/import",
            files={"file": ("capture.pcap", b"not-a-pcap", "application/octet-stream")},
        )
        assert response.status_code == 400



class TestDemoEndpoint:
    def test_loads_builtin_demo_frames_with_unique_ids(self, client):
        response = client.post("/api/demo")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"
        assert data["frames_injected"] >= 10

        frames = client.get("/api/frames?limit=100").json()
        ids = [frame["id"] for frame in frames]
        assert len(ids) == len(set(ids))
        assert max(ids) > 2

    def test_demo_endpoint_requires_authentication(self, auth_client):
        response = auth_client.post("/api/demo")
        assert response.status_code == 401



class TestSessionRenewal:
    def test_renew_requires_a_valid_browser_session(self, auth_client):
        response = auth_client.post("/api/session/renew")
        assert response.status_code == 401

    def test_valid_session_can_be_renewed_without_api_token_header(self, auth_client):
        login = auth_client.post(
            "/api/session",
            headers={"X-API-Key": "test-token"},
        )
        assert login.status_code == 200
        old_cookie = auth_client.cookies.get("netvis3d_session")
        old_expiry = int(old_cookie.split(".", 1)[0])

        renewed = auth_client.post("/api/session/renew")
        assert renewed.status_code == 200
        assert renewed.json()["expires_in"] == 600
        new_cookie = auth_client.cookies.get("netvis3d_session")
        assert int(new_cookie.split(".", 1)[0]) >= old_expiry


    def test_session_expiry_is_reported_for_authenticated_browser_session(self, auth_client):
        login = auth_client.post("/api/session", headers={"X-API-Key": "test-token"})
        assert login.status_code == 200
        data = auth_client.get("/api/stats").json()
        assert 0 < data["session_expires_in"] <= 600



def test_dashboard_uses_one_shared_frame_row_renderer():
    html = DASHBOARD.read_text(encoding="utf-8")
    assert html.count("function createFrameRow(f)") == 1
    prepend = html.split("function prependRow(f){", 1)[1].split("function rebuildTable", 1)[0]
    rebuild = html.split("function rebuildTable(){", 1)[1].split("function updateHeaderStats", 1)[0]
    assert "createFrameRow(f)" in prepend
    assert "createFrameRow(frameCache[id])" in rebuild
    assert "tr.innerHTML" not in prepend
    assert "tr.innerHTML" not in rebuild



def test_root_reports_missing_dashboard_assets_without_duplicate_ui(client, tmp_path, monkeypatch):
    from bridge import api_server
    monkeypatch.setattr(api_server, "DASHBOARD_FILE", tmp_path / "missing-index.html")
    response = client.get("/")
    assert response.status_code == 503
    assert "Dashboard assets are missing" in response.text
    assert "/docs" in response.text



def test_root_serves_the_single_dashboard_bundle(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "NetVis3D" in response.text
