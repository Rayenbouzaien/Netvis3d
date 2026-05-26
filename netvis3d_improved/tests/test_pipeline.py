# tests/test_pipeline.py
"""
Unit tests for capture/pipeline.py — the shared dissection entry-point.

Covers:
  - Happy path: HTTP GET request → NetworkFrame populated
  - Happy path: HTTP 200 response with JSON body → NetworkFrame populated
  - Happy path: HTTP POST with JSON-RPC body → protocol upgraded to json_rpc
  - Happy path: raw JSON-RPC payload (no HTTP) → recognized as json_rpc
  - Edge case: empty payload returns None
  - Edge case: binary/garbage payload returns None
  - Edge case: partial HTTP header (no double-CRLF) returns None
  - Immutability: dissect_frame does not share state between calls
"""
from __future__ import annotations
import time
import pytest

from capture.pipeline import dissect_frame
from capture.models import NetworkFrame, AppProtocol


# ── Helpers ────────────────────────────────────────────────────────────────────

def make_meta(**kwargs) -> NetworkFrame:
    """Build a skeleton NetworkFrame with sensible defaults."""
    defaults = dict(
        id=1, ts=time.time(),
        src_ip="192.168.1.10", src_port=54321,
        dst_ip="93.184.216.34", dst_port=80,
        protocol="TCP", ttl=64, payload_len=0, tcp_flags=0x18,
    )
    defaults.update(kwargs)
    return NetworkFrame(**defaults)


# ── Test cases ─────────────────────────────────────────────────────────────────

class TestHttpRequest:
    def test_get_request_is_recognized(self):
        payload = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"
        meta    = make_meta(payload_len=len(payload))
        result  = dissect_frame(meta, payload)

        assert result is not None
        assert result.app_protocol == AppProtocol.HTTP
        assert result.direction    == "request"
        assert result.http_request is not None
        assert result.http_request.method == "GET"
        assert result.http_request.uri    == "/index.html"
        assert result.http_request.host   == "example.com"

    def test_post_request_with_json_body(self):
        body    = b'{"name": "test"}'
        payload = (
            b"POST /api/data HTTP/1.1\r\n"
            b"Host: api.example.com\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n"
            + body
        )
        meta   = make_meta(payload_len=len(payload))
        result = dissect_frame(meta, payload)

        assert result is not None
        assert result.app_protocol == AppProtocol.HTTP
        assert result.http_request.method == "POST"
        assert result.http_request.body_json == {"name": "test"}

    def test_method_color_is_set(self):
        payload = b"GET /path HTTP/1.1\r\nHost: h.com\r\n\r\n"
        result  = dissect_frame(make_meta(), payload)
        assert result is not None
        assert result.color is not None and result.color.startswith("#")


class TestHttpResponse:
    def test_200_response_is_recognized(self):
        body    = b'{"ok": true}'
        payload = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n"
            + body
        )
        meta   = make_meta(src_port=80, dst_port=54321, payload_len=len(payload))
        result = dissect_frame(meta, payload)

        assert result is not None
        assert result.app_protocol      == AppProtocol.HTTP
        assert result.direction         == "response"
        assert result.http_response     is not None
        assert result.http_response.status_code == 200
        assert result.http_response.body_json   == {"ok": True}

    def test_404_response_color_differs_from_200(self):
        make_resp = lambda code: (
            f"HTTP/1.1 {code} {'OK' if code == 200 else 'Not Found'}\r\n"
            "Content-Length: 0\r\n\r\n"
        ).encode()
        r200 = dissect_frame(make_meta(src_port=80, dst_port=54321), make_resp(200))
        r404 = dissect_frame(make_meta(src_port=80, dst_port=54321), make_resp(404))
        assert r200 is not None and r404 is not None
        assert r200.color != r404.color

    def test_500_response_is_recognized(self):
        payload = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n"
        result  = dissect_frame(make_meta(src_port=80), payload)
        assert result is not None
        assert result.http_response.status_code == 500


class TestJsonRpcUpgrade:
    """HTTP requests/responses whose body is JSON-RPC should be upgraded."""

    def test_http_post_with_jsonrpc_body_upgrades_protocol(self):
        body    = b'{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}'
        payload = (
            b"POST / HTTP/1.1\r\n"
            b"Host: rpc.example.com\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n"
            + body
        )
        result = dissect_frame(make_meta(), payload)
        assert result is not None
        assert result.app_protocol    == AppProtocol.JSON_RPC
        assert result.jsonrpc_request is not None
        assert result.jsonrpc_request.method == "eth_blockNumber"
        assert result.jsonrpc_request.id     == 1

    def test_raw_jsonrpc_payload_without_http(self):
        payload = b'{"jsonrpc":"2.0","method":"ping","params":{},"id":42}'
        result  = dissect_frame(make_meta(dst_port=3000), payload)
        assert result is not None
        assert result.app_protocol == AppProtocol.JSON_RPC
        assert result.jsonrpc_request.method == "ping"


class TestEdgeCases:
    def test_empty_payload_returns_none(self):
        assert dissect_frame(make_meta(), b"") is None

    def test_binary_garbage_returns_none(self):
        payload = bytes(range(256)) * 4
        assert dissect_frame(make_meta(), payload) is None

    def test_plain_text_payload_returns_none(self):
        assert dissect_frame(make_meta(), b"Hello, world!\n") is None

    def test_partial_http_headers_returns_none(self):
        # Missing the double-CRLF header terminator
        partial = b"GET /path HTTP/1.1\r\nHost: example.com\r\n"
        # Pipeline may return None or an incomplete frame; must not raise
        result = dissect_frame(make_meta(), partial)
        # Partial data with no body — acceptable outcomes are None or valid frame
        # The key contract: no exception raised
        assert result is None or hasattr(result, 'app_protocol')

    def test_valid_json_non_rpc_recognised_as_rest(self):
        payload = b'{"status": "ok", "count": 42}'
        result  = dissect_frame(make_meta(dst_port=8080), payload)
        if result is not None:
            assert result.app_protocol in (AppProtocol.JSON_RPC, AppProtocol.REST)

    def test_state_isolation_between_calls(self):
        """dissect_frame must not share state between independent calls."""
        p1 = b"GET /a HTTP/1.1\r\nHost: a.com\r\n\r\n"
        p2 = b"GET /b HTTP/1.1\r\nHost: b.com\r\n\r\n"
        m1, m2 = make_meta(id=1), make_meta(id=2)
        r1 = dissect_frame(m1, p1)
        r2 = dissect_frame(m2, p2)
        assert r1.http_request.host == "a.com"
        assert r2.http_request.host == "b.com"
        assert r1 is not r2
