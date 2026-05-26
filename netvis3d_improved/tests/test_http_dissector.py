# tests/test_http_dissector.py
import pytest
from capture.dissectors.http_dissector import (
    dissect, parse_request, parse_response,
    is_http_request, is_http_response,
    http_status_color, HTTP_METHOD_COLOR,
)


# ── Request parsing ────────────────────────────────────────────────────────────

def test_simple_get():
    raw = b"GET /api/users HTTP/1.1\r\nHost: example.com\r\n\r\n"
    req, resp = dissect(raw)
    assert req is not None
    assert resp is None
    assert req.method == "GET"
    assert req.uri == "/api/users"
    assert req.host == "example.com"


def test_post_with_json_body():
    body = b'{"username": "alice", "password": "secret"}'
    raw = (
        b"POST /api/login HTTP/1.1\r\n"
        b"Host: api.example.com\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: " + str(len(body)).encode() + b"\r\n"
        b"\r\n" + body
    )
    req, resp = dissect(raw)
    assert req is not None
    assert req.method == "POST"
    assert req.uri == "/api/login"
    assert req.body_json == {"username": "alice", "password": "secret"}
    assert req.content_type == "application/json"


def test_put_request():
    raw = b"PUT /api/items/42 HTTP/1.1\r\nHost: api.example.com\r\n\r\n"
    req, resp = dissect(raw)
    assert req is not None
    assert req.method == "PUT"
    assert req.uri == "/api/items/42"


def test_delete_request():
    raw = b"DELETE /api/items/42 HTTP/1.1\r\nHost: api.example.com\r\n\r\n"
    req, resp = dissect(raw)
    assert req is not None
    assert req.method == "DELETE"


def test_malformed_request_returns_none():
    raw = b"NOT_A_METHOD /path HTTP/1.1\r\n\r\n"
    req, resp = dissect(raw)
    assert req is None
    assert resp is None


# ── Response parsing ───────────────────────────────────────────────────────────

def test_200_ok_response():
    body = b'{"status": "ok", "user_id": 123}'
    raw = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: " + str(len(body)).encode() + b"\r\n"
        b"\r\n" + body
    )
    req, resp = dissect(raw)
    assert resp is not None
    assert req is None
    assert resp.status_code == 200
    assert resp.status_text == "OK"
    assert resp.body_json == {"status": "ok", "user_id": 123}
    assert resp.content_length == len(body)


def test_404_response():
    raw = b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n\r\nNot Found"
    req, resp = dissect(raw)
    assert resp is not None
    assert resp.status_code == 404
    assert resp.body_json is None   # not JSON content-type


def test_500_response():
    raw = b"HTTP/1.1 500 Internal Server Error\r\n\r\n"
    req, resp = dissect(raw)
    assert resp is not None
    assert resp.status_code == 500


def test_response_with_json_body_no_content_type():
    """Even without content-type, should detect JSON body heuristically."""
    body = b'{"error": "db connection failed"}'
    raw = b"HTTP/1.1 503 Service Unavailable\r\n\r\n" + body
    req, resp = dissect(raw)
    assert resp is not None
    assert resp.body_json == {"error": "db connection failed"}


# ── Header parsing ────────────────────────────────────────────────────────────

def test_headers_lowercased():
    raw = b"GET / HTTP/1.1\r\nX-Custom-Header: MyValue\r\nAuthorization: Bearer token\r\n\r\n"
    req, _ = dissect(raw)
    assert req is not None
    assert "x-custom-header" in req.headers
    assert req.headers["x-custom-header"] == "MyValue"
    assert req.headers["authorization"] == "Bearer token"


# ── Detection helpers ─────────────────────────────────────────────────────────

def test_is_http_request_true():
    assert is_http_request(b"GET / HTTP/1.1\r\n")
    assert is_http_request(b"POST /api HTTP/1.1\r\n")


def test_is_http_request_false():
    assert not is_http_request(b"HTTP/1.1 200 OK\r\n")
    assert not is_http_request(b'{"method": "rpc_call"}')
    assert not is_http_request(b"")


def test_is_http_response():
    assert is_http_response(b"HTTP/1.1 200 OK\r\n")
    assert is_http_response(b"HTTP/1.0 404 Not Found\r\n")
    assert not is_http_response(b"GET / HTTP/1.1\r\n")


# ── Colors ────────────────────────────────────────────────────────────────────

def test_status_colors():
    assert http_status_color(200) == "#00d4aa"
    assert http_status_color(201) == "#00d4aa"
    assert http_status_color(301) == "#c97bff"
    assert http_status_color(404) == "#ffb347"
    assert http_status_color(500) == "#ff6b6b"


def test_method_colors_defined():
    for method in ("GET", "POST", "PUT", "DELETE", "PATCH"):
        assert method in HTTP_METHOD_COLOR


# ── Edge cases ────────────────────────────────────────────────────────────────

def test_empty_payload():
    req, resp = dissect(b"")
    assert req is None
    assert resp is None


def test_unix_line_endings():
    """Should parse requests with \n instead of \r\n."""
    raw = b"GET /health HTTP/1.1\nHost: localhost\n\n"
    req, _ = dissect(raw)
    assert req is not None
    assert req.method == "GET"
