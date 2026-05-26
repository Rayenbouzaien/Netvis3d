# tests/test_json_dissector.py
import pytest
from capture.dissectors.json_dissector import (
    dissect, looks_like_json, parse_json_safe,
    parse_jsonrpc_request, parse_jsonrpc_response,
    jsonrpc_method_color, jsonrpc_error_color,
)


# ── looks_like_json ───────────────────────────────────────────────────────────

def test_looks_like_json_object():
    assert looks_like_json(b'{"key": "value"}')
    assert looks_like_json('{"key": "value"}')


def test_looks_like_json_array():
    assert looks_like_json(b'[1, 2, 3]')


def test_looks_like_json_false():
    assert not looks_like_json(b"GET / HTTP/1.1")
    assert not looks_like_json(b"hello world")
    assert not looks_like_json(b"")


# ── parse_json_safe ───────────────────────────────────────────────────────────

def test_parse_valid_json():
    result = parse_json_safe('{"a": 1}')
    assert result == {"a": 1}


def test_parse_invalid_json_returns_none():
    result = parse_json_safe("not json at all")
    assert result is None


def test_parse_json_nested():
    result = parse_json_safe('{"user": {"name": "Alice", "age": 30}}')
    assert result["user"]["name"] == "Alice"


# ── JSON-RPC 2.0 request ──────────────────────────────────────────────────────

def test_jsonrpc2_request():
    payload = b'{"jsonrpc": "2.0", "method": "subtract", "params": [42, 23], "id": 1}'
    r = dissect(payload)
    assert r.is_valid_json
    assert r.is_jsonrpc
    assert r.jsonrpc_version == "2.0"
    assert len(r.jsonrpc_requests) == 1
    req = r.jsonrpc_requests[0]
    assert req.method == "subtract"
    assert req.params == [42, 23]
    assert req.id == 1


def test_jsonrpc2_notification():
    """A notification has no id."""
    payload = b'{"jsonrpc": "2.0", "method": "update", "params": [1, 2, 3]}'
    r = dissect(payload)
    assert r.is_jsonrpc
    assert r.jsonrpc_requests[0].id is None


def test_jsonrpc2_named_params():
    payload = b'{"jsonrpc": "2.0", "method": "createUser", "params": {"name": "Bob", "role": "admin"}, "id": "abc"}'
    r = dissect(payload)
    req = r.jsonrpc_requests[0]
    assert req.params == {"name": "Bob", "role": "admin"}
    assert req.id == "abc"


# ── JSON-RPC 2.0 response ─────────────────────────────────────────────────────

def test_jsonrpc2_success_response():
    payload = b'{"jsonrpc": "2.0", "result": 19, "id": 1}'
    r = dissect(payload)
    assert r.is_jsonrpc
    assert len(r.jsonrpc_responses) == 1
    resp = r.jsonrpc_responses[0]
    assert resp.result == 19
    assert resp.is_error is False


def test_jsonrpc2_error_response():
    payload = b'{"jsonrpc": "2.0", "error": {"code": -32601, "message": "Method not found"}, "id": 1}'
    r = dissect(payload)
    assert r.is_jsonrpc
    resp = r.jsonrpc_responses[0]
    assert resp.is_error is True
    assert resp.error["code"] == -32601


# ── JSON-RPC 1.0 ──────────────────────────────────────────────────────────────

def test_jsonrpc1_request():
    """JSON-RPC 1.0 has no 'jsonrpc' key."""
    payload = b'{"method": "echo", "params": ["hello"], "id": 42}'
    r = dissect(payload)
    assert r.is_jsonrpc
    assert r.jsonrpc_version == "1.0"
    assert r.jsonrpc_requests[0].method == "echo"


def test_jsonrpc1_response():
    payload = b'{"result": "hello", "error": null, "id": 42}'
    r = dissect(payload)
    assert r.is_jsonrpc
    resp = r.jsonrpc_responses[0]
    assert resp.result == "hello"
    assert resp.is_error is False


# ── Batch JSON-RPC ────────────────────────────────────────────────────────────

def test_jsonrpc_batch_requests():
    payload = b'''[
        {"jsonrpc": "2.0", "method": "sum", "params": [1,2,3], "id": 1},
        {"jsonrpc": "2.0", "method": "notify_hello", "params": [7]},
        {"jsonrpc": "2.0", "method": "subtract", "params": [42,23], "id": 2}
    ]'''
    r = dissect(payload)
    assert r.is_jsonrpc
    assert r.is_batch
    assert len(r.jsonrpc_requests) == 3


def test_jsonrpc_batch_responses():
    payload = b'''[
        {"jsonrpc": "2.0", "result": 6, "id": 1},
        {"jsonrpc": "2.0", "result": 19, "id": 2},
        {"jsonrpc": "2.0", "error": {"code": -32600, "message": "Invalid"}, "id": 3}
    ]'''
    r = dissect(payload)
    assert r.is_batch
    assert len(r.jsonrpc_responses) == 3
    assert r.jsonrpc_responses[2].is_error is True


# ── Plain JSON (not RPC) ──────────────────────────────────────────────────────

def test_plain_json_object():
    payload = b'{"name": "Alice", "age": 30}'
    r = dissect(payload)
    assert r.is_valid_json
    assert r.is_jsonrpc is False
    assert r.json_type == "object"


def test_plain_json_array():
    payload = b'[1, "two", 3.0, null, true]'
    r = dissect(payload)
    assert r.is_valid_json
    assert r.is_jsonrpc is False
    assert r.json_type == "array"


def test_already_decoded_object():
    """dissect() should accept already-decoded Python dicts."""
    obj = {"jsonrpc": "2.0", "method": "ping", "id": 0}
    r = dissect(obj)
    assert r.is_jsonrpc
    assert r.jsonrpc_requests[0].method == "ping"


# ── Color helpers ─────────────────────────────────────────────────────────────

def test_method_colors():
    assert jsonrpc_method_color("getUser")    == "#4f7cff"   # blue — read
    assert jsonrpc_method_color("createUser") == "#00d4aa"   # teal — create
    assert jsonrpc_method_color("updateUser") == "#ffb347"   # amber — update
    assert jsonrpc_method_color("deleteUser") == "#ff6b6b"   # red — delete
    assert jsonrpc_method_color("execute")    == "#c97bff"   # purple — other


def test_error_colors():
    assert jsonrpc_error_color({"code": -32601}) == "#ff6b6b"
    assert jsonrpc_error_color(None)              == "#00d4aa"
    assert jsonrpc_error_color(False)             == "#00d4aa"


# ── Edge cases ────────────────────────────────────────────────────────────────

def test_empty_bytes():
    r = dissect(b"")
    assert not r.is_valid_json


def test_binary_garbage():
    r = dissect(b"\x00\x01\x02\xff\xfe")
    assert not r.is_valid_json


def test_json_null():
    r = dissect(b"null")
    assert not r.is_valid_json   # starts with 'n', not { or [


def test_nested_json_body():
    payload = b'{"jsonrpc":"2.0","method":"transfer","params":{"from":"alice","to":"bob","amount":100.50},"id":"tx-001"}'
    r = dissect(payload)
    req = r.jsonrpc_requests[0]
    assert req.params["amount"] == 100.50
    assert req.id == "tx-001"
