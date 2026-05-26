# capture/dissectors/json_dissector.py
# Detects and parses JSON payloads and JSON-RPC 1.0 / 2.0 messages.
# Can be called standalone (raw TCP payload) or on an already-parsed
# HTTP body (http_request.body_json / http_response.body_json).

from __future__ import annotations
import json
from typing import Optional, Any, Literal

from capture.models import JSONRPCRequest, JSONRPCResponse


# ── Detection helpers ─────────────────────────────────────────────────────────

def looks_like_json(raw: bytes | str) -> bool:
    """Quick pre-check before attempting a full parse."""
    text = raw if isinstance(raw, str) else raw.decode("utf-8", errors="replace")
    stripped = text.lstrip()
    return stripped.startswith(("{", "["))


def parse_json_safe(data: bytes | str) -> Optional[Any]:
    """Parse JSON without raising. Returns None on failure."""
    text = data if isinstance(data, str) else data.decode("utf-8", errors="replace")
    try:
        return json.loads(text)
    except (json.JSONDecodeError, ValueError, UnicodeDecodeError):
        return None


# ── JSON-RPC detection ────────────────────────────────────────────────────────

def _detect_jsonrpc_version(obj: Any) -> Optional[Literal["1.0", "2.0"]]:
    """
    Return "2.0" if the object declares jsonrpc=2.0,
    "1.0" if it looks like JSON-RPC 1.0 (no jsonrpc key, but matches
         either a request {method, params, id} or response {result, error, id}),
    None if it's not JSON-RPC at all.
    """
    if not isinstance(obj, dict):
        return None
    if obj.get("jsonrpc") == "2.0":
        return "2.0"
    if "jsonrpc" in obj:
        return None   # version field present but not "2.0" — unknown
    # JSON-RPC 1.0 request: has "method"
    if "method" in obj:
        return "1.0"
    # JSON-RPC 1.0 response: has "id" AND ("result" or "error") but no "method"
    if "id" in obj and ("result" in obj or "error" in obj):
        return "1.0"
    return None


def is_jsonrpc_request(obj: Any) -> bool:
    """True if obj looks like a JSON-RPC request (has 'method')."""
    return isinstance(obj, dict) and "method" in obj


def is_jsonrpc_response(obj: Any) -> bool:
    """
    True if obj looks like a JSON-RPC response
    (has 'result' or 'error', and has 'id').
    """
    if not isinstance(obj, dict):
        return False
    has_result_or_error = "result" in obj or "error" in obj
    has_id = "id" in obj
    return has_result_or_error and has_id


# ── Parsers ───────────────────────────────────────────────────────────────────

def parse_jsonrpc_request(obj: dict) -> Optional[JSONRPCRequest]:
    """
    Parse a decoded Python dict into a JSONRPCRequest.
    Returns None if 'method' key is missing.
    """
    method = obj.get("method")
    if not method:
        return None

    version = _detect_jsonrpc_version(obj) or "2.0"

    return JSONRPCRequest(
        jsonrpc = obj.get("jsonrpc"),
        method  = str(method),
        params  = obj.get("params"),
        id      = obj.get("id"),
        version = version,
    )


def parse_jsonrpc_response(obj: dict) -> Optional[JSONRPCResponse]:
    """
    Parse a decoded Python dict into a JSONRPCResponse.
    Returns None if neither 'result' nor 'error' key is present.
    """
    if "result" not in obj and "error" not in obj:
        return None

    is_error = "error" in obj and obj["error"] is not None

    return JSONRPCResponse(
        jsonrpc  = obj.get("jsonrpc"),
        result   = obj.get("result"),
        error    = obj.get("error"),
        id       = obj.get("id"),
        is_error = is_error,
    )


# ── Batch JSON-RPC ────────────────────────────────────────────────────────────

def parse_batch(
    payload: list,
) -> tuple[list[JSONRPCRequest], list[JSONRPCResponse]]:
    """
    JSON-RPC 2.0 supports batches: an array of request/response objects.
    Returns two lists: (requests, responses).
    """
    requests:  list[JSONRPCRequest]  = []
    responses: list[JSONRPCResponse] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        if is_jsonrpc_request(item):
            r = parse_jsonrpc_request(item)
            if r:
                requests.append(r)
        elif is_jsonrpc_response(item):
            r2 = parse_jsonrpc_response(item)
            if r2:
                responses.append(r2)
    return requests, responses


# ── Top-level dissect ─────────────────────────────────────────────────────────

class JSONDissectResult:
    """Result container from dissect()."""

    __slots__ = (
        "raw_json",
        "is_valid_json",
        "is_jsonrpc",
        "jsonrpc_version",
        "jsonrpc_requests",
        "jsonrpc_responses",
        "is_batch",
        "json_type",          # "object" | "array" | "scalar" | None
    )

    def __init__(self):
        self.raw_json:           Optional[Any]            = None
        self.is_valid_json:      bool                     = False
        self.is_jsonrpc:         bool                     = False
        self.jsonrpc_version:    Optional[str]            = None
        self.jsonrpc_requests:   list[JSONRPCRequest]     = []
        self.jsonrpc_responses:  list[JSONRPCResponse]    = []
        self.is_batch:           bool                     = False
        self.json_type:          Optional[str]            = None


def dissect(payload: bytes | str | Any) -> JSONDissectResult:
    """
    Parse a raw payload (bytes/str) or an already-decoded Python object.

    Call flow:
    1. If payload is bytes/str, try JSON.parse
    2. Determine json_type (object/array/scalar)
    3. If object  → try JSON-RPC request, then JSON-RPC response
    4. If array   → try JSON-RPC batch
    5. Return result

    Also accepts an already-decoded Python object (from http_request.body_json).
    """
    result = JSONDissectResult()

    # ── Step 1: decode if needed ──────────────────────────────────────────
    if isinstance(payload, (bytes, str)):
        if not looks_like_json(payload):
            return result
        obj = parse_json_safe(payload)
        if obj is None:
            return result
    else:
        # Already decoded (e.g. passed from http_dissector)
        obj = payload

    result.raw_json      = obj
    result.is_valid_json = True

    # ── Step 2: classify json_type ────────────────────────────────────────
    if isinstance(obj, dict):
        result.json_type = "object"
    elif isinstance(obj, list):
        result.json_type = "array"
    else:
        result.json_type = "scalar"
        return result  # scalar JSON — no RPC possible

    # ── Step 3: single object ─────────────────────────────────────────────
    if result.json_type == "object":
        version = _detect_jsonrpc_version(obj)
        if version:
            result.is_jsonrpc    = True
            result.jsonrpc_version = version

            if is_jsonrpc_request(obj):
                req = parse_jsonrpc_request(obj)
                if req:
                    result.jsonrpc_requests = [req]

            elif is_jsonrpc_response(obj):
                resp = parse_jsonrpc_response(obj)
                if resp:
                    result.jsonrpc_responses = [resp]

    # ── Step 4: array (potential batch) ──────────────────────────────────
    elif result.json_type == "array" and obj:
        reqs, resps = parse_batch(obj)
        if reqs or resps:
            result.is_jsonrpc         = True
            result.is_batch           = True
            result.jsonrpc_version    = "2.0"
            result.jsonrpc_requests   = reqs
            result.jsonrpc_responses  = resps

    return result


# ── Visual color helpers ──────────────────────────────────────────────────────

def jsonrpc_method_color(method: str) -> str:
    """
    Return a color hinting at the RPC method category.
    Conventions: get*/read* = blue, create*/add* = teal,
                 update*/set* = amber, delete*/remove* = red, * = purple
    """
    m = method.lower()
    if any(m.startswith(p) for p in ("get", "read", "fetch", "list", "find", "query")):
        return "#4f7cff"    # blue — read
    if any(m.startswith(p) for p in ("create", "add", "insert", "post", "new")):
        return "#00d4aa"    # teal — create
    if any(m.startswith(p) for p in ("update", "set", "edit", "patch", "modify")):
        return "#ffb347"    # amber — update
    if any(m.startswith(p) for p in ("delete", "remove", "destroy", "drop")):
        return "#ff6b6b"    # red — delete
    return "#c97bff"        # purple — other


def jsonrpc_error_color(error: Any) -> str:
    """Red for errors, teal for success."""
    if error:
        return "#ff6b6b"
    return "#00d4aa"
