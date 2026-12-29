# capture/dissectors/http_dissector.py
# Parses raw TCP payload bytes into HTTPRequest / HTTPResponse objects.
# Works for HTTP/1.0 and HTTP/1.1. HTTP/2 is detected but not fully parsed yet.

from __future__ import annotations
import json
import re
from typing import Optional

from capture.models import HTTPRequest, HTTPResponse

# ── Constants ─────────────────────────────────────────────────────────────────

HTTP_METHODS = frozenset([
    "GET", "POST", "PUT", "DELETE", "PATCH",
    "HEAD", "OPTIONS", "CONNECT", "TRACE",
])

_H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
_JSON_CONTENT_TYPES = (
    "application/json",
    "application/json-rpc",
    "text/json",
    "application/ld+json",
)

# ── Helpers ───────────────────────────────────────────────────────────────────

def _parse_headers(raw_headers: str) -> dict[str, str]:
    """Parse HTTP header block (after request/status line) into a dict."""
    headers: dict[str, str] = {}
    for line in raw_headers.splitlines():
        if ":" in line:
            key, _, val = line.partition(":")
            headers[key.strip().lower()] = val.strip()
    return headers


def _try_parse_json(body: str) -> Optional[object]:
    """Return parsed JSON or None — never raises."""
    if not body:
        return None
    try:
        return json.loads(body)
    except (json.JSONDecodeError, ValueError):
        return None


def _decode_payload(raw: bytes) -> Optional[str]:
    """Best-effort decode of payload bytes."""
    for enc in ("utf-8", "latin-1", "ascii"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return None


def _is_json_content_type(ct: Optional[str]) -> bool:
    if not ct:
        return False
    ct_lower = ct.lower()
    return any(jct in ct_lower for jct in _JSON_CONTENT_TYPES)


# ── Main Dissector Functions ──────────────────────────────────────────────────

def is_http2(payload: bytes) -> bool:
    """Detect HTTP/2 connection preface."""
    return payload.startswith(_H2_PREFACE)


def is_http_request(payload: bytes) -> bool:
    """Quick check: first word of payload is an HTTP method."""
    if len(payload) < 4:
        return False
    first_word = payload.split(b" ", 1)[0]
    return first_word.decode("ascii", errors="replace") in HTTP_METHODS


def is_http_response(payload: bytes) -> bool:
    """Quick check: payload starts with 'HTTP/'."""
    return payload[:5] == b"HTTP/"


def parse_request(payload: bytes) -> Optional[HTTPRequest]:
    """
    Parse raw TCP payload into an HTTPRequest.
    Returns None if the payload is not a valid HTTP request.
    """
    text = _decode_payload(payload)
    if not text:
        return None

    # Split headers from body on the double CRLF
    if "\r\n\r\n" in text:
        header_block, _, body = text.partition("\r\n\r\n")
    elif "\n\n" in text:
        header_block, _, body = text.partition("\n\n")
    else:
        header_block = text
        body = ""

    lines = header_block.splitlines()
    if not lines:
        return None

    # Request line: "METHOD /path HTTP/1.1"
    request_line = lines[0].strip()
    parts = request_line.split(" ", 2)
    if len(parts) < 2:
        return None

    method = parts[0].upper()
    if method not in HTTP_METHODS:
        return None

    uri          = parts[1] if len(parts) > 1 else "/"
    http_version = parts[2] if len(parts) > 2 else "HTTP/1.1"

    headers = _parse_headers("\n".join(lines[1:]))
    ct      = headers.get("content-type")

    body_text  = body.strip() if body else None
    body_json  = _try_parse_json(body_text) if _is_json_content_type(ct) else None

    # Even if content-type isn't JSON, try to detect JSON body heuristically
    if body_json is None and body_text and body_text.startswith(("{", "[")):
        body_json = _try_parse_json(body_text)

    return HTTPRequest(
        method=method,
        uri=uri,
        http_version=http_version,
        headers=headers,
        body=body_text,
        body_json=body_json,
        content_type=ct,
        host=headers.get("host"),
    )



def _decode_chunked_body(body: bytes) -> Optional[bytes]:
    """Decode a complete HTTP/1.1 chunked body; return None if incomplete."""
    pos = 0
    chunks: list[bytes] = []
    while True:
        line_end = body.find(b"\\r\\n", pos)
        if line_end < 0:
            return None
        size_token = body[pos:line_end].split(b";", 1)[0].strip()
        try:
            size = int(size_token, 16)
        except ValueError:
            return None
        pos = line_end + 2

        if size == 0:
            if body[pos:pos + 2] == b"\\r\\n":
                return b"".join(chunks)
            trailer_end = body.find(b"\\r\\n\\r\\n", pos)
            if trailer_end < 0:
                return None
            return b"".join(chunks)

        chunk_end = pos + size
        if len(body) < chunk_end + 2 or body[chunk_end:chunk_end + 2] != b"\\r\\n":
            return None
        chunks.append(body[pos:chunk_end])
        pos = chunk_end + 2


def parse_response(payload: bytes) -> Optional[HTTPResponse]:
    """
    Parse raw TCP payload into an HTTPResponse.
    Returns None if the payload is not a valid HTTP response.
    """
    text = _decode_payload(payload)
    if not text:
        return None

    if "\r\n\r\n" in text:
        header_block, _, body = text.partition("\r\n\r\n")
    elif "\n\n" in text:
        header_block, _, body = text.partition("\n\n")
    else:
        header_block = text
        body = ""

    lines = header_block.splitlines()
    if not lines:
        return None

    # Status line: "HTTP/1.1 200 OK"
    status_line = lines[0].strip()
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP"):
        return None

    try:
        status_code = int(parts[1])
    except ValueError:
        return None

    status_text  = parts[2] if len(parts) > 2 else ""
    http_version = parts[0]

    headers = _parse_headers("\n".join(lines[1:]))
    ct      = headers.get("content-type")

    # Content-Length header
    content_length: Optional[int] = None
    if "content-length" in headers:
        try:
            content_length = int(headers["content-length"])
        except ValueError:
            pass

    if "chunked" in headers.get("transfer-encoding", "").lower():
        separator = b"\\r\\n\\r\\n" if b"\\r\\n\\r\\n" in payload else b"\\n\\n"
        _, _, raw_body = payload.partition(separator)
        decoded_body = _decode_chunked_body(raw_body)
        if decoded_body is None:
            return None
        body = _decode_payload(decoded_body) or ""

    body_text = body.strip() if body else None
    body_json = _try_parse_json(body_text) if _is_json_content_type(ct) else None

    if body_json is None and body_text and body_text.startswith(("{", "[")):
        body_json = _try_parse_json(body_text)

    return HTTPResponse(
        status_code=status_code,
        status_text=status_text,
        http_version=http_version,
        headers=headers,
        body=body_text,
        body_json=body_json,
        content_type=ct,
        content_length=content_length,
    )


def dissect(payload: bytes) -> tuple[
    Optional[HTTPRequest], Optional[HTTPResponse]
]:
    """
    Top-level: try to parse payload as request or response.
    Returns (request, response) — exactly one will be non-None on success.
    """
    if not payload:
        return None, None

    if is_http2(payload):
        # HTTP/2 — not yet fully parsed, mark as detected
        return None, None

    if is_http_request(payload):
        req = parse_request(payload)
        return req, None

    if is_http_response(payload):
        resp = parse_response(payload)
        return None, resp

    return None, None


# ── Color mapping ─────────────────────────────────────────────────────────────

def http_status_color(status: int) -> str:
    """Return a hex color for an HTTP status code."""
    if 200 <= status < 300:
        return "#00d4aa"    # teal — success
    elif 300 <= status < 400:
        return "#c97bff"    # purple — redirect
    elif 400 <= status < 500:
        return "#ffb347"    # amber — client error
    elif status >= 500:
        return "#ff6b6b"    # red — server error
    return "#4f7cff"        # blue — informational / unknown


HTTP_METHOD_COLOR: dict[str, str] = {
    "GET":     "#4f7cff",   # blue
    "POST":    "#00d4aa",   # teal
    "PUT":     "#ffb347",   # amber
    "DELETE":  "#ff6b6b",   # red
    "PATCH":   "#c97bff",   # purple
    "HEAD":    "#7a85a8",   # gray
    "OPTIONS": "#7a85a8",   # gray
}
