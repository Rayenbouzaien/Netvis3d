# capture/pipeline.py
"""
Shared dissection pipeline — single source of truth for frame parsing.

Converts a (NetworkFrame metadata, raw bytes) pair into a fully-populated
NetworkFrame, or returns None if the payload cannot be recognised.

Previously this logic was duplicated in:
  - capture/sniffer.py  (PacketProcessor.process)
  - capture/tcp_reassembler.py  (_try_dissect)
  - tests/test_integration.py  (run_pipeline helper)

All three now import dissect_frame() from here.
"""
from __future__ import annotations
from typing import Optional

from capture.models import NetworkFrame, AppProtocol
from capture.dissectors import http_dissector, json_dissector


def dissect_frame(meta: NetworkFrame, payload: bytes) -> Optional[NetworkFrame]:
    """
    Apply HTTP + JSON-RPC dissectors to *payload*.

    Mutates *meta* with application-layer fields in-place and returns it
    on success, or returns None if no protocol is recognised.

    The caller is responsible for assigning a unique *meta.id* before
    calling this function.
    """
    if not payload:
        return None

    # ── HTTP ──────────────────────────────────────────────────────────────
    req, resp = http_dissector.dissect(payload)

    if req is not None:
        meta.http_request = req
        meta.direction    = "request"
        meta.app_protocol = AppProtocol.HTTP
        meta.color        = http_dissector.HTTP_METHOD_COLOR.get(req.method, "#4f7cff")
        # Overlay JSON-RPC if the HTTP body is an RPC call
        if req.body_json is not None:
            j = json_dissector.dissect(req.body_json)
            if j.is_jsonrpc and j.jsonrpc_requests:
                meta.app_protocol    = AppProtocol.JSON_RPC
                meta.jsonrpc_request = j.jsonrpc_requests[0]
                meta.color           = json_dissector.jsonrpc_method_color(
                    j.jsonrpc_requests[0].method
                )
        return meta

    if resp is not None:
        meta.http_response = resp
        meta.direction     = "response"
        meta.app_protocol  = AppProtocol.HTTP
        meta.color         = http_dissector.http_status_color(resp.status_code)
        if resp.body_json is not None:
            j = json_dissector.dissect(resp.body_json)
            if j.is_jsonrpc and j.jsonrpc_responses:
                meta.app_protocol     = AppProtocol.JSON_RPC
                meta.jsonrpc_response = j.jsonrpc_responses[0]
                meta.color            = json_dissector.jsonrpc_error_color(
                    j.jsonrpc_responses[0].error
                )
        return meta

    # ── Raw JSON (non-HTTP TCP service) ───────────────────────────────────
    if json_dissector.looks_like_json(payload):
        j = json_dissector.dissect(payload)
        if j.is_valid_json:
            meta.app_protocol = (
                AppProtocol.JSON_RPC if j.is_jsonrpc else AppProtocol.REST
            )
            if j.jsonrpc_requests:
                meta.jsonrpc_request = j.jsonrpc_requests[0]
                meta.direction       = "request"
                meta.color           = json_dissector.jsonrpc_method_color(
                    j.jsonrpc_requests[0].method
                )
            elif j.jsonrpc_responses:
                meta.jsonrpc_response = j.jsonrpc_responses[0]
                meta.direction        = "response"
                meta.color            = json_dissector.jsonrpc_error_color(
                    j.jsonrpc_responses[0].error
                )
            return meta

    return None
