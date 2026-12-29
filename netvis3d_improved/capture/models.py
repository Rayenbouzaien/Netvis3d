# capture/models.py — Pydantic models for parsed network frames
from __future__ import annotations
from pydantic import BaseModel, Field
from typing import Optional, Any, Literal
from enum import Enum
import time


class AppProtocol(str, Enum):
    UNKNOWN  = "unknown"
    HTTP     = "http"
    JSON_RPC = "json_rpc"
    REST     = "rest"


# ── HTTP Models ──────────────────────────────────────────────────────────────

class HTTPRequest(BaseModel):
    method:      str
    uri:         str
    http_version: str = "HTTP/1.1"
    headers:     dict[str, str] = Field(default_factory=dict)
    body:        Optional[str]  = None
    body_json:   Optional[Any]  = None   # parsed if Content-Type is JSON
    content_type: Optional[str] = None
    host:        Optional[str]  = None


class HTTPResponse(BaseModel):
    status_code:  int
    status_text:  str
    http_version: str = "HTTP/1.1"
    headers:      dict[str, str] = Field(default_factory=dict)
    body:         Optional[str]  = None
    body_json:    Optional[Any]  = None
    content_type: Optional[str] = None
    content_length: Optional[int] = None


# ── JSON-RPC Models ───────────────────────────────────────────────────────────

class JSONRPCRequest(BaseModel):
    jsonrpc:  Optional[str] = None    # "2.0" for v2, absent for v1
    method:   str
    params:   Optional[Any] = None
    id:       Optional[Any] = None    # None means notification
    version:  Literal["1.0", "2.0"] = "2.0"


class JSONRPCResponse(BaseModel):
    jsonrpc:  Optional[str] = None
    result:   Optional[Any] = None
    error:    Optional[Any] = None
    id:       Optional[Any] = None
    is_error: bool = False


# ── Top-level Frame Model ─────────────────────────────────────────────────────

class NetworkFrame(BaseModel):
    # Identity
    id:          int
    ts:          float = Field(default_factory=time.time)

    # Network layer
    src_ip:      str
    dst_ip:      str
    src_port:    int
    dst_port:    int
    protocol:    str = "TCP"
    ttl:         int = 64
    payload_len: int = 0

    # TCP flags (bitmask: FIN=1 SYN=2 RST=4 PSH=8 ACK=16)
    tcp_flags:   int = 0

    # Application layer
    app_protocol: AppProtocol = AppProtocol.UNKNOWN
    direction:   Optional[Literal["request", "response"]] = None

    # Parsed application data
    http_request:   Optional[HTTPRequest]   = None
    http_response:  Optional[HTTPResponse]  = None
    jsonrpc_request:  Optional[JSONRPCRequest]  = None
    jsonrpc_response: Optional[JSONRPCResponse] = None

    # Application transaction correlation (same TCP flow, reverse direction).
    related_frame_id: Optional[int] = None
    latency_ms: Optional[float] = None
    transaction_state: Optional[Literal["pending", "matched", "unmatched"]] = None

    # Visual hints for renderer
    color:      str = "#4f7cff"     # default blue
    anomaly_score: float = 0.0

    @property
    def tcp_flag_names(self) -> list[str]:
        names = []
        if self.tcp_flags & 0x01: names.append("FIN")
        if self.tcp_flags & 0x02: names.append("SYN")
        if self.tcp_flags & 0x04: names.append("RST")
        if self.tcp_flags & 0x08: names.append("PSH")
        if self.tcp_flags & 0x10: names.append("ACK")
        if self.tcp_flags & 0x20: names.append("URG")
        return names

    def to_summary(self) -> dict:
        """Compact dict for WebSocket broadcast."""
        return {
            "id":           self.id,
            "ts":           self.ts,
            "src":          f"{self.src_ip}:{self.src_port}",
            "dst":          f"{self.dst_ip}:{self.dst_port}",
            "app":          self.app_protocol.value,
            "direction":    self.direction,
            "color":        self.color,
            "payload_len":  self.payload_len,
            "flags":        self.tcp_flag_names,
            # HTTP shorthand
            "method":       self.http_request.method  if self.http_request  else None,
            "uri":          self.http_request.uri     if self.http_request  else None,
            "status":       self.http_response.status_code if self.http_response else None,
            # JSON-RPC shorthand
            "rpc_method":   self.jsonrpc_request.method   if self.jsonrpc_request  else None,
            "rpc_id":       self.jsonrpc_request.id       if self.jsonrpc_request  else None,
            "rpc_error":    self.jsonrpc_response.is_error if self.jsonrpc_response else None,
            "related_frame_id": self.related_frame_id,
            "latency_ms": self.latency_ms,
            "transaction_state": self.transaction_state,
            "status_text": self.http_response.status_text if self.http_response else None,
        }
