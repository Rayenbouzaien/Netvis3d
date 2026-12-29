# bridge/api_server.py — FastAPI application with REST + WebSocket endpoints
# Run: uvicorn bridge.api_server:app --reload --host 127.0.0.1 --port 8000

from __future__ import annotations
import asyncio
import hashlib
import hmac
import ipaddress
import json
import threading
import time
import os
import tempfile
from pathlib import Path
from typing import Optional
from contextlib import asynccontextmanager

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Query, HTTPException, Security, Depends, Request, Response, UploadFile, File
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.middleware.cors import CORSMiddleware

from capture.sniffer import Sniffer, FrameStore, list_interfaces
from capture.models import NetworkFrame, AppProtocol, HTTPRequest, HTTPResponse, JSONRPCRequest, JSONRPCResponse
from config import settings


# ── Authentication ────────────────────────────────────────────────────────────
#
# FIX (was bug C2 + C3):
#   - CORS now only allows the configured host origin.
#   - An optional API token protects all endpoints.
#   - Set API_TOKEN in .env to enable; leave blank for localhost dev.

_api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
SESSION_COOKIE = "netvis3d_session"
SESSION_TTL_SECONDS = 600
MAX_INJECT_BODY_BYTES = 256 * 1024
MAX_PCAP_UPLOAD_BYTES = 50 * 1024 * 1024
MAX_PCAP_PACKETS = 250_000


def _session_signature(expires_at: str) -> str:
    return hmac.new(
        settings.api_token.encode("utf-8"),
        expires_at.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()


def _valid_session(value: Optional[str]) -> bool:
    if not settings.api_token or not value:
        return False
    try:
        expires_at, signature = value.split(".", 1)
        if int(expires_at) < int(time.time()):
            return False
        return hmac.compare_digest(signature, _session_signature(expires_at))
    except (ValueError, TypeError):
        return False


def _cookie_is_secure() -> bool:
    host = (settings.api_host or "").strip().strip("[]").lower()
    try:
        return not ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host != "localhost"


async def _verify_token(
    request: Request,
    key_header: Optional[str] = Security(_api_key_header),
) -> None:
    """Accept a header token or a short-lived, HttpOnly browser session cookie."""
    if not settings.api_token:
        return
    if key_header and hmac.compare_digest(key_header, settings.api_token):
        return
    if _valid_session(request.cookies.get(SESSION_COOKIE)):
        return
    raise HTTPException(status_code=401, detail="Authentication required.")


class InjectFrameRequest(BaseModel):
    """Strict, bounded schema for replay/demo frame injection."""
    model_config = ConfigDict(extra="forbid")

    id: Optional[int] = Field(default=None, ge=0)
    ts: Optional[float] = Field(default=None, gt=0)
    src_ip: Optional[str] = Field(default=None, max_length=45)
    dst_ip: Optional[str] = Field(default=None, max_length=45)
    src_port: Optional[int] = Field(default=None, ge=0, le=65535)
    dst_port: Optional[int] = Field(default=None, ge=0, le=65535)
    src: Optional[str] = Field(default=None, max_length=64)
    dst: Optional[str] = Field(default=None, max_length=64)
    payload_len: int = Field(default=0, ge=0, le=16_777_216)
    protocol: str = Field(default="TCP", max_length=16)
    ttl: int = Field(default=64, ge=0, le=255)
    tcp_flags: int = Field(default=0, ge=0, le=255)
    app: Optional[str] = Field(default=None, max_length=32)
    app_protocol: Optional[str] = Field(default=None, max_length=32)
    direction: Optional[str] = Field(default=None, max_length=16)
    color: str = Field(default="#4f7cff", max_length=16)
    anomaly_score: float = Field(default=0.0, ge=0.0, le=1.0)
    # Fields emitted by NetworkFrame.to_summary() for replay clients.
    flags: Optional[list[str]] = Field(default=None, max_length=8)
    method: Optional[str] = Field(default=None, max_length=16)
    uri: Optional[str] = Field(default=None, max_length=4096)
    status: Optional[int] = Field(default=None, ge=100, le=599)
    rpc_method: Optional[str] = Field(default=None, max_length=256)
    rpc_id: Optional[str | int] = None
    rpc_error: Optional[bool] = None
    http_request: Optional[HTTPRequest] = None
    http_response: Optional[HTTPResponse] = None
    jsonrpc_request: Optional[JSONRPCRequest] = None
    jsonrpc_response: Optional[JSONRPCResponse] = None


# ── WebSocket connection manager ──────────────────────────────────────────────

class ConnectionManager:
    """Tracks all active WebSocket clients and broadcasts frames to them."""

    def __init__(self):
        self._clients: list[WebSocket] = []
        self._lock = asyncio.Lock()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        async with self._lock:
            self._clients.append(ws)

    async def disconnect(self, ws: WebSocket) -> None:
        async with self._lock:
            if ws in self._clients:
                self._clients.remove(ws)

    async def broadcast(self, data: dict) -> None:
        if not self._clients:
            return
        message = json.dumps(data)
        dead: list[WebSocket] = []
        async with self._lock:
            clients = list(self._clients)
        for ws in clients:
            try:
                await ws.send_text(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            await self.disconnect(ws)


# ── App globals ───────────────────────────────────────────────────────────────

store   = FrameStore(maxlen=settings.max_frames_in_memory)
sniffer = Sniffer(store)
manager = ConnectionManager()


def _process_pcap_file(path: str, target_store: FrameStore) -> dict:
    """Parse a bounded PCAP/PCAPNG file offline, then atomically publish frames."""
    from scapy.utils import PcapReader, PcapNgReader
    from capture.sniffer import PacketProcessor

    reader_type = PcapNgReader if Path(path).suffix.lower() == ".pcapng" else PcapReader
    staging_store = FrameStore(maxlen=MAX_PCAP_PACKETS)
    processor = PacketProcessor(staging_store)
    packet_count = 0
    truncated = False

    with reader_type(path) as reader:
        for packet in reader:
            if packet_count >= MAX_PCAP_PACKETS:
                truncated = True
                break
            packet_count += 1
            processor.process(packet)

    parsed_frames = staging_store.all()
    for frame in parsed_frames:
        frame.id = target_store.next_id()
        target_store.add(frame)

    return {
        "status": "ok",
        "packets_read": packet_count,
        "frames_parsed": len(parsed_frames),
        "truncated": truncated,
    }


# ── Lifespan ──────────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    store.set_event_loop(asyncio.get_running_loop())

    async def on_frame(frame: NetworkFrame):
        await manager.broadcast({"event": "frame", "data": frame.to_summary()})

    store.subscribe(on_frame)

    capture_thread = threading.Thread(target=sniffer.start, daemon=True)
    capture_thread.start()

    yield

    sniffer.stop()


# ── App ───────────────────────────────────────────────────────────────────────

app = FastAPI(
    title       = "NetVis3D API",
    description = "Live HTTP/JSON network analysis",
    version     = "2.1.0",
    lifespan    = lifespan,
)

# FIX (was bug C2): CORS no longer uses a wildcard origin.
# Origins are restricted to the configured host; extend in .env for remote access.
_allowed_origin = f"http://{settings.api_host}:{settings.api_port}"

app.add_middleware(
    CORSMiddleware,
    allow_origins     = [_allowed_origin, "http://localhost:" + str(settings.api_port)],
    allow_credentials = True,
    allow_methods     = ["GET", "POST"],
    allow_headers     = ["X-API-Key", "Content-Type"],
)

# Resolve the dashboard relative to this module, not the process working directory.
DASHBOARD_FILE = Path(__file__).resolve().parents[1] / "visualization" / "web" / "public" / "index.html"

try:
    app.mount(
        "/static",
        StaticFiles(directory=str(DASHBOARD_FILE.parent)),
        name="static",
    )
except RuntimeError:
    pass   # dashboard bundle may be absent; root returns an actionable 503 page


# ── REST endpoints ────────────────────────────────────────────────────────────

@app.post("/api/session")
async def create_browser_session(request: Request, response: Response):
    """Exchange the API token for a short-lived HttpOnly browser session."""
    if not settings.api_token:
        return {"status": "ok", "auth_enabled": False}
    supplied = request.headers.get("X-API-Key", "")
    if not supplied or not hmac.compare_digest(supplied, settings.api_token):
        raise HTTPException(status_code=401, detail="Invalid API token.")
    expires_at = str(int(time.time()) + SESSION_TTL_SECONDS)
    response.set_cookie(
        key=SESSION_COOKIE,
        value=f"{expires_at}.{_session_signature(expires_at)}",
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        secure=_cookie_is_secure(),
        samesite="strict",
        path="/",
    )
    return {"status": "ok", "auth_enabled": True, "expires_in": SESSION_TTL_SECONDS}


@app.post("/api/session/renew")
async def renew_browser_session(request: Request, response: Response):
    """Renew a still-valid browser session without resubmitting the API token."""
    if not settings.api_token:
        return {"status": "ok", "auth_enabled": False}
    current = request.cookies.get(SESSION_COOKIE)
    if not _valid_session(current):
        raise HTTPException(status_code=401, detail="Browser session expired. Authenticate again.")
    expires_at = str(int(time.time()) + SESSION_TTL_SECONDS)
    response.set_cookie(
        key=SESSION_COOKIE,
        value=f"{expires_at}.{_session_signature(expires_at)}",
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        secure=_cookie_is_secure(),
        samesite="strict",
        path="/",
    )
    return {"status": "ok", "auth_enabled": True, "expires_in": SESSION_TTL_SECONDS}


@app.get("/")
async def root():
    """Serve the dashboard shell; protected data APIs still require authentication."""
    if DASHBOARD_FILE.is_file():
        return FileResponse(str(DASHBOARD_FILE))
    return HTMLResponse(
        "<!doctype html><html lang='en'><meta charset='utf-8'>"
        "<title>NetVis3D dashboard unavailable</title>"
        "<body style='font:16px system-ui;max-width:42rem;margin:4rem auto;padding:0 1rem'>"
        "<h1>Dashboard assets are missing</h1>"
        "<p>Restore <code>visualization/web/public/index.html</code> from the project "
        "distribution to load the dashboard. The API server is still available.</p>"
        "<p><a href='/docs'>Open API documentation</a></p>"
        "</body></html>",
        status_code=503,
    )


@app.get("/api/frames", dependencies=[Depends(_verify_token)])
async def get_frames(
    limit:        int            = Query(default=100, le=1000),
    app_protocol: Optional[str] = Query(default=None),
    direction:    Optional[str] = Query(default=None),
):
    """Return the latest captured frames with optional filtering."""
    frames = store.latest(limit)

    if app_protocol:
        try:
            proto  = AppProtocol(app_protocol.lower())
            frames = [f for f in frames if f.app_protocol == proto]
        except ValueError:
            raise HTTPException(status_code=400, detail=f"Unknown protocol: {app_protocol}")

    if direction:
        frames = [f for f in frames if f.direction == direction]

    return [f.to_summary() for f in frames]


@app.get("/api/frames/{frame_id}", dependencies=[Depends(_verify_token)])
async def get_frame_detail(frame_id: int):
    """Return full detail for a specific frame by ID."""
    for f in reversed(store.all()):
        if f.id == frame_id:
            return f.model_dump()
    raise HTTPException(status_code=404, detail=f"Frame {frame_id} not found")


@app.post("/api/inject", dependencies=[Depends(_verify_token)])
async def inject_frame(request: Request):
    """Inject a validated demo/replay frame with a strict schema and body cap."""
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_INJECT_BODY_BYTES:
                raise HTTPException(status_code=413, detail="Request body too large.")
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid request body.")
    body = await request.body()
    if len(body) > MAX_INJECT_BODY_BYTES:
        raise HTTPException(status_code=413, detail="Request body too large.")
    try:
        raw_data = json.loads(body)
        payload = InjectFrameRequest.model_validate(raw_data)
        frame_data = payload.model_dump(exclude_none=True)
        src = frame_data.get("src", "0.0.0.0:0")
        dst = frame_data.get("dst", "0.0.0.0:0")
        src_ip = frame_data.get("src_ip") or src.rsplit(":", 1)[0]
        dst_ip = frame_data.get("dst_ip") or dst.rsplit(":", 1)[0]
        src_port = frame_data.get("src_port")
        dst_port = frame_data.get("dst_port")
        if src_port is None:
            src_port = int(src.rsplit(":", 1)[-1])
        if dst_port is None:
            dst_port = int(dst.rsplit(":", 1)[-1])
        app_protocol = frame_data.get("app_protocol") or frame_data.get("app", "unknown")
        frame = NetworkFrame(
            # Injected IDs are untrusted external metadata. Allocate from the
            # same monotonic counter used by live capture to prevent collisions.
            id=store.next_id(),
            ts=frame_data.get("ts", time.time()),
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            payload_len=frame_data.get("payload_len", 0),
            protocol=frame_data.get("protocol", "TCP"),
            ttl=frame_data.get("ttl", 64),
            tcp_flags=frame_data.get("tcp_flags", 0),
            app_protocol=AppProtocol(app_protocol),
            direction=frame_data.get("direction"),
            color=frame_data.get("color", "#4f7cff"),
            anomaly_score=frame_data.get("anomaly_score", 0.0),
            http_request=(
                HTTPRequest(**frame_data["http_request"])
                if frame_data.get("http_request")
                else HTTPRequest(
                    method=frame_data["method"],
                    uri=frame_data["uri"],
                    headers={},
                ) if frame_data.get("method") and frame_data.get("uri") else None
            ),
            http_response=(
                HTTPResponse(**frame_data["http_response"])
                if frame_data.get("http_response")
                else HTTPResponse(
                    status_code=frame_data["status"],
                    status_text="Replay",
                    headers={},
                ) if frame_data.get("status") else None
            ),
            jsonrpc_request=(
                JSONRPCRequest(**frame_data["jsonrpc_request"])
                if frame_data.get("jsonrpc_request")
                else JSONRPCRequest(method=frame_data["rpc_method"], id=frame_data.get("rpc_id"))
                if frame_data.get("rpc_method") else None
            ),
            jsonrpc_response=(
                JSONRPCResponse(**frame_data["jsonrpc_response"])
                if frame_data.get("jsonrpc_response")
                else JSONRPCResponse(
                    error={"message": "Replay error"} if frame_data["rpc_error"] else None,
                    id=frame_data.get("rpc_id"),
                    is_error=frame_data["rpc_error"],
                ) if frame_data.get("rpc_error") is not None else None
            ),
        )
        store.add(frame)
        return {"status": "ok", "frame_id": frame.id}
    except HTTPException:
        raise
    except (ValueError, TypeError, ValidationError, json.JSONDecodeError):
        raise HTTPException(status_code=400, detail="Invalid frame data.")


@app.post("/api/capture/import", dependencies=[Depends(_verify_token)])
async def import_capture(file: UploadFile = File(...)):
    """Import a bounded PCAP/PCAPNG file without starting live capture."""
    suffix = Path(file.filename or "").suffix.lower()
    if suffix not in {".pcap", ".pcapng"}:
        raise HTTPException(status_code=415, detail="Upload a .pcap or .pcapng file.")

    temp_path = None
    size = 0
    try:
        with tempfile.NamedTemporaryFile(prefix="netvis3d-", suffix=suffix, delete=False) as temp:
            temp_path = temp.name
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_PCAP_UPLOAD_BYTES:
                    raise HTTPException(status_code=413, detail="Capture file exceeds the 50 MiB limit.")
                temp.write(chunk)

        if size == 0:
            raise HTTPException(status_code=400, detail="Capture file is empty.")

        try:
            result = await asyncio.to_thread(_process_pcap_file, temp_path, store)
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Capture file could not be parsed.") from exc
        return result
    finally:
        await file.close()
        if temp_path and os.path.exists(temp_path):
            os.unlink(temp_path)


@app.get("/api/stats", dependencies=[Depends(_verify_token)])
async def get_stats(request: Request):
    """
    Return capture statistics and protocol breakdown.
    FIX (was bug M2): stats are maintained incrementally in FrameStore.add()
    — this endpoint is now O(1) regardless of buffer size.
    """
    frame_stats = store.get_stats()
    session_expires_in = None
    session_cookie = request.cookies.get(SESSION_COOKIE)
    if _valid_session(session_cookie):
        session_expires_in = max(0, int(session_cookie.split(".", 1)[0]) - int(time.time()))
    return {
        **frame_stats,
        "session_expires_in": session_expires_in,
        "capture_stats": sniffer.stats,
        "capture_running": sniffer.running,
        "interfaces":    list_interfaces(),
        "auth_enabled":  bool(settings.api_token),
    }


@app.get("/api/interfaces", dependencies=[Depends(_verify_token)])
async def get_interfaces():
    """List available network interfaces."""
    return {"interfaces": list_interfaces()}


@app.post("/api/demo", dependencies=[Depends(_verify_token)])
async def load_demo_data():
    """Load the built-in HTTP/JSON-RPC sample traffic into the live dashboard."""
    from tools.replay import DEMO_EXCHANGES, process_exchange

    injected = 0
    for exchange in DEMO_EXCHANGES:
        frame = process_exchange(exchange, frame_id=store.next_id())
        if frame is None:
            continue
        store.add(frame)
        injected += 1
    return {"status": "ok", "frames_injected": injected}


@app.post("/api/capture/stop", dependencies=[Depends(_verify_token)])
async def stop_capture():
    sniffer.stop()
    return {"status": "stopped"}


@app.post("/api/capture/start", dependencies=[Depends(_verify_token)])
async def start_capture(iface: Optional[str] = None):
    if sniffer.running:
        return {"status": "already running"}
    try:
        # AsyncSniffer.start() waits until Scapy's capture worker has started.
        # Await it so startup failures are reported instead of returning a
        # misleading "started" response from a detached background thread.
        await asyncio.to_thread(sniffer.start, iface=iface)
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail="Packet capture could not be started. Check the interface, "
                   "capture permissions, and packet-capture driver.",
        ) from exc
    if not sniffer.running:
        raise HTTPException(status_code=503, detail="Packet capture stopped during startup.")
    return {"status": "started", "interface": iface}


# ── WebSocket endpoint ────────────────────────────────────────────────────────

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    """
    Real-time frame stream via WebSocket.
    Auth: browser session cookie; never put reusable API tokens in WebSocket URLs.
    """
    session_cookie = websocket.cookies.get(SESSION_COOKIE)
    if settings.api_token and not _valid_session(session_cookie):
        await websocket.close(code=4001, reason="Unauthorized")
        return

    expiry_task = None
    if settings.api_token and session_cookie:
        expires_at = int(session_cookie.split(".", 1)[0])
        remaining = max(0, expires_at - int(time.time()))

        async def expire_session():
            await asyncio.sleep(remaining)
            await websocket.close(code=4001, reason="Session expired")

        expiry_task = asyncio.create_task(expire_session())

    await manager.connect(websocket)

    # Push the last 50 frames immediately on connect
    for f in store.latest(50):
        try:
            await websocket.send_text(
                json.dumps({"event": "history", "data": f.to_summary()})
            )
        except Exception:
            break

    try:
        while True:
            await websocket.receive_text()   # keep-alive; pushes via broadcast
    except WebSocketDisconnect:
        pass
    finally:
        if expiry_task:
            expiry_task.cancel()
        await manager.disconnect(websocket)


# ── Inline fallback UI ────────────────────────────────────────────────────────


