# bridge/api_server.py — FastAPI application with REST + WebSocket endpoints
# Run: uvicorn bridge.api_server:app --reload --host 127.0.0.1 --port 8000

from __future__ import annotations
import asyncio
import json
import threading
import time
from typing import Optional
from contextlib import asynccontextmanager

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Query, HTTPException, Security, Depends
from fastapi.security import APIKeyHeader, APIKeyQuery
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
_api_key_query  = APIKeyQuery(name="token",       auto_error=False)


async def _verify_token(
    key_header: Optional[str] = Security(_api_key_header),
    key_query:  Optional[str] = Security(_api_key_query),
) -> None:
    """Dependency: pass if auth is disabled or token matches."""
    if not settings.api_token:
        return   # auth disabled — localhost dev mode (empty string or None)
    token = key_header or key_query
    if not token or token != settings.api_token:
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing API token. "
                   "Pass it via X-API-Key header or ?token= query param.",
        )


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

# Serve the web UI from visualization/web/public
try:
    app.mount(
        "/static",
        StaticFiles(directory="visualization/web/public"),
        name="static",
    )
except RuntimeError:
    pass   # directory doesn't exist yet — inline UI serves instead


# ── REST endpoints ────────────────────────────────────────────────────────────

@app.get("/", dependencies=[Depends(_verify_token)])
async def root():
    """Serve the dashboard HTML."""
    import os
    ui_path = "visualization/web/public/index.html"
    if os.path.isfile(ui_path):
        return FileResponse(ui_path)
    return HTMLResponse(INLINE_UI)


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
async def inject_frame(frame_data: dict):
    """
    Inject a pre-made frame directly into the store.
    Used for testing/demo playback via replay tool.
    Accepts both full NetworkFrame dicts and summary format.
    """
    try:
        # Parse the summary format back into a full frame
        frame = NetworkFrame(
            id=frame_data.get("id", len(store.all())),
            ts=frame_data.get("ts", time.time()),
            src_ip=frame_data.get("src_ip") or frame_data.get("src", "0.0.0.0").split(":")[0],
            src_port=frame_data.get("src_port") or int(frame_data.get("src", "0.0.0.0:0").split(":")[1]),
            dst_ip=frame_data.get("dst_ip") or frame_data.get("dst", "0.0.0.0").split(":")[0],
            dst_port=frame_data.get("dst_port") or int(frame_data.get("dst", "0.0.0.0:0").split(":")[1]),
            payload_len=frame_data.get("payload_len", 0),
            protocol=frame_data.get("protocol", "TCP"),
            ttl=frame_data.get("ttl", 64),
            tcp_flags=frame_data.get("tcp_flags", 0),
            app_protocol=AppProtocol(frame_data.get("app", "unknown")),
            direction=frame_data.get("direction"),
            color=frame_data.get("color", "#4f7cff"),
            anomaly_score=frame_data.get("anomaly_score", 0.0),
            http_request=HTTPRequest(**frame_data.get("http_request", {})) if frame_data.get("http_request") else None,
            http_response=HTTPResponse(**frame_data.get("http_response", {})) if frame_data.get("http_response") else None,
            jsonrpc_request=JSONRPCRequest(**frame_data.get("jsonrpc_request", {})) if frame_data.get("jsonrpc_request") else None,
            jsonrpc_response=JSONRPCResponse(**frame_data.get("jsonrpc_response", {})) if frame_data.get("jsonrpc_response") else None,
        )
        store.add(frame)
        return {"status": "ok", "frame_id": frame.id}
    except Exception as e:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid frame data: {str(e)}"
        )


@app.get("/api/stats", dependencies=[Depends(_verify_token)])
async def get_stats():
    """
    Return capture statistics and protocol breakdown.
    FIX (was bug M2): stats are maintained incrementally in FrameStore.add()
    — this endpoint is now O(1) regardless of buffer size.
    """
    frame_stats = store.get_stats()
    return {
        **frame_stats,
        "capture_stats": sniffer.stats,
        "interfaces":    list_interfaces(),
        "auth_enabled":  bool(settings.api_token),
    }


@app.get("/api/interfaces", dependencies=[Depends(_verify_token)])
async def get_interfaces():
    """List available network interfaces."""
    return {"interfaces": list_interfaces()}


@app.post("/api/capture/stop", dependencies=[Depends(_verify_token)])
async def stop_capture():
    sniffer.stop()
    return {"status": "stopped"}


@app.post("/api/capture/start", dependencies=[Depends(_verify_token)])
async def start_capture(iface: Optional[str] = None):
    if sniffer.running:
        return {"status": "already running"}
    threading.Thread(
        target=sniffer.start,
        kwargs={"iface": iface},
        daemon=True,
    ).start()
    return {"status": "started", "interface": iface}


# ── WebSocket endpoint ────────────────────────────────────────────────────────

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    """
    Real-time frame stream via WebSocket.
    Auth: pass token as ?token= query param (browsers cannot set WS headers).
    """
    # Authenticate via query param when token is enabled (non-empty)
    if settings.api_token:
        token = websocket.query_params.get("token")
        if not token or token != settings.api_token:
            await websocket.close(code=4001, reason="Unauthorized")
            return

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
        await manager.disconnect(websocket)


# ── Inline fallback UI ────────────────────────────────────────────────────────

INLINE_UI = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetVis3D — Live Capture</title>
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:#0b0d12;color:#c8d0e8;font-family:'JetBrains Mono',monospace;font-size:13px}
  header{padding:16px 24px;border-bottom:1px solid #1f2540;display:flex;align-items:center;gap:16px}
  h1{font-size:18px;color:#4f7cff;font-weight:700}
  .badge{padding:3px 10px;border-radius:4px;font-size:11px;font-weight:600}
  .live{background:rgba(0,212,170,.15);color:#00d4aa}
  .stopped{background:rgba(255,107,107,.15);color:#ff6b6b}
  #stats{display:flex;gap:16px;padding:12px 24px;border-bottom:1px solid #1f2540;flex-wrap:wrap}
  .stat{background:#111420;border:1px solid #1f2540;border-radius:8px;padding:10px 16px}
  .stat .val{font-size:22px;font-weight:700;color:#fff}
  .stat .lbl{font-size:10px;color:#7a85a8;margin-top:2px;text-transform:uppercase;letter-spacing:1px}
  #frames{overflow-y:auto;height:calc(100vh - 140px)}
  table{width:100%;border-collapse:collapse}
  th{text-align:left;padding:8px 12px;background:#111420;color:#7a85a8;font-size:10px;letter-spacing:1px;text-transform:uppercase;position:sticky;top:0;z-index:1}
  td{padding:7px 12px;border-bottom:1px solid #1a1e2e;font-size:12px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:200px}
  tr:hover td{background:#111420;cursor:pointer}
  .dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px}
  #detail{position:fixed;right:0;top:0;bottom:0;width:420px;background:#0f1119;border-left:1px solid #1f2540;padding:20px;overflow-y:auto;transform:translateX(100%);transition:transform .2s;z-index:10}
  #detail.open{transform:translateX(0)}
  #detail h2{font-size:14px;margin-bottom:16px;color:#4f7cff}
  .kv{display:flex;gap:8px;margin-bottom:8px;align-items:flex-start}
  .kv .k{min-width:120px;color:#7a85a8;font-size:11px;padding-top:1px}
  .kv .v{color:#c8d0e8;font-size:12px;word-break:break-all}
  pre.json{background:#070810;border:1px solid #1f2540;border-radius:6px;padding:12px;font-size:11px;line-height:1.6;overflow-x:auto;white-space:pre-wrap}
  #close{float:right;background:none;border:none;color:#7a85a8;cursor:pointer;font-size:18px;line-height:1}
  #auth-banner{display:none;background:rgba(255,180,50,.1);border:1px solid rgba(255,180,50,.3);border-radius:6px;padding:8px 16px;margin:8px 24px;font-size:12px;color:#ffb432}
</style>
</head>
<body>
<header>
  <h1>NetVis3D</h1>
  <span class="badge live" id="status-badge">● CONNECTING</span>
  <span style="color:#7a85a8;font-size:11px" id="iface-label"></span>
  <span style="color:#7a85a8;font-size:11px;margin-left:auto" id="auth-label"></span>
</header>
<div id="auth-banner">Authentication enabled — pass ?token=YOUR_TOKEN to access the API.</div>
<div id="stats">
  <div class="stat"><div class="val" id="s-total">0</div><div class="lbl">Total Frames</div></div>
  <div class="stat"><div class="val" id="s-http" style="color:#4f7cff">0</div><div class="lbl">HTTP</div></div>
  <div class="stat"><div class="val" id="s-rpc" style="color:#c97bff">0</div><div class="lbl">JSON-RPC</div></div>
  <div class="stat"><div class="val" id="s-err" style="color:#ff6b6b">0</div><div class="lbl">Errors</div></div>
</div>
<div id="frames">
  <table>
    <thead><tr>
      <th>#</th><th>Time</th><th>Protocol</th><th>Direction</th>
      <th>Source</th><th>Destination</th><th>Details</th>
    </tr></thead>
    <tbody id="tbody"></tbody>
  </table>
</div>
<div id="detail">
  <button id="close" onclick="closeDetail()">&#x2715;</button>
  <h2>Frame Detail</h2>
  <div id="detail-content"></div>
</div>

<script>
const MAX_ROWS = 500;
let stats = {total:0, http:0, rpc:0, err:0};
let frames = {};
const token = new URLSearchParams(location.search).get('token') || '';
const escapeHTML = value => String(value ?? '').replace(/[&<>"']/g, ch => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
}[ch]));
const safeColor = value => /^#[0-9a-f]{6}$/i.test(value || '') ? value : '#4f7cff';
const wsUrl = token ? `ws://${location.host}/ws?token=${token}` : `ws://${location.host}/ws`;

const ws = new WebSocket(wsUrl);
ws.onopen  = () => { document.getElementById('status-badge').textContent = '● LIVE'; document.getElementById('status-badge').className='badge live'; };
ws.onclose = (e) => {
  document.getElementById('status-badge').textContent = e.code === 4001 ? '● AUTH REQUIRED' : '● STOPPED';
  document.getElementById('status-badge').className='badge stopped';
};
ws.onmessage = e => { const msg = JSON.parse(e.data); addFrame(msg.data); };

function addFrame(f) {
  frames[f.id] = f;
  stats.total++;
  if (f.app === 'http') stats.http++;
  if (f.app === 'json_rpc') stats.rpc++;
  if (f.status >= 400 || f.rpc_error) stats.err++;
  updateStats();
  prependRow(f);
}

function updateStats() {
  document.getElementById('s-total').textContent = stats.total;
  document.getElementById('s-http').textContent  = stats.http;
  document.getElementById('s-rpc').textContent   = stats.rpc;
  document.getElementById('s-err').textContent   = stats.err;
}

function prependRow(f) {
  const tbody = document.getElementById('tbody');
  const ts    = new Date(f.ts * 1000).toLocaleTimeString('en-GB', {hour12:false, fractionalSecondDigits:3});
  const app   = f.app || 'unknown';
  const detail = f.method    ? `${f.method} ${f.uri || ''}`
               : f.status    ? `${f.status}`
               : f.rpc_method ? `rpc: ${f.rpc_method}`
               : '';
  const color = safeColor(f.color);
  const tr = document.createElement('tr');
  tr.setAttribute('data-id', f.id);
  tr.innerHTML = `
    <td style="color:#7a85a8">#${escapeHTML(f.id)}</td>
    <td style="color:#7a85a8">${escapeHTML(ts)}</td>
    <td><span class="dot" style="background:${color}"></span>${escapeHTML(app.toUpperCase())}</td>
    <td style="color:${f.direction === 'request' ? '#00d4aa' : '#4f7cff'}">${escapeHTML(f.direction || '')}</td>
    <td>${escapeHTML(f.src || '')}</td>
    <td>${escapeHTML(f.dst || '')}</td>
    <td style="color:#7a85a8">${escapeHTML(detail)}</td>`;
  tr.onclick = () => showDetail(f.id);
  tbody.prepend(tr);
  const rows = tbody.querySelectorAll('tr');
  if (rows.length > MAX_ROWS) rows[rows.length-1].remove();
}

async function showDetail(id) {
  const url = token ? `/api/frames/${id}?token=${token}` : `/api/frames/${id}`;
  const resp = await fetch(url);
  if (!resp.ok) return;
  const f    = await resp.json();
  const panel = document.getElementById('detail-content');
  panel.innerHTML = '';
  const kv = (k, v, color) => {
    if (v === null || v === undefined) return;
    const d = document.createElement('div');
    d.className = 'kv';
    d.innerHTML = `<span class="k">${escapeHTML(k)}</span><span class="v" style="color:${safeColor(color)}">${escapeHTML(v)}</span>`;
    panel.appendChild(d);
  };
  kv('ID', f.id); kv('Time', new Date(f.ts*1000).toISOString());
  kv('Protocol', f.app_protocol, f.color||'#4f7cff'); kv('Direction', f.direction);
  kv('Source', `${f.src_ip}:${f.src_port}`); kv('Destination', `${f.dst_ip}:${f.dst_port}`);
  kv('TTL', f.ttl); kv('Flags', f.tcp_flags); kv('Payload', `${f.payload_len} bytes`);
  if (f.http_request) {
    panel.innerHTML += '<hr style="border-color:#1f2540;margin:12px 0">';
    kv('HTTP Method', f.http_request.method, '#4f7cff');
    kv('URI', f.http_request.uri); kv('Host', f.http_request.host);
    kv('Content-Type', f.http_request.content_type);
    if (f.http_request.body_json) {
      const pre = document.createElement('pre'); pre.className='json';
      pre.textContent = JSON.stringify(f.http_request.body_json, null, 2);
      panel.appendChild(pre);
    }
  }
  if (f.http_response) {
    panel.innerHTML += '<hr style="border-color:#1f2540;margin:12px 0">';
    kv('HTTP Status', `${f.http_response.status_code} ${f.http_response.status_text}`,
       f.http_response.status_code >= 400 ? '#ff6b6b' : '#00d4aa');
    kv('Content-Type', f.http_response.content_type);
    kv('Content-Length', f.http_response.content_length);
    if (f.http_response.body_json) {
      const pre = document.createElement('pre'); pre.className='json';
      pre.textContent = JSON.stringify(f.http_response.body_json, null, 2);
      panel.appendChild(pre);
    }
  }
  if (f.jsonrpc_request) {
    panel.innerHTML += '<hr style="border-color:#1f2540;margin:12px 0">';
    kv('RPC Method', f.jsonrpc_request.method, '#c97bff');
    kv('RPC Version', f.jsonrpc_request.version);
    kv('RPC ID', f.jsonrpc_request.id);
    if (f.jsonrpc_request.params !== null) {
      const pre = document.createElement('pre'); pre.className='json';
      pre.textContent = JSON.stringify(f.jsonrpc_request.params, null, 2);
      panel.appendChild(pre);
    }
  }
  if (f.jsonrpc_response) {
    panel.innerHTML += '<hr style="border-color:#1f2540;margin:12px 0">';
    kv('RPC Status', f.jsonrpc_response.is_error ? 'ERROR' : 'OK',
       f.jsonrpc_response.is_error ? '#ff6b6b' : '#00d4aa');
    kv('RPC ID', f.jsonrpc_response.id);
    if (f.jsonrpc_response.error) {
      const pre = document.createElement('pre'); pre.className='json';
      pre.textContent = JSON.stringify(f.jsonrpc_response.error, null, 2);
      panel.appendChild(pre);
    } else if (f.jsonrpc_response.result !== null) {
      const pre = document.createElement('pre'); pre.className='json';
      pre.textContent = JSON.stringify(f.jsonrpc_response.result, null, 2);
      panel.appendChild(pre);
    }
  }
  document.getElementById('detail').classList.add('open');
}

function closeDetail() { document.getElementById('detail').classList.remove('open'); }

const statsUrl = token ? `/api/stats?token=${token}` : '/api/stats';
fetch(statsUrl).then(r => r.ok ? r.json() : null).then(s => {
  if (!s) return;
  document.getElementById('iface-label').textContent = 'Interface: ' + (s.interfaces[0] || '—');
  if (s.auth_enabled) {
    document.getElementById('auth-label').textContent = '🔒 Auth enabled';
  }
});
</script>
</body>
</html>
"""
