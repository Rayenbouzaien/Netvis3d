# tools/replay.py
# Replay pre-recorded HTTP / JSON-RPC exchanges through the dissector
# pipeline without needing Npcap or a live network.
#
# Usage:
#   python -m tools.replay                       # run built-in demo
#   python -m tools.replay --file samples.json   # replay from a JSON file
#   python -m tools.replay --url http://localhost:8000/api/frames  # POST to API
#
# Sample file format (JSON array):
#   [
#     {"src_ip":"1.1.1.1","src_port":50000,"dst_ip":"2.2.2.2","dst_port":80,
#      "payload":"GET /api/users HTTP/1.1\r\nHost: example.com\r\n\r\n"},
#     ...
#   ]

from __future__ import annotations
import argparse
import asyncio
import json
import os
import time
from typing import Optional

import httpx
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import print as rprint

from capture.models import NetworkFrame, AppProtocol
from capture.dissectors import http_dissector, json_dissector
from capture.tcp_reassembler import TCPReassembler
from config import settings

console = Console()


# ── Built-in demo exchanges ───────────────────────────────────────────────────

DEMO_EXCHANGES: list[dict] = [
    # 1. Simple GET
    {
        "label": "GET /api/users",
        "src_ip": "192.168.1.10", "src_port": 51000,
        "dst_ip": "192.168.1.1",  "dst_port": 80,
        "payload": "GET /api/users HTTP/1.1\r\nHost: api.example.com\r\nAccept: application/json\r\n\r\n",
    },
    # 2. 200 response with JSON body
    {
        "label": "200 OK — user list",
        "src_ip": "192.168.1.1",  "src_port": 80,
        "dst_ip": "192.168.1.10", "dst_port": 51000,
        "payload": (
            'HTTP/1.1 200 OK\r\n'
            'Content-Type: application/json\r\n'
            'Content-Length: 72\r\n'
            '\r\n'
            '[{"id":1,"name":"Alice","role":"admin"},{"id":2,"name":"Bob","role":"user"}]'
        ),
    },
    # 3. POST with JSON body
    {
        "label": "POST /api/users — create",
        "src_ip": "192.168.1.10", "src_port": 51001,
        "dst_ip": "192.168.1.1",  "dst_port": 80,
        "payload": (
            'POST /api/users HTTP/1.1\r\n'
            'Host: api.example.com\r\n'
            'Content-Type: application/json\r\n'
            'Content-Length: 38\r\n'
            '\r\n'
            '{"name":"Charlie","role":"moderator"}'
        ),
    },
    # 4. 201 Created response
    {
        "label": "201 Created",
        "src_ip": "192.168.1.1",  "src_port": 80,
        "dst_ip": "192.168.1.10", "dst_port": 51001,
        "payload": (
            'HTTP/1.1 201 Created\r\n'
            'Content-Type: application/json\r\n'
            'Content-Length: 42\r\n'
            '\r\n'
            '{"id":3,"name":"Charlie","role":"moderator"}'
        ),
    },
    # 5. JSON-RPC 2.0 request over HTTP
    {
        "label": "JSON-RPC 2.0 — subtract",
        "src_ip": "10.0.0.5",  "src_port": 52000,
        "dst_ip": "10.0.0.1",  "dst_port": 8080,
        "payload": (
            'POST /rpc HTTP/1.1\r\n'
            'Host: rpc.internal\r\n'
            'Content-Type: application/json\r\n'
            'Content-Length: 60\r\n'
            '\r\n'
            '{"jsonrpc":"2.0","method":"subtract","params":[42,23],"id":1}'
        ),
    },
    # 6. JSON-RPC 2.0 response
    {
        "label": "JSON-RPC 2.0 — result: 19",
        "src_ip": "10.0.0.1",  "src_port": 8080,
        "dst_ip": "10.0.0.5",  "dst_port": 52000,
        "payload": (
            'HTTP/1.1 200 OK\r\n'
            'Content-Type: application/json\r\n'
            'Content-Length: 38\r\n'
            '\r\n'
            '{"jsonrpc":"2.0","result":19,"id":1}'
        ),
    },
    # 7. 404 Not Found
    {
        "label": "GET /api/items/999 → 404",
        "src_ip": "192.168.1.10", "src_port": 51002,
        "dst_ip": "192.168.1.1",  "dst_port": 80,
        "payload": "GET /api/items/999 HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
    },
    {
        "label": "404 Not Found",
        "src_ip": "192.168.1.1",  "src_port": 80,
        "dst_ip": "192.168.1.10", "dst_port": 51002,
        "payload": (
            'HTTP/1.1 404 Not Found\r\n'
            'Content-Type: application/json\r\n'
            'Content-Length: 33\r\n'
            '\r\n'
            '{"error":"item 999 does not exist"}'
        ),
    },
    # 8. DELETE → 204 No Content
    {
        "label": "DELETE /api/users/1",
        "src_ip": "192.168.1.10", "src_port": 51003,
        "dst_ip": "192.168.1.1",  "dst_port": 80,
        "payload": "DELETE /api/users/1 HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer token123\r\n\r\n",
    },
    {
        "label": "204 No Content",
        "src_ip": "192.168.1.1",  "src_port": 80,
        "dst_ip": "192.168.1.10", "dst_port": 51003,
        "payload": "HTTP/1.1 204 No Content\r\n\r\n",
    },
    # 9. JSON-RPC error
    {
        "label": "JSON-RPC — method not found error",
        "src_ip": "10.0.0.1",  "src_port": 8080,
        "dst_ip": "10.0.0.5",  "dst_port": 52001,
        "payload": (
            'HTTP/1.1 200 OK\r\n'
            'Content-Type: application/json\r\n'
            'Content-Length: 76\r\n'
            '\r\n'
            '{"jsonrpc":"2.0","error":{"code":-32601,"message":"Method not found"},"id":2}'
        ),
    },
    # 10. JSON-RPC batch
    {
        "label": "JSON-RPC 2.0 batch (3 calls)",
        "src_ip": "10.0.0.5",  "src_port": 52002,
        "dst_ip": "10.0.0.1",  "dst_port": 8080,
        "payload": (
            'POST /rpc HTTP/1.1\r\n'
            'Host: rpc.internal\r\n'
            'Content-Type: application/json\r\n'
            'Content-Length: 172\r\n'
            '\r\n'
            '[{"jsonrpc":"2.0","method":"sum","params":[1,2,4],"id":"1"},'
            '{"jsonrpc":"2.0","method":"notify_hello","params":[7]},'
            '{"jsonrpc":"2.0","method":"subtract","params":[42,23],"id":"2"}]'
        ),
    },
    # 11. 500 Server Error
    {
        "label": "500 Internal Server Error",
        "src_ip": "192.168.1.1",  "src_port": 80,
        "dst_ip": "192.168.1.10", "dst_port": 51004,
        "payload": (
            'HTTP/1.1 500 Internal Server Error\r\n'
            'Content-Type: application/json\r\n'
            'Content-Length: 45\r\n'
            '\r\n'
            '{"error":"database connection pool exhausted"}'
        ),
    },
]


# ── Dissection engine ─────────────────────────────────────────────────────────

def process_exchange(exchange: dict, frame_id: int) -> Optional[NetworkFrame]:
    """Run one exchange dict through the dissectors and return a NetworkFrame."""
    payload_str = exchange.get("payload", "")
    raw = payload_str.encode("utf-8") if isinstance(payload_str, str) else payload_str

    frame = NetworkFrame(
        id          = frame_id,
        ts          = time.time(),
        src_ip      = exchange.get("src_ip", "0.0.0.0"),
        dst_ip      = exchange.get("dst_ip", "0.0.0.0"),
        src_port    = exchange.get("src_port", 0),
        dst_port    = exchange.get("dst_port", 0),
        protocol    = "TCP",
        ttl         = 64,
        payload_len = len(raw),
    )

    req, resp = http_dissector.dissect(raw)

    if req is not None:
        frame.http_request  = req
        frame.direction     = "request"
        frame.app_protocol  = AppProtocol.HTTP
        frame.color         = http_dissector.HTTP_METHOD_COLOR.get(req.method, "#4f7cff")
        if req.body_json is not None:
            j = json_dissector.dissect(req.body_json)
            if j.is_jsonrpc and j.jsonrpc_requests:
                frame.app_protocol    = AppProtocol.JSON_RPC
                frame.jsonrpc_request = j.jsonrpc_requests[0]
                frame.color           = json_dissector.jsonrpc_method_color(
                    j.jsonrpc_requests[0].method
                )

    elif resp is not None:
        frame.http_response = resp
        frame.direction     = "response"
        frame.app_protocol  = AppProtocol.HTTP
        frame.color         = http_dissector.http_status_color(resp.status_code)
        if resp.body_json is not None:
            j = json_dissector.dissect(resp.body_json)
            if j.is_jsonrpc and j.jsonrpc_responses:
                frame.app_protocol     = AppProtocol.JSON_RPC
                frame.jsonrpc_response = j.jsonrpc_responses[0]
                frame.color            = json_dissector.jsonrpc_error_color(
                    j.jsonrpc_responses[0].error
                )

    if frame.app_protocol == AppProtocol.UNKNOWN:
        return None
    return frame


# ── Pretty printer ────────────────────────────────────────────────────────────

_COLORS = {
    "http":     "cyan",
    "json_rpc": "magenta",
    "rest":     "blue",
}

_STATUS_COLORS = {
    2: "green",
    3: "yellow",
    4: "dark_orange",
    5: "red",
}


def print_frame(frame: NetworkFrame, label: str = ""):
    proto_color = _COLORS.get(frame.app_protocol.value, "white")
    tag = f"[bold {proto_color}]{frame.app_protocol.value.upper()}[/bold {proto_color}]"
    dirn_color  = "green" if frame.direction == "request" else "blue"
    dirn        = f"[{dirn_color}]{frame.direction or '—'}[/{dirn_color}]"

    detail = ""
    if frame.http_request:
        m_color = {"GET":"cyan","POST":"green","PUT":"yellow",
                   "DELETE":"red","PATCH":"magenta"}.get(frame.http_request.method, "white")
        detail = f"[bold {m_color}]{frame.http_request.method}[/bold {m_color}] {frame.http_request.uri}"
        if frame.http_request.body_json:
            detail += f"  [dim]{str(frame.http_request.body_json)[:60]}[/dim]"

    elif frame.http_response:
        sc = frame.http_response.status_code
        sc_color = _STATUS_COLORS.get(sc // 100, "white")
        detail = f"[bold {sc_color}]{sc} {frame.http_response.status_text}[/bold {sc_color}]"
        if frame.http_response.body_json:
            detail += f"  [dim]{str(frame.http_response.body_json)[:60]}[/dim]"

    if frame.jsonrpc_request:
        detail += f"  [magenta]rpc:{frame.jsonrpc_request.method}[/magenta](id={frame.jsonrpc_request.id})"
    if frame.jsonrpc_response:
        err_str = "[red]ERR[/red]" if frame.jsonrpc_response.is_error else "[green]OK[/green]"
        detail += f"  rpc-resp:{err_str}"

    src = f"{frame.src_ip}:{frame.src_port}"
    dst = f"{frame.dst_ip}:{frame.dst_port}"

    rprint(
        f"  [dim]#{frame.id:03d}[/dim]  {tag}  {dirn}  "
        f"[dim]{src}[/dim] → [dim]{dst}[/dim]  {detail}"
    )
    if label:
        rprint(f"        [dim italic]{label}[/dim italic]")


def print_summary_table(frames: list[NetworkFrame]):
    table = Table(title="Replay Summary", border_style="dim")
    table.add_column("#",       style="dim",     width=5)
    table.add_column("Protocol", style="cyan",   width=10)
    table.add_column("Direction", width=10)
    table.add_column("Details",  width=50)
    table.add_column("Color",    width=9)

    for f in frames:
        detail = ""
        if f.http_request:
            detail = f"{f.http_request.method} {f.http_request.uri}"
        elif f.http_response:
            detail = f"{f.http_response.status_code} {f.http_response.status_text}"
        if f.jsonrpc_request:
            detail += f" → rpc:{f.jsonrpc_request.method}"
        elif f.jsonrpc_response:
            detail += f" → {'ERR' if f.jsonrpc_response.is_error else 'OK'}"

        table.add_row(
            str(f.id),
            f.app_protocol.value.upper(),
            f.direction or "—",
            detail,
            f.color,
        )

    console.print(table)


# ── POST to API ───────────────────────────────────────────────────────────────

async def post_to_api(frames: list[NetworkFrame], api_url: str):
    """POST each frame's summary to the running API server for live dashboard testing."""
    headers = {"X-API-Key": settings.api_token} if settings.api_token else {}
    async with httpx.AsyncClient(headers=headers) as client:
        ok = err = 0
        for f in frames:
            try:
                r = await client.post(
                    f"{api_url}/api/inject",
                    json=f.to_summary(),
                    timeout=3.0,
                )
                if r.status_code == 200:
                    ok += 1
                else:
                    err += 1
            except Exception as e:
                err += 1
                console.print(f"[red]POST failed: {e}[/red]")
            await asyncio.sleep(0.05)   # 50 ms between frames
        console.print(f"[green]Sent {ok} frames[/green], [red]{err} errors[/red]")


# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Replay HTTP/JSON traffic through the NetVis3D dissectors"
    )
    parser.add_argument(
        "--file", "-f",
        help="Path to a JSON file with exchanges to replay (default: built-in demo)",
        default=None,
    )
    parser.add_argument(
        "--url", "-u",
        help="API server URL to POST frames to (e.g. http://localhost:8000)",
        default=None,
    )
    parser.add_argument(
        "--quiet", "-q",
        action="store_true",
        help="Suppress per-frame output, show only summary table",
    )
    args = parser.parse_args()

    # Load exchanges
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            exchanges = json.load(fh)
        console.print(f"[cyan]Loaded {len(exchanges)} exchanges from {args.file}[/cyan]")
    else:
        exchanges = DEMO_EXCHANGES
        console.print(Panel(
            "[bold cyan]NetVis3D — Traffic Replay Demo[/bold cyan]\n"
            f"Running [bold]{len(exchanges)}[/bold] pre-recorded HTTP/JSON-RPC exchanges",
            border_style="dim"
        ))

    # Process
    frames: list[NetworkFrame] = []
    for i, ex in enumerate(exchanges, start=1):
        frame = process_exchange(ex, frame_id=i)
        if frame is None:
            console.print(f"  [yellow]#{i:03d} skipped (unrecognised protocol)[/yellow]")
            continue
        frames.append(frame)
        if not args.quiet:
            print_frame(frame, label=ex.get("label", ""))

    console.print()
    print_summary_table(frames)
    console.print(
        f"\n[bold green]✓ {len(frames)}/{len(exchanges)} exchanges parsed successfully[/bold green]"
    )

    # Optional: push to running API
    if args.url:
        console.print(f"\n[cyan]Posting to {args.url} ...[/cyan]")
        asyncio.run(post_to_api(frames, args.url))


if __name__ == "__main__":
    main()
